# Hyperion — HFB0 Shared-Memory Framebuffer & Bochs-VBE Display
#
# 100% Pure Demantoid. Zero QEMU, zero custom C files.
# Provides:
#   1. Hfb0Shm         — Double-buffered MAP_SHARED framebuffer (e.g. /dev/shm/hyperion/<id>.fb,
#                        mode 0660) matching the HFB0 v1 binary header & Release/Acquire
#                        sequencing for external display consumers.
#   2. BochsVbeDisplay — Standard Bochs-VBE / QemuVideoDxe dispi interface (PIO 0x01CE/0x01CF,
#                        VGA legacy 0x3C0..0x3DF, VirtIO-VGA BAR2 MMIO 0x000..0x607) with fast
#                        dirty detection publishing KVM linear VRAM directly into Hfb0Shm.
#   3. EDID 1.3        — Valid 128-byte EDID 1.3 generator with 60 Hz DTD & checksum for both
#                        Bochs-VBE MMIO and VirtIO-GPU GET_EDID.

module HyperionFbShm

import kvm_abi
import std.io.fs as fs
import std.io.path as path
import std.sync.atomic as atomic

# ============================================================================
# Local libc memcmp for SIMD-speed exact dirty detection (zero extra RAM)
# ============================================================================

extern_spec("libc")
  def hfb_c_memcmp(a: RawPtr, b: RawPtr, n: Size) -> Int32 as "memcmp"
end

def raw_memcmp(a: RawPtr, b: RawPtr, n: UInt64) -> Int32
  return 0_i32 if n == 0_u64
  trusted(reason: "Caller validated a and b point to at least n readable bytes") do
    libc.hfb_c_memcmp(a, b, n)
  end
end

# ============================================================================
# HFB0 Shared-Memory Binary Layout Constants
# ============================================================================

pub const HFB0_MAGIC: UInt32 = 0x48464230_u32
pub const HFB0_VERSION: UInt32 = 1_u32
pub const HFB0_HEADER_SIZE: UInt64 = 0x1000_u64
pub const HFB0_BUFFER_COUNT: UInt32 = 2_u32

# Pixel formats
pub const HFB0_FMT_BGRA: UInt32 = 1_u32
pub const HFB0_FMT_RGBA: UInt32 = 2_u32

# Flags (header offset 0x50)
pub const HFB0_FLAG_DISPLAY_ENABLED: UInt32 = 1_u32
pub const HFB0_FLAG_CURSOR_VISIBLE: UInt32 = 2_u32
pub const HFB0_FLAG_SHUTDOWN: UInt32 = 4_u32

# Dimension & capacity bounds
pub const HFB0_MAX_WIDTH: UInt32 = 7680_u32
pub const HFB0_MAX_HEIGHT: UInt32 = 4320_u32
pub const HFB0_MAX_CURSOR_DIM: UInt32 = 128_u32
pub const HFB0_CURSOR_REGION_BYTES: UInt64 = 65536_u64 # 128 * 128 * 4 (16 pages)
pub const HFB0_MAX_FILE_BYTES: UInt64 = 268435456_u64  # 256 MiB cap

# Exact byte offsets inside the 4096-byte HFB0 header (little-endian)
pub const HFB0_OFF_MAGIC: UInt64 = 0x00_u64
pub const HFB0_OFF_VERSION: UInt64 = 0x04_u64
pub const HFB0_OFF_WIDTH: UInt64 = 0x08_u64
pub const HFB0_OFF_HEIGHT: UInt64 = 0x0C_u64
pub const HFB0_OFF_STRIDE: UInt64 = 0x10_u64
pub const HFB0_OFF_PIXEL_FORMAT: UInt64 = 0x14_u64
pub const HFB0_OFF_BUFFER_COUNT: UInt64 = 0x18_u64
pub const HFB0_OFF_ACTIVE_INDEX: UInt64 = 0x1C_u64
pub const HFB0_OFF_FRAME_SEQ: UInt64 = 0x20_u64
pub const HFB0_OFF_BUF0_OFFSET: UInt64 = 0x28_u64
pub const HFB0_OFF_BUF1_OFFSET: UInt64 = 0x30_u64
pub const HFB0_OFF_SLOT_SIZE: UInt64 = 0x38_u64
pub const HFB0_OFF_DIRTY_X: UInt64 = 0x40_u64
pub const HFB0_OFF_DIRTY_Y: UInt64 = 0x44_u64
pub const HFB0_OFF_DIRTY_W: UInt64 = 0x48_u64
pub const HFB0_OFF_DIRTY_H: UInt64 = 0x4C_u64
pub const HFB0_OFF_FLAGS: UInt64 = 0x50_u64
pub const HFB0_OFF_CURSOR_SEQ: UInt64 = 0x54_u64
pub const HFB0_OFF_CURSOR_W: UInt64 = 0x58_u64
pub const HFB0_OFF_CURSOR_H: UInt64 = 0x5C_u64
pub const HFB0_OFF_CURSOR_HOT_X: UInt64 = 0x60_u64
pub const HFB0_OFF_CURSOR_HOT_Y: UInt64 = 0x64_u64
pub const HFB0_OFF_CURSOR_OFFSET: UInt64 = 0x68_u64

# ============================================================================
# Bochs-VBE / QemuVideoDxe / VGA Legacy Hardware Constants
# ============================================================================

pub const VBE_DISPI_IOPORT_INDEX: UInt16 = 0x01CE_u16
pub const VBE_DISPI_IOPORT_DATA: UInt16 = 0x01CF_u16
pub const VGA_IOPORT_BASE: UInt16 = 0x03C0_u16
pub const VGA_IOPORT_END: UInt16 = 0x03DF_u16

# VirtIO-VGA / Bochs-display PCI BAR2 MMIO windows
pub const BOCHS_MMIO_EDID_OFF: UInt64 = 0x0000_u64
pub const BOCHS_MMIO_EDID_END: UInt64 = 0x0400_u64
pub const BOCHS_MMIO_VGA_OFF: UInt64 = 0x0400_u64
pub const BOCHS_MMIO_VGA_END: UInt64 = 0x0420_u64
pub const BOCHS_MMIO_DISPI_OFF: UInt64 = 0x0500_u64
pub const BOCHS_MMIO_DISPI_END: UInt64 = 0x0520_u64
pub const BOCHS_MMIO_QEXT_OFF: UInt64 = 0x0600_u64
pub const BOCHS_MMIO_QEXT_END: UInt64 = 0x0608_u64

# Bochs VBE Dispi register indices
pub const VBE_DISPI_INDEX_ID: UInt16 = 0_u16
pub const VBE_DISPI_INDEX_XRES: UInt16 = 1_u16
pub const VBE_DISPI_INDEX_YRES: UInt16 = 2_u16
pub const VBE_DISPI_INDEX_BPP: UInt16 = 3_u16
pub const VBE_DISPI_INDEX_ENABLE: UInt16 = 4_u16
pub const VBE_DISPI_INDEX_BANK: UInt16 = 5_u16
pub const VBE_DISPI_INDEX_VIRT_WIDTH: UInt16 = 6_u16
pub const VBE_DISPI_INDEX_VIRT_HEIGHT: UInt16 = 7_u16
pub const VBE_DISPI_INDEX_X_OFFSET: UInt16 = 8_u16
pub const VBE_DISPI_INDEX_Y_OFFSET: UInt16 = 9_u16
pub const VBE_DISPI_INDEX_VIDEO_MEMORY_64K: UInt16 = 10_u16

pub const VBE_DISPI_ID0: UInt16 = 0xB0C0_u16
pub const VBE_DISPI_ID5: UInt16 = 0xB0C5_u16

pub const VBE_DISPI_ENABLED: UInt16 = 0x0001_u16
pub const VBE_DISPI_GETCAPS: UInt16 = 0x0002_u16
pub const VBE_DISPI_8BIT_DAC: UInt16 = 0x0020_u16
pub const VBE_DISPI_LFB_ENABLED: UInt16 = 0x0040_u16
pub const VBE_DISPI_NOCLEARMEM: UInt16 = 0x0080_u16

# ============================================================================
# Formally Verified HFB0 Layout & Bochs-VBE Geometry Kernels (`dm verify`)
# ============================================================================

pub verified total def hfb0_align_up_4k(size: UInt64) -> res: UInt64
  requires size <= UInt64::MAX - 4096
  ensures  res >= size && res < size + 4096 && (res % 4096) == 0

  rem = size % 4096_u64
  if rem == 0_u64
    size
  else
    size + (4096_u64 - rem)
  end
end

pub verified total def hfb0_slot_bytes(max_w: UInt64, max_h: UInt64) -> res: UInt64
  requires max_w >= 1 && max_w <= 7680
  requires max_h >= 1 && max_h <= 4320
  ensures  res >= max_w * max_h * 4
  ensures  (res % 4096) == 0
  ensures  res <= 132710400

  raw = max_w * max_h * 4_u64
  hfb0_align_up_4k(raw)
end

pub verified total def hfb0_buf1_offset(slot_size: UInt64) -> res: UInt64
  requires slot_size >= 4096 && slot_size <= 132710400
  requires (slot_size % 4096) == 0
  ensures  res == 4096 + slot_size
  ensures  (res % 4096) == 0

  4096_u64 + slot_size
end

pub verified total def hfb0_cursor_offset(slot_size: UInt64) -> res: UInt64
  requires slot_size >= 4096 && slot_size <= 132710400
  requires (slot_size % 4096) == 0
  ensures  res == 4096 + slot_size * 2
  ensures  (res % 4096) == 0

  4096_u64 + slot_size * 2_u64
end

pub verified total def hfb0_total_file_bytes(slot_size: UInt64, cursor_bytes: UInt64) -> res: UInt64
  requires slot_size >= 4096 && slot_size <= 132710400
  requires (slot_size % 4096) == 0
  requires cursor_bytes <= 65536 && (cursor_bytes % 4096) == 0
  ensures  res == 4096 + slot_size * 2 + cursor_bytes
  ensures  (res % 4096) == 0
  ensures  res <= 268435456

  4096_u64 + slot_size * 2_u64 + cursor_bytes
end

pub verified total def hfb0_inactive_slot(active: UInt64) -> res: UInt64
  requires active <= 1
  ensures  res <= 1 && res != active

  if active == 0_u64
    1_u64
  else
    0_u64
  end
end

pub verified total def hfb0_frame_fits?(width: UInt64, height: UInt64, stride: UInt64, slot_size: UInt64) -> res: Bool
  requires width <= 7680 && height <= 4320 && stride <= 65536
  ensures  res == (width >= 1 && height >= 1 && stride >= width * 4 && height * stride <= slot_size)

  width >= 1_u64 && height >= 1_u64 && stride >= width * 4_u64 && (height * stride) <= slot_size
end

pub verified total def hfb0_cursor_fits?(w: UInt64, h: UInt64, cap_bytes: UInt64) -> res: Bool
  requires w <= 128 && h <= 128
  ensures  res == (w >= 1 && h >= 1 && w * h * 4 <= cap_bytes)

  w >= 1_u64 && h >= 1_u64 && (w * h * 4_u64) <= cap_bytes
end

pub verified total def hfb0_dirty_rect_valid?(
  dx: UInt64,
  dy: UInt64,
  dw: UInt64,
  dh: UInt64,
  width: UInt64,
  height: UInt64
) -> res: Bool
  requires width <= 7680 && height <= 4320
  ensures  res == (dw >= 1 && dh >= 1 && dx < width && dy < height && dw <= width - dx && dh <= height - dy)

  dw >= 1_u64 && dh >= 1_u64 && dx < width && dy < height && dw <= width - dx && dh <= height - dy
end

pub verified total def hfb0_rect_union_min(a: UInt64, b: UInt64) -> res: UInt64
  ensures res <= a && res <= b
  ensures (res == a || res == b)

  if a <= b then a else b end
end

pub verified total def hfb0_rect_union_max(a: UInt64, b: UInt64) -> res: UInt64
  ensures res >= a && res >= b
  ensures (res == a || res == b)

  if a >= b then a else b end
end

pub verified total def bochs_vbe_bytes_per_pixel(bpp: UInt64) -> res: UInt64
  requires bpp <= 64
  ensures  res <= 4

  if bpp == 32_u64
    4_u64
  else
    if bpp == 24_u64
      3_u64
    else
      if bpp == 16_u64 || bpp == 15_u64
        2_u64
      else
        if bpp == 8_u64
          1_u64
        else
          0_u64
        end
      end
    end
  end
end

pub verified total def bochs_vbe_mode_fits?(width: UInt64, height: UInt64, bpp: UInt64, vram_bytes: UInt64) -> res: Bool
  requires width <= 7680 && height <= 4320 && bpp <= 64
  ensures  (res ==> width >= 1 && height >= 1)

  b = bochs_vbe_bytes_per_pixel(bpp)
  if b == 0_u64 || width == 0_u64 || height == 0_u64
    false
  else
    (width * height * b) <= vram_bytes
  end
end

# ============================================================================
# Valid 128-byte EDID 1.3 Generator (60 Hz CVT-RB DTD + Exact Checksum)
# ============================================================================

def write_edid_dtd!(mut edid: Array[UInt8], off: UInt64, width: UInt32, height: UInt32)
  w = if width < 64_u32 then 64_u32 elsif width > 4095_u32 then 4095_u32 else width end
  h = if height < 64_u32 then 64_u32 elsif height > 4095_u32 then 4095_u32 else height end

  # CVT-RB timings (at 3840x2160@60: htotal=4000, vtotal=2222 -> pclk=533.28 MHz <= 600 MHz)
  hblank: UInt32 = 160_u32
  vblank: UInt32 = if h >= 2000_u32 then 62_u32 elsif h >= 1400_u32 then 41_u32 else 38_u32 end
  hsync_off: UInt32 = 48_u32
  hsync_pw: UInt32 = 32_u32
  vsync_off: UInt32 = 3_u32
  vsync_pw: UInt32 = 6_u32

  htotal = w.to_u64 + hblank.to_u64
  vtotal = h.to_u64 + vblank.to_u64
  pclk_raw = (htotal * vtotal * 60_u64) / 10000_u64
  pclk_10khz = if pclk_raw < 1_u64 then 1_u64 elsif pclk_raw > 65535_u64 then 65535_u64 else pclk_raw end

  edid[off + 0_u64] = (pclk_10khz & 0xFF_u64).to_u8
  edid[off + 1_u64] = ((pclk_10khz >> 8_u64) & 0xFF_u64).to_u8
  edid[off + 2_u64] = (w & 0xFF_u32).to_u8
  edid[off + 3_u64] = (hblank & 0xFF_u32).to_u8
  edid[off + 4_u64] = ((((w >> 8_u32) & 0x0F_u32) << 4_u32) | ((hblank >> 8_u32) & 0x0F_u32)).to_u8
  edid[off + 5_u64] = (h & 0xFF_u32).to_u8
  edid[off + 6_u64] = (vblank & 0xFF_u32).to_u8
  edid[off + 7_u64] = ((((h >> 8_u32) & 0x0F_u32) << 4_u32) | ((vblank >> 8_u32) & 0x0F_u32)).to_u8
  edid[off + 8_u64] = (hsync_off & 0xFF_u32).to_u8
  edid[off + 9_u64] = (hsync_pw & 0xFF_u32).to_u8
  edid[off + 10_u64] = (((vsync_off & 0x0F_u32) << 4_u32) | (vsync_pw & 0x0F_u32)).to_u8
  b11_hi = (((hsync_off >> 8_u32) & 0x03_u32) << 6_u32) | (((hsync_pw >> 8_u32) & 0x03_u32) << 4_u32)
  b11_lo = (((vsync_off >> 4_u32) & 0x03_u32) << 2_u32) | ((vsync_pw >> 4_u32) & 0x03_u32)
  edid[off + 11_u64] = (b11_hi | b11_lo).to_u8

  h_mm = (w * 26_u32) / 100_u32
  v_mm = (h * 26_u32) / 100_u32
  h_mm = if h_mm > 4095_u32 then 4095_u32 else h_mm end
  v_mm = if v_mm > 4095_u32 then 4095_u32 else v_mm end
  edid[off + 12_u64] = (h_mm & 0xFF_u32).to_u8
  edid[off + 13_u64] = (v_mm & 0xFF_u32).to_u8
  edid[off + 14_u64] = ((((h_mm >> 8_u32) & 0x0F_u32) << 4_u32) | ((v_mm >> 8_u32) & 0x0F_u32)).to_u8
  edid[off + 15_u64] = 0_u8
  edid[off + 16_u64] = 0_u8
  edid[off + 17_u64] = 0x1E_u8 # Digital separate sync, +H +V
end

pub def build_edid_128(width: UInt32, height: UInt32) -> Array[UInt8]
  w = if width < 64_u32 then 64_u32 elsif width > 4095_u32 then 4095_u32 else width end
  h = if height < 64_u32 then 64_u32 elsif height > 4095_u32 then 4095_u32 else height end

  edid = Array[UInt8].new
  edid.resize!(128_u64)

  # 0..7: Fixed EDID header
  edid[0] = 0x00_u8
  edid[1] = 0xFF_u8
  edid[2] = 0xFF_u8
  edid[3] = 0xFF_u8
  edid[4] = 0xFF_u8
  edid[5] = 0xFF_u8
  edid[6] = 0xFF_u8
  edid[7] = 0x00_u8

  # 8..9: Manufacturer ID "HYP" = ((8<<10)|(25<<5)|16) = 0x2330 (big-endian)
  edid[8] = 0x23_u8
  edid[9] = 0x30_u8
  # 10..11: Product code 0x0001 (LE)
  edid[10] = 0x01_u8
  edid[11] = 0x00_u8
  # 12..15: Serial number = 1 (LE)
  edid[12] = 0x01_u8
  # 16..17: Week 1, Year 2026 (1990 + 36)
  edid[16] = 1_u8
  edid[17] = 36_u8
  # 18..19: EDID 1.3
  edid[18] = 1_u8
  edid[19] = 3_u8
  # 20: Digital input
  edid[20] = 0x80_u8
  # 21..22: Physical screen size in cm (~27" 16:9 display)
  edid[21] = 60_u8
  edid[22] = 34_u8
  # 23: Gamma 2.2 (120)
  edid[23] = 120_u8
  # 24: Feature support (bit 1 = preferred timing mode in DTD 1)
  edid[24] = 0x02_u8

  # 25..34: Standard sRGB chromaticity coordinates
  edid[25] = 0xEE_u8
  edid[26] = 0x91_u8
  edid[27] = 0xA3_u8
  edid[28] = 0x54_u8
  edid[29] = 0x4C_u8
  edid[30] = 0x99_u8
  edid[31] = 0x26_u8
  edid[32] = 0x0F_u8
  edid[33] = 0x50_u8
  edid[34] = 0x54_u8

  # 35..37: Established timings (640x480@60, 800x600@60, 1024x768@60)
  edid[35] = 0x21_u8
  edid[36] = 0x08_u8
  edid[37] = 0x00_u8

  # 38..53: 8 Standard Timing Identifiers (all @ 60 Hz) so Windows/Linux expose full mode list:
  # 1920x1080 (16:9), 1600x900 (16:9), 1680x1050 (16:10), 1440x900 (16:10),
  # 1280x720 (16:9), 1280x800 (16:10), 1280x1024 (5:4), 1920x1200 (16:10)
  edid[38] = 0xD1_u8; edid[39] = 0xC0_u8 # 1920x1080 @ 60Hz (16:9)
  edid[40] = 0xA9_u8; edid[41] = 0xC0_u8 # 1600x900  @ 60Hz (16:9)
  edid[42] = 0xB3_u8; edid[43] = 0x00_u8 # 1680x1050 @ 60Hz (16:10)
  edid[44] = 0x95_u8; edid[45] = 0x00_u8 # 1440x900  @ 60Hz (16:10)
  edid[46] = 0x81_u8; edid[47] = 0xC0_u8 # 1280x720  @ 60Hz (16:9)
  edid[48] = 0x81_u8; edid[49] = 0x00_u8 # 1280x800  @ 60Hz (16:10)
  edid[50] = 0x81_u8; edid[51] = 0x80_u8 # 1280x1024 @ 60Hz (5:4)
  edid[52] = 0xD1_u8; edid[53] = 0x00_u8 # 1920x1200 @ 60Hz (16:10)

  # 54..71: DTD #1 — Preferred mode (w x h @ 60 Hz)
  write_edid_dtd!(mut edid, 54_u64, w, h)

  # 72..89: DTD #2 — 3840x2160 @ 60 Hz (4K UHD) or 1920x1080 if preferred is already 4K
  if w == 3840_u32 && h == 2160_u32
    write_edid_dtd!(mut edid, 72_u64, 1920_u32, 1080_u32)
  else
    write_edid_dtd!(mut edid, 72_u64, 3840_u32, 2160_u32)
  end

  # 90..107: DTD #3 — 2560x1440 @ 60 Hz (QHD) or 1920x1080 if preferred is already QHD
  if w == 2560_u32 && h == 1440_u32
    write_edid_dtd!(mut edid, 90_u64, 1920_u32, 1080_u32)
  else
    write_edid_dtd!(mut edid, 90_u64, 2560_u32, 1440_u32)
  end

  # 108..125: Monitor Range Limits Descriptor (50-75 Hz V, 30-160 kHz H, max 600 MHz)
  edid[111] = 0xFD_u8
  edid[113] = 50_u8
  edid[114] = 75_u8
  edid[115] = 30_u8
  edid[116] = 160_u8
  edid[117] = 60_u8
  edid[119] = 0x0A_u8
  mi = 120_u64
  while mi < 126_u64
    edid[mi] = 0x20_u8
    mi += 1_u64
  end

  # 126: Extension block count = 0
  edid[126] = 0_u8

  # 127: Checksum so sum(edid[0..127]) % 256 == 0
  sum = 0_u32
  ci = 0_u64
  while ci < 127_u64
    sum += edid[ci].to_u32
    ci += 1_u64
  end
  edid[127] = ((256_u32 - (sum & 0xFF_u32)) & 0xFF_u32).to_u8
  edid
end

pub def verify_edid_checksum?(edid: Array[UInt8]) -> Bool
  return false if edid.size < 128_u64
  sum = 0_u32
  i = 0_u64
  while i < 128_u64
    sum += edid[i].to_u32
    i += 1_u64
  end
  (sum & 0xFF_u32) == 0_u32
end

# ============================================================================
# 1. Hfb0Shm — Double-Buffered MAP_SHARED Framebuffer Ring
# ============================================================================

pub struct Hfb0Shm
  path: String
  fd: Int32
  base: RawPtr
  map_size: UInt64
  max_width: UInt32
  max_height: UInt32
  slot_size: UInt64
  buf0_offset: UInt64
  buf1_offset: UInt64
  cursor_offset: UInt64
  cursor_capacity: UInt64
  active_index: UInt32
  frame_seq: UInt64
  cursor_seq: UInt32
  flags: UInt32
  width: UInt32
  height: UInt32
  stride: UInt32
  pixel_format: UInt32
  full_sync_remaining: UInt32
  prev_dirty_x: UInt32
  prev_dirty_y: UInt32
  prev_dirty_w: UInt32
  prev_dirty_h: UInt32
end

impl Drop for Hfb0Shm
  def drop!
    close!
  end
end

impl Hfb0Shm
  pub def create(shm_path: StrView, max_w: UInt32 = 3840_u32, max_h: UInt32 = 2160_u32) -> Result[Hfb0Shm, String]
    return Err("Hfb0Shm: empty shm path") if shm_path.empty?

    mw = if max_w < 64_u32 then 64_u32 elsif max_w > HFB0_MAX_WIDTH then HFB0_MAX_WIDTH else max_w end
    mh = if max_h < 64_u32 then 64_u32 elsif max_h > HFB0_MAX_HEIGHT then HFB0_MAX_HEIGHT else max_h end

    slot_sz = hfb0_slot_bytes(mw.to_u64, mh.to_u64)
    buf0_off = HFB0_HEADER_SIZE
    buf1_off = hfb0_buf1_offset(slot_sz)
    cursor_off = hfb0_cursor_offset(slot_sz)
    total_bytes = hfb0_total_file_bytes(slot_sz, HFB0_CURSOR_REGION_BYTES)

    # Ensure parent directory (e.g. /dev/shm/hyperion) exists with mode 0750
    parent = path.dirname(shm_path)
    if !parent.empty? && parent != "." && parent != "/"
      _ = fs.mkdir_all(parent, 0x1E8_i32)
    end

    # Open/create SHM file with mode 0660
    fd = kvm_abi.open_create_rw(shm_path, 0x1B0_i32)
    if fd < 0_i32
      return Err("Hfb0Shm: open_create_rw('#{shm_path}') failed (err=#{fd})")
    end
    _ = fs.chmod(shm_path, 0x1B0_i32)

    trc = kvm_abi.ftruncate_fd(fd, total_bytes.to_int)
    if trc < 0_i32
      _ = kvm_abi.close_fd(fd)
      return Err("Hfb0Shm: ftruncate('#{shm_path}', #{total_bytes}) failed (err=#{trc})")
    end

    base = kvm_abi.mmap_fd(fd, total_bytes, 0_u64, true, true)
    if kvm_abi.mmap_failed?(base)
      _ = kvm_abi.close_fd(fd)
      return Err("Hfb0Shm: mmap MAP_SHARED('#{shm_path}', #{total_bytes}) failed")
    end

    # Zero header page and initialize canonical HFB0 v1 header
    kvm_abi.mem_zero(base, 0_u64, HFB0_HEADER_SIZE)
    kvm_abi.mem_write_u32(base, HFB0_OFF_MAGIC, HFB0_MAGIC)
    kvm_abi.mem_write_u32(base, HFB0_OFF_VERSION, HFB0_VERSION)
    kvm_abi.mem_write_u32(base, HFB0_OFF_WIDTH, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_HEIGHT, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_STRIDE, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_PIXEL_FORMAT, HFB0_FMT_BGRA)
    kvm_abi.mem_write_u32(base, HFB0_OFF_BUFFER_COUNT, HFB0_BUFFER_COUNT)
    kvm_abi.mem_write_u32(base, HFB0_OFF_ACTIVE_INDEX, 0_u32)
    kvm_abi.mem_write_u64(base, HFB0_OFF_FRAME_SEQ, 0_u64)
    kvm_abi.mem_write_u64(base, HFB0_OFF_BUF0_OFFSET, buf0_off)
    kvm_abi.mem_write_u64(base, HFB0_OFF_BUF1_OFFSET, buf1_off)
    kvm_abi.mem_write_u64(base, HFB0_OFF_SLOT_SIZE, slot_sz)
    kvm_abi.mem_write_u32(base, HFB0_OFF_DIRTY_X, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_DIRTY_Y, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_DIRTY_W, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_DIRTY_H, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_FLAGS, HFB0_FLAG_DISPLAY_ENABLED)
    kvm_abi.mem_write_u32(base, HFB0_OFF_CURSOR_SEQ, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_CURSOR_W, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_CURSOR_H, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_CURSOR_HOT_X, 0_u32)
    kvm_abi.mem_write_u32(base, HFB0_OFF_CURSOR_HOT_Y, 0_u32)
    kvm_abi.mem_write_u64(base, HFB0_OFF_CURSOR_OFFSET, cursor_off)
    atomic.fence!(atomic.ORDER_RELEASE)

    Ok(Hfb0Shm.new(
      path: shm_path.to_string,
      fd: fd,
      base: base,
      map_size: total_bytes,
      max_width: mw,
      max_height: mh,
      slot_size: slot_sz,
      buf0_offset: buf0_off,
      buf1_offset: buf1_off,
      cursor_offset: cursor_off,
      cursor_capacity: HFB0_CURSOR_REGION_BYTES,
      active_index: 0_u32,
      frame_seq: 0_u64,
      cursor_seq: 0_u32,
      flags: HFB0_FLAG_DISPLAY_ENABLED,
      width: 0_u32,
      height: 0_u32,
      stride: 0_u32,
      pixel_format: HFB0_FMT_BGRA,
      full_sync_remaining: 2_u32,
      prev_dirty_x: 0_u32,
      prev_dirty_y: 0_u32,
      prev_dirty_w: 0_u32,
      prev_dirty_h: 0_u32
    ))
  end

  pub def open? -> Bool = !Ffi.null?(@base) && @fd >= 0_i32
  pub def shm_path -> StrView = @path
  pub def current_frame_seq -> UInt64 = @frame_seq
  pub def current_width -> UInt32 = @width
  pub def current_height -> UInt32 = @height
  pub def current_stride -> UInt32 = @stride
  pub def current_pixel_format -> UInt32 = @pixel_format
  pub def display_enabled? -> Bool = (@flags & HFB0_FLAG_DISPLAY_ENABLED) != 0_u32

  pub def active_buf_ptr -> RawPtr
    return Ffi.null if !open?
    off = if @active_index == 0_u32 then @buf0_offset else @buf1_offset end
    kvm_abi.ptr_offset(@base, off)
  end

  pub def inactive_slot_index -> UInt32
    hfb0_inactive_slot((@active_index & 1_u32).to_u64).to_u32
  end

  pub def slot_offset(slot_idx: UInt32) -> UInt64
    if (slot_idx & 1_u32) == 0_u32 then @buf0_offset else @buf1_offset end
  end

  pub def raw_base_ptr -> RawPtr = @base
  pub def raw_slot_size -> UInt64 = @slot_size

  pub def invalidate_dirty_history!
    @full_sync_remaining = 2_u32
    @prev_dirty_x = 0_u32
    @prev_dirty_y = 0_u32
    @prev_dirty_w = 0_u32
    @prev_dirty_h = 0_u32
  end

  # Commits a frame whose pixels were already copied lock-free into `slot_idx`.
  pub def commit_prepared_frame!(
    slot_idx: UInt32,
    width: UInt32,
    height: UInt32,
    pixel_format: UInt32 = HFB0_FMT_BGRA
  ) -> UInt64
    return 0_u64 if !open? || width == 0_u32 || height == 0_u32
    invalidate_dirty_history!
    fmt = if pixel_format == HFB0_FMT_RGBA then HFB0_FMT_RGBA else HFB0_FMT_BGRA end
    dst_stride = width * 4_u32
    @flags = @flags | HFB0_FLAG_DISPLAY_ENABLED
    @width = width
    @height = height
    @stride = dst_stride
    @pixel_format = fmt

    kvm_abi.mem_write_u32(@base, HFB0_OFF_WIDTH, width)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_HEIGHT, height)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_STRIDE, dst_stride)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_PIXEL_FORMAT, fmt)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_DIRTY_X, 0_u32)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_DIRTY_Y, 0_u32)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_DIRTY_W, 0_u32)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_DIRTY_H, 0_u32)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_FLAGS, @flags)

    atomic.fence!(atomic.ORDER_RELEASE)
    @active_index = slot_idx & 1_u32
    kvm_abi.mem_write_u32(@base, HFB0_OFF_ACTIVE_INDEX, @active_index)

    atomic.fence!(atomic.ORDER_RELEASE)
    @frame_seq += 1_u64
    kvm_abi.mem_write_u64(@base, HFB0_OFF_FRAME_SEQ, @frame_seq)
    atomic.fence!(atomic.ORDER_RELEASE)
    @frame_seq
  end

  # Double-buffered frame publication with strict Release ordering:
  #   1. Copy pixels into inactive slot (tight width*4 stride for fast reader memcpy)
  #   2. Write width/height/stride/pixel_format/dirty rect & DISPLAY_ENABLED flag
  #   3. Release fence -> store active_index -> Release fence -> store frame_seq
  pub def publish_frame!(
    src_ptr: RawPtr,
    width: UInt32,
    height: UInt32,
    stride: UInt32,
    pixel_format: UInt32 = HFB0_FMT_BGRA,
    dirty_x: UInt32 = 0_u32,
    dirty_y: UInt32 = 0_u32,
    dirty_w: UInt32 = 0_u32,
    dirty_h: UInt32 = 0_u32
  ) -> UInt64
    return 0_u64 if !open? || Ffi.null?(src_ptr)
    return 0_u64 if width == 0_u32 || height == 0_u32 || width > HFB0_MAX_WIDTH || height > HFB0_MAX_HEIGHT

    row_bytes = width.to_u64 * 4_u64
    return 0_u64 if stride.to_u64 < row_bytes
    return 0_u64 if !hfb0_frame_fits?(width.to_u64, height.to_u64, row_bytes, @slot_size)

    next_idx = hfb0_inactive_slot((@active_index & 1_u32).to_u64).to_u32
    dst_off = if next_idx == 0_u32 then @buf0_offset else @buf1_offset end
    fmt = if pixel_format == HFB0_FMT_RGBA then HFB0_FMT_RGBA else HFB0_FMT_BGRA end

    if width != @width || height != @height || fmt != @pixel_format
      @full_sync_remaining = 2_u32
      @prev_dirty_w = 0_u32
      @prev_dirty_h = 0_u32
    end

    w64 = width.to_u64
    h64 = height.to_u64
    src_s = stride.to_u64
    cur_valid = hfb0_dirty_rect_valid?(dirty_x.to_u64, dirty_y.to_u64, dirty_w.to_u64, dirty_h.to_u64, w64, h64)
    mut do_full = @full_sync_remaining > 0_u32 || !cur_valid
    mut ux: UInt64 = dirty_x.to_u64
    mut uy: UInt64 = dirty_y.to_u64
    mut uw: UInt64 = dirty_w.to_u64
    mut uh: UInt64 = dirty_h.to_u64
    if !do_full
      if hfb0_dirty_rect_valid?(@prev_dirty_x.to_u64, @prev_dirty_y.to_u64, @prev_dirty_w.to_u64, @prev_dirty_h.to_u64, w64, h64)
        ux0 = hfb0_rect_union_min(ux, @prev_dirty_x.to_u64)
        uy0 = hfb0_rect_union_min(uy, @prev_dirty_y.to_u64)
        ux1 = hfb0_rect_union_max(ux + uw, @prev_dirty_x.to_u64 + @prev_dirty_w.to_u64)
        uy1 = hfb0_rect_union_max(uy + uh, @prev_dirty_y.to_u64 + @prev_dirty_h.to_u64)
        ux = ux0
        uy = uy0
        uw = ux1 - ux0
        uh = uy1 - uy0
      end
      if uw * uh * 4_u64 >= w64 * h64 * 3_u64
        do_full = true
      end
    end

    if do_full
      if src_s == row_bytes
        kvm_abi.mem_copy(@base, dst_off, src_ptr, 0_u64, row_bytes * h64)
      else
        row = 0_u64
        while row < h64
          kvm_abi.mem_copy(@base, dst_off + row * row_bytes, src_ptr, row * src_s, row_bytes)
          row += 1_u64
        end
      end
      if @full_sync_remaining > 0_u32
        @full_sync_remaining -= 1_u32
      end
    else
      if ux == 0_u64 && uw == w64 && src_s == row_bytes
        kvm_abi.mem_copy(@base, dst_off + uy * row_bytes, src_ptr, uy * row_bytes, uh * row_bytes)
      else
        x_bytes = ux * 4_u64
        copy_w_bytes = uw * 4_u64
        row = 0_u64
        while row < uh
          ry = uy + row
          kvm_abi.mem_copy(@base, dst_off + ry * row_bytes + x_bytes, src_ptr, ry * src_s + x_bytes, copy_w_bytes)
          row += 1_u64
        end
      end
    end

    if cur_valid
      @prev_dirty_x = dirty_x
      @prev_dirty_y = dirty_y
      @prev_dirty_w = dirty_w
      @prev_dirty_h = dirty_h
    else
      @prev_dirty_x = 0_u32
      @prev_dirty_y = 0_u32
      @prev_dirty_w = width
      @prev_dirty_h = height
    end

    dst_stride = row_bytes.to_u32
    @flags = @flags | HFB0_FLAG_DISPLAY_ENABLED
    @width = width
    @height = height
    @stride = dst_stride
    @pixel_format = fmt

    kvm_abi.mem_write_u32(@base, HFB0_OFF_WIDTH, width)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_HEIGHT, height)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_STRIDE, dst_stride)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_PIXEL_FORMAT, fmt)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_DIRTY_X, dirty_x)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_DIRTY_Y, dirty_y)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_DIRTY_W, dirty_w)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_DIRTY_H, dirty_h)
    kvm_abi.mem_write_u32(@base, HFB0_OFF_FLAGS, @flags)

    # Release fence BEFORE flipping active_index and bumping frame_seq
    atomic.fence!(atomic.ORDER_RELEASE)
    @active_index = next_idx
    kvm_abi.mem_write_u32(@base, HFB0_OFF_ACTIVE_INDEX, next_idx)

    atomic.fence!(atomic.ORDER_RELEASE)
    @frame_seq += 1_u64
    kvm_abi.mem_write_u64(@base, HFB0_OFF_FRAME_SEQ, @frame_seq)
    atomic.fence!(atomic.ORDER_RELEASE)
    @frame_seq
  end

  pub def publish_frame_bytes!(
    pixels: Array[UInt8],
    width: UInt32,
    height: UInt32,
    stride: UInt32,
    pixel_format: UInt32 = HFB0_FMT_BGRA,
    dirty_x: UInt32 = 0_u32,
    dirty_y: UInt32 = 0_u32,
    dirty_w: UInt32 = 0_u32,
    dirty_h: UInt32 = 0_u32
  ) -> UInt64
    return 0_u64 if pixels.size == 0_u64 || height == 0_u32
    needed = stride.to_u64 * height.to_u64
    return 0_u64 if pixels.size < needed
    publish_frame!(pixels.as_ptr, width, height, stride, pixel_format, dirty_x, dirty_y, dirty_w, dirty_h)
  end

  # Publishes RGBA8888 hardware cursor bitmap & hotspot metadata with Release ordering.
  pub def publish_cursor!(
    rgba_ptr: RawPtr,
    w: UInt32,
    h: UInt32,
    hot_x: Int32,
    hot_y: Int32,
    visible: Bool
  ) -> UInt32
    return 0_u32 if !open?

    if !visible || w == 0_u32 || h == 0_u32 || Ffi.null?(rgba_ptr)
      @flags = @flags & (HFB0_FLAG_CURSOR_VISIBLE ^ 0xFFFFFFFF_u32)
      kvm_abi.mem_write_u32(@base, HFB0_OFF_CURSOR_W, 0_u32)
      kvm_abi.mem_write_u32(@base, HFB0_OFF_CURSOR_H, 0_u32)
      kvm_abi.mem_write_u32(@base, HFB0_OFF_CURSOR_HOT_X, 0_u32)
      kvm_abi.mem_write_u32(@base, HFB0_OFF_CURSOR_HOT_Y, 0_u32)
      kvm_abi.mem_write_u32(@base, HFB0_OFF_FLAGS, @flags)
    else
      return 0_u32 if w > HFB0_MAX_CURSOR_DIM || h > HFB0_MAX_CURSOR_DIM
      return 0_u32 if !hfb0_cursor_fits?(w.to_u64, h.to_u64, @cursor_capacity)
      byte_len = w.to_u64 * h.to_u64 * 4_u64
      kvm_abi.mem_copy(@base, @cursor_offset, rgba_ptr, 0_u64, byte_len)
      @flags = @flags | HFB0_FLAG_CURSOR_VISIBLE
      hx_bits = if hot_x < 0_i32 then 0_u32 else hot_x.to_u32 end
      hy_bits = if hot_y < 0_i32 then 0_u32 else hot_y.to_u32 end
      kvm_abi.mem_write_u32(@base, HFB0_OFF_CURSOR_W, w)
      kvm_abi.mem_write_u32(@base, HFB0_OFF_CURSOR_H, h)
      kvm_abi.mem_write_u32(@base, HFB0_OFF_CURSOR_HOT_X, hx_bits)
      kvm_abi.mem_write_u32(@base, HFB0_OFF_CURSOR_HOT_Y, hy_bits)
      kvm_abi.mem_write_u64(@base, HFB0_OFF_CURSOR_OFFSET, @cursor_offset)
      kvm_abi.mem_write_u32(@base, HFB0_OFF_FLAGS, @flags)
    end

    atomic.fence!(atomic.ORDER_RELEASE)
    @cursor_seq = if @cursor_seq == 0xFFFFFFFF_u32 then 1_u32 else @cursor_seq + 1_u32 end
    kvm_abi.mem_write_u32(@base, HFB0_OFF_CURSOR_SEQ, @cursor_seq)
    atomic.fence!(atomic.ORDER_RELEASE)
    @cursor_seq
  end

  pub def set_display_enabled!(enabled: Bool)
    return if !open?
    if enabled
      @flags = @flags | HFB0_FLAG_DISPLAY_ENABLED
    else
      @flags = @flags & (HFB0_FLAG_DISPLAY_ENABLED ^ 0xFFFFFFFF_u32)
    end
    kvm_abi.mem_write_u32(@base, HFB0_OFF_FLAGS, @flags)
    atomic.fence!(atomic.ORDER_RELEASE)
  end

  pub def set_shutdown!
    return if Ffi.null?(@base)
    @flags = @flags | HFB0_FLAG_SHUTDOWN
    kvm_abi.mem_write_u32(@base, HFB0_OFF_FLAGS, @flags)
    atomic.fence!(atomic.ORDER_RELEASE)
  end

  pub def close!
    if !Ffi.null?(@base)
      set_shutdown!
      _ = kvm_abi.munmap_ptr(@base, @map_size)
      @base = Ffi.null
    end
    if @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end

  pub def unlink!
    close!
    if !@path.empty?
      _ = kvm_abi.unlink_path(@path)
    end
  end
end

# ============================================================================
# 2. BochsVbeDisplay — Bochs-VBE / QemuVideoDxe Dispi + Legacy VGA Stubs
# ============================================================================
# Supports:
#   - PIO 0x01CE (index) / 0x01CF (data)
#   - VGA legacy PIO 0x03C0..0x03DF (unblanking, vblank retrace, CRTC/SEQ/GC/DAC)
#   - VirtIO-VGA / Bochs-display PCI BAR2 MMIO:
#       0x000..0x3FF: 128-byte EDID 1.3
#       0x400..0x41F: VGA registers (0x3C0..0x3DF)
#       0x500..0x51F: Bochs VBE dispi registers (index = (off - 0x500) / 2)
#       0x600..0x607: QEXT endianness register (size=8, LE=0x1E1E1E1E)
#   - Zero-overhead dirty VRAM detection -> live Hfb0Shm publication!

# Snapshot of a 32bpp Bochs-VBE -> HFB0 copy job so memcmp + memcpy run
# completely outside the global VM mutex (zero vCPU stall on 8.3 MiB scans).
pub struct BochsSyncPlan
  active: Bool
  mode_changed: Bool
  src_base: RawPtr
  prev_buf: RawPtr
  hfb_base: RawPtr
  dst_off: UInt64
  next_idx: UInt32
  width: UInt32
  height: UInt32
  src_stride: UInt64
  row_bytes: UInt64
  start_off: UInt64
  bpp: UInt16
end

impl BochsSyncPlan
  pub def empty -> BochsSyncPlan
    BochsSyncPlan.new(
      active: false, mode_changed: false,
      src_base: Ffi.null, prev_buf: Ffi.null, hfb_base: Ffi.null,
      dst_off: 0_u64, next_idx: 0_u32, width: 0_u32, height: 0_u32,
      src_stride: 0_u64, row_bytes: 0_u64, start_off: 0_u64, bpp: 0_u16
    )
  end
end

# Runs the expensive 8.3 MiB memcmp + memcpy completely lock-free.
# Returns true iff a new frame was copied into the inactive HFB0 slot.
pub def execute_bochs_sync_unlocked(plan: BochsSyncPlan) -> Bool
  return false if !plan.active || Ffi.null?(plan.src_base) || Ffi.null?(plan.hfb_base)
  dirty = plan.mode_changed
  if !dirty
    if Ffi.null?(plan.prev_buf)
      dirty = true
    elsif plan.src_stride == plan.row_bytes
      dirty = raw_memcmp(plan.src_base, plan.prev_buf, plan.row_bytes * plan.height.to_u64) != 0_i32
    else
      r = 0_u64
      while r < plan.height.to_u64
        sp = kvm_abi.ptr_offset(plan.src_base, r * plan.src_stride)
        dp = kvm_abi.ptr_offset(plan.prev_buf, r * plan.row_bytes)
        if raw_memcmp(sp, dp, plan.row_bytes) != 0_i32
          dirty = true
          break
        end
        r += 1_u64
      end
    end
  end
  return false if !dirty

  if plan.src_stride == plan.row_bytes
    kvm_abi.mem_copy(plan.hfb_base, plan.dst_off, plan.src_base, 0_u64, plan.row_bytes * plan.height.to_u64)
  else
    row = 0_u64
    while row < plan.height.to_u64
      kvm_abi.mem_copy(plan.hfb_base, plan.dst_off + row * plan.row_bytes, plan.src_base, row * plan.src_stride, plan.row_bytes)
      row += 1_u64
    end
  end
  true
end

pub struct BochsVbeDisplay
  vram_ptr: RawPtr
  vram_size: UInt64
  max_xres: UInt16
  max_yres: UInt16
  index: UInt16
  id: UInt16
  xres: UInt16
  yres: UInt16
  bpp: UInt16
  enable: UInt16
  bank: UInt16
  virt_width: UInt16
  virt_height: UInt16
  x_offset: UInt16
  y_offset: UInt16
  # Legacy VGA register state (0x3C0..0x3DF)
  vga_misc_out: UInt8
  vga_attr_idx: UInt8
  vga_attr_flipflop: Bool
  vga_seq_idx: UInt8
  vga_gc_idx: UInt8
  vga_crtc_idx: UInt8
  vga_dac_mask: UInt8
  vga_dac_widx: UInt8
  vga_dac_ridx: UInt8
  vga_retrace_tick: UInt32
  vga_regs_seq: Array[UInt8]
  vga_regs_gc: Array[UInt8]
  vga_regs_crtc: Array[UInt8]
  vga_regs_attr: Array[UInt8]
  edid: Array[UInt8]
  # Dirty tracking state for sync_to_hfb0!
  last_pub_w: UInt32
  last_pub_h: UInt32
  last_pub_bpp: UInt16
  last_pub_off: UInt64
  force_dirty: Bool
  scratch_bgra: Array[UInt8]
end

impl BochsVbeDisplay
  pub def create(
    vram_ptr: RawPtr,
    vram_size: UInt64,
    max_w: UInt32 = 1920_u32,
    max_h: UInt32 = 1080_u32
  ) -> BochsVbeDisplay
    mw = if max_w < 640_u32 then 640_u16 elsif max_w > 3840_u32 then 3840_u16 else max_w.to_u16 end
    mh = if max_h < 480_u32 then 480_u16 elsif max_h > 2160_u32 then 2160_u16 else max_h.to_u16 end

    seq = Array[UInt8].new; seq.resize!(8_u64)
    gc = Array[UInt8].new; gc.resize!(16_u64)
    crtc = Array[UInt8].new; crtc.resize!(32_u64)
    attr = Array[UInt8].new; attr.resize!(32_u64)

    BochsVbeDisplay.new(
      vram_ptr: vram_ptr,
      vram_size: vram_size,
      max_xres: mw,
      max_yres: mh,
      index: 0_u16,
      id: VBE_DISPI_ID5,
      xres: 1024_u16,
      yres: 768_u16,
      bpp: 32_u16,
      enable: 0_u16,
      bank: 0_u16,
      virt_width: 1024_u16,
      virt_height: 768_u16,
      x_offset: 0_u16,
      y_offset: 0_u16,
      vga_misc_out: 0x01_u8,
      vga_attr_idx: 0x20_u8,
      vga_attr_flipflop: false,
      vga_seq_idx: 0_u8,
      vga_gc_idx: 0_u8,
      vga_crtc_idx: 0_u8,
      vga_dac_mask: 0xFF_u8,
      vga_dac_widx: 0_u8,
      vga_dac_ridx: 0_u8,
      vga_retrace_tick: 0_u32,
      vga_regs_seq: seq,
      vga_regs_gc: gc,
      vga_regs_crtc: crtc,
      vga_regs_attr: attr,
      edid: build_edid_128(mw.to_u32, mh.to_u32),
      last_pub_w: 0_u32,
      last_pub_h: 0_u32,
      last_pub_bpp: 0_u16,
      last_pub_off: 0_u64,
      force_dirty: true,
      scratch_bgra: Array[UInt8].new
    )
  end

  pub def set_vram!(vram_ptr: RawPtr, vram_size: UInt64)
    @vram_ptr = vram_ptr
    @vram_size = vram_size
    @force_dirty = true
  end

  pub def set_preferred_size!(width: UInt32, height: UInt32)
    mw = if width < 640_u32 then 640_u16 elsif width > 3840_u32 then 3840_u16 else width.to_u16 end
    mh = if height < 480_u32 then 480_u16 elsif height > 2160_u32 then 2160_u16 else height.to_u16 end
    @max_xres = mw
    @max_yres = mh
    @edid = build_edid_128(mw.to_u32, mh.to_u32)
  end

  pub def enabled? -> Bool
    (@enable & VBE_DISPI_ENABLED) != 0_u16 && @xres >= 64_u16 && @yres >= 64_u16
  end

  pub def active_width -> UInt32 = @xres.to_u32
  pub def active_height -> UInt32 = @yres.to_u32
  pub def active_bpp -> UInt16 = @bpp

  pub def video_memory_64k -> UInt16
    blocks = @vram_size / 65536_u64
    if blocks > 65535_u64 then 65535_u16 else blocks.to_u16 end
  end

  def read_dispi_reg(idx: UInt16) -> UInt16
    getcaps = (@enable & VBE_DISPI_GETCAPS) != 0_u16
    if idx == VBE_DISPI_INDEX_ID
      @id
    elsif idx == VBE_DISPI_INDEX_XRES
      if getcaps then @max_xres else @xres end
    elsif idx == VBE_DISPI_INDEX_YRES
      if getcaps then @max_yres else @yres end
    elsif idx == VBE_DISPI_INDEX_BPP
      if getcaps then 32_u16 else @bpp end
    elsif idx == VBE_DISPI_INDEX_ENABLE
      @enable
    elsif idx == VBE_DISPI_INDEX_BANK
      @bank
    elsif idx == VBE_DISPI_INDEX_VIRT_WIDTH
      @virt_width
    elsif idx == VBE_DISPI_INDEX_VIRT_HEIGHT
      @virt_height
    elsif idx == VBE_DISPI_INDEX_X_OFFSET
      @x_offset
    elsif idx == VBE_DISPI_INDEX_Y_OFFSET
      @y_offset
    elsif idx == VBE_DISPI_INDEX_VIDEO_MEMORY_64K
      video_memory_64k
    else
      0_u16
    end
  end

  def write_dispi_reg!(idx: UInt16, val: UInt16)
    if idx == VBE_DISPI_INDEX_ID
      if val >= VBE_DISPI_ID0 && val <= VBE_DISPI_ID5
        @id = val
      end
    elsif idx == VBE_DISPI_INDEX_XRES
      if val >= 64_u16 && val <= 7680_u16
        @xres = val
        @virt_width = val
        @force_dirty = true
      end
    elsif idx == VBE_DISPI_INDEX_YRES
      if val >= 64_u16 && val <= 4320_u16
        @yres = val
        @virt_height = val
        @force_dirty = true
      end
    elsif idx == VBE_DISPI_INDEX_BPP
      if val == 8_u16 || val == 15_u16 || val == 16_u16 || val == 24_u16 || val == 32_u16
        @bpp = val
        @force_dirty = true
      end
    elsif idx == VBE_DISPI_INDEX_ENABLE
      was_enabled = (@enable & VBE_DISPI_ENABLED) != 0_u16
      @enable = val
      now_enabled = (@enable & VBE_DISPI_ENABLED) != 0_u16
      if now_enabled
        if @virt_width < @xres
          @virt_width = @xres
        end
        if @virt_height < @yres
          @virt_height = @yres
        end
        # Clear VRAM on enable unless VBE_DISPI_NOCLEARMEM is set
        if !was_enabled && (@enable & VBE_DISPI_NOCLEARMEM) == 0_u16 && !Ffi.null?(@vram_ptr)
          bypp = bochs_vbe_bytes_per_pixel(@bpp.to_u64)
          clear_bytes = @xres.to_u64 * @yres.to_u64 * bypp
          if clear_bytes > 0_u64 && clear_bytes <= @vram_size
            kvm_abi.mem_zero(@vram_ptr, 0_u64, clear_bytes)
          end
        end
        @force_dirty = true
      end
    elsif idx == VBE_DISPI_INDEX_BANK
      @bank = val
    elsif idx == VBE_DISPI_INDEX_VIRT_WIDTH
      if val >= @xres && val <= 7680_u16
        @virt_width = val
        @force_dirty = true
      end
    elsif idx == VBE_DISPI_INDEX_VIRT_HEIGHT
      if val >= @yres && val <= 4320_u16
        @virt_height = val
        @force_dirty = true
      end
    elsif idx == VBE_DISPI_INDEX_X_OFFSET
      @x_offset = val
      @force_dirty = true
    elsif idx == VBE_DISPI_INDEX_Y_OFFSET
      @y_offset = val
      @force_dirty = true
    end
  end

  def vga_read_reg!(reg_off: UInt16) -> UInt8
    # reg_off is 0x00..0x1F corresponding to PIO 0x3C0..0x3DF
    if reg_off == 0x00_u16
      @vga_attr_idx
    elsif reg_off == 0x01_u16
      ai = (@vga_attr_idx & 0x1F_u8).to_u64
      if ai < @vga_regs_attr.size then @vga_regs_attr[ai] else 0_u8 end
    elsif reg_off == 0x04_u16
      @vga_seq_idx
    elsif reg_off == 0x05_u16
      si = (@vga_seq_idx & 0x07_u8).to_u64
      if si < @vga_regs_seq.size then @vga_regs_seq[si] else 0_u8 end
    elsif reg_off == 0x06_u16
      @vga_dac_mask
    elsif reg_off == 0x0C_u16
      @vga_misc_out
    elsif reg_off == 0x0E_u16
      @vga_gc_idx
    elsif reg_off == 0x0F_u16
      gi = (@vga_gc_idx & 0x0F_u8).to_u64
      if gi < @vga_regs_gc.size then @vga_regs_gc[gi] else 0_u8 end
    elsif reg_off == 0x14_u16
      @vga_crtc_idx
    elsif reg_off == 0x15_u16
      ci = (@vga_crtc_idx & 0x1F_u8).to_u64
      if ci < @vga_regs_crtc.size then @vga_regs_crtc[ci] else 0_u8 end
    elsif reg_off == 0x1A_u16
      # Input Status 1 (0x3DA): resets attribute flip-flop and toggles retrace bit
      @vga_attr_flipflop = false
      @vga_retrace_tick += 1_u32
      if (@vga_retrace_tick & 1_u32) == 0_u32 then 0x09_u8 else 0x01_u8 end
    else
      0_u8
    end
  end

  def vga_write_reg!(reg_off: UInt16, val: UInt8)
    if reg_off == 0x00_u16
      if !@vga_attr_flipflop
        @vga_attr_idx = val
        @vga_attr_flipflop = true
      else
        ai = (@vga_attr_idx & 0x1F_u8).to_u64
        if ai < @vga_regs_attr.size
          @vga_regs_attr[ai] = val
        end
        @vga_attr_flipflop = false
      end
    elsif reg_off == 0x02_u16
      @vga_misc_out = val
    elsif reg_off == 0x04_u16
      @vga_seq_idx = val
    elsif reg_off == 0x05_u16
      si = (@vga_seq_idx & 0x07_u8).to_u64
      if si < @vga_regs_seq.size
        @vga_regs_seq[si] = val
      end
    elsif reg_off == 0x06_u16
      @vga_dac_mask = val
    elsif reg_off == 0x07_u16
      @vga_dac_ridx = val
    elsif reg_off == 0x08_u16
      @vga_dac_widx = val
    elsif reg_off == 0x0E_u16
      @vga_gc_idx = val
    elsif reg_off == 0x0F_u16
      gi = (@vga_gc_idx & 0x0F_u8).to_u64
      if gi < @vga_regs_gc.size
        @vga_regs_gc[gi] = val
      end
    elsif reg_off == 0x14_u16
      @vga_crtc_idx = val
    elsif reg_off == 0x15_u16
      ci = (@vga_crtc_idx & 0x1F_u8).to_u64
      if ci < @vga_regs_crtc.size
        @vga_regs_crtc[ci] = val
      end
    end
  end

  # Handles PIO reads for Bochs-VBE (0x01CE/0x01CF) and VGA legacy (0x03C0..0x03DF).
  pub def pio_read!(port: UInt16, size: UInt8) -> UInt32
    _ = size
    if port == VBE_DISPI_IOPORT_INDEX
      @index.to_u32
    elsif port == VBE_DISPI_IOPORT_DATA
      read_dispi_reg(@index).to_u32
    elsif port >= VGA_IOPORT_BASE && port <= VGA_IOPORT_END
      vga_read_reg!(port - VGA_IOPORT_BASE).to_u32
    else
      0xFFFFFFFF_u32
    end
  end

  # Handles PIO writes for Bochs-VBE (0x01CE/0x01CF) and VGA legacy (0x03C0..0x03DF).
  pub def pio_write!(port: UInt16, size: UInt8, val: UInt32)
    _ = size
    if port == VBE_DISPI_IOPORT_INDEX
      @index = (val & 0xFFFF_u32).to_u16
    elsif port == VBE_DISPI_IOPORT_DATA
      write_dispi_reg!(@index, (val & 0xFFFF_u32).to_u16)
    elsif port >= VGA_IOPORT_BASE && port <= VGA_IOPORT_END
      vga_write_reg!(port - VGA_IOPORT_BASE, (val & 0xFF_u32).to_u8)
    end
  end

  # Handles VirtIO-VGA / Bochs-display PCI BAR2 MMIO reads:
  #   0x000..0x3FF: EDID 1.3
  #   0x400..0x41F: VGA registers (0x3C0..0x3DF)
  #   0x500..0x51F: Bochs-VBE dispi registers (reg = (offset - 0x500) / 2)
  #   0x600..0x607: QEXT (size=8, LE=0x1E1E1E1E)
  pub def mmio_read!(offset: UInt64, len: UInt32) -> UInt64
    if offset < BOCHS_MMIO_EDID_END
      n = if len > 8_u32 then 8_u64 else len.to_u64 end
      acc = 0_u64
      i = 0_u64
      while i < n
        off = offset + i
        if off < @edid.size
          acc = acc | (@edid[off].to_u64 << (i * 8_u64))
        end
        i += 1_u64
      end
      return acc
    elsif offset >= BOCHS_MMIO_VGA_OFF && offset < BOCHS_MMIO_VGA_END
      reg_off = (offset - BOCHS_MMIO_VGA_OFF).to_u16
      return vga_read_reg!(reg_off).to_u64
    elsif offset >= BOCHS_MMIO_DISPI_OFF && offset < BOCHS_MMIO_DISPI_END
      reg_idx = ((offset - BOCHS_MMIO_DISPI_OFF) / 2_u64).to_u16
      return read_dispi_reg(reg_idx).to_u64
    elsif offset >= BOCHS_MMIO_QEXT_OFF && offset < BOCHS_MMIO_QEXT_END
      qoff = offset - BOCHS_MMIO_QEXT_OFF
      if qoff == 0_u64
        return 8_u64 # QEXT register block size = 8 bytes
      elsif qoff == 4_u64
        return 0x1E1E1E1E_u64 # Little-endian framebuffer
      end
    end
    0_u64
  end

  # Handles VirtIO-VGA / Bochs-display PCI BAR2 MMIO writes.
  pub def mmio_write!(offset: UInt64, len: UInt32, val: UInt64)
    _ = len
    if offset >= BOCHS_MMIO_VGA_OFF && offset < BOCHS_MMIO_VGA_END
      reg_off = (offset - BOCHS_MMIO_VGA_OFF).to_u16
      vga_write_reg!(reg_off, (val & 0xFF_u64).to_u8)
    elsif offset >= BOCHS_MMIO_DISPI_OFF && offset < BOCHS_MMIO_DISPI_END
      reg_idx = ((offset - BOCHS_MMIO_DISPI_OFF) / 2_u64).to_u16
      write_dispi_reg!(reg_idx, (val & 0xFFFF_u64).to_u16)
    end
  end

  # Fast lock-free 32bpp sync preparation (call under VM lock, execute unlocked, then commit under lock).
  pub def prepare_sync_plan(hfb: Hfb0Shm) -> BochsSyncPlan
    return BochsSyncPlan.empty if !enabled? || Ffi.null?(@vram_ptr) || !hfb.open? || @bpp != 32_u16
    w = @xres.to_u32
    h = @yres.to_u32
    bypp = 4_u64
    return BochsSyncPlan.empty if !bochs_vbe_mode_fits?(w.to_u64, h.to_u64, 32_u64, @vram_size)
    row_bytes = w.to_u64 * 4_u64
    return BochsSyncPlan.empty if !hfb0_frame_fits?(w.to_u64, h.to_u64, row_bytes, hfb.raw_slot_size)

    vw = if @virt_width > @xres then @virt_width.to_u64 else @xres.to_u64 end
    src_stride = vw * bypp
    start_off = (@y_offset.to_u64 * vw + @x_offset.to_u64) * bypp
    return BochsSyncPlan.empty if start_off >= @vram_size
    needed_vram = (h.to_u64 - 1_u64) * src_stride + row_bytes
    return BochsSyncPlan.empty if needed_vram > @vram_size - start_off

    mode_changed = @force_dirty ||
      w != @last_pub_w ||
      h != @last_pub_h ||
      @bpp != @last_pub_bpp ||
      start_off != @last_pub_off ||
      hfb.current_frame_seq == 0_u64

    next_idx = hfb.inactive_slot_index
    BochsSyncPlan.new(
      active: true,
      mode_changed: mode_changed,
      src_base: kvm_abi.ptr_offset(@vram_ptr, start_off),
      prev_buf: hfb.active_buf_ptr,
      hfb_base: hfb.raw_base_ptr,
      dst_off: hfb.slot_offset(next_idx),
      next_idx: next_idx,
      width: w,
      height: h,
      src_stride: src_stride,
      row_bytes: row_bytes,
      start_off: start_off,
      bpp: @bpp
    )
  end

  pub def commit_sync_plan!(plan: BochsSyncPlan, mut hfb: Hfb0Shm) -> UInt64
    seq = hfb.commit_prepared_frame!(plan.next_idx, plan.width, plan.height, HFB0_FMT_BGRA)
    if seq > 0_u64
      @last_pub_w = plan.width
      @last_pub_h = plan.height
      @last_pub_bpp = plan.bpp
      @last_pub_off = plan.start_off
      @force_dirty = false
    end
    seq
  end

  # Detects dirty linear VRAM and publishes directly into Hfb0Shm (BGRA/BGRX native).
  # Returns the new HFB0 frame_seq if published, or 0 if unchanged / disabled.
  pub def sync_to_hfb0!(mut hfb: Hfb0Shm) -> UInt64
    return 0_u64 if !enabled? || Ffi.null?(@vram_ptr) || !hfb.open?

    w = @xres.to_u32
    h = @yres.to_u32
    bypp = bochs_vbe_bytes_per_pixel(@bpp.to_u64)
    return 0_u64 if bypp == 0_u64 || !bochs_vbe_mode_fits?(w.to_u64, h.to_u64, @bpp.to_u64, @vram_size)

    vw = if @virt_width > @xres then @virt_width.to_u64 else @xres.to_u64 end
    src_stride = vw * bypp
    start_off = (@y_offset.to_u64 * vw + @x_offset.to_u64) * bypp
    # Ensure entire active window lies within mapped VRAM
    return 0_u64 if start_off >= @vram_size
    needed_vram = (h.to_u64 - 1_u64) * src_stride + w.to_u64 * bypp
    return 0_u64 if needed_vram > @vram_size - start_off

    mode_changed = @force_dirty ||
      w != @last_pub_w ||
      h != @last_pub_h ||
      @bpp != @last_pub_bpp ||
      start_off != @last_pub_off ||
      hfb.current_frame_seq == 0_u64

    src_base = kvm_abi.ptr_offset(@vram_ptr, start_off)
    row_bytes_32 = w.to_u64 * 4_u64

    if @bpp == 32_u16
      # Fast path: 32bpp Bochs-VBE / UEFI GOP / BasicDisplay.sys is native BGRX8888 (zero swizzle!)
      dirty = mode_changed
      if !dirty
        prev_buf = hfb.active_buf_ptr
        if Ffi.null?(prev_buf)
          dirty = true
        elsif src_stride == row_bytes_32
          dirty = raw_memcmp(src_base, prev_buf, row_bytes_32 * h.to_u64) != 0_i32
        else
          r = 0_u64
          while r < h.to_u64
            sp = kvm_abi.ptr_offset(src_base, r * src_stride)
            dp = kvm_abi.ptr_offset(prev_buf, r * row_bytes_32)
            if raw_memcmp(sp, dp, row_bytes_32) != 0_i32
              dirty = true
              break
            end
            r += 1_u64
          end
        end
      end

      return 0_u64 if !dirty

      seq = hfb.publish_frame!(src_base, w, h, src_stride.to_u32, HFB0_FMT_BGRA)
      if seq > 0_u64
        @last_pub_w = w
        @last_pub_h = h
        @last_pub_bpp = @bpp
        @last_pub_off = start_off
        @force_dirty = false
      end
      return seq
    end

    # Fallback conversion path for 24bpp (BGR888) and 16bpp (RGB565) early boot modes
    total_32 = row_bytes_32 * h.to_u64
    if @scratch_bgra.size != total_32
      @scratch_bgra.resize!(total_32)
    end

    if @bpp == 24_u16
      ry = 0_u64
      while ry < h.to_u64
        rx = 0_u64
        srow = ry * src_stride
        drow = ry * row_bytes_32
        while rx < w.to_u64
          soff = srow + rx * 3_u64
          doff = drow + rx * 4_u64
          @scratch_bgra[doff] = kvm_abi.mem_read_u8(src_base, soff)
          @scratch_bgra[doff + 1_u64] = kvm_abi.mem_read_u8(src_base, soff + 1_u64)
          @scratch_bgra[doff + 2_u64] = kvm_abi.mem_read_u8(src_base, soff + 2_u64)
          @scratch_bgra[doff + 3_u64] = 0xFF_u8
          rx += 1_u64
        end
        ry += 1_u64
      end
    elsif @bpp == 16_u16
      ry = 0_u64
      while ry < h.to_u64
        rx = 0_u64
        srow = ry * src_stride
        drow = ry * row_bytes_32
        while rx < w.to_u64
          p16 = kvm_abi.mem_read_u16(src_base, srow + rx * 2_u64)
          r5 = ((p16 >> 11_u16) & 0x1F_u16).to_u8
          g6 = ((p16 >> 5_u16) & 0x3F_u16).to_u8
          b5 = (p16 & 0x1F_u16).to_u8
          doff = drow + rx * 4_u64
          @scratch_bgra[doff] = (b5 << 3_u8) | (b5 >> 2_u8)
          @scratch_bgra[doff + 1_u64] = (g6 << 2_u8) | (g6 >> 4_u8)
          @scratch_bgra[doff + 2_u64] = (r5 << 3_u8) | (r5 >> 2_u8)
          @scratch_bgra[doff + 3_u64] = 0xFF_u8
          rx += 1_u64
        end
        ry += 1_u64
      end
    else
      return 0_u64
    end

    dirty = mode_changed
    if !dirty
      prev_buf = hfb.active_buf_ptr
      if Ffi.null?(prev_buf)
        dirty = true
      else
        dirty = raw_memcmp(@scratch_bgra.as_ptr, prev_buf, total_32) != 0_i32
      end
    end
    return 0_u64 if !dirty

    seq = hfb.publish_frame!(@scratch_bgra.as_ptr, w, h, row_bytes_32.to_u32, HFB0_FMT_BGRA)
    if seq > 0_u64
      @last_pub_w = w
      @last_pub_h = h
      @last_pub_bpp = @bpp
      @last_pub_off = start_off
      @force_dirty = false
    end
    seq
  end
end
