# Hyperion — Pure-Demantoid Intel ICH9 HD Audio (8086:293E) & HAU0 SHM Ring
#
# 100% pure Demantoid. ZERO QEMU, zero custom C files.
# Implements:
#   1. Hau0Shm       — Dual lock-free SPSC MAP_SHARED audio ring buffer
#                      (266,240 B = 0x41000: 4 KiB header + 128 KiB playback ring
#                      + 128 KiB capture ring, mode 0660) with Release/Acquire
#                      ordering for generic external audio consumers.
#   2. HdaController — Intel ICH9 High Definition Audio Controller (PCI 8086:293E,
#                      Class 0x040300, BAR0 16 KiB MMIO) with CORB/RIRB + Immediate
#                      Command interface, 24 MHz WALCLK, DMA Position Buffer,
#                      SD0 Input (0x80) & SD1 Output (0xA0) BDL scatter-gather DMA,
#                      and built-in Hyperion HDA Duplex Codec (DAC Line-Out + ADC Mic-In)
#                      compatible with Linux `snd_hda_intel`/PipeWire and Windows `hdaudio.sys`.
#   3. Verified kernels (`dm verify`) for HAU0 ring layout, HDA stream/BDL offsets,
#      and PCM format decoding.

module HyperionHda

import kvm_abi
import memory
import std.io.fs as fs
import std.io.path as path
import std.os.time
import std.sync.atomic as atomic

# ============================================================================
# HAU0 Shared-Memory Binary Layout Constants (266,240 B = 0x41000)
# ============================================================================

pub const HAU0_MAGIC: UInt32 = 0x4841_5530_u32 # "HAU0"
pub const HAU0_VERSION: UInt32 = 1_u32
pub const HAU0_HEADER_SIZE: UInt64 = 0x1000_u64
pub const HAU0_RING_SIZE: UInt64 = 0x20000_u64 # 128 KiB (power of 2)
pub const HAU0_PB_RING_OFFSET: UInt64 = 0x1000_u64
pub const HAU0_CAP_RING_OFFSET: UInt64 = 0x21000_u64
pub const HAU0_TOTAL_BYTES: UInt64 = 0x41000_u64 # 266,240 bytes

# HAU0 PCM Format IDs & Flags
pub const HAU0_FMT_PCM_S16LE: UInt32 = 1_u32
pub const HAU0_FLAG_PLAYBACK_ACTIVE: UInt32 = 1_u32
pub const HAU0_FLAG_CAPTURE_ACTIVE: UInt32 = 2_u32
pub const HAU0_FLAG_SHUTDOWN: UInt32 = 4_u32

# Exact byte offsets inside the 4096-byte HAU0 header (little-endian)
pub const HAU0_OFF_MAGIC: UInt64 = 0x00_u64
pub const HAU0_OFF_VERSION: UInt64 = 0x04_u64
pub const HAU0_OFF_FLAGS: UInt64 = 0x08_u64

# Playback metadata & cache-line separated atomics
pub const HAU0_OFF_PB_SAMPLE_RATE: UInt64 = 0x10_u64
pub const HAU0_OFF_PB_CHANNELS: UInt64 = 0x14_u64
pub const HAU0_OFF_PB_FORMAT: UInt64 = 0x18_u64
pub const HAU0_OFF_PB_PERIOD_FRAMES: UInt64 = 0x1C_u64
pub const HAU0_OFF_PB_RING_OFFSET: UInt64 = 0x20_u64
pub const HAU0_OFF_PB_RING_SIZE: UInt64 = 0x28_u64
pub const HAU0_OFF_PB_FORMAT_GEN: UInt64 = 0x30_u64
pub const HAU0_OFF_PB_MUTED: UInt64 = 0x34_u64
pub const HAU0_OFF_PB_WRITE_POS: UInt64 = 0x40_u64
pub const HAU0_OFF_PB_READ_POS: UInt64 = 0x80_u64

# Capture metadata & cache-line separated atomics
pub const HAU0_OFF_CAP_SAMPLE_RATE: UInt64 = 0xC0_u64
pub const HAU0_OFF_CAP_CHANNELS: UInt64 = 0xC4_u64
pub const HAU0_OFF_CAP_FORMAT: UInt64 = 0xC8_u64
pub const HAU0_OFF_CAP_PERIOD_FRAMES: UInt64 = 0xCC_u64
pub const HAU0_OFF_CAP_RING_OFFSET: UInt64 = 0xD0_u64
pub const HAU0_OFF_CAP_RING_SIZE: UInt64 = 0xD8_u64
pub const HAU0_OFF_CAP_FORMAT_GEN: UInt64 = 0xE0_u64
pub const HAU0_OFF_CAP_WRITE_POS: UInt64 = 0x100_u64
pub const HAU0_OFF_CAP_READ_POS: UInt64 = 0x140_u64

# ============================================================================
# Intel ICH9 HD Audio Controller Register Constants (BAR0 = 16 KiB)
# ============================================================================

pub const HDA_PCI_VENDOR_ID: UInt16 = 0x8086_u16
pub const HDA_PCI_DEVICE_ID: UInt16 = 0x293E_u16
pub const HDA_MMIO_SIZE: UInt64 = 0x4000_u64

# Global HDA Registers
pub const HDA_REG_GCAP: UInt64 = 0x00_u64
pub const HDA_REG_VMIN: UInt64 = 0x02_u64
pub const HDA_REG_VMAJ: UInt64 = 0x03_u64
pub const HDA_REG_OUTPAY: UInt64 = 0x04_u64
pub const HDA_REG_INPAY: UInt64 = 0x06_u64
pub const HDA_REG_GCTL: UInt64 = 0x08_u64
pub const HDA_REG_WAKEEN: UInt64 = 0x0C_u64
pub const HDA_REG_STATESTS: UInt64 = 0x0E_u64
pub const HDA_REG_GSTS: UInt64 = 0x10_u64
pub const HDA_REG_OUTSTRMPAY: UInt64 = 0x18_u64
pub const HDA_REG_INSTRMPAY: UInt64 = 0x1A_u64
pub const HDA_REG_INTCTL: UInt64 = 0x20_u64
pub const HDA_REG_INTSTS: UInt64 = 0x24_u64
pub const HDA_REG_WALCLK: UInt64 = 0x30_u64
pub const HDA_REG_SSYNC: UInt64 = 0x34_u64
pub const HDA_REG_CORBLBASE: UInt64 = 0x40_u64
pub const HDA_REG_CORBUBASE: UInt64 = 0x44_u64
pub const HDA_REG_CORBWP: UInt64 = 0x48_u64
pub const HDA_REG_CORBRP: UInt64 = 0x4A_u64
pub const HDA_REG_CORBCTL: UInt64 = 0x4C_u64
pub const HDA_REG_CORBSTS: UInt64 = 0x4D_u64
pub const HDA_REG_CORBSIZE: UInt64 = 0x4E_u64
pub const HDA_REG_RIRBLBASE: UInt64 = 0x50_u64
pub const HDA_REG_RIRBUBASE: UInt64 = 0x54_u64
pub const HDA_REG_RIRBWP: UInt64 = 0x58_u64
pub const HDA_REG_RINTCNT: UInt64 = 0x5A_u64
pub const HDA_REG_RIRBCTL: UInt64 = 0x5C_u64
pub const HDA_REG_RIRBSTS: UInt64 = 0x5D_u64
pub const HDA_REG_RIRBSIZE: UInt64 = 0x5E_u64
pub const HDA_REG_ICW: UInt64 = 0x60_u64
pub const HDA_REG_IRR: UInt64 = 0x64_u64
pub const HDA_REG_ICS: UInt64 = 0x68_u64
pub const HDA_REG_DPLBASE: UInt64 = 0x70_u64
pub const HDA_REG_DPUBASE: UInt64 = 0x74_u64

# Stream Descriptor Windows: SD0 = Input (0x80..0x9F), SD1 = Output (0xA0..0xBF)
pub const HDA_SD0_BASE: UInt64 = 0x80_u64
pub const HDA_SD1_BASE: UInt64 = 0xA0_u64
pub const HDA_SD_STRIDE: UInt64 = 0x20_u64
pub const HDA_WALCLK_ALIAS: UInt64 = 0x2030_u64
pub const HDA_SD0_LPIB_ALIAS: UInt64 = 0x2084_u64
pub const HDA_SD1_LPIB_ALIAS: UInt64 = 0x20A4_u64

# Stream Descriptor Relative Offsets
pub const SD_REG_CTL: UInt64 = 0x00_u64   # 24-bit CTL (bytes 0..2)
pub const SD_REG_STS: UInt64 = 0x03_u64   # 8-bit STS (byte 3)
pub const SD_REG_LPIB: UInt64 = 0x04_u64
pub const SD_REG_CBL: UInt64 = 0x08_u64
pub const SD_REG_LVI: UInt64 = 0x0C_u64
pub const SD_REG_FIFOS: UInt64 = 0x10_u64
pub const SD_REG_FMT: UInt64 = 0x12_u64
pub const SD_REG_BDPL: UInt64 = 0x18_u64
pub const SD_REG_BDPU: UInt64 = 0x1C_u64

# Key Hardware Capability & Bit Values
pub const HDA_GCAP_VAL: UInt16 = 0x1101_u16   # OSS=1, ISS=1, BSS=0, NSDO=0, 64OK=1
pub const HDA_OUTPAY_VAL: UInt16 = 0x003C_u16
pub const HDA_INPAY_VAL: UInt16 = 0x001D_u16
pub const HDA_CORB_RIRB_SIZE_256: UInt8 = 0x42_u8

pub const HDA_GCTL_CRST: UInt32 = 0x0000_0001_u32
pub const HDA_INTCTL_GIE: UInt32 = 0x8000_0000_u32
pub const HDA_INTCTL_CIE: UInt32 = 0x4000_0000_u32

pub const SD_CTL_SRST: UInt32 = 0x0000_0001_u32
pub const SD_CTL_RUN: UInt32 = 0x0000_0002_u32
pub const SD_CTL_IOCE: UInt32 = 0x0000_0004_u32
pub const SD_CTL_FEIE: UInt32 = 0x0000_0008_u32
pub const SD_CTL_DEIE: UInt32 = 0x0000_0010_u32

pub const SD_STS_BCIS: UInt8 = 0x04_u8
pub const SD_STS_FIFOE: UInt8 = 0x08_u8
pub const SD_STS_DESE: UInt8 = 0x10_u8
pub const SD_STS_FIFORDY: UInt8 = 0x20_u8

# Hyperion HDA Duplex Codec Identity (Address 0)
pub const HDA_CODEC_VENDOR_ID: UInt32 = 0x4859_0403_u32
pub const HDA_CODEC_REV_ID: UInt32 = 0x0010_0100_u32

# ============================================================================
# Formally Verified HAU0 Ring & HDA Stream / BDL Bounds Kernels (`dm verify`)
# ============================================================================

pub verified total def hau0_ring_index(pos: UInt64) -> res: UInt64
  ensures res < 131072 && res == pos % 131072

  pos % 131072_u64
end

pub verified total def hau0_ring_first_chunk(ring_idx: UInt64, want: UInt64) -> res: UInt64
  requires ring_idx < 131072 && want > 0 && want <= 131072
  ensures  res > 0 && res <= want && ring_idx + res <= 131072

  avail = 131072_u64 - ring_idx
  if want < avail
    want
  else
    avail
  end
end

pub verified total def hau0_layout_valid?(pb_off: UInt64, cap_off: UInt64, ring_sz: UInt64, total: UInt64) -> res: Bool
  requires ring_sz == 131072
  ensures  res == (pb_off == 4096 && cap_off == 135168 && total == 266240)

  pb_off == 4096_u64 && cap_off == 135168_u64 && total == 266240_u64
end

pub verified total def hda_is_stream_reg?(offset: UInt64) -> res: Bool
  ensures res == (offset >= 128 && offset < 192)

  offset >= 128_u64 && offset < 192_u64
end

pub verified total def hda_stream_index(offset: UInt64) -> res: UInt64
  requires offset >= 128 && offset < 192
  ensures  res < 2 && res == (offset - 128) / 32

  (offset - 128_u64) / 32_u64
end

pub verified total def hda_stream_reg_offset(offset: UInt64) -> res: UInt64
  requires offset >= 128 && offset < 192
  ensures  res < 32 && res == (offset - 128) % 32

  (offset - 128_u64) % 32_u64
end

pub verified total def hda_bdl_entry_offset(idx: UInt64) -> res: UInt64
  requires idx < 256
  ensures  res + 16 <= 4096 && (res % 16) == 0 && res == idx * 16

  idx * 16_u64
end

pub verified total def hda_corb_entry_offset(idx: UInt64) -> res: UInt64
  requires idx < 256
  ensures  res + 4 <= 1024 && (res % 4) == 0 && res == idx * 4

  idx * 4_u64
end

pub verified total def hda_rirb_entry_offset(idx: UInt64) -> res: UInt64
  requires idx < 256
  ensures  res + 8 <= 2048 && (res % 8) == 0 && res == idx * 8

  idx * 8_u64
end

pub verified total def hda_fmt_sample_rate(is_44100: Bool, mult: UInt64, div: UInt64) -> res: UInt64
  requires mult <= 3 && div <= 7
  ensures  res >= 5512 && res <= 192000

  num = if is_44100 then 44100_u64 * (mult + 1_u64) else 48000_u64 * (mult + 1_u64) end
  if div == 0_u64
    num
  elsif div == 1_u64
    num / 2_u64
  elsif div == 2_u64
    num / 3_u64
  elsif div == 3_u64
    num / 4_u64
  elsif div == 4_u64
    num / 5_u64
  elsif div == 5_u64
    num / 6_u64
  elsif div == 6_u64
    num / 7_u64
  else
    num / 8_u64
  end
end

pub verified total def hda_fmt_container_bytes(bits_code: UInt64) -> res: UInt64
  requires bits_code <= 7
  ensures  res >= 1 && res <= 4

  if bits_code == 0_u64
    1_u64
  else
    if bits_code == 1_u64
      2_u64
    else
      4_u64
    end
  end
end

pub verified total def hda_ns_to_walclk_ticks(elapsed_sec: UInt64, elapsed_rem_ns: UInt64) -> res: UInt64
  requires elapsed_sec <= 4_294_967_295 && elapsed_rem_ns < 1_000_000_000
  ensures  res == elapsed_sec * 24_000_000 + (elapsed_rem_ns * 24) / 1000

  elapsed_sec * 24_000_000_u64 + (elapsed_rem_ns * 24_u64) / 1000_u64
end

pub verified total def hda_elapsed_to_frames(elapsed_sec: UInt64, elapsed_rem_ns: UInt64, sr: UInt64) -> res: UInt64
  requires elapsed_sec <= 1_000_000 && elapsed_rem_ns < 1_000_000_000 && sr >= 5512 && sr <= 192000
  ensures  res <= 192_000_192_000

  elapsed_sec * sr + (elapsed_rem_ns * sr) / 1_000_000_000_u64
end

pub verified total def hda_align_down_frame(bytes: UInt64, frame_bytes: UInt64) -> res: UInt64
  requires frame_bytes == 1 || frame_bytes == 2 || frame_bytes == 4 || frame_bytes == 8 || frame_bytes == 16
  ensures  res <= bytes

  if frame_bytes == 1_u64
    bytes
  elsif frame_bytes == 2_u64
    (bytes / 2_u64) * 2_u64
  elsif frame_bytes == 4_u64
    (bytes / 4_u64) * 4_u64
  elsif frame_bytes == 8_u64
    (bytes / 8_u64) * 8_u64
  else
    (bytes / 16_u64) * 16_u64
  end
end

# ============================================================================
# 1. Hau0Shm — Dual Lock-Free SPSC MAP_SHARED Audio Ring (HAU0 v1)
# ============================================================================

pub struct Hau0Shm
  path: String
  fd: Int32
  base: RawPtr
  map_size: UInt64
  flags: UInt32
  pb_sample_rate: UInt32
  pb_channels: UInt32
  pb_format: UInt32
  pb_period_frames: UInt32
  pb_format_gen: UInt32
  pb_muted: UInt32
  pb_write_pos: UInt64
  cap_sample_rate: UInt32
  cap_channels: UInt32
  cap_format: UInt32
  cap_period_frames: UInt32
  cap_format_gen: UInt32
  cap_read_pos: UInt64
end

impl Drop for Hau0Shm
  def drop!
    close!
  end
end

impl Hau0Shm
  pub def empty -> Hau0Shm
    Hau0Shm.new(
      path: "".to_string,
      fd: -1_i32,
      base: Ffi.null,
      map_size: 0_u64,
      flags: 0_u32,
      pb_sample_rate: 48000_u32,
      pb_channels: 2_u32,
      pb_format: HAU0_FMT_PCM_S16LE,
      pb_period_frames: 480_u32,
      pb_format_gen: 1_u32,
      pb_muted: 0_u32,
      pb_write_pos: 0_u64,
      cap_sample_rate: 48000_u32,
      cap_channels: 2_u32,
      cap_format: HAU0_FMT_PCM_S16LE,
      cap_period_frames: 480_u32,
      cap_format_gen: 1_u32,
      cap_read_pos: 0_u64
    )
  end

  pub def create(shm_path: StrView) -> Result[Hau0Shm, String]
    return Err("Hau0Shm: empty shm path") if shm_path.empty?

    parent = path.dirname(shm_path)
    if !parent.empty? && parent != "." && parent != "/"
      _ = fs.mkdir_all(parent, 0x1E8_i32) # 0750
    end

    fd = kvm_abi.open_create_rw(shm_path, 0x1B0_i32) # 0660
    if fd < 0_i32
      return Err("Hau0Shm: open_create_rw('#{shm_path}') failed (err=#{fd})")
    end
    _ = fs.chmod(shm_path, 0x1B0_i32)

    trc = kvm_abi.ftruncate_fd(fd, HAU0_TOTAL_BYTES.to_int)
    if trc < 0_i32
      _ = kvm_abi.close_fd(fd)
      return Err("Hau0Shm: ftruncate('#{shm_path}', #{HAU0_TOTAL_BYTES}) failed (err=#{trc})")
    end

    base = kvm_abi.mmap_fd(fd, HAU0_TOTAL_BYTES, 0_u64, true, true)
    if kvm_abi.mmap_failed?(base)
      _ = kvm_abi.close_fd(fd)
      return Err("Hau0Shm: mmap MAP_SHARED('#{shm_path}', #{HAU0_TOTAL_BYTES}) failed")
    end

    # Zero full SHM region and populate canonical HAU0 v1 header
    kvm_abi.mem_zero(base, 0_u64, HAU0_TOTAL_BYTES)
    kvm_abi.mem_write_u32(base, HAU0_OFF_MAGIC, HAU0_MAGIC)
    kvm_abi.mem_write_u32(base, HAU0_OFF_VERSION, HAU0_VERSION)
    kvm_abi.mem_write_u32(base, HAU0_OFF_FLAGS, 0_u32)

    # Playback metadata (48 kHz, 2 ch, PCM_S16LE, 10 ms = 480 frames)
    kvm_abi.mem_write_u32(base, HAU0_OFF_PB_SAMPLE_RATE, 48000_u32)
    kvm_abi.mem_write_u32(base, HAU0_OFF_PB_CHANNELS, 2_u32)
    kvm_abi.mem_write_u32(base, HAU0_OFF_PB_FORMAT, HAU0_FMT_PCM_S16LE)
    kvm_abi.mem_write_u32(base, HAU0_OFF_PB_PERIOD_FRAMES, 480_u32)
    kvm_abi.mem_write_u64(base, HAU0_OFF_PB_RING_OFFSET, HAU0_PB_RING_OFFSET)
    kvm_abi.mem_write_u64(base, HAU0_OFF_PB_RING_SIZE, HAU0_RING_SIZE)
    kvm_abi.mem_write_u32(base, HAU0_OFF_PB_FORMAT_GEN, 1_u32)
    kvm_abi.mem_write_u32(base, HAU0_OFF_PB_MUTED, 0_u32)
    kvm_abi.mem_write_u64(base, HAU0_OFF_PB_WRITE_POS, 0_u64)
    kvm_abi.mem_write_u64(base, HAU0_OFF_PB_READ_POS, 0_u64)

    # Capture metadata (48 kHz, 2 ch, PCM_S16LE, 10 ms = 480 frames)
    kvm_abi.mem_write_u32(base, HAU0_OFF_CAP_SAMPLE_RATE, 48000_u32)
    kvm_abi.mem_write_u32(base, HAU0_OFF_CAP_CHANNELS, 2_u32)
    kvm_abi.mem_write_u32(base, HAU0_OFF_CAP_FORMAT, HAU0_FMT_PCM_S16LE)
    kvm_abi.mem_write_u32(base, HAU0_OFF_CAP_PERIOD_FRAMES, 480_u32)
    kvm_abi.mem_write_u64(base, HAU0_OFF_CAP_RING_OFFSET, HAU0_CAP_RING_OFFSET)
    kvm_abi.mem_write_u64(base, HAU0_OFF_CAP_RING_SIZE, HAU0_RING_SIZE)
    kvm_abi.mem_write_u32(base, HAU0_OFF_CAP_FORMAT_GEN, 1_u32)
    kvm_abi.mem_write_u64(base, HAU0_OFF_CAP_WRITE_POS, 0_u64)
    kvm_abi.mem_write_u64(base, HAU0_OFF_CAP_READ_POS, 0_u64)
    atomic.fence!(atomic.ORDER_RELEASE)

    Ok(Hau0Shm.new(
      path: shm_path.to_string,
      fd: fd,
      base: base,
      map_size: HAU0_TOTAL_BYTES,
      flags: 0_u32,
      pb_sample_rate: 48000_u32,
      pb_channels: 2_u32,
      pb_format: HAU0_FMT_PCM_S16LE,
      pb_period_frames: 480_u32,
      pb_format_gen: 1_u32,
      pb_muted: 0_u32,
      pb_write_pos: 0_u64,
      cap_sample_rate: 48000_u32,
      cap_channels: 2_u32,
      cap_format: HAU0_FMT_PCM_S16LE,
      cap_period_frames: 480_u32,
      cap_format_gen: 1_u32,
      cap_read_pos: 0_u64
    ))
  end

  pub def open? -> Bool
    @fd >= 0_i32 && !Ffi.null?(@base)
  end

  pub def shm_path -> StrView = @path

  pub def playback_active? -> Bool = (@flags & HAU0_FLAG_PLAYBACK_ACTIVE) != 0_u32
  pub def capture_active? -> Bool = (@flags & HAU0_FLAG_CAPTURE_ACTIVE) != 0_u32
  pub def playback_sample_rate -> UInt32 = @pb_sample_rate
  pub def playback_channels -> UInt32 = @pb_channels
  pub def capture_sample_rate -> UInt32 = @cap_sample_rate
  pub def capture_channels -> UInt32 = @cap_channels
  pub def playback_write_pos -> UInt64 = @pb_write_pos
  pub def capture_read_pos -> UInt64 = @cap_read_pos
  pub def raw_base -> RawPtr = @base

  pub def set_playback_format!(sample_rate: UInt32, channels: UInt32)
    sr = if sample_rate < 8000_u32 || sample_rate > 192000_u32 then 48000_u32 else sample_rate end
    ch = if channels < 1_u32 || channels > 2_u32 then 2_u32 else channels end
    pf = sr / 100_u32 # 10 ms period
    if sr != @pb_sample_rate || ch != @pb_channels
      @pb_sample_rate = sr
      @pb_channels = ch
      @pb_period_frames = pf
      @pb_format_gen += 1_u32
      if open?
        kvm_abi.mem_write_u32(@base, HAU0_OFF_PB_SAMPLE_RATE, @pb_sample_rate)
        kvm_abi.mem_write_u32(@base, HAU0_OFF_PB_CHANNELS, @pb_channels)
        kvm_abi.mem_write_u32(@base, HAU0_OFF_PB_FORMAT, @pb_format)
        kvm_abi.mem_write_u32(@base, HAU0_OFF_PB_PERIOD_FRAMES, @pb_period_frames)
        atomic.fence!(atomic.ORDER_RELEASE)
        kvm_abi.mem_write_u32(@base, HAU0_OFF_PB_FORMAT_GEN, @pb_format_gen)
        atomic.fence!(atomic.ORDER_RELEASE)
      end
    end
  end

  pub def set_capture_format!(sample_rate: UInt32, channels: UInt32)
    sr = if sample_rate < 8000_u32 || sample_rate > 192000_u32 then 48000_u32 else sample_rate end
    ch = if channels < 1_u32 || channels > 2_u32 then 2_u32 else channels end
    pf = sr / 100_u32
    if sr != @cap_sample_rate || ch != @cap_channels
      @cap_sample_rate = sr
      @cap_channels = ch
      @cap_period_frames = pf
      @cap_format_gen += 1_u32
      if open?
        kvm_abi.mem_write_u32(@base, HAU0_OFF_CAP_SAMPLE_RATE, @cap_sample_rate)
        kvm_abi.mem_write_u32(@base, HAU0_OFF_CAP_CHANNELS, @cap_channels)
        kvm_abi.mem_write_u32(@base, HAU0_OFF_CAP_FORMAT, @cap_format)
        kvm_abi.mem_write_u32(@base, HAU0_OFF_CAP_PERIOD_FRAMES, @cap_period_frames)
        atomic.fence!(atomic.ORDER_RELEASE)
        kvm_abi.mem_write_u32(@base, HAU0_OFF_CAP_FORMAT_GEN, @cap_format_gen)
        atomic.fence!(atomic.ORDER_RELEASE)
      end
    end
  end

  pub def set_playback_muted!(muted: Bool)
    v: UInt32 = if muted then 1_u32 else 0_u32 end
    @pb_muted = v
    if open?
      kvm_abi.mem_write_u32(@base, HAU0_OFF_PB_MUTED, v)
      atomic.fence!(atomic.ORDER_RELEASE)
    end
  end

  pub def set_playback_active!(active: Bool)
    new_flags = if active
      @flags | HAU0_FLAG_PLAYBACK_ACTIVE
    else
      @flags & (HAU0_FLAG_PLAYBACK_ACTIVE ^ 0xFFFF_FFFF_u32)
    end
    @flags = new_flags
    if open?
      atomic.fence!(atomic.ORDER_RELEASE)
      kvm_abi.mem_write_u32(@base, HAU0_OFF_FLAGS, @flags)
      atomic.fence!(atomic.ORDER_RELEASE)
    end
  end

  pub def set_capture_active!(active: Bool)
    new_flags = if active
      @flags | HAU0_FLAG_CAPTURE_ACTIVE
    else
      @flags & (HAU0_FLAG_CAPTURE_ACTIVE ^ 0xFFFF_FFFF_u32)
    end
    @flags = new_flags
    if open?
      atomic.fence!(atomic.ORDER_RELEASE)
      kvm_abi.mem_write_u32(@base, HAU0_OFF_FLAGS, @flags)
      atomic.fence!(atomic.ORDER_RELEASE)
    end
  end

  pub def set_shutdown!
    @flags = (@flags & ((HAU0_FLAG_PLAYBACK_ACTIVE | HAU0_FLAG_CAPTURE_ACTIVE) ^ 0xFFFF_FFFF_u32)) | HAU0_FLAG_SHUTDOWN
    if open?
      atomic.fence!(atomic.ORDER_RELEASE)
      kvm_abi.mem_write_u32(@base, HAU0_OFF_FLAGS, @flags)
      atomic.fence!(atomic.ORDER_RELEASE)
    end
  end

  # Flush stale mic audio on capture start: cap_read_pos = cap_write_pos.load(Acquire)
  pub def flush_capture!
    return unless open?
    atomic.fence!(atomic.ORDER_ACQUIRE)
    wpos = kvm_abi.mem_read_u64(@base, HAU0_OFF_CAP_WRITE_POS)
    @cap_read_pos = wpos
    atomic.fence!(atomic.ORDER_RELEASE)
    kvm_abi.mem_write_u64(@base, HAU0_OFF_CAP_READ_POS, @cap_read_pos)
    atomic.fence!(atomic.ORDER_RELEASE)
  end

  # Stage PCM S16LE bytes into playback ring without publishing pb_write_pos yet.
  # Call `commit_playback!` once all chunks for a tick are staged so the consumer
  # never observes partial/sub-frame writes across BDL entry boundaries.
  pub def write_playback_staged!(src_ptr: RawPtr, len: UInt64) -> UInt64
    return 0_u64 unless open? && len > 0_u64 && !Ffi.null?(src_ptr)

    # If a single write somehow exceeds ring size, keep only the newest ring_size bytes
    src_off = 0_u64
    rem = len
    if rem > HAU0_RING_SIZE
      src_off = rem - HAU0_RING_SIZE
      rem = HAU0_RING_SIZE
    end

    written = 0_u64
    while written < rem
      ridx = hau0_ring_index(@pb_write_pos)
      want = rem - written
      chunk = hau0_ring_first_chunk(ridx, want)
      kvm_abi.mem_copy(@base, HAU0_PB_RING_OFFSET + ridx, src_ptr, src_off + written, chunk)
      @pb_write_pos += chunk
      written += chunk
    end
    written
  end

  # Atomically publish staged playback bytes with a single Release fence + pb_write_pos store
  pub def commit_playback!
    return unless open?
    atomic.fence!(atomic.ORDER_RELEASE)
    kvm_abi.mem_write_u64(@base, HAU0_OFF_PB_WRITE_POS, @pb_write_pos)
    atomic.fence!(atomic.ORDER_RELEASE)
  end

  # Non-blocking write of PCM S16LE bytes into playback ring (Hyperion -> Consumer)
  pub def write_playback!(src_ptr: RawPtr, len: UInt64) -> UInt64
    written = write_playback_staged!(src_ptr, len)
    if written > 0_u64
      commit_playback!
    end
    written
  end

  # Non-blocking read of PCM S16LE bytes from capture ring (Consumer -> Hyperion); pads underruns with 0x00
  pub def read_capture!(dst_ptr: RawPtr, len: UInt64) -> UInt64
    return 0_u64 if len == 0_u64 || Ffi.null?(dst_ptr)
    if !open?
      kvm_abi.mem_zero(dst_ptr, 0_u64, len)
      return 0_u64
    end

    atomic.fence!(atomic.ORDER_ACQUIRE)
    wpos = kvm_abi.mem_read_u64(@base, HAU0_OFF_CAP_WRITE_POS)
    if wpos < @cap_read_pos
      @cap_read_pos = wpos
    end
    avail = wpos - @cap_read_pos
    if avail > HAU0_RING_SIZE
      @cap_read_pos = wpos - HAU0_RING_SIZE
      avail = HAU0_RING_SIZE
    end

    take_n = if len < avail then len else avail end
    copied = 0_u64
    while copied < take_n
      ridx = hau0_ring_index(@cap_read_pos)
      want = take_n - copied
      chunk = hau0_ring_first_chunk(ridx, want)
      kvm_abi.mem_copy(dst_ptr, copied, @base, HAU0_CAP_RING_OFFSET + ridx, chunk)
      @cap_read_pos += chunk
      copied += chunk
    end

    if copied < len
      kvm_abi.mem_zero(dst_ptr, copied, len - copied)
    end

    if copied > 0_u64
      atomic.fence!(atomic.ORDER_RELEASE)
      kvm_abi.mem_write_u64(@base, HAU0_OFF_CAP_READ_POS, @cap_read_pos)
      atomic.fence!(atomic.ORDER_RELEASE)
    end
    copied
  end

  # Transfer live SHM mapping ownership across a guest warm reboot without closing/unlinking
  pub def detach_for_reboot! -> Hau0Shm
    # Clear ACTIVE bits cleanly while keeping SHUTDOWN=0 so consumer stays attached!
    @flags = @flags & ((HAU0_FLAG_PLAYBACK_ACTIVE | HAU0_FLAG_CAPTURE_ACTIVE | HAU0_FLAG_SHUTDOWN) ^ 0xFFFF_FFFF_u32)
    if open?
      atomic.fence!(atomic.ORDER_RELEASE)
      kvm_abi.mem_write_u32(@base, HAU0_OFF_FLAGS, @flags)
      atomic.fence!(atomic.ORDER_RELEASE)
    end
    carried = Hau0Shm.new(
      path: @path.to_string,
      fd: @fd,
      base: @base,
      map_size: @map_size,
      flags: @flags,
      pb_sample_rate: @pb_sample_rate,
      pb_channels: @pb_channels,
      pb_format: @pb_format,
      pb_period_frames: @pb_period_frames,
      pb_format_gen: @pb_format_gen,
      pb_muted: @pb_muted,
      pb_write_pos: @pb_write_pos,
      cap_sample_rate: @cap_sample_rate,
      cap_channels: @cap_channels,
      cap_format: @cap_format,
      cap_period_frames: @cap_period_frames,
      cap_format_gen: @cap_format_gen,
      cap_read_pos: @cap_read_pos
    )
    @base = Ffi.null
    @fd = -1_i32
    @map_size = 0_u64
    carried
  end

  pub def attach_from_reboot!(take prev: Hau0Shm)
    close!
    @path = prev.path.to_string
    @fd = prev.fd
    @base = prev.base
    @map_size = prev.map_size
    @flags = prev.flags
    @pb_sample_rate = prev.pb_sample_rate
    @pb_channels = prev.pb_channels
    @pb_format = prev.pb_format
    @pb_period_frames = prev.pb_period_frames
    @pb_format_gen = prev.pb_format_gen
    @pb_muted = prev.pb_muted
    @pb_write_pos = prev.pb_write_pos
    @cap_sample_rate = prev.cap_sample_rate
    @cap_channels = prev.cap_channels
    @cap_format = prev.cap_format
    @cap_period_frames = prev.cap_period_frames
    @cap_format_gen = prev.cap_format_gen
    @cap_read_pos = prev.cap_read_pos
    prev.base = Ffi.null
    prev.fd = -1_i32
    prev.map_size = 0_u64
  end

  pub def close!
    if !Ffi.null?(@base) && @map_size > 0_u64
      _ = kvm_abi.munmap_ptr(@base, @map_size)
      @base = Ffi.null
    end
    if @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
    @map_size = 0_u64
  end

  pub def unlink!
    set_shutdown!
    p = @path.to_string
    close!
    if !p.empty?
      _ = kvm_abi.unlink_path(p)
    end
  end
end

# ============================================================================
# Internal HDA Stream Descriptor State
# ============================================================================

struct HdaStream
  index: UInt32
  is_output: Bool
  ctl: UInt32      # 24-bit SDnCTL
  sts: UInt8       # 8-bit SDnSTS (bit 5 FIFORDY always 1)
  lpib: UInt32
  cbl: UInt32
  lvi: UInt16
  fifos: UInt16
  fmt: UInt16
  bdpl: UInt32
  bdpu: UInt32
  bdl_idx: UInt32
  bdl_off: UInt32
  stream_start_ns: Int64
  frames_done: UInt64
end

impl HdaStream
  def create(index: UInt32, is_output: Bool) -> HdaStream
    HdaStream.new(
      index: index,
      is_output: is_output,
      ctl: 0_u32,
      sts: SD_STS_FIFORDY,
      lpib: 0_u32,
      cbl: 0_u32,
      lvi: 0_u16,
      fifos: if is_output then 0x0100_u16 else 0x0080_u16 end,
      fmt: 0x0011_u16, # 48 kHz, 16-bit, 2 ch
      bdpl: 0_u32,
      bdpu: 0_u32,
      bdl_idx: 0_u32,
      bdl_off: 0_u32,
      stream_start_ns: Clock.monotonic_ns,
      frames_done: 0_u64
    )
  end

  def reset!
    @lpib = 0_u32
    @bdl_idx = 0_u32
    @bdl_off = 0_u32
    @sts = SD_STS_FIFORDY
    @stream_start_ns = Clock.monotonic_ns
    @frames_done = 0_u64
  end

  def running? -> Bool
    (@ctl & SD_CTL_RUN) != 0_u32
  end

  def bdl_gpa -> UInt64
    (@bdpu.to_u64 << 32_u64) | (@bdpl.to_u64 & 0xFFFF_FF80_u64)
  end

  def sample_rate -> UInt32
    is_44100 = (@fmt & 0x4000_u16) != 0_u16
    mult = ((@fmt >> 11_u16) & 0x07_u16).to_u64
    div = ((@fmt >> 8_u16) & 0x07_u16).to_u64
    m = if mult > 3_u64 then 3_u64 else mult end
    hda_fmt_sample_rate(is_44100, m, div).to_u32
  end

  def channels -> UInt32
    ((@fmt & 0x000F_u16).to_u32) + 1_u32
  end

  def bits_code -> UInt64
    ((@fmt >> 4_u16) & 0x07_u16).to_u64
  end

  def container_bytes -> UInt64
    hda_fmt_container_bytes(bits_code)
  end
end

# ============================================================================
# 2. HdaController — Intel ICH9 HDA Controller + Hyperion Duplex Codec
# ============================================================================

pub struct HdaController
  base_gpa: UInt64
  start_ns: Int64

  # Global HDA registers
  gctl: UInt32
  wakeen: UInt16
  statests: UInt16
  gsts: UInt16
  intctl: UInt32
  ssync: UInt32

  # CORB / RIRB & Immediate Command registers
  corblbase: UInt32
  corbubase: UInt32
  corbwp: UInt16
  corbrp: UInt16
  corbctl: UInt8
  corbsts: UInt8
  corbsize: UInt8
  rirblbase: UInt32
  rirbubase: UInt32
  rirbwp: UInt16
  rintcnt: UInt16
  rirbctl: UInt8
  rirbsts: UInt8
  rirbsize: UInt8
  rirb_pending_cnt: UInt32
  icw: UInt32
  irr: UInt32
  ics: UInt16
  dplbase: UInt32
  dpubase: UInt32

  # Streams: [0] = SD0 Input (ADC), [1] = SD1 Output (DAC)
  streams: Array[HdaStream]

  # Built-in Hyperion HDA Duplex Codec state (Address 0)
  afg_power: UInt8
  dac_power: UInt8
  adc_power: UInt8
  dac_format: UInt16
  adc_format: UInt16
  dac_stream_chan: UInt8
  adc_stream_chan: UInt8
  dac_amp_left: UInt8
  dac_amp_right: UInt8
  adc_amp_left: UInt8
  adc_amp_right: UInt8
  out_pin_ctrl: UInt8
  out_pin_eapd: UInt8
  out_pin_cfg: UInt32
  in_pin_ctrl: UInt8
  in_pin_cfg: UInt32

  # Generic HAU0 shared memory ring
  shm: Hau0Shm
  verbs_processed: UInt64
  playback_bytes_total: UInt64
  capture_bytes_total: UInt64
end

impl Drop for HdaController
  def drop!
    @shm.close!
  end
end

impl HdaController
  pub def create(base_gpa: UInt64 = 0xC003_0000_u64, shm_path: StrView = "") -> HdaController
    streams = Array[HdaStream].new
    streams.push!(HdaStream.create(0_u32, false)) # SD0 = Input (Capture / Mic)
    streams.push!(HdaStream.create(1_u32, true))  # SD1 = Output (Playback / Line-Out)

    shm = if shm_path.empty?
      Hau0Shm.empty
    else
      match Hau0Shm.create(shm_path)
        when Ok(s) then s
        when Err(_) then Hau0Shm.empty
      end
    end

    HdaController.new(
      base_gpa: base_gpa,
      start_ns: Clock.monotonic_ns,
      gctl: 0_u32,
      wakeen: 0_u16,
      statests: 0_u16,
      gsts: 0_u16,
      intctl: 0_u32,
      ssync: 0_u32,
      corblbase: 0_u32,
      corbubase: 0_u32,
      corbwp: 0_u16,
      corbrp: 0_u16,
      corbctl: 0_u8,
      corbsts: 0_u8,
      corbsize: HDA_CORB_RIRB_SIZE_256,
      rirblbase: 0_u32,
      rirbubase: 0_u32,
      rirbwp: 0_u16,
      rintcnt: 0_u16,
      rirbctl: 0_u8,
      rirbsts: 0_u8,
      rirbsize: HDA_CORB_RIRB_SIZE_256,
      rirb_pending_cnt: 0_u32,
      icw: 0_u32,
      irr: 0_u32,
      ics: 0_u16,
      dplbase: 0_u32,
      dpubase: 0_u32,
      streams: take streams,
      afg_power: 0_u8,
      dac_power: 0_u8,
      adc_power: 0_u8,
      dac_format: 0x0011_u16,
      adc_format: 0x0011_u16,
      dac_stream_chan: 0_u8,
      adc_stream_chan: 0_u8,
      dac_amp_left: 74_u8,  # 0 dB, unmuted
      dac_amp_right: 74_u8,
      adc_amp_left: 74_u8,
      adc_amp_right: 74_u8,
      out_pin_ctrl: 0x40_u8, # OUT_EN
      out_pin_eapd: 0x02_u8, # EAPD enabled
      out_pin_cfg: 0x0101_4010_u32, # External Rear Line-Out Green 1/8" jack
      in_pin_ctrl: 0x20_u8,  # IN_EN
      in_pin_cfg: 0x01A1_9020_u32,  # External Rear Mic-In Pink 1/8" jack
      shm: take shm,
      verbs_processed: 0_u64,
      playback_bytes_total: 0_u64,
      capture_bytes_total: 0_u64
    )
  end

  pub def set_base_gpa!(new_base: UInt64)
    @base_gpa = new_base
  end

  pub def contains?(addr: UInt64) -> Bool
    addr >= @base_gpa && (addr - @base_gpa) < HDA_MMIO_SIZE
  end

  pub def shm_open? -> Bool = @shm.open?
  pub def shm_path -> StrView = @shm.shm_path
  pub def playback_active? -> Bool = @shm.playback_active?
  pub def capture_active? -> Bool = @shm.capture_active?
  pub def playback_sample_rate -> UInt32 = @shm.playback_sample_rate
  pub def playback_channels -> UInt32 = @shm.playback_channels
  pub def capture_sample_rate -> UInt32 = @shm.capture_sample_rate
  pub def capture_channels -> UInt32 = @shm.capture_channels

  pub def attach_shm!(take shm: Hau0Shm)
    @shm.attach_from_reboot!(take shm)
  end

  pub def detach_shm_for_reboot! -> Hau0Shm
    @shm.detach_for_reboot!
  end

  pub def shutdown_shm!
    @shm.set_shutdown!
  end

  pub def close!
    @shm.set_shutdown!
    @shm.close!
  end

  pub def unlink_shm!
    @shm.unlink!
  end

  # ==========================================================================
  # Interrupt Status & Wall Clock
  # ==========================================================================

  def compute_intsts -> UInt32
    sts = 0_u32
    # Stream interrupts (SD0 = bit 0, SD1 = bit 1), gated by each stream's own IE bits
    if ((@streams[0].sts.to_u32 & @streams[0].ctl & 0x1C_u32) != 0_u32)
      sts = sts | 0x0000_0001_u32
    end
    if ((@streams[1].sts.to_u32 & @streams[1].ctl & 0x1C_u32) != 0_u32)
      sts = sts | 0x0000_0002_u32
    end
    # Controller interrupt (CIS = bit 30): RIRB interrupt or WAKEEN match
    rirb_irq = ((@rirbsts & 0x01_u8) != 0_u8 && (@rirbctl & 0x01_u8) != 0_u8) ||
               ((@rirbsts & 0x04_u8) != 0_u8 && (@rirbctl & 0x04_u8) != 0_u8)
    wake_irq = (@statests & @wakeen) != 0_u16
    if rirb_irq || wake_irq
      sts = sts | HDA_INTCTL_CIE
    end
    # GIS (bit 31) reflects any enabled source in INTSTS[30:0] & INTCTL[30:0]
    if (sts & @intctl & 0x7FFF_FFFF_u32) != 0_u32
      sts = sts | HDA_INTCTL_GIE
    end
    sts
  end

  pub def irq_asserted? -> Bool
    ((@intctl & HDA_INTCTL_GIE) != 0_u32) && ((compute_intsts & HDA_INTCTL_GIE) != 0_u32)
  end

  def walclk_now -> UInt32
    now = Clock.monotonic_ns
    elapsed_ns = if now >= @start_ns then (now - @start_ns).to_u64 else 0_u64 end
    # Exact 24 MHz nanosecond conversion (no microsecond truncation, exact mod 2^32)
    sec = (elapsed_ns / 1_000_000_000_u64) & 0xFFFF_FFFF_u64
    rem_ns = elapsed_ns % 1_000_000_000_u64
    (hda_ns_to_walclk_ticks(sec, rem_ns) & 0xFFFF_FFFF_u64).to_u32
  end

  def controller_reset!
    @wakeen = 0_u16
    @statests = 0_u16
    @gsts = 0_u16
    @intctl = 0_u32
    @ssync = 0_u32
    @corbwp = 0_u16
    @corbrp = 0_u16
    @corbctl = 0_u8
    @corbsts = 0_u8
    @rirbwp = 0_u16
    @rirbctl = 0_u8
    @rirbsts = 0_u8
    @rirb_pending_cnt = 0_u32
    @ics = 0_u16
    @dplbase = 0_u32
    @dpubase = 0_u32
    @streams[0].ctl = 0_u32
    @streams[0].reset!
    @streams[1].ctl = 0_u32
    @streams[1].reset!
    @shm.set_playback_active!(false)
    @shm.set_capture_active!(false)
  end

  # ==========================================================================
  # Built-In Hyperion HDA Duplex Codec (Address 0) Verb Processor
  # ==========================================================================

  def codec_reset!
    @afg_power = 0_u8
    @dac_power = 0_u8
    @adc_power = 0_u8
    @dac_format = 0x0011_u16
    @adc_format = 0x0011_u16
    @dac_stream_chan = 0_u8
    @adc_stream_chan = 0_u8
    @dac_amp_left = 74_u8
    @dac_amp_right = 74_u8
    @adc_amp_left = 74_u8
    @adc_amp_right = 74_u8
    @out_pin_ctrl = 0x40_u8
    @out_pin_eapd = 0x02_u8
    @in_pin_ctrl = 0x20_u8
    @shm.set_playback_muted!(false)
  end

  def codec_get_param(nid: UInt8, param: UInt8) -> UInt32
    if nid == 0x00_u8
      # Root Node
      if param == 0x00_u8
        HDA_CODEC_VENDOR_ID
      elsif param == 0x02_u8
        HDA_CODEC_REV_ID
      elsif param == 0x04_u8
        0x0001_0001_u32 # Start NID=1, Count=1 (AFG)
      else
        0_u32
      end
    elsif nid == 0x01_u8
      # Audio Function Group (AFG)
      if param == 0x04_u8
        0x0002_0004_u32 # Start NID=2, Count=4 (0x02..0x05)
      elsif param == 0x05_u8
        0x0000_0001_u32 # Audio Function Group
      elsif param == 0x08_u8
        0x0001_0C0C_u32 # AFG caps
      elsif param == 0x0A_u8
        0x0002_0060_u32 # 16-bit PCM, 48 kHz + 44.1 kHz
      elsif param == 0x0B_u8
        0x0000_0001_u32 # PCM stream format
      elsif param == 0x0D_u8 || param == 0x12_u8
        0x8005_4A4A_u32 # Mute capable, 0.5 dB step, 74 steps, offset 74
      elsif param == 0x0F_u8
        0x0000_0009_u32 # D0 | D3
      else
        0_u32
      end
    elsif nid == 0x02_u8
      # DAC (Audio Output Converter)
      if param == 0x09_u8
        0x0000_041D_u32 # Type=0 Output, PowerCntrl | FormatOverride | AmpParamOverride | OutAmpPresent | Stereo
      elsif param == 0x0A_u8
        0x0002_0060_u32 # 16-bit PCM, 48 kHz + 44.1 kHz
      elsif param == 0x0B_u8
        0x0000_0001_u32 # PCM
      elsif param == 0x12_u8
        0x8005_4A4A_u32 # Output Amp caps
      elsif param == 0x0F_u8
        0x0000_0009_u32
      else
        0_u32
      end
    elsif nid == 0x03_u8
      # Line-Out Pin Complex (Green Jack)
      if param == 0x09_u8
        0x0040_0101_u32 # Type=4 Pin, ConnList | Stereo
      elsif param == 0x0C_u8
        0x0000_0014_u32 # Output Capable (bit 4) | Presence Detect (bit 2)
      elsif param == 0x0E_u8
        0x0000_0001_u32 # 1 connection entry (NID 0x02)
      else
        0_u32
      end
    elsif nid == 0x04_u8
      # ADC (Audio Input Converter)
      if param == 0x09_u8
        0x0010_051B_u32 # Type=1 Input, PowerCntrl | ConnList | FormatOverride | AmpParamOverride | InAmpPresent | Stereo
      elsif param == 0x0A_u8
        0x0002_0040_u32 # 16-bit PCM, 48 kHz
      elsif param == 0x0B_u8
        0x0000_0001_u32 # PCM
      elsif param == 0x0D_u8
        0x8005_4A4A_u32 # Input Amp caps
      elsif param == 0x0E_u8
        0x0000_0001_u32 # 1 connection entry (NID 0x05)
      elsif param == 0x0F_u8
        0x0000_0009_u32
      else
        0_u32
      end
    elsif nid == 0x05_u8
      # Mic-In Pin Complex (Pink Jack)
      if param == 0x09_u8
        0x0040_0001_u32 # Type=4 Pin, Stereo
      elsif param == 0x0C_u8
        0x0000_0024_u32 # Input Capable (bit 5) | Presence Detect (bit 2)
      else
        0_u32
      end
    else
      0_u32
    end
  end

  def execute_codec_verb!(verb: UInt32) -> UInt32
    @verbs_processed += 1_u64
    cad = ((verb >> 28_u32) & 0x0F_u32).to_u8
    return 0_u32 if cad != 0_u8
    nid = ((verb >> 20_u32) & 0xFF_u32).to_u8
    v4 = ((verb >> 16_u32) & 0x0F_u32)
    p16 = (verb & 0xFFFF_u32).to_u16
    v12 = ((verb >> 8_u32) & 0x0FFF_u32)
    p8 = (verb & 0xFF_u32).to_u8

    # 4-bit verbs (0x2 SetFmt, 0xA GetFmt, 0x3 SetAmp, 0xB GetAmp)
    if v4 == 0x02_u32
      if nid == 0x02_u8
        @dac_format = p16
      elsif nid == 0x04_u8
        @adc_format = p16
      end
      return 0_u32
    elsif v4 == 0x0A_u32
      if nid == 0x02_u8
        return @dac_format.to_u32
      elsif nid == 0x04_u8
        return @adc_format.to_u32
      end
      return 0_u32
    elsif v4 == 0x03_u32
      # Set Amplifier Gain/Mute: bit15=SetOut, bit14=SetIn, bit13=SetLeft, bit12=SetRight, bit7=Mute, bits6:0=Gain
      set_l = (p16 & 0x2000_u16) != 0_u16
      set_r = (p16 & 0x1000_u16) != 0_u16
      val8 = (p16 & 0x00FF_u16).to_u8
      if nid == 0x02_u8
        if set_l then @dac_amp_left = val8 end
        if set_r then @dac_amp_right = val8 end
        muted = ((@dac_amp_left & 0x80_u8) != 0_u8) && ((@dac_amp_right & 0x80_u8) != 0_u8)
        @shm.set_playback_muted!(muted)
      elsif nid == 0x04_u8
        if set_l then @adc_amp_left = val8 end
        if set_r then @adc_amp_right = val8 end
      end
      return 0_u32
    elsif v4 == 0x0B_u32
      # Get Amplifier Gain/Mute: bit13=GetLeft (1=left, 0=right)
      is_left = (p16 & 0x2000_u16) != 0_u16
      if nid == 0x02_u8
        return (if is_left then @dac_amp_left else @dac_amp_right end).to_u32
      elsif nid == 0x04_u8
        return (if is_left then @adc_amp_left else @adc_amp_right end).to_u32
      end
      return 0_u32
    end

    # 12-bit verbs
    if v12 == 0xF00_u32
      return codec_get_param(nid, p8)
    elsif v12 == 0xF02_u32
      # GET_CONN_LIST
      if nid == 0x03_u8 && p8 == 0_u8
        return 0x0000_0002_u32
      elsif nid == 0x04_u8 && p8 == 0_u8
        return 0x0000_0005_u32
      end
      return 0_u32
    elsif v12 == 0xF05_u32
      # GET_POWER_STATE (bits 7:4 = actual, bits 3:0 = set)
      ps = if nid == 0x01_u8 then @afg_power elsif nid == 0x02_u8 then @dac_power elsif nid == 0x04_u8 then @adc_power else 0_u8 end
      return (ps.to_u32 | (ps.to_u32 << 4_u32))
    elsif v12 == 0x705_u32
      # SET_POWER_STATE
      ps = p8 & 0x0F_u8
      if nid == 0x01_u8
        @afg_power = ps
      elsif nid == 0x02_u8
        @dac_power = ps
      elsif nid == 0x04_u8
        @adc_power = ps
      end
      return 0_u32
    elsif v12 == 0xF06_u32
      # GET_CHANNEL_STREAMID
      if nid == 0x02_u8 then return @dac_stream_chan.to_u32 end
      if nid == 0x04_u8 then return @adc_stream_chan.to_u32 end
      return 0_u32
    elsif v12 == 0x706_u32
      # SET_CHANNEL_STREAMID
      if nid == 0x02_u8
        @dac_stream_chan = p8
      elsif nid == 0x04_u8
        @adc_stream_chan = p8
      end
      return 0_u32
    elsif v12 == 0xF07_u32
      # GET_PIN_WIDGET_CTRL
      if nid == 0x03_u8 then return @out_pin_ctrl.to_u32 end
      if nid == 0x05_u8 then return @in_pin_ctrl.to_u32 end
      return 0_u32
    elsif v12 == 0x707_u32
      # SET_PIN_WIDGET_CTRL
      if nid == 0x03_u8
        @out_pin_ctrl = p8
      elsif nid == 0x05_u8
        @in_pin_ctrl = p8
      end
      return 0_u32
    elsif v12 == 0xF09_u32
      # GET_PIN_SENSE: Presence Detect = 1 (jack plugged in!)
      if nid == 0x03_u8 || nid == 0x05_u8
        return 0x8000_0000_u32
      end
      return 0_u32
    elsif v12 == 0xF0C_u32
      # GET_EAPD_BTLENABLE
      if nid == 0x03_u8 then return @out_pin_eapd.to_u32 end
      return 0_u32
    elsif v12 == 0x70C_u32
      if nid == 0x03_u8 then @out_pin_eapd = p8 end
      return 0_u32
    elsif v12 == 0xF1C_u32
      # GET_CONFIG_DEFAULT
      if nid == 0x03_u8 then return @out_pin_cfg end
      if nid == 0x05_u8 then return @in_pin_cfg end
      return 0_u32
    elsif v12 >= 0x71C_u32 && v12 <= 0x71F_u32
      # SET_CONFIG_DEFAULT bytes 0..3
      shift = (v12 - 0x71C_u32) * 8_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
      if nid == 0x03_u8
        @out_pin_cfg = (@out_pin_cfg & mask) | (p8.to_u32 << shift)
      elsif nid == 0x05_u8
        @in_pin_cfg = (@in_pin_cfg & mask) | (p8.to_u32 << shift)
      end
      return 0_u32
    elsif v12 == 0xF20_u32
      # GET_SUBSYSTEM_ID
      return HDA_CODEC_VENDOR_ID
    elsif v12 == 0x7FF_u32
      # FUNCTION_RESET
      codec_reset!
      return 0_u32
    else
      return 0_u32
    end
  end

  # ==========================================================================
  # CORB / RIRB Ring Execution
  # ==========================================================================

  def corb_gpa -> UInt64
    (@corbubase.to_u64 << 32_u64) | (@corblbase.to_u64 & 0xFFFF_FF80_u64)
  end

  def rirb_gpa -> UInt64
    (@rirbubase.to_u64 << 32_u64) | (@rirblbase.to_u64 & 0xFFFF_FF80_u64)
  end

  def push_rirb_response!(resp: UInt32, cad: UInt8, mut mem: memory.GuestMemory)
    return if (@rirbctl & 0x02_u8) == 0_u8
    rbase = rirb_gpa
    return if rbase == 0_u64
    next_wp = ((@rirbwp.to_u64 + 1_u64) & 0xFF_u64)
    @rirbwp = next_wp.to_u16
    ent_off = hda_rirb_entry_offset(next_wp)
    match mem.host_ptr_for_gpa(rbase + ent_off, 8_u64)
      when Some(p)
        kvm_abi.mem_write_u32(p, 0_u64, resp)
        kvm_abi.mem_write_u32(p, 4_u64, (cad & 0x0F_u8).to_u32)
      when None then nil
    end
    @rirb_pending_cnt += 1_u32
    thresh = if (@rintcnt & 0x00FF_u16) == 0_u16 then 256_u32 else (@rintcnt & 0x00FF_u16).to_u32 end
    if @rirb_pending_cnt >= thresh
      @rirb_pending_cnt = 0_u32
      @rirbsts = @rirbsts | 0x01_u8 # RINTFL
    end
  end

  def drain_corb!(mut mem: memory.GuestMemory)
    return if (@corbctl & 0x02_u8) == 0_u8
    return if (@corbrp & 0x8000_u16) != 0_u16
    cbase = corb_gpa
    return if cbase == 0_u64

    rp = (@corbrp & 0x00FF_u16).to_u64
    wp = (@corbwp & 0x00FF_u16).to_u64
    steps = 0_u64
    while rp != wp && steps < 256_u64
      rp = (rp + 1_u64) & 0xFF_u64
      ent_off = hda_corb_entry_offset(rp)
      verb = match mem.host_ptr_for_gpa(cbase + ent_off, 4_u64)
        when Some(p) then kvm_abi.mem_read_u32(p, 0_u64)
        when None    then break
      end
      cad = ((verb >> 28_u32) & 0x0F_u32).to_u8
      if cad == 0_u8
        resp = execute_codec_verb!(verb)
        push_rirb_response!(resp, cad, mut mem)
      end
      steps += 1_u64
    end
    @corbrp = rp.to_u16
    # Intel HDA 1.0a §4.4.2.2: assert RINTFL at end of every CORB response batch
    # (hardware idle-timeout interrupt) so guests with RINTCNT > batch_size (like
    # Windows hdaudbus.sys/hdaudio.sys) never hang waiting for RIRB completion.
    if steps > 0_u64 && (@rirbctl & 0x01_u8) != 0_u8
      @rirb_pending_cnt = 0_u32
      @rirbsts = @rirbsts | 0x01_u8
    end
  end

  # ==========================================================================
  # MMIO Register Read / Write (Byte-Accurate for 1/2/4-Byte Accesses!)
  # ==========================================================================

  def read_reg_byte(off: UInt64, wc_snap: UInt32, ists_snap: UInt32) -> UInt8
    # Handle WALCLK & LPIB aliases in upper 8 KiB (0x2000..0x2FFF)
    reg = if off >= 0x2000_u64 && off < 0x2100_u64 then off - 0x2000_u64 else off end

    # Stream Descriptors (SD0 @ 0x80..0x9F, SD1 @ 0xA0..0xBF)
    if hda_is_stream_reg?(reg)
      si = hda_stream_index(reg)
      sr = hda_stream_reg_offset(reg)
      if sr == 0_u64
        return (@streams[si].ctl & 0xFF_u32).to_u8
      elsif sr == 1_u64
        return ((@streams[si].ctl >> 8_u32) & 0xFF_u32).to_u8
      elsif sr == 2_u64
        return ((@streams[si].ctl >> 16_u32) & 0xFF_u32).to_u8
      elsif sr == 3_u64
        return @streams[si].sts | SD_STS_FIFORDY
      elsif sr >= 4_u64 && sr < 8_u64
        return ((@streams[si].lpib >> ((sr - 4_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
      elsif sr >= 8_u64 && sr < 12_u64
        return ((@streams[si].cbl >> ((sr - 8_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
      elsif sr == 12_u64
        return (@streams[si].lvi & 0xFF_u16).to_u8
      elsif sr == 13_u64
        return ((@streams[si].lvi >> 8_u16) & 0xFF_u16).to_u8
      elsif sr == 16_u64
        return (@streams[si].fifos & 0xFF_u16).to_u8
      elsif sr == 17_u64
        return ((@streams[si].fifos >> 8_u16) & 0xFF_u16).to_u8
      elsif sr == 18_u64
        return (@streams[si].fmt & 0xFF_u16).to_u8
      elsif sr == 19_u64
        return ((@streams[si].fmt >> 8_u16) & 0xFF_u16).to_u8
      elsif sr >= 24_u64 && sr < 28_u64
        return ((@streams[si].bdpl >> ((sr - 24_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
      elsif sr >= 28_u64 && sr < 32_u64
        return ((@streams[si].bdpu >> ((sr - 28_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
      else
        return 0_u8
      end
    end

    # Global Registers (0x00..0x7F)
    if reg == 0x00_u64
      return (HDA_GCAP_VAL & 0xFF_u16).to_u8
    elsif reg == 0x01_u64
      return ((HDA_GCAP_VAL >> 8_u16) & 0xFF_u16).to_u8
    elsif reg == 0x02_u64
      return 0x00_u8 # VMIN = 0
    elsif reg == 0x03_u64
      return 0x01_u8 # VMAJ = 1
    elsif reg == 0x04_u64 || reg == 0x18_u64
      return (HDA_OUTPAY_VAL & 0xFF_u16).to_u8
    elsif reg == 0x05_u64 || reg == 0x19_u64
      return ((HDA_OUTPAY_VAL >> 8_u16) & 0xFF_u16).to_u8
    elsif reg == 0x06_u64 || reg == 0x1A_u64
      return (HDA_INPAY_VAL & 0xFF_u16).to_u8
    elsif reg == 0x07_u64 || reg == 0x1B_u64
      return ((HDA_INPAY_VAL >> 8_u16) & 0xFF_u16).to_u8
    elsif reg >= 0x08_u64 && reg < 0x0C_u64
      return ((@gctl >> ((reg - 0x08_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg == 0x0C_u64
      return (@wakeen & 0xFF_u16).to_u8
    elsif reg == 0x0D_u64
      return ((@wakeen >> 8_u16) & 0xFF_u16).to_u8
    elsif reg == 0x0E_u64
      return (@statests & 0xFF_u16).to_u8
    elsif reg == 0x0F_u64
      return ((@statests >> 8_u16) & 0xFF_u16).to_u8
    elsif reg == 0x10_u64
      return (@gsts & 0xFF_u16).to_u8
    elsif reg == 0x11_u64
      return ((@gsts >> 8_u16) & 0xFF_u16).to_u8
    elsif reg >= 0x20_u64 && reg < 0x24_u64
      return ((@intctl >> ((reg - 0x20_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg >= 0x24_u64 && reg < 0x28_u64
      return ((ists_snap >> ((reg - 0x24_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg >= 0x30_u64 && reg < 0x34_u64
      return ((wc_snap >> ((reg - 0x30_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg >= 0x34_u64 && reg < 0x38_u64
      return ((@ssync >> ((reg - 0x34_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg >= 0x40_u64 && reg < 0x44_u64
      return ((@corblbase >> ((reg - 0x40_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg >= 0x44_u64 && reg < 0x48_u64
      return ((@corbubase >> ((reg - 0x44_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg == 0x48_u64
      return (@corbwp & 0xFF_u16).to_u8
    elsif reg == 0x49_u64
      return ((@corbwp >> 8_u16) & 0xFF_u16).to_u8
    elsif reg == 0x4A_u64
      return (@corbrp & 0xFF_u16).to_u8
    elsif reg == 0x4B_u64
      return ((@corbrp >> 8_u16) & 0xFF_u16).to_u8
    elsif reg == 0x4C_u64
      return @corbctl
    elsif reg == 0x4D_u64
      return @corbsts
    elsif reg == 0x4E_u64
      return @corbsize
    elsif reg >= 0x50_u64 && reg < 0x54_u64
      return ((@rirblbase >> ((reg - 0x50_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg >= 0x54_u64 && reg < 0x58_u64
      return ((@rirbubase >> ((reg - 0x54_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg == 0x58_u64
      return (@rirbwp & 0xFF_u16).to_u8
    elsif reg == 0x59_u64
      return ((@rirbwp >> 8_u16) & 0xFF_u16).to_u8
    elsif reg == 0x5A_u64
      return (@rintcnt & 0xFF_u16).to_u8
    elsif reg == 0x5B_u64
      return ((@rintcnt >> 8_u16) & 0xFF_u16).to_u8
    elsif reg == 0x5C_u64
      return @rirbctl
    elsif reg == 0x5D_u64
      return @rirbsts
    elsif reg == 0x5E_u64
      return @rirbsize
    elsif reg >= 0x60_u64 && reg < 0x64_u64
      return ((@icw >> ((reg - 0x60_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg >= 0x64_u64 && reg < 0x68_u64
      return ((@irr >> ((reg - 0x64_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg == 0x68_u64
      return (@ics & 0xFF_u16).to_u8
    elsif reg == 0x69_u64
      return ((@ics >> 8_u16) & 0xFF_u16).to_u8
    elsif reg >= 0x70_u64 && reg < 0x74_u64
      return ((@dplbase >> ((reg - 0x70_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    elsif reg >= 0x74_u64 && reg < 0x78_u64
      return ((@dpubase >> ((reg - 0x74_u64) * 8_u64).to_u32) & 0xFF_u32).to_u8
    else
      return 0_u8
    end
  end

  pub def mmio_read(addr: UInt64, len: UInt32) -> UInt64
    return 0_u64 unless contains?(addr)
    off = addr - @base_gpa
    n = if len > 8_u32 then 8_u64 else len.to_u64 end
    # Snapshot dynamic registers ONCE per MMIO access so 32-bit WALCLK/INTSTS reads never tear across bytes
    need_wc = (off < 0x34_u64 && (off + n) > 0x30_u64) || (off < 0x2034_u64 && (off + n) > 0x2030_u64)
    wc_snap = if need_wc then walclk_now else 0_u32 end
    need_ists = (off < 0x28_u64 && (off + n) > 0x24_u64) || (off < 0x2028_u64 && (off + n) > 0x2024_u64)
    ists_snap = if need_ists then compute_intsts else 0_u32 end
    acc = 0_u64
    i = 0_u64
    while i < n && (off + i) < HDA_MMIO_SIZE
      b = read_reg_byte(off + i, wc_snap, ists_snap)
      acc = acc | (b.to_u64 << (i * 8_u64))
      i += 1_u64
    end
    acc
  end

  def sync_stream_run_transition!(si: UInt64, was_running: Bool) -> Bool
    now_running = @streams[si].running?
    if si == 1_u64
      # Output (Playback) stream
      if now_running && !was_running
        @streams[1].stream_start_ns = Clock.monotonic_ns
        @streams[1].frames_done = 0_u64
        @shm.set_playback_format!(@streams[1].sample_rate, @streams[1].channels)
        @shm.set_playback_active!(true)
        return true
      elsif !now_running && was_running
        @shm.set_playback_active!(false)
      end
    elsif si == 0_u64
      # Input (Capture / Mic) stream
      if now_running && !was_running
        @streams[0].stream_start_ns = Clock.monotonic_ns
        @streams[0].frames_done = 0_u64
        @shm.set_capture_format!(@streams[0].sample_rate, @streams[0].channels)
        @shm.flush_capture!
        @shm.set_capture_active!(true)
        return true
      elsif !now_running && was_running
        @shm.set_capture_active!(false)
      end
    end
    false
  end

  def write_reg_byte!(off: UInt64, b: UInt8, mut need_corb: Bool, mut fmt0_dirty: Bool, mut fmt1_dirty: Bool, mut posbuf0_dirty: Bool, mut posbuf1_dirty: Bool)
    # Stream Descriptors (SD0 @ 0x80..0x9F, SD1 @ 0xA0..0xBF)
    if hda_is_stream_reg?(off)
      si = hda_stream_index(off)
      sr = hda_stream_reg_offset(off)
      if sr < 3_u64
        was_run = @streams[si].running?
        shift = (sr * 8_u64).to_u32
        mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
        new_ctl = (@streams[si].ctl & mask) | (b.to_u32 << shift)
        if sr == 0_u64 && (b & 0x01_u8) != 0_u8
          # SRST asserted -> reset stream & zero guest DPLBASE entry so guest never reads stale LPIB
          @streams[si].ctl = new_ctl & (SD_CTL_RUN ^ 0xFFFF_FFFF_u32)
          @streams[si].reset!
          if si == 0_u64 then posbuf0_dirty = true else posbuf1_dirty = true end
        else
          @streams[si].ctl = new_ctl & 0x00FF_FFFF_u32
        end
        if sync_stream_run_transition!(si, was_run)
          if si == 0_u64 then posbuf0_dirty = true else posbuf1_dirty = true end
        end
      elsif sr == 3_u64
        # SDnSTS: bits 2, 3, 4 (BCIS|FIFOE|DESE = 0x1C) are W1C; bit 5 FIFORDY stays 1
        @streams[si].sts = (@streams[si].sts & ((b & 0x1C_u8) ^ 0xFF_u8)) | SD_STS_FIFORDY
      elsif sr >= 8_u64 && sr < 12_u64
        shift = ((sr - 8_u64) * 8_u64).to_u32
        mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
        @streams[si].cbl = (@streams[si].cbl & mask) | (b.to_u32 << shift)
      elsif sr == 12_u64
        @streams[si].lvi = (@streams[si].lvi & 0xFF00_u16) | b.to_u16
      elsif sr == 13_u64
        @streams[si].lvi = (@streams[si].lvi & 0x00FF_u16) | ((b & 0x00_u8).to_u16 << 8_u16)
      elsif sr == 18_u64
        @streams[si].fmt = (@streams[si].fmt & 0xFF00_u16) | b.to_u16
        if si == 1_u64
          fmt1_dirty = true
        else
          fmt0_dirty = true
        end
      elsif sr == 19_u64
        @streams[si].fmt = (@streams[si].fmt & 0x00FF_u16) | (b.to_u16 << 8_u16)
        if si == 1_u64
          fmt1_dirty = true
        else
          fmt0_dirty = true
        end
      elsif sr >= 24_u64 && sr < 28_u64
        shift = ((sr - 24_u64) * 8_u64).to_u32
        mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
        @streams[si].bdpl = ((@streams[si].bdpl & mask) | (b.to_u32 << shift)) & 0xFFFF_FF80_u32
      elsif sr >= 28_u64 && sr < 32_u64
        shift = ((sr - 28_u64) * 8_u64).to_u32
        mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
        @streams[si].bdpu = (@streams[si].bdpu & mask) | (b.to_u32 << shift)
      end
      return
    end

    # Global Registers
    if off == 0x08_u64
      was_crst = (@gctl & HDA_GCTL_CRST) != 0_u32
      now_crst = (b & 0x01_u8) != 0_u8
      @gctl = (@gctl & 0xFFFF_FF00_u32) | (b & 0x01_u8).to_u32 # FCNTRL self-clears
      if !now_crst
        controller_reset!
      elsif !was_crst && now_crst
        # Exiting controller reset -> signal Codec 0 present in STATESTS!
        @statests = 0x0001_u16
      end
    elsif off == 0x09_u64
      @gctl = (@gctl & 0xFFFF_00FF_u32) | ((b & 0x01_u8).to_u32 << 8_u32) # UNSOL
    elsif off == 0x0C_u64
      @wakeen = (@wakeen & 0xFF00_u16) | b.to_u16
    elsif off == 0x0D_u64
      @wakeen = (@wakeen & 0x00FF_u16) | ((b & 0x7F_u8).to_u16 << 8_u16)
    elsif off == 0x0E_u64
      @statests = @statests & (b.to_u16 ^ 0xFFFF_u16)
    elsif off == 0x0F_u64
      @statests = @statests & ((b.to_u16 << 8_u16) ^ 0xFFFF_u16)
    elsif off == 0x10_u64
      @gsts = @gsts & (b.to_u16 ^ 0xFFFF_u16)
    elsif off >= 0x20_u64 && off < 0x24_u64
      shift = ((off - 0x20_u64) * 8_u64).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
      @intctl = (@intctl & mask) | (b.to_u32 << shift)
    elsif off >= 0x34_u64 && off < 0x38_u64
      old_ssync = @ssync
      shift = ((off - 0x34_u64) * 8_u64).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
      @ssync = (@ssync & mask) | (b.to_u32 << shift)
      # If SSYNC bit cleared (1 -> 0) for a running stream, re-anchor stream_start_ns cleanly
      if (old_ssync & 0x01_u32) != 0_u32 && (@ssync & 0x01_u32) == 0_u32 && @streams[0].running?
        @streams[0].stream_start_ns = Clock.monotonic_ns
        @streams[0].frames_done = 0_u64
      end
      if (old_ssync & 0x02_u32) != 0_u32 && (@ssync & 0x02_u32) == 0_u32 && @streams[1].running?
        @streams[1].stream_start_ns = Clock.monotonic_ns
        @streams[1].frames_done = 0_u64
      end
    elsif off >= 0x40_u64 && off < 0x44_u64
      shift = ((off - 0x40_u64) * 8_u64).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
      @corblbase = ((@corblbase & mask) | (b.to_u32 << shift)) & 0xFFFF_FF80_u32
    elsif off >= 0x44_u64 && off < 0x48_u64
      shift = ((off - 0x44_u64) * 8_u64).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
      @corbubase = (@corbubase & mask) | (b.to_u32 << shift)
    elsif off == 0x48_u64
      @corbwp = b.to_u16
      need_corb = true
    elsif off == 0x4B_u64
      # CORBRP bit 15 (CORBRPRST): writing 1 resets RP to 0 and keeps bit 15 set until guest writes 0!
      if (b & 0x80_u8) != 0_u8
        @corbrp = 0x8000_u16
      else
        @corbrp = 0x0000_u16
      end
    elsif off == 0x4C_u64
      @corbctl = b & 0x03_u8
      if (@corbctl & 0x02_u8) != 0_u8
        need_corb = true
      end
    elsif off == 0x4D_u64
      @corbsts = @corbsts & (b ^ 0xFF_u8)
    elsif off == 0x4E_u64
      @corbsize = 0x40_u8 | (b & 0x03_u8)
    elsif off >= 0x50_u64 && off < 0x54_u64
      shift = ((off - 0x50_u64) * 8_u64).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
      @rirblbase = ((@rirblbase & mask) | (b.to_u32 << shift)) & 0xFFFF_FF80_u32
    elsif off >= 0x54_u64 && off < 0x58_u64
      shift = ((off - 0x54_u64) * 8_u64).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
      @rirbubase = (@rirbubase & mask) | (b.to_u32 << shift)
    elsif off == 0x59_u64
      # RIRBWP bit 15 (RIRBWPRST): writing 1 resets RIRBWP to 0 (self-clears!)
      if (b & 0x80_u8) != 0_u8
        @rirbwp = 0_u16
        @rirb_pending_cnt = 0_u32
      end
    elsif off == 0x5A_u64
      @rintcnt = b.to_u16
    elsif off == 0x5C_u64
      @rirbctl = b & 0x07_u8
    elsif off == 0x5D_u64
      @rirbsts = @rirbsts & ((b & 0x05_u8) ^ 0xFF_u8)
    elsif off == 0x5E_u64
      @rirbsize = 0x40_u8 | (b & 0x03_u8)
    elsif off >= 0x60_u64 && off < 0x64_u64
      shift = ((off - 0x60_u64) * 8_u64).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
      @icw = (@icw & mask) | (b.to_u32 << shift)
    elsif off == 0x68_u64
      # ICS: bit 1 IRV is W1C; bit 0 ICB=1 triggers immediate codec verb execution!
      if (b & 0x02_u8) != 0_u8
        @ics = @ics & (0x0002_u16 ^ 0xFFFF_u16)
      end
      if (b & 0x01_u8) != 0_u8
        @irr = execute_codec_verb!(@icw)
        @ics = 0x0002_u16 # IRV=1, ICB=0
      end
    elsif off >= 0x70_u64 && off < 0x74_u64
      shift = ((off - 0x70_u64) * 8_u64).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
      @dplbase = ((@dplbase & mask) | (b.to_u32 << shift)) & 0xFFFF_FF81_u32
    elsif off >= 0x74_u64 && off < 0x78_u64
      shift = ((off - 0x74_u64) * 8_u64).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFF_FFFF_u32
      @dpubase = (@dpubase & mask) | (b.to_u32 << shift)
    end
  end

  pub def mmio_write!(addr: UInt64, len: UInt32, val: UInt64, mut mem: memory.GuestMemory)
    return unless contains?(addr)
    off = addr - @base_gpa
    n = if len > 8_u32 then 8_u64 else len.to_u64 end
    old_fmt0 = @streams[0].fmt
    old_fmt1 = @streams[1].fmt
    need_corb = false
    fmt0_dirty = false
    fmt1_dirty = false
    posbuf0_dirty = false
    posbuf1_dirty = false
    i = 0_u64
    while i < n && (off + i) < HDA_MMIO_SIZE
      b = ((val >> (i * 8_u64)) & 0xFF_u64).to_u8
      write_reg_byte!(off + i, b, mut need_corb, mut fmt0_dirty, mut fmt1_dirty, mut posbuf0_dirty, mut posbuf1_dirty)
      i += 1_u64
    end
    if posbuf0_dirty
      update_dma_pos_buf!(0_u64, mut mem)
    end
    if posbuf1_dirty
      update_dma_pos_buf!(1_u64, mut mem)
    end
    if fmt0_dirty && @streams[0].fmt != old_fmt0
      @streams[0].stream_start_ns = Clock.monotonic_ns
      @streams[0].frames_done = 0_u64
      @shm.set_capture_format!(@streams[0].sample_rate, @streams[0].channels)
    end
    if fmt1_dirty && @streams[1].fmt != old_fmt1
      @streams[1].stream_start_ns = Clock.monotonic_ns
      @streams[1].frames_done = 0_u64
      @shm.set_playback_format!(@streams[1].sample_rate, @streams[1].channels)
    end
    if need_corb
      drain_corb!(mut mem)
    end
  end

  # ==========================================================================
  # Real-Time BDL Scatter-Gather DMA Engine (`poll_audio!`)
  # ==========================================================================

  def update_dma_pos_buf!(si: UInt64, mut mem: memory.GuestMemory)
    return if (@dplbase & 1_u32) == 0_u32
    dp_gpa = (@dpubase.to_u64 << 32_u64) | (@dplbase.to_u64 & 0xFFFF_FF80_u64)
    return if dp_gpa == 0_u64
    match mem.host_ptr_for_gpa(dp_gpa + si * 8_u64, 8_u64)
      when Some(p)
        kvm_abi.mem_write_u32(p, 0_u64, @streams[si].lpib)
        kvm_abi.mem_write_u32(p, 4_u64, 0_u32)
        atomic.fence!(atomic.ORDER_RELEASE)
      when None then nil
    end
  end

  # Transfer `due_bytes` for stream `si` (0 = Input Capture, 1 = Output Playback) across BDL entries.
  # Returns true if any BDL IOC interrupt was raised.
  pub def step_stream_bytes!(si: UInt64, due_bytes: UInt64, mut mem: memory.GuestMemory) -> Bool
    return false if si >= 2_u64 || due_bytes == 0_u64
    return false unless @streams[si].running?
    cbl = @streams[si].cbl.to_u64
    bdl_base = @streams[si].bdl_gpa
    return false if cbl == 0_u64 || bdl_base == 0_u64

    lvi = (@streams[si].lvi & 0x00FF_u16).to_u32
    is_out = @streams[si].is_output
    ch = @streams[si].channels.to_u64
    cbytes = @streams[si].container_bytes
    frame_bytes = ch * cbytes
    return false if frame_bytes == 0_u64
    aligned_due = if frame_bytes == 1_u64 || frame_bytes == 2_u64 || frame_bytes == 4_u64 || frame_bytes == 8_u64 || frame_bytes == 16_u64
      hda_align_down_frame(due_bytes, frame_bytes)
    else
      (due_bytes / frame_bytes) * frame_bytes
    end
    return false if aligned_due == 0_u64

    muted = if is_out
      ((@dac_amp_left & 0x80_u8) != 0_u8) && ((@dac_amp_right & 0x80_u8) != 0_u8)
    else
      ((@adc_amp_left & 0x80_u8) != 0_u8) && ((@adc_amp_right & 0x80_u8) != 0_u8)
    end

    ioc_hit = false
    staged_pb_bytes = 0_u64
    rem = aligned_due
    guard = 0_u64
    while rem > 0_u64 && guard < 512_u64
      guard += 1_u64
      idx = @streams[si].bdl_idx
      if idx > lvi
        idx = 0_u32
        @streams[si].bdl_idx = 0_u32
        @streams[si].bdl_off = 0_u32
      end

      ent_off = hda_bdl_entry_offset(idx.to_u64)
      ent_ptr = match mem.host_ptr_for_gpa(bdl_base + ent_off, 16_u64)
        when Some(p) then p
        when None    then break
      end
      ent_addr = kvm_abi.mem_read_u64(ent_ptr, 0_u64)
      ent_len = kvm_abi.mem_read_u32(ent_ptr, 8_u64).to_u64
      ent_ioc = kvm_abi.mem_read_u32(ent_ptr, 12_u64)
      if ent_len == 0_u64
        @streams[si].bdl_idx = if idx >= lvi then 0_u32 else idx + 1_u32 end
        @streams[si].bdl_off = 0_u32
        next
      end

      boff = @streams[si].bdl_off.to_u64
      if boff >= ent_len
        @streams[si].bdl_idx = if idx >= lvi then 0_u32 else idx + 1_u32 end
        @streams[si].bdl_off = 0_u32
        next
      end

      avail_in_ent = ent_len - boff
      cur_lpib = @streams[si].lpib.to_u64
      rem_to_cbl = if cur_lpib < cbl then cbl - cur_lpib else cbl end
      chunk = if rem < avail_in_ent then rem else avail_in_ent end
      if rem_to_cbl > 0_u64 && chunk > rem_to_cbl
        chunk = rem_to_cbl
      end
      if chunk > 16384_u64
        chunk = 16384_u64
      end

      match mem.host_ptr_for_gpa(ent_addr + boff, chunk)
        when Some(gptr)
          if is_out
            if cbytes == 2_u64 && !muted
              # Native S16LE fast path (zero conversion, staged until end of tick!)
              staged_pb_bytes += @shm.write_playback_staged!(gptr, chunk)
            elsif muted
              sil = Array[UInt8].new
              out_sz = if cbytes == 4_u64 then chunk / 2_u64 else chunk end
              sil.resize!(out_sz)
              staged_pb_bytes += @shm.write_playback_staged!(sil.as_ptr, out_sz)
            elsif cbytes == 4_u64
              # Down-convert 32-bit/24-bit HDA container -> S16LE (take top 16 bits of each i32)
              samples = chunk / 4_u64
              conv = Array[UInt8].new
              conv.resize!(samples * 2_u64)
              k = 0_u64
              while k < samples
                conv[k * 2_u64] = kvm_abi.mem_read_u8(gptr, k * 4_u64 + 2_u64)
                conv[k * 2_u64 + 1_u64] = kvm_abi.mem_read_u8(gptr, k * 4_u64 + 3_u64)
                k += 1_u64
              end
              staged_pb_bytes += @shm.write_playback_staged!(conv.as_ptr, samples * 2_u64)
            else
              staged_pb_bytes += @shm.write_playback_staged!(gptr, chunk)
            end
            @playback_bytes_total += chunk
          else
            # Capture (Mic -> Guest RAM)
            if muted
              kvm_abi.mem_zero(gptr, 0_u64, chunk)
            elsif cbytes == 2_u64
              _ = @shm.read_capture!(gptr, chunk)
            elsif cbytes == 4_u64
              samples = chunk / 4_u64
              tmp = Array[UInt8].new
              tmp.resize!(samples * 2_u64)
              _ = @shm.read_capture!(tmp.as_mut_ptr, samples * 2_u64)
              k = 0_u64
              while k < samples
                kvm_abi.mem_write_u8(gptr, k * 4_u64, 0_u8)
                kvm_abi.mem_write_u8(gptr, k * 4_u64 + 1_u64, 0_u8)
                kvm_abi.mem_write_u8(gptr, k * 4_u64 + 2_u64, tmp[k * 2_u64])
                kvm_abi.mem_write_u8(gptr, k * 4_u64 + 3_u64, tmp[k * 2_u64 + 1_u64])
                k += 1_u64
              end
            else
              _ = @shm.read_capture!(gptr, chunk)
            end
            @capture_bytes_total += chunk
          end
        when None
          break
      end

      rem -= chunk
      new_boff = boff + chunk
      new_lpib = (@streams[si].lpib.to_u64 + chunk) % cbl
      @streams[si].lpib = new_lpib.to_u32

      if new_lpib == 0_u64
        # Exact cyclic buffer (CBL) wrap: always reset BDL cursor to (0, 0) so LPIB & BDL can never desync!
        if new_boff >= ent_len && (ent_ioc & 1_u32) != 0_u32
          ioc_hit = true
        end
        @streams[si].bdl_idx = 0_u32
        @streams[si].bdl_off = 0_u32
      elsif new_boff >= ent_len
        if (ent_ioc & 1_u32) != 0_u32
          ioc_hit = true
        end
        @streams[si].bdl_idx = if idx >= lvi then 0_u32 else idx + 1_u32 end
        @streams[si].bdl_off = 0_u32
      else
        @streams[si].bdl_off = new_boff.to_u32
      end
    end

    # Publish playback ring atomically once per tick (strictly frame-aligned)
    if is_out && staged_pb_bytes > 0_u64
      @shm.commit_playback!
    end
    # Update DMA Position Buffer (DPLBASE) BEFORE asserting BCIS so guest IRQ handler sees exact LPIB
    update_dma_pos_buf!(si, mut mem)
    if ioc_hit
      @streams[si].sts = @streams[si].sts | SD_STS_BCIS
      return true
    end
    false
  end

  # Real-time paced audio tick called from Hyperion's I/O reactor loop.
  # Anchors frame targets directly to stream_start_ns for zero cumulative drift vs WALCLK.
  # Returns true if any audio stream advanced or raised an interrupt.
  pub def poll_audio!(mut mem: memory.GuestMemory) -> Bool
    now = Clock.monotonic_ns
    did_work = false
    si = 0_u64
    while si < 2_u64
      ssync_held = (@ssync & (1_u32 << si.to_u32)) != 0_u32
      if @streams[si].running? && @streams[si].cbl > 0_u32 && !ssync_held
        elapsed_ns = if now > @streams[si].stream_start_ns then (now - @streams[si].stream_start_ns).to_u64 else 0_u64 end
        sr = @streams[si].sample_rate.to_u64
        ch = @streams[si].channels.to_u64
        cbytes = @streams[si].container_bytes
        frame_bytes = ch * cbytes
        if sr >= 5512_u64 && sr <= 192000_u64 && frame_bytes > 0_u64
          elapsed_sec = elapsed_ns / 1_000_000_000_u64
          elapsed_rem_ns = elapsed_ns % 1_000_000_000_u64
          if elapsed_sec > 1_000_000_u64
            @streams[si].stream_start_ns = now
            @streams[si].frames_done = 0_u64
            si += 1_u64
            next
          end
          target_frames = hda_elapsed_to_frames(elapsed_sec, elapsed_rem_ns, sr)
          if target_frames > @streams[si].frames_done
            due_frames = target_frames - @streams[si].frames_done
            # Cap burst to 20 ms so long stalls never dump huge bursts; pace down to 0.5 ms granularity
            max_frames = sr / 50_u64
            min_frames = sr / 2000_u64
            min_req = if min_frames > 0_u64 then min_frames else 1_u64 end
            if due_frames >= min_req
              if due_frames > max_frames
                due_frames = max_frames
                @streams[si].stream_start_ns = now
                @streams[si].frames_done = 0_u64
              else
                @streams[si].frames_done += due_frames
              end
              _ = step_stream_bytes!(si, due_frames * frame_bytes, mut mem)
              did_work = true
            end
          end
        end
      end
      si += 1_u64
    end
    did_work
  end
end
