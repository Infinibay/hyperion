# Hyperion — 100% Pure Demantoid VirtIO 1.2 Modern PCI Device Subsystem
#
# Zero C source files, zero QEMU compatibility/protocols/dependencies.
# Provides formally verified Split Virtqueue ring math, VirtIO 1.2 Modern PCI
# Transport, and complete VirtIO 1.2 devices for Linux, Windows & generic guests:
#   - VirtioBlk     (device_id=2):  Raw disk / RO ISO, IN/OUT/FLUSH/GET_ID/DISCARD/WRITE_ZEROES
#   - VirtioNet     (device_id=1):  Linux TAP + optional /dev/vhost-net + MAC + multiqueue
#   - VirtioChannel (device_id=3):  Multi-port virtio-serial bridged to host AF_UNIX sockets
#   - VirtioRng     (device_id=4):  Host /dev/urandom entropy DMA feeder
#   - VirtioBalloon (device_id=5):  Dynamic RAM reclaim via Linux madvise(MADV_DONTNEED)
#   - VirtioGpu2d   (device_id=16): 2D KMS boot display & scanout resource table
#   - VirtioInput   (device_id=18): Absolute tablet & keyboard evdev event rings

module HyperionVirtio

import std.os.sys
import std.io.fs as fs
import std.io.path as path
import std.sync.atomic as atomic
import kvm_abi
import fb_shm
import hdi
import qcow2
import net_pipeline

# ============================================================================
# VirtIO 1.2 Specification Constants (PCI Vendor/Device, Status, Features)
# ============================================================================

pub const VIRTIO_PCI_VENDOR_ID: UInt16 = 0x1AF4_u16
pub const VIRTIO_PCI_MODERN_DEVICE_BASE: UInt16 = 0x1040_u16

# VirtIO 1.2 Device IDs
pub const VIRTIO_DEV_NET: UInt32 = 1_u32
pub const VIRTIO_DEV_BLK: UInt32 = 2_u32
pub const VIRTIO_DEV_CONSOLE: UInt32 = 3_u32
pub const VIRTIO_DEV_RNG: UInt32 = 4_u32
pub const VIRTIO_DEV_BALLOON: UInt32 = 5_u32
pub const VIRTIO_DEV_GPU: UInt32 = 16_u32
pub const VIRTIO_DEV_INPUT: UInt32 = 18_u32

# VirtIO 1.2 Device Status Flags (Section 2.1)
pub const VIRTIO_STATUS_ACKNOWLEDGE: UInt8 = 1_u8
pub const VIRTIO_STATUS_DRIVER: UInt8 = 2_u8
pub const VIRTIO_STATUS_DRIVER_OK: UInt8 = 4_u8
pub const VIRTIO_STATUS_FEATURES_OK: UInt8 = 8_u8
pub const VIRTIO_STATUS_NEEDS_RESET: UInt8 = 64_u8
pub const VIRTIO_STATUS_FAILED: UInt8 = 128_u8

# Common Feature Bits (64-bit)
pub const VIRTIO_F_RING_INDIRECT_DESC: UInt64 = 0x10000000_u64
pub const VIRTIO_F_RING_EVENT_IDX: UInt64 = 0x20000000_u64
pub const VIRTIO_F_VERSION_1: UInt64 = 0x100000000_u64
pub const VIRTIO_F_ACCESS_PLATFORM: UInt64 = 0x200000000_u64
pub const VIRTIO_F_RING_PACKED: UInt64 = 0x400000000_u64

# Split Virtqueue Descriptor Flags (Section 2.7.5)
pub const VIRTQ_DESC_F_NEXT: UInt16 = 1_u16
pub const VIRTQ_DESC_F_WRITE: UInt16 = 2_u16
pub const VIRTQ_DESC_F_INDIRECT: UInt16 = 4_u16

# ISR Status Bits (Section 4.1.4.5)
pub const VIRTIO_ISR_QUEUE: UInt8 = 1_u8
pub const VIRTIO_ISR_CONFIG: UInt8 = 2_u8

# VirtIO 1.2 Modern PCI BAR MMIO Window Layout (4 KiB per capability region)
pub const VIRTIO_MMIO_COMMON_OFF: UInt64 = 0x0000_u64
pub const VIRTIO_MMIO_NOTIFY_OFF: UInt64 = 0x1000_u64
pub const VIRTIO_MMIO_ISR_OFF: UInt64 = 0x2000_u64
pub const VIRTIO_MMIO_DEVICE_OFF: UInt64 = 0x3000_u64
pub const VIRTIO_MMIO_NOTIFY_MULTIPLIER: UInt32 = 4_u32

# VirtIO Block Feature & Request Constants (Section 5.2)
pub const VIRTIO_BLK_F_SIZE_MAX: UInt64 = 2_u64
pub const VIRTIO_BLK_F_SEG_MAX: UInt64 = 4_u64
pub const VIRTIO_BLK_F_RO: UInt64 = 32_u64
pub const VIRTIO_BLK_F_BLK_SIZE: UInt64 = 64_u64
pub const VIRTIO_BLK_F_FLUSH: UInt64 = 512_u64
pub const VIRTIO_BLK_F_DISCARD: UInt64 = 8192_u64
pub const VIRTIO_BLK_F_WRITE_ZEROES: UInt64 = 16384_u64

pub const VIRTIO_BLK_T_IN: UInt32 = 0_u32
pub const VIRTIO_BLK_T_OUT: UInt32 = 1_u32
pub const VIRTIO_BLK_T_FLUSH: UInt32 = 4_u32
pub const VIRTIO_BLK_T_GET_ID: UInt32 = 8_u32
pub const VIRTIO_BLK_T_DISCARD: UInt32 = 11_u32
pub const VIRTIO_BLK_T_WRITE_ZEROES: UInt32 = 13_u32

pub const VIRTIO_BLK_S_OK: UInt8 = 0_u8
pub const VIRTIO_BLK_S_IOERR: UInt8 = 1_u8
pub const VIRTIO_BLK_S_UNSUPP: UInt8 = 2_u8

# VirtIO Net Feature & Status Constants (Section 5.1)
pub const VIRTIO_NET_F_CSUM: UInt64 = 1_u64
pub const VIRTIO_NET_F_GUEST_CSUM: UInt64 = 2_u64
pub const VIRTIO_NET_F_MAC: UInt64 = 32_u64
pub const VIRTIO_NET_F_GUEST_TSO4: UInt64 = 128_u64
pub const VIRTIO_NET_F_GUEST_TSO6: UInt64 = 256_u64
pub const VIRTIO_NET_F_GUEST_ECN: UInt64 = 512_u64
pub const VIRTIO_NET_F_GUEST_UFO: UInt64 = 1024_u64
pub const VIRTIO_NET_F_HOST_TSO4: UInt64 = 2048_u64
pub const VIRTIO_NET_F_HOST_TSO6: UInt64 = 4096_u64
pub const VIRTIO_NET_F_HOST_ECN: UInt64 = 8192_u64
pub const VIRTIO_NET_F_HOST_UFO: UInt64 = 16384_u64
pub const VIRTIO_NET_F_MRG_RXBUF: UInt64 = 32768_u64
pub const VIRTIO_NET_F_STATUS: UInt64 = 65536_u64
pub const VIRTIO_NET_F_CTRL_VQ: UInt64 = 131072_u64
pub const VIRTIO_NET_F_CTRL_VLAN: UInt64 = 524288_u64
pub const VIRTIO_NET_F_MQ: UInt64 = 4194304_u64
pub const VIRTIO_NET_S_LINK_UP: UInt16 = 1_u16
pub const VIRTIO_NET_HDR_SIZE: UInt64 = 12_u64
pub const VIRTIO_NET_OK: UInt8 = 0_u8
pub const VIRTIO_NET_ERR: UInt8 = 1_u8
pub const VIRTIO_NET_CTRL_MAC: UInt8 = 1_u8
pub const VIRTIO_NET_CTRL_MAC_ADDR_SET: UInt8 = 1_u8
pub const VIRTIO_NET_CTRL_VLAN: UInt8 = 2_u8
pub const VIRTIO_NET_CTRL_VLAN_ADD: UInt8 = 0_u8
pub const VIRTIO_NET_CTRL_VLAN_DEL: UInt8 = 1_u8
pub const VIRTIO_NET_CTRL_MQ: UInt8 = 4_u8
pub const VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET: UInt8 = 0_u8

# VirtIO Channel / Multiport Serial Constants (Section 5.3)
pub const VIRTIO_CONSOLE_F_SIZE: UInt64 = 1_u64
pub const VIRTIO_CONSOLE_F_MULTIPORT: UInt64 = 2_u64
pub const VIRTIO_CONSOLE_DEVICE_READY: UInt16 = 0_u16
pub const VIRTIO_CONSOLE_DEVICE_ADD: UInt16 = 1_u16
pub const VIRTIO_CONSOLE_PORT_ADD: UInt16 = 1_u16
pub const VIRTIO_CONSOLE_DEVICE_REMOVE: UInt16 = 2_u16
pub const VIRTIO_CONSOLE_PORT_READY: UInt16 = 3_u16
pub const VIRTIO_CONSOLE_CONSOLE_PORT: UInt16 = 4_u16
pub const VIRTIO_CONSOLE_RESIZE: UInt16 = 5_u16
pub const VIRTIO_CONSOLE_PORT_OPEN: UInt16 = 6_u16
pub const VIRTIO_CONSOLE_PORT_NAME: UInt16 = 7_u16

# VirtIO Balloon Feature Constants (Section 5.5)
pub const VIRTIO_BALLOON_F_MUST_TELL_HOST: UInt64 = 1_u64
pub const VIRTIO_BALLOON_F_DEFLATE_ON_OOM: UInt64 = 4_u64

# VirtIO Input Constants (Section 5.8 + Linux evdev codes)
pub const VIRTIO_INPUT_CFG_UNSET: UInt8 = 0x00_u8
pub const VIRTIO_INPUT_CFG_ID_NAME: UInt8 = 0x01_u8
pub const VIRTIO_INPUT_CFG_ID_SERIAL: UInt8 = 0x02_u8
pub const VIRTIO_INPUT_CFG_ID_DEVIDS: UInt8 = 0x03_u8
pub const VIRTIO_INPUT_CFG_PROP_BITS: UInt8 = 0x10_u8
pub const VIRTIO_INPUT_CFG_EV_BITS: UInt8 = 0x11_u8
pub const VIRTIO_INPUT_CFG_ABS_INFO: UInt8 = 0x12_u8

pub const EV_SYN: UInt16 = 0x00_u16
pub const EV_KEY: UInt16 = 0x01_u16
pub const EV_REL: UInt16 = 0x02_u16
pub const EV_ABS: UInt16 = 0x03_u16
pub const EV_LED: UInt16 = 0x11_u16
pub const EV_REP: UInt16 = 0x14_u16
pub const SYN_REPORT: UInt16 = 0x00_u16
pub const REL_X: UInt16 = 0x00_u16
pub const REL_Y: UInt16 = 0x01_u16
pub const REL_HWHEEL: UInt16 = 0x06_u16
pub const REL_WHEEL: UInt16 = 0x08_u16
pub const ABS_X: UInt16 = 0x00_u16
pub const ABS_Y: UInt16 = 0x01_u16
pub const BTN_LEFT: UInt16 = 0x110_u16
pub const BTN_RIGHT: UInt16 = 0x111_u16
pub const BTN_MIDDLE: UInt16 = 0x112_u16
pub const BTN_SIDE: UInt16 = 0x113_u16
pub const BTN_EXTRA: UInt16 = 0x114_u16
pub const VIRTIO_INPUT_ABS_MAX: UInt32 = 32767_u32

# VirtIO GPU 2D Constants (Section 5.7)
pub const VIRTIO_GPU_F_EDID: UInt64 = 2_u64
pub const VIRTIO_GPU_EVENT_DISPLAY: UInt32 = 1_u32

pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: UInt32 = 0x0100_u32
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: UInt32 = 0x0101_u32
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: UInt32 = 0x0102_u32
pub const VIRTIO_GPU_CMD_SET_SCANOUT: UInt32 = 0x0103_u32
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: UInt32 = 0x0104_u32
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: UInt32 = 0x0105_u32
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: UInt32 = 0x0106_u32
pub const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: UInt32 = 0x0107_u32
pub const VIRTIO_GPU_CMD_GET_EDID: UInt32 = 0x010A_u32
pub const VIRTIO_GPU_CMD_UPDATE_CURSOR: UInt32 = 0x0300_u32
pub const VIRTIO_GPU_CMD_MOVE_CURSOR: UInt32 = 0x0301_u32

pub const VIRTIO_GPU_RESP_OK_NODATA: UInt32 = 0x1100_u32
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: UInt32 = 0x1101_u32
pub const VIRTIO_GPU_RESP_OK_EDID: UInt32 = 0x1104_u32
pub const VIRTIO_GPU_RESP_ERR_UNSPEC: UInt32 = 0x1200_u32
pub const VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY: UInt32 = 0x1201_u32
pub const VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID: UInt32 = 0x1202_u32
pub const VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID: UInt32 = 0x1203_u32
pub const VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER: UInt32 = 0x1205_u32

pub const VIRTIO_GPU_FLAG_FENCE: UInt32 = 1_u32
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: UInt32 = 1_u32
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: UInt32 = 2_u32
pub const VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM: UInt32 = 67_u32
pub const VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM: UInt32 = 68_u32
pub const VIRTIO_GPU_MAX_SCANOUTS: UInt32 = 16_u32

# ============================================================================
# 1. Formally Verified Split Virtqueue Ring Math & DMA Bounds Kernels
# ============================================================================

# Power-of-2 ring wrap mask: `qsize - 1` for VirtIO queues (1..=32768).
pub verified total def vq_ring_mask(qsize: UInt64) -> res: UInt64
  requires qsize >= 1 && qsize <= 32768
  ensures  res == qsize - 1 && res < qsize && res <= 32767

  qsize - 1_u64
end

# Wraps monotonic 16/64-bit virtqueue ring index into `[0, qsize)`.
pub verified total def vq_slot_index(idx: UInt64, qsize: UInt64) -> res: UInt64
  requires qsize >= 1 && qsize <= 32768
  ensures  res < qsize && res == idx % qsize

  idx % qsize
end

# Overflow-safe byte address of descriptor `idx` in `struct virtq_desc[qsize]` (16 bytes each).
pub verified total def vq_desc_offset(desc_addr: UInt64, idx: UInt64) -> res: UInt64
  requires idx < 32768
  requires desc_addr <= UInt64::MAX - 524288
  ensures  res == desc_addr + idx * 16
  ensures  res >= desc_addr && res + 16 <= desc_addr + 524288

  desc_addr + idx * 16_u64
end

# Overflow-safe byte address of `avail.ring[slot]` (`avail_addr + 4 + slot * 2`).
pub verified total def vq_avail_ring_offset(avail_addr: UInt64, slot: UInt64) -> res: UInt64
  requires slot < 32768
  requires avail_addr <= UInt64::MAX - 65540
  ensures  res == avail_addr + 4 + slot * 2
  ensures  res >= avail_addr + 4 && res + 2 <= avail_addr + 65540

  avail_addr + 4_u64 + slot * 2_u64
end

# Overflow-safe byte address of `used.ring[slot]` (`used_addr + 4 + slot * 8`).
pub verified total def vq_used_elem_offset(used_addr: UInt64, slot: UInt64) -> res: UInt64
  requires slot < 32768
  requires used_addr <= UInt64::MAX - 262148
  ensures  res == used_addr + 4 + slot * 8
  ensures  res >= used_addr + 4 && res + 8 <= used_addr + 262148

  used_addr + 4_u64 + slot * 8_u64
end

# Overflow-safe guest physical span containment predicate: `[gpa, gpa + len) ⊆ [span_base, span_base + span_size)`.
pub verified total def vq_span_contains?(gpa: UInt64, len: UInt64, span_base: UInt64, span_size: UInt64) -> res: Bool
  ensures res == (gpa >= span_base && (gpa - span_base) <= span_size && len <= span_size - (gpa - span_base))

  return false if gpa < span_base
  off = gpa - span_base
  off <= span_size && len <= span_size - off
end

# Overflow-safe translation from guest physical address to host buffer byte offset.
pub verified total def vq_gpa_to_offset(gpa: UInt64, len: UInt64, span_base: UInt64, span_size: UInt64) -> res: UInt64?
  ensures match res
    when Some(off) then gpa >= span_base && off == gpa - span_base && off <= span_size && len <= span_size - off
    when None      then gpa < span_base || (gpa - span_base) > span_size || len > span_size - (gpa - span_base)
  end

  return nil if gpa < span_base
  off = gpa - span_base
  return nil if off > span_size || len > span_size - off
  Some(off)
end

# Overflow-safe 512-byte sector-to-byte offset check for VirtioBlk requests.
pub verified total def vq_sector_byte_offset(sector: UInt64, capacity_bytes: UInt64) -> res: UInt64?
  ensures match res
    when Some(off) then sector <= UInt64::MAX / 512 && off == sector * 512 && off <= capacity_bytes
    when None      then sector > UInt64::MAX / 512 || sector * 512 > capacity_bytes
  end

  return nil if sector > UInt64::MAX / 512_u64
  off = sector * 512_u64
  return nil if off > capacity_bytes
  Some(off)
end

# Overflow-safe dual-slot guest physical containment check (low RAM < 3 GiB + high RAM >= 4 GiB).
pub verified total def vq_dual_span_contains?(
  gpa: UInt64,
  len: UInt64,
  low_base: UInt64,
  low_size: UInt64,
  high_base: UInt64,
  high_size: UInt64
) -> res: Bool
  ensures res == (vq_span_contains?(gpa, len, low_base, low_size) || (high_size > 0 && vq_span_contains?(gpa, len, high_base, high_size)))

  vq_span_contains?(gpa, len, low_base, low_size) || (high_size > 0_u64 && vq_span_contains?(gpa, len, high_base, high_size))
end

# Runtime check that a VirtIO queue size is a power of 2 in `1..=32768`.
pub def vq_power_of_two?(qsize: UInt64) -> Bool
  qsize >= 1_u64 && qsize <= 32768_u64 && (qsize & (qsize - 1_u64)) == 0_u64
end

# ============================================================================
# 2. Guest DMA Memory Span (`VirtioMemSpan` — Dual Low + High RAM Support)
# ============================================================================

pub struct VirtioMemSpan
  base: RawPtr
  gpa_base: UInt64
  size: UInt64
  high_ptr: RawPtr
  high_gpa: UInt64
  high_size: UInt64
end

impl VirtioMemSpan
  pub def from_raw(base: RawPtr, gpa_base: UInt64, size: UInt64) -> VirtioMemSpan
    VirtioMemSpan.new(
      base: base,
      gpa_base: gpa_base,
      size: size,
      high_ptr: Ffi.null,
      high_gpa: 0_u64,
      high_size: 0_u64
    )
  end

  pub def from_dual(
    low_ptr: RawPtr,
    low_gpa: UInt64,
    low_size: UInt64,
    high_ptr: RawPtr,
    high_gpa: UInt64,
    high_size: UInt64
  ) -> VirtioMemSpan
    VirtioMemSpan.new(
      base: low_ptr,
      gpa_base: low_gpa,
      size: low_size,
      high_ptr: high_ptr,
      high_gpa: high_gpa,
      high_size: high_size
    )
  end

  pub def empty -> VirtioMemSpan
    VirtioMemSpan.new(
      base: Ffi.null,
      gpa_base: 0_u64,
      size: 0_u64,
      high_ptr: Ffi.null,
      high_gpa: 0_u64,
      high_size: 0_u64
    )
  end

  pub def has_low? -> Bool = !Ffi.null?(@base) && @size > 0_u64
  pub def has_high? -> Bool = !Ffi.null?(@high_ptr) && @high_size > 0_u64
  pub def valid? -> Bool = has_low? || has_high?

  pub def contains?(gpa: UInt64, len: UInt64) -> Bool
    low_ok = has_low? && vq_span_contains?(gpa, len, @gpa_base, @size)
    return true if low_ok
    has_high? && vq_span_contains?(gpa, len, @high_gpa, @high_size)
  end

  pub def translate(gpa: UInt64, len: UInt64) -> UInt64?
    return nil if !has_low?
    vq_gpa_to_offset(gpa, len, @gpa_base, @size)
  end

  pub def host_ptr(gpa: UInt64, len: UInt64) -> RawPtr?
    if has_low?
      off_opt = vq_gpa_to_offset(gpa, len, @gpa_base, @size)
      if off_opt.some?
        return Some(kvm_abi.ptr_offset(@base, off_opt))
      end
    end
    if has_high?
      hoff_opt = vq_gpa_to_offset(gpa, len, @high_gpa, @high_size)
      if hoff_opt.some?
        return Some(kvm_abi.ptr_offset(@high_ptr, hoff_opt))
      end
    end
    nil
  end

  pub def translate_gpa(gpa: UInt64, len: UInt64) -> RawPtr?
    host_ptr(gpa, len)
  end

  pub def read_u8(gpa: UInt64) -> UInt8?
    p = host_ptr(gpa, 1_u64) or return nil
    Some(kvm_abi.mem_read_u8(p, 0_u64))
  end

  pub def read_u16(gpa: UInt64) -> UInt16?
    p = host_ptr(gpa, 2_u64) or return nil
    Some(kvm_abi.mem_read_u16(p, 0_u64))
  end

  pub def read_u32(gpa: UInt64) -> UInt32?
    p = host_ptr(gpa, 4_u64) or return nil
    Some(kvm_abi.mem_read_u32(p, 0_u64))
  end

  pub def read_u64(gpa: UInt64) -> UInt64?
    p = host_ptr(gpa, 8_u64) or return nil
    Some(kvm_abi.mem_read_u64(p, 0_u64))
  end

  pub def write_u8(gpa: UInt64, val: UInt8) -> Bool
    p = host_ptr(gpa, 1_u64) or return false
    kvm_abi.mem_write_u8(p, 0_u64, val)
    true
  end

  pub def write_u16(gpa: UInt64, val: UInt16) -> Bool
    p = host_ptr(gpa, 2_u64) or return false
    kvm_abi.mem_write_u16(p, 0_u64, val)
    true
  end

  pub def write_u32(gpa: UInt64, val: UInt32) -> Bool
    p = host_ptr(gpa, 4_u64) or return false
    kvm_abi.mem_write_u32(p, 0_u64, val)
    true
  end

  pub def write_u64(gpa: UInt64, val: UInt64) -> Bool
    p = host_ptr(gpa, 8_u64) or return false
    kvm_abi.mem_write_u64(p, 0_u64, val)
    true
  end

  pub def read_bytes(gpa: UInt64, len: UInt64) -> Array[UInt8]?
    out = Array[UInt8].new
    return Some(out) if len == 0_u64
    p = host_ptr(gpa, len) or return nil
    out.resize!(len)
    kvm_abi.mem_copy(out.as_mut_ptr, 0_u64, p, 0_u64, len)
    Some(out)
  end

  pub def write_bytes(gpa: UInt64, data: Array[UInt8]) -> Bool
    len = data.size
    return true if len == 0_u64
    p = host_ptr(gpa, len) or return false
    kvm_abi.mem_copy(p, 0_u64, data.as_ptr, 0_u64, len)
    true
  end

  pub def write_slice(gpa: UInt64, data: Array[UInt8], src_off: UInt64, len: UInt64) -> Bool
    return true if len == 0_u64
    return false if src_off > data.size || len > data.size - src_off
    p = host_ptr(gpa, len) or return false
    kvm_abi.mem_copy(p, 0_u64, data.as_ptr, src_off, len)
    true
  end

  pub def zero(gpa: UInt64, len: UInt64) -> Bool
    return true if len == 0_u64
    p = host_ptr(gpa, len) or return false
    kvm_abi.mem_zero(p, 0_u64, len)
    true
  end
end

# ============================================================================
# Little-Endian Byte Array Helpers (Pure Demantoid)
# ============================================================================

def buf_read_u16_le(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if off + 2_u64 > buf.size
  b0 = buf[off].to_u16
  b1 = buf[off + 1_u64].to_u16
  b0 | (b1 << 8_u16)
end

def buf_read_u32_le(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  b0 = buf[off].to_u32
  b1 = buf[off + 1_u64].to_u32
  b2 = buf[off + 2_u64].to_u32
  b3 = buf[off + 3_u64].to_u32
  b0 | (b1 << 8_u32) | (b2 << 16_u32) | (b3 << 24_u32)
end

def buf_read_u64_le(buf: Array[UInt8], off: UInt64) -> UInt64
  return 0_u64 if off + 8_u64 > buf.size
  lo = buf_read_u32_le(buf, off).to_u64
  hi = buf_read_u32_le(buf, off + 4_u64).to_u64
  lo | (hi << 32_u64)
end

def buf_push_u16_le!(mut buf: Array[UInt8], v: UInt16)
  buf.push!((v & 0xFF_u16).to_u8)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
end

def buf_push_u32_le!(mut buf: Array[UInt8], v: UInt32)
  buf.push!((v & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
end

def buf_push_u64_le!(mut buf: Array[UInt8], v: UInt64)
  buf_push_u32_le!(mut buf, (v & 0xFFFFFFFF_u64).to_u32)
  buf_push_u32_le!(mut buf, ((v >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
end

def buf_write_u32_le!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  return if off + 4_u64 > buf.size
  buf[off] = (v & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((v >> 24_u32) & 0xFF_u32).to_u8
end

def buf_read_sized(buf: Array[UInt8], off: UInt64, size: UInt32) -> UInt64
  if size == 1_u32
    if off < buf.size then buf[off].to_u64 else 0_u64 end
  elsif size == 2_u32
    buf_read_u16_le(buf, off).to_u64
  elsif size == 4_u32
    buf_read_u32_le(buf, off).to_u64
  elsif size == 8_u32
    buf_read_u64_le(buf, off)
  else
    0_u64
  end
end

def bytes_to_string(data: Array[UInt8]) -> String
  return "".to_string if data.size == 0_u64
  mut sb = String.with_capacity(data.size)
  i = 0_u64
  while i < data.size
    sb.push_byte!(data[i])
    i += 1_u64
  end
  sb
end

def str_to_byte_array(s: StrView) -> Array[UInt8]
  b = s.as_bytes
  out = Array[UInt8].new
  i = 0_u64
  while i < b.size
    out.push!(b[i])
    i += 1_u64
  end
  out
end

# ============================================================================
# 3. Split Virtqueue Descriptor Walker & VirtIO 1.2 Modern PCI Transport
# ============================================================================

pub struct VirtqDesc
  addr: UInt64
  len: UInt32
  flags: UInt16
  next_idx: UInt16
end

impl VirtqDesc
  pub def has_next? -> Bool = (@flags & VIRTQ_DESC_F_NEXT) != 0_u16
  pub def is_write? -> Bool = (@flags & VIRTQ_DESC_F_WRITE) != 0_u16
  pub def is_indirect? -> Bool = (@flags & VIRTQ_DESC_F_INDIRECT) != 0_u16
end

pub struct VirtqChain
  head_idx: UInt16
  descs: Array[VirtqDesc]
end

impl VirtqChain
  pub def count -> UInt64 = @descs.size

  pub def readable_len -> UInt64
    total = 0_u64
    i = 0_u64
    while i < @descs.size
      d = @descs[i]
      if !d.is_write?
        total += d.len.to_u64
      end
      i += 1_u64
    end
    total
  end

  pub def writable_len -> UInt64
    total = 0_u64
    i = 0_u64
    while i < @descs.size
      d = @descs[i]
      if d.is_write?
        total += d.len.to_u64
      end
      i += 1_u64
    end
    total
  end

  # Reads all device-readable descriptors concatenated into a host byte array.
  pub def read_all(mem: VirtioMemSpan) -> Array[UInt8]
    out = Array[UInt8].new
    i = 0_u64
    while i < @descs.size
      d = @descs[i]
      if !d.is_write? && d.len > 0_u32
        chunk_opt = mem.read_bytes(d.addr, d.len.to_u64)
        if chunk_opt.some?
          chunk = chunk_opt
          j = 0_u64
          while j < chunk.size
            out.push!(chunk[j])
            j += 1_u64
          end
        end
      end
      i += 1_u64
    end
    out
  end

  # Writes `data` sequentially across all device-writable descriptors.
  pub def write_all(mem: VirtioMemSpan, data: Array[UInt8]) -> UInt32
    write_slice_from(mem, data, 0_u64, data.size)
  end

  # Writes up to `max_len` bytes of `data[data_off..]` across device-writable descriptors.
  pub def write_slice_from(mem: VirtioMemSpan, data: Array[UInt8], data_off: UInt64, max_len: UInt64) -> UInt32
    return 0_u32 if data_off >= data.size || max_len == 0_u64
    avail_data = data.size - data_off
    target = if max_len < avail_data then max_len else avail_data end
    written = 0_u64
    i = 0_u64
    while i < @descs.size && written < target
      d = @descs[i]
      if d.is_write? && d.len > 0_u32
        rem = target - written
        cap = d.len.to_u64
        n = if rem < cap then rem else cap end
        if !mem.write_slice(d.addr, data, data_off + written, n)
          break
        end
        written += n
      end
      i += 1_u64
    end
    written.to_u32
  end
end

pub struct VirtQueue
  index: UInt16
  max_size: UInt16
  size: UInt16
  msix_vector: UInt16
  enabled: Bool
  notify_off: UInt16
  desc_addr: UInt64
  avail_addr: UInt64
  used_addr: UInt64
  last_avail_idx: UInt16
  used_idx: UInt16
end

impl VirtQueue
  pub def create(index: UInt16, max_size: UInt16) -> VirtQueue
    sz = if vq_power_of_two?(max_size.to_u64) then max_size else 256_u16 end
    VirtQueue.new(
      index: index,
      max_size: sz,
      size: sz,
      msix_vector: 0xFFFF_u16,
      enabled: false,
      notify_off: index,
      desc_addr: 0_u64,
      avail_addr: 0_u64,
      used_addr: 0_u64,
      last_avail_idx: 0_u16,
      used_idx: 0_u16
    )
  end

  pub def reset!
    @size = @max_size
    @msix_vector = 0xFFFF_u16
    @enabled = false
    @desc_addr = 0_u64
    @avail_addr = 0_u64
    @used_addr = 0_u64
    @last_avail_idx = 0_u16
    @used_idx = 0_u16
  end

  pub def ready? -> Bool
    @enabled &&
      vq_power_of_two?(@size.to_u64) &&
      @desc_addr != 0_u64 &&
      @avail_addr != 0_u64 &&
      @used_addr != 0_u64
  end

  pub def has_avail?(mem: VirtioMemSpan) -> Bool
    avail_count(mem) > 0_u16
  end

  pub def avail_count(mem: VirtioMemSpan) -> UInt16
    return 0_u16 if !ready?
    return 0_u16 if @avail_addr > UInt64::MAX - 4_u64
    avail_idx = mem.read_u16(@avail_addr + 2_u64) or return 0_u16
    ((avail_idx.to_u32 - @last_avail_idx.to_u32) & 0xFFFF_u32).to_u16
  end

  # Reads one descriptor entry from a descriptor table at `table_addr`.
  def read_desc_at(mem: VirtioMemSpan, table_addr: UInt64, idx: UInt64) -> VirtqDesc?
    return nil if idx >= 32768_u64 || table_addr > UInt64::MAX - 524288_u64
    off = vq_desc_offset(table_addr, idx)
    addr = mem.read_u64(off) or return nil
    len = mem.read_u32(off + 8_u64) or return nil
    flags = mem.read_u16(off + 12_u64) or return nil
    next_i = mem.read_u16(off + 14_u64) or return nil
    Some(VirtqDesc.new(addr: addr, len: len, flags: flags, next_idx: next_i))
  end

  # Pops the next available descriptor chain from guest RAM (supports NEXT & INDIRECT).
  pub def pop_avail!(mem: VirtioMemSpan) -> VirtqChain?
    return nil if !ready?
    qsize = @size.to_u64
    return nil if qsize == 0_u64 || qsize > 32768_u64
    return nil if @avail_addr > UInt64::MAX - 65540_u64

    avail_idx = mem.read_u16(@avail_addr + 2_u64) or return nil
    return nil if avail_idx == @last_avail_idx
    atomic.fence!(atomic.ORDER_ACQUIRE)

    slot = vq_slot_index(@last_avail_idx.to_u64, qsize)
    ring_addr = vq_avail_ring_offset(@avail_addr, slot)
    head_idx = mem.read_u16(ring_addr) or return nil
    return nil if head_idx.to_u64 >= qsize

    @last_avail_idx = ((@last_avail_idx.to_u32 + 1_u32) & 0xFFFF_u32).to_u16

    descs = Array[VirtqDesc].new
    cur = head_idx.to_u64
    steps = 0_u64
    while steps < qsize
      d = read_desc_at(mem, @desc_addr, cur) or return nil
      if d.is_indirect?
        # Expand indirect descriptor table
        ind_count = (d.len / 16_u32).to_u64
        return nil if ind_count == 0_u64 || ind_count > 32768_u64
        ind_cur = 0_u64
        ind_steps = 0_u64
        while ind_steps < ind_count
          id = read_desc_at(mem, d.addr, ind_cur) or return nil
          descs.push!(id)
          break if !id.has_next?
          ind_cur = id.next_idx.to_u64
          return nil if ind_cur >= ind_count
          ind_steps += 1_u64
        end
        break
      else
        descs.push!(d)
        break if !d.has_next?
        cur = d.next_idx.to_u64
        return nil if cur >= qsize
      end
      steps += 1_u64
    end

    Some(VirtqChain.new(head_idx: head_idx, descs: descs))
  end

  # Writes a completed descriptor chain head + byte length into the Used Ring.
  pub def push_used!(mem: VirtioMemSpan, head_idx: UInt16, len: UInt32) -> Bool
    return false if !ready?
    qsize = @size.to_u64
    return false if qsize == 0_u64 || qsize > 32768_u64
    return false if @used_addr > UInt64::MAX - 262148_u64

    slot = vq_slot_index(@used_idx.to_u64, qsize)
    elem_addr = vq_used_elem_offset(@used_addr, slot)
    return false if !mem.write_u32(elem_addr, head_idx.to_u32)
    return false if !mem.write_u32(elem_addr + 4_u64, len)

    @used_idx = ((@used_idx.to_u32 + 1_u32) & 0xFFFF_u32).to_u16
    atomic.fence!(atomic.ORDER_RELEASE)
    mem.write_u16(@used_addr + 2_u64, @used_idx)
  end
end

pub struct VirtioTransport
  device_id: UInt32
  device_features: UInt64
  driver_features: UInt64
  device_feature_select: UInt32
  driver_feature_select: UInt32
  msix_config: UInt16
  device_status: UInt8
  config_generation: UInt8
  queue_select: UInt16
  isr_status: UInt8
  irq_pending: Bool
  queues: Array[VirtQueue]
end

impl VirtioTransport
  pub def create(device_id: UInt32, features: UInt64, num_queues: UInt16, default_qsize: UInt16 = 256_u16) -> VirtioTransport
    qs = Array[VirtQueue].new
    i = 0_u16
    while i < num_queues
      qs.push!(VirtQueue.create(i, default_qsize))
      i += 1_u16
    end
    VirtioTransport.new(
      device_id: device_id,
      device_features: features | VIRTIO_F_VERSION_1 | VIRTIO_F_RING_INDIRECT_DESC,
      driver_features: 0_u64,
      device_feature_select: 0_u32,
      driver_feature_select: 0_u32,
      msix_config: 0xFFFF_u16,
      device_status: 0_u8,
      config_generation: 0_u8,
      queue_select: 0_u16,
      isr_status: 0_u8,
      irq_pending: false,
      queues: qs
    )
  end

  pub def pci_device_id -> UInt16
    (VIRTIO_PCI_MODERN_DEVICE_BASE.to_u32 + @device_id).to_u16
  end

  pub def num_queues -> UInt16 = @queues.size.to_u16
  pub def driver_ok? -> Bool = (@device_status & VIRTIO_STATUS_DRIVER_OK) != 0_u8
  pub def features_ok? -> Bool = (@device_status & VIRTIO_STATUS_FEATURES_OK) != 0_u8
  pub def feature_negotiated?(bit: UInt64) -> Bool = (@driver_features & bit) != 0_u64

  pub def reset!
    @driver_features = 0_u64
    @device_feature_select = 0_u32
    @driver_feature_select = 0_u32
    @msix_config = 0xFFFF_u16
    @device_status = 0_u8
    @queue_select = 0_u16
    @isr_status = 0_u8
    @irq_pending = false
    i = 0_u64
    while i < @queues.size
      @queues[i].reset!
      i += 1_u64
    end
  end

  pub def raise_queue_irq!
    @isr_status = @isr_status | VIRTIO_ISR_QUEUE
    @irq_pending = true
  end

  pub def raise_config_irq!
    @config_generation = ((@config_generation.to_u32 + 1_u32) & 0xFF_u32).to_u8
    @isr_status = @isr_status | VIRTIO_ISR_CONFIG
    @irq_pending = true
  end

  # Reading the VirtIO PCI ISR status register clears it per VirtIO 1.2 Section 4.1.4.5.
  pub def ack_isr! -> UInt8
    val = @isr_status
    @isr_status = 0_u8
    @irq_pending = false
    val
  end

  pub def take_irq_pending! -> Bool
    p = @irq_pending
    @irq_pending = false
    p
  end

  # Level-triggered INTx state (asserted while ISR != 0; cleared on ISR read).
  pub def irq_asserted? -> Bool = @isr_status != 0_u8

  # Direct queue setup helper (convenient for tests & direct initialization).
  pub def configure_queue!(qidx: UInt16, size: UInt16, desc: UInt64, avail: UInt64, used: UInt64) -> Bool
    return false if qidx.to_u64 >= @queues.size
    return false if !vq_power_of_two?(size.to_u64) || size > @queues[qidx.to_u64].max_size
    @queues[qidx.to_u64].size = size
    @queues[qidx.to_u64].desc_addr = desc
    @queues[qidx.to_u64].avail_addr = avail
    @queues[qidx.to_u64].used_addr = used
    @queues[qidx.to_u64].enabled = true
    true
  end

  # VirtIO 1.2 Common Config Read (supports any 1/2/4/8-byte read in offsets 0x00..0x37)
  pub def common_read(offset: UInt64, size: UInt32) -> UInt64
    qvalid = @queue_select.to_u64 < @queues.size
    qidx = @queue_select.to_u64

    dev_feat = if @device_feature_select == 0_u32
      (@device_features & 0xFFFFFFFF_u64).to_u32
    elsif @device_feature_select == 1_u32
      ((@device_features >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    else
      0_u32
    end

    drv_feat = if @driver_feature_select == 0_u32
      (@driver_features & 0xFFFFFFFF_u64).to_u32
    elsif @driver_feature_select == 1_u32
      ((@driver_features >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    else
      0_u32
    end

    q_size = if qvalid then @queues[qidx].size else 0_u16 end
    q_msix = if qvalid then @queues[qidx].msix_vector else 0xFFFF_u16 end
    q_en = if qvalid && @queues[qidx].enabled then 1_u16 else 0_u16 end
    q_noff = if qvalid then @queues[qidx].notify_off else 0_u16 end
    q_desc = if qvalid then @queues[qidx].desc_addr else 0_u64 end
    q_avail = if qvalid then @queues[qidx].avail_addr else 0_u64 end
    q_used = if qvalid then @queues[qidx].used_addr else 0_u64 end

    reg = Array[UInt8].new
    reg.resize!(56_u64)
    buf_write_u32_le!(mut reg, 0x00_u64, @device_feature_select)
    buf_write_u32_le!(mut reg, 0x04_u64, dev_feat)
    buf_write_u32_le!(mut reg, 0x08_u64, @driver_feature_select)
    buf_write_u32_le!(mut reg, 0x0C_u64, drv_feat)
    reg[0x10] = (@msix_config & 0xFF_u16).to_u8
    reg[0x11] = ((@msix_config >> 8_u16) & 0xFF_u16).to_u8
    nq = @queues.size.to_u16
    reg[0x12] = (nq & 0xFF_u16).to_u8
    reg[0x13] = ((nq >> 8_u16) & 0xFF_u16).to_u8
    reg[0x14] = @device_status
    reg[0x15] = @config_generation
    reg[0x16] = (@queue_select & 0xFF_u16).to_u8
    reg[0x17] = ((@queue_select >> 8_u16) & 0xFF_u16).to_u8
    reg[0x18] = (q_size & 0xFF_u16).to_u8
    reg[0x19] = ((q_size >> 8_u16) & 0xFF_u16).to_u8
    reg[0x1A] = (q_msix & 0xFF_u16).to_u8
    reg[0x1B] = ((q_msix >> 8_u16) & 0xFF_u16).to_u8
    reg[0x1C] = (q_en & 0xFF_u16).to_u8
    reg[0x1D] = ((q_en >> 8_u16) & 0xFF_u16).to_u8
    reg[0x1E] = (q_noff & 0xFF_u16).to_u8
    reg[0x1F] = ((q_noff >> 8_u16) & 0xFF_u16).to_u8
    buf_write_u32_le!(mut reg, 0x20_u64, (q_desc & 0xFFFFFFFF_u64).to_u32)
    buf_write_u32_le!(mut reg, 0x24_u64, ((q_desc >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
    buf_write_u32_le!(mut reg, 0x28_u64, (q_avail & 0xFFFFFFFF_u64).to_u32)
    buf_write_u32_le!(mut reg, 0x2C_u64, ((q_avail >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
    buf_write_u32_le!(mut reg, 0x30_u64, (q_used & 0xFFFFFFFF_u64).to_u32)
    buf_write_u32_le!(mut reg, 0x34_u64, ((q_used >> 32_u64) & 0xFFFFFFFF_u64).to_u32)

    buf_read_sized(reg, offset, size)
  end

  # VirtIO 1.2 Common Config Write (offsets 0x00..0x37)
  pub def common_write!(offset: UInt64, size: UInt32, val: UInt64)
    qvalid = @queue_select.to_u64 < @queues.size
    qidx = @queue_select.to_u64

    if offset == 0x00_u64
      @device_feature_select = (val & 0xFFFFFFFF_u64).to_u32
    elsif offset == 0x08_u64
      @driver_feature_select = (val & 0xFFFFFFFF_u64).to_u32
    elsif offset == 0x0C_u64
      if @driver_feature_select == 0_u32
        @driver_features = (@driver_features & 0xFFFFFFFF00000000_u64) | (val & 0xFFFFFFFF_u64)
      elsif @driver_feature_select == 1_u32
        @driver_features = (@driver_features & 0xFFFFFFFF_u64) | ((val & 0xFFFFFFFF_u64) << 32_u64)
      end
    elsif offset == 0x10_u64
      @msix_config = (val & 0xFFFF_u64).to_u16
    elsif offset == 0x14_u64
      st = (val & 0xFF_u64).to_u8
      if st == 0_u8
        reset!
      else
        if (st & VIRTIO_STATUS_FEATURES_OK) != 0_u8
          # Enforce VirtIO 1.2 feature negotiation: VIRTIO_F_VERSION_1 required & subset of device features
          unsupported = @driver_features & (@device_features ^ 0xFFFFFFFFFFFFFFFF_u64)
          if (@driver_features & VIRTIO_F_VERSION_1) == 0_u64 || unsupported != 0_u64
            st = st & (VIRTIO_STATUS_FEATURES_OK ^ 0xFF_u8)
          end
        end
        @device_status = st
      end
    elsif offset == 0x16_u64
      @queue_select = (val & 0xFFFF_u64).to_u16
    elsif offset == 0x18_u64
      if qvalid
        req_sz = (val & 0xFFFF_u64).to_u16
        if vq_power_of_two?(req_sz.to_u64) && req_sz <= @queues[qidx].max_size
          @queues[qidx].size = req_sz
        end
      end
    elsif offset == 0x1A_u64
      if qvalid
        @queues[qidx].msix_vector = (val & 0xFFFF_u64).to_u16
      end
    elsif offset == 0x1C_u64
      if qvalid
        @queues[qidx].enabled = (val & 0xFFFF_u64) != 0_u64
      end
    elsif offset == 0x20_u64
      if qvalid
        if size == 8_u32
          @queues[qidx].desc_addr = val
        else
          @queues[qidx].desc_addr = (@queues[qidx].desc_addr & 0xFFFFFFFF00000000_u64) | (val & 0xFFFFFFFF_u64)
        end
      end
    elsif offset == 0x24_u64
      if qvalid
        @queues[qidx].desc_addr = (@queues[qidx].desc_addr & 0xFFFFFFFF_u64) | ((val & 0xFFFFFFFF_u64) << 32_u64)
      end
    elsif offset == 0x28_u64
      if qvalid
        if size == 8_u32
          @queues[qidx].avail_addr = val
        else
          @queues[qidx].avail_addr = (@queues[qidx].avail_addr & 0xFFFFFFFF00000000_u64) | (val & 0xFFFFFFFF_u64)
        end
      end
    elsif offset == 0x2C_u64
      if qvalid
        @queues[qidx].avail_addr = (@queues[qidx].avail_addr & 0xFFFFFFFF_u64) | ((val & 0xFFFFFFFF_u64) << 32_u64)
      end
    elsif offset == 0x30_u64
      if qvalid
        if size == 8_u32
          @queues[qidx].used_addr = val
        else
          @queues[qidx].used_addr = (@queues[qidx].used_addr & 0xFFFFFFFF00000000_u64) | (val & 0xFFFFFFFF_u64)
        end
      end
    elsif offset == 0x34_u64
      if qvalid
        @queues[qidx].used_addr = (@queues[qidx].used_addr & 0xFFFFFFFF_u64) | ((val & 0xFFFFFFFF_u64) << 32_u64)
      end
    end
  end
end

# ============================================================================
# 4. VirtioBlk (device_id = 2) — Unified Raw & QCOW2 v2/v3 Disk / ISO-CDROM
# ============================================================================

pub struct PendingBlkSeg
  disk_off: UInt64
  host_ptr: RawPtr
  len: UInt64
end

pub struct PendingBlkIo
  active: Bool
  slot_idx: UInt64
  blk_idx: UInt64
  gen: UInt64
  req_type: UInt32
  head_idx: UInt16
  status_addr: UInt64
  used_len: UInt32
  data_fd: Int32
  use_fdatasync: Bool
  segs: Array[PendingBlkSeg]
end

impl PendingBlkIo
  pub def empty -> PendingBlkIo
    PendingBlkIo.new(
      active: false,
      slot_idx: 0_u64,
      blk_idx: 0_u64,
      gen: 0_u64,
      req_type: 0_u32,
      head_idx: 0_u16,
      status_addr: 0_u64,
      used_len: 1_u32,
      data_fd: -1_i32,
      use_fdatasync: true,
      segs: Array[PendingBlkSeg].new
    )
  end
end

# Executes a deferred VirtIO-Blk read/write/flush syscall completely OUTSIDE the global VM mutex.
pub def execute_pending_blk_io_unlocked(io: PendingBlkIo) -> Bool
  return true if !io.active
  return false if io.data_fd < 0_i32
  if io.req_type == VIRTIO_BLK_T_IN
    i = 0_u64
    while i < io.segs.size
      seg = io.segs[i]
      if seg.len > 0_u64
        return false unless hdi.pread_exact(io.data_fd, seg.host_ptr, seg.len, seg.disk_off)
      end
      i += 1_u64
    end
    return true
  elsif io.req_type == VIRTIO_BLK_T_OUT
    i = 0_u64
    while i < io.segs.size
      seg = io.segs[i]
      if seg.len > 0_u64
        return false unless hdi.pwrite_exact(io.data_fd, seg.host_ptr, seg.len, seg.disk_off)
      end
      i += 1_u64
    end
    return true
  elsif io.req_type == VIRTIO_BLK_T_FLUSH
    if io.use_fdatasync
      return hdi.linux_fdatasync(io.data_fd)
    end
    return kvm_abi.fsync_fd(io.data_fd) >= 0_i32
  end
  false
end

pub struct VirtioBlk
  transport: VirtioTransport
  image: qcow2.BlockImage
  capacity_bytes: UInt64
  read_only: Bool
  removable: Bool
  ejected: Bool
  file_path: String
  serial: String
  sector_size: UInt32
  reads_completed: UInt64
  writes_completed: UInt64
  flushes_completed: UInt64
  discards_completed: UInt64
  async_io_in_flight: Bool
  async_io_gen: UInt64
  stale_io_dropped: UInt64
end

impl Drop for VirtioBlk
  def drop!
    @image.close!
  end
end

impl VirtioBlk
  pub def open(
    path: StrView,
    read_only: Bool = false,
    serial: StrView = "hyperion-blk0",
    removable: Bool = false
  ) -> Result[VirtioBlk, String]
    img = try qcow2.BlockImage.open(path, read_only)
    cap_bytes = img.size_bytes

    feats = VIRTIO_BLK_F_SIZE_MAX | VIRTIO_BLK_F_SEG_MAX | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH
    if read_only
      feats = feats | VIRTIO_BLK_F_RO
    else
      feats = feats | VIRTIO_BLK_F_DISCARD | VIRTIO_BLK_F_WRITE_ZEROES
    end

    Ok(VirtioBlk.new(
      transport: VirtioTransport.create(VIRTIO_DEV_BLK, feats, 1_u16, 256_u16),
      image: take img,
      capacity_bytes: cap_bytes,
      read_only: read_only,
      removable: removable,
      ejected: false,
      file_path: path.to_string,
      serial: serial.to_string,
      sector_size: 512_u32,
      reads_completed: 0_u64,
      writes_completed: 0_u64,
      flushes_completed: 0_u64,
      discards_completed: 0_u64,
      async_io_in_flight: false,
      async_io_gen: 0_u64,
      stale_io_dropped: 0_u64
    ))
  end

  pub def open_iso(path: StrView, serial: StrView = "hyperion-iso0") -> Result[VirtioBlk, String]
    VirtioBlk.open(path, read_only: true, serial: serial, removable: true)
  end

  pub def open? -> Bool = @image.open? && !@ejected
  pub def is_qcow2? -> Bool = @image.is_qcow2?
  pub def format_name -> StrView = @image.format_name
  pub def capacity_sectors -> UInt64 = @capacity_bytes / 512_u64
  pub def irq_asserted? -> Bool = @transport.irq_asserted?

  pub def eject! -> Result[Unit, String]
    @image.close!
    @capacity_bytes = 0_u64
    @ejected = true
    @async_io_in_flight = false
    @file_path = "".to_string
    @transport.raise_config_irq!
    Ok(Unit)
  end

  pub def insert!(path: StrView) -> Result[Unit, String]
    return Err("VirtioBlk: empty media path") if path.empty?
    new_img = try qcow2.BlockImage.open(path, @read_only)
    cap_bytes = new_img.size_bytes
    @image.close!
    @image = take new_img
    @capacity_bytes = cap_bytes
    @file_path = path.to_string
    @ejected = false
    @async_io_in_flight = false
    @transport.raise_config_irq!
    Ok(Unit)
  end

  pub def close!
    @async_io_in_flight = false
    @image.close!
  end

  pub def hdi_needs_superblock_commit? -> Bool
    @image.hdi_needs_superblock_commit?
  end

  pub def hdi_stage_bitmaps_for_sync! -> Int32
    @image.hdi_stage_bitmaps_for_sync!
  end

  pub def hdi_stage_superblock_slot_for_sync! -> Int32
    @image.hdi_stage_superblock_slot_for_sync!
  end

  # Builds the 60-byte VirtIO 1.2 block device configuration space.
  def build_config_bytes -> Array[UInt8]
    cfg = Array[UInt8].new
    cfg.resize!(60_u64)
    caps = capacity_sectors
    # 0x00..0x07: capacity (le64 sectors)
    buf_write_u32_le!(mut cfg, 0_u64, (caps & 0xFFFFFFFF_u64).to_u32)
    buf_write_u32_le!(mut cfg, 4_u64, ((caps >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
    # 0x08..0x0B: size_max (1 MiB)
    buf_write_u32_le!(mut cfg, 8_u64, 1048576_u32)
    # 0x0C..0x0F: seg_max
    buf_write_u32_le!(mut cfg, 12_u64, 128_u32)
    # 0x14..0x17: blk_size (512)
    buf_write_u32_le!(mut cfg, 20_u64, @sector_size)
    # 0x24..0x27: max_discard_sectors
    buf_write_u32_le!(mut cfg, 36_u64, 2097152_u32)
    # 0x28..0x2B: max_discard_seg
    buf_write_u32_le!(mut cfg, 40_u64, 1_u32)
    # 0x2C..0x2F: discard_sector_alignment (4 KiB = 8 sectors)
    buf_write_u32_le!(mut cfg, 44_u64, 8_u32)
    # 0x30..0x33: max_write_zeroes_sectors
    buf_write_u32_le!(mut cfg, 48_u64, 2097152_u32)
    # 0x34..0x37: max_write_zeroes_seg
    buf_write_u32_le!(mut cfg, 52_u64, 1_u32)
    # 0x38: write_zeroes_may_unmap
    cfg[56] = 1_u8
    cfg
  end

  pub def config_read(offset: UInt64, size: UInt32) -> UInt64
    cfg = build_config_bytes
    buf_read_sized(cfg, offset, size)
  end

  # Processes pending requests on requestq (queue 0). When `allow_defer` is true, direct
  # pread/pwrite/flush syscalls are returned in `PendingBlkIo` so the caller executes them
  # outside the global VM mutex while preserving strict per-disk VirtIO-Blk ordering.
  pub def process_queue_defer_io!(
    mem: VirtioMemSpan,
    slot_idx: UInt64,
    blk_idx: UInt64,
    allow_defer: Bool
  ) -> (UInt32, PendingBlkIo)
    return (0_u32, PendingBlkIo.empty) if (!@image.open? && !@ejected) || @transport.queues.size == 0_u64
    return (0_u32, PendingBlkIo.empty) if allow_defer && @async_io_in_flight
    completed = 0_u32
    mut deferred = PendingBlkIo.empty

    while true
      chain = @transport.queues[0].pop_avail!(mem) or break
      if chain.descs.size < 2_u64
        _ = @transport.queues[0].push_used!(mem, chain.head_idx, 0_u32)
        completed += 1_u32
        next
      end

      # Descriptor 0: 16-byte virtio_blk_req header (type: u32, reserved: u32, sector: u64)
      hdr_desc = chain.descs[0]
      status_desc = chain.descs[chain.descs.size - 1_u64]
      status = VIRTIO_BLK_S_OK
      used_len = 1_u32

      if @ejected || !@image.open? || hdr_desc.is_write? || hdr_desc.len < 16_u32 || !status_desc.is_write? || status_desc.len < 1_u32
        status = VIRTIO_BLK_S_IOERR
      else
        req_type_opt = mem.read_u32(hdr_desc.addr)
        sector_opt = mem.read_u64(hdr_desc.addr + 8_u64)
        if req_type_opt.none? || sector_opt.none?
          status = VIRTIO_BLK_S_IOERR
        else
        req_type = req_type_opt
        sector = sector_opt
        last_data_idx = chain.descs.size - 1_u64

        if req_type == VIRTIO_BLK_T_IN
          disk_off_opt = vq_sector_byte_offset(sector, @capacity_bytes)
          if disk_off_opt.none?
            status = VIRTIO_BLK_S_IOERR
          else
            direct_fd = if allow_defer then @image.direct_io_fd else -1_i32 end
            disk_off = disk_off_opt
            data_written = 0_u32
            mut segs = Array[PendingBlkSeg].new
            i = 1_u64
            while i < last_data_idx
              d = chain.descs[i]
              if !d.is_write?
                status = VIRTIO_BLK_S_IOERR
                break
              end
              n = d.len.to_u64
              if n > 0_u64
                if disk_off > @capacity_bytes || n > @capacity_bytes - disk_off
                  status = VIRTIO_BLK_S_IOERR
                  break
                end
                hp_opt = mem.host_ptr(d.addr, n)
                if hp_opt.none?
                  status = VIRTIO_BLK_S_IOERR
                  break
                end
                if direct_fd >= 0_i32
                  segs.push!(PendingBlkSeg.new(disk_off: disk_off, host_ptr: hp_opt, len: n))
                else
                  if !@image.pread_into_ptr!(disk_off, hp_opt, n)
                    status = VIRTIO_BLK_S_IOERR
                    break
                  end
                end
                disk_off += n
                data_written += d.len
              end
              i += 1_u64
            end
            if status == VIRTIO_BLK_S_OK
              used_len = data_written + 1_u32
              if direct_fd >= 0_i32
                @async_io_in_flight = true
                deferred = PendingBlkIo.new(
                  active: true, slot_idx: slot_idx, blk_idx: blk_idx, gen: @async_io_gen,
                  req_type: VIRTIO_BLK_T_IN, head_idx: chain.head_idx,
                  status_addr: status_desc.addr, used_len: used_len,
                  data_fd: direct_fd, use_fdatasync: @image.is_hdi?, segs: take segs
                )
                break
              end
              @reads_completed += 1_u64
            end
          end
        elsif req_type == VIRTIO_BLK_T_OUT
          if @read_only
            status = VIRTIO_BLK_S_IOERR
          else
            disk_off_opt = vq_sector_byte_offset(sector, @capacity_bytes)
            if disk_off_opt.none?
              status = VIRTIO_BLK_S_IOERR
            else
              direct_fd = if allow_defer then @image.direct_io_fd else -1_i32 end
              disk_off = disk_off_opt
              mut segs = Array[PendingBlkSeg].new
              i = 1_u64
              while i < last_data_idx
                d = chain.descs[i]
                if d.is_write?
                  status = VIRTIO_BLK_S_IOERR
                  break
                end
                n = d.len.to_u64
                if n > 0_u64
                  if disk_off > @capacity_bytes || n > @capacity_bytes - disk_off
                    status = VIRTIO_BLK_S_IOERR
                    break
                  end
                  hp_opt = mem.host_ptr(d.addr, n)
                  if hp_opt.none?
                    status = VIRTIO_BLK_S_IOERR
                    break
                  end
                  if direct_fd >= 0_i32
                    segs.push!(PendingBlkSeg.new(disk_off: disk_off, host_ptr: hp_opt, len: n))
                  else
                    if !@image.pwrite_from_ptr!(disk_off, hp_opt, n)
                      status = VIRTIO_BLK_S_IOERR
                      break
                    end
                  end
                  disk_off += n
                end
                i += 1_u64
              end
              if status == VIRTIO_BLK_S_OK
                if direct_fd >= 0_i32
                  @async_io_in_flight = true
                  deferred = PendingBlkIo.new(
                    active: true, slot_idx: slot_idx, blk_idx: blk_idx, gen: @async_io_gen,
                    req_type: VIRTIO_BLK_T_OUT, head_idx: chain.head_idx,
                    status_addr: status_desc.addr, used_len: 1_u32,
                    data_fd: direct_fd, use_fdatasync: @image.is_hdi?, segs: take segs
                  )
                  break
                end
                @writes_completed += 1_u64
              end
            end
          end
        elsif req_type == VIRTIO_BLK_T_FLUSH
          flush_fd = if allow_defer && !@read_only then @image.flush_data_fd else -1_i32 end
          if flush_fd >= 0_i32
            @async_io_in_flight = true
            deferred = PendingBlkIo.new(
              active: true, slot_idx: slot_idx, blk_idx: blk_idx, gen: @async_io_gen,
              req_type: VIRTIO_BLK_T_FLUSH, head_idx: chain.head_idx,
              status_addr: status_desc.addr, used_len: 1_u32,
              data_fd: flush_fd, use_fdatasync: @image.is_hdi?, segs: Array[PendingBlkSeg].new
            )
            break
          elsif !@image.flush!
            status = VIRTIO_BLK_S_IOERR
          else
            @flushes_completed += 1_u64
          end
        elsif req_type == VIRTIO_BLK_T_GET_ID
          id_bytes = str_to_byte_array(@serial)
          if last_data_idx > 1_u64
            d = chain.descs[1]
            if !d.is_write?
              status = VIRTIO_BLK_S_IOERR
            else
              max_n = if d.len.to_u64 < 20_u64 then d.len.to_u64 else 20_u64 end
              n = if id_bytes.size < max_n then id_bytes.size else max_n end
              _ = mem.zero(d.addr, max_n)
              if n > 0_u64 && !mem.write_slice(d.addr, id_bytes, 0_u64, n)
                status = VIRTIO_BLK_S_IOERR
              else
                used_len = max_n.to_u32 + 1_u32
              end
            end
          end
        elsif req_type == VIRTIO_BLK_T_DISCARD || req_type == VIRTIO_BLK_T_WRITE_ZEROES
          if @read_only
            status = VIRTIO_BLK_S_IOERR
          else
            # Each discard/write-zeroes segment is 16 bytes: sector (u64), num_sectors (u32), flags (u32)
            i = 1_u64
            while i < last_data_idx
              d = chain.descs[i]
              seg_count = d.len.to_u64 / 16_u64
              s_i = 0_u64
              while s_i < seg_count
                seg_addr = d.addr + s_i * 16_u64
                seg_sec_opt = mem.read_u64(seg_addr)
                seg_num_opt = mem.read_u32(seg_addr + 8_u64)
                if seg_sec_opt.none? || seg_num_opt.none?
                  status = VIRTIO_BLK_S_IOERR
                  break
                end
                seg_sec = seg_sec_opt
                seg_num = seg_num_opt
                off_opt = vq_sector_byte_offset(seg_sec, @capacity_bytes)
                byte_len = seg_num.to_u64 * 512_u64
                if off_opt.none?
                  status = VIRTIO_BLK_S_IOERR
                  break
                end
                seg_off = off_opt
                if byte_len > @capacity_bytes - seg_off
                  status = VIRTIO_BLK_S_IOERR
                  break
                end
                if byte_len > 0_u64 && req_type == VIRTIO_BLK_T_DISCARD
                  if !@image.discard!(seg_off, byte_len)
                    status = VIRTIO_BLK_S_IOERR
                    break
                  end
                elsif byte_len > 0_u64 && req_type == VIRTIO_BLK_T_WRITE_ZEROES
                  if !@image.write_zeroes!(seg_off, byte_len)
                    status = VIRTIO_BLK_S_IOERR
                    break
                  end
                end
                s_i += 1_u64
              end
              break if status != VIRTIO_BLK_S_OK
              i += 1_u64
            end
            if status == VIRTIO_BLK_S_OK
              @discards_completed += 1_u64
            end
          end
        else
          status = VIRTIO_BLK_S_UNSUPP
        end
        end
      end

      _ = mem.write_u8(status_desc.addr, status)
      _ = @transport.queues[0].push_used!(mem, chain.head_idx, used_len)
      completed += 1_u32
    end

    if completed > 0_u32
      @transport.raise_queue_irq!
    end
    (completed, take deferred)
  end

  # Synchronous queue processing wrapper (preserves existing API for unit & KVM tests).
  pub def process_queue!(mem: VirtioMemSpan) -> UInt32
    (done, _) = process_queue_defer_io!(mem, 0_u64, 0_u64, false)
    done
  end

  # Completes a deferred VirtIO-Blk request after its host syscall finishes outside mtx_box[0].
  # Drops stale completions cleanly if a guest device reset incremented @async_io_gen mid-flight.
  pub def complete_pending_io!(mem: VirtioMemSpan, io: PendingBlkIo, io_ok: Bool) -> Bool
    return false if !io.active || @transport.queues.size == 0_u64
    if io.gen != @async_io_gen
      @stale_io_dropped += 1_u64
      return false
    end
    @async_io_in_flight = false
    status = if io_ok then VIRTIO_BLK_S_OK else VIRTIO_BLK_S_IOERR end
    if io_ok
      if io.req_type == VIRTIO_BLK_T_IN
        @reads_completed += 1_u64
      elsif io.req_type == VIRTIO_BLK_T_OUT
        si = 0_u64
        while si < io.segs.size
          @image.hdi_mark_dirty_range!(io.segs[si].disk_off, io.segs[si].len)
          si += 1_u64
        end
        @writes_completed += 1_u64
      elsif io.req_type == VIRTIO_BLK_T_FLUSH
        @flushes_completed += 1_u64
      end
    end
    used = if io_ok then io.used_len else 1_u32 end
    _ = mem.write_u8(io.status_addr, status)
    _ = @transport.queues[0].push_used!(mem, io.head_idx, used)
    @transport.raise_queue_irq!
    true
  end

  # Unified VirtIO 1.2 BAR MMIO read/write dispatcher
  pub def mmio_read(offset: UInt64, size: UInt32) -> UInt64
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      @transport.common_read(offset, size)
    elsif offset >= VIRTIO_MMIO_ISR_OFF && offset < VIRTIO_MMIO_DEVICE_OFF
      @transport.ack_isr!.to_u64
    elsif offset >= VIRTIO_MMIO_DEVICE_OFF
      config_read(offset - VIRTIO_MMIO_DEVICE_OFF, size)
    else
      0_u64
    end
  end

  pub def mmio_write_defer_io!(
    offset: UInt64,
    size: UInt32,
    val: UInt64,
    mem: VirtioMemSpan,
    slot_idx: UInt64,
    blk_idx: UInt64,
    allow_defer: Bool
  ) -> (Bool, PendingBlkIo)
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      if offset == 0x14_u64 && (val & 0xFF_u64) == 0_u64
        @async_io_in_flight = false
        @async_io_gen += 1_u64
      end
      @transport.common_write!(offset, size, val)
      (false, PendingBlkIo.empty)
    elsif offset >= VIRTIO_MMIO_NOTIFY_OFF && offset < VIRTIO_MMIO_ISR_OFF
      (done, pending) = process_queue_defer_io!(mem, slot_idx, blk_idx, allow_defer)
      (done > 0_u32, take pending)
    else
      (false, PendingBlkIo.empty)
    end
  end

  pub def mmio_write!(offset: UInt64, size: UInt32, val: UInt64, mem: VirtioMemSpan) -> Bool
    (irq, _) = mmio_write_defer_io!(offset, size, val, mem, 0_u64, 0_u64, false)
    irq
  end
end

# ============================================================================
# 5. VirtioNet (device_id = 1) — Real Linux TAP + Optional /dev/vhost-net
# ============================================================================

pub struct VirtioNet
  transport: VirtioTransport
  tap: sys.OwnedFd
  vhost_fd: Int32
  mac: Array[UInt8]
  ifname: String
  queue_pairs: UInt16
  active_queue_pairs: UInt16
  link_up: Bool
  vnet_hdr: Bool
  pipeline: net_pipeline.VmNetPipeline
  rx_scratch: Array[UInt8]
  pending_rx_replies: Array[Array[UInt8]]
  vlan_filter: Array[UInt16]
  rx_packets: UInt64
  tx_packets: UInt64
  rx_bytes: UInt64
  tx_bytes: UInt64
  rx_short_ring_drops: UInt64
end

impl Drop for VirtioNet
  def drop!
    _ = @tap.close!
    if @vhost_fd >= 0_i32
      _ = kvm_abi.close_fd(@vhost_fd)
      @vhost_fd = -1_i32
    end
  end
end

def normalize_mac(mac: Array[UInt8]) -> Array[UInt8]
  out = Array[UInt8].new
  out.resize!(6_u64)
  if mac.size >= 6_u64
    i = 0_u64
    while i < 6_u64
      out[i] = mac[i]
      i += 1_u64
    end
  else
    # Default locally administered Hyperion OUI: 52:54:00:48:59:01 ("HY")
    out[0] = 0x52_u8
    out[1] = 0x54_u8
    out[2] = 0x00_u8
    out[3] = 0x48_u8
    out[4] = 0x59_u8
    out[5] = 0x01_u8
  end
  out
end

impl VirtioNet
  pub def create_disconnected(mac: Array[UInt8], queue_pairs: UInt16 = 1_u16, vnet_hdr: Bool = true) -> VirtioNet
    qp = if queue_pairs == 0_u16 then 1_u16 else queue_pairs end
    mut feats = VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS | VIRTIO_NET_F_MRG_RXBUF
    if vnet_hdr
      # Advertise spec-clean TX offloads (CSUM + HOST_TSO4/6). Omit deprecated UFO and
      # GUEST_TSO/ECN/CSUM so Windows NetKVM.sys never receives unchecksummed/RSC frames.
      feats = feats | VIRTIO_NET_F_CSUM | VIRTIO_NET_F_HOST_TSO4 | VIRTIO_NET_F_HOST_TSO6
    end
    if qp > 1_u16
      # VirtIO 1.2 Section 5.1.3.1: VIRTIO_NET_F_MQ requires VIRTIO_NET_F_CTRL_VQ (bit 17).
      feats = feats | VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_CTRL_VLAN | VIRTIO_NET_F_MQ
    end
    nqueues = (qp * 2_u16) + (if qp > 1_u16 then 1_u16 else 0_u16 end)
    rx_buf = Array[UInt8].new
    rx_buf.resize!(65562_u64)
    VirtioNet.new(
      transport: VirtioTransport.create(VIRTIO_DEV_NET, feats, nqueues, 256_u16),
      tap: sys.OwnedFd.invalid,
      vhost_fd: -1_i32,
      mac: normalize_mac(mac),
      ifname: "".to_string,
      queue_pairs: qp,
      active_queue_pairs: qp,
      link_up: true,
      vnet_hdr: vnet_hdr,
      pipeline: net_pipeline.VmNetPipeline.passthrough,
      rx_scratch: take rx_buf,
      pending_rx_replies: Array[Array[UInt8]].new,
      vlan_filter: Array[UInt16].new,
      rx_packets: 0_u64,
      tx_packets: 0_u64,
      rx_bytes: 0_u64,
      tx_bytes: 0_u64,
      rx_short_ring_drops: 0_u64
    )
  end

  pub def open_tap(ifname: StrView, mac: Array[UInt8], queue_pairs: UInt16 = 1_u16, vnet_hdr: Bool = true) -> Result[VirtioNet, String]
    # Opens Linux TAP with exact 12-byte TUNSETVNETHDRSZ(12) + CSUM/TSO/GSO offloads when vnet_hdr=true.
    fd = kvm_abi.tap_open(ifname, vnet_hdr)
    if fd < 0_i32
      return Err("VirtioNet: tap_open('#{ifname}') failed (err=#{fd})")
    end
    net = VirtioNet.create_disconnected(mac, queue_pairs: queue_pairs, vnet_hdr: vnet_hdr)
    net.tap = sys.OwnedFd.from_raw(fd)
    net.ifname = ifname.to_string
    Ok(net)
  end

  pub def attach_pipeline!(p: net_pipeline.VmNetPipeline)
    @pipeline = take p
  end

  pub def tap_fd -> Int32 = @tap.raw_fd
  pub def tap_connected? -> Bool = @tap.valid?
  pub def vhost_attached? -> Bool = @vhost_fd >= 0_i32
  pub def irq_asserted? -> Bool = @transport.irq_asserted?

  pub def attach_vhost_net! -> Result[Unit, String]
    return Ok(Unit) if @vhost_fd >= 0_i32
    fd = kvm_abi.open_rw("/dev/vhost-net")
    if fd < 0_i32
      return Err("VirtioNet: failed to open /dev/vhost-net (err=#{fd})")
    end
    rc = kvm_abi.vhost_set_owner(fd)
    if rc < 0_i32
      _ = kvm_abi.close_fd(fd)
      return Err("VirtioNet: VHOST_SET_OWNER failed (err=#{rc})")
    end
    @vhost_fd = fd
    Ok(Unit)
  end

  # Wires guest RX (0) and TX (1) vrings + TAP fd into kernel `/dev/vhost-net` for kernel-bypass fast-path.
  pub def activate_vhost_net!(
    regions: Array[kvm_abi.VhostMemoryRegion],
    rx_desc_hva: UInt64,
    rx_used_hva: UInt64,
    rx_avail_hva: UInt64,
    tx_desc_hva: UInt64,
    tx_used_hva: UInt64,
    tx_avail_hva: UInt64,
    rx_kick_fd: Int32,
    rx_call_fd: Int32,
    tx_kick_fd: Int32,
    tx_call_fd: Int32,
    qsize: UInt32 = 256_u32
  ) -> Result[Unit, String]
    return Err("VirtioNet: vhost-net not attached") if @vhost_fd < 0_i32
    return Err("VirtioNet: TAP not connected") if !@tap.valid?
    rc_mem = kvm_abi.vhost_set_mem_table(@vhost_fd, regions)
    return Err("VirtioNet: VHOST_SET_MEM_TABLE failed (rc=#{rc_mem})") if rc_mem < 0_i32

    mut vfeats = 0_u64
    _ = kvm_abi.vhost_get_features(@vhost_fd, mut vfeats)
    _ = kvm_abi.vhost_set_features(@vhost_fd, @transport.driver_features & vfeats)

    # Configure RX vring (0)
    if kvm_abi.vhost_set_vring_num(@vhost_fd, 0_u32, qsize) < 0_i32 ||
        kvm_abi.vhost_set_vring_base(@vhost_fd, 0_u32, 0_u32) < 0_i32 ||
        kvm_abi.vhost_set_vring_addr(@vhost_fd, 0_u32, 0_u32, rx_desc_hva, rx_used_hva, rx_avail_hva, 0_u64) < 0_i32
      return Err("VirtioNet: vhost-net RX vring setup failed")
    end
    if rx_kick_fd >= 0_i32 then _ = kvm_abi.vhost_set_vring_kick(@vhost_fd, 0_u32, rx_kick_fd) end
    if rx_call_fd >= 0_i32 then _ = kvm_abi.vhost_set_vring_call(@vhost_fd, 0_u32, rx_call_fd) end

    # Configure TX vring (1)
    if kvm_abi.vhost_set_vring_num(@vhost_fd, 1_u32, qsize) < 0_i32 ||
        kvm_abi.vhost_set_vring_base(@vhost_fd, 1_u32, 0_u32) < 0_i32 ||
        kvm_abi.vhost_set_vring_addr(@vhost_fd, 1_u32, 0_u32, tx_desc_hva, tx_used_hva, tx_avail_hva, 0_u64) < 0_i32
      return Err("VirtioNet: vhost-net TX vring setup failed")
    end
    if tx_kick_fd >= 0_i32 then _ = kvm_abi.vhost_set_vring_kick(@vhost_fd, 1_u32, tx_kick_fd) end
    if tx_call_fd >= 0_i32 then _ = kvm_abi.vhost_set_vring_call(@vhost_fd, 1_u32, tx_call_fd) end

    # Bind TAP fd as backend for both RX (0) and TX (1)
    rc_b0 = kvm_abi.vhost_net_set_backend(@vhost_fd, 0_u32, @tap.raw_fd)
    rc_b1 = kvm_abi.vhost_net_set_backend(@vhost_fd, 1_u32, @tap.raw_fd)
    if rc_b0 < 0_i32 || rc_b1 < 0_i32
      return Err("VirtioNet: VHOST_NET_SET_BACKEND failed (rx=#{rc_b0}, tx=#{rc_b1})")
    end
    Ok(Unit)
  end

  pub def close!
    _ = @tap.close!
    if @vhost_fd >= 0_i32
      _ = kvm_abi.close_fd(@vhost_fd)
      @vhost_fd = -1_i32
    end
  end

  pub def config_read(offset: UInt64, size: UInt32) -> UInt64
    cfg = Array[UInt8].new
    cfg.resize!(12_u64)
    i = 0_u64
    while i < 6_u64
      cfg[i] = @mac[i]
      i += 1_u64
    end
    st = if @link_up then VIRTIO_NET_S_LINK_UP else 0_u16 end
    cfg[6] = (st & 0xFF_u16).to_u8
    cfg[7] = ((st >> 8_u16) & 0xFF_u16).to_u8
    cfg[8] = (@queue_pairs & 0xFF_u16).to_u8
    cfg[9] = ((@queue_pairs >> 8_u16) & 0xFF_u16).to_u8
    # MTU = 1500
    cfg[10] = (1500_u16 & 0xFF_u16).to_u8
    cfg[11] = ((1500_u16 >> 8_u16) & 0xFF_u16).to_u8
    buf_read_sized(cfg, offset, size)
  end

  # Writes a raw Ethernet frame into guest RX virtqueue (`rx_q`), prepending exact 12-byte
  # virtio_net_hdr_v1 and supporting multi-buffer VIRTIO_NET_F_MRG_RXBUF chains.
  # Rolls back last_avail_idx cleanly if available RX buffers cannot hold the full frame.
  def deliver_rx_raw!(mem: VirtioMemSpan, rx_q: UInt64, frame_ptr: RawPtr, frame_len: UInt64) -> Bool
    return false if rx_q >= @transport.queues.size || frame_len == 0_u64
    saved_last_avail = @transport.queues[rx_q].last_avail_idx
    first_chain = @transport.queues[rx_q].pop_avail!(mem) or return false

    total_len = VIRTIO_NET_HDR_SIZE + frame_len
    mrg_rxbuf = @transport.feature_negotiated?(VIRTIO_NET_F_MRG_RXBUF)

    first_cap = first_chain.writable_len
    if !mrg_rxbuf
      if first_cap < total_len
        @transport.queues[rx_q].last_avail_idx = saved_last_avail
        @rx_short_ring_drops += 1_u64
        return false
      end
    end

    pkt = Array[UInt8].new
    pkt.resize!(total_len)
    kvm_abi.mem_copy(pkt.as_mut_ptr, VIRTIO_NET_HDR_SIZE, frame_ptr, 0_u64, frame_len)

    if !mrg_rxbuf || first_cap >= total_len
      num_bufs: UInt16 = if mrg_rxbuf then 1_u16 else 0_u16 end
      pkt[10] = (num_bufs & 0xFF_u16).to_u8
      pkt[11] = ((num_bufs >> 8_u16) & 0xFF_u16).to_u8
      written = first_chain.write_all(mem, pkt)
      _ = @transport.queues[rx_q].push_used!(mem, first_chain.head_idx, written)
      @rx_packets += 1_u64
      @rx_bytes += written.to_u64
      return true
    end

    # Multi-buffer mergeable RX (VIRTIO_NET_F_MRG_RXBUF): gather enough RX chains for full frame.
    chains = Array[VirtqChain].new
    chains.push!(take first_chain)
    total_cap = first_cap
    while total_cap < total_len
      next_opt = @transport.queues[rx_q].pop_avail!(mem)
      break if next_opt.none?
      nc = next_opt
      total_cap += nc.writable_len
      chains.push!(take nc)
    end

    if total_cap < total_len
      @transport.queues[rx_q].last_avail_idx = saved_last_avail
      @rx_short_ring_drops += 1_u64
      return false
    end

    num_bufs = chains.size.to_u16
    pkt[10] = (num_bufs & 0xFF_u16).to_u8
    pkt[11] = ((num_bufs >> 8_u16) & 0xFF_u16).to_u8

    off = 0_u64
    total_written = 0_u64
    ci = 0_u64
    while ci < chains.size
      rem = if off < total_len then total_len - off else 0_u64 end
      w = chains[ci].write_slice_from(mem, pkt, off, rem)
      _ = @transport.queues[rx_q].push_used!(mem, chains[ci].head_idx, w)
      off += w.to_u64
      total_written += w.to_u64
      ci += 1_u64
    end

    @rx_packets += 1_u64
    @rx_bytes += total_written
    true
  end

  # Drains guest TX virtqueue (`pair_idx * 2 + 1`), evaluates VmNetPipeline (Anti-Spoofing, Embedded DHCP,
  # Quotas, Anti-DoS, Conntrack + L7 Firewall), and writes allowed frames to TAP fd if attached.
  pub def process_tx!(mem: VirtioMemSpan, pair_idx: UInt16 = 0_u16) -> UInt32
    tx_q = (pair_idx.to_u64 * 2_u64) + 1_u64
    rx_q = pair_idx.to_u64 * 2_u64
    return 0_u32 if tx_q >= @transport.queues.size
    sent = 0_u32

    while true
      chain = @transport.queues[tx_q].pop_avail!(mem) or break
      pkt = chain.read_all(mem)
      if pkt.size > VIRTIO_NET_HDR_SIZE
        mut should_forward = true
        if @pipeline.enabled
          eth_len = pkt.size - VIRTIO_NET_HDR_SIZE
          mut eth_frame = Array[UInt8].new
          eth_frame.resize!(eth_len)
          kvm_abi.mem_copy(eth_frame.as_mut_ptr, 0_u64, pkt.as_ptr, VIRTIO_NET_HDR_SIZE, eth_len)
          now_ns = kvm_abi.clock_monotonic_ns
          match @pipeline.process_tx_frame!(eth_frame, now_ns)
            when net_pipeline.TxPipelineAction::Forward
              should_forward = true
            when net_pipeline.TxPipelineAction::Drop(_)
              should_forward = false
            when net_pipeline.TxPipelineAction::InjectReply(reply_eth)
              should_forward = false
              # Queue reply for asynchronous delivery on the RX path (with RX MSI-X vector)
              # rather than mutating the RX virtqueue re-entrantly inside a TX kick.
              if @pending_rx_replies.size < 64_u64
                @pending_rx_replies.push!(reply_eth)
              end
          end
        end
        if should_forward && @tap.valid?
          if @vnet_hdr
            _ = @tap.write_raw!(pkt.as_ptr, pkt.size.to_int)
          else
            # Strip exact 12-byte virtio_net_hdr_v1 (gathered across scatter-gather descriptors)
            payload_ptr = kvm_abi.ptr_offset(pkt.as_ptr, VIRTIO_NET_HDR_SIZE)
            _ = @tap.write_raw!(payload_ptr, (pkt.size - VIRTIO_NET_HDR_SIZE).to_int)
          end
        end
        if should_forward
          @tx_packets += 1_u64
          @tx_bytes += pkt.size
        end
      end
      _ = @transport.queues[tx_q].push_used!(mem, chain.head_idx, 0_u32)
      sent += 1_u32
    end

    if sent > 0_u32
      @transport.raise_queue_irq!
    end
    sent
  end

  # Injects a raw Ethernet frame into guest RX virtqueue (`pair_idx * 2`), prepending 12-byte VirtIO net header.
  pub def inject_rx_frame!(mem: VirtioMemSpan, frame: Array[UInt8], pair_idx: UInt16 = 0_u16) -> Bool
    rx_q = pair_idx.to_u64 * 2_u64
    return false if rx_q >= @transport.queues.size || frame.size == 0_u64
    ok = deliver_rx_raw!(mem, rx_q, frame.as_ptr, frame.size)
    if ok
      @transport.raise_queue_irq!
    end
    ok
  end

  # Delivers a kernel TAP frame that ALREADY begins with a 12-byte virtio_net_hdr_v1 (`IFF_VNET_HDR` + `TUNSETVNETHDRSZ(12)`),
  # preserving offload fields [0..10] while setting exact `num_buffers` at [10..12] and supporting multi-buffer `MRG_RXBUF`.
  # Rolls back last_avail_idx cleanly if available RX buffers cannot hold the full frame.
  def deliver_rx_vnet_hdr!(mem: VirtioMemSpan, rx_q: UInt64, pkt_ptr: RawPtr, total_len: UInt64) -> Bool
    return false if rx_q >= @transport.queues.size || total_len < VIRTIO_NET_HDR_SIZE
    saved_last_avail = @transport.queues[rx_q].last_avail_idx
    first_chain = @transport.queues[rx_q].pop_avail!(mem) or return false

    mrg_rxbuf = @transport.feature_negotiated?(VIRTIO_NET_F_MRG_RXBUF)
    first_cap = first_chain.writable_len
    if !mrg_rxbuf && first_cap < total_len
      @transport.queues[rx_q].last_avail_idx = saved_last_avail
      @rx_short_ring_drops += 1_u64
      return false
    end

    pkt = Array[UInt8].new
    pkt.resize!(total_len)
    kvm_abi.mem_copy(pkt.as_mut_ptr, 0_u64, pkt_ptr, 0_u64, total_len)

    if !mrg_rxbuf || first_cap >= total_len
      num_bufs: UInt16 = if mrg_rxbuf then 1_u16 else 0_u16 end
      pkt[10] = (num_bufs & 0xFF_u16).to_u8
      pkt[11] = ((num_bufs >> 8_u16) & 0xFF_u16).to_u8
      written = first_chain.write_all(mem, pkt)
      _ = @transport.queues[rx_q].push_used!(mem, first_chain.head_idx, written)
      @rx_packets += 1_u64
      @rx_bytes += written.to_u64
      return true
    end

    chains = Array[VirtqChain].new
    chains.push!(take first_chain)
    total_cap = first_cap
    while total_cap < total_len
      next_opt = @transport.queues[rx_q].pop_avail!(mem)
      break if next_opt.none?
      nc = next_opt
      total_cap += nc.writable_len
      chains.push!(take nc)
    end

    if total_cap < total_len
      @transport.queues[rx_q].last_avail_idx = saved_last_avail
      @rx_short_ring_drops += 1_u64
      return false
    end

    num_bufs = chains.size.to_u16
    pkt[10] = (num_bufs & 0xFF_u16).to_u8
    pkt[11] = ((num_bufs >> 8_u16) & 0xFF_u16).to_u8

    off = 0_u64
    total_written = 0_u64
    ci = 0_u64
    while ci < chains.size
      rem = if off < total_len then total_len - off else 0_u64 end
      w = chains[ci].write_slice_from(mem, pkt, off, rem)
      _ = @transport.queues[rx_q].push_used!(mem, chains[ci].head_idx, w)
      off += w.to_u64
      total_written += w.to_u64
      ci += 1_u64
    end

    @rx_packets += 1_u64
    @rx_bytes += total_written
    true
  end

  # Non-blocking poll of TAP fd using pre-allocated @rx_scratch buffer (zero heap alloc per poll).
  # Evaluates inbound VmNetPipeline (Conntrack + RX Quota/BW) before delivering into guest RX virtqueue.
  pub def poll_rx_count!(mem: VirtioMemSpan, pair_idx: UInt16 = 0_u16) -> UInt32
    rx_q = pair_idx.to_u64 * 2_u64
    return 0_u32 if rx_q >= @transport.queues.size
    return 0_u32 if !@transport.queues[rx_q].has_avail?(mem)

    received = 0_u32

    # 1. Drain any queued embedded DHCP / HTTP mock replies first on the RX path
    if pair_idx == 0_u16 && @pending_rx_replies.size > 0_u64
      mut remaining = Array[Array[UInt8]].new
      ri = 0_u64
      while ri < @pending_rx_replies.size
        rep = @pending_rx_replies[ri]
        if @transport.queues[rx_q].has_avail?(mem) && deliver_rx_raw!(mem, rx_q, rep.as_ptr, rep.size)
          received += 1_u32
        else
          remaining.push!(rep)
        end
        ri += 1_u64
      end
      @pending_rx_replies = take remaining
    end

    if @tap.valid? && @transport.queues[rx_q].has_avail?(mem)
      ev0 = match @tap.poll(POLLIN, 0_i32)
        when Ok(v) then v
        when Err(_) then 0_i32
      end
      if (ev0 & POLLIN) != 0_i32
        tap_read_count = 0_u32
        while @transport.queues[rx_q].has_avail?(mem)
          if tap_read_count > 0_u32
            ev = @tap.poll(POLLIN, 0_i32) or break
            break if (ev & POLLIN) == 0_i32
          end
          n = @tap.read_raw!(@rx_scratch.as_mut_ptr, @rx_scratch.size.to_int) or break
          break if n <= 0
          tap_read_count += 1_u32

          if @vnet_hdr
            n_u64 = n.to_u64
            if @pipeline.enabled && n_u64 > VIRTIO_NET_HDR_SIZE
              eth_len = n_u64 - VIRTIO_NET_HDR_SIZE
              mut eth_frame = Array[UInt8].new
              eth_frame.resize!(eth_len)
              kvm_abi.mem_copy(eth_frame.as_mut_ptr, 0_u64, @rx_scratch.as_ptr, VIRTIO_NET_HDR_SIZE, eth_len)
              if !@pipeline.process_rx_frame!(eth_frame, kvm_abi.clock_monotonic_ns)
                next
              end
            end
            if !deliver_rx_vnet_hdr!(mem, rx_q, @rx_scratch.as_ptr, n_u64)
              break
            end
            received += 1_u32
          else
            n_u64 = n.to_u64
            if @pipeline.enabled
              mut eth_frame = Array[UInt8].new
              eth_frame.resize!(n_u64)
              kvm_abi.mem_copy(eth_frame.as_mut_ptr, 0_u64, @rx_scratch.as_ptr, 0_u64, n_u64)
              if !@pipeline.process_rx_frame!(eth_frame, kvm_abi.clock_monotonic_ns)
                next
              end
            end
            if !deliver_rx_raw!(mem, rx_q, @rx_scratch.as_ptr, n_u64)
              break
            end
            received += 1_u32
          end
        end
      end
    end

    if received > 0_u32
      @transport.raise_queue_irq!
    end
    received
  end

  # Background-thread friendly RX poller: returns true if >= 1 frame was delivered (IRQ needed).
  pub def poll_rx!(mem: VirtioMemSpan, pair_idx: UInt16 = 0_u16) -> Bool
    poll_rx_count!(mem, pair_idx) > 0_u32
  end

  pub def poll_rx_all!(mem: VirtioMemSpan) -> Bool
    any = false
    p = 0_u16
    while p < @queue_pairs
      if poll_rx_count!(mem, p) > 0_u32
        any = true
      end
      p += 1_u16
    end
    any
  end

  pub def mmio_read(offset: UInt64, size: UInt32) -> UInt64
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      @transport.common_read(offset, size)
    elsif offset >= VIRTIO_MMIO_ISR_OFF && offset < VIRTIO_MMIO_DEVICE_OFF
      @transport.ack_isr!.to_u64
    elsif offset >= VIRTIO_MMIO_DEVICE_OFF
      config_read(offset - VIRTIO_MMIO_DEVICE_OFF, size)
    else
      0_u64
    end
  end

  # Processes VirtIO-Net control virtqueue (`2 * queue_pairs`) commands:
  # enforces MAC anti-spoofing (denies VIRTIO_NET_CTRL_MAC_ADDR_SET if anti-spoofing is active),
  # applies MQ active queue-pair count, and tracks 802.1Q VLAN filters.
  pub def process_ctrl!(mem: VirtioMemSpan) -> UInt32
    ctrl_q = @queue_pairs.to_u64 * 2_u64
    return 0_u32 if ctrl_q >= @transport.queues.size
    handled = 0_u32
    while true
      chain = @transport.queues[ctrl_q].pop_avail!(mem) or break
      req = chain.read_all(mem)
      mut status = VIRTIO_NET_OK
      if req.size >= 2_u64
        cls = req[0_u64]
        cmd = req[1_u64]
        if cls == VIRTIO_NET_CTRL_MAC && cmd == VIRTIO_NET_CTRL_MAC_ADDR_SET
          if @pipeline.enabled && @pipeline.firewall.anti_spoof.enabled && @pipeline.firewall.anti_spoof.enforce_mac
            status = VIRTIO_NET_ERR
          elsif req.size >= 8_u64
            i = 0_u64
            while i < 6_u64
              @mac[i] = req[2_u64 + i]
              i += 1_u64
            end
          else
            status = VIRTIO_NET_ERR
          end
        elsif cls == VIRTIO_NET_CTRL_MQ && cmd == VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET
          if req.size >= 4_u64
            pairs = req[2_u64].to_u16 | (req[3_u64].to_u16 << 8_u16)
            if pairs >= 1_u16 && pairs <= @queue_pairs
              @active_queue_pairs = pairs
            else
              status = VIRTIO_NET_ERR
            end
          else
            status = VIRTIO_NET_ERR
          end
        elsif cls == VIRTIO_NET_CTRL_VLAN && req.size >= 4_u64
          vid = req[2_u64].to_u16 | (req[3_u64].to_u16 << 8_u16)
          if cmd == VIRTIO_NET_CTRL_VLAN_ADD && vid <= 4095_u16
            @vlan_filter.push!(vid)
          elsif cmd == VIRTIO_NET_CTRL_VLAN_DEL
            mut next_v = Array[UInt16].new
            vi = 0_u64
            while vi < @vlan_filter.size
              if @vlan_filter[vi] != vid
                next_v.push!(@vlan_filter[vi])
              end
              vi += 1_u64
            end
            @vlan_filter = next_v
          else
            status = VIRTIO_NET_ERR
          end
        end
      end
      ack = Array[UInt8].new
      ack.push!(status)
      written = chain.write_all(mem, ack)
      _ = @transport.queues[ctrl_q].push_used!(mem, chain.head_idx, written)
      handled += 1_u32
    end
    if handled > 0_u32
      @transport.raise_queue_irq!
    end
    handled
  end

  pub def mmio_write!(offset: UInt64, size: UInt32, val: UInt64, mem: VirtioMemSpan) -> Bool
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      @transport.common_write!(offset, size, val)
      false
    elsif offset >= VIRTIO_MMIO_NOTIFY_OFF && offset < VIRTIO_MMIO_ISR_OFF
      q: UInt16 = if offset > VIRTIO_MMIO_NOTIFY_OFF
        ((offset - VIRTIO_MMIO_NOTIFY_OFF) / 4_u64).to_u16
      else
        (val & 0xFFFF_u64).to_u16
      end
      if q == @queue_pairs * 2_u16
        process_ctrl!(mem) > 0_u32
      elsif (q % 2_u16) == 1_u16
        process_tx!(mem, q / 2_u16) > 0_u32
      else
        poll_rx!(mem, q / 2_u16)
      end
    else
      false
    end
  end
end

# ============================================================================
# 6. VirtioChannel (device_id = 3) — Multi-Port VirtIO Serial / Host Sockets
# ============================================================================

pub struct VirtioChannelPort
  id: UInt32
  name: String
  guest_ready: Bool
  guest_connected: Bool
  host_connected: Bool
  host_to_guest: Array[UInt8]
  guest_to_host: Array[UInt8]
  sock_path: String
  listen_fd: Int32
  client_fd: Int32
end

impl VirtioChannelPort
  pub def create(id: UInt32, name: StrView) -> VirtioChannelPort
    VirtioChannelPort.new(
      id: id,
      name: name.to_string,
      guest_ready: false,
      guest_connected: false,
      host_connected: true,
      host_to_guest: Array[UInt8].new,
      guest_to_host: Array[UInt8].new,
      sock_path: "".to_string,
      listen_fd: -1_i32,
      client_fd: -1_i32
    )
  end
end

pub struct VirtioChannel
  transport: VirtioTransport
  ports: Array[VirtioChannelPort]
  max_nr_ports: UInt32
  ctrl_out_queue: Array[Array[UInt8]]
  dirty_queue_mask: UInt64
end

impl Drop for VirtioChannel
  def drop!
    i = 0_u64
    while i < @ports.size
      if @ports[i].client_fd >= 0_i32
        _ = kvm_abi.close_fd(@ports[i].client_fd)
        @ports[i].client_fd = -1_i32
      end
      if @ports[i].listen_fd >= 0_i32
        _ = kvm_abi.close_fd(@ports[i].listen_fd)
        @ports[i].listen_fd = -1_i32
      end
      i += 1_u64
    end
  end
end

def channel_rx_queue_index(port_id: UInt32) -> UInt64
  if port_id == 0_u32 then 0_u64 else 2_u64 + port_id.to_u64 * 2_u64 end
end

def channel_tx_queue_index(port_id: UInt32) -> UInt64
  if port_id == 0_u32 then 1_u64 else 3_u64 + port_id.to_u64 * 2_u64 end
end

def make_ctrl_msg(port_id: UInt32, event: UInt16, value: UInt16, payload: Array[UInt8]) -> Array[UInt8]
  msg = Array[UInt8].new
  buf_push_u32_le!(mut msg, port_id)
  buf_push_u16_le!(mut msg, event)
  buf_push_u16_le!(mut msg, value)
  i = 0_u64
  while i < payload.size
    msg.push!(payload[i])
    i += 1_u64
  end
  msg
end

impl VirtioChannel
  pub def create(port_names: Array[String], max_ports: UInt32 = 4_u32) -> VirtioChannel
    mp = if max_ports < port_names.size.to_u32 then port_names.size.to_u32 else max_ports end
    mp = if mp == 0_u32 then 1_u32 else mp end
    # VirtIO multiport queue layout: port0 (0,1), ctrl (2,3), port1..N-1 (4..2+2*mp)
    nqueues = (2_u32 + mp * 2_u32).to_u16
    feats = VIRTIO_CONSOLE_F_SIZE | VIRTIO_CONSOLE_F_MULTIPORT

    ports = Array[VirtioChannelPort].new
    i = 0_u64
    while i < port_names.size
      ports.push!(VirtioChannelPort.create(i.to_u32, port_names[i]))
      i += 1_u64
    end

    VirtioChannel.new(
      transport: VirtioTransport.create(VIRTIO_DEV_CONSOLE, feats, nqueues, 128_u16),
      ports: ports,
      max_nr_ports: mp,
      ctrl_out_queue: Array[Array[UInt8]].new,
      dirty_queue_mask: 0_u64
    )
  end

  pub def port_count -> UInt32 = @ports.size.to_u32
  pub def irq_asserted? -> Bool = @transport.irq_asserted?
  pub def dirty_queues -> UInt64 = @dirty_queue_mask

  # Returns and clears the bitmask of virtqueues (bit q = queue q) that completed descriptors.
  # Callers with MSI-X MUST signal every queue vector in this mask (e.g. q2=ctrl_rx, q4=port1_rx).
  pub def take_dirty_queues! -> UInt64
    mask = @dirty_queue_mask
    @dirty_queue_mask = 0_u64
    mask
  end

  def mark_queue_dirty!(qidx: UInt64)
    if qidx < 64_u64
      @dirty_queue_mask = @dirty_queue_mask | (1_u64 << qidx)
    end
  end

  # Flushes any queued guest->host bytes for `idx` to its connected AF_UNIX client socket.
  # Preserves EAGAIN without closing; closes client & queues PORT_OPEN(0) on peer disconnect.
  def flush_port_tx_socket!(idx: UInt64)
    return if idx >= @ports.size
    cfd = @ports[idx].client_fd
    if cfd < 0_i32
      # For socket-backed ports with no connected host client, drop unconsumed guest TX bytes
      # so periodic agent writes cannot grow guest_to_host unboundedly.
      if @ports[idx].listen_fd >= 0_i32 && @ports[idx].guest_to_host.size > 0_u64
        @ports[idx].guest_to_host = Array[UInt8].new
      end
      return
    end
    return if @ports[idx].guest_to_host.size == 0_u64

    wrc = kvm_abi.fd_write_bytes(cfd, @ports[idx].guest_to_host)
    if wrc == 0_i32
      @ports[idx].guest_to_host = Array[UInt8].new
    elsif wrc > 0_i32
      sent = wrc.to_u64
      mut rem_buf = Array[UInt8].new
      ri = sent
      while ri < @ports[idx].guest_to_host.size
        rem_buf.push!(@ports[idx].guest_to_host[ri])
        ri += 1_u64
      end
      @ports[idx].guest_to_host = take rem_buf
    elsif wrc != -11_i32
      _ = kvm_abi.close_fd(cfd)
      @ports[idx].client_fd = -1_i32
      @ports[idx].host_connected = false
      @ports[idx].guest_to_host = Array[UInt8].new
      @ports[idx].host_to_guest = Array[UInt8].new
      if @ports[idx].guest_ready
        @ctrl_out_queue.push!(make_ctrl_msg(@ports[idx].id, VIRTIO_CONSOLE_PORT_OPEN, 0_u16, Array[UInt8].new))
      end
    end
  end

  pub def port_listen_fd(port_idx: UInt32) -> Int32
    return -1_i32 if port_idx.to_u64 >= @ports.size
    @ports[port_idx.to_u64].listen_fd
  end

  pub def port_client_fd(port_idx: UInt32) -> Int32
    return -1_i32 if port_idx.to_u64 >= @ports.size
    @ports[port_idx.to_u64].client_fd
  end

  # Binds a real non-blocking AF_UNIX listening socket (`server=on,wait=off`) for a named port
  # (e.g. guest agent or telemetry channels).
  pub def bind_port_socket!(port_idx: UInt32, sock_path: StrView) -> Result[Unit, String]
    return Err("VirtioChannel: port_idx #{port_idx} out of range") if port_idx.to_u64 >= @ports.size
    return Err("VirtioChannel: empty socket path") if sock_path.empty?

    parent = path.dirname(sock_path)
    if !parent.empty? && parent != "." && parent != "/"
      _ = fs.mkdir_all(parent, 0x1ED_i32)
    end

    lfd = kvm_abi.unix_listen(sock_path, 4_i32)
    if lfd < 0_i32
      return Err("VirtioChannel: unix_listen('#{sock_path}') failed (err=#{lfd})")
    end

    idx = port_idx.to_u64
    if @ports[idx].client_fd >= 0_i32
      _ = kvm_abi.close_fd(@ports[idx].client_fd)
      @ports[idx].client_fd = -1_i32
    end
    if @ports[idx].listen_fd >= 0_i32
      _ = kvm_abi.close_fd(@ports[idx].listen_fd)
    end
    @ports[idx].listen_fd = lfd
    @ports[idx].sock_path = sock_path.to_string
    @ports[idx].host_connected = false
    Ok(Unit)
  end

  # Polls all bound AF_UNIX port sockets (accept, socket read -> guest RX, guest TX -> socket write).
  # Returns true when >= 1 guest virtqueue descriptor was completed (IRQ needed).
  pub def poll_host_sockets!(mem: VirtioMemSpan) -> Bool
    completed = process_ctrl_tx!(mem) + flush_ctrl_rx!(mem)
    empty = Array[UInt8].new

    p = 0_u32
    while p.to_u64 < @ports.size
      idx = p.to_u64
      lfd = @ports[idx].listen_fd
      if lfd >= 0_i32
        new_cfd = kvm_abi.unix_accept(lfd)
        if new_cfd >= 0_i32
          if @ports[idx].client_fd >= 0_i32
            _ = kvm_abi.close_fd(@ports[idx].client_fd)
            @ports[idx].host_to_guest = Array[UInt8].new
            if @ports[idx].guest_ready
              @ctrl_out_queue.push!(make_ctrl_msg(p, VIRTIO_CONSOLE_PORT_OPEN, 0_u16, empty))
            end
          end
          @ports[idx].client_fd = new_cfd
          @ports[idx].host_connected = true
          if @ports[idx].guest_ready
            @ctrl_out_queue.push!(make_ctrl_msg(p, VIRTIO_CONSOLE_PORT_OPEN, 1_u16, empty))
          end
        end
      end

      # Guest TX -> host socket
      completed += process_port_tx!(mem, p)
      flush_port_tx_socket!(idx)

      # Host socket -> guest RX
      cfd2 = @ports[idx].client_fd
      if cfd2 >= 0_i32
        match kvm_abi.fd_read_nonblock(cfd2, 4096_u64)
          when Ok(chunk)
            if chunk.size > 0_u64
              ci = 0_u64
              while ci < chunk.size
                @ports[idx].host_to_guest.push!(chunk[ci])
                ci += 1_u64
              end
            end
          when Err(_)
            _ = kvm_abi.close_fd(cfd2)
            @ports[idx].client_fd = -1_i32
            @ports[idx].host_connected = false
            @ports[idx].host_to_guest = Array[UInt8].new
            if @ports[idx].guest_ready
              @ctrl_out_queue.push!(make_ctrl_msg(p, VIRTIO_CONSOLE_PORT_OPEN, 0_u16, empty))
            end
        end
      end

      completed += flush_port_rx!(mem, p)
      p += 1_u32
    end

    completed += flush_ctrl_rx!(mem)
    completed > 0_u32
  end

  pub def close!
    i = 0_u64
    while i < @ports.size
      if @ports[i].client_fd >= 0_i32
        _ = kvm_abi.close_fd(@ports[i].client_fd)
        @ports[i].client_fd = -1_i32
      end
      if @ports[i].listen_fd >= 0_i32
        _ = kvm_abi.close_fd(@ports[i].listen_fd)
        @ports[i].listen_fd = -1_i32
      end
      if !@ports[i].sock_path.empty?
        _ = kvm_abi.unlink_path(@ports[i].sock_path)
        @ports[i].sock_path = "".to_string
      end
      @ports[i].host_connected = false
      i += 1_u64
    end
  end

  pub def find_port_by_name(name: StrView) -> UInt32?
    i = 0_u64
    while i < @ports.size
      if @ports[i].name == name
        return Some(@ports[i].id)
      end
      i += 1_u64
    end
    nil
  end

  pub def add_port!(name: StrView) -> UInt32?
    return nil if @ports.size.to_u32 >= @max_nr_ports
    pid = @ports.size.to_u32
    @ports.push!(VirtioChannelPort.create(pid, name))
    empty = Array[UInt8].new
    @ctrl_out_queue.push!(make_ctrl_msg(pid, VIRTIO_CONSOLE_DEVICE_ADD, 0_u16, empty))
    name_bytes = str_to_byte_array(name)
    name_bytes.push!(0_u8)
    @ctrl_out_queue.push!(make_ctrl_msg(pid, VIRTIO_CONSOLE_PORT_NAME, 1_u16, name_bytes))
    @ctrl_out_queue.push!(make_ctrl_msg(pid, VIRTIO_CONSOLE_PORT_OPEN, 1_u16, empty))
    Some(pid)
  end

  pub def config_read(offset: UInt64, size: UInt32) -> UInt64
    cfg = Array[UInt8].new
    cfg.resize!(12_u64)
    # cols = 80, rows = 25
    cfg[0] = 80_u8
    cfg[2] = 25_u8
    # max_nr_ports at offset 4..7
    buf_write_u32_le!(mut cfg, 4_u64, @max_nr_ports)
    buf_read_sized(cfg, offset, size)
  end

  # Host -> Guest: enqueue bytes for a channel port.
  pub def host_send!(port_id: UInt32, data: Array[UInt8]) -> Bool
    return false if port_id.to_u64 >= @ports.size
    i = 0_u64
    while i < data.size
      @ports[port_id.to_u64].host_to_guest.push!(data[i])
      i += 1_u64
    end
    true
  end

  pub def host_send_str!(port_id: UInt32, text: StrView) -> Bool
    host_send!(port_id, str_to_byte_array(text))
  end

  # Guest -> Host: drain all bytes received from the guest on a channel port.
  pub def host_recv!(port_id: UInt32) -> Array[UInt8]
    out = Array[UInt8].new
    return out if port_id.to_u64 >= @ports.size
    src = @ports[port_id.to_u64].guest_to_host
    i = 0_u64
    while i < src.size
      out.push!(src[i])
      i += 1_u64
    end
    @ports[port_id.to_u64].guest_to_host = Array[UInt8].new
    out
  end

  pub def host_recv_str!(port_id: UInt32) -> String
    bytes_to_string(host_recv!(port_id))
  end

  # Processes guest -> host control messages on control TX queue (queue 3).
  pub def process_ctrl_tx!(mem: VirtioMemSpan) -> UInt32
    return 0_u32 if @transport.queues.size < 4_u64
    processed = 0_u32
    empty = Array[UInt8].new

    while true
      chain = @transport.queues[3].pop_avail!(mem) or break
      raw = chain.read_all(mem)
      if raw.size >= 8_u64
        pid = buf_read_u32_le(raw, 0_u64)
        ev = buf_read_u16_le(raw, 4_u64)
        val = buf_read_u16_le(raw, 6_u64)

        if ev == VIRTIO_CONSOLE_DEVICE_READY && val != 0_u16
          # OASIS VirtIO 1.2 §5.3.6.2: Announce all configured ports (PORT_ADD + NUL-terminated PORT_NAME)
          p = 0_u64
          while p < @ports.size
            pid_p = @ports[p].id
            @ctrl_out_queue.push!(make_ctrl_msg(pid_p, VIRTIO_CONSOLE_PORT_ADD, 0_u16, empty))
            if !@ports[p].name.empty?
              nb = str_to_byte_array(@ports[p].name)
              nb.push!(0_u8)
              @ctrl_out_queue.push!(make_ctrl_msg(pid_p, VIRTIO_CONSOLE_PORT_NAME, 1_u16, nb))
            end
            p += 1_u64
          end
        elsif ev == VIRTIO_CONSOLE_PORT_READY && pid.to_u64 < @ports.size
          @ports[pid.to_u64].guest_ready = val != 0_u16
          if val != 0_u16 && @ports[pid.to_u64].host_connected
            @ctrl_out_queue.push!(make_ctrl_msg(pid, VIRTIO_CONSOLE_PORT_OPEN, 1_u16, empty))
          end
        elsif ev == VIRTIO_CONSOLE_PORT_OPEN && pid.to_u64 < @ports.size
          @ports[pid.to_u64].guest_connected = val != 0_u16
        end
      end
      _ = @transport.queues[3].push_used!(mem, chain.head_idx, 0_u32)
      processed += 1_u32
    end

    if processed > 0_u32
      mark_queue_dirty!(3_u64)
      @transport.raise_queue_irq!
    end
    processed
  end

  # Flushes pending host -> guest control messages on control RX queue (queue 2).
  pub def flush_ctrl_rx!(mem: VirtioMemSpan) -> UInt32
    return 0_u32 if @transport.queues.size < 4_u64 || @ctrl_out_queue.size == 0_u64
    sent = 0_u32
    consumed = 0_u64

    while consumed < @ctrl_out_queue.size
      chain = @transport.queues[2].pop_avail!(mem) or break
      written = chain.write_all(mem, @ctrl_out_queue[consumed])
      _ = @transport.queues[2].push_used!(mem, chain.head_idx, written)
      consumed += 1_u64
      sent += 1_u32
    end

    if consumed > 0_u64
      rem = Array[Array[UInt8]].new
      i = consumed
      while i < @ctrl_out_queue.size
        rem.push!(@ctrl_out_queue[i])
        i += 1_u64
      end
      @ctrl_out_queue = rem
      mark_queue_dirty!(2_u64)
      @transport.raise_queue_irq!
    end
    sent
  end

  # Processes guest -> host data on port's TX virtqueue.
  pub def process_port_tx!(mem: VirtioMemSpan, port_id: UInt32) -> UInt32
    return 0_u32 if port_id.to_u64 >= @ports.size
    tx_q = channel_tx_queue_index(port_id)
    return 0_u32 if tx_q >= @transport.queues.size
    count = 0_u32

    while true
      chain = @transport.queues[tx_q].pop_avail!(mem) or break
      data = chain.read_all(mem)
      i = 0_u64
      while i < data.size
        @ports[port_id.to_u64].guest_to_host.push!(data[i])
        i += 1_u64
      end
      _ = @transport.queues[tx_q].push_used!(mem, chain.head_idx, 0_u32)
      count += 1_u32
    end

    if count > 0_u32
      flush_port_tx_socket!(port_id.to_u64)
      mark_queue_dirty!(tx_q)
      @transport.raise_queue_irq!
    end
    count
  end

  # Delivers host -> guest queued data onto port's RX virtqueue.
  pub def flush_port_rx!(mem: VirtioMemSpan, port_id: UInt32) -> UInt32
    return 0_u32 if port_id.to_u64 >= @ports.size
    rx_q = channel_rx_queue_index(port_id)
    return 0_u32 if rx_q >= @transport.queues.size
    return 0_u32 if @ports[port_id.to_u64].host_to_guest.size == 0_u64

    delivered = 0_u32
    while @ports[port_id.to_u64].host_to_guest.size > 0_u64
      chain = @transport.queues[rx_q].pop_avail!(mem) or break
      written = chain.write_all(mem, @ports[port_id.to_u64].host_to_guest)
      _ = @transport.queues[rx_q].push_used!(mem, chain.head_idx, written)
      total_sz = @ports[port_id.to_u64].host_to_guest.size
      if written.to_u64 >= total_sz
        @ports[port_id.to_u64].host_to_guest = Array[UInt8].new
      else
        rem = Array[UInt8].new
        i = written.to_u64
        while i < total_sz
          rem.push!(@ports[port_id.to_u64].host_to_guest[i])
          i += 1_u64
        end
        @ports[port_id.to_u64].host_to_guest = rem
      end
      delivered += 1_u32
    end

    if delivered > 0_u32
      mark_queue_dirty!(rx_q)
      @transport.raise_queue_irq!
    end
    delivered
  end

  pub def process_all!(mem: VirtioMemSpan) -> UInt32
    total = process_ctrl_tx!(mem) + flush_ctrl_rx!(mem)
    p = 0_u32
    while p.to_u64 < @ports.size
      total += process_port_tx!(mem, p)
      total += flush_port_rx!(mem, p)
      p += 1_u32
    end
    total += flush_ctrl_rx!(mem)
    total
  end

  pub def mmio_read(offset: UInt64, size: UInt32) -> UInt64
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      @transport.common_read(offset, size)
    elsif offset >= VIRTIO_MMIO_ISR_OFF && offset < VIRTIO_MMIO_DEVICE_OFF
      @transport.ack_isr!.to_u64
    elsif offset >= VIRTIO_MMIO_DEVICE_OFF
      config_read(offset - VIRTIO_MMIO_DEVICE_OFF, size)
    else
      0_u64
    end
  end

  pub def mmio_write!(offset: UInt64, size: UInt32, val: UInt64, mem: VirtioMemSpan) -> Bool
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      if offset == 0x14_u64 && (val & 0xFF_u64) == 0_u64
        # Reset guest-side port state & pending control queue on VirtIO device reset
        @ctrl_out_queue = Array[Array[UInt8]].new
        @dirty_queue_mask = 0_u64
        pi = 0_u64
        while pi < @ports.size
          @ports[pi].guest_ready = false
          @ports[pi].guest_connected = false
          @ports[pi].host_to_guest = Array[UInt8].new
          @ports[pi].guest_to_host = Array[UInt8].new
          pi += 1_u64
        end
      end
      @transport.common_write!(offset, size, val)
      false
    elsif offset >= VIRTIO_MMIO_NOTIFY_OFF && offset < VIRTIO_MMIO_ISR_OFF
      process_all!(mem) > 0_u32
    else
      false
    end
  end
end

# ============================================================================
# 7. VirtioRng (device_id = 4) — Host /dev/urandom Entropy Feeder
# ============================================================================

pub struct VirtioRng
  transport: VirtioTransport
  urandom: sys.OwnedFd
  bytes_served: UInt64
end

impl Drop for VirtioRng
  def drop!
    _ = @urandom.close!
  end
end

impl VirtioRng
  pub def open -> Result[VirtioRng, String]
    fd = kvm_abi.open_ro("/dev/urandom")
    if fd < 0_i32
      return Err("VirtioRng: failed to open /dev/urandom (err=#{fd})")
    end
    Ok(VirtioRng.new(
      transport: VirtioTransport.create(VIRTIO_DEV_RNG, 0_u64, 1_u16, 64_u16),
      urandom: sys.OwnedFd.from_raw(fd),
      bytes_served: 0_u64
    ))
  end

  pub def open? -> Bool = @urandom.valid?
  pub def irq_asserted? -> Bool = @transport.irq_asserted?

  pub def close!
    _ = @urandom.close!
  end

  pub def process_queue!(mem: VirtioMemSpan) -> UInt32
    return 0_u32 if !@urandom.valid? || @transport.queues.size == 0_u64
    served = 0_u32

    while true
      chain = @transport.queues[0].pop_avail!(mem) or break
      total_written = 0_u32
      i = 0_u64
      while i < chain.descs.size
        d = chain.descs[i]
        if d.is_write? && d.len > 0_u32
          hp_opt = mem.host_ptr(d.addr, d.len.to_u64)
          if hp_opt.some?
            match @urandom.read_raw!(hp_opt, d.len.to_int)
              when Ok(n)
                if n > 0
                  total_written += n.to_u32
                end
              when Err(_) then nil
            end
          end
        end
        i += 1_u64
      end
      _ = @transport.queues[0].push_used!(mem, chain.head_idx, total_written)
      @bytes_served += total_written.to_u64
      served += 1_u32
    end

    if served > 0_u32
      @transport.raise_queue_irq!
    end
    served
  end

  pub def mmio_read(offset: UInt64, size: UInt32) -> UInt64
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      @transport.common_read(offset, size)
    elsif offset >= VIRTIO_MMIO_ISR_OFF && offset < VIRTIO_MMIO_DEVICE_OFF
      @transport.ack_isr!.to_u64
    else
      0_u64
    end
  end

  pub def mmio_write!(offset: UInt64, size: UInt32, val: UInt64, mem: VirtioMemSpan) -> Bool
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      @transport.common_write!(offset, size, val)
      false
    elsif offset >= VIRTIO_MMIO_NOTIFY_OFF && offset < VIRTIO_MMIO_ISR_OFF
      process_queue!(mem) > 0_u32
    else
      false
    end
  end
end

# ============================================================================
# 8. VirtioInput (device_id = 18) — Absolute Tablet & Keyboard Event Ring
# ============================================================================

pub struct VirtioInputEvent
  ev_type: UInt16
  code: UInt16
  value: UInt32
end

pub struct VirtioInput
  transport: VirtioTransport
  name: String
  serial: String
  is_tablet: Bool
  is_keyboard: Bool
  cfg_select: UInt8
  cfg_subsel: UInt8
  pending_events: Array[VirtioInputEvent]
  events_delivered: UInt64
end

# Translates XT Set 1 scancode (with bit 7 = 0xE0 extended prefix)
# into a Linux evdev keycode (`KEY_*`, 1..=248). Returns 0 if unmapped.
pub def xt_scancode_to_evdev(scancode: UInt32) -> UInt16
  return 0_u16 if scancode == 0_u32 || scancode > 0xFF_u32
  ext = (scancode & 0x80_u32) != 0_u32
  base = scancode & 0x7F_u32
  if !ext
    if base >= 0x01_u32 && base <= 0x53_u32
      return base.to_u16
    elsif base == 0x56_u32
      return 86_u16  # KEY_102ND (<>)
    elsif base == 0x57_u32
      return 87_u16  # KEY_F11
    elsif base == 0x58_u32
      return 88_u16  # KEY_F12
    elsif base == 0x73_u32
      return 89_u16  # KEY_RO
    elsif base == 0x7D_u32
      return 124_u16 # KEY_YEN
    elsif base == 0x7E_u32
      return 121_u16 # KEY_KPCOMMA
    else
      return 0_u16
    end
  end

  # Extended (0xE0-prefixed) XT Set 1 -> Linux evdev keycode
  match base
    when 0x10_u32 then 165_u16 # KEY_PREVIOUSSONG
    when 0x19_u32 then 163_u16 # KEY_NEXTSONG
    when 0x1C_u32 then 96_u16  # KEY_KPENTER
    when 0x1D_u32 then 97_u16  # KEY_RIGHTCTRL
    when 0x20_u32 then 113_u16 # KEY_MUTE
    when 0x22_u32 then 164_u16 # KEY_PLAYPAUSE
    when 0x24_u32 then 166_u16 # KEY_STOPCD
    when 0x2E_u32 then 114_u16 # KEY_VOLUMEDOWN
    when 0x30_u32 then 115_u16 # KEY_VOLUMEUP
    when 0x35_u32 then 98_u16  # KEY_KPSLASH
    when 0x37_u32 then 99_u16  # KEY_SYSRQ (PrintScreen)
    when 0x38_u32 then 100_u16 # KEY_RIGHTALT (AltGr)
    when 0x46_u32 then 119_u16 # KEY_PAUSE
    when 0x47_u32 then 102_u16 # KEY_HOME
    when 0x48_u32 then 103_u16 # KEY_UP
    when 0x49_u32 then 104_u16 # KEY_PAGEUP
    when 0x4B_u32 then 105_u16 # KEY_LEFT
    when 0x4D_u32 then 106_u16 # KEY_RIGHT
    when 0x4F_u32 then 107_u16 # KEY_END
    when 0x50_u32 then 108_u16 # KEY_DOWN
    when 0x51_u32 then 109_u16 # KEY_PAGEDOWN
    when 0x52_u32 then 110_u16 # KEY_INSERT
    when 0x53_u32 then 111_u16 # KEY_DELETE
    when 0x5B_u32 then 125_u16 # KEY_LEFTMETA (Super/Win)
    when 0x5C_u32 then 126_u16 # KEY_RIGHTMETA
    when 0x5D_u32 then 127_u16 # KEY_COMPOSE (Menu)
    when 0x5E_u32 then 116_u16 # KEY_POWER
    when 0x5F_u32 then 142_u16 # KEY_SLEEP
    when 0x63_u32 then 143_u16 # KEY_WAKEUP
    when _ then 0_u16
  end
end

def i32_to_u32_bits(v: Int32) -> UInt32
  if v < 0_i32
    (0x100000000_u64 - (0 - v.to_int).to_u64).to_u32
  else
    v.to_u32
  end
end

impl VirtioInput
  pub def tablet(name: StrView = "Hyperion Absolute Tablet", serial: StrView = "hyperion-tab0") -> VirtioInput
    VirtioInput.new(
      transport: VirtioTransport.create(VIRTIO_DEV_INPUT, 0_u64, 2_u16, 128_u16),
      name: name.to_string,
      serial: serial.to_string,
      is_tablet: true,
      is_keyboard: false,
      cfg_select: 0_u8,
      cfg_subsel: 0_u8,
      pending_events: Array[VirtioInputEvent].new,
      events_delivered: 0_u64
    )
  end

  pub def keyboard(name: StrView = "Hyperion Keyboard", serial: StrView = "hyperion-kbd0") -> VirtioInput
    VirtioInput.new(
      transport: VirtioTransport.create(VIRTIO_DEV_INPUT, 0_u64, 2_u16, 128_u16),
      name: name.to_string,
      serial: serial.to_string,
      is_tablet: false,
      is_keyboard: true,
      cfg_select: 0_u8,
      cfg_subsel: 0_u8,
      pending_events: Array[VirtioInputEvent].new,
      events_delivered: 0_u64
    )
  end

  pub def combo(name: StrView = "Hyperion Tablet & Keyboard", serial: StrView = "hyperion-in0") -> VirtioInput
    VirtioInput.new(
      transport: VirtioTransport.create(VIRTIO_DEV_INPUT, 0_u64, 2_u16, 128_u16),
      name: name.to_string,
      serial: serial.to_string,
      is_tablet: true,
      is_keyboard: true,
      cfg_select: 0_u8,
      cfg_subsel: 0_u8,
      pending_events: Array[VirtioInputEvent].new,
      events_delivered: 0_u64
    )
  end

  pub def pending_count -> UInt64 = @pending_events.size
  pub def irq_asserted? -> Bool = @transport.irq_asserted?

  pub def inject_event!(ev_type: UInt16, code: UInt16, value: UInt32)
    @pending_events.push!(VirtioInputEvent.new(ev_type: ev_type, code: code, value: value))
  end

  pub def inject_key!(keycode: UInt16, pressed: Bool)
    inject_event!(EV_KEY, keycode, if pressed then 1_u32 else 0_u32 end)
    inject_event!(EV_SYN, SYN_REPORT, 0_u32)
  end

  # Translates XT Set 1 scancode (bit 7 = 0xE0 extended) -> Linux evdev keycode.
  pub def inject_xt_scancode!(scancode: UInt32, pressed: Bool)
    kc = xt_scancode_to_evdev(scancode)
    return if kc == 0_u16
    inject_key!(kc, pressed)
  end

  # Low-latency absolute pointer coordinate injection (0..32767).
  pub def inject_abs_pointer!(x: UInt32, y: UInt32)
    cx = if x > VIRTIO_INPUT_ABS_MAX then VIRTIO_INPUT_ABS_MAX else x end
    cy = if y > VIRTIO_INPUT_ABS_MAX then VIRTIO_INPUT_ABS_MAX else y end
    inject_event!(EV_ABS, ABS_X, cx)
    inject_event!(EV_ABS, ABS_Y, cy)
    inject_event!(EV_SYN, SYN_REPORT, 0_u32)
  end

  pub def inject_mouse_move!(abs_x: UInt32, abs_y: UInt32)
    inject_abs_pointer!(abs_x, abs_y)
  end

  pub def inject_rel_mouse!(dx: Int32, dy: Int32)
    return if dx == 0_i32 && dy == 0_i32
    if dx != 0_i32
      inject_event!(EV_REL, REL_X, i32_to_u32_bits(dx))
    end
    if dy != 0_i32
      inject_event!(EV_REL, REL_Y, i32_to_u32_bits(dy))
    end
    inject_event!(EV_SYN, SYN_REPORT, 0_u32)
  end

  pub def inject_button!(button: UInt16, pressed: Bool)
    inject_event!(EV_KEY, button, if pressed then 1_u32 else 0_u32 end)
    inject_event!(EV_SYN, SYN_REPORT, 0_u32)
  end

  # Maps pointer button codes (0|1=Left, 2=Middle, 3=Right, 4=Side, 5=Extra) to evdev BTN_*.
  pub def inject_mouse_button!(button: UInt8, pressed: Bool)
    code: UInt16 = if button == 0_u8 || button == 1_u8
      BTN_LEFT
    elsif button == 2_u8
      BTN_MIDDLE
    elsif button == 3_u8
      BTN_RIGHT
    elsif button == 4_u8
      BTN_SIDE
    elsif button == 5_u8
      BTN_EXTRA
    else
      0_u16
    end
    return if code == 0_u16
    inject_button!(code, pressed)
  end

  pub def inject_wheel!(delta: Int32)
    inject_event!(EV_REL, REL_WHEEL, i32_to_u32_bits(delta))
    inject_event!(EV_SYN, SYN_REPORT, 0_u32)
  end

  # Maps wheel deltas (supports both raw 120-unit HID notches and direct +/-1..8 notch counts)
  # to EV_REL wheel events, clamped to +/-1..8 steps per report.
  pub def inject_mouse_wheel!(dx: Int32, dy: Int32)
    emitted = false
    if dy != 0_i32
      steps_y = if dy >= 120_i32 || dy <= -120_i32
        dy.to_int / 120
      else
        dy.to_int
      end
      steps_y = if steps_y > 8 then 8 elsif steps_y < -8 then -8 else steps_y end
      if steps_y != 0
        inject_event!(EV_REL, REL_WHEEL, i32_to_u32_bits(steps_y.to_i32))
        emitted = true
      end
    end
    if dx != 0_i32
      steps_x = if dx >= 120_i32 || dx <= -120_i32
        dx.to_int / 120
      else
        dx.to_int
      end
      steps_x = if steps_x > 8 then 8 elsif steps_x < -8 then -8 else steps_x end
      if steps_x != 0
        inject_event!(EV_REL, REL_HWHEEL, i32_to_u32_bits(steps_x.to_i32))
        emitted = true
      end
    end
    if emitted
      inject_event!(EV_SYN, SYN_REPORT, 0_u32)
    end
  end

  # Flushes pending evdev events onto guest eventq; returns true when >= 1 event completed (IRQ needed).
  pub def flush_pending!(mem: VirtioMemSpan) -> Bool
    flush_events!(mem) > 0_u32
  end

  # Delivers pending evdev events onto eventq (queue 0) in complete EV_SYN groups so
  # a partially filled eventq never splits a key press/release or pointer report from SYN_REPORT.
  pub def flush_events!(mem: VirtioMemSpan) -> UInt32
    return 0_u32 if @transport.queues.size == 0_u64 || @pending_events.size == 0_u64
    delivered = 0_u32
    consumed = 0_u64

    while consumed < @pending_events.size
      # Find length of next atomic EV_SYN group
      group_end = consumed
      while group_end < @pending_events.size
        ev_chk = @pending_events[group_end]
        group_end += 1_u64
        break if ev_chk.ev_type == EV_SYN && ev_chk.code == SYN_REPORT
      end
      group_len = group_end - consumed
      avail_n = @transport.queues[0].avail_count(mem).to_u64
      break if avail_n < group_len

      g = consumed
      while g < group_end
        chain = @transport.queues[0].pop_avail!(mem) or break
        ev = @pending_events[g]
        pkt = Array[UInt8].new
        buf_push_u16_le!(mut pkt, ev.ev_type)
        buf_push_u16_le!(mut pkt, ev.code)
        buf_push_u32_le!(mut pkt, ev.value)
        written = chain.write_all(mem, pkt)
        _ = @transport.queues[0].push_used!(mem, chain.head_idx, written)
        @events_delivered += 1_u64
        consumed += 1_u64
        delivered += 1_u32
        g += 1_u64
      end
    end

    if consumed > 0_u64
      rem = Array[VirtioInputEvent].new
      i = consumed
      while i < @pending_events.size
        rem.push!(@pending_events[i])
        i += 1_u64
      end
      @pending_events = rem
      @transport.raise_queue_irq!
    end
    delivered
  end

  pub def process_statusq!(mem: VirtioMemSpan) -> UInt32
    return 0_u32 if @transport.queues.size < 2_u64
    n = 0_u32
    while true
      chain = @transport.queues[1].pop_avail!(mem) or break
      _ = @transport.queues[1].push_used!(mem, chain.head_idx, 0_u32)
      n += 1_u32
    end
    if n > 0_u32
      @transport.raise_queue_irq!
    end
    n
  end

  def build_config_page -> Array[UInt8]
    # struct virtio_input_config: select(0), subsel(1), size(2), reserved[5](3..7), u[128](8..135)
    cfg = Array[UInt8].new
    cfg.resize!(136_u64)
    cfg[0] = @cfg_select
    cfg[1] = @cfg_subsel

    if @cfg_select == VIRTIO_INPUT_CFG_ID_NAME
      nb = str_to_byte_array(@name)
      n = if nb.size < 128_u64 then nb.size else 128_u64 end
      cfg[2] = n.to_u8
      i = 0_u64
      while i < n
        cfg[8_u64 + i] = nb[i]
        i += 1_u64
      end
    elsif @cfg_select == VIRTIO_INPUT_CFG_ID_SERIAL
      sb = str_to_byte_array(@serial)
      n = if sb.size < 128_u64 then sb.size else 128_u64 end
      cfg[2] = n.to_u8
      i = 0_u64
      while i < n
        cfg[8_u64 + i] = sb[i]
        i += 1_u64
      end
    elsif @cfg_select == VIRTIO_INPUT_CFG_ID_DEVIDS
      # bustype(0x06=BUS_VIRTUAL), vendor(0x1AF4), product(1 or 2), version(1)
      cfg[2] = 8_u8
      cfg[8] = 0x06_u8
      cfg[10] = 0xF4_u8
      cfg[11] = 0x1A_u8
      cfg[12] = if @is_tablet then 2_u8 else 1_u8 end
      cfg[14] = 1_u8
    elsif @cfg_select == VIRTIO_INPUT_CFG_EV_BITS
      if @cfg_subsel == EV_KEY.to_u8
        if @is_keyboard
          # Mark full Linux evdev keycodes 1..248 supported (32 bytes = 256 bits)
          cfg[2] = 32_u8
          cfg[8] = 0xFE_u8 # bits 1..7 (bit 0 = KEY_RESERVED clear)
          i = 1_u64
          while i < 31_u64
            cfg[8_u64 + i] = 0xFF_u8
            i += 1_u64
          end
          cfg[8_u64 + 31_u64] = 0x01_u8 # keycode 248
        end
        if @is_tablet
          # Mark BTN_LEFT (272), BTN_RIGHT (273), BTN_MIDDLE (274), BTN_SIDE (275), BTN_EXTRA (276)
          cfg[2] = 36_u8
          cfg[8_u64 + 34_u64] = 0x1F_u8
        end
      elsif @cfg_subsel == EV_ABS.to_u8 && @is_tablet
        # ABS_X (bit 0) and ABS_Y (bit 1)
        cfg[2] = 1_u8
        cfg[8] = 0x03_u8
      elsif @cfg_subsel == EV_REL.to_u8 && @is_tablet
        # Standard virtio-tablet-pci EV_REL bitmap: ONLY REL_HWHEEL (bit 6) and REL_WHEEL (bit 8).
        # Never advertise REL_X/REL_Y on an absolute tablet (breaks libinput/Mutter/vioinput scaling).
        cfg[2] = 2_u8
        cfg[8] = 0x40_u8
        cfg[9] = 0x01_u8
      elsif @cfg_subsel == EV_LED.to_u8 && @is_keyboard
        # LED_NUML (bit 0), LED_CAPSL (bit 1), LED_SCROLLL (bit 2)
        cfg[2] = 1_u8
        cfg[8] = 0x07_u8
      elsif @cfg_subsel == EV_REP.to_u8 && @is_keyboard
        # REP_DELAY (bit 0), REP_PERIOD (bit 1) — enables guest kernel software key repeat
        cfg[2] = 1_u8
        cfg[8] = 0x03_u8
      end
    elsif @cfg_select == VIRTIO_INPUT_CFG_ABS_INFO && @is_tablet
      if @cfg_subsel == ABS_X.to_u8 || @cfg_subsel == ABS_Y.to_u8
        # min(0), max(32767), fuzz(0), flat(0), res(0) -> 20 bytes
        cfg[2] = 20_u8
        buf_write_u32_le!(mut cfg, 8_u64, 0_u32)
        buf_write_u32_le!(mut cfg, 12_u64, VIRTIO_INPUT_ABS_MAX)
      end
    end
    cfg
  end

  pub def config_read(offset: UInt64, size: UInt32) -> UInt64
    cfg = build_config_page
    buf_read_sized(cfg, offset, size)
  end

  pub def config_write!(offset: UInt64, size: UInt32, val: UInt64)
    if offset == 0_u64
      @cfg_select = (val & 0xFF_u64).to_u8
      if size >= 2_u32
        @cfg_subsel = ((val >> 8_u64) & 0xFF_u64).to_u8
      end
    elsif offset == 1_u64
      @cfg_subsel = (val & 0xFF_u64).to_u8
    end
  end

  pub def mmio_read(offset: UInt64, size: UInt32) -> UInt64
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      @transport.common_read(offset, size)
    elsif offset >= VIRTIO_MMIO_ISR_OFF && offset < VIRTIO_MMIO_DEVICE_OFF
      @transport.ack_isr!.to_u64
    elsif offset >= VIRTIO_MMIO_DEVICE_OFF
      config_read(offset - VIRTIO_MMIO_DEVICE_OFF, size)
    else
      0_u64
    end
  end

  pub def mmio_write!(offset: UInt64, size: UInt32, val: UInt64, mem: VirtioMemSpan) -> Bool
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      if offset == 0x14_u64 && (val & 0xFF_u64) == 0_u64
        # Clear any stale queued events on VirtIO device reset
        @pending_events.resize!(0_u64)
      end
      @transport.common_write!(offset, size, val)
      false
    elsif offset >= VIRTIO_MMIO_NOTIFY_OFF && offset < VIRTIO_MMIO_ISR_OFF
      q: UInt16 = if offset > VIRTIO_MMIO_NOTIFY_OFF
        ((offset - VIRTIO_MMIO_NOTIFY_OFF) / 4_u64).to_u16
      else
        (val & 0xFFFF_u64).to_u16
      end
      if q == 0_u16
        flush_events!(mem) > 0_u32
      else
        process_statusq!(mem) > 0_u32
      end
    elsif offset >= VIRTIO_MMIO_DEVICE_OFF
      config_write!(offset - VIRTIO_MMIO_DEVICE_OFF, size, val)
      false
    else
      false
    end
  end
end

# ============================================================================
# 9. VirtioBalloon (device_id = 5) — Dynamic RAM Reclaim via madvise_dontneed
# ============================================================================

pub struct VirtioBalloon
  transport: VirtioTransport
  num_pages: UInt32
  actual_pages: UInt32
  reclaimed_pages: UInt64
  deflated_pages: UInt64
end

impl VirtioBalloon
  pub def create -> VirtioBalloon
    feats = VIRTIO_BALLOON_F_DEFLATE_ON_OOM
    VirtioBalloon.new(
      transport: VirtioTransport.create(VIRTIO_DEV_BALLOON, feats, 2_u16, 128_u16),
      num_pages: 0_u32,
      actual_pages: 0_u32,
      reclaimed_pages: 0_u64,
      deflated_pages: 0_u64
    )
  end

  pub def set_target_pages!(pages: UInt32)
    @num_pages = pages
    @transport.raise_config_irq!
  end

  pub def set_target_mib!(mib: UInt32)
    set_target_pages!(mib * 256_u32)
  end

  pub def irq_asserted? -> Bool = @transport.irq_asserted?

  pub def config_read(offset: UInt64, size: UInt32) -> UInt64
    cfg = Array[UInt8].new
    cfg.resize!(8_u64)
    buf_write_u32_le!(mut cfg, 0_u64, @num_pages)
    buf_write_u32_le!(mut cfg, 4_u64, @actual_pages)
    buf_read_sized(cfg, offset, size)
  end

  pub def config_write!(offset: UInt64, size: UInt32, val: UInt64)
    if offset == 4_u64 && size == 4_u32
      @actual_pages = (val & 0xFFFFFFFF_u64).to_u32
    end
  end

  # Processes inflateq (queue 0): calls Linux `madvise(MADV_DONTNEED)` on each 4 KiB guest PFN.
  pub def process_inflate!(mem: VirtioMemSpan) -> UInt64
    return 0_u64 if @transport.queues.size == 0_u64
    reclaimed = 0_u64
    processed = 0_u32

    while true
      chain = @transport.queues[0].pop_avail!(mem) or break
      pfns_raw = chain.read_all(mem)
      count = pfns_raw.size / 4_u64
      i = 0_u64
      while i < count
        pfn = buf_read_u32_le(pfns_raw, i * 4_u64).to_u64
        gpa = pfn * 4096_u64
        hp_opt = mem.host_ptr(gpa, 4096_u64)
        if hp_opt.some?
          rc = kvm_abi.madvise_dontneed(hp_opt, 0_u64, 4096_u64)
          if rc == 0_i32
            reclaimed += 1_u64
          end
        end
        i += 1_u64
      end
      _ = @transport.queues[0].push_used!(mem, chain.head_idx, 0_u32)
      processed += 1_u32
    end

    if processed > 0_u32
      @reclaimed_pages += reclaimed
      @transport.raise_queue_irq!
    end
    reclaimed
  end

  # Processes deflateq (queue 1): acknowledges pages returned to guest.
  pub def process_deflate!(mem: VirtioMemSpan) -> UInt64
    return 0_u64 if @transport.queues.size < 2_u64
    deflated = 0_u64
    processed = 0_u32

    while true
      chain = @transport.queues[1].pop_avail!(mem) or break
      pfns_raw = chain.read_all(mem)
      deflated += pfns_raw.size / 4_u64
      _ = @transport.queues[1].push_used!(mem, chain.head_idx, 0_u32)
      processed += 1_u32
    end

    if processed > 0_u32
      @deflated_pages += deflated
      @transport.raise_queue_irq!
    end
    deflated
  end

  pub def mmio_read(offset: UInt64, size: UInt32) -> UInt64
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      @transport.common_read(offset, size)
    elsif offset >= VIRTIO_MMIO_ISR_OFF && offset < VIRTIO_MMIO_DEVICE_OFF
      @transport.ack_isr!.to_u64
    elsif offset >= VIRTIO_MMIO_DEVICE_OFF
      config_read(offset - VIRTIO_MMIO_DEVICE_OFF, size)
    else
      0_u64
    end
  end

  pub def mmio_write!(offset: UInt64, size: UInt32, val: UInt64, mem: VirtioMemSpan) -> Bool
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      @transport.common_write!(offset, size, val)
      false
    elsif offset >= VIRTIO_MMIO_NOTIFY_OFF && offset < VIRTIO_MMIO_ISR_OFF
      q = (val & 0xFFFF_u64).to_u16
      if q == 0_u16
        process_inflate!(mem) > 0_u64
      else
        process_deflate!(mem) > 0_u64
      end
    elsif offset >= VIRTIO_MMIO_DEVICE_OFF
      config_write!(offset - VIRTIO_MMIO_DEVICE_OFF, size, val)
      false
    else
      false
    end
  end
end

# ============================================================================
# 10. VirtioGpu2d (device_id = 16) — 2D Scanout & KMS Boot Display
# ============================================================================

pub struct VirtioGpuBackingEntry
  addr: UInt64
  length: UInt32
end

pub struct VirtioGpuResource2d
  resource_id: UInt32
  format: UInt32
  width: UInt32
  height: UInt32
  backing: Array[VirtioGpuBackingEntry]
  pixels: Array[UInt8]
end

pub struct VirtioGpuScanout
  scanout_id: UInt32
  enabled: Bool
  resource_id: UInt32
  x: UInt32
  y: UInt32
  width: UInt32
  height: UInt32
end

pub struct VirtioGpu2d
  transport: VirtioTransport
  width: UInt32
  height: UInt32
  num_scanouts: UInt32
  events_read: UInt32
  events_clear: UInt32
  resources: Array[VirtioGpuResource2d]
  scanout: VirtioGpuScanout
  edid: Array[UInt8]
  cursor_resource_id: UInt32
  cursor_x: UInt32
  cursor_y: UInt32
  cursor_hot_x: UInt32
  cursor_hot_y: UInt32
  cursor_visible: Bool
  cursor_dirty: Bool
  flush_dirty: Bool
  last_flush_x: UInt32
  last_flush_y: UInt32
  last_flush_w: UInt32
  last_flush_h: UInt32
  accum_dirty_valid: Bool
  accum_dirty_x: UInt32
  accum_dirty_y: UInt32
  accum_dirty_w: UInt32
  accum_dirty_h: UInt32
  scanout_changed: Bool
  flush_count: UInt64
  has_owned_scanout: Bool
end

# Formally verified Bochs-VBE fallback gate: once VirtIO-GPU has owned the primary
# scanout at least once since VM reset, DPMS screen blank (`SET_SCANOUT(0)`) must
# NEVER fall back to stale boot-time UEFI/efifb Bochs-VBE VRAM.
pub verified total def bochs_vbe_allowed?(
  gpu_scanout_res: UInt32,
  gpu_has_owned_scanout: Bool,
  bochs_enabled: Bool
) -> res: Bool
  ensures res == (bochs_enabled && gpu_scanout_res == 0_u32 && !gpu_has_owned_scanout)

  bochs_enabled && gpu_scanout_res == 0_u32 && !gpu_has_owned_scanout
end

def make_gpu_ctrl_hdr(resp_type: UInt32, flags: UInt32, fence_id: UInt64, ctx_id: UInt32) -> Array[UInt8]
  hdr = Array[UInt8].new
  buf_push_u32_le!(mut hdr, resp_type)
  buf_push_u32_le!(mut hdr, flags)
  buf_push_u64_le!(mut hdr, fence_id)
  buf_push_u32_le!(mut hdr, ctx_id)
  buf_push_u32_le!(mut hdr, 0_u32)
  hdr
end

# Copies a contiguous byte span `[src_off, src_off + len)` from `res.backing` into
# `res.pixels[dst_off..dst_off + len)` in a single O(SG_pages) pass.
def copy_from_sg_backing!(mem: VirtioMemSpan, mut res: VirtioGpuResource2d, src_off: UInt64, dst_off: UInt64, len: UInt64) -> Bool
  return true if len == 0_u64
  return false if dst_off > res.pixels.size || len > res.pixels.size - dst_off

  dst_ptr = res.pixels.as_mut_ptr
  sg_len = res.backing.size
  cur_sg_pos = 0_u64
  copied = 0_u64
  i = 0_u64
  while i < sg_len && copied < len
    elen = res.backing[i].length.to_u64
    need_off = src_off + copied
    if need_off < cur_sg_pos + elen
      in_ent_off = need_off - cur_sg_pos
      avail = elen - in_ent_off
      rem = len - copied
      take_n = if rem < avail then rem else avail end
      hp = mem.host_ptr(res.backing[i].addr + in_ent_off, take_n) or return false
      kvm_abi.mem_copy(dst_ptr, dst_off + copied, hp, 0_u64, take_n)
      copied += take_n
    end
    cur_sg_pos += elen
    i += 1_u64
  end
  copied == len
end

# Copies a 2D sub-rectangle `(rx, ry, rw, rh)` from `res.backing` (starting at `src_offset`)
# into `res.pixels` in O(rows + SG_pages) time using a monotonic SG cursor.
# Full-width rectangles (`rx == 0 && rw == res.width`) collapse into ONE contiguous O(SG_pages) copy.
def copy_rect_from_sg_backing!(
  mem: VirtioMemSpan,
  mut res: VirtioGpuResource2d,
  rx: UInt32,
  ry: UInt32,
  rw: UInt32,
  rh: UInt32,
  src_offset: UInt64
) -> Bool
  return true if rw == 0_u32 || rh == 0_u32
  res_w = res.width.to_u64
  stride = res_w * 4_u64
  row_bytes = rw.to_u64 * 4_u64

  if rx == 0_u32 && rw == res.width
    dst_start = ry.to_u64 * stride
    total_len = rh.to_u64 * stride
    return copy_from_sg_backing!(mem, mut res, src_offset, dst_start, total_len)
  end

  # Verify destination bounds upfront once
  last_row_end = (ry.to_u64 + rh.to_u64 - 1_u64) * stride + rx.to_u64 * 4_u64 + row_bytes
  return false if last_row_end > res.pixels.size

  dst_ptr = res.pixels.as_mut_ptr
  sg_len = res.backing.size
  sg_idx = 0_u64
  sg_pos = 0_u64
  row = 0_u64
  while row < rh.to_u64
    dst_row_off = (ry.to_u64 + row) * stride + rx.to_u64 * 4_u64
    src_row_off = src_offset + row * stride
    copied = 0_u64
    while copied < row_bytes
      return false if sg_idx >= sg_len
      elen = res.backing[sg_idx].length.to_u64
      need_off = src_row_off + copied
      if need_off >= sg_pos + elen
        sg_pos += elen
        sg_idx += 1_u64
        next
      end
      in_ent_off = need_off - sg_pos
      avail = elen - in_ent_off
      rem = row_bytes - copied
      take_n = if rem < avail then rem else avail end
      hp = mem.host_ptr(res.backing[sg_idx].addr + in_ent_off, take_n) or return false
      kvm_abi.mem_copy(dst_ptr, dst_row_off + copied, hp, 0_u64, take_n)
      copied += take_n
      if take_n == avail
        sg_pos += elen
        sg_idx += 1_u64
      end
    end
    row += 1_u64
  end
  true
end

impl VirtioGpu2d
  pub def create(width: UInt32 = 1920_u32, height: UInt32 = 1080_u32) -> VirtioGpu2d
    w = if width == 0_u32 then 1280_u32 else width end
    h = if height == 0_u32 then 720_u32 else height end
    VirtioGpu2d.new(
      transport: VirtioTransport.create(VIRTIO_DEV_GPU, VIRTIO_GPU_F_EDID, 2_u16, 128_u16),
      width: w,
      height: h,
      num_scanouts: 1_u32,
      events_read: 0_u32,
      events_clear: 0_u32,
      resources: Array[VirtioGpuResource2d].new,
      scanout: VirtioGpuScanout.new(
        scanout_id: 0_u32,
        enabled: false,
        resource_id: 0_u32,
        x: 0_u32,
        y: 0_u32,
        width: w,
        height: h
      ),
      edid: fb_shm.build_edid_128(w, h),
      cursor_resource_id: 0_u32,
      cursor_x: 0_u32,
      cursor_y: 0_u32,
      cursor_hot_x: 0_u32,
      cursor_hot_y: 0_u32,
      cursor_visible: false,
      cursor_dirty: false,
      flush_dirty: false,
      last_flush_x: 0_u32,
      last_flush_y: 0_u32,
      last_flush_w: 0_u32,
      last_flush_h: 0_u32,
      accum_dirty_valid: false,
      accum_dirty_x: 0_u32,
      accum_dirty_y: 0_u32,
      accum_dirty_w: 0_u32,
      accum_dirty_h: 0_u32,
      scanout_changed: true,
      flush_count: 0_u64,
      has_owned_scanout: false
    )
  end

  def union_accum_dirty!(rx: UInt32, ry: UInt32, rw: UInt32, rh: UInt32)
    return if rw == 0_u32 || rh == 0_u32
    if !@accum_dirty_valid
      @accum_dirty_x = rx
      @accum_dirty_y = ry
      @accum_dirty_w = rw
      @accum_dirty_h = rh
      @accum_dirty_valid = true
    else
      x0 = fb_shm.hfb0_rect_union_min(@accum_dirty_x.to_u64, rx.to_u64)
      y0 = fb_shm.hfb0_rect_union_min(@accum_dirty_y.to_u64, ry.to_u64)
      x1 = fb_shm.hfb0_rect_union_max(@accum_dirty_x.to_u64 + @accum_dirty_w.to_u64, rx.to_u64 + rw.to_u64)
      y1 = fb_shm.hfb0_rect_union_max(@accum_dirty_y.to_u64 + @accum_dirty_h.to_u64, ry.to_u64 + rh.to_u64)
      @accum_dirty_x = x0.to_u32
      @accum_dirty_y = y0.to_u32
      @accum_dirty_w = (x1 - x0).to_u32
      @accum_dirty_h = (y1 - y0).to_u32
    end
  end

  pub def has_owned_scanout? -> Bool = @has_owned_scanout

  # Called ONLY on full VM reset so UEFI/OVMF Bochs-VBE can render the next boot
  # until the newly booted OS activates VirtIO-GPU again.
  pub def reset_scanout_ownership!
    @has_owned_scanout = false
    @scanout.enabled = false
    @scanout.resource_id = 0_u32
  end

  pub def resource_count -> UInt64
    cnt = 0_u64
    i = 0_u64
    while i < @resources.size
      if @resources[i].resource_id != 0_u32
        cnt += 1_u64
      end
      i += 1_u64
    end
    cnt
  end
  pub def irq_asserted? -> Bool = @transport.irq_asserted?
  pub def needs_hfb0_flush? -> Bool = @flush_dirty || @cursor_dirty

  # Updates primary display mode, regenerates EDID 1.3 DTD, sets VIRTIO_GPU_EVENT_DISPLAY,
  # and raises a config-change interrupt (`transport.isr_status |= 0x02`).
  pub def set_display_size!(width: UInt32, height: UInt32)
    w = if width < 64_u32 then 64_u32 elsif width > 7680_u32 then 7680_u32 else width end
    h = if height < 64_u32 then 64_u32 elsif height > 4320_u32 then 4320_u32 else height end
    @width = w
    @height = h
    # Do NOT clobber active scanout dimensions while a guest resource is still bound —
    # otherwise flush_to_hfb0! crops the top-left (w x h) out of the larger guest desktop!
    # The guest updates @scanout.width/height via VIRTIO_GPU_CMD_SET_SCANOUT once it handles
    # VIRTIO_GPU_EVENT_DISPLAY.
    if @scanout.resource_id == 0_u32
      @scanout.width = w
      @scanout.height = h
    end
    @edid = fb_shm.build_edid_128(w, h)
    @events_read = @events_read | VIRTIO_GPU_EVENT_DISPLAY
    @transport.raise_config_irq!
  end

  # Publishes only the updated hardware cursor bitmap & hotspot metadata into HFB0 SHM
  # WITHOUT copying the primary 2D scanout or bumping HFB0 frame_seq.
  pub def flush_cursor_to_hfb0!(mut hfb: fb_shm.Hfb0Shm)
    return if !@cursor_dirty
    if @cursor_visible && @cursor_resource_id != 0_u32
      cidx = find_resource_index(@cursor_resource_id)
      if cidx >= 0
        ci = cidx.to_u64
        cw = @resources[ci].width
        ch = @resources[ci].height
        cfmt = @resources[ci].format
        cpx_size = @resources[ci].pixels.size
        if cw > 0_u32 && ch > 0_u32 && cpx_size >= cw.to_u64 * ch.to_u64 * 4_u64
          if cfmt == VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM || cfmt == VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM
            _ = hfb.publish_cursor!(@resources[ci].pixels.as_ptr, cw, ch, @cursor_hot_x.to_i32, @cursor_hot_y.to_i32, true)
          else
            # Convert BGRA8888 cursor resource to RGBA8888 for HFB0 cursor slot
            nbytes = cw.to_u64 * ch.to_u64 * 4_u64
            rgba = Array[UInt8].new
            rgba.resize!(nbytes)
            bi = 0_u64
            while bi + 3_u64 < nbytes
              rgba[bi] = @resources[ci].pixels[bi + 2_u64]
              rgba[bi + 1_u64] = @resources[ci].pixels[bi + 1_u64]
              rgba[bi + 2_u64] = @resources[ci].pixels[bi]
              rgba[bi + 3_u64] = @resources[ci].pixels[bi + 3_u64]
              bi += 4_u64
            end
            _ = hfb.publish_cursor!(rgba.as_ptr, cw, ch, @cursor_hot_x.to_i32, @cursor_hot_y.to_i32, true)
          end
        end
      end
    else
      _ = hfb.publish_cursor!(Ffi.null, 0_u32, 0_u32, 0_i32, 0_i32, false)
    end
    @cursor_dirty = false
  end

  # Publishes the active 2D scanout (and any updated hardware cursor) into HFB0 SHM.
  # B8G8R8A8/B8G8R8X8 scanouts publish zero-swizzle as HFB0_FMT_BGRA.
  pub def flush_to_hfb0!(mut hfb: fb_shm.Hfb0Shm) -> UInt64
    flush_cursor_to_hfb0!(mut hfb)

    @flush_dirty = false
    return 0_u64 if !@scanout.enabled || @scanout.resource_id == 0_u32
    idx = find_resource_index(@scanout.resource_id)
    return 0_u64 if idx < 0
    ri = idx.to_u64
    rw = @resources[ri].width
    rh = @resources[ri].height
    rfmt = @resources[ri].format
    return 0_u64 if rw == 0_u32 || rh == 0_u32 || @resources[ri].pixels.size < rw.to_u64 * rh.to_u64 * 4_u64

    hfb_fmt = if rfmt == VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM || rfmt == VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM
      fb_shm.HFB0_FMT_RGBA
    else
      fb_shm.HFB0_FMT_BGRA
    end
    # Publish the exact active scanout rectangle (e.g. 1920x1080 out of a 1920x1088
    # macroblock-aligned DRM resource) so display height & absolute pointer Y match 1:1.
    sx = @scanout.x
    sy = @scanout.y
    sw = if @scanout.width > 0_u32 then @scanout.width else rw end
    sh = if @scanout.height > 0_u32 then @scanout.height else rh end
    if sx >= rw || sy >= rh || sw > rw - sx || sh > rh - sy
      sx = 0_u32
      sy = 0_u32
      sw = rw
      sh = rh
    end
    src_stride = rw * 4_u32
    src_off = (sy.to_u64 * rw.to_u64 + sx.to_u64) * 4_u64
    src_ptr = kvm_abi.ptr_offset(@resources[ri].pixels.as_ptr, src_off)
    mut pub_dx: UInt32 = 0_u32
    mut pub_dy: UInt32 = 0_u32
    mut pub_dw: UInt32 = 0_u32
    mut pub_dh: UInt32 = 0_u32
    if @scanout_changed
      hfb.invalidate_dirty_history!
      @scanout_changed = false
    elsif @accum_dirty_valid
      # Clamp accumulated resource dirty rect to the active scanout viewport `[sx..sx+sw, sy..sy+sh)`
      ax0 = @accum_dirty_x.to_u64
      ay0 = @accum_dirty_y.to_u64
      ax1 = ax0 + @accum_dirty_w.to_u64
      ay1 = ay0 + @accum_dirty_h.to_u64
      sx0 = sx.to_u64
      sy0 = sy.to_u64
      sx1 = sx0 + sw.to_u64
      sy1 = sy0 + sh.to_u64
      cx0 = fb_shm.hfb0_rect_union_max(ax0, sx0)
      cy0 = fb_shm.hfb0_rect_union_max(ay0, sy0)
      cx1 = fb_shm.hfb0_rect_union_min(ax1, sx1)
      cy1 = fb_shm.hfb0_rect_union_min(ay1, sy1)
      if cx1 > cx0 && cy1 > cy0
        pub_dx = (cx0 - sx0).to_u32
        pub_dy = (cy0 - sy0).to_u32
        pub_dw = (cx1 - cx0).to_u32
        pub_dh = (cy1 - cy0).to_u32
      end
    end
    @accum_dirty_valid = false
    hfb.publish_frame!(
      src_ptr,
      sw,
      sh,
      src_stride,
      hfb_fmt,
      pub_dx,
      pub_dy,
      pub_dw,
      pub_dh
    )
  end

  pub def find_resource_index(resource_id: UInt32) -> Int64
    return -1 if resource_id == 0_u32
    i = 0_u64
    while i < @resources.size
      if @resources[i].resource_id == resource_id
        return i.to_int
      end
      i += 1_u64
    end
    -1
  end

  def find_free_resource_slot -> Int64
    i = 0_u64
    while i < @resources.size
      if @resources[i].resource_id == 0_u32
        return i.to_int
      end
      i += 1_u64
    end
    -1
  end

  pub def copy_scanout_pixels -> Array[UInt8]
    out = Array[UInt8].new
    return out if !@scanout.enabled || @scanout.resource_id == 0_u32
    idx = find_resource_index(@scanout.resource_id)
    return out if idx < 0
    ri = idx.to_u64
    sz = @resources[ri].pixels.size
    return out if sz == 0_u64
    out.resize!(sz)
    kvm_abi.mem_copy(out.as_mut_ptr, 0_u64, @resources[ri].pixels.as_ptr, 0_u64, sz)
    out
  end

  pub def config_read(offset: UInt64, size: UInt32) -> UInt64
    cfg = Array[UInt8].new
    cfg.resize!(16_u64)
    buf_write_u32_le!(mut cfg, 0_u64, @events_read)
    buf_write_u32_le!(mut cfg, 4_u64, @events_clear)
    buf_write_u32_le!(mut cfg, 8_u64, @num_scanouts)
    buf_write_u32_le!(mut cfg, 12_u64, 0_u32)
    buf_read_sized(cfg, offset, size)
  end

  pub def config_write!(offset: UInt64, size: UInt32, val: UInt64)
    if offset == 4_u64 && size == 4_u32
      mask = (val & 0xFFFFFFFF_u64).to_u32
      @events_clear = mask
      @events_read = @events_read & (mask ^ 0xFFFFFFFF_u32)
    end
  end

  # Processes controlq (queue 0) 2D commands. Returns number of commands handled.
  pub def process_controlq!(mem: VirtioMemSpan) -> UInt32
    return 0_u32 if @transport.queues.size == 0_u64
    handled = 0_u32

    while true
      chain = @transport.queues[0].pop_avail!(mem) or break
      req = chain.read_all(mem)
      resp = Array[UInt8].new

      if req.size < 24_u64
        resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, 0_u32, 0_u64, 0_u32)
      else
        cmd = buf_read_u32_le(req, 0_u64)
        flags = buf_read_u32_le(req, 4_u64)
        fence_id = buf_read_u64_le(req, 8_u64)
        ctx_id = buf_read_u32_le(req, 16_u64)
        resp_flags = if (flags & VIRTIO_GPU_FLAG_FENCE) != 0_u32 then VIRTIO_GPU_FLAG_FENCE else 0_u32 end

        if cmd == VIRTIO_GPU_CMD_GET_DISPLAY_INFO
          resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_DISPLAY_INFO, resp_flags, fence_id, ctx_id)
          # 16 display_one entries (24 bytes each: rect x,y,w,h + enabled + flags)
          s = 0_u32
          while s < VIRTIO_GPU_MAX_SCANOUTS
            if s == 0_u32
              buf_push_u32_le!(mut resp, 0_u32)
              buf_push_u32_le!(mut resp, 0_u32)
              buf_push_u32_le!(mut resp, @width)
              buf_push_u32_le!(mut resp, @height)
              buf_push_u32_le!(mut resp, 1_u32)
              buf_push_u32_le!(mut resp, 0_u32)
            else
              buf_push_u32_le!(mut resp, 0_u32)
              buf_push_u32_le!(mut resp, 0_u32)
              buf_push_u32_le!(mut resp, 0_u32)
              buf_push_u32_le!(mut resp, 0_u32)
              buf_push_u32_le!(mut resp, 0_u32)
              buf_push_u32_le!(mut resp, 0_u32)
            end
            s += 1_u32
          end
        elsif cmd == VIRTIO_GPU_CMD_RESOURCE_CREATE_2D
          if req.size < 40_u64
            resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id, ctx_id)
          else
            rid = buf_read_u32_le(req, 24_u64)
            fmt = buf_read_u32_le(req, 28_u64)
            rw = buf_read_u32_le(req, 32_u64)
            rh = buf_read_u32_le(req, 36_u64)
            if rid == 0_u32 || rw == 0_u32 || rh == 0_u32 || rw > 8192_u32 || rh > 8192_u32 || find_resource_index(rid) >= 0
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, resp_flags, fence_id, ctx_id)
            else
              px = Array[UInt8].new
              px.resize!(rw.to_u64 * rh.to_u64 * 4_u64)
              new_res = VirtioGpuResource2d.new(
                resource_id: rid,
                format: fmt,
                width: rw,
                height: rh,
                backing: Array[VirtioGpuBackingEntry].new,
                pixels: take px
              )
              free_idx = find_free_resource_slot
              if free_idx >= 0
                @resources[free_idx.to_u64] = take new_res
              else
                @resources.push!(take new_res)
              end
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id, ctx_id)
            end
          end
        elsif cmd == VIRTIO_GPU_CMD_RESOURCE_UNREF
          if req.size < 32_u64
            resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id, ctx_id)
          else
            rid = buf_read_u32_le(req, 24_u64)
            idx = find_resource_index(rid)
            if idx < 0
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, resp_flags, fence_id, ctx_id)
            else
              # O(1) in-place slot clear (never deep-clones surviving 1080p framebuffers)
              ui = idx.to_u64
              @resources[ui].resource_id = 0_u32
              @resources[ui].format = 0_u32
              @resources[ui].width = 0_u32
              @resources[ui].height = 0_u32
              @resources[ui].backing = Array[VirtioGpuBackingEntry].new
              @resources[ui].pixels = Array[UInt8].new
              if @scanout.resource_id == rid
                @scanout.enabled = false
                @scanout.resource_id = 0_u32
              end
              if @cursor_resource_id == rid
                @cursor_resource_id = 0_u32
                @cursor_visible = false
                @cursor_dirty = true
              end
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id, ctx_id)
            end
          end
        elsif cmd == VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING
          if req.size < 32_u64
            resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id, ctx_id)
          else
            rid = buf_read_u32_le(req, 24_u64)
            nr = buf_read_u32_le(req, 28_u64)
            idx = find_resource_index(rid)
            if idx < 0
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, resp_flags, fence_id, ctx_id)
            elsif req.size < 32_u64 + nr.to_u64 * 16_u64
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id, ctx_id)
            else
              entries = Array[VirtioGpuBackingEntry].new
              e = 0_u64
              while e < nr.to_u64
                eoff = 32_u64 + e * 16_u64
                entries.push!(VirtioGpuBackingEntry.new(
                  addr: buf_read_u64_le(req, eoff),
                  length: buf_read_u32_le(req, eoff + 8_u64)
                ))
                e += 1_u64
              end
              @resources[idx.to_u64].backing = take entries
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id, ctx_id)
            end
          end
        elsif cmd == VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING
          if req.size < 32_u64
            resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id, ctx_id)
          else
            rid = buf_read_u32_le(req, 24_u64)
            idx = find_resource_index(rid)
            if idx < 0
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, resp_flags, fence_id, ctx_id)
            else
              @resources[idx.to_u64].backing = Array[VirtioGpuBackingEntry].new
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id, ctx_id)
            end
          end
        elsif cmd == VIRTIO_GPU_CMD_SET_SCANOUT
          if req.size < 48_u64
            resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id, ctx_id)
          else
            rx = buf_read_u32_le(req, 24_u64)
            ry = buf_read_u32_le(req, 28_u64)
            rw = buf_read_u32_le(req, 32_u64)
            rh = buf_read_u32_le(req, 36_u64)
            sid = buf_read_u32_le(req, 40_u64)
            rid = buf_read_u32_le(req, 44_u64)
            if sid >= @num_scanouts
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID, resp_flags, fence_id, ctx_id)
            elsif rid == 0_u32
              @scanout.enabled = false
              @scanout.resource_id = 0_u32
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id, ctx_id)
            elsif find_resource_index(rid) < 0
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, resp_flags, fence_id, ctx_id)
            else
              if !@scanout.enabled || @scanout.resource_id != rid || @scanout.x != rx || @scanout.y != ry || @scanout.width != rw || @scanout.height != rh
                @scanout_changed = true
                @accum_dirty_valid = false
              end
              @scanout.enabled = true
              @scanout.resource_id = rid
              @scanout.x = rx
              @scanout.y = ry
              @scanout.width = rw
              @scanout.height = rh
              @has_owned_scanout = true
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id, ctx_id)
            end
          end
        elsif cmd == VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D
          if req.size < 56_u64
            resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id, ctx_id)
          else
            rx = buf_read_u32_le(req, 24_u64)
            ry = buf_read_u32_le(req, 28_u64)
            rw = buf_read_u32_le(req, 32_u64)
            rh = buf_read_u32_le(req, 36_u64)
            src_offset = buf_read_u64_le(req, 40_u64)
            rid = buf_read_u32_le(req, 48_u64)
            idx = find_resource_index(rid)
            if idx < 0
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, resp_flags, fence_id, ctx_id)
            else
              ri = idx.to_u64
              res_w = @resources[ri].width
              res_h = @resources[ri].height
              if rx > res_w || ry > res_h || rw > res_w - rx || rh > res_h - ry
                resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id, ctx_id)
              else
                ok = copy_rect_from_sg_backing!(mem, mut @resources[ri], rx, ry, rw, rh, src_offset)
                if ok
                  if @scanout.enabled && rid == @scanout.resource_id
                    union_accum_dirty!(rx, ry, rw, rh)
                  end
                  resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id, ctx_id)
                else
                  resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, resp_flags, fence_id, ctx_id)
                end
              end
            end
          end
        elsif cmd == VIRTIO_GPU_CMD_RESOURCE_FLUSH
          if req.size < 48_u64
            resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id, ctx_id)
          else
            fx = buf_read_u32_le(req, 24_u64)
            fy = buf_read_u32_le(req, 28_u64)
            fw = buf_read_u32_le(req, 32_u64)
            fh = buf_read_u32_le(req, 36_u64)
            rid = buf_read_u32_le(req, 40_u64)
            if find_resource_index(rid) < 0
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID, resp_flags, fence_id, ctx_id)
            else
              @flush_count += 1_u64
              if @scanout.enabled && rid == @scanout.resource_id
                @last_flush_x = fx
                @last_flush_y = fy
                @last_flush_w = fw
                @last_flush_h = fh
                union_accum_dirty!(fx, fy, fw, fh)
                @flush_dirty = true
              elsif rid == @cursor_resource_id && @cursor_visible
                @cursor_dirty = true
              end
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id, ctx_id)
            end
          end
        elsif cmd == VIRTIO_GPU_CMD_GET_EDID
          if req.size < 32_u64
            resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER, resp_flags, fence_id, ctx_id)
          else
            sid = buf_read_u32_le(req, 24_u64)
            if sid >= @num_scanouts
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID, resp_flags, fence_id, ctx_id)
            else
              # struct virtio_gpu_resp_edid: 24B ctrl_hdr + size(u32=128) + padding(u32=0) + edid[1024]
              resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_EDID, resp_flags, fence_id, ctx_id)
              edid_len = if @edid.size >= 128_u64 then 128_u32 else @edid.size.to_u32 end
              buf_push_u32_le!(mut resp, edid_len)
              buf_push_u32_le!(mut resp, 0_u32)
              resp.resize!(1056_u64)
              ei = 0_u64
              while ei < edid_len.to_u64
                resp[32_u64 + ei] = @edid[ei]
                ei += 1_u64
              end
            end
          end
        else
          resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_ERR_UNSPEC, resp_flags, fence_id, ctx_id)
        end
      end

      written = chain.write_all(mem, resp)
      _ = @transport.queues[0].push_used!(mem, chain.head_idx, written)
      handled += 1_u32
    end

    if handled > 0_u32
      @transport.raise_queue_irq!
    end
    handled
  end

  # Processes cursorq (queue 1): UPDATE_CURSOR (0x0300) and MOVE_CURSOR (0x0301).
  pub def process_cursorq!(mem: VirtioMemSpan) -> UInt32
    return 0_u32 if @transport.queues.size < 2_u64
    n = 0_u32
    while true
      chain = @transport.queues[1].pop_avail!(mem) or break
      req = chain.read_all(mem)
      written = 0_u32
      if req.size >= 56_u64
        cmd = buf_read_u32_le(req, 0_u64)
        flags = buf_read_u32_le(req, 4_u64)
        fence_id = buf_read_u64_le(req, 8_u64)
        ctx_id = buf_read_u32_le(req, 16_u64)
        cx = buf_read_u32_le(req, 28_u64)
        cy = buf_read_u32_le(req, 32_u64)
        rid = buf_read_u32_le(req, 40_u64)
        hx = buf_read_u32_le(req, 44_u64)
        hy = buf_read_u32_le(req, 48_u64)
        if cmd == VIRTIO_GPU_CMD_UPDATE_CURSOR
          @cursor_x = cx
          @cursor_y = cy
          @cursor_resource_id = rid
          @cursor_hot_x = hx
          @cursor_hot_y = hy
          @cursor_visible = rid != 0_u32
          @cursor_dirty = true
        elsif cmd == VIRTIO_GPU_CMD_MOVE_CURSOR
          @cursor_x = cx
          @cursor_y = cy
        end
        if chain.writable_len >= 24_u64
          resp_flags = if (flags & VIRTIO_GPU_FLAG_FENCE) != 0_u32 then VIRTIO_GPU_FLAG_FENCE else 0_u32 end
          resp = make_gpu_ctrl_hdr(VIRTIO_GPU_RESP_OK_NODATA, resp_flags, fence_id, ctx_id)
          written = chain.write_all(mem, resp)
        end
      end
      _ = @transport.queues[1].push_used!(mem, chain.head_idx, written)
      n += 1_u32
    end
    if n > 0_u32
      @transport.raise_queue_irq!
    end
    n
  end

  pub def mmio_read(offset: UInt64, size: UInt32) -> UInt64
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      @transport.common_read(offset, size)
    elsif offset >= VIRTIO_MMIO_ISR_OFF && offset < VIRTIO_MMIO_DEVICE_OFF
      @transport.ack_isr!.to_u64
    elsif offset >= VIRTIO_MMIO_DEVICE_OFF
      config_read(offset - VIRTIO_MMIO_DEVICE_OFF, size)
    else
      0_u64
    end
  end

  pub def mmio_write!(offset: UInt64, size: UInt32, val: UInt64, mem: VirtioMemSpan) -> Bool
    if offset < VIRTIO_MMIO_NOTIFY_OFF
      if offset == 0x14_u64 && (val & 0xFF_u64) == 0_u64
        # Clear scanout, cursor, and 2D resources on VirtIO device reset
        @resources = Array[VirtioGpuResource2d].new
        @scanout.enabled = false
        @scanout.resource_id = 0_u32
        @cursor_resource_id = 0_u32
        @cursor_visible = false
        @cursor_dirty = false
        @flush_dirty = false
        @accum_dirty_valid = false
        @scanout_changed = true
        @events_read = 0_u32
        @events_clear = 0_u32
      end
      @transport.common_write!(offset, size, val)
      false
    elsif offset >= VIRTIO_MMIO_NOTIFY_OFF && offset < VIRTIO_MMIO_ISR_OFF
      q: UInt16 = if offset > VIRTIO_MMIO_NOTIFY_OFF
        ((offset - VIRTIO_MMIO_NOTIFY_OFF) / 4_u64).to_u16
      else
        (val & 0xFFFF_u64).to_u16
      end
      if q == 0_u16
        process_controlq!(mem) > 0_u32
      else
        process_cursorq!(mem) > 0_u32
      end
    elsif offset >= VIRTIO_MMIO_DEVICE_OFF
      config_write!(offset - VIRTIO_MMIO_DEVICE_OFF, size, val)
      false
    else
      false
    end
  end

  # Convenience MMIO write that flushes dirty scanout and/or cursor into Hfb0Shm.
  # Cursor-only updates (UPDATE_CURSOR with !@flush_dirty) update HFB0 cursor metadata
  # and cursor_seq WITHOUT copying the 8.3 MB scanout or incrementing frame_seq.
  pub def mmio_write_with_hfb0!(offset: UInt64, size: UInt32, val: UInt64, mem: VirtioMemSpan, mut hfb: fb_shm.Hfb0Shm) -> Bool
    irq = mmio_write!(offset, size, val, mem)
    if @flush_dirty
      _ = flush_to_hfb0!(mut hfb)
    elsif @cursor_dirty
      flush_cursor_to_hfb0!(mut hfb)
    end
    irq
  end
end
