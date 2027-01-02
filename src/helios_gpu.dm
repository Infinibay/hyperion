# Hyperion — Unified Helios WDDM 2.x Virtual GPU Device (`4859:0201`)
#
# 100% Pure Demantoid. Zero QEMU, zero custom C files.
# Implements RFC-0003 HYP-02..HYP-07:
# - Embedded UEFI PE32+ GOP PCI Expansion ROM (`HeliosGop.rom`, BAR `0x30`, 6144 B)
# - Page-isolated BAR2 (64 KiB):
#     0x0000..0x0FFF: Bochs-VBE / EDID 1.3 (delegated to BochsVbeDisplay)
#     0x1000..0x1FFF: MSI-X Table (4 vectors)
#     0x2000..0x2FFF: MSI-X PBA
#     0x3000..0x3FFF: Helios KMD MMIO register block (`REG_MAGIC..REG_RESET_ENGINE`)
# - Precision 60 Hz / VRR VSync `timerfd` (`CLOCK_MONOTONIC`, `<0.5 ms` jitter in `io_pset`)
# - Zero-exit `KVM_IOEVENTFD` doorbells (`BAR2+0x3100`, `BAR2+0x3108`)
# - `helios_fence_efd` + `/run/hyperion/<vm_id>.helios-irq.sock` `SCM_RIGHTS` fd bridge

module HyperionHeliosGpu

import kvm_abi
import kvm
import pci
import std.io.fs as fs
import std.io.path as fspath
import std.os as os
import std.os.sys as sys
import std.sync.atomic as atomic

# ============================================================================
# DeviceBus Kinds, BAR2 Layout & KMD MMIO Register Constants (RFC-0003)
# ============================================================================

pub const DEV_KIND_HELIOS_GPU: UInt32     = 23_u32
pub const DEV_KIND_HELIOS_GPU_ROM: UInt32 = 24_u32

# BAR2 (64 KiB) Page-Isolated Windows
pub const BAR2_BOCHS_OFF: UInt64 = 0x0000_u64
pub const BAR2_BOCHS_END: UInt64 = 0x1000_u64
pub const BAR2_MSIX_OFF: UInt64  = 0x1000_u64
pub const BAR2_PBA_OFF: UInt64   = 0x2000_u64
pub const BAR2_KMD_OFF: UInt64   = 0x3000_u64
pub const BAR2_KMD_END: UInt64   = 0x4000_u64

# Helios KMD MMIO Registers (relative to BAR2 base)
pub const REG_MAGIC: UInt64            = 0x3000_u64 # RO: 0x484C4750 ("HLGP")
pub const REG_VERSION: UInt64          = 0x3004_u64 # RO: 0x0002_0000 (WDDM 2.0)
pub const REG_FEATURES: UInt64         = 0x3008_u64 # RO: capability bits
pub const REG_IRQ_STATUS: UInt64       = 0x300C_u64 # RW1C: bit0=VSync, bit1=Fence, bit2=Resize, bit3=AsyncErr
pub const REG_IRQ_MASK: UInt64         = 0x3010_u64 # RW: 1=enabled per IRQ bit (default 0x0F)
pub const REG_VSYNC_ENABLE: UInt64     = 0x3014_u64 # RW: bit0=enable VSync timerfd
pub const REG_VSYNC_PERIOD_NS: UInt64  = 0x3018_u64 # RW: default 16_666_667 ns (60 Hz)
pub const REG_VSYNC_SEQ_LO: UInt64     = 0x3020_u64 # RO: monotonic VSync counter low 32b (64b read supported)
pub const REG_VSYNC_SEQ_HI: UInt64     = 0x3024_u64 # RO: monotonic VSync counter high 32b
pub const REG_VSYNC_TS_LO: UInt64      = 0x3028_u64 # RO: last VSync monotonic ns low 32b (64b read supported)
pub const REG_VSYNC_TS_HI: UInt64      = 0x302C_u64 # RO: last VSync monotonic ns high 32b
pub const REG_SCANLINE: UInt64         = 0x3030_u64 # RO: current scanline [0, vtotal)
pub const REG_DISPLAY_WIDTH: UInt64    = 0x3038_u64 # RO: preferred display width
pub const REG_DISPLAY_HEIGHT: UInt64   = 0x303C_u64 # RO: preferred display height
pub const REG_DISPLAY_HZ: UInt64       = 0x3040_u64 # RO: preferred refresh rate (Hz)
pub const REG_KMD_DOORBELL: UInt64     = 0x3100_u64 # WO: KVM_IOEVENTFD Q_KMD doorbell
pub const REG_PRESENT_DOORBELL: UInt64 = 0x3108_u64 # WO: KVM_IOEVENTFD Present doorbell
pub const REG_RESET_ENGINE: UInt64     = 0x3110_u64 # RW: per-engine TDR reset trigger/ack

# Canonical Register Values & Feature Bits
pub const HELIOS_GPU_MAGIC: UInt32   = 0x484C4750_u32 # "HLGP"
pub const HELIOS_GPU_VERSION: UInt32 = 0x0002_0000_u32

pub const HELIOS_FEAT_VSYNC_TIMERFD: UInt32      = 1_u32 << 0_u32
pub const HELIOS_FEAT_IOEVENTFD_DOORBELLS: UInt32 = 1_u32 << 1_u32
pub const HELIOS_FEAT_FENCE_EFD: UInt32          = 1_u32 << 2_u32
pub const HELIOS_FEAT_EDID_RESIZE: UInt32        = 1_u32 << 3_u32
pub const HELIOS_FEAT_UEFI_GOP_ROM: UInt32       = 1_u32 << 4_u32
pub const HELIOS_FEAT_SHM_BAR4: UInt32           = 1_u32 << 5_u32

# IRQ Status / Mask Bits & MSI-X Vectors (0..3)
pub const HELIOS_IRQ_VSYNC: UInt32     = 1_u32 << 0_u32
pub const HELIOS_IRQ_FENCE: UInt32     = 1_u32 << 1_u32
pub const HELIOS_IRQ_RESIZE: UInt32    = 1_u32 << 2_u32
pub const HELIOS_IRQ_ASYNC_ERR: UInt32 = 1_u32 << 3_u32
pub const HELIOS_IRQ_ALL_MASK: UInt32  = 0x0F_u32

pub const HELIOS_VEC_VSYNC: UInt16     = 0_u16
pub const HELIOS_VEC_FENCE: UInt16     = 1_u16
pub const HELIOS_VEC_RESIZE: UInt16    = 2_u16
pub const HELIOS_VEC_ASYNC_ERR: UInt16 = 3_u16

# VSync timing bounds (10 Hz .. 250 Hz, default 60 Hz = 16,666,667 ns)
pub const HELIOS_VSYNC_DEFAULT_NS: UInt64 = 16_666_667_u64
pub const HELIOS_VSYNC_MIN_NS: UInt64     = 4_000_000_u64
pub const HELIOS_VSYNC_MAX_NS: UInt64     = 100_000_000_u64

# HostStatusBlock CL3 offsets inside BAR4+5 SHM (RFC-0003 HOST-01)
pub const HOST_STATUS_OFF_KMD_VSYNC_SEQ: UInt64 = 0x10D0_u64
pub const HOST_STATUS_OFF_KMD_IRQ_ARMED: UInt64 = 0x10D8_u64

# SCM_RIGHTS IRQ Bridge Wire Protocol ("HIRQ" v1, 3 eventfds)
pub const HIRQ_MAGIC: UInt32   = 0x51524948_u32 # "HIRQ" little-endian
pub const HIRQ_VERSION: UInt32 = 1_u32
pub const HIRQ_FD_COUNT: UInt32 = 3_u32

# Embedded HeliosGop.rom exact size (6144 bytes = 12 x 512B blocks -> 8 KiB ROM BAR)
pub const HELIOS_GOP_ROM_BYTES: UInt64 = 6144_u64

# Linux timerfd & socket SCM_RIGHTS constants (x86_64)
pub const CLOCK_MONOTONIC: Int32 = 1_i32
pub const TFD_NONBLOCK: Int32    = 2048_i32
pub const TFD_CLOEXEC: Int32     = 524288_i32
pub const SOL_SOCKET: Int32      = 1_i32
pub const SCM_RIGHTS: Int32      = 1_i32
pub const MSG_NOSIGNAL: Int32    = 0x4000_i32
pub const MSG_CMSG_CLOEXEC: Int32 = 0x4000_0000_i32

# ============================================================================
# Linux libc FFI for `timerfd_*` and `sendmsg`/`recvmsg` (`SCM_RIGHTS`)
# ============================================================================

extern_spec("libc")
  def hgpu_c_timerfd_create(clockid: Int32, flags: Int32) -> Int32 as "timerfd_create"
  def hgpu_c_timerfd_settime(fd: Int32, flags: Int32, new_value: RawPtr, old_value: RawPtr) -> Int32 as "timerfd_settime"
  def hgpu_c_read(fd: Int32, buf: RawPtr, len: Size) -> Int64 as "read"
  def hgpu_c_sendmsg(fd: Int32, msg: RawPtr, flags: Int32) -> Int64 as "sendmsg"
  def hgpu_c_recvmsg(fd: Int32, msg: RawPtr, flags: Int32) -> Int64 as "recvmsg"
end

def hgpu_neg_errno_i32 -> Int32
  e = sys.errno
  if e > 0_i32 then 0_i32 - e else -5_i32 end
end

pub def timerfd_create_monotonic -> Int32
  rc = trusted(reason: "Linux timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK|TFD_CLOEXEC) for 60 Hz VSync") do
    libc.hgpu_c_timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC)
  end
  if rc < 0_i32 then hgpu_neg_errno_i32 else rc end
end

pub def timerfd_arm_periodic(tfd: Int32, period_ns: UInt64) -> Int32
  return -9_i32 if tfd < 0_i32
  # Linux struct itimerspec (32B): { it_interval { tv_sec, tv_nsec }, it_value { tv_sec, tv_nsec } }
  spec = Array[UInt8].new
  spec.resize!(32_u64)
  if period_ns > 0_u64
    clamped = helios_vsync_period_clamp(period_ns)
    secs = clamped / 1_000_000_000_u64
    nsecs = clamped % 1_000_000_000_u64
    kvm_abi.mem_write_u64(spec.as_mut_ptr, 0_u64, secs)
    kvm_abi.mem_write_u64(spec.as_mut_ptr, 8_u64, nsecs)
    kvm_abi.mem_write_u64(spec.as_mut_ptr, 16_u64, secs)
    kvm_abi.mem_write_u64(spec.as_mut_ptr, 24_u64, nsecs)
  end
  rc = trusted(reason: "Linux timerfd_settime() arming/disarming monotonic VSync timer") do
    libc.hgpu_c_timerfd_settime(tfd, 0_i32, spec.as_ptr, Ffi.null)
  end
  if rc < 0_i32 then hgpu_neg_errno_i32 else 0_i32 end
end

pub def timerfd_drain(tfd: Int32) -> UInt64
  return 0_u64 if tfd < 0_i32
  buf = Array[UInt8].new
  buf.resize!(8_u64)
  n = trusted(reason: "Read 8-byte expiration counter from non-blocking timerfd") do
    libc.hgpu_c_read(tfd, buf.as_mut_ptr, 8_u64)
  end
  return 0_u64 if n < 8
  kvm_abi.mem_read_u64(buf.as_ptr, 0_u64)
end

# Sends a 16-byte "HIRQ" v1 header + 3 eventfds over an AF_UNIX socket via SCM_RIGHTS.
pub def send_hirq_fds(sock_fd: Int32, kmd_db_efd: Int32, present_db_efd: Int32, fence_efd: Int32) -> Int32
  return -9_i32 if sock_fd < 0_i32 || kmd_db_efd < 0_i32 || present_db_efd < 0_i32 || fence_efd < 0_i32

  payload = Array[UInt8].new
  payload.resize!(16_u64)
  kvm_abi.mem_write_u32(payload.as_mut_ptr, 0_u64, HIRQ_MAGIC)
  kvm_abi.mem_write_u32(payload.as_mut_ptr, 4_u64, HIRQ_VERSION)
  kvm_abi.mem_write_u32(payload.as_mut_ptr, 8_u64, HIRQ_FD_COUNT)
  kvm_abi.mem_write_u32(payload.as_mut_ptr, 12_u64, 0_u32)

  # struct iovec (16B)
  iov = Array[UInt8].new
  iov.resize!(16_u64)
  kvm_abi.mem_write_u64(iov.as_mut_ptr, 0_u64, kvm_abi.ptr_to_u64(payload.as_ptr))
  kvm_abi.mem_write_u64(iov.as_mut_ptr, 8_u64, 16_u64)

  # cmsg buffer: CMSG_SPACE(3 * 4) = 16 + 16 = 32B; CMSG_LEN(12) = 28B
  cmsg = Array[UInt8].new
  cmsg.resize!(32_u64)
  kvm_abi.mem_write_u64(cmsg.as_mut_ptr, 0_u64, 28_u64)
  kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 8_u64, SOL_SOCKET.to_u32)
  kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 12_u64, SCM_RIGHTS.to_u32)
  kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 16_u64, kmd_db_efd.to_u32)
  kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 20_u64, present_db_efd.to_u32)
  kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 24_u64, fence_efd.to_u32)

  # Linux x86_64 struct msghdr (56B)
  msg = Array[UInt8].new
  msg.resize!(56_u64)
  kvm_abi.mem_write_u64(msg.as_mut_ptr, 16_u64, kvm_abi.ptr_to_u64(iov.as_ptr))
  kvm_abi.mem_write_u64(msg.as_mut_ptr, 24_u64, 1_u64)
  kvm_abi.mem_write_u64(msg.as_mut_ptr, 32_u64, kvm_abi.ptr_to_u64(cmsg.as_ptr))
  kvm_abi.mem_write_u64(msg.as_mut_ptr, 40_u64, 32_u64)

  n = trusted(reason: "POSIX sendmsg(SCM_RIGHTS) transferring Helios doorbell & fence eventfds") do
    libc.hgpu_c_sendmsg(sock_fd, msg.as_ptr, MSG_NOSIGNAL)
  end
  if n < 0 then hgpu_neg_errno_i32 else n.to_i32 end
end

pub struct ReceivedHirqFds
  magic: UInt32
  version: UInt32
  fd_count: UInt32
  kmd_doorbell_efd: Int32
  present_doorbell_efd: Int32
  helios_fence_efd: Int32
end

# Receives the 16-byte "HIRQ" v1 header + 3 SCM_RIGHTS fds (used by self-tests & integration tests).
pub def recv_hirq_fds(sock_fd: Int32) -> Result[ReceivedHirqFds, String]
  return Err("invalid socket fd") if sock_fd < 0_i32

  payload = Array[UInt8].new
  payload.resize!(16_u64)

  iov = Array[UInt8].new
  iov.resize!(16_u64)
  kvm_abi.mem_write_u64(iov.as_mut_ptr, 0_u64, kvm_abi.ptr_to_u64(payload.as_mut_ptr))
  kvm_abi.mem_write_u64(iov.as_mut_ptr, 8_u64, 16_u64)

  cmsg = Array[UInt8].new
  cmsg.resize!(64_u64)

  msg = Array[UInt8].new
  msg.resize!(56_u64)
  kvm_abi.mem_write_u64(msg.as_mut_ptr, 16_u64, kvm_abi.ptr_to_u64(iov.as_mut_ptr))
  kvm_abi.mem_write_u64(msg.as_mut_ptr, 24_u64, 1_u64)
  kvm_abi.mem_write_u64(msg.as_mut_ptr, 32_u64, kvm_abi.ptr_to_u64(cmsg.as_mut_ptr))
  kvm_abi.mem_write_u64(msg.as_mut_ptr, 40_u64, 64_u64)

  n = trusted(reason: "POSIX recvmsg(MSG_CMSG_CLOEXEC) receiving Helios SCM_RIGHTS eventfds") do
    libc.hgpu_c_recvmsg(sock_fd, msg.as_mut_ptr, MSG_CMSG_CLOEXEC)
  end
  if n < 16
    return Err("recvmsg returned #{n} (errno=#{sys.errno})")
  end

  magic = kvm_abi.mem_read_u32(payload.as_ptr, 0_u64)
  ver = kvm_abi.mem_read_u32(payload.as_ptr, 4_u64)
  fcnt = kvm_abi.mem_read_u32(payload.as_ptr, 8_u64)
  cmsg_len = kvm_abi.mem_read_u64(cmsg.as_ptr, 0_u64)
  cmsg_lvl = kvm_abi.mem_read_u32(cmsg.as_ptr, 8_u64).to_i32
  cmsg_typ = kvm_abi.mem_read_u32(cmsg.as_ptr, 12_u64).to_i32
  if cmsg_lvl != SOL_SOCKET || cmsg_typ != SCM_RIGHTS || cmsg_len < 28_u64
    return Err("missing or truncated SCM_RIGHTS control message (len=#{cmsg_len})")
  end

  fd0 = kvm_abi.mem_read_u32(cmsg.as_ptr, 16_u64).to_i32
  fd1 = kvm_abi.mem_read_u32(cmsg.as_ptr, 20_u64).to_i32
  fd2 = kvm_abi.mem_read_u32(cmsg.as_ptr, 24_u64).to_i32

  Ok(ReceivedHirqFds.new(
    magic: magic,
    version: ver,
    fd_count: fcnt,
    kmd_doorbell_efd: fd0,
    present_doorbell_efd: fd1,
    helios_fence_efd: fd2
  ))
end

# ============================================================================
# Formally Verified Helios GPU Register, BAR2 Window & VSync Kernels (`dm verify`)
# ============================================================================

# Clamps VSync period (ns) into [4 ms (250 Hz), 100 ms (10 Hz)].
pub verified total def helios_vsync_period_clamp(period_ns: UInt64) -> res: UInt64
  ensures res >= 4_000_000 && res <= 100_000_000
  ensures (period_ns < 4_000_000 ==> res == 4_000_000)
  ensures (period_ns > 100_000_000 ==> res == 100_000_000)
  ensures (period_ns >= 4_000_000 && period_ns <= 100_000_000 ==> res == period_ns)

  if period_ns < 4_000_000_u64
    4_000_000_u64
  elsif period_ns > 100_000_000_u64
    100_000_000_u64
  else
    period_ns
  end
end

# Computes rounded integer refresh rate (Hz) from a clamped VSync period in [4 ms, 100 ms].
pub verified total def helios_display_hz_from_period(period_ns: UInt64) -> res: UInt64
  requires period_ns >= 4_000_000 && period_ns <= 100_000_000
  ensures  res >= 10 && res <= 250

  raw = (1_000_000_000_u64 + period_ns / 2_u64) / period_ns
  if raw < 10_u64
    10_u64
  elsif raw > 250_u64
    250_u64
  else
    raw
  end
end

# Computes overflow-free scanline index in [0, vtotal - 1] from elapsed ns within a VSync period.
pub verified total def helios_compute_scanline(elapsed_ns: UInt64, period_ns: UInt64, vtotal: UInt64) -> res: UInt64
  requires period_ns >= 4_000_000 && period_ns <= 100_000_000
  requires vtotal >= 64 && vtotal <= 4500
  ensures  res < vtotal

  phase = elapsed_ns % period_ns
  line = (phase * vtotal) / period_ns
  if line >= vtotal
    vtotal - 1_u64
  else
    line
  end
end

# Classifies a BAR2 MMIO offset into strictly disjoint 4 KiB page-isolated windows:
#   0 = Bochs/EDID (0x0000..0x0FFF)
#   1 = MSI-X Table (0x1000..0x1FFF)
#   2 = MSI-X PBA (0x2000..0x2FFF)
#   3 = Helios KMD Regs (0x3000..0x3FFF)
#   4 = Reserved (0x4000..0xFFFF)
pub verified total def helios_bar2_window(offset: UInt64) -> res: UInt64
  requires offset < 65536
  ensures  res <= 4
  ensures  (offset < 4096 ==> res == 0)
  ensures  (offset >= 4096 && offset < 8192 ==> res == 1)
  ensures  (offset >= 8192 && offset < 12288 ==> res == 2)
  ensures  (offset >= 12288 && offset < 16384 ==> res == 3)
  ensures  (offset >= 16384 ==> res == 4)

  if offset < 4096_u64
    0_u64
  elsif offset < 8192_u64
    1_u64
  elsif offset < 12288_u64
    2_u64
  elsif offset < 16384_u64
    3_u64
  else
    4_u64
  end
end

# RW1C clear on REG_IRQ_STATUS low 4 IRQ bits (bit-exact LIA proof: clears any written 1-bit, preserves others).
pub verified total def helios_irq_rw1c_clear(status: UInt32, write_val: UInt32) -> res: UInt32
  requires status <= 15
  ensures  res <= 15
  ensures  res <= status
  ensures  ((write_val % 2) == 1 ==> (res % 2) == 0)
  ensures  (((write_val / 2) % 2) == 1 ==> ((res / 2) % 2) == 0)
  ensures  (((write_val / 4) % 2) == 1 ==> ((res / 4) % 2) == 0)
  ensures  (((write_val / 8) % 2) == 1 ==> ((res / 8) % 2) == 0)

  r0 = if (write_val % 2_u32) == 1_u32 then 0_u32 else (status % 2_u32) end
  r1 = if ((write_val / 2_u32) % 2_u32) == 1_u32 then 0_u32 else ((status / 2_u32) % 2_u32) end
  r2 = if ((write_val / 4_u32) % 2_u32) == 1_u32 then 0_u32 else ((status / 4_u32) % 2_u32) end
  r3 = if ((write_val / 8_u32) % 2_u32) == 1_u32 then 0_u32 else ((status / 8_u32) % 2_u32) end
  r0 + r1 * 2_u32 + r2 * 4_u32 + r3 * 8_u32
end

# Verifies that an Expansion ROM offset + length lies cleanly inside the ROM image.
pub verified total def helios_rom_slice_in_bounds?(offset: UInt64, len: UInt64, rom_len: UInt64) -> res: Bool
  requires len <= 8 && rom_len <= 1048576
  ensures  res == (offset <= rom_len && len <= rom_len - offset)

  offset <= rom_len && len <= rom_len - offset
end

# ============================================================================
# Embedded UEFI PE32+ GOP PCI Expansion ROM (`HeliosGop.rom`, 6144 bytes)
# ============================================================================

def hex_nibble(c: UInt8) -> UInt8
  if c >= 48_u8 && c <= 57_u8
    c - 48_u8
  elsif c >= 97_u8 && c <= 102_u8
    c - 87_u8
  elsif c >= 65_u8 && c <= 70_u8
    c - 55_u8
  else
    0_u8
  end
end

def write_hex_chunk!(mut buf: Array[UInt8], offset: UInt64, hex: StrView)
  b = hex.as_bytes
  pairs = b.size / 2_u64
  mut i = 0_u64
  while i < pairs && offset + i < buf.size
    hi = hex_nibble(b[i * 2_u64])
    lo = hex_nibble(b[i * 2_u64 + 1_u64])
    buf[offset + i] = (hi << 4_u8) | lo
    i += 1_u64
  end
end

# Validates a PCI 3.0 EFI Expansion ROM image for 4859:0201 (0x55 0xAA + PCIR + PE32+ EFI driver).
pub def validate_helios_gop_rom?(rom: Array[UInt8]) -> Bool
  return false if rom.size < 128_u64
  # PCI ROM signature 0x55, 0xAA
  return false if rom[0] != 0x55_u8 || rom[1] != 0xAA_u8
  # EFI_PCI_EXPANSION_ROM_HEADER EfiSignature == 0x00000EF1
  return false if rom[4] != 0xF1_u8 || rom[5] != 0x0E_u8 || rom[6] != 0x00_u8 || rom[7] != 0x00_u8
  # EfiSubsystem == 0x000B (EFI_BOOT_SERVICE_DRIVER), EfiMachineType == 0x8664 (x64)
  return false if rom[8] != 0x0B_u8 || rom[9] != 0x00_u8 || rom[10] != 0x64_u8 || rom[11] != 0x86_u8
  efi_off = rom[0x16].to_u64 | (rom[0x17].to_u64 << 8_u64)
  pcir_off = rom[0x18].to_u64 | (rom[0x19].to_u64 << 8_u64)
  return false if pcir_off + 28_u64 > rom.size || efi_off + 64_u64 > rom.size
  # "PCIR" signature + VEN_4859 + DEV_0201 + CodeType 0x03 (EFI)
  return false if rom[pcir_off] != 0x50_u8 || rom[pcir_off + 1_u64] != 0x43_u8 || rom[pcir_off + 2_u64] != 0x49_u8 || rom[pcir_off + 3_u64] != 0x52_u8
  vid = rom[pcir_off + 4_u64].to_u16 | (rom[pcir_off + 5_u64].to_u16 << 8_u16)
  did = rom[pcir_off + 6_u64].to_u16 | (rom[pcir_off + 7_u64].to_u16 << 8_u16)
  return false if vid != pci.HYPERION_VENDOR_ID || did != pci.HYPERION_DEV_HELIOS_GPU
  return false if rom[pcir_off + 0x14_u64] != 0x03_u8
  # Embedded PE32+ "MZ" header
  rom[efi_off] == 0x4D_u8 && rom[efi_off + 1_u64] == 0x5A_u8
end

# Reconstructs the embedded 6144-byte UEFI x86_64 PE32+ GOP PCI Option ROM (`HeliosGop.rom`).
pub def build_embedded_helios_gop_rom -> Array[UInt8]
  mut rom = Array[UInt8].new
  rom.resize!(HELIOS_GOP_ROM_BYTES)
  write_hex_chunk!(mut rom, 0x0000_u64, "55aa0c00f10e00000b0064860000000000000000000040001c000000504349525948010200001c00030000030c00010003800c00000000000000000000000000")
  write_hex_chunk!(mut rom, 0x0040_u64, "4d5a7800010000000400000000000000000000000000000040")
  write_hex_chunk!(mut rom, 0x007C_u64, "780000000e1fba0e00b409cd21b8014ccd21546869732070726f6772616d2063616e6e6f742062652072756e20696e20444f53206d6f64652e24000050450000")
  write_hex_chunk!(mut rom, 0x00BC_u64, "64860400e438bcfe0000000000000000f00022200b020e00000c0000000600000000000000100000001000000000008001000000001000000002000006000000")
  write_hex_chunk!(mut rom, 0x00FC_u64, "0000000006000000000000000050000000040000000000000b006001000010000000000000100000000000000000100000000000001000000000000000000000")
  write_hex_chunk!(mut rom, 0x013C_u64, "10")
  write_hex_chunk!(mut rom, 0x0169_u64, "40000010000000142000001c")
  write_hex_chunk!(mut rom, 0x01C0_u64, "2e746578740000005d0b000000100000000c000000040000000000000000000000000000200000602e7264617461000030000000002000000002000000100000")
  write_hex_chunk!(mut rom, 0x0200_u64, "000000000000000000000000400000402e6461746100000068000000003000000002000000120000000000000000000000000000400000c02e72656c6f630000")
  write_hex_chunk!(mut rom, 0x0240_u64, "1000000000400000000200000014000000000000000000000000000040000042")
  write_hex_chunk!(mut rom, 0x0440_u64, "4883ec2848b8020000000000008048894c24204885d2743b4c8b52604d85d274324c89153820000048890d012000004c8d0dda1f000048890dfb1f0000488d15")
  write_hex_chunk!(mut rom, 0x0480_u64, "bc1f0000488d4c24204531c041ff92800000004883c428c3415741565657534883ec404889d64889cb4c8d44243049c70000000000488b05e41f00004c8b4928")
  write_hex_chunk!(mut rom, 0x04C0_u64, "4889542420c744242810000000488d15ac1f00004889f1ff90180100004885c078684c8d7c243c41c70700000000488b4c24304c897c242031ff41b901000000")
  write_hex_chunk!(mut rom, 0x0500_u64, "ba020000004531c0ff51304989c6488b058b1f00004c8b4328488d15601f00004889f14989f1ff902001000041813f5948010248b80300000000000080480f45")
  write_hex_chunk!(mut rom, 0x0540_u64, "f84d85f6480f48f8eb034889c74889f84883c4405b5f5e415e415fc34157415641545657534883ec684889d74889ce48895424484c8d44243849c70000000000")
  write_hex_chunk!(mut rom, 0x0580_u64, "488b05191f00004c8b49284889542420c744242810000000488d15e11e00004889f9ff90180100004885c00f88de0000004c8d44243049c70000000000488b05")
  write_hex_chunk!(mut rom, 0x05C0_u64, "dc1e0000baa8000000b904000000ff50404885c00f88bd00000048837c2430000f84b100000031c0488b4c2430c604010048ffc0483da800000075ec488b4c24")
  write_hex_chunk!(mut rom, 0x0600_u64, "38488b4424304889487031db488d7c246048891f31d24531c04989f9ff5178488b07488b4c243048894178488b4c243841b80e000000ba020000004531c9ff51")
  write_hex_chunk!(mut rom, 0x0640_u64, "78488d7c245848891f488b4c243831d24531c04989f9ff91800000004885c00f99c0488b0f4885c90f95c2bf0000000184d0746180398a754b488b590e4885db")
  write_hex_chunk!(mut rom, 0x0680_u64, "7442488b41264885c0480f45f8eb374889c3e9f0010000488b05021e00004c8b4628488d15d71d00004889f94989f9ff902001000048bb0900000000000080e9")
  write_hex_chunk!(mut rom, 0x06C0_u64, "c301000031db488b05d31d0000ff50484885db752e488d5c2444c70300000000488b4c243848895c242041b901000000ba0200000041b810000000ff51308b1b")
  write_hex_chunk!(mut rom, 0x0700_u64, "83e3f04c8d74244441c706000500004c8d7c245441c707d0020000488b4c24384c8974242841bc010000004c8964242041b938300000ba0200000041b002ff51")
  write_hex_chunk!(mut rom, 0x0740_u64, "10488b4c24384c897c24284c8964242041b93c300000ba0200000041b002ff5110458b07418b16488b4c24304989f9e8e0010000488b4c2430ba8007000041b8")
  write_hex_chunk!(mut rom, 0x0780_u64, "380400004989f9e8c8010000488b4c2430ba0005000041b8d00200004989f9e8b0010000488b4c2430ba0004000041b8000300004989f9e898010000488b4424")
  write_hex_chunk!(mut rom, 0x07C0_u64, "3083b8a000000000751b48b9000400000003000048898880000000c780a000000001000000488d0df3010000488908488b4c2430488d05c70200004889410848")
  write_hex_chunk!(mut rom, 0x0800_u64, "8d05b404000048894110488d4120488941188b81a0000000894120488959384889794031db31d2e896020000488b056d1c00004c8b4c2430488d15511c000048")
  write_hex_chunk!(mut rom, 0x0840_u64, "8d4c24484531c0ff90800000004885c079354889c7488b05441c0000488b4c2430ff5048488b05351c0000488b4c24484c8b4628488d15051c00004989c9ff90")
  write_hex_chunk!(mut rom, 0x0880_u64, "200100004889fb4889d84883c4685b5f5e415c415e415fc35657534883ec404889d64889cf488d5c243848c70300000000488b05e81b00004c8b492848895424")
  write_hex_chunk!(mut rom, 0x08C0_u64, "20c744242802000000488d15c01b00004889f14989d8ff90180100004885c00f99c0488b1b4885db0f95c120c180f9017558488b05a71b0000488d15901b0000")
  write_hex_chunk!(mut rom, 0x0900_u64, "4889f14989d8ff9090000000488b4b704c8b4378ba010000004531c9ff5178488b057a1b00004c8b4728488d154f1b00004889f14989f1ff9020010000488b05")
  write_hex_chunk!(mut rom, 0x0940_u64, "5c1b00004889d9ff504831c04883c4405b5f5ec38b81a00000004883f803777e448d92fff0ffff4181fa7ff3ffff410f92c2458d988ff7ffff4181fb6ff9ffff")
  write_hex_chunk!(mut rom, 0x0980_u64, "410f92c34508d375554189d2450fafd041c1e2024d39d172454885c074214531c9423994c980000000750a463984c984000000742949ffc14c39c875e4eb0231")
  write_hex_chunk!(mut rom, 0x09C0_u64, "c08994c1800000008b81a0000000448984c184000000ffc08981a0000000c341574156565755534883ec284989ce48be02000000000000804885c90f94c04d85")
  write_hex_chunk!(mut rom, 0x0A00_u64, "c00f94c108c14d85c90f94c008c80f859e00000089d5413b96a00000000f838f0000004c89cf4c89c34c8d7c242049c70700000000488b05641a0000ba240000")
  write_hex_chunk!(mut rom, 0x0A40_u64, "00b9040000004d89f8ff50404885c00f99c1498b074885c00f95c220ca80fa01754c31f6893089e8418b8cc680000000488b542420894a04418b8cc684000000")
  write_hex_chunk!(mut rom, 0x0A80_u64, "488b542420894a08f30f1005c00900000f11420c89721c418b84c68000000089422048c70324000000488917eb044883c6074889f04883c4285b5d5f5e415e41")
  write_hex_chunk!(mut rom, 0x0AC0_u64, "5fc3415741564154565755534883ec4048be02000000000000804885c90f84c501000089d34889cf3b91a00000000f83b101000089d88bacc780000000448bb4")
  write_hex_chunk!(mut rom, 0x0B00_u64, "c784000000488b4f7031f64c8d7c243e664189374c897c242841bc010000004c8964242041b908050000ba0100000041b002ff5118488b4f706641892f4c897c")
  write_hex_chunk!(mut rom, 0x0B40_u64, "24284c8964242041b902050000ba0100000041b002ff5118488b4f70664589374c897c24284c8964242041b904050000ba0100000041b002ff5118488b4f7066")
  write_hex_chunk!(mut rom, 0x0B80_u64, "41c70720004c897c24284c8964242041b906050000ba0100000041b002ff5118488b4f706641892f4c897c24284c8964242041b90c050000ba0100000041b002")
  write_hex_chunk!(mut rom, 0x0BC0_u64, "ff5118488b4f70664589374c897c24284c8964242041b90e050000ba0100000041b002ff5118488b4f70664189374c897c24284c8964242041b910050000ba01")
  write_hex_chunk!(mut rom, 0x0C00_u64, "00000041b002ff5118488b4f70664189374c897c24284c8964242041b912050000ba0100000041b002ff5118488b4f70664189374c897c24284c8964242041b9")
  write_hex_chunk!(mut rom, 0x0C40_u64, "0a050000ba0100000041b002ff5118488b4f706641c70741004c897c24284c8964242041b908050000ba0100000041b002ff5118488d4748897748896f4c4489")
  write_hex_chunk!(mut rom, 0x0C80_u64, "7750f30f1005c60700000f114754897764896f68895f244889472848c7473024000000eb0348ffc64889f04883c4405b5d5f5e415c415e415fc3415741564155")
  write_hex_chunk!(mut rom, 0x0CC0_u64, "415456575349bc02000000000000804885c90f94c04183f804410f9dc24108c2740f4c89e05b5f5e415c415d415e415fc34c8b54247831c04d85d274e84c8b9c")
  write_hex_chunk!(mut rom, 0x0D00_u64, "24800000004d85db74db488b8424880000004889c748c1ef024885c0490f44fa4183f80377bc4c8b7c24704c8b742468488b5c24608b714c8b4150488b493845")
  write_hex_chunk!(mut rom, 0x0D40_u64, "89c04c8d2df70600004f634485004d01e841ffe04885d274894f8d04324939f0410f97c04f8d0c3b4939c10f97c04408c04c89e00f856bffffff8b124c0faffe")
  write_hex_chunk!(mut rom, 0x0D80_u64, "49c1e6024b8d04be4801c148c1e60231c04531c04531c94289148949ffc14d39ca75f449ffc04801f14d39d80f8433ffffffebe04885d20f8425ffffff4f8d04")
  write_hex_chunk!(mut rom, 0x0DC0_u64, "324939f0410f97c04f8d2c3b4939c50f97c04408c04c89e00f8507ffffff4c0faffe49c1e6024b8d04be4801c148c1e602480fafdf49c1e102498d04994801c2")
  write_hex_chunk!(mut rom, 0x0E00_u64, "48c1e70231c04531c04531c9428b1c8a42891c8949ffc14d39ca75f049ffc04801f14801fa4d39d80f84b7feffffebd94b8d140a4839f20f97c24d8d041b4939")
  write_hex_chunk!(mut rom, 0x0E40_u64, "c0410f97c04108d00f8594feffff4b8d14324839f20f97c24f8d043b4939c00f97c008d04c89e00f8578feffff4939df0f86da0000004b8d043b48ffc8480faf")
  write_hex_chunk!(mut rom, 0x0E80_u64, "c649c1e602498d14864801ca4c8d04b50000000049f7d8498d041b48ffc8480fafc649c1e1024d8d0c814901c931c049ffcb31c9418b348989348a48ffc14939")
  write_hex_chunk!(mut rom, 0x0EC0_u64, "ca75f14c01c24d01c14d85db0f8413feffffebdb4885d20f8405feffff4f8d040a4939f0410f97c04d8d2c1b4939c50f97c04408c04c89e00f85e7fdffff4c0f")
  write_hex_chunk!(mut rom, 0x0F00_u64, "afff49c1e6024b8d04be4801c248c1e702480fafde49c1e102498d04994801c148c1e60231c04531c04531c9428b1c8942891c8a49ffc14d39ca75f049ffc048")
  write_hex_chunk!(mut rom, 0x0F40_u64, "01fa4801f14d39d80f8497fdffffebd94c0faffe49c1e6024b8d14be4801ca480fafde48c1e60249c1e1024d8d04994901c831c031c94531c9438b3c8842893c")
  write_hex_chunk!(mut rom, 0x0F80_u64, "8a49ffc14d39ca75f048ffc14801f24901f04c39d90f844afdffffebd9cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
  write_hex_chunk!(mut rom, 0x0FC0_u64, "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
  write_hex_chunk!(mut rom, 0x1000_u64, "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
  write_hex_chunk!(mut rom, 0x1040_u64, "14f9ffff94faffff74f9fffff0f9ffff0100000000000000e438bcfe0000000010")
  write_hex_chunk!(mut rom, 0x1240_u64, "ab31a01843b41a4da5c00c09261e9f7158100080010000001c11008001000000581400800100000010")
  write_hex_chunk!(mut rom, 0x1281_u64, "b2f54cb868a54c9eecb23e3f50029adea94290dc23384a96fb7aded080516a")
  write_hex_chunk!(mut rom, 0x1441_u64, "3000001000000010a018a020a0")
  rom
end

# Loads external `HeliosGop.rom` from `HYPERION_HELIOS_GOP_ROM` if present & valid; else returns embedded ROM.
pub def load_helios_gop_rom -> Array[UInt8]
  match os.env("HYPERION_HELIOS_GOP_ROM")
    when Some(p)
      if !p.empty? && fs.exists?(p)
        match fs.read_bytes(p)
          when Ok(raw)
            if validate_helios_gop_rom?(raw)
              return raw
            end
          when Err(_) then nil
        end
      end
    when None then nil
  end
  build_embedded_helios_gop_rom
end

# ============================================================================
# HeliosGpuDevice — Unified BAR2 KMD Registers, MSI-X, VSync Timerfd & IRQ Bridge
# ============================================================================

pub struct HeliosGpuDevice
  vm_id: String
  pci_slot: UInt8
  irq_line: UInt8
  bar0_gpa: UInt64
  bar0_size: UInt64
  bar2_gpa: UInt64
  bar2_size: UInt64
  bar4_gpa: UInt64
  bar4_size: UInt64
  rom_gpa: UInt64
  rom_size: UInt64
  msix_table: pci.MsixTable
  rom_bytes: Array[UInt8]
  features: UInt32
  irq_status: UInt32
  irq_mask: UInt32
  vsync_enable: Bool
  vsync_period_ns: UInt64
  vsync_seq: UInt64
  vsync_ts_ns: UInt64
  display_width: UInt32
  display_height: UInt32
  reset_seq: UInt32
  kmd_doorbell_count: UInt64
  present_doorbell_count: UInt64
  vsync_irq_count: UInt64
  fence_irq_count: UInt64
  resize_irq_count: UInt64
  async_err_irq_count: UInt64
  vsync_tfd: Int32
  kmd_doorbell_efd: Int32
  present_doorbell_efd: Int32
  helios_fence_efd: Int32
  ioeventfd_bound: Bool
  ioeventfd_bar2_gpa: UInt64
  irq_sock_path: String
  irq_listen_fd: Int32
  irq_clients_served: UInt64
  shm_host_ptr: RawPtr
  shm_host_size: UInt64
  shm_path: String
  shm_slot_id: UInt32
  shm_mapped: Bool
  shm_memslot_active: Bool
end

impl Drop for HeliosGpuDevice
  def drop!
    close!
  end
end

impl HeliosGpuDevice
  pub def create(
    vm_id: StrView,
    pci_slot: UInt8,
    irq_line: UInt8,
    bar0_gpa: UInt64,
    bar0_size: UInt64,
    bar2_gpa: UInt64,
    bar4_gpa: UInt64,
    bar4_size: UInt64,
    rom_gpa: UInt64,
    width: UInt32,
    height: UInt32,
    irq_sock_path: StrView = "",
    shm_path: StrView = ""
  ) -> HeliosGpuDevice
    rom = load_helios_gop_rom
    rom_sz = pci.next_pow2_bar_size(rom.size)
    vsync_tfd = timerfd_create_monotonic
    kmd_efd = kvm_abi.eventfd_create(0_u32, true)
    present_efd = kvm_abi.eventfd_create(0_u32, true)
    fence_efd = kvm_abi.eventfd_create(0_u32, true)

    mut feats = HELIOS_FEAT_EDID_RESIZE | HELIOS_FEAT_UEFI_GOP_ROM
    if vsync_tfd >= 0_i32
      feats = feats | HELIOS_FEAT_VSYNC_TIMERFD
    end
    if kmd_efd >= 0_i32 && present_efd >= 0_i32
      feats = feats | HELIOS_FEAT_IOEVENTFD_DOORBELLS
    end
    if fence_efd >= 0_i32
      feats = feats | HELIOS_FEAT_FENCE_EFD
    end
    if bar4_size > 0_u64
      feats = feats | HELIOS_FEAT_SHM_BAR4
    end

    # Bind AF_UNIX SCM_RIGHTS bridge socket if path provided
    mut listen_fd: Int32 = -1_i32
    resolved_sock = irq_sock_path.to_string
    if !resolved_sock.empty?
      parent = fspath.dirname(resolved_sock)
      if !parent.empty? && parent != "." && parent != "/"
        _ = fs.mkdir_all(parent, 0x1E8_i32) # 0750
      end
      lfd = kvm_abi.unix_listen(resolved_sock, 4_i32)
      if lfd >= 0_i32
        _ = kvm_abi.chmod_path(resolved_sock, 0x1B0_u32) # 0660
        listen_fd = lfd
      end
    end

    w = if width >= 64_u32 && width <= 7680_u32 then width else 1280_u32 end
    h = if height >= 64_u32 && height <= 4320_u32 then height else 720_u32 end

    HeliosGpuDevice.new(
      vm_id: vm_id.to_string,
      pci_slot: pci_slot,
      irq_line: irq_line,
      bar0_gpa: bar0_gpa,
      bar0_size: bar0_size,
      bar2_gpa: bar2_gpa,
      bar2_size: pci.HELIOS_GPU_BAR2_SIZE,
      bar4_gpa: bar4_gpa,
      bar4_size: bar4_size,
      rom_gpa: rom_gpa,
      rom_size: rom_sz,
      msix_table: pci.MsixTable.create(pci.HELIOS_GPU_MSIX_VECTORS, BAR2_MSIX_OFF, BAR2_PBA_OFF),
      rom_bytes: take rom,
      features: feats,
      irq_status: 0_u32,
      irq_mask: HELIOS_IRQ_ALL_MASK,
      vsync_enable: false,
      vsync_period_ns: HELIOS_VSYNC_DEFAULT_NS,
      vsync_seq: 0_u64,
      vsync_ts_ns: kvm_abi.clock_monotonic_ns,
      display_width: w,
      display_height: h,
      reset_seq: 0_u32,
      kmd_doorbell_count: 0_u64,
      present_doorbell_count: 0_u64,
      vsync_irq_count: 0_u64,
      fence_irq_count: 0_u64,
      resize_irq_count: 0_u64,
      async_err_irq_count: 0_u64,
      vsync_tfd: vsync_tfd,
      kmd_doorbell_efd: kmd_efd,
      present_doorbell_efd: present_efd,
      helios_fence_efd: fence_efd,
      ioeventfd_bound: false,
      ioeventfd_bar2_gpa: 0_u64,
      irq_sock_path: resolved_sock,
      irq_listen_fd: listen_fd,
      irq_clients_served: 0_u64,
      shm_host_ptr: Ffi.null,
      shm_host_size: 0_u64,
      shm_path: shm_path.to_string,
      shm_slot_id: 0_u32,
      shm_mapped: false,
      shm_memslot_active: false
    )
  end

  pub def set_shm_backing!(host_ptr: RawPtr, size: UInt64, slot_id: UInt32)
    @shm_host_ptr = host_ptr
    @shm_host_size = size
    @shm_slot_id = slot_id
    @shm_mapped = !Ffi.null?(host_ptr) && size > 0_u64
    @shm_memslot_active = @shm_mapped
  end

  pub def irq_asserted? -> Bool
    (@irq_status & @irq_mask & HELIOS_IRQ_ALL_MASK) != 0_u32
  end

  pub def display_hz -> UInt32
    helios_display_hz_from_period(helios_vsync_period_clamp(@vsync_period_ns)).to_u32
  end

  pub def current_scanline -> UInt32
    now = kvm_abi.clock_monotonic_ns
    elapsed = if now >= @vsync_ts_ns then now - @vsync_ts_ns else 0_u64 end
    vtotal = @display_height.to_u64 + 38_u64
    vt_clamped = if vtotal < 64_u64 then 64_u64 elsif vtotal > 4500_u64 then 4500_u64 else vtotal end
    helios_compute_scanline(elapsed, helios_vsync_period_clamp(@vsync_period_ns), vt_clamped).to_u32
  end

  # Binds zero-exit KVM_IOEVENTFD doorbells on BAR2+0x3100 and BAR2+0x3108.
  pub def bind_kvm_ioeventfds!(vm: kvm.KvmVm, bar2_gpa: UInt64) -> Result[Unit, String]
    unbind_kvm_ioeventfds!(vm)
    return Ok(Unit) if bar2_gpa == 0_u64 || @kmd_doorbell_efd < 0_i32 || @present_doorbell_efd < 0_i32
    # len=0 matches any write width (4B/8B) without datamatch
    _ = try vm.ioeventfd(0_u64, bar2_gpa + REG_KMD_DOORBELL, 0_u32, @kmd_doorbell_efd, 0_u32)
    match vm.ioeventfd(0_u64, bar2_gpa + REG_PRESENT_DOORBELL, 0_u32, @present_doorbell_efd, 0_u32)
      when Ok(_)
        @ioeventfd_bound = true
        @ioeventfd_bar2_gpa = bar2_gpa
        Ok(Unit)
      when Err(e)
        _ = vm.deassign_ioeventfd(0_u64, bar2_gpa + REG_KMD_DOORBELL, 0_u32, @kmd_doorbell_efd, 0_u32)
        Err(e)
    end
  end

  pub def unbind_kvm_ioeventfds!(vm: kvm.KvmVm)
    return unless @ioeventfd_bound
    if @ioeventfd_bar2_gpa != 0_u64
      if @kmd_doorbell_efd >= 0_i32
        _ = vm.deassign_ioeventfd(0_u64, @ioeventfd_bar2_gpa + REG_KMD_DOORBELL, 0_u32, @kmd_doorbell_efd, 0_u32)
      end
      if @present_doorbell_efd >= 0_i32
        _ = vm.deassign_ioeventfd(0_u64, @ioeventfd_bar2_gpa + REG_PRESENT_DOORBELL, 0_u32, @present_doorbell_efd, 0_u32)
      end
    end
    @ioeventfd_bound = false
    @ioeventfd_bar2_gpa = 0_u64
  end

  # Accepts a connecting helios-host client on `.helios-irq.sock` and delivers the 3 eventfds via SCM_RIGHTS.
  pub def accept_irq_client! -> Bool
    return false if @irq_listen_fd < 0_i32
    cfd = kvm_abi.unix_accept(@irq_listen_fd)
    return false if cfd < 0_i32
    rc = send_hirq_fds(cfd, @kmd_doorbell_efd, @present_doorbell_efd, @helios_fence_efd)
    _ = kvm_abi.close_fd(cfd)
    if rc >= 16_i32
      @irq_clients_served += 1_u64
      true
    else
      false
    end
  end

  # Sets VSync enabled/disabled and arms/disarms the monotonic timerfd immediately.
  pub def set_vsync_enabled!(enabled: Bool)
    @vsync_enable = enabled
    if @vsync_tfd >= 0_i32
      if enabled
        @vsync_ts_ns = kvm_abi.clock_monotonic_ns
        _ = timerfd_arm_periodic(@vsync_tfd, @vsync_period_ns)
      else
        _ = timerfd_arm_periodic(@vsync_tfd, 0_u64)
      end
    end
  end

  pub def set_vsync_period_ns!(period_ns: UInt64)
    @vsync_period_ns = helios_vsync_period_clamp(period_ns)
    if @vsync_enable && @vsync_tfd >= 0_i32
      _ = timerfd_arm_periodic(@vsync_tfd, @vsync_period_ns)
    end
  end

  # Processes a VSync timerfd wakeup: drains expirations, advances seq & timestamp, updates SHM CL3, returns true if IRQ should fire.
  pub def on_vsync_tick! -> Bool
    exp = timerfd_drain(@vsync_tfd)
    return false if exp == 0_u64 || !@vsync_enable
    @vsync_seq += exp
    @vsync_ts_ns = kvm_abi.clock_monotonic_ns
    # Mirror monotonic vsync_seq into BAR4 HostStatusBlock CL3 (+0x10D0) if SHM is mapped
    if @shm_mapped && !Ffi.null?(@shm_host_ptr) && @shm_host_size >= HOST_STATUS_OFF_KMD_VSYNC_SEQ + 8_u64
      kvm_abi.mem_write_u64(@shm_host_ptr, HOST_STATUS_OFF_KMD_VSYNC_SEQ, @vsync_seq)
      atomic.fence!(atomic.ORDER_RELEASE)
    end
    @irq_status = (@irq_status | HELIOS_IRQ_VSYNC) & HELIOS_IRQ_ALL_MASK
    if (@irq_mask & HELIOS_IRQ_VSYNC) != 0_u32
      @vsync_irq_count += 1_u64
      true
    else
      false
    end
  end

  # Processes a helios_fence_efd wakeup (drains coalesced counter), returns true if Vec 1 should fire.
  pub def on_fence_event! -> Bool
    cnt = kvm_abi.eventfd_read(@helios_fence_efd)
    return false if cnt <= 0
    @irq_status = (@irq_status | HELIOS_IRQ_FENCE) & HELIOS_IRQ_ALL_MASK
    if (@irq_mask & HELIOS_IRQ_FENCE) != 0_u32
      @fence_irq_count += 1_u64
      true
    else
      false
    end
  end

  # Host-side kmd_irq_armed coalesced latch helper (atomically consumes CL3 0x10D8 1->0 before pulsing helios_fence_efd).
  pub def signal_fence_coalesced! -> Bool
    if @shm_mapped && !Ffi.null?(@shm_host_ptr) && @shm_host_size >= HOST_STATUS_OFF_KMD_IRQ_ARMED + 4_u64
      armed_ptr = Ffi.ptr_add(@shm_host_ptr, HOST_STATUS_OFF_KMD_IRQ_ARMED.to_int)
      was_armed = trusted(reason: "Hardware LOCK CMPXCHG on HostStatusBlock CL3 kmd_irq_armed (+0x10D8) inside validated SHM") do
        Atomic.cas_i32(armed_ptr, 1_i32, 0_i32)
      end
      return false unless was_armed
    end
    if @helios_fence_efd >= 0_i32
      _ = kvm_abi.eventfd_signal(@helios_fence_efd)
      return true
    end
    false
  end

  # Updates preferred display resolution and latches Resize/Hotplug IRQ (Vec 2).
  pub def set_display_size!(width: UInt32, height: UInt32) -> Bool
    @display_width = width
    @display_height = height
    @irq_status = (@irq_status | HELIOS_IRQ_RESIZE) & HELIOS_IRQ_ALL_MASK
    if (@irq_mask & HELIOS_IRQ_RESIZE) != 0_u32
      @resize_irq_count += 1_u64
      true
    else
      false
    end
  end

  # Latches Async Error IRQ (Vec 3).
  pub def signal_async_error! -> Bool
    @irq_status = (@irq_status | HELIOS_IRQ_ASYNC_ERR) & HELIOS_IRQ_ALL_MASK
    if (@irq_mask & HELIOS_IRQ_ASYNC_ERR) != 0_u32
      @async_err_irq_count += 1_u64
      true
    else
      false
    end
  end

  # BAR2 + 0x3000..0x3FFF Helios KMD MMIO read handler
  pub def kmd_mmio_read(offset: UInt64, len: UInt32) -> UInt64
    if offset == REG_MAGIC
      HELIOS_GPU_MAGIC.to_u64
    elsif offset == REG_VERSION
      HELIOS_GPU_VERSION.to_u64
    elsif offset == REG_FEATURES
      @features.to_u64
    elsif offset == REG_IRQ_STATUS
      @irq_status.to_u64
    elsif offset == REG_IRQ_MASK
      @irq_mask.to_u64
    elsif offset == REG_VSYNC_ENABLE
      if @vsync_enable then 1_u64 else 0_u64 end
    elsif offset == REG_VSYNC_PERIOD_NS
      @vsync_period_ns
    elsif offset == REG_VSYNC_SEQ_LO
      if len == 8_u32 then @vsync_seq else (@vsync_seq & 0xFFFFFFFF_u64) end
    elsif offset == REG_VSYNC_SEQ_HI
      (@vsync_seq >> 32_u64) & 0xFFFFFFFF_u64
    elsif offset == REG_VSYNC_TS_LO
      if len == 8_u32 then @vsync_ts_ns else (@vsync_ts_ns & 0xFFFFFFFF_u64) end
    elsif offset == REG_VSYNC_TS_HI
      (@vsync_ts_ns >> 32_u64) & 0xFFFFFFFF_u64
    elsif offset == REG_SCANLINE
      current_scanline.to_u64
    elsif offset == REG_DISPLAY_WIDTH
      @display_width.to_u64
    elsif offset == REG_DISPLAY_HEIGHT
      @display_height.to_u64
    elsif offset == REG_DISPLAY_HZ
      display_hz.to_u64
    elsif offset == REG_RESET_ENGINE
      @reset_seq.to_u64
    else
      0_u64
    end
  end

  # BAR2 + 0x3000..0x3FFF Helios KMD MMIO write handler
  pub def kmd_mmio_write!(offset: UInt64, len: UInt32, val: UInt64)
    v32 = (val & 0xFFFFFFFF_u64).to_u32
    if offset == REG_IRQ_STATUS
      @irq_status = helios_irq_rw1c_clear(@irq_status & HELIOS_IRQ_ALL_MASK, v32)
    elsif offset == REG_IRQ_MASK
      @irq_mask = v32 & HELIOS_IRQ_ALL_MASK
    elsif offset == REG_VSYNC_ENABLE
      set_vsync_enabled!((v32 & 1_u32) != 0_u32)
    elsif offset == REG_VSYNC_PERIOD_NS
      period_val = if len == 8_u32 then val else (val & 0xFFFFFFFF_u64) end
      set_vsync_period_ns!(period_val)
    elsif offset == REG_KMD_DOORBELL
      @kmd_doorbell_count += 1_u64
      if @kmd_doorbell_efd >= 0_i32
        _ = kvm_abi.eventfd_signal(@kmd_doorbell_efd)
      end
    elsif offset == REG_PRESENT_DOORBELL
      @present_doorbell_count += 1_u64
      if @present_doorbell_efd >= 0_i32
        _ = kvm_abi.eventfd_signal(@present_doorbell_efd)
      end
    elsif offset == REG_RESET_ENGINE
      @reset_seq += 1_u32
      @irq_status = helios_irq_rw1c_clear(@irq_status & HELIOS_IRQ_ALL_MASK, HELIOS_IRQ_ASYNC_ERR)
      if @kmd_doorbell_efd >= 0_i32
        _ = kvm_abi.eventfd_signal(@kmd_doorbell_efd)
      end
    end
  end

  # Expansion ROM BAR (0x30) read-only MMIO handler
  pub def rom_mmio_read(offset: UInt64, len: UInt32) -> UInt64
    n = if len > 8_u32 then 8_u64 else len.to_u64 end
    mut acc = 0_u64
    mut i = 0_u64
    while i < n
      off = offset + i
      if off < @rom_bytes.size
        acc = acc | (@rom_bytes[off].to_u64 << (i * 8_u64))
      end
      i += 1_u64
    end
    acc
  end

  pub def close!
    if @vsync_tfd >= 0_i32
      _ = kvm_abi.close_fd(@vsync_tfd)
      @vsync_tfd = -1_i32
    end
    if @kmd_doorbell_efd >= 0_i32
      _ = kvm_abi.close_fd(@kmd_doorbell_efd)
      @kmd_doorbell_efd = -1_i32
    end
    if @present_doorbell_efd >= 0_i32
      _ = kvm_abi.close_fd(@present_doorbell_efd)
      @present_doorbell_efd = -1_i32
    end
    if @helios_fence_efd >= 0_i32
      _ = kvm_abi.close_fd(@helios_fence_efd)
      @helios_fence_efd = -1_i32
    end
    if @irq_listen_fd >= 0_i32
      _ = kvm_abi.close_fd(@irq_listen_fd)
      @irq_listen_fd = -1_i32
    end
    if !@irq_sock_path.empty?
      _ = kvm_abi.unlink_path(@irq_sock_path)
      @irq_sock_path = "".to_string
    end
  end
end
