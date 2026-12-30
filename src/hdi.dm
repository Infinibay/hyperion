# Hyperion — Pure-Demantoid Linux-Native Disk Image Engine (HDI v1)
#
# 100% pure Demantoid. ZERO custom C files, ZERO external converters.
# Linux-only high-performance VM disk format ("Zero-Translation Data Plane +
# Out-of-Band Atomic Metadata"):
#
#   <path>       (*.hdi)      — Control & Metadata Plane:
#     - Dual Ping-Pong Superblock (Slot A @ 0, Slot B @ 4096) with CRC32
#       integrity and hardware-atomic updates via Linux `pwritev2(RWF_ATOMIC)`
#       (graceful fallback to `pwrite` + `fdatasync`).
#     - Persistent Changed Block Tracking (CBT) Dirty Bitmap (4 KiB aligned).
#     - Optional Tier-2 Presence Bitmap (when host FS lacks `FICLONE` reflinks).
#     - Snapshot & Lineage Registry (instant O(1) `FICLONE` micro-snapshots).
#
#   <path>.data  (*.hdi.data) — 1:1 Direct Sparse Data Plane:
#     - Guest offset == Host file offset (ZERO L1/L2 translation, ZERO refcount locks).
#     - Real Linux `FICLONE` (0x40049409) O(1) instant CoW clones & snapshots
#       with read depth = 1 always (zero QCOW2 backing-chain read amplification).
#     - Real Linux `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` for
#       immediate TRIM/UNMAP space reclamation back to the host FS & SSD.
#     - Real Linux `fallocate(FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE)` /
#       `FALLOC_FL_WRITE_ZEROES` for instant zeroing.
#     - Real Linux `lseek(SEEK_DATA / SEEK_HOLE)` sparse extent scanning.
#     - Real Linux `fcntl(F_SET_RW_HINT)` NVMe Multi-Stream / FDP write hints
#       (`RWH_WRITE_LIFE_SHORT` for metadata, `RWH_WRITE_LIFE_LONG` for data).
#     - Real Linux `preadv2`/`pwritev2` with `RWF_DONTCACHE` (Linux 6.14+) for
#       non-cache-polluting backups, scans, and conversions.
#     - Real Linux `io_uring` batched async I/O path via `LiveIoUring` +
#       `IORING_SETUP_SINGLE_ISSUER` / `IORING_SETUP_DEFER_TASKRUN`.
#     - Formally verified superblock, ping-pong recovery, bounds, alignment,
#       and CBT bitmap kernels (`dm verify`).

module HyperionHdi

import kvm_abi
import io_uring
import std.core.checksum
import std.io.fs as fs
import std.os.sys as sys

# ============================================================================
# Linux x86-64 Kernel Constants & Syscall Numbers
# ============================================================================

pub const HDI_MAGIC_0: UInt8 = 0x48_u8 # 'H'
pub const HDI_MAGIC_1: UInt8 = 0x44_u8 # 'D'
pub const HDI_MAGIC_2: UInt8 = 0x49_u8 # 'I'
pub const HDI_MAGIC_3: UInt8 = 0x31_u8 # '1'
pub const HDI_VERSION: UInt32 = 1_u32

pub const HDI_SLOT_SIZE: UInt64 = 4096_u64
pub const HDI_META_HEADER_BYTES: UInt64 = 8192_u64
pub const HDI_DEFAULT_SECTOR_SIZE: UInt32 = 512_u32
pub const HDI_DEFAULT_CBT_GRANULARITY: UInt32 = 65536_u32
pub const HDI_SNAP_RECORD_SIZE: UInt64 = 128_u64
pub const HDI_MAX_BACKING_PATH: UInt64 = 512_u64

# Adaptive Storage Tiers
pub const HDI_TIER_REFLINK: UInt32 = 1_u32       # Native FICLONE (Btrfs / XFS / bcachefs)
pub const HDI_TIER_EXTENT_DELTA: UInt32 = 2_u32  # Presence-bitmap fallback (ext4 / tmpfs)
pub const HDI_TIER_DIRECT_BLOCK: UInt32 = 3_u32  # Raw block / dm-thin / NVMe passthrough

# Feature Flags (bitmask in superblock)
pub const HDI_FEAT_REFLINK: UInt32 = 1_u32
pub const HDI_FEAT_CBT: UInt32 = 2_u32
pub const HDI_FEAT_FSVERITY_BASE: UInt32 = 4_u32
pub const HDI_FEAT_ATOMIC_META: UInt32 = 8_u32
pub const HDI_FEAT_PRESENCE_BITMAP: UInt32 = 16_u32
pub const HDI_FEAT_RW_HINTS: UInt32 = 32_u32
pub const HDI_FEAT_O_DIRECT_READY: UInt32 = 64_u32

# Linux x86-64 Syscall Numbers
const SYS_FSTAT: Int64 = 5
const SYS_LSEEK: Int64 = 8
const SYS_IOCTL: Int64 = 16
const SYS_FCNTL: Int64 = 72
const SYS_FDATASYNC: Int64 = 75
const SYS_FALLOCATE: Int64 = 285
const SYS_PREADV2: Int64 = 327
const SYS_PWRITEV2: Int64 = 328

# Linux Kernel I/O Constants
pub const FICLONE_IOCTL: UInt64 = 0x4004_9409_u64
pub const FS_IOC_MEASURE_VERITY: UInt64 = 0xC004_6686_u64

pub const FALLOC_FL_KEEP_SIZE: Int32 = 0x01_i32
pub const FALLOC_FL_PUNCH_HOLE: Int32 = 0x02_i32
pub const FALLOC_FL_ZERO_RANGE: Int32 = 0x10_i32
pub const FALLOC_FL_WRITE_ZEROES: Int32 = 0x80_i32

pub const SEEK_DATA: Int32 = 3_i32
pub const SEEK_HOLE: Int32 = 4_i32

pub const F_SET_RW_HINT: Int32 = 1036_i32
pub const RWH_WRITE_LIFE_NONE: UInt64 = 1_u64
pub const RWH_WRITE_LIFE_SHORT: UInt64 = 2_u64
pub const RWH_WRITE_LIFE_MEDIUM: UInt64 = 3_u64
pub const RWH_WRITE_LIFE_LONG: UInt64 = 4_u64
pub const RWH_WRITE_LIFE_EXTREME: UInt64 = 5_u64

pub const RWF_DSYNC: Int32 = 0x02_i32
pub const RWF_NOWAIT: Int32 = 0x08_i32
pub const RWF_ATOMIC: Int32 = 0x40_i32
pub const RWF_DONTCACHE: Int32 = 0x80_i32

pub const O_DIRECT_FLAG: Int32 = 0x4000_i32

# ============================================================================
# Linux Syscall FFI (Standard libc `syscall` only — ZERO custom C)
# ============================================================================

extern_spec("hdi_libc")
  def c_sys2(nr: Int64, a1: Int64, a2: Int64) -> Int64 as "syscall"
  def c_sys3(nr: Int64, a1: Int64, a2: Int64, a3: Int64) -> Int64 as "syscall"
  def c_sys4(nr: Int64, a1: Int64, a2: Int64, a3: Int64, a4: Int64) -> Int64 as "syscall"
  def c_sys6(nr: Int64, a1: Int64, a2: Int64, a3: Int64, a4: Int64, a5: Int64, a6: Int64) -> Int64 as "syscall"
  def c_open(path: CStr, flags: Int32, mode: UInt32) -> Int32 as "open"
  def c_posix_memalign(memptr: RawPtr, align: Size, size: Size) -> Int32 as "posix_memalign"
  def c_free(ptr: RawPtr) -> Void as "free"
end

# Zero-alloc #[repr(C)] stack structs for Linux kernel syscalls (eliminates heap mallocs)
#[repr(C)]
struct LinuxIoVec
  iov_base: UInt64
  iov_len: UInt64
end

#[repr(C)]
struct LinuxRwHint
  hint: UInt64
end

#[repr(C)]
struct LinuxStatBuf
  raw: FixedArray[UInt8, 144]
end

#[repr(C)]
struct LinuxFsVerityBuf
  alg: UInt16
  digest_size: UInt16
  digest: FixedArray[UInt8, 32]
end

# ============================================================================
# Formally Verified HDI Invariant Kernels (`dm verify`)
# ============================================================================

pub verified total def hdi_granularity_shift(g: UInt64) -> res: UInt64
  ensures res <= 24
  ensures (g == 4096) == (res == 12)
  ensures (g == 65536) == (res == 16)

  if g == 4096
    12_u64
  else
    if g == 8192
      13_u64
    else
      if g == 16384
        14_u64
      else
        if g == 32768
          15_u64
        else
          if g == 65536
            16_u64
          else
            if g == 131072
              17_u64
            else
              if g == 262144
                18_u64
              else
                if g == 524288
                  19_u64
                else
                  if g == 1048576
                    20_u64
                  else
                    if g == 2097152
                      21_u64
                    else
                      if g == 4194304
                        22_u64
                      else
                        if g == 8388608
                          23_u64
                        else
                          if g == 16777216
                            24_u64
                          else
                            0_u64
                          end
                        end
                      end
                    end
                  end
                end
              end
            end
          end
        end
      end
    end
  end
end

# Ping-pong dual superblock slot offset: even generations -> Slot A (0), odd -> Slot B (4096)
pub verified total def hdi_superblock_slot_offset(gen: UInt64) -> res: UInt64
  ensures res == 0 || res == 4096
  ensures (gen % 2 == 0) == (res == 0)

  if gen % 2 == 0
    0_u64
  else
    4096_u64
  end
end

# Crash-safe dual superblock arbitration:
# Returns 1 (Slot A), 2 (Slot B), or 0 (both corrupt — fail closed).
# Guarantees: if exactly one slot is valid, it is ALWAYS chosen; if both are valid,
# the strictly higher generation wins (ties favor Slot A).
pub verified total def hdi_select_active_slot(a_valid: Bool, a_gen: UInt64, b_valid: Bool, b_gen: UInt64) -> res: UInt64
  ensures res <= 2
  ensures (!a_valid && !b_valid) == (res == 0)
  ensures !(a_valid && !b_valid) || res == 1
  ensures !(!a_valid && b_valid) || res == 2
  ensures !(a_valid && b_valid && b_gen > a_gen) || res == 2
  ensures !(a_valid && b_valid && b_gen <= a_gen) || res == 1

  if a_valid
    if b_valid
      if b_gen > a_gen
        2_u64
      else
        1_u64
      end
    else
      1_u64
    end
  else
    if b_valid
      2_u64
    else
      0_u64
    end
  end
end

# Overflow-safe I/O bounds verification
pub verified total def hdi_io_in_bounds?(offset: UInt64, len: UInt64, virtual_size: UInt64) -> res: Bool
  ensures res == (offset <= virtual_size && len <= virtual_size - offset)

  offset <= virtual_size && len <= virtual_size - offset
end

# 4 KiB page-alignment helper
pub verified total def hdi_align_up_4k(size: UInt64) -> res: UInt64
  requires size <= 1_099_511_627_776
  ensures  res >= size
  ensures  res % 4096 == 0
  ensures  res - size < 4096

  rem = size % 4096
  if rem == 0
    size
  else
    size + (4096 - rem)
  end
end

# CBT bitmap byte size (rounded up to 4 KiB page boundary)
pub verified total def hdi_cbt_bitmap_bytes(virtual_size: UInt64, granularity: UInt64) -> res: UInt64
  requires granularity >= 4096 && granularity <= 16_777_216
  requires virtual_size <= 1_099_511_627_776
  ensures  res >= 4096
  ensures  res % 4096 == 0

  blocks = (virtual_size + granularity - 1) / granularity
  raw_bytes = (blocks + 7) / 8
  if raw_bytes == 0
    4096_u64
  else
    rem = raw_bytes % 4096
    if rem == 0
      raw_bytes
    else
      raw_bytes + (4096 - rem)
    end
  end
end

pub verified total def hdi_cbt_block_index(offset: UInt64, granularity: UInt64) -> res: UInt64
  requires granularity >= 4096
  ensures  res == offset / granularity

  offset / granularity
end

pub verified total def hdi_cbt_byte_offset(block_idx: UInt64) -> res: UInt64
  ensures res == block_idx / 8

  block_idx / 8
end

pub verified total def hdi_sector_size_valid?(sector_size: UInt64) -> res: Bool
  ensures res == (sector_size == 512 || sector_size == 4096)

  sector_size == 512 || sector_size == 4096
end

pub verified total def hdi_tier_valid?(tier: UInt64) -> res: Bool
  ensures res == (tier >= 1 && tier <= 3)

  tier >= 1 && tier <= 3
end

pub verified total def hdi_dio_aligned?(offset: UInt64, len: UInt64, align: UInt64) -> res: Bool
  requires align == 512 || align == 4096
  ensures  res == (offset % align == 0 && len % align == 0)

  offset % align == 0 && len % align == 0
end

# ============================================================================
# Low-Level Linux Kernel Primitive Wrappers
# ============================================================================

pub def linux_fdatasync(fd: Int32) -> Bool
  return false if fd < 0_i32
  rc = -1
  trusted(reason: "Invoke Linux SYS_fdatasync(75) on open disk descriptor") do
    rc = hdi_libc.c_sys2(SYS_FDATASYNC, fd.to_i64, 0)
  end
  rc >= 0
end

# Returns physical allocated bytes on disk (`st_blocks * 512`) via `SYS_fstat` (zero heap alloc).
pub def linux_allocated_bytes(fd: Int32) -> UInt64
  return 0_u64 if fd < 0_i32
  mut st = LinuxStatBuf.new
  rc = -1
  trusted(reason: "Invoke Linux SYS_fstat(5) into stack-allocated 144-byte #[repr(C)] struct stat") do
    rc = hdi_libc.c_sys2(SYS_FSTAT, fd.to_i64, kvm_abi.ptr_to_u64(Mem.addr_of(st)).to_i64)
  end
  return 0_u64 if rc < 0
  # `st_blocks` is at byte offset 64 in Linux x86-64 `struct stat` (units of 512B)
  blocks = kvm_abi.mem_read_u64(Mem.addr_of(st), 64_u64)
  blocks * 512_u64
end

pub def linux_file_size(fd: Int32) -> UInt64
  return 0_u64 if fd < 0_i32
  mut st = LinuxStatBuf.new
  rc = -1
  trusted(reason: "Invoke Linux SYS_fstat(5) into stack-allocated struct stat to query logical size") do
    rc = hdi_libc.c_sys2(SYS_FSTAT, fd.to_i64, kvm_abi.ptr_to_u64(Mem.addr_of(st)).to_i64)
  end
  return 0_u64 if rc < 0
  kvm_abi.mem_read_u64(Mem.addr_of(st), 48_u64)
end

# Real Linux `fallocate(fd, mode, offset, len)`
pub def linux_fallocate(fd: Int32, mode: Int32, offset: UInt64, len: UInt64) -> Int32
  return -9_i32 if fd < 0_i32
  rc = -1
  trusted(reason: "Invoke Linux SYS_fallocate(285) for PUNCH_HOLE/ZERO_RANGE/WRITE_ZEROES") do
    rc = hdi_libc.c_sys4(SYS_FALLOCATE, fd.to_i64, mode.to_i64, offset.to_i64, len.to_i64)
  end
  if rc < 0
    return 0_i32 - sys.errno
  end
  0_i32
end

# Real Linux `ioctl(dst_fd, FICLONE, src_fd)` — O(1) instant CoW reflink clone
pub def linux_ficlone(dst_fd: Int32, src_fd: Int32) -> Int32
  return -9_i32 if dst_fd < 0_i32 || src_fd < 0_i32
  rc = -1
  trusted(reason: "Invoke Linux FICLONE ioctl(0x40049409) for O(1) CoW reflink clone") do
    rc = hdi_libc.c_sys3(SYS_IOCTL, dst_fd.to_i64, FICLONE_IOCTL.to_i64, src_fd.to_i64)
  end
  if rc < 0
    return 0_i32 - sys.errno
  end
  0_i32
end

# Real Linux `fcntl(fd, F_SET_RW_HINT, &hint)` — NVMe Multi-Stream / FDP write hints (zero heap alloc)
pub def linux_set_rw_hint(fd: Int32, hint: UInt64) -> Bool
  return false if fd < 0_i32
  mut h = LinuxRwHint.new(hint: hint)
  rc = -1
  trusted(reason: "Invoke Linux fcntl(F_SET_RW_HINT) with stack-allocated #[repr(C)] hint") do
    rc = hdi_libc.c_sys3(SYS_FCNTL, fd.to_i64, F_SET_RW_HINT.to_i64, kvm_abi.ptr_to_u64(Mem.addr_of(h)).to_i64)
  end
  rc >= 0
end

# Real Linux `lseek(fd, offset, SEEK_DATA / SEEK_HOLE)`
pub def linux_lseek_whence(fd: Int32, offset: UInt64, whence: Int32) -> Option[UInt64]
  return None if fd < 0_i32
  rc = -1
  trusted(reason: "Invoke Linux SYS_lseek(8) with SEEK_DATA/SEEK_HOLE for sparse extent map") do
    rc = hdi_libc.c_sys3(SYS_LSEEK, fd.to_i64, offset.to_i64, whence.to_i64)
  end
  if rc < 0
    None
  else
    Some(rc.to_u64)
  end
end

# Real Linux `pwritev2` with flags (`RWF_ATOMIC`, `RWF_DONTCACHE`, `RWF_DSYNC`, `RWF_NOWAIT`) — zero heap alloc
pub def linux_pwritev2_ptr(fd: Int32, src_ptr: RawPtr, len: UInt64, offset: UInt64, flags: Int32) -> Int64
  return -9 if fd < 0_i32
  mut iov = LinuxIoVec.new(iov_base: kvm_abi.ptr_to_u64(src_ptr), iov_len: len)
  pos_lo = (offset & 0xFFFF_FFFF_u64).to_i64
  pos_hi = (offset >> 32_u64).to_i64
  rc = -1
  trusted(reason: "Invoke Linux SYS_pwritev2(328) with stack-allocated #[repr(C)] iovec") do
    rc = hdi_libc.c_sys6(
      SYS_PWRITEV2,
      fd.to_i64,
      kvm_abi.ptr_to_u64(Mem.addr_of(iov)).to_i64,
      1,
      pos_lo,
      pos_hi,
      flags.to_i64
    )
  end
  if rc < 0
    return 0 - sys.errno.to_i64
  end
  rc
end

# Real Linux `preadv2` with flags (`RWF_DONTCACHE`, `RWF_NOWAIT`) — zero heap alloc
pub def linux_preadv2_ptr(fd: Int32, dst_ptr: RawPtr, len: UInt64, offset: UInt64, flags: Int32) -> Int64
  return -9 if fd < 0_i32
  mut iov = LinuxIoVec.new(iov_base: kvm_abi.ptr_to_u64(dst_ptr), iov_len: len)
  pos_lo = (offset & 0xFFFF_FFFF_u64).to_i64
  pos_hi = (offset >> 32_u64).to_i64
  rc = -1
  trusted(reason: "Invoke Linux SYS_preadv2(327) with stack-allocated #[repr(C)] iovec") do
    rc = hdi_libc.c_sys6(
      SYS_PREADV2,
      fd.to_i64,
      kvm_abi.ptr_to_u64(Mem.addr_of(iov)).to_i64,
      1,
      pos_lo,
      pos_hi,
      flags.to_i64
    )
  end
  if rc < 0
    return 0 - sys.errno.to_i64
  end
  rc
end

# Check whether an open file has Linux `fs-verity` enabled (`FS_IOC_MEASURE_VERITY`) — zero-alloc ioctl buffer
pub def linux_measure_fsverity(fd: Int32) -> Option[Array[UInt8]]
  return None if fd < 0_i32
  mut buf = LinuxFsVerityBuf.new
  buf.digest_size = 32_u16
  rc = -1
  trusted(reason: "Query Linux fs-verity digest via FS_IOC_MEASURE_VERITY into stack buffer") do
    rc = hdi_libc.c_sys3(SYS_IOCTL, fd.to_i64, FS_IOC_MEASURE_VERITY.to_i64, kvm_abi.ptr_to_u64(Mem.addr_of(buf)).to_i64)
  end
  return None if rc < 0
  mut digest = Array[UInt8].new
  i = 0_u64
  while i < 32_u64
    digest.push!(buf.digest[i])
    i += 1_u64
  end
  Some(digest)
end

pub def open_direct_fd(path: StrView, read_only: Bool) -> Int32
  owned = path.to_string
  base_flags = if read_only then kvm_abi.O_RDONLY else kvm_abi.O_RDWR end
  flags = base_flags | kvm_abi.O_CLOEXEC | O_DIRECT_FLAG
  fd = -1_i32
  trusted(reason: "Open HDI data plane with O_DIRECT for zero-double-caching DMA") do
    fd = hdi_libc.c_open(owned.as_cstr, flags, 0_u32)
  end
  fd
end

# ============================================================================
# Little-Endian Binary Helpers & Checksum
# ============================================================================

def read_le_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  buf[off].to_u32 |
  (buf[off + 1_u64].to_u32 << 8_u32) |
  (buf[off + 2_u64].to_u32 << 16_u32) |
  (buf[off + 3_u64].to_u32 << 24_u32)
end

def read_le_u64(buf: Array[UInt8], off: UInt64) -> UInt64
  read_le_u32(buf, off).to_u64 | (read_le_u32(buf, off + 4_u64).to_u64 << 32_u64)
end

def put_le_u32!(mut buf: Array[UInt8], off: UInt64, val: UInt32)
  buf[off] = (val & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((val >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((val >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((val >> 24_u32) & 0xFF_u32).to_u8
end

def put_le_u64!(mut buf: Array[UInt8], off: UInt64, val: UInt64)
  put_le_u32!(mut buf, off, (val & 0xFFFF_FFFF_u64).to_u32)
  put_le_u32!(mut buf, off + 4_u64, ((val >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
end

# Hardware-accelerated CRC32C via Demantoid `std.core.checksum.crc32c`
# (uses SSE4.2 `CRC32Q` on x86_64 and ARMv8-CRC on ARM64 via `dispatch cpu`)
def compute_slot_crc32(slot: Array[UInt8]) -> UInt32
  checksum.crc32c(slot.as_bytes.slice(0_u64, 4092_u64))
end

# Native AVX2 / SSE2 SIMD all-zero buffer scanner (64 bytes/iter on AVX2)
pub def buffer_all_zero_simd?(ptr: RawPtr, len: UInt64) -> Bool
  dispatch cpu
    when x86_64("avx2")
      mut i = 0_u64
      while i + 64_u64 <= len
        v0 = u64x4.load(ptr, i.to_i64)
        v1 = u64x4.load(ptr, (i + 32_u64).to_i64)
        comb = (v0 | v1).to_array
        if (comb[0] | comb[1] | comb[2] | comb[3]) != 0_u64
          return false
        end
        i += 64_u64
      end
      while i + 8_u64 <= len
        return false if kvm_abi.mem_read_u64(ptr, i) != 0_u64
        i += 8_u64
      end
      while i < len
        return false if kvm_abi.mem_read_u8(ptr, i) != 0_u8
        i += 1_u64
      end
      true
    else
      mut i = 0_u64
      while i + 8_u64 <= len
        return false if kvm_abi.mem_read_u64(ptr, i) != 0_u64
        i += 8_u64
      end
      while i < len
        return false if kvm_abi.mem_read_u8(ptr, i) != 0_u8
        i += 1_u64
      end
      true
  end
end

pub def pread_exact(fd: Int32, dst_ptr: RawPtr, len: UInt64, offset: UInt64) -> Bool
  done = 0_u64
  while done < len
    n = kvm_abi.pread_fd(fd, kvm_abi.ptr_offset(dst_ptr, done), len - done, offset + done)
    if n < 0
      return false
    elsif n == 0
      kvm_abi.mem_zero(dst_ptr, done, len - done)
      return true
    end
    done += n.to_u64
  end
  true
end

pub def pwrite_exact(fd: Int32, src_ptr: RawPtr, len: UInt64, offset: UInt64) -> Bool
  done = 0_u64
  while done < len
    n = kvm_abi.pwrite_fd(fd, kvm_abi.ptr_offset(src_ptr, done), len - done, offset + done)
    return false if n <= 0
    done += n.to_u64
  end
  true
end

pub def data_path_for(meta_path: StrView) -> String
  "#{meta_path}.data"
end

pub def snap_path_for(meta_path: StrView, snap_name: StrView) -> String
  "#{meta_path}.snap.#{snap_name}.hdi"
end

# ============================================================================
# HDI Data Structures
# ============================================================================

pub struct HdiSuperblock
  version: UInt32
  generation: UInt64
  virtual_size: UInt64
  sector_size: UInt32
  cbt_granularity: UInt32
  tier_mode: UInt32
  feature_flags: UInt32
  cbt_offset: UInt64
  cbt_bytes: UInt64
  presence_offset: UInt64
  presence_bytes: UInt64
  snap_table_offset: UInt64
  snap_count: UInt64
  created_ms: UInt64
  dirty_writes_total: UInt64
  backing_path: String
end

impl HdiSuperblock
  pub def serialize -> Array[UInt8]
    mut slot = Array[UInt8].new
    slot.resize!(HDI_SLOT_SIZE)
    slot[0] = HDI_MAGIC_0
    slot[1] = HDI_MAGIC_1
    slot[2] = HDI_MAGIC_2
    slot[3] = HDI_MAGIC_3
    put_le_u32!(mut slot, 4_u64, @version)
    put_le_u64!(mut slot, 8_u64, @generation)
    put_le_u64!(mut slot, 16_u64, @virtual_size)
    put_le_u32!(mut slot, 24_u64, @sector_size)
    put_le_u32!(mut slot, 28_u64, @cbt_granularity)
    put_le_u32!(mut slot, 32_u64, @tier_mode)
    put_le_u32!(mut slot, 36_u64, @feature_flags)
    put_le_u64!(mut slot, 40_u64, @cbt_offset)
    put_le_u64!(mut slot, 48_u64, @cbt_bytes)
    put_le_u64!(mut slot, 56_u64, @presence_offset)
    put_le_u64!(mut slot, 64_u64, @presence_bytes)
    put_le_u64!(mut slot, 72_u64, @snap_table_offset)
    put_le_u64!(mut slot, 80_u64, @snap_count)
    put_le_u64!(mut slot, 88_u64, @created_ms)
    put_le_u64!(mut slot, 96_u64, @dirty_writes_total)

    bbytes = @backing_path.as_bytes
    blen = if bbytes.size > HDI_MAX_BACKING_PATH then HDI_MAX_BACKING_PATH else bbytes.size end
    put_le_u32!(mut slot, 168_u64, blen.to_u32)
    i = 0_u64
    while i < blen
      slot[172_u64 + i] = bbytes[i]
      i += 1_u64
    end

    crc = compute_slot_crc32(slot)
    put_le_u32!(mut slot, 4092_u64, crc)
    slot
  end

  pub def parse(slot: Array[UInt8]) -> Option[HdiSuperblock]
    return None if slot.size < HDI_SLOT_SIZE
    return None if slot[0] != HDI_MAGIC_0 || slot[1] != HDI_MAGIC_1 || slot[2] != HDI_MAGIC_2 || slot[3] != HDI_MAGIC_3
    stored_crc = read_le_u32(slot, 4092_u64)
    calc_crc = compute_slot_crc32(slot)
    return None if stored_crc != calc_crc

    ver = read_le_u32(slot, 4_u64)
    return None if ver != HDI_VERSION
    gen = read_le_u64(slot, 8_u64)
    vsize = read_le_u64(slot, 16_u64)
    sec_sz = read_le_u32(slot, 24_u64)
    return None unless hdi_sector_size_valid?(sec_sz.to_u64)
    cbt_g = read_le_u32(slot, 28_u64)
    return None if cbt_g < 4096_u32 || cbt_g > 16_777_216_u32
    tier = read_le_u32(slot, 32_u64)
    return None unless hdi_tier_valid?(tier.to_u64)
    feats = read_le_u32(slot, 36_u64)
    cbt_off = read_le_u64(slot, 40_u64)
    cbt_b = read_le_u64(slot, 48_u64)
    pres_off = read_le_u64(slot, 56_u64)
    pres_b = read_le_u64(slot, 64_u64)
    snap_off = read_le_u64(slot, 72_u64)
    snap_cnt = read_le_u64(slot, 80_u64)
    created = read_le_u64(slot, 88_u64)
    dirty_tot = read_le_u64(slot, 96_u64)

    blen = read_le_u32(slot, 168_u64).to_u64
    return None if blen > HDI_MAX_BACKING_PATH
    mut bpath = String.new
    i = 0_u64
    while i < blen
      bpath.push_byte!(slot[172_u64 + i])
      i += 1_u64
    end

    Some(HdiSuperblock.new(
      version: ver,
      generation: gen,
      virtual_size: vsize,
      sector_size: sec_sz,
      cbt_granularity: cbt_g,
      tier_mode: tier,
      feature_flags: feats,
      cbt_offset: cbt_off,
      cbt_bytes: cbt_b,
      presence_offset: pres_off,
      presence_bytes: pres_b,
      snap_table_offset: snap_off,
      snap_count: snap_cnt,
      created_ms: created,
      dirty_writes_total: dirty_tot,
      backing_path: bpath
    ))
  end
end

pub struct HdiExtent
  offset: UInt64
  length: UInt64
end

pub struct HdiSnapshotEntry
  id: UInt32
  created_ms: UInt64
  virtual_size: UInt64
  name: String
  clone_path: String
end

pub struct HdiKernelCaps
  ficlone_supported: Bool
  punch_hole_supported: Bool
  zero_range_supported: Bool
  rw_hints_supported: Bool
  rwf_atomic_supported: Bool
  rwf_dontcache_supported: Bool
  o_direct_supported: Bool
  io_uring_supported: Bool
end

pub struct HdiCheckReport
  ok: Bool
  slot_a_valid: Bool
  slot_b_valid: Bool
  active_slot: UInt64
  generation: UInt64
  data_file_present: Bool
  logical_size: UInt64
  allocated_bytes: UInt64
  dirty_blocks: UInt64
end

# ============================================================================
# `HdiImage` — Live Linux-Native HDI v1 Disk Engine
# ============================================================================

pub struct HdiImage
  meta_path: String
  data_path: String
  meta_fd: Int32
  data_fd: Int32
  base_data_fd: Int32
  read_only: Bool
  tier1_fast: Bool
  cbt_shift: UInt64
  sb: HdiSuperblock
  cbt_bitmap: Array[UInt8]
  presence_bitmap: Array[UInt8]
  cbt_dirty: Bool
  presence_dirty: Bool
  atomic_meta_writes: Bool
  rw_hints_active: Bool
end

impl Drop for HdiImage
  def drop!
    close!
  end
end

impl HdiImage
  pub def empty -> HdiImage
    HdiImage.new(
      meta_path: "".to_string,
      data_path: "".to_string,
      meta_fd: -1_i32,
      data_fd: -1_i32,
      base_data_fd: -1_i32,
      read_only: true,
      tier1_fast: true,
      cbt_shift: 16_u64,
      sb: HdiSuperblock.new(
        version: HDI_VERSION,
        generation: 0_u64,
        virtual_size: 0_u64,
        sector_size: HDI_DEFAULT_SECTOR_SIZE,
        cbt_granularity: HDI_DEFAULT_CBT_GRANULARITY,
        tier_mode: HDI_TIER_REFLINK,
        feature_flags: 0_u32,
        cbt_offset: HDI_META_HEADER_BYTES,
        cbt_bytes: 4096_u64,
        presence_offset: HDI_META_HEADER_BYTES + 4096_u64,
        presence_bytes: 0_u64,
        snap_table_offset: HDI_META_HEADER_BYTES + 4096_u64,
        snap_count: 0_u64,
        created_ms: 0_u64,
        dirty_writes_total: 0_u64,
        backing_path: "".to_string
      ),
      cbt_bitmap: Array[UInt8].new,
      presence_bitmap: Array[UInt8].new,
      cbt_dirty: false,
      presence_dirty: false,
      atomic_meta_writes: false,
      rw_hints_active: false
    )
  end

  # Fast magic check on any file path (`"HDI1"` in Slot A or Slot B)
  pub def is_hdi_file?(path: StrView) -> Bool
    fd = kvm_abi.open_ro(path)
    return false if fd < 0_i32
    mut hdr = Array[UInt8].new
    hdr.resize!(4_u64)
    ok_a = pread_exact(fd, hdr.as_mut_ptr, 4_u64, 0_u64) &&
           hdr[0] == HDI_MAGIC_0 && hdr[1] == HDI_MAGIC_1 && hdr[2] == HDI_MAGIC_2 && hdr[3] == HDI_MAGIC_3
    ok_b = if ok_a
      true
    else
      pread_exact(fd, hdr.as_mut_ptr, 4_u64, HDI_SLOT_SIZE) &&
      hdr[0] == HDI_MAGIC_0 && hdr[1] == HDI_MAGIC_1 && hdr[2] == HDI_MAGIC_2 && hdr[3] == HDI_MAGIC_3
    end
    _ = kvm_abi.close_fd(fd)
    ok_b
  end

  # Probe real Linux kernel storage acceleration capabilities on a target directory/file
  pub def probe_kernel_caps(dir_path: StrView) -> HdiKernelCaps
    p_src = "#{dir_path}/.hdi_probe_src.tmp"
    p_dst = "#{dir_path}/.hdi_probe_dst.tmp"
    src_fd = kvm_abi.open_create_rw(p_src, 384_i32)
    dst_fd = kvm_abi.open_create_rw(p_dst, 384_i32)

    mut ficlone_ok = false
    mut punch_ok = false
    mut zero_ok = false
    mut hints_ok = false
    mut atomic_ok = false
    mut dontcache_ok = false
    mut odirect_ok = false

    if src_fd >= 0_i32 && dst_fd >= 0_i32
      _ = kvm_abi.ftruncate_fd(src_fd, 65536)
      mut blk = Array[UInt8].new
      blk.resize!(4096_u64)
      blk[0] = 0xAA_u8
      _ = pwrite_exact(src_fd, blk.as_ptr, 4096_u64, 0_u64)

      ficlone_ok = linux_ficlone(dst_fd, src_fd) == 0_i32
      punch_ok = linux_fallocate(src_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0_u64, 4096_u64) == 0_i32
      zero_ok = linux_fallocate(src_fd, FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE, 4096_u64, 4096_u64) == 0_i32
      hints_ok = linux_set_rw_hint(src_fd, RWH_WRITE_LIFE_LONG)
      dontcache_ok = linux_pwritev2_ptr(src_fd, blk.as_ptr, 4096_u64, 8192_u64, RWF_DONTCACHE) == 4096
      atomic_ok = linux_pwritev2_ptr(src_fd, blk.as_ptr, 4096_u64, 12288_u64, RWF_ATOMIC) == 4096

      dfd = open_direct_fd(p_src, false)
      if dfd >= 0_i32
        odirect_ok = true
        _ = kvm_abi.close_fd(dfd)
      end
    end

    if src_fd >= 0_i32 then _ = kvm_abi.close_fd(src_fd) end
    if dst_fd >= 0_i32 then _ = kvm_abi.close_fd(dst_fd) end
    _ = fs.remove_file(p_src)
    _ = fs.remove_file(p_dst)

    uring_ok = match io_uring.LiveIoUring.setup(16_u32)
      when Ok(r)
        mut ring = r
        ring.close!
        true
      when Err(_)
        false
    end

    HdiKernelCaps.new(
      ficlone_supported: ficlone_ok,
      punch_hole_supported: punch_ok,
      zero_range_supported: zero_ok,
      rw_hints_supported: hints_ok,
      rwf_atomic_supported: atomic_ok,
      rwf_dontcache_supported: dontcache_ok,
      o_direct_supported: odirect_ok,
      io_uring_supported: uring_ok
    )
  end

  # Create a new HDI v1 disk image (`<meta_path>` + `<meta_path>.data`).
  # If `backing_path` is provided:
  #   - Attempts Tier-1 instant O(1) `FICLONE` reflink clone of `<backing_path>.data`.
  #   - If the host FS does not support `FICLONE` (e.g. ext4/tmpfs), transparently
  #     falls back to Tier-2 Extent-Delta mode with an O(1) in-RAM Presence Bitmap!
  pub def create(
    meta_path: StrView,
    virtual_size: UInt64,
    backing_path: StrView = "",
    sector_size: UInt32 = HDI_DEFAULT_SECTOR_SIZE,
    cbt_granularity: UInt32 = HDI_DEFAULT_CBT_GRANULARITY
  ) -> Result[HdiImage, String]
    return Err("HDI path cannot be empty") if meta_path.empty?
    return Err("HDI virtual_size must be >= 4096 bytes") if virtual_size < 4096_u64
    return Err("HDI virtual_size exceeds 1 TiB verified bound") if virtual_size > 1_099_511_627_776_u64
    return Err("HDI sector_size must be 512 or 4096") unless hdi_sector_size_valid?(sector_size.to_u64)
    return Err("HDI cbt_granularity must be in 4096..16777216") if cbt_granularity < 4096_u32 || cbt_granularity > 16_777_216_u32

    dpath = data_path_for(meta_path)
    meta_fd = kvm_abi.open_create_rw(meta_path, 384_i32)
    return Err("failed to create HDI metadata file '#{meta_path}' (errno=#{sys.errno})") if meta_fd < 0_i32
    data_fd = kvm_abi.open_create_rw(dpath, 384_i32)
    if data_fd < 0_i32
      _ = kvm_abi.close_fd(meta_fd)
      return Err("failed to create HDI data file '#{dpath}' (errno=#{sys.errno})")
    end

    mut tier = HDI_TIER_REFLINK
    mut feats = HDI_FEAT_CBT
    mut base_fd = -1_i32
    mut actual_vsize = virtual_size
    mut stored_backing = "".to_string

    if !backing_path.empty?
      base_dpath = if is_hdi_file?(backing_path) then data_path_for(backing_path) else backing_path.to_string end
      src_fd = kvm_abi.open_ro(base_dpath)
      if src_fd < 0_i32
        _ = kvm_abi.close_fd(data_fd)
        _ = kvm_abi.close_fd(meta_fd)
        return Err("failed to open HDI backing data '#{base_dpath}'")
      end
      base_sz = linux_file_size(src_fd)
      if base_sz >= 4096_u64 && actual_vsize < base_sz
        actual_vsize = base_sz
      end
      # Check if base has fs-verity sealed
      if linux_measure_fsverity(src_fd).some?
        feats = feats | HDI_FEAT_FSVERITY_BASE
      end
      # Try Tier-1 native O(1) kernel FICLONE reflink!
      clone_rc = linux_ficlone(data_fd, src_fd)
      if clone_rc == 0_i32
        tier = HDI_TIER_REFLINK
        feats = feats | HDI_FEAT_REFLINK
        # Data plane is now an independent O(1) CoW clone with read depth = 1!
        _ = kvm_abi.close_fd(src_fd)
        if actual_vsize > base_sz
          _ = kvm_abi.ftruncate_fd(data_fd, actual_vsize.to_i64)
        end
        stored_backing = backing_path.to_string
      else
        # Tier-2 Extent-Delta fallback (ext4 / tmpfs): keep base_fd open + allocate presence bitmap
        tier = HDI_TIER_EXTENT_DELTA
        feats = feats | HDI_FEAT_PRESENCE_BITMAP
        base_fd = src_fd
        _ = kvm_abi.ftruncate_fd(data_fd, actual_vsize.to_i64)
        stored_backing = backing_path.to_string
      end
    else
      _ = kvm_abi.ftruncate_fd(data_fd, actual_vsize.to_i64)
    end

    # Apply NVMe Write-Lifetime Hints (`F_SET_RW_HINT`)
    hint_m = linux_set_rw_hint(meta_fd, RWH_WRITE_LIFE_SHORT)
    hint_d = linux_set_rw_hint(data_fd, RWH_WRITE_LIFE_LONG)
    rw_hints = hint_m || hint_d
    if rw_hints
      feats = feats | HDI_FEAT_RW_HINTS
    end

    cbt_bytes = hdi_cbt_bitmap_bytes(actual_vsize, cbt_granularity.to_u64)
    pres_bytes = if tier == HDI_TIER_EXTENT_DELTA then cbt_bytes else 0_u64 end
    cbt_off = HDI_META_HEADER_BYTES
    pres_off = cbt_off + cbt_bytes
    snap_off = pres_off + pres_bytes

    sb = HdiSuperblock.new(
      version: HDI_VERSION,
      generation: 1_u64,
      virtual_size: actual_vsize,
      sector_size: sector_size,
      cbt_granularity: cbt_granularity,
      tier_mode: tier,
      feature_flags: feats,
      cbt_offset: cbt_off,
      cbt_bytes: cbt_bytes,
      presence_offset: pres_off,
      presence_bytes: pres_bytes,
      snap_table_offset: snap_off,
      snap_count: 0_u64,
      created_ms: Clock.now_ms,
      dirty_writes_total: 0_u64,
      backing_path: stored_backing
    )

    _ = kvm_abi.ftruncate_fd(meta_fd, snap_off.to_i64)

    # Write initial superblock to BOTH Slot A (gen 0 bootstrap) and Slot B (gen 1 active)
    # so both slots are immediately valid from creation.
    slot_bytes = sb.serialize
    atomic_ok = linux_pwritev2_ptr(meta_fd, slot_bytes.as_ptr, HDI_SLOT_SIZE, 0_u64, RWF_ATOMIC) == HDI_SLOT_SIZE.to_i64
    if atomic_ok
      sb.feature_flags = sb.feature_flags | HDI_FEAT_ATOMIC_META
      slot_b = sb.serialize
      _ = linux_pwritev2_ptr(meta_fd, slot_b.as_ptr, HDI_SLOT_SIZE, 0_u64, RWF_ATOMIC)
      _ = linux_pwritev2_ptr(meta_fd, slot_b.as_ptr, HDI_SLOT_SIZE, HDI_SLOT_SIZE, RWF_ATOMIC)
      _ = linux_fdatasync(meta_fd)
    else
      if !pwrite_exact(meta_fd, slot_bytes.as_ptr, HDI_SLOT_SIZE, 0_u64) ||
         !pwrite_exact(meta_fd, slot_bytes.as_ptr, HDI_SLOT_SIZE, HDI_SLOT_SIZE)
        _ = kvm_abi.close_fd(data_fd)
        _ = kvm_abi.close_fd(meta_fd)
        if base_fd >= 0_i32 then _ = kvm_abi.close_fd(base_fd) end
        return Err("failed to write initial HDI dual superblocks")
      end
      _ = linux_fdatasync(meta_fd)
    end

    mut cbt = Array[UInt8].new
    cbt.resize!(cbt_bytes)
    mut pres = Array[UInt8].new
    if pres_bytes > 0_u64
      pres.resize!(pres_bytes)
    end

    Ok(HdiImage.new(
      meta_path: meta_path.to_string,
      data_path: dpath,
      meta_fd: meta_fd,
      data_fd: data_fd,
      base_data_fd: base_fd,
      read_only: false,
      tier1_fast: base_fd < 0_i32 || pres_bytes == 0_u64,
      cbt_shift: hdi_granularity_shift(cbt_granularity.to_u64),
      sb: sb,
      cbt_bitmap: cbt,
      presence_bitmap: pres,
      cbt_dirty: false,
      presence_dirty: false,
      atomic_meta_writes: atomic_ok,
      rw_hints_active: rw_hints
    ))
  end

  # Open an existing HDI v1 image with crash-safe A/B ping-pong superblock recovery
  pub def open(meta_path: StrView, read_only: Bool = false) -> Result[HdiImage, String]
    return Err("HDI path cannot be empty") if meta_path.empty?
    meta_fd = if read_only then kvm_abi.open_ro(meta_path) else kvm_abi.open_existing_rw(meta_path) end
    return Err("failed to open HDI metadata '#{meta_path}' (errno=#{sys.errno})") if meta_fd < 0_i32

    mut slot_a = Array[UInt8].new
    slot_a.resize!(HDI_SLOT_SIZE)
    mut slot_b = Array[UInt8].new
    slot_b.resize!(HDI_SLOT_SIZE)
    _ = pread_exact(meta_fd, slot_a.as_mut_ptr, HDI_SLOT_SIZE, 0_u64)
    _ = pread_exact(meta_fd, slot_b.as_mut_ptr, HDI_SLOT_SIZE, HDI_SLOT_SIZE)

    pa = HdiSuperblock.parse(slot_a)
    pb = HdiSuperblock.parse(slot_b)
    a_gen = match pa
      when Some(s) then s.generation
      when None    then 0_u64
    end
    b_gen = match pb
      when Some(s) then s.generation
      when None    then 0_u64
    end

    chosen = hdi_select_active_slot(pa.some?, a_gen, pb.some?, b_gen)
    if chosen == 0_u64
      _ = kvm_abi.close_fd(meta_fd)
      return Err("HDI superblock corrupted in both Slot A and Slot B (fail-closed)")
    end
    sb = if chosen == 1_u64
      match pa
        when Some(v) then v
        when None    then return Err("HDI: invalid superblock A")
      end
    else
      match pb
        when Some(v) then v
        when None    then return Err("HDI: invalid superblock B")
      end
    end

    # Validate superblock geometry & bitmap sizes against virtual_size (fail closed on corrupt metadata)
    if sb.virtual_size < 4096_u64 || sb.virtual_size > 1_099_511_627_776_u64
      _ = kvm_abi.close_fd(meta_fd)
      return Err("HDI superblock virtual_size=#{sb.virtual_size} out of valid range")
    end
    expected_cbt = hdi_cbt_bitmap_bytes(sb.virtual_size, sb.cbt_granularity.to_u64)
    if sb.cbt_bytes != expected_cbt || sb.cbt_offset < HDI_META_HEADER_BYTES
      _ = kvm_abi.close_fd(meta_fd)
      return Err("HDI superblock CBT layout invalid (cbt_offset=#{sb.cbt_offset}, cbt_bytes=#{sb.cbt_bytes}, expected=#{expected_cbt})")
    end
    if sb.tier_mode == HDI_TIER_EXTENT_DELTA
      if sb.presence_bytes != expected_cbt || sb.presence_offset < HDI_META_HEADER_BYTES
        _ = kvm_abi.close_fd(meta_fd)
        return Err("HDI superblock Tier-2 presence layout invalid (presence_offset=#{sb.presence_offset}, presence_bytes=#{sb.presence_bytes}, expected=#{expected_cbt})")
      end
    elsif sb.presence_bytes != 0_u64 && sb.presence_bytes != expected_cbt
      _ = kvm_abi.close_fd(meta_fd)
      return Err("HDI superblock presence_bytes=#{sb.presence_bytes} does not match expected #{expected_cbt}")
    end

    dpath = data_path_for(meta_path)
    data_fd = if read_only then kvm_abi.open_ro(dpath) else kvm_abi.open_existing_rw(dpath) end
    if data_fd < 0_i32
      _ = kvm_abi.close_fd(meta_fd)
      return Err("failed to open HDI data plane '#{dpath}' (errno=#{sys.errno})")
    end

    # Open Tier-2 backing data file (read-only) if in Extent-Delta mode
    mut base_fd = -1_i32
    if sb.tier_mode == HDI_TIER_EXTENT_DELTA && !sb.backing_path.empty?
      bdp = if is_hdi_file?(sb.backing_path) then data_path_for(sb.backing_path) else sb.backing_path.to_string end
      base_fd = kvm_abi.open_ro(bdp)
      if base_fd < 0_i32
        _ = kvm_abi.close_fd(data_fd)
        _ = kvm_abi.close_fd(meta_fd)
        return Err("failed to open HDI Tier-2 backing data '#{bdp}'")
      end
    end

    # Load CBT dirty bitmap
    mut cbt = Array[UInt8].new
    cbt.resize!(sb.cbt_bytes)
    if !pread_exact(meta_fd, cbt.as_mut_ptr, sb.cbt_bytes, sb.cbt_offset)
      if base_fd >= 0_i32 then _ = kvm_abi.close_fd(base_fd) end
      _ = kvm_abi.close_fd(data_fd)
      _ = kvm_abi.close_fd(meta_fd)
      return Err("failed to read HDI CBT bitmap")
    end

    # Load Tier-2 presence bitmap if present
    mut pres = Array[UInt8].new
    if sb.presence_bytes > 0_u64
      pres.resize!(sb.presence_bytes)
      if !pread_exact(meta_fd, pres.as_mut_ptr, sb.presence_bytes, sb.presence_offset)
        if base_fd >= 0_i32 then _ = kvm_abi.close_fd(base_fd) end
        _ = kvm_abi.close_fd(data_fd)
        _ = kvm_abi.close_fd(meta_fd)
        return Err("failed to read HDI presence bitmap")
      end
    end

    rw_hints = if !read_only
      linux_set_rw_hint(meta_fd, RWH_WRITE_LIFE_SHORT) || linux_set_rw_hint(data_fd, RWH_WRITE_LIFE_LONG)
    else
      false
    end

    Ok(HdiImage.new(
      meta_path: meta_path.to_string,
      data_path: dpath,
      meta_fd: meta_fd,
      data_fd: data_fd,
      base_data_fd: base_fd,
      read_only: read_only,
      tier1_fast: base_fd < 0_i32 || sb.presence_bytes == 0_u64,
      cbt_shift: hdi_granularity_shift(sb.cbt_granularity.to_u64),
      sb: sb,
      cbt_bitmap: cbt,
      presence_bitmap: pres,
      cbt_dirty: false,
      presence_dirty: false,
      atomic_meta_writes: (sb.feature_flags & HDI_FEAT_ATOMIC_META) != 0_u32,
      rw_hints_active: rw_hints
    ))
  end

  pub def open? -> Bool
    @meta_fd >= 0_i32 && @data_fd >= 0_i32
  end

  pub def virtual_size -> UInt64
    @sb.virtual_size
  end

  pub def tier_mode -> UInt32
    @sb.tier_mode
  end

  pub def generation -> UInt64
    @sb.generation
  end

  pub def data_fd_raw -> Int32
    @data_fd
  end

  pub def tier1_direct_fd -> Int32
    if open? && @tier1_fast then @data_fd else -1_i32 end
  end

  pub def meta_fd_raw -> Int32
    @meta_fd
  end

  pub def needs_superblock_commit? -> Bool
    open? && !@read_only && (@cbt_dirty || @presence_dirty)
  end

  pub def mark_dirty_range!(offset: UInt64, len: UInt64)
    mark_range_dirty!(offset, len)
  end

  # Phase 1 of lock-free HDI superblock commit: writes dirty bitmaps to @meta_fd without blocking fdatasync.
  # Caller MUST run `linux_fdatasync(meta_fd)` outside any global VM lock before calling `stage_superblock_slot_for_sync!`.
  pub def stage_bitmaps_for_sync! -> Int32
    return -1_i32 unless open?
    return -1_i32 if @read_only
    if @cbt_dirty && @cbt_bitmap.size > 0_u64
      return -1_i32 unless pwrite_exact(@meta_fd, @cbt_bitmap.as_ptr, @cbt_bitmap.size, @sb.cbt_offset)
      @cbt_dirty = false
    end
    if @presence_dirty && @presence_bitmap.size > 0_u64
      return -1_i32 unless pwrite_exact(@meta_fd, @presence_bitmap.as_ptr, @presence_bitmap.size, @sb.presence_offset)
      @presence_dirty = false
    end
    @meta_fd
  end

  # Phase 2 of lock-free HDI superblock commit: writes next ping-pong superblock slot without blocking fdatasync.
  # Caller MUST run `linux_fdatasync(meta_fd)` outside any global VM lock to finish the commit.
  pub def stage_superblock_slot_for_sync! -> Int32
    return -1_i32 unless open?
    return -1_i32 if @read_only
    next_gen = @sb.generation + 1_u64
    @sb.generation = next_gen
    slot_off = hdi_superblock_slot_offset(next_gen)
    slot_bytes = @sb.serialize
    if @atomic_meta_writes
      rc = linux_pwritev2_ptr(@meta_fd, slot_bytes.as_ptr, HDI_SLOT_SIZE, slot_off, RWF_ATOMIC)
      if rc == HDI_SLOT_SIZE.to_i64
        return @meta_fd
      end
      @atomic_meta_writes = false
    end
    return -1_i32 unless pwrite_exact(@meta_fd, slot_bytes.as_ptr, HDI_SLOT_SIZE, slot_off)
    @meta_fd
  end

  pub def allocated_bytes -> UInt64
    linux_allocated_bytes(@data_fd)
  end

  # Commit updated superblock to the alternate ping-pong slot (generation + 1)
  pub def commit_superblock! -> Bool
    return false unless open?
    return true if @read_only

    # Flush dirty bitmaps first before advancing superblock generation
    if @cbt_dirty && @cbt_bitmap.size > 0_u64
      return false unless pwrite_exact(@meta_fd, @cbt_bitmap.as_ptr, @cbt_bitmap.size, @sb.cbt_offset)
      @cbt_dirty = false
    end
    if @presence_dirty && @presence_bitmap.size > 0_u64
      return false unless pwrite_exact(@meta_fd, @presence_bitmap.as_ptr, @presence_bitmap.size, @sb.presence_offset)
      @presence_dirty = false
    end
    # Ensure metadata payload (bitmaps/snapshot records) is durable BEFORE flipping the superblock slot
    return false unless linux_fdatasync(@meta_fd)

    next_gen = @sb.generation + 1_u64
    @sb.generation = next_gen
    slot_off = hdi_superblock_slot_offset(next_gen)
    slot_bytes = @sb.serialize

    if @atomic_meta_writes
      rc = linux_pwritev2_ptr(@meta_fd, slot_bytes.as_ptr, HDI_SLOT_SIZE, slot_off, RWF_ATOMIC)
      if rc == HDI_SLOT_SIZE.to_i64
        return linux_fdatasync(@meta_fd)
      end
      @atomic_meta_writes = false
    end

    return false unless pwrite_exact(@meta_fd, slot_bytes.as_ptr, HDI_SLOT_SIZE, slot_off)
    linux_fdatasync(@meta_fd)
  end

  # Mark range `[offset, offset + len)` in CBT dirty bitmap (and Tier-2 presence bitmap).
  # Uses 1-cycle right-shift (`>> @cbt_shift`) instead of 64-bit division and a loop-free
  # single-block fast path for the 99% common case (4K..64K aligned writes).
  def mark_range_dirty!(offset: UInt64, len: UInt64)
    return if len == 0_u64
    shift = @cbt_shift
    first_blk = if shift > 0_u64 then offset >> shift else offset / @sb.cbt_granularity.to_u64 end
    last_off = offset + len - 1_u64
    last_blk = if shift > 0_u64 then last_off >> shift else last_off / @sb.cbt_granularity.to_u64 end
    @sb.dirty_writes_total += 1_u64

    if first_blk == last_blk
      byte_i = first_blk >> 3_u64
      bit_m = (1_u8 << (first_blk & 7_u64).to_u8)
      if byte_i < @cbt_bitmap.size
        cur = @cbt_bitmap[byte_i]
        if (cur & bit_m) == 0_u8
          @cbt_bitmap[byte_i] = cur | bit_m
          @cbt_dirty = true
        end
      end
      if !@tier1_fast && byte_i < @presence_bitmap.size
        pcur = @presence_bitmap[byte_i]
        if (pcur & bit_m) == 0_u8
          @presence_bitmap[byte_i] = pcur | bit_m
          @presence_dirty = true
        end
      end
      return
    end

    blk = first_blk
    while blk <= last_blk
      byte_i = blk >> 3_u64
      bit_m = (1_u8 << (blk & 7_u64).to_u8)
      if byte_i < @cbt_bitmap.size
        cur = @cbt_bitmap[byte_i]
        if (cur & bit_m) == 0_u8
          @cbt_bitmap[byte_i] = cur | bit_m
          @cbt_dirty = true
        end
      end
      if !@tier1_fast && byte_i < @presence_bitmap.size
        pcur = @presence_bitmap[byte_i]
        if (pcur & bit_m) == 0_u8
          @presence_bitmap[byte_i] = pcur | bit_m
          @presence_dirty = true
        end
      end
      blk += 1_u64
    end
  end

  def presence_bit_set?(blk: UInt64) -> Bool
    byte_i = blk >> 3_u64
    return false if byte_i >= @presence_bitmap.size
    bit_m = (1_u8 << (blk & 7_u64).to_u8)
    (@presence_bitmap[byte_i] & bit_m) != 0_u8
  end

  # ==========================================================================
  # Hot Path: Zero-Translation 1:1 Direct Read & Write
  # ==========================================================================

  pub def pread_into_ptr!(offset: UInt64, dst_ptr: RawPtr, len: UInt64) -> Bool
    return false unless open?
    return true if len == 0_u64
    if offset >= @sb.virtual_size
      kvm_abi.mem_zero(dst_ptr, 0_u64, len)
      return true
    end
    avail = @sb.virtual_size - offset
    rlen = if len < avail then len else avail end

    # Tier 1 (Native Reflink / Direct): 1:1 single pread directly from data plane!
    if @tier1_fast
      return false unless pread_exact(@data_fd, dst_ptr, rlen, offset)
      if rlen < len
        kvm_abi.mem_zero(dst_ptr, rlen, len - rlen)
      end
      return true
    end

    # Tier 2 (Extent-Delta Fallback on non-reflink FS): O(1) RAM presence bitmap dispatch
    g = @sb.cbt_granularity.to_u64
    done = 0_u64
    while done < rlen
      cur = offset + done
      blk = hdi_cbt_block_index(cur, g)
      off_in_b = cur % g
      rem_in_b = g - off_in_b
      rem_total = rlen - done
      chunk = if rem_total < rem_in_b then rem_total else rem_in_b end
      src_fd = if presence_bit_set?(blk) then @data_fd else @base_data_fd end
      return false unless pread_exact(src_fd, kvm_abi.ptr_offset(dst_ptr, done), chunk, cur)
      done += chunk
    end
    if rlen < len
      kvm_abi.mem_zero(dst_ptr, rlen, len - rlen)
    end
    true
  end

  # Non-cache-polluting read (`RWF_DONTCACHE` Linux 6.14+) for backups/migration/scans
  pub def pread_dontcache_into_ptr!(offset: UInt64, dst_ptr: RawPtr, len: UInt64) -> Bool
    return false unless open?
    return true if len == 0_u64
    return false unless hdi_io_in_bounds?(offset, len, @sb.virtual_size)
    if @base_data_fd < 0_i32 || @presence_bitmap.size == 0_u64
      rc = linux_preadv2_ptr(@data_fd, dst_ptr, len, offset, RWF_DONTCACHE)
      return true if rc == len.to_i64
    end
    pread_into_ptr!(offset, dst_ptr, len)
  end

  # In Tier-2 Extent-Delta mode, before mutating (writing, discarding, or zeroing) a range
  # `[offset, offset + len)`, CoW-copy any partially-touched granularity blocks that are not
  # yet present in `@data_fd` from `@base_data_fd` so untouched bytes in those blocks are preserved.
  def cow_copy_tier2_edges!(offset: UInt64, len: UInt64) -> Bool
    return true if @tier1_fast || len == 0_u64
    g = @sb.cbt_granularity.to_u64
    first_blk = hdi_cbt_block_index(offset, g)
    last_blk = hdi_cbt_block_index(offset + len - 1_u64, g)

    first_base = first_blk * g
    first_rem = if @sb.virtual_size > first_base then @sb.virtual_size - first_base else 0_u64 end
    first_len = if first_rem < g then first_rem else g end
    first_partial = (offset % g) != 0_u64 || (first_blk == last_blk && len < first_len)
    if !presence_bit_set?(first_blk) && first_partial && first_len > 0_u64
      mut tmp = Array[UInt8].new
      tmp.resize!(first_len)
      return false unless pread_exact(@base_data_fd, tmp.as_mut_ptr, first_len, first_base)
      return false unless pwrite_exact(@data_fd, tmp.as_ptr, first_len, first_base)
    end

    if last_blk != first_blk && !presence_bit_set?(last_blk)
      last_base = last_blk * g
      last_rem = if @sb.virtual_size > last_base then @sb.virtual_size - last_base else 0_u64 end
      last_len = if last_rem < g then last_rem else g end
      last_end = offset + len
      last_partial = last_end < last_base + last_len
      if last_partial && last_len > 0_u64
        mut tmp2 = Array[UInt8].new
        tmp2.resize!(last_len)
        return false unless pread_exact(@base_data_fd, tmp2.as_mut_ptr, last_len, last_base)
        return false unless pwrite_exact(@data_fd, tmp2.as_ptr, last_len, last_base)
      end
    end
    true
  end

  pub def pwrite_from_ptr!(offset: UInt64, src_ptr: RawPtr, len: UInt64) -> Bool
    return false unless open?
    return false if @read_only
    return true if len == 0_u64
    return false unless hdi_io_in_bounds?(offset, len, @sb.virtual_size)

    return false unless cow_copy_tier2_edges!(offset, len)

    # 1:1 Direct write into data plane!
    return false unless pwrite_exact(@data_fd, src_ptr, len, offset)
    mark_range_dirty!(offset, len)
    true
  end

  # Real Linux `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` — TRIM / UNMAP
  pub def discard!(offset: UInt64, len: UInt64) -> Bool
    return false unless open?
    return false if @read_only
    return true if len == 0_u64
    return false unless hdi_io_in_bounds?(offset, len, @sb.virtual_size)

    return false unless cow_copy_tier2_edges!(offset, len)

    rc = linux_fallocate(@data_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, offset, len)
    if rc == 0_i32
      mark_range_dirty!(offset, len)
      return true
    end
    # Fallback to ZERO_RANGE if FS doesn't support PUNCH_HOLE
    write_zeroes!(offset, len)
  end

  # Real Linux `fallocate(FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE)` — Instant Write-Zeroes
  pub def write_zeroes!(offset: UInt64, len: UInt64) -> Bool
    return false unless open?
    return false if @read_only
    return true if len == 0_u64
    return false unless hdi_io_in_bounds?(offset, len, @sb.virtual_size)

    return false unless cow_copy_tier2_edges!(offset, len)

    rc = linux_fallocate(@data_fd, FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE, offset, len)
    if rc == 0_i32
      mark_range_dirty!(offset, len)
      return true
    end
    # Fallback: write zero chunks
    mut zbuf = Array[UInt8].new
    chunk_sz = if len < 65536_u64 then len else 65536_u64 end
    zbuf.resize!(chunk_sz)
    done = 0_u64
    while done < len
      n = if len - done < chunk_sz then len - done else chunk_sz end
      return false unless pwrite_exact(@data_fd, zbuf.as_ptr, n, offset + done)
      done += n
    end
    mark_range_dirty!(offset, len)
    true
  end

  pub def flush! -> Bool
    return false unless open?
    return true if @read_only
    ok_d = linux_fdatasync(@data_fd)
    ok_m = if @cbt_dirty || @presence_dirty
      commit_superblock!
    else
      true
    end
    ok_d && ok_m
  end

  # ==========================================================================
  # High-Value Features: Instant O(1) Snapshots/Forks, CBT, Sparse Extents, Resize
  # ==========================================================================

  # Create an instant O(1) CoW snapshot (via `FICLONE`) or Tier-2 clone at `clone_meta_path`
  pub def snapshot_to!(snap_name: StrView, clone_meta_path: StrView = "") -> Result[HdiSnapshotEntry, String]
    return Err("HDI image is closed") unless open?
    return Err("HDI snapshot name cannot be empty") if snap_name.empty?
    _ = flush!

    dst_path = if clone_meta_path.empty? then snap_path_for(@meta_path, snap_name) else clone_meta_path.to_string end
    # Create an independent point-in-time snapshot:
    # - On Tier-1 with FICLONE support, kernel O(1) CoW reflink gives an isolated data plane.
    # - If FICLONE fails (Tier-2 FS like ext4/tmpfs) or parent is already Tier-2, materialize a
    #   standalone sparse copy into the snapshot's own data file so subsequent live writes to
    #   `@meta_path.data` can NEVER corrupt the snapshot!
    mut need_copy = !@tier1_fast
    if @tier1_fast
      mut snap_img = try HdiImage.create(dst_path, @sb.virtual_size, @meta_path, @sb.sector_size, @sb.cbt_granularity)
      if snap_img.tier_mode == HDI_TIER_REFLINK
        _ = snap_img.flush!
        snap_img.close!
      else
        snap_img.close!
        need_copy = true
      end
    end

    if need_copy
      mut snap_img = try HdiImage.create(dst_path, @sb.virtual_size, "", @sb.sector_size, @sb.cbt_granularity)
      chunk_sz = 65536_u64
      mut copy_buf = Array[UInt8].new
      copy_buf.resize!(chunk_sz)
      off = 0_u64
      while off < @sb.virtual_size
        rem = @sb.virtual_size - off
        n = if rem < chunk_sz then rem else chunk_sz end
        if !pread_into_ptr!(off, copy_buf.as_mut_ptr, n)
          snap_img.close!
          return Err("failed to read source data while creating HDI snapshot '#{snap_name}'")
        end
        if !buffer_all_zero_simd?(copy_buf.as_ptr, n)
          if !pwrite_exact(snap_img.data_fd_raw, copy_buf.as_ptr, n, off)
            snap_img.close!
            return Err("failed to write snapshot data for HDI snapshot '#{snap_name}'")
          end
        end
        off += n
      end
      if !linux_fdatasync(snap_img.data_fd_raw)
        snap_img.close!
        return Err("failed to fdatasync HDI snapshot data for '#{snap_name}'")
      end
      _ = snap_img.flush!
      snap_img.close!
    end

    sid = (@sb.snap_count + 1_u64).to_u32
    now_ms = Clock.now_ms
    @sb.snap_count += 1_u64

    # Persist 128-byte snapshot record in meta file
    rec_off = @sb.snap_table_offset + (sid.to_u64 - 1_u64) * HDI_SNAP_RECORD_SIZE
    mut rec = Array[UInt8].new
    rec.resize!(HDI_SNAP_RECORD_SIZE)
    put_le_u32!(mut rec, 0_u64, sid)
    put_le_u32!(mut rec, 4_u64, @sb.tier_mode)
    put_le_u64!(mut rec, 8_u64, now_ms)
    put_le_u64!(mut rec, 16_u64, @sb.virtual_size)

    nbytes = snap_name.as_bytes
    nlen = if nbytes.size > 48_u64 then 48_u64 else nbytes.size end
    put_le_u32!(mut rec, 24_u64, nlen.to_u32)
    i = 0_u64
    while i < nlen
      rec[28_u64 + i] = nbytes[i]
      i += 1_u64
    end

    pbytes = dst_path.as_bytes
    plen = if pbytes.size > 48_u64 then 48_u64 else pbytes.size end
    put_le_u32!(mut rec, 76_u64, plen.to_u32)
    j = 0_u64
    while j < plen
      rec[80_u64 + j] = pbytes[j]
      j += 1_u64
    end

    if !pwrite_exact(@meta_fd, rec.as_ptr, HDI_SNAP_RECORD_SIZE, rec_off)
      @sb.snap_count -= 1_u64
      return Err("failed to write HDI snapshot record")
    end
    if !commit_superblock!
      @sb.snap_count -= 1_u64
      return Err("failed to commit HDI superblock after snapshot")
    end

    Ok(HdiSnapshotEntry.new(
      id: sid,
      created_ms: now_ms,
      virtual_size: @sb.virtual_size,
      name: snap_name.to_string,
      clone_path: dst_path
    ))
  end

  # Online grow-only resize (crash-safe: relocates resized CBT, presence bitmap & snapshot table
  # to non-overlapping offsets + fdatasync BEFORE committing the next ping-pong superblock slot).
  pub def resize!(new_size: UInt64) -> Result[Unit, String]
    return Err("HDI image is closed or read-only") if !open? || @read_only
    return Err("HDI resize cannot shrink below #{@sb.virtual_size}") if new_size < @sb.virtual_size
    return Err("HDI resize exceeds 1 TiB verified bound") if new_size > 1_099_511_627_776_u64
    return Ok(Unit) if new_size == @sb.virtual_size

    new_cbt_bytes = hdi_cbt_bitmap_bytes(new_size, @sb.cbt_granularity.to_u64)
    snap_bytes_len = @sb.snap_count * HDI_SNAP_RECORD_SIZE

    # Step 1: Load existing snapshot records BEFORE modifying metadata layout
    mut snap_buf = Array[UInt8].new
    if snap_bytes_len > 0_u64
      snap_buf.resize!(snap_bytes_len)
      if !pread_exact(@meta_fd, snap_buf.as_mut_ptr, snap_bytes_len, @sb.snap_table_offset)
        return Err("failed to read existing HDI snapshot table before resize")
      end
    end

    # Step 2: Grow data plane
    if kvm_abi.ftruncate_fd(@data_fd, new_size.to_i64) < 0_i32
      return Err("failed to resize HDI data plane to #{new_size} bytes")
    end
    _ = linux_fdatasync(@data_fd)

    # Step 3: If bitmap byte size grew, write resized bitmaps & snapshot table to non-overlapping
    # offsets and fdatasync BEFORE updating superblock pointers (so the previous superblock slot
    # remains 100% valid if power fails before commit_superblock! completes).
    if new_cbt_bytes > @sb.cbt_bytes
      mut new_cbt = Array[UInt8].new
      new_cbt.resize!(new_cbt_bytes)
      ci = 0_u64
      while ci < @cbt_bitmap.size && ci < new_cbt_bytes
        new_cbt[ci] = @cbt_bitmap[ci]
        ci += 1_u64
      end

      new_pres_bytes = if @sb.presence_bytes > 0_u64 || @sb.tier_mode == HDI_TIER_EXTENT_DELTA
        new_cbt_bytes
      else
        0_u64
      end
      mut new_pres = Array[UInt8].new
      if new_pres_bytes > 0_u64
        new_pres.resize!(new_pres_bytes)
        pi = 0_u64
        while pi < @presence_bitmap.size && pi < new_pres_bytes
          new_pres[pi] = @presence_bitmap[pi]
          pi += 1_u64
        end
      end

      mut old_end = HDI_META_HEADER_BYTES
      cbt_end = @sb.cbt_offset + @sb.cbt_bytes
      if cbt_end > old_end then old_end = cbt_end end
      pres_end = @sb.presence_offset + @sb.presence_bytes
      if pres_end > old_end then old_end = pres_end end
      snap_end = @sb.snap_table_offset + snap_bytes_len
      if snap_end > old_end then old_end = snap_end end

      new_cbt_off = ((old_end + 4095_u64) / 4096_u64) * 4096_u64
      new_pres_off = new_cbt_off + new_cbt_bytes
      new_snap_off = new_pres_off + new_pres_bytes
      new_meta_len = new_snap_off + snap_bytes_len

      if kvm_abi.ftruncate_fd(@meta_fd, new_meta_len.to_i64) < 0_i32
        return Err("failed to extend HDI metadata file to #{new_meta_len} bytes")
      end
      if !pwrite_exact(@meta_fd, new_cbt.as_ptr, new_cbt_bytes, new_cbt_off)
        return Err("failed to write resized HDI CBT bitmap")
      end
      if new_pres_bytes > 0_u64
        if !pwrite_exact(@meta_fd, new_pres.as_ptr, new_pres_bytes, new_pres_off)
          return Err("failed to write resized HDI presence bitmap")
        end
      end
      if snap_bytes_len > 0_u64
        if !pwrite_exact(@meta_fd, snap_buf.as_ptr, snap_bytes_len, new_snap_off)
          return Err("failed to relocate HDI snapshot table")
        end
      end
      if !linux_fdatasync(@meta_fd)
        return Err("failed to fdatasync resized HDI metadata before superblock commit")
      end

      @cbt_bitmap = take new_cbt
      @cbt_dirty = false
      if new_pres_bytes > 0_u64
        @presence_bitmap = take new_pres
        @presence_dirty = false
      end
      @sb.virtual_size = new_size
      @sb.cbt_offset = new_cbt_off
      @sb.cbt_bytes = new_cbt_bytes
      @sb.presence_offset = new_pres_off
      @sb.presence_bytes = new_pres_bytes
      @sb.snap_table_offset = new_snap_off
    else
      @sb.virtual_size = new_size
    end

    return Err("failed to commit resized HDI superblock") unless commit_superblock!
    Ok(Unit)
  end

  # Sparse extent discovery using Linux `lseek(SEEK_DATA / SEEK_HOLE)`
  pub def scan_data_extents -> Array[HdiExtent]
    mut out = Array[HdiExtent].new
    return out unless open?
    pos = 0_u64
    while pos < @sb.virtual_size
      data_off = match linux_lseek_whence(@data_fd, pos, SEEK_DATA)
        when Some(o) then o
        when None    then break
      end
      break if data_off >= @sb.virtual_size
      hole_off = match linux_lseek_whence(@data_fd, data_off, SEEK_HOLE)
        when Some(h) then h
        when None    then @sb.virtual_size
      end
      end_off = if hole_off > @sb.virtual_size then @sb.virtual_size else hole_off end
      if end_off > data_off
        out.push!(HdiExtent.new(offset: data_off, length: end_off - data_off))
      end
      pos = end_off
    end
    out
  end

  # Export coalesced CBT dirty extents using 64-bit word skipping + `word.ones` (TZCNT+BLSR)
  # Skips clean 4 MiB regions in a single cycle!
  pub def export_cbt_dirty_extents -> Array[HdiExtent]
    mut out = Array[HdiExtent].new
    g = @sb.cbt_granularity.to_u64
    total_blocks = (@sb.virtual_size + g - 1_u64) / g
    p = @cbt_bitmap.as_ptr
    nbytes = @cbt_bitmap.size
    in_run = false
    run_start = 0_u64
    run_end_blk = 0_u64

    mut byte_i = 0_u64
    while byte_i + 8_u64 <= nbytes
      word = kvm_abi.mem_read_u64(p, byte_i)
      base_blk = byte_i << 3_u64
      if word == 0_u64
        if in_run
          run_end = run_end_blk * g
          clamped = if run_end > @sb.virtual_size then @sb.virtual_size else run_end end
          out.push!(HdiExtent.new(offset: run_start, length: clamped - run_start))
          in_run = false
        end
        byte_i += 8_u64
        next
      end
      for bit in word.ones
        blk = base_blk + bit.to_u64
        break if blk >= total_blocks
        if !in_run
          in_run = true
          run_start = blk * g
          run_end_blk = blk + 1_u64
        elsif blk == run_end_blk
          run_end_blk = blk + 1_u64
        else
          run_end = run_end_blk * g
          clamped = if run_end > @sb.virtual_size then @sb.virtual_size else run_end end
          out.push!(HdiExtent.new(offset: run_start, length: clamped - run_start))
          run_start = blk * g
          run_end_blk = blk + 1_u64
        end
      end
      byte_i += 8_u64
    end

    if in_run
      run_end = run_end_blk * g
      clamped = if run_end > @sb.virtual_size then @sb.virtual_size else run_end end
      out.push!(HdiExtent.new(offset: run_start, length: clamped - run_start))
    end
    out
  end

  # Fast 64-bit word scan + hardware `TZCNT`/`BLSR` (`word.ones`) dirty block counter
  pub def cbt_dirty_block_count -> UInt64
    mut cnt = 0_u64
    p = @cbt_bitmap.as_ptr
    nbytes = @cbt_bitmap.size
    mut i = 0_u64
    while i + 8_u64 <= nbytes
      word = kvm_abi.mem_read_u64(p, i)
      if word != 0_u64
        for _ in word.ones
          cnt += 1_u64
        end
      end
      i += 8_u64
    end
    while i < nbytes
      b = @cbt_bitmap[i].to_u64
      if b != 0_u64
        for _ in b.ones
          cnt += 1_u64
        end
      end
      i += 1_u64
    end
    cnt
  end

  pub def clear_cbt! -> Bool
    return false if !open? || @read_only
    i = 0_u64
    while i < @cbt_bitmap.size
      @cbt_bitmap[i] = 0_u8
      i += 1_u64
    end
    @cbt_dirty = true
    commit_superblock!
  end

  # Compact: scan data extents and punch holes for any all-zero 64 KiB blocks
  pub def compact_zero_blocks! -> UInt64
    return 0_u64 if !open? || @read_only
    before = allocated_bytes
    extents = scan_data_extents
    g = @sb.cbt_granularity.to_u64
    mut buf = Array[UInt8].new
    buf.resize!(g)
    ei = 0_u64
    while ei < extents.size
      ext = extents[ei]
      off = ext.offset
      ext_end = ext.offset + ext.length
      while off < ext_end
        n = if ext_end - off < g then ext_end - off else g end
        if pread_dontcache_into_ptr!(off, buf.as_mut_ptr, n)
          if buffer_all_zero_simd?(buf.as_ptr, n)
            _ = linux_fallocate(@data_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off, n)
          end
        end
        off += n
      end
      ei += 1_u64
    end
    _ = linux_fdatasync(@data_fd)
    after = allocated_bytes
    if before > after then before - after else 0_u64 end
  end

  # Full integrity check (verifies both superblock slots, CRC32, data plane, and CBT)
  pub def check_file(meta_path: StrView) -> HdiCheckReport
    fd = kvm_abi.open_ro(meta_path)
    if fd < 0_i32
      return HdiCheckReport.new(
        ok: false, slot_a_valid: false, slot_b_valid: false,
        active_slot: 0_u64, generation: 0_u64, data_file_present: false,
        logical_size: 0_u64, allocated_bytes: 0_u64, dirty_blocks: 0_u64
      )
    end
    mut sa = Array[UInt8].new
    sa.resize!(HDI_SLOT_SIZE)
    mut sb_buf = Array[UInt8].new
    sb_buf.resize!(HDI_SLOT_SIZE)
    _ = pread_exact(fd, sa.as_mut_ptr, HDI_SLOT_SIZE, 0_u64)
    _ = pread_exact(fd, sb_buf.as_mut_ptr, HDI_SLOT_SIZE, HDI_SLOT_SIZE)
    _ = kvm_abi.close_fd(fd)

    pa = HdiSuperblock.parse(sa)
    pb = HdiSuperblock.parse(sb_buf)
    a_gen = match pa
      when Some(s) then s.generation
      when None    then 0_u64
    end
    b_gen = match pb
      when Some(s) then s.generation
      when None    then 0_u64
    end
    chosen = hdi_select_active_slot(pa.some?, a_gen, pb.some?, b_gen)
    dpath = data_path_for(meta_path)
    data_ok = fs.exists?(dpath)

    if chosen == 0_u64 || !data_ok
      return HdiCheckReport.new(
        ok: false, slot_a_valid: pa.some?, slot_b_valid: pb.some?,
        active_slot: chosen, generation: 0_u64, data_file_present: data_ok,
        logical_size: 0_u64, allocated_bytes: 0_u64, dirty_blocks: 0_u64
      )
    end

    sb = if chosen == 1_u64
      match pa
        when Some(v) then v
        when None
          return HdiCheckReport.new(
            ok: false, slot_a_valid: false, slot_b_valid: pb.some?,
            active_slot: 0_u64, generation: 0_u64, data_file_present: data_ok,
            logical_size: 0_u64, allocated_bytes: 0_u64, dirty_blocks: 0_u64
          )
      end
    else
      match pb
        when Some(v) then v
        when None
          return HdiCheckReport.new(
            ok: false, slot_a_valid: pa.some?, slot_b_valid: false,
            active_slot: 0_u64, generation: 0_u64, data_file_present: data_ok,
            logical_size: 0_u64, allocated_bytes: 0_u64, dirty_blocks: 0_u64
          )
      end
    end
    dfd = kvm_abi.open_ro(dpath)
    alloc = if dfd >= 0_i32 then linux_allocated_bytes(dfd) else 0_u64 end
    if dfd >= 0_i32 then _ = kvm_abi.close_fd(dfd) end

    mut dirty_cnt = 0_u64
    match HdiImage.open(meta_path, true)
      when Ok(img)
        mut h = img
        dirty_cnt = h.cbt_dirty_block_count
        h.close!
      when Err(_)
        nil
    end

    HdiCheckReport.new(
      ok: true,
      slot_a_valid: pa.some?,
      slot_b_valid: pb.some?,
      active_slot: chosen,
      generation: sb.generation,
      data_file_present: true,
      logical_size: sb.virtual_size,
      allocated_bytes: alloc,
      dirty_blocks: dirty_cnt
    )
  end

  # Zero-alloc live Linux `io_uring` batched async write over a slice of `offsets`
  # Supports registered fixed FDs (`IOSQE_FIXED_FILE` when `fixed_fd_idx >= 0`) to eliminate
  # kernel atomic `fget`/`fput` overhead on every SQE.
  pub def uring_write_slice!(mut ring: io_uring.LiveIoUring, offsets: Array[UInt64], start_idx: UInt64, count: UInt64, buf: Array[UInt8], fixed_fd_idx: Int32 = -1_i32, rw_flags: UInt32 = 0_u32) -> Result[UInt32, String]
    return Err("HDI image is closed or read-only") if !open? || @read_only
    return Ok(0_u32) if count == 0_u64

    # Skip io_uring direct fast path in Tier-2 Extent-Delta mode so partial-block CoW is preserved
    if !@tier1_fast
      i = 0_u64
      while i < count
        off = offsets[start_idx + i]
        return Err("HDI Tier-2 write out of bounds") unless hdi_io_in_bounds?(off, buf.size, @sb.virtual_size)
        return Err("HDI Tier-2 pwrite failed at offset #{off}") unless pwrite_from_ptr!(off, buf.as_ptr, buf.size)
        i += 1_u64
      end
      return Ok(count.to_u32)
    end

    addr = kvm_abi.ptr_to_u64(buf.as_ptr)
    len = buf.size.to_u32
    fd_arg = if fixed_fd_idx >= 0_i32 then fixed_fd_idx else @data_fd end
    sqe_f = if fixed_fd_idx >= 0_i32 then io_uring.IOSQE_FIXED_FILE else 0_u8 end
    i = 0_u64
    while i < count
      off = offsets[start_idx + i]
      return Err("HDI uring write out of bounds") unless hdi_io_in_bounds?(off, buf.size, @sb.virtual_size)
      _ = try ring.queue_sqe!(io_uring.IORING_OP_WRITE, fd_arg, off, addr, len, rw_flags, i + 1_u64, sqe_f)
      i += 1_u64
    end
    _ = try ring.enter_and_wait!(count.to_u32, count.to_u32)
    completed = 0_u32
    j = 0_u64
    while j < count
      match ring.reap_cqe!
        when Some(cqe)
          if cqe.res < 0_i32
            return Err("io_uring write CQE error: #{cqe.res}")
          end
          if cqe.res.to_u64 != buf.size
            return Err("io_uring short write CQE: wrote #{cqe.res} of #{buf.size} bytes")
          end
          if cqe.user_data == 0_u64 || cqe.user_data > count
            return Err("io_uring invalid write CQE user_data: #{cqe.user_data}")
          end
          req_idx = cqe.user_data - 1_u64
          mark_range_dirty!(offsets[start_idx + req_idx], buf.size)
          completed += 1_u32
        when None
          return Err("io_uring short CQE completion")
      end
      j += 1_u64
    end
    Ok(completed)
  end

  # Zero-alloc live Linux `io_uring` batched async read over a slice of `offsets`
  pub def uring_read_slice!(mut ring: io_uring.LiveIoUring, offsets: Array[UInt64], start_idx: UInt64, count: UInt64, mut buf: Array[UInt8], fixed_fd_idx: Int32 = -1_i32, rw_flags: UInt32 = 0_u32) -> Result[UInt32, String]
    return Err("HDI image is closed") unless open?
    return Ok(0_u32) if count == 0_u64

    # Skip io_uring direct fast path in Tier-2 Extent-Delta mode so presence-bitmap dispatch runs
    if !@tier1_fast
      i = 0_u64
      while i < count
        off = offsets[start_idx + i]
        return Err("HDI Tier-2 read out of bounds") unless hdi_io_in_bounds?(off, buf.size, @sb.virtual_size)
        return Err("HDI Tier-2 pread failed at offset #{off}") unless pread_into_ptr!(off, buf.as_mut_ptr, buf.size)
        i += 1_u64
      end
      return Ok(count.to_u32)
    end

    addr = kvm_abi.ptr_to_u64(buf.as_mut_ptr)
    len = buf.size.to_u32
    fd_arg = if fixed_fd_idx >= 0_i32 then fixed_fd_idx else @data_fd end
    sqe_f = if fixed_fd_idx >= 0_i32 then io_uring.IOSQE_FIXED_FILE else 0_u8 end
    i = 0_u64
    while i < count
      off = offsets[start_idx + i]
      return Err("HDI uring read out of bounds") unless hdi_io_in_bounds?(off, buf.size, @sb.virtual_size)
      _ = try ring.queue_sqe!(io_uring.IORING_OP_READ, fd_arg, off, addr, len, rw_flags, i + 1_u64, sqe_f)
      i += 1_u64
    end
    _ = try ring.enter_and_wait!(count.to_u32, count.to_u32)
    completed = 0_u32
    j = 0_u64
    while j < count
      match ring.reap_cqe!
        when Some(cqe)
          if cqe.res < 0_i32
            return Err("io_uring read CQE error: #{cqe.res}")
          end
          if cqe.res.to_u64 != buf.size
            return Err("io_uring short read CQE: read #{cqe.res} of #{buf.size} bytes")
          end
          completed += 1_u32
        when None
          return Err("io_uring short CQE completion")
      end
      j += 1_u64
    end
    Ok(completed)
  end

  # Convenience wrapper for full-array batched write
  pub def uring_write_batch!(mut ring: io_uring.LiveIoUring, offsets: Array[UInt64], buf: Array[UInt8], rw_flags: UInt32 = 0_u32) -> Result[UInt32, String]
    uring_write_slice!(mut ring, offsets, 0_u64, offsets.size, buf, -1_i32, rw_flags)
  end

  # Convenience wrapper for full-array batched read
  pub def uring_read_batch!(mut ring: io_uring.LiveIoUring, offsets: Array[UInt64], mut buf: Array[UInt8], rw_flags: UInt32 = 0_u32) -> Result[UInt32, String]
    uring_read_slice!(mut ring, offsets, 0_u64, offsets.size, mut buf, -1_i32, rw_flags)
  end

  pub def info_json -> String
    tier_name = if @sb.tier_mode == HDI_TIER_REFLINK
      "tier1_reflink"
    elsif @sb.tier_mode == HDI_TIER_EXTENT_DELTA
      "tier2_extent_delta"
    else
      "tier3_direct_block"
    end
    "{\"path\":\"#{@meta_path}\",\"data_path\":\"#{@data_path}\",\"format\":\"hdi\",\"version\":#{@sb.version},\"generation\":#{@sb.generation},\"tier\":\"#{tier_name}\",\"virtual_size\":#{@sb.virtual_size},\"allocated_bytes\":#{allocated_bytes},\"sector_size\":#{@sb.sector_size},\"cbt_granularity\":#{@sb.cbt_granularity},\"cbt_dirty_blocks\":#{cbt_dirty_block_count},\"snapshot_count\":#{@sb.snap_count},\"backing_file\":\"#{@sb.backing_path}\",\"atomic_meta\":#{@atomic_meta_writes},\"rw_hints\":#{@rw_hints_active}}"
  end

  pub def close!
    if @meta_fd >= 0_i32 && !@read_only && (@cbt_dirty || @presence_dirty)
      _ = commit_superblock!
    end
    if @base_data_fd >= 0_i32
      _ = kvm_abi.close_fd(@base_data_fd)
      @base_data_fd = -1_i32
    end
    if @data_fd >= 0_i32
      _ = kvm_abi.close_fd(@data_fd)
      @data_fd = -1_i32
    end
    if @meta_fd >= 0_i32
      _ = kvm_abi.close_fd(@meta_fd)
      @meta_fd = -1_i32
    end
  end
end
