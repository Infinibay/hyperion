# Hyperion — CFI Parallel Flash (PFlash01) Device for UEFI NVRAM & Secure Boot
#
# 100% pure Demantoid. Implements Intel/Sharp Extended CFI PFlash01 MMIO emulation
# for persistent RW `OVMF_VARS.fd` NVRAM (UEFI BootOrder, Secure Boot PK/KEK/db/dbx):
# - 0xFF Read Array
# - 0x90 Read Identifier (Intel 0x89 / 0x18)
# - 0x98 CFI Query Table ("QRY" / "PRI" geometry)
# - 0x70 Read Status Register (0x80 Ready)
# - 0x50 Clear Status Register
# - 0x40 / 0x10 Single Byte/Word Program (flushes to disk)
# - 0xE8 / 0xD0 Buffered Write Program (flushes to disk)
# - 0x20 / 0xD0 Block Erase (fills sector with 0xFF and flushes to disk)
# - 0x60 Block Lock/Unlock handshake

module HyperionPflash

import kvm_abi
import std.io.fs

# ============================================================================
# CFI PFlash01 Command & Geometry Constants
# ============================================================================

pub const PFLASH_DEFAULT_SECTOR_SIZE: UInt64 = 4096_u64
pub const PFLASH_MAX_BUF_WRITE_BYTES: UInt64 = 256_u64

pub const PFLASH_CMD_READ_ARRAY: UInt8 = 0xFF_u8
pub const PFLASH_CMD_READ_ID: UInt8 = 0x90_u8
pub const PFLASH_CMD_CFI_QUERY: UInt8 = 0x98_u8
pub const PFLASH_CMD_READ_STATUS: UInt8 = 0x70_u8
pub const PFLASH_CMD_CLEAR_STATUS: UInt8 = 0x50_u8
pub const PFLASH_CMD_SINGLE_WRITE: UInt8 = 0x40_u8
pub const PFLASH_CMD_SINGLE_WRITE_ALT: UInt8 = 0x10_u8
pub const PFLASH_CMD_BUF_WRITE: UInt8 = 0xE8_u8
pub const PFLASH_CMD_BLOCK_ERASE: UInt8 = 0x20_u8
pub const PFLASH_CMD_CONFIRM: UInt8 = 0xD0_u8
pub const PFLASH_CMD_LOCK_SETUP: UInt8 = 0x60_u8

pub const PFLASH_STATUS_CLEARED: UInt8 = 0x00_u8
pub const PFLASH_STATUS_READY: UInt8 = 0x80_u8
pub const PFLASH_STATUS_ERASE_ERR: UInt8 = 0x20_u8
pub const PFLASH_STATUS_PROG_ERR: UInt8 = 0x10_u8
pub const PFLASH_STATUS_PROTECT_ERR: UInt8 = 0x02_u8

pub const PFLASH_MFR_INTEL: UInt8 = 0x89_u8
pub const PFLASH_DEV_ID: UInt8 = 0x18_u8

# State machine constants
pub const PFLASH_MODE_READ_ARRAY: UInt8 = 0_u8
pub const PFLASH_MODE_READ_ID: UInt8 = 1_u8
pub const PFLASH_MODE_CFI_QUERY: UInt8 = 2_u8
pub const PFLASH_MODE_READ_STATUS: UInt8 = 3_u8
pub const PFLASH_MODE_SINGLE_WRITE: UInt8 = 4_u8
pub const PFLASH_MODE_BLOCK_ERASE_CONFIRM: UInt8 = 5_u8
pub const PFLASH_MODE_BUF_WRITE_COUNT: UInt8 = 6_u8
pub const PFLASH_MODE_BUF_WRITE_DATA: UInt8 = 7_u8
pub const PFLASH_MODE_BUF_WRITE_CONFIRM: UInt8 = 8_u8
pub const PFLASH_MODE_LOCK_CONFIRM: UInt8 = 9_u8

# ============================================================================
# Formally Verified Flash Geometry & Bounds Kernels
# ============================================================================

pub verified total def pflash_range_valid?(offset: UInt64, len: UInt64, total_size: UInt64) -> res: Bool
  ensures res == (len > 0 && offset <= total_size && len <= total_size - offset)

  len > 0 && offset <= total_size && len <= total_size - offset
end

pub verified total def pflash_sector_base_4k(offset: UInt64) -> res: UInt64
  ensures res <= offset
  ensures (res % 4096) == 0
  ensures offset - res < 4096

  (offset / 4096) * 4096
end

pub def pflash_sector_base(offset: UInt64, sector_size: UInt64) -> UInt64
  return pflash_sector_base_4k(offset) if sector_size == 0_u64 || sector_size == 4096_u64
  (offset / sector_size) * sector_size
end

pub verified total def pflash_sector_count(total_size: UInt64, sector_size: UInt64) -> res: UInt64
  requires sector_size > 0
  requires total_size <= UInt64::MAX - sector_size
  ensures  (total_size == 0 ==> res == 0)
  ensures  (total_size > 0 ==> res >= 1)

  if total_size == 0
    0
  else
    ((total_size - 1) / sector_size) + 1
  end
end

pub verified total def pflash_addr_to_offset(addr: UInt64, len: UInt64, base_gpa: UInt64, total_size: UInt64) -> res: Option[UInt64]
  requires base_gpa <= UInt64::MAX - total_size
  ensures  match res
    when Some(off) then len > 0 && addr >= base_gpa && off == addr - base_gpa && off <= total_size && len <= total_size - off
    when None      then len == 0 || addr < base_gpa || addr - base_gpa > total_size || len > total_size - (addr - base_gpa)
  end

  if len == 0 || addr < base_gpa
    None
  else
    off = addr - base_gpa
    if off <= total_size && len <= total_size - off
      Some(off)
    else
      None
    end
  end
end

# ============================================================================
# CFI Query Table Builder (Intel/Sharp Extended Command Set 0x0001)
# ============================================================================

def ceil_log2_u64(n: UInt64) -> UInt8
  return 0_u8 if n <= 1_u64
  shift = 0_u8
  v = 1_u64
  while v < n && shift < 63_u8
    v = v << 1_u64
    shift += 1_u8
  end
  shift
end

def build_cfi_table(total_size: UInt64, sector_size: UInt64) -> Array[UInt8]
  cfi = Array[UInt8].new
  cfi.resize!(0x40_u64)

  # Standard CFI Query Identification String ("QRY")
  cfi[0x10] = 0x51_u8 # 'Q'
  cfi[0x11] = 0x52_u8 # 'R'
  cfi[0x12] = 0x59_u8 # 'Y'

  # Primary Vendor Command Set: 0x0001 (Intel/Sharp Extended)
  cfi[0x13] = 0x01_u8
  cfi[0x14] = 0x00_u8

  # Primary Algorithm Extended Query Table Address: 0x0031
  cfi[0x15] = 0x31_u8
  cfi[0x16] = 0x00_u8

  # Alternate Vendor / Table: none
  cfi[0x17] = 0x00_u8
  cfi[0x18] = 0x00_u8
  cfi[0x19] = 0x00_u8
  cfi[0x1A] = 0x00_u8

  # System Interface String (voltage & timing)
  cfi[0x1B] = 0x45_u8 # Vcc min 4.5V
  cfi[0x1C] = 0x55_u8 # Vcc max 5.5V
  cfi[0x1D] = 0x00_u8 # Vpp min none
  cfi[0x1E] = 0x00_u8 # Vpp max none
  cfi[0x1F] = 0x01_u8 # Single byte write timeout 2^1 us
  cfi[0x20] = 0x01_u8 # Buffer write timeout 2^1 us
  cfi[0x21] = 0x01_u8 # Block erase timeout 2^1 ms
  cfi[0x22] = 0x00_u8 # Full chip erase not supported
  cfi[0x23] = 0x00_u8
  cfi[0x24] = 0x00_u8
  cfi[0x25] = 0x00_u8
  cfi[0x26] = 0x00_u8

  # Device Geometry Definition
  cfi[0x27] = ceil_log2_u64(total_size) # Device size = 2^N bytes
  cfi[0x28] = 0x02_u8 # Flash interface description: x8/x16 async (0x0002)
  cfi[0x29] = 0x00_u8
  cfi[0x2A] = 0x08_u8 # Max bytes in multi-byte write = 2^8 = 256 bytes (0x0008)
  cfi[0x2B] = 0x00_u8
  cfi[0x2C] = 0x01_u8 # Number of erase block regions = 1

  sec_sz = if sector_size == 0_u64 then PFLASH_DEFAULT_SECTOR_SIZE else sector_size end
  n_sec = pflash_sector_count(total_size, sec_sz)
  n_sec_minus1 = if n_sec > 0_u64 then n_sec - 1_u64 else 0_u64 end
  sec_units = sec_sz / 256_u64

  # Erase Block Region 1 Info: (num_sectors - 1) LE16, (sector_size / 256) LE16
  cfi[0x2D] = (n_sec_minus1 & 0xFF_u64).to_u8
  cfi[0x2E] = ((n_sec_minus1 >> 8_u64) & 0xFF_u64).to_u8
  cfi[0x2F] = (sec_units & 0xFF_u64).to_u8
  cfi[0x30] = ((sec_units >> 8_u64) & 0xFF_u64).to_u8

  # Primary Extended Query Table ("PRI" v1.0)
  cfi[0x31] = 0x50_u8 # 'P'
  cfi[0x32] = 0x52_u8 # 'R'
  cfi[0x33] = 0x49_u8 # 'I'
  cfi[0x34] = 0x31_u8 # '1'
  cfi[0x35] = 0x30_u8 # '0'

  cfi
end

# ============================================================================
# PflashCfi01 — Persistent CFI PFlash01 MMIO Device
# ============================================================================

pub struct PflashCfi01
  base_gpa: UInt64
  size_bytes: UInt64
  sector_size: UInt64
  read_only: Bool
  backing_path: String
  fd: Int32
  data: Array[UInt8]
  cfi_table: Array[UInt8]
  mode: UInt8
  status: UInt8
  buf_remaining: UInt64
  buf_bytes_written: UInt64
  buf_overflowed: Bool
  buf_dirty_start: UInt64
  buf_dirty_end: UInt64
  dirty_sync: Bool
  erase_count: UInt64
  write_count: UInt64
  flush_count: UInt64
  oversize_writes: UInt64
end

impl Drop for PflashCfi01
  def drop!
    close!
  end
end

impl PflashCfi01
  # Open a file-backed CFI PFlash device (e.g., per-VM RW `OVMF_VARS.fd`)
  pub def open(
    base_gpa: UInt64,
    path: StrView,
    read_only: Bool = false,
    sector_size: UInt64 = PFLASH_DEFAULT_SECTOR_SIZE
  ) -> Result[PflashCfi01, String]
    raw = match fs.read_bytes(path)
      when Ok(b) then b
      when Err(e) then return Err("failed to read pflash image #{path}: #{e.message}")
    end
    if raw.size == 0_u64
      return Err("pflash image #{path} is empty")
    end

    sec_sz = if sector_size == 0_u64 then PFLASH_DEFAULT_SECTOR_SIZE else sector_size end
    fd = if read_only
      -1_i32
    else
      opened = kvm_abi.open_rw(path)
      if opened < 0_i32
        return Err("failed to open pflash backing file #{path} read-write (rc=#{opened})")
      end
      opened
    end

    sz = raw.size
    cfi = build_cfi_table(sz, sec_sz)
    Ok(PflashCfi01.new(
      base_gpa: base_gpa,
      size_bytes: sz,
      sector_size: sec_sz,
      read_only: read_only,
      backing_path: path.to_string,
      fd: fd,
      data: raw,
      cfi_table: cfi,
      mode: PFLASH_MODE_READ_ARRAY,
      status: PFLASH_STATUS_READY,
      buf_remaining: 0_u64,
      buf_bytes_written: 0_u64,
      buf_overflowed: false,
      buf_dirty_start: 0_u64,
      buf_dirty_end: 0_u64,
      dirty_sync: false,
      erase_count: 0_u64,
      write_count: 0_u64,
      flush_count: 0_u64,
      oversize_writes: 0_u64
    ))
  end

  # In-memory CFI PFlash device (no disk fd; ideal for unit tests & ephemeral VMs)
  pub def from_bytes(
    base_gpa: UInt64,
    data: Array[UInt8],
    read_only: Bool = false,
    sector_size: UInt64 = PFLASH_DEFAULT_SECTOR_SIZE
  ) -> PflashCfi01
    sec_sz = if sector_size == 0_u64 then PFLASH_DEFAULT_SECTOR_SIZE else sector_size end
    sz = data.size
    owned = Array[UInt8].with_capacity(sz)
    i = 0_u64
    while i < sz
      owned.push!(data[i])
      i += 1_u64
    end
    cfi = build_cfi_table(sz, sec_sz)
    PflashCfi01.new(
      base_gpa: base_gpa,
      size_bytes: sz,
      sector_size: sec_sz,
      read_only: read_only,
      backing_path: "".to_string,
      fd: -1_i32,
      data: take owned,
      cfi_table: cfi,
      mode: PFLASH_MODE_READ_ARRAY,
      status: PFLASH_STATUS_READY,
      buf_remaining: 0_u64,
      buf_bytes_written: 0_u64,
      buf_overflowed: false,
      buf_dirty_start: 0_u64,
      buf_dirty_end: 0_u64,
      dirty_sync: false,
      erase_count: 0_u64,
      write_count: 0_u64,
      flush_count: 0_u64,
      oversize_writes: 0_u64
    )
  end

  pub def gpa -> UInt64 = @base_gpa

  pub def size -> UInt64 = @size_bytes

  pub def end_gpa -> UInt64 = @base_gpa + @size_bytes

  pub def read_only? -> Bool = @read_only

  pub def current_mode -> UInt8 = @mode

  pub def status_reg -> UInt8 = @status

  pub def contains?(addr: UInt64, len: UInt64 = 1_u64) -> Bool
    return false if @base_gpa > UInt64::MAX - @size_bytes
    pflash_addr_to_offset(addr, len, @base_gpa, @size_bytes).some?
  end

  # Persist a modified byte range directly to the backing file on disk
  def pwrite_range!(offset: UInt64, len: UInt64, sync_now: Bool) -> Bool
    return true if @read_only || @fd < 0_i32 || len == 0_u64
    return false unless pflash_range_valid?(offset, len, @data.size)

    src = kvm_abi.ptr_offset(@data.as_ptr, offset)
    written = 0_u64
    while written < len
      n = kvm_abi.pwrite_fd(@fd, kvm_abi.ptr_offset(src, written), len - written, offset + written)
      return false if n <= 0
      written += n.to_u64
    end
    if sync_now
      _ = kvm_abi.fsync_fd(@fd)
      @dirty_sync = false
    else
      @dirty_sync = true
    end
    @flush_count += 1_u64
    true
  end

  def sync_if_dirty!
    if @dirty_sync && !@read_only && @fd >= 0_i32
      _ = kvm_abi.fsync_fd(@fd)
      @dirty_sync = false
    end
  end

  pub def flush_range!(offset: UInt64, len: UInt64) -> Bool
    pwrite_range!(offset, len, true)
  end

  pub def flush_all! -> Bool
    pwrite_range!(0_u64, @data.size, true)
  end

  def read_byte_at(off: UInt64) -> UInt8
    if @mode == PFLASH_MODE_READ_ARRAY
      if off < @data.size then @data[off] else 0xFF_u8 end
    elsif @mode == PFLASH_MODE_READ_STATUS ||
          @mode == PFLASH_MODE_BUF_WRITE_COUNT ||
          @mode == PFLASH_MODE_BUF_WRITE_CONFIRM
      @status
    elsif @mode == PFLASH_MODE_READ_ID
      reg = off & 0xFF_u64
      if reg == 0_u64
        PFLASH_MFR_INTEL
      elsif reg == 1_u64
        PFLASH_DEV_ID
      elsif reg == 2_u64
        0x00_u8 # Sector unlocked
      else
        0x00_u8
      end
    elsif @mode == PFLASH_MODE_CFI_QUERY
      reg = off & 0xFF_u64
      if reg < @cfi_table.size
        @cfi_table[reg]
      else
        0x00_u8
      end
    else
      @status
    end
  end

  # MMIO read (1, 2, 4, or 8 bytes)
  pub def mmio_read!(addr: UInt64, len: UInt32) -> UInt64
    n = if len == 0_u32 then 1_u64 elsif len > 8_u32 then 8_u64 else len.to_u64 end
    return 0xFFFF_FFFF_FFFF_FFFF_u64 if @base_gpa > UInt64::MAX - @size_bytes
    off = match pflash_addr_to_offset(addr, n, @base_gpa, @size_bytes)
      when Some(o) then o
      when None    then return 0xFFFF_FFFF_FFFF_FFFF_u64
    end

    # Status register reads return status in low byte regardless of access width
    if @mode == PFLASH_MODE_READ_STATUS ||
       @mode == PFLASH_MODE_BUF_WRITE_COUNT ||
       @mode == PFLASH_MODE_BUF_WRITE_CONFIRM
      return @status.to_u64
    end

    acc = 0_u64
    i = 0_u64
    while i < n
      b = read_byte_at(off + i).to_u64
      acc = acc | (b << (i * 8_u64))
      i += 1_u64
    end
    acc
  end

  def program_bytes!(off: UInt64, n: UInt64, val: UInt64) -> Bool
    if @read_only
      @status = PFLASH_STATUS_READY | PFLASH_STATUS_PROG_ERR | PFLASH_STATUS_PROTECT_ERR
      return false
    end
    return false unless pflash_range_valid?(off, n, @data.size)
    i = 0_u64
    while i < n
      @data[off + i] = ((val >> (i * 8_u64)) & 0xFF_u64).to_u8
      i += 1_u64
    end
    @write_count += n
    true
  end

  def erase_sector!(off: UInt64) -> Bool
    if @read_only
      @status = PFLASH_STATUS_READY | PFLASH_STATUS_ERASE_ERR | PFLASH_STATUS_PROTECT_ERR
      return false
    end
    sec_sz = if @sector_size == 0_u64 then PFLASH_DEFAULT_SECTOR_SIZE else @sector_size end
    sbase = pflash_sector_base(off, sec_sz)
    send = if sbase + sec_sz <= @data.size then sbase + sec_sz else @data.size end
    i = sbase
    while i < send
      @data[i] = 0xFF_u8
      i += 1_u64
    end
    @erase_count += 1_u64
    _ = flush_range!(sbase, send - sbase)
    @status = PFLASH_STATUS_READY
    true
  end

  # MMIO write (1, 2, 4, or 8 bytes) implementing full Intel/Sharp CFI state machine
  pub def mmio_write!(addr: UInt64, len: UInt32, val: UInt64)
    n = if len == 0_u32 then 1_u64 elsif len > 8_u32 then 8_u64 else len.to_u64 end
    return if @base_gpa > UInt64::MAX - @size_bytes
    off = match pflash_addr_to_offset(addr, n, @base_gpa, @size_bytes)
      when Some(o) then o
      when None    then return
    end

    cmd = (val & 0xFF_u64).to_u8

    # 1. Multi-cycle command data/confirm phases
    if @mode == PFLASH_MODE_SINGLE_WRITE
      if program_bytes!(off, n, val)
        # Write immediately to kernel page cache; fsync batched on READ_ARRAY / CLEAR_STATUS / flush_all!
        if pwrite_range!(off, n, false)
          @status = PFLASH_STATUS_READY
        else
          @status = PFLASH_STATUS_READY | PFLASH_STATUS_PROG_ERR
        end
      end
      @mode = PFLASH_MODE_READ_STATUS
      return
    elsif @mode == PFLASH_MODE_BLOCK_ERASE_CONFIRM
      if cmd == PFLASH_CMD_CONFIRM
        _ = erase_sector!(off)
      else
        @status = PFLASH_STATUS_READY | PFLASH_STATUS_ERASE_ERR
      end
      @mode = PFLASH_MODE_READ_STATUS
      return
    elsif @mode == PFLASH_MODE_BUF_WRITE_COUNT
      # Intel CFI: written value N means N + 1 transfers follow; enforce strict 256B buffer cap!
      if val >= PFLASH_MAX_BUF_WRITE_BYTES
        @oversize_writes += 1_u64
        @buf_remaining = 0_u64
        @buf_bytes_written = 0_u64
        @buf_overflowed = true
        @status = PFLASH_STATUS_READY | PFLASH_STATUS_PROG_ERR
        @mode = PFLASH_MODE_READ_STATUS
        return
      end
      @buf_remaining = val + 1_u64
      @buf_bytes_written = 0_u64
      @buf_overflowed = false
      @buf_dirty_start = @data.size
      @buf_dirty_end = 0_u64
      @mode = PFLASH_MODE_BUF_WRITE_DATA
      return
    elsif @mode == PFLASH_MODE_BUF_WRITE_DATA
      if @buf_overflowed || @buf_bytes_written + n > PFLASH_MAX_BUF_WRITE_BYTES
        if !@buf_overflowed
          @oversize_writes += 1_u64
        end
        @buf_overflowed = true
        @status = PFLASH_STATUS_READY | PFLASH_STATUS_PROG_ERR
      elsif program_bytes!(off, n, val)
        @buf_bytes_written += n
        if off < @buf_dirty_start
          @buf_dirty_start = off
        end
        if off + n > @buf_dirty_end
          @buf_dirty_end = off + n
        end
      end
      if @buf_remaining > 1_u64
        @buf_remaining -= 1_u64
      else
        @buf_remaining = 0_u64
        @mode = PFLASH_MODE_BUF_WRITE_CONFIRM
      end
      return
    elsif @mode == PFLASH_MODE_BUF_WRITE_CONFIRM
      if cmd == PFLASH_CMD_CONFIRM && !@buf_overflowed
        flush_ok = true
        if @buf_dirty_end > @buf_dirty_start && @buf_dirty_end <= @data.size
          flush_ok = flush_range!(@buf_dirty_start, @buf_dirty_end - @buf_dirty_start)
        end
        if flush_ok
          @status = PFLASH_STATUS_READY
        else
          @status = PFLASH_STATUS_READY | PFLASH_STATUS_PROG_ERR
        end
      else
        @status = PFLASH_STATUS_READY | PFLASH_STATUS_PROG_ERR
      end
      @mode = PFLASH_MODE_READ_STATUS
      return
    elsif @mode == PFLASH_MODE_LOCK_CONFIRM
      # Accept 0x01 (Lock), 0xD0 (Unlock), or 0x2F (Lock-Down) cleanly
      @status = PFLASH_STATUS_READY
      @mode = PFLASH_MODE_READ_ARRAY
      return
    end

    # 2. Primary CFI command dispatch
    if cmd == PFLASH_CMD_READ_ARRAY
      sync_if_dirty!
      @mode = PFLASH_MODE_READ_ARRAY
    elsif cmd == PFLASH_CMD_READ_ID
      @mode = PFLASH_MODE_READ_ID
    elsif cmd == PFLASH_CMD_CFI_QUERY
      @mode = PFLASH_MODE_CFI_QUERY
    elsif cmd == PFLASH_CMD_READ_STATUS
      @mode = PFLASH_MODE_READ_STATUS
    elsif cmd == PFLASH_CMD_CLEAR_STATUS
      # QEMU pflash_cfi01 / EDK2 QemuFlashDetected() expects status == 0x00 (CLEARED_ARRAY_STATUS)
      # when READ_STATUS (0x70) follows CLEAR_STATUS (0x50).
      sync_if_dirty!
      @status = PFLASH_STATUS_CLEARED
      @mode = PFLASH_MODE_READ_ARRAY
    elsif cmd == PFLASH_CMD_SINGLE_WRITE || cmd == PFLASH_CMD_SINGLE_WRITE_ALT
      @mode = PFLASH_MODE_SINGLE_WRITE
    elsif cmd == PFLASH_CMD_BLOCK_ERASE
      @mode = PFLASH_MODE_BLOCK_ERASE_CONFIRM
    elsif cmd == PFLASH_CMD_BUF_WRITE
      @status = PFLASH_STATUS_READY
      @mode = PFLASH_MODE_BUF_WRITE_COUNT
    elsif cmd == PFLASH_CMD_LOCK_SETUP
      @mode = PFLASH_MODE_LOCK_CONFIRM
    else
      # Unknown command falls back cleanly to Read Array
      @mode = PFLASH_MODE_READ_ARRAY
    end
  end

  pub def close!
    sync_if_dirty!
    if @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end
end
