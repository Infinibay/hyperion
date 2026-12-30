# Hyperion — Pure-Demantoid AHCI 1.3.1 SATA + ATAPI Host Bus Adapter
#
# 100% pure Demantoid. ZERO QEMU, zero custom C files.
# Emulates an Intel ICH9 AHCI 1.3.1 controller (PCI 8086:2922, Class 0x010601,
# 4 ports) so unmodified Ubuntu 24.04 ISOs and Windows 11 ISOs boot under OVMF
# (`AtaAtapiPassThruDxe`) and install cleanly using inbox `ahci` / `storahci.sys`
# with ZERO external VirtIO storage drivers required.
#
# Features:
# - Formally verified port/register/PRDT/LBA bounds kernels (`dm verify`)
# - Unified `qcow2.BlockImage` backend supporting Raw AND native QCOW2 v2/v3
#   (including backing-file chains, compressed clusters, and CoW writes)
# - Full 64-bit PRDT scatter-gather DMA across low (<3 GiB) and high (>=4 GiB) RAM
# - D2H Register FIS & PIO Setup FIS posting into guest Received FIS area (FB/FBU)
# - Level-sensitive interrupt status (`irq_asserted?` = GHC.IE && HBA.IS != 0)
# - SATA ATA commands (IDENTIFY, READ/WRITE DMA/PIO 28/48, FLUSH, SET FEATURES, ...)
# - ATAPI SCSI CD-ROM commands (TUR, REQUEST SENSE, INQUIRY, READ CAPACITY(10),
#   READ(10)/(12), READ TOC, GET CONFIGURATION, GET EVENT STATUS NOTIFICATION,
#   MODE SENSE(6)/(10), PREVENT ALLOW MEDIUM REMOVAL, READ DISC INFO, START STOP)
# - Dynamic media eject/insert and port inventory for HyperionCtl

module HyperionAhci

import kvm_abi
import memory
import qcow2
import hdi

# ============================================================================
# PCI & AHCI 1.3.1 Constants
# ============================================================================

pub const AHCI_PCI_VENDOR_ID: UInt16 = 0x8086_u16
pub const AHCI_PCI_DEVICE_ID: UInt16 = 0x2922_u16
pub const AHCI_PCI_CLASS_CODE: UInt32 = 0x010601_u32
pub const AHCI_MMIO_SIZE: UInt64 = 0x1000_u64
pub const AHCI_NUM_PORTS: UInt64 = 4_u64
pub const AHCI_MAX_SLOTS: UInt64 = 32_u64
pub const AHCI_MAX_PRDT_ENTRIES: UInt64 = 65535_u64

pub const AHCI_SECTOR_SIZE_SATA: UInt64 = 512_u64
pub const AHCI_SECTOR_SIZE_ATAPI: UInt64 = 2048_u64

# Deferred Lock-Free SATA I/O Operations (executed outside global VM mutex)
pub const AHCI_IO_OP_NONE: UInt32 = 0_u32
pub const AHCI_IO_OP_READ: UInt32 = 1_u32
pub const AHCI_IO_OP_WRITE: UInt32 = 2_u32
pub const AHCI_IO_OP_FLUSH: UInt32 = 3_u32

# Global HBA Register Offsets (0x00..0x2B)
pub const AHCI_REG_CAP: UInt64 = 0x00_u64
pub const AHCI_REG_GHC: UInt64 = 0x04_u64
pub const AHCI_REG_IS: UInt64 = 0x08_u64
pub const AHCI_REG_PI: UInt64 = 0x0C_u64
pub const AHCI_REG_VS: UInt64 = 0x10_u64
pub const AHCI_REG_CCC_CTL: UInt64 = 0x14_u64
pub const AHCI_REG_CCC_PORTS: UInt64 = 0x18_u64
pub const AHCI_REG_EM_LOC: UInt64 = 0x1C_u64
pub const AHCI_REG_EM_CTL: UInt64 = 0x20_u64
pub const AHCI_REG_CAP2: UInt64 = 0x24_u64
pub const AHCI_REG_BOHC: UInt64 = 0x28_u64

# HBA Global Values
# CAP: S64A(31) | SCLO(24) | ISS=Gen3(23:20=3) | SAM(18) | PMD(15) | SSC(14) | PSC(13) | NCS=31(12:8) | NP=3(4:0)
pub const AHCI_CAP_VAL: UInt32 = 0x8134_FF03_u32
pub const AHCI_VS_1_3_1: UInt32 = 0x0001_0301_u32
pub const AHCI_PI_4PORTS: UInt32 = 0x0000_000F_u32
pub const AHCI_CAP2_VAL: UInt32 = 0x0000_0000_u32

# GHC Bits
pub const AHCI_GHC_HR: UInt32 = 0x0000_0001_u32
pub const AHCI_GHC_IE: UInt32 = 0x0000_0002_u32
pub const AHCI_GHC_AE: UInt32 = 0x8000_0000_u32

# Per-Port Register Base & Offsets (Port p at 0x100 + p * 0x80)
pub const AHCI_PORT_BASE: UInt64 = 0x100_u64
pub const AHCI_PORT_STRIDE: UInt64 = 0x80_u64

pub const PORT_REG_CLB: UInt64 = 0x00_u64
pub const PORT_REG_CLBU: UInt64 = 0x04_u64
pub const PORT_REG_FB: UInt64 = 0x08_u64
pub const PORT_REG_FBU: UInt64 = 0x0C_u64
pub const PORT_REG_IS: UInt64 = 0x10_u64
pub const PORT_REG_IE: UInt64 = 0x14_u64
pub const PORT_REG_CMD: UInt64 = 0x18_u64
pub const PORT_REG_TFD: UInt64 = 0x20_u64
pub const PORT_REG_SIG: UInt64 = 0x24_u64
pub const PORT_REG_SSTS: UInt64 = 0x28_u64
pub const PORT_REG_SCTL: UInt64 = 0x2C_u64
pub const PORT_REG_SERR: UInt64 = 0x30_u64
pub const PORT_REG_SACT: UInt64 = 0x34_u64
pub const PORT_REG_CI: UInt64 = 0x38_u64
pub const PORT_REG_SNTF: UInt64 = 0x3C_u64
pub const PORT_REG_FBS: UInt64 = 0x40_u64

# Port CMD Bits
pub const PORT_CMD_ST: UInt32 = 0x0000_0001_u32
pub const PORT_CMD_SUD: UInt32 = 0x0000_0002_u32
pub const PORT_CMD_POD: UInt32 = 0x0000_0004_u32
pub const PORT_CMD_CLO: UInt32 = 0x0000_0008_u32
pub const PORT_CMD_FRE: UInt32 = 0x0000_0010_u32
pub const PORT_CMD_FR: UInt32 = 0x0000_4000_u32
pub const PORT_CMD_CR: UInt32 = 0x0000_8000_u32
pub const PORT_CMD_ATAPI: UInt32 = 0x0100_0000_u32

# Port Interrupt Status Bits (PxIS / PxIE)
pub const PORT_IRQ_DHRS: UInt32 = 0x0000_0001_u32
pub const PORT_IRQ_PSS: UInt32 = 0x0000_0002_u32
pub const PORT_IRQ_DSS: UInt32 = 0x0000_0004_u32
pub const PORT_IRQ_DPS: UInt32 = 0x0000_0020_u32
pub const PORT_IRQ_TFES: UInt32 = 0x4000_0000_u32

# Port Signatures & SATA Status
pub const AHCI_SIG_NONE: UInt32 = 0xFFFF_FFFF_u32
pub const AHCI_SIG_SATA: UInt32 = 0x0000_0101_u32
pub const AHCI_SIG_ATAPI: UInt32 = 0xEB14_0101_u32
pub const AHCI_SSTS_PRESENT_GEN3: UInt32 = 0x0000_0133_u32

# FIS Types
pub const FIS_TYPE_REG_H2D: UInt8 = 0x27_u8
pub const FIS_TYPE_REG_D2H: UInt8 = 0x34_u8
pub const FIS_TYPE_PIO_SETUP: UInt8 = 0x5F_u8

# ATA Status & Error Bits
pub const ATA_STS_ERR: UInt8 = 0x01_u8
pub const ATA_STS_DRQ: UInt8 = 0x08_u8
pub const ATA_STS_DSC: UInt8 = 0x10_u8
pub const ATA_STS_DRDY: UInt8 = 0x40_u8
pub const ATA_STS_BSY: UInt8 = 0x80_u8
pub const ATA_STS_READY: UInt8 = 0x50_u8 # DRDY | DSC

pub const ATA_ERR_ABRT: UInt8 = 0x04_u8
pub const ATA_ERR_IDNF: UInt8 = 0x10_u8

# ATA Command Codes
pub const ATA_CMD_NOP: UInt8 = 0x00_u8
pub const ATA_CMD_DEVICE_RESET: UInt8 = 0x08_u8
pub const ATA_CMD_READ_SECTORS: UInt8 = 0x20_u8
pub const ATA_CMD_READ_SECTORS_EXT: UInt8 = 0x24_u8
pub const ATA_CMD_READ_DMA_EXT: UInt8 = 0x25_u8
pub const ATA_CMD_READ_NATIVE_MAX_EXT: UInt8 = 0x27_u8
pub const ATA_CMD_READ_MULT_EXT: UInt8 = 0x29_u8
pub const ATA_CMD_WRITE_SECTORS: UInt8 = 0x30_u8
pub const ATA_CMD_WRITE_SECTORS_EXT: UInt8 = 0x34_u8
pub const ATA_CMD_WRITE_DMA_EXT: UInt8 = 0x35_u8
pub const ATA_CMD_WRITE_MULT_EXT: UInt8 = 0x39_u8
pub const ATA_CMD_READ_VERIFY: UInt8 = 0x40_u8
pub const ATA_CMD_READ_VERIFY_EXT: UInt8 = 0x42_u8
pub const ATA_CMD_INIT_DEV_PARAMS: UInt8 = 0x91_u8
pub const ATA_CMD_PACKET: UInt8 = 0xA0_u8
pub const ATA_CMD_IDENTIFY_PACKET: UInt8 = 0xA1_u8
pub const ATA_CMD_READ_MULT: UInt8 = 0xC4_u8
pub const ATA_CMD_WRITE_MULT: UInt8 = 0xC5_u8
pub const ATA_CMD_SET_MULT: UInt8 = 0xC6_u8
pub const ATA_CMD_READ_DMA: UInt8 = 0xC8_u8
pub const ATA_CMD_WRITE_DMA: UInt8 = 0xCA_u8
pub const ATA_CMD_STANDBY_IMM: UInt8 = 0xE0_u8
pub const ATA_CMD_IDLE_IMM: UInt8 = 0xE1_u8
pub const ATA_CMD_CHECK_POWER_MODE: UInt8 = 0xE5_u8
pub const ATA_CMD_SLEEP: UInt8 = 0xE6_u8
pub const ATA_CMD_FLUSH_CACHE: UInt8 = 0xE7_u8
pub const ATA_CMD_FLUSH_CACHE_EXT: UInt8 = 0xEA_u8
pub const ATA_CMD_IDENTIFY: UInt8 = 0xEC_u8
pub const ATA_CMD_SET_FEATURES: UInt8 = 0xEF_u8
pub const ATA_CMD_READ_NATIVE_MAX: UInt8 = 0xF8_u8

# SCSI ATAPI CDB Opcodes
pub const SCSI_CMD_TEST_UNIT_READY: UInt8 = 0x00_u8
pub const SCSI_CMD_REQUEST_SENSE: UInt8 = 0x03_u8
pub const SCSI_CMD_INQUIRY: UInt8 = 0x12_u8
pub const SCSI_CMD_MODE_SENSE_6: UInt8 = 0x1A_u8
pub const SCSI_CMD_START_STOP_UNIT: UInt8 = 0x1B_u8
pub const SCSI_CMD_PREVENT_ALLOW: UInt8 = 0x1E_u8
pub const SCSI_CMD_READ_FORMAT_CAP: UInt8 = 0x23_u8
pub const SCSI_CMD_READ_CAPACITY_10: UInt8 = 0x25_u8
pub const SCSI_CMD_READ_10: UInt8 = 0x28_u8
pub const SCSI_CMD_READ_TOC: UInt8 = 0x43_u8
pub const SCSI_CMD_GET_CONFIGURATION: UInt8 = 0x46_u8
pub const SCSI_CMD_GET_EVENT_STATUS: UInt8 = 0x4A_u8
pub const SCSI_CMD_READ_DISC_INFO: UInt8 = 0x51_u8
pub const SCSI_CMD_READ_TRACK_INFO: UInt8 = 0x52_u8
pub const SCSI_CMD_MODE_SENSE_10: UInt8 = 0x5A_u8
pub const SCSI_CMD_READ_12: UInt8 = 0xA8_u8
pub const SCSI_CMD_MECHANISM_STATUS: UInt8 = 0xBD_u8

# SCSI Sense Keys
pub const SENSE_NO_SENSE: UInt8 = 0x00_u8
pub const SENSE_NOT_READY: UInt8 = 0x02_u8
pub const SENSE_ILLEGAL_REQUEST: UInt8 = 0x05_u8
pub const SENSE_UNIT_ATTENTION: UInt8 = 0x06_u8

# ============================================================================
# Formally Verified AHCI Bounds & Addressing Kernels (`dm verify`)
# ============================================================================

pub verified total def ahci_port_valid?(port: UInt64) -> res: Bool
  ensures res == (port < 4)

  port < 4
end

pub verified total def ahci_is_port_reg?(offset: UInt64) -> res: Bool
  ensures res == (offset >= 256 && offset < 768)

  offset >= 256 && offset < 768
end

pub verified total def ahci_port_index(offset: UInt64) -> res: UInt64
  requires offset >= 256 && offset < 768
  ensures  res < 4 && res == (offset - 256) / 128

  (offset - 256) / 128
end

pub verified total def ahci_port_reg_offset(offset: UInt64) -> res: UInt64
  requires offset >= 256 && offset < 768
  ensures  res < 128 && res == (offset - 256) % 128

  (offset - 256) % 128
end

pub verified total def ahci_cmd_slot_offset(slot: UInt64) -> res: UInt64
  requires slot < 32
  ensures  res + 32 <= 1024 && (res % 32) == 0 && res == slot * 32

  slot * 32
end

pub verified total def ahci_prdt_entry_offset(idx: UInt64) -> res: UInt64
  requires idx < 65536
  ensures  res >= 128 && res == 128 + idx * 16

  128 + idx * 16
end

pub verified total def ahci_prdt_byte_count(dbc_raw: UInt64) -> res: UInt64
  requires dbc_raw <= 4194303
  ensures  res >= 1 && res <= 4194304 && res == dbc_raw + 1

  dbc_raw + 1
end

pub verified total def ahci_lba_range_valid?(lba: UInt64, count: UInt64, total_blocks: UInt64) -> res: Bool
  ensures res == (lba <= total_blocks && count <= total_blocks - lba)

  lba <= total_blocks && count <= total_blocks - lba
end

pub verified total def ahci_sector_to_byte_offset(lba: UInt64, sector_size: UInt64) -> res: UInt64
  requires (sector_size == 512 || sector_size == 2048)
  requires lba <= 0x000F_FFFF_FFFF_u64
  ensures  res == lba * sector_size
  ensures  (res % 512) == 0
  ensures  (sector_size == 2048 ==> (res % 2048) == 0)

  if sector_size == 2048
    lba * 2048
  else
    lba * 512
  end
end

pub verified total def ahci_io_op_valid?(op: UInt32) -> res: Bool
  ensures res == (op == 1 || op == 2 || op == 3)

  op == 1 || op == 2 || op == 3
end

# ============================================================================
# Deferred Lock-Free SATA I/O Descriptor (Executed Outside VM Mutex)
# ============================================================================

pub struct PendingAhciSeg
  disk_off: UInt64
  host_ptr: RawPtr
  len: UInt64
end

pub struct PendingAhciIo
  active: Bool
  port_idx: UInt64
  slot_idx: UInt64
  io_gen: UInt64
  op: UInt32
  hdr_gpa: UInt64
  total_bytes: UInt64
  ioc_triggered: Bool
  is_pio: Bool
  data_fd: Int32
  use_fdatasync: Bool
  segs: Array[PendingAhciSeg]
end

impl PendingAhciIo
  pub def empty -> PendingAhciIo
    PendingAhciIo.new(
      active: false,
      port_idx: 0_u64,
      slot_idx: 0_u64,
      io_gen: 0_u64,
      op: AHCI_IO_OP_NONE,
      hdr_gpa: 0_u64,
      total_bytes: 0_u64,
      ioc_triggered: false,
      is_pio: false,
      data_fd: -1_i32,
      use_fdatasync: true,
      segs: Array[PendingAhciSeg].new
    )
  end
end

# Executes a deferred AHCI SATA read/write/flush syscall completely OUTSIDE the global VM mutex.
pub def execute_pending_ahci_io_unlocked(io: PendingAhciIo) -> Bool
  return true if !io.active
  return false if io.data_fd < 0_i32
  if io.op == AHCI_IO_OP_READ
    i = 0_u64
    while i < io.segs.size
      seg = io.segs[i]
      if seg.len > 0_u64
        return false unless hdi.pread_exact(io.data_fd, seg.host_ptr, seg.len, seg.disk_off)
      end
      i += 1_u64
    end
    return true
  elsif io.op == AHCI_IO_OP_WRITE
    i = 0_u64
    while i < io.segs.size
      seg = io.segs[i]
      if seg.len > 0_u64
        return false unless hdi.pwrite_exact(io.data_fd, seg.host_ptr, seg.len, seg.disk_off)
      end
      i += 1_u64
    end
    return true
  elsif io.op == AHCI_IO_OP_FLUSH
    if io.use_fdatasync
      return hdi.linux_fdatasync(io.data_fd)
    end
    return kvm_abi.fsync_fd(io.data_fd) >= 0_i32
  end
  false
end

# ============================================================================
# Public Types
# ============================================================================

pub enum AhciPortKind = Empty | SataDisk | AtapiCdrom

pub struct AhciPortInfo
  port: UInt32
  device: String
  kind: String
  format: String
  removable: Bool
  locked: Bool
  inserted: Bool
  file: String
  readonly: Bool
  size_bytes: UInt64
  sectors: UInt64
end

struct PrdtTransferResult
  bytes_transferred: UInt64
  ioc_triggered: Bool
  ok: Bool
end

struct AhciPort
  index: UInt32
  kind: AhciPortKind
  image: qcow2.BlockImage
  file_path: String
  readonly: Bool
  size_bytes: UInt64
  ejected: Bool
  locked: Bool
  unit_attention: Bool
  media_changed: Bool
  sense_key: UInt8
  sense_asc: UInt8
  sense_ascq: UInt8

  # AHCI Per-Port Registers
  clb: UInt32
  clbu: UInt32
  fb: UInt32
  fbu: UInt32
  is_reg: UInt32
  ie_reg: UInt32
  cmd_reg: UInt32
  tfd: UInt32
  sig: UInt32
  ssts: UInt32
  sctl: UInt32
  serr: UInt32
  sact: UInt32
  ci: UInt32
  in_reset: Bool
  initial_fis_posted: Bool
  multiple_sectors: UInt8
  async_io_in_flight: Bool
  async_io_gen: UInt64
end

# ============================================================================
# Internal Binary / Encoding Helpers
# ============================================================================

pub def qcow2_magic?(hdr: Array[UInt8]) -> Bool
  qcow2.qcow2_magic_bytes?(hdr)
end

def put_le16!(mut buf: Array[UInt8], off: UInt64, val: UInt16)
  return if off + 2_u64 > buf.size
  buf[off] = (val & 0xFF_u16).to_u8
  buf[off + 1_u64] = ((val >> 8_u16) & 0xFF_u16).to_u8
end

def put_le32!(mut buf: Array[UInt8], off: UInt64, val: UInt32)
  return if off + 4_u64 > buf.size
  buf[off] = (val & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((val >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((val >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((val >> 24_u32) & 0xFF_u32).to_u8
end

def put_le64!(mut buf: Array[UInt8], off: UInt64, val: UInt64)
  return if off + 8_u64 > buf.size
  put_le32!(mut buf, off, (val & 0xFFFF_FFFF_u64).to_u32)
  put_le32!(mut buf, off + 4_u64, ((val >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
end

def put_be16!(mut buf: Array[UInt8], off: UInt64, val: UInt16)
  return if off + 2_u64 > buf.size
  buf[off] = ((val >> 8_u16) & 0xFF_u16).to_u8
  buf[off + 1_u64] = (val & 0xFF_u16).to_u8
end

def put_be32!(mut buf: Array[UInt8], off: UInt64, val: UInt32)
  return if off + 4_u64 > buf.size
  buf[off] = ((val >> 24_u32) & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((val >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((val >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = (val & 0xFF_u32).to_u8
end

def read_be16(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if off + 2_u64 > buf.size
  (buf[off].to_u16 << 8_u16) | buf[off + 1_u64].to_u16
end

def read_be32(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  (buf[off].to_u32 << 24_u32) |
  (buf[off + 1_u64].to_u32 << 16_u32) |
  (buf[off + 2_u64].to_u32 << 8_u32) |
  buf[off + 3_u64].to_u32
end

# Write an ATA word-swapped ASCII string padded with spaces into a 512B IDENTIFY buffer
def ata_put_string!(mut buf: Array[UInt8], word_off: UInt64, word_count: UInt64, text: StrView)
  bytes = text.as_bytes
  total_chars = word_count * 2_u64
  w = 0_u64
  while w < word_count
    c0_idx = w * 2_u64
    c1_idx = c0_idx + 1_u64
    c0: UInt8 = if c0_idx < bytes.size then bytes[c0_idx] else 32_u8 end
    c1: UInt8 = if c1_idx < bytes.size then bytes[c1_idx] else 32_u8 end
    byte_off = (word_off + w) * 2_u64
    if byte_off + 2_u64 <= buf.size && c1_idx < total_chars
      buf[byte_off] = c1
      buf[byte_off + 1_u64] = c0
    end
    w += 1_u64
  end
end

def ata_put_word!(mut buf: Array[UInt8], word_idx: UInt64, val: UInt16)
  put_le16!(mut buf, word_idx * 2_u64, val)
end

def ata_finalize_identify_checksum!(mut buf: Array[UInt8])
  return if buf.size < 512_u64
  buf[510] = 0xA5_u8
  buf[511] = 0_u8
  sum = 0_u32
  i = 0_u64
  while i < 511_u64
    sum = (sum + buf[i].to_u32) & 0xFF_u32
    i += 1_u64
  end
  buf[511] = ((256_u32 - sum) & 0xFF_u32).to_u8
end

def put_ascii_padded!(mut buf: Array[UInt8], off: UInt64, len: UInt64, text: StrView)
  bytes = text.as_bytes
  i = 0_u64
  while i < len && off + i < buf.size
    buf[off + i] = if i < bytes.size then bytes[i] else 32_u8 end
    i += 1_u64
  end
end

def lba_to_msf!(mut buf: Array[UInt8], off: UInt64, lba: UInt64)
  # CD-ROM MSF adds 150 frames (2 seconds) lead-in offset
  f_total = lba + 150_u64
  frames = (f_total % 75_u64).to_u8
  secs_total = f_total / 75_u64
  secs = (secs_total % 60_u64).to_u8
  mins = if secs_total / 60_u64 > 255_u64 then 255_u8 else (secs_total / 60_u64).to_u8 end
  if off + 4_u64 <= buf.size
    buf[off] = 0_u8
    buf[off + 1_u64] = mins
    buf[off + 2_u64] = secs
    buf[off + 3_u64] = frames
  end
end

def guest_read_u32(mem: memory.GuestMemory, gpa: UInt64) -> Option[UInt32]
  match mem.host_ptr_for_gpa(gpa, 4_u64)
    when Some(p) then Some(kvm_abi.mem_read_u32(p, 0_u64))
    when None    then None
  end
end

def guest_write_u32!(mut mem: memory.GuestMemory, gpa: UInt64, val: UInt32)
  match mem.host_ptr_for_gpa(gpa, 4_u64)
    when Some(p) then kvm_abi.mem_write_u32(p, 0_u64, val)
    when None    then nil
  end
end

def guest_copy_in!(mem: memory.GuestMemory, gpa: UInt64, mut dst: Array[UInt8], len: UInt64) -> Bool
  return true if len == 0_u64
  match mem.host_ptr_for_gpa(gpa, len)
    when Some(p)
      dst.resize!(len)
      kvm_abi.mem_copy(dst.as_mut_ptr, 0_u64, p, 0_u64, len)
      true
    when None then false
  end
end

def guest_copy_out!(mut mem: memory.GuestMemory, gpa: UInt64, src_ptr: RawPtr, len: UInt64) -> Bool
  return true if len == 0_u64
  match mem.host_ptr_for_gpa(gpa, len)
    when Some(p)
      kvm_abi.mem_copy(p, 0_u64, src_ptr, 0_u64, len)
      true
    when None then false
  end
end

# ============================================================================
# AhciPort Helpers
# ============================================================================

impl AhciPort
  def create_empty(index: UInt32) -> AhciPort
    AhciPort.new(
      index: index,
      kind: AhciPortKind::Empty,
      image: qcow2.BlockImage.empty,
      file_path: "".to_string,
      readonly: false,
      size_bytes: 0_u64,
      ejected: true,
      locked: false,
      unit_attention: false,
      media_changed: false,
      sense_key: SENSE_NO_SENSE,
      sense_asc: 0_u8,
      sense_ascq: 0_u8,
      clb: 0_u32,
      clbu: 0_u32,
      fb: 0_u32,
      fbu: 0_u32,
      is_reg: 0_u32,
      ie_reg: 0_u32,
      cmd_reg: PORT_CMD_SUD | PORT_CMD_POD,
      tfd: 0x0000_007F_u32,
      sig: AHCI_SIG_NONE,
      ssts: 0_u32,
      sctl: 0_u32,
      serr: 0_u32,
      sact: 0_u32,
      ci: 0_u32,
      in_reset: false,
      initial_fis_posted: false,
      multiple_sectors: 16_u8,
      async_io_in_flight: false,
      async_io_gen: 0_u64
    )
  end

  def attached? -> Bool
    match @kind
      when AhciPortKind::Empty then false
      when AhciPortKind::SataDisk then true
      when AhciPortKind::AtapiCdrom then true
    end
  end

  def is_atapi? -> Bool
    match @kind
      when AhciPortKind::AtapiCdrom then true
      when AhciPortKind::SataDisk then false
      when AhciPortKind::Empty then false
    end
  end

  def is_sata? -> Bool
    match @kind
      when AhciPortKind::SataDisk then true
      when AhciPortKind::AtapiCdrom then false
      when AhciPortKind::Empty then false
    end
  end

  def media_present? -> Bool
    !@ejected && @image.open?
  end

  def total_sata_sectors -> UInt64
    @size_bytes / AHCI_SECTOR_SIZE_SATA
  end

  def total_atapi_blocks -> UInt64
    return 0_u64 unless media_present?
    (@size_bytes + AHCI_SECTOR_SIZE_ATAPI - 1_u64) / AHCI_SECTOR_SIZE_ATAPI
  end

  def clb_gpa -> UInt64
    (@clbu.to_u64 << 32_u64) | (@clb.to_u64 & 0xFFFF_FC00_u64)
  end

  def fb_gpa -> UInt64
    (@fbu.to_u64 << 32_u64) | (@fb.to_u64 & 0xFFFF_FF00_u64)
  end

  def reset_registers!
    @clb = 0_u32
    @clbu = 0_u32
    @fb = 0_u32
    @fbu = 0_u32
    @is_reg = 0_u32
    @ie_reg = 0_u32
    @sctl = 0_u32
    @serr = 0_u32
    @sact = 0_u32
    @ci = 0_u32
    @in_reset = false
    @initial_fis_posted = false
    @multiple_sectors = 16_u8
    @async_io_in_flight = false
    @async_io_gen += 1_u64
    reset_link_state!
  end

  def reset_link_state!
    match @kind
      when AhciPortKind::Empty
        @cmd_reg = PORT_CMD_SUD | PORT_CMD_POD
        @tfd = 0x0000_007F_u32
        @sig = AHCI_SIG_NONE
        @ssts = 0_u32
      when AhciPortKind::SataDisk
        @cmd_reg = (@cmd_reg & (PORT_CMD_ATAPI ^ 0xFFFF_FFFF_u32)) | PORT_CMD_SUD | PORT_CMD_POD
        @tfd = 0x0000_0150_u32 # ERR=0x01 (diag ok), STS=0x50 (DRDY|DSC)
        @sig = AHCI_SIG_SATA
        @ssts = AHCI_SSTS_PRESENT_GEN3
      when AhciPortKind::AtapiCdrom
        @cmd_reg = @cmd_reg | PORT_CMD_SUD | PORT_CMD_POD | PORT_CMD_ATAPI
        @tfd = 0x0000_0140_u32 # ERR=0x01 (diag ok), STS=0x40 (DRDY)
        @sig = AHCI_SIG_ATAPI
        @ssts = AHCI_SSTS_PRESENT_GEN3
    end
  end

  def set_sense!(key: UInt8, asc: UInt8, ascq: UInt8)
    @sense_key = key
    @sense_asc = asc
    @sense_ascq = ascq
  end

  def clear_sense!
    @sense_key = SENSE_NO_SENSE
    @sense_asc = 0_u8
    @sense_ascq = 0_u8
  end

  def close_image!
    @async_io_in_flight = false
    @async_io_gen += 1_u64
    @image.close!
  end
end

# ============================================================================
# AhciController — Complete AHCI 1.3.1 HBA
# ============================================================================

pub struct AhciController
  base_gpa: UInt64
  ghc: UInt32
  hba_is: UInt32
  bohc: UInt32
  ports: Array[AhciPort]
  commands_completed: UInt64
  bytes_read: UInt64
  bytes_written: UInt64
end

impl Drop for AhciController
  def drop!
    close!
  end
end

impl AhciController
  pub def create(base_gpa: UInt64 = 0xC002_0000_u64) -> AhciController
    ports = Array[AhciPort].new
    i = 0_u32
    while i < 4_u32
      ports.push!(AhciPort.create_empty(i))
      i += 1_u32
    end
    AhciController.new(
      base_gpa: base_gpa,
      ghc: AHCI_GHC_AE,
      hba_is: 0_u32,
      bohc: 0x0000_0002_u32, # OOS=1 (OS owns controller)
      ports: ports,
      commands_completed: 0_u64,
      bytes_read: 0_u64,
      bytes_written: 0_u64
    )
  end

  pub def close!
    i = 0_u64
    while i < @ports.size
      @ports[i].close_image!
      i += 1_u64
    end
  end

  pub def set_base_gpa!(new_base: UInt64)
    @base_gpa = new_base
  end

  pub def contains?(addr: UInt64) -> Bool
    addr >= @base_gpa && (addr - @base_gpa) < AHCI_MMIO_SIZE
  end

  pub def irq_asserted? -> Bool
    ((@ghc & AHCI_GHC_IE) != 0_u32) && (@hba_is != 0_u32)
  end

  # Attach a SATA disk image (raw or QCOW2 v2/v3 with backing chain) to port 0..3
  pub def attach_disk!(port_idx: UInt32, path: StrView, readonly: Bool = false) -> Result[Unit, String]
    p_u64 = port_idx.to_u64
    return Err("AHCI port #{port_idx} out of range (0..3)") unless ahci_port_valid?(p_u64)
    return Err("AHCI port #{port_idx}: empty disk path") if path.empty?

    img = match qcow2.BlockImage.open(path, readonly)
      when Ok(b) then b
      when Err(e) then return Err("AHCI port #{port_idx}: #{e}")
    end
    img_size = img.size_bytes

    @ports[p_u64].close_image!
    @ports[p_u64].kind = AhciPortKind::SataDisk
    @ports[p_u64].image = take img
    @ports[p_u64].file_path = path.to_string
    @ports[p_u64].readonly = readonly
    @ports[p_u64].size_bytes = img_size
    @ports[p_u64].ejected = false
    @ports[p_u64].locked = false
    @ports[p_u64].unit_attention = false
    @ports[p_u64].media_changed = false
    @ports[p_u64].clear_sense!
    @ports[p_u64].reset_link_state!
    Ok(Unit)
  end

  # Attach an ATAPI CD-ROM drive (with optional ISO/raw/qcow2 image; empty path = empty tray)
  pub def attach_cdrom!(port_idx: UInt32, path: StrView) -> Result[Unit, String]
    p_u64 = port_idx.to_u64
    return Err("AHCI port #{port_idx} out of range (0..3)") unless ahci_port_valid?(p_u64)

    @ports[p_u64].close_image!
    @ports[p_u64].kind = AhciPortKind::AtapiCdrom
    @ports[p_u64].readonly = true
    @ports[p_u64].locked = false

    if path.empty?
      @ports[p_u64].file_path = "".to_string
      @ports[p_u64].size_bytes = 0_u64
      @ports[p_u64].ejected = true
      @ports[p_u64].unit_attention = false
      @ports[p_u64].media_changed = false
      @ports[p_u64].set_sense!(SENSE_NOT_READY, 0x3A_u8, 0x00_u8)
      @ports[p_u64].reset_link_state!
      return Ok(Unit)
    end

    img = match qcow2.BlockImage.open(path, true)
      when Ok(b) then b
      when Err(e) then return Err("AHCI port #{port_idx}: #{e}")
    end
    img_size = img.size_bytes

    @ports[p_u64].image = take img
    @ports[p_u64].file_path = path.to_string
    @ports[p_u64].size_bytes = img_size
    @ports[p_u64].ejected = false
    @ports[p_u64].unit_attention = false
    @ports[p_u64].media_changed = false
    @ports[p_u64].clear_sense!
    @ports[p_u64].reset_link_state!
    Ok(Unit)
  end

  # Dynamically eject removable media from a port (for HyperionCtl vm.media_eject)
  pub def eject_port!(port_idx: UInt32, force: Bool = false) -> Result[Unit, String]
    p_u64 = port_idx.to_u64
    return Err("AHCI port #{port_idx} out of range (0..3)") unless ahci_port_valid?(p_u64)
    if !@ports[p_u64].is_atapi?
      return Err("AHCI port #{port_idx} is not a removable ATAPI CD-ROM drive")
    end
    if @ports[p_u64].locked && !force
      return Err("AHCI port #{port_idx} medium is locked by guest")
    end
    @ports[p_u64].close_image!
    @ports[p_u64].file_path = "".to_string
    @ports[p_u64].size_bytes = 0_u64
    @ports[p_u64].ejected = true
    @ports[p_u64].locked = false
    @ports[p_u64].unit_attention = true
    @ports[p_u64].media_changed = true
    @ports[p_u64].set_sense!(SENSE_NOT_READY, 0x3A_u8, 0x00_u8)
    Ok(Unit)
  end

  # Dynamically insert an ISO/image into an ATAPI CD-ROM port (for HyperionCtl vm.media_insert)
  pub def insert_port!(port_idx: UInt32, path: StrView) -> Result[Unit, String]
    p_u64 = port_idx.to_u64
    return Err("AHCI port #{port_idx} out of range (0..3)") unless ahci_port_valid?(p_u64)
    if !@ports[p_u64].is_atapi?
      return Err("AHCI port #{port_idx} is not an ATAPI CD-ROM drive")
    end
    return Err("AHCI port #{port_idx}: empty ISO path") if path.empty?

    img = match qcow2.BlockImage.open(path, true)
      when Ok(b) then b
      when Err(e) then return Err("AHCI port #{port_idx}: #{e}")
    end
    img_size = img.size_bytes

    @ports[p_u64].close_image!
    @ports[p_u64].image = take img
    @ports[p_u64].file_path = path.to_string
    @ports[p_u64].size_bytes = img_size
    @ports[p_u64].ejected = false
    @ports[p_u64].locked = false
    @ports[p_u64].unit_attention = true
    @ports[p_u64].media_changed = true
    @ports[p_u64].set_sense!(SENSE_UNIT_ATTENTION, 0x28_u8, 0x00_u8)
    Ok(Unit)
  end

  # Describe all 4 ports for HyperionCtl (`vm.block_list`)
  pub def describe_ports -> Array[AhciPortInfo]
    out = Array[AhciPortInfo].new
    i = 0_u64
    while i < @ports.size
      kind_str = match @ports[i].kind
        when AhciPortKind::SataDisk then "sata".to_string
        when AhciPortKind::AtapiCdrom then "cdrom".to_string
        when AhciPortKind::Empty then "empty".to_string
      end
      fmt_str = if @ports[i].media_present?
        @ports[i].image.format_name.to_string
      else
        "".to_string
      end
      sectors = if @ports[i].is_sata?
        @ports[i].total_sata_sectors
      elsif @ports[i].is_atapi?
        @ports[i].total_atapi_blocks
      else
        0_u64
      end
      out.push!(AhciPortInfo.new(
        port: @ports[i].index,
        device: "ahci-#{@ports[i].index}",
        kind: take kind_str,
        format: take fmt_str,
        removable: @ports[i].is_atapi?,
        locked: @ports[i].locked,
        inserted: @ports[i].media_present?,
        file: @ports[i].file_path.to_string,
        readonly: @ports[i].readonly,
        size_bytes: @ports[i].size_bytes,
        sectors: sectors
      ))
      i += 1_u64
    end
    out
  end

  # ==========================================================================
  # Interrupt & HBA Reset Management
  # ==========================================================================

  def update_hba_is!
    i = 0_u64
    while i < @ports.size
      if (@ports[i].is_reg & @ports[i].ie_reg) != 0_u32
        @hba_is = @hba_is | (1_u32 << i.to_u32)
      end
      i += 1_u64
    end
  end

  def hba_reset!
    @ghc = AHCI_GHC_AE
    @hba_is = 0_u32
    i = 0_u64
    while i < @ports.size
      @ports[i].reset_registers!
      i += 1_u64
    end
  end

  # ==========================================================================
  # MMIO Register Read / Write
  # ==========================================================================

  def read_reg32(reg_off: UInt64) -> UInt32
    if reg_off < AHCI_PORT_BASE
      if reg_off == AHCI_REG_CAP
        AHCI_CAP_VAL
      elsif reg_off == AHCI_REG_GHC
        @ghc | AHCI_GHC_AE
      elsif reg_off == AHCI_REG_IS
        @hba_is
      elsif reg_off == AHCI_REG_PI
        AHCI_PI_4PORTS
      elsif reg_off == AHCI_REG_VS
        AHCI_VS_1_3_1
      elsif reg_off == AHCI_REG_CAP2
        AHCI_CAP2_VAL
      elsif reg_off == AHCI_REG_BOHC
        @bohc
      else
        0_u32
      end
    elsif ahci_is_port_reg?(reg_off)
      p = ahci_port_index(reg_off)
      pr = ahci_port_reg_offset(reg_off)
      if pr == PORT_REG_CLB
        @ports[p].clb
      elsif pr == PORT_REG_CLBU
        @ports[p].clbu
      elsif pr == PORT_REG_FB
        @ports[p].fb
      elsif pr == PORT_REG_FBU
        @ports[p].fbu
      elsif pr == PORT_REG_IS
        @ports[p].is_reg
      elsif pr == PORT_REG_IE
        @ports[p].ie_reg
      elsif pr == PORT_REG_CMD
        @ports[p].cmd_reg
      elsif pr == PORT_REG_TFD
        @ports[p].tfd
      elsif pr == PORT_REG_SIG
        @ports[p].sig
      elsif pr == PORT_REG_SSTS
        @ports[p].ssts
      elsif pr == PORT_REG_SCTL
        @ports[p].sctl
      elsif pr == PORT_REG_SERR
        @ports[p].serr
      elsif pr == PORT_REG_SACT
        @ports[p].sact
      elsif pr == PORT_REG_CI
        @ports[p].ci
      else
        0_u32
      end
    else
      0_u32
    end
  end

  pub def mmio_read(addr: UInt64, len: UInt32) -> UInt64
    return 0_u64 unless contains?(addr)
    off = addr - @base_gpa
    aligned = off & 0xFFFF_FFFC_u64
    shift = (off & 3_u64) * 8_u64
    lo = read_reg32(aligned).to_u64
    if len == 8_u32 && shift == 0_u64
      hi = read_reg32(aligned + 4_u64).to_u64
      lo | (hi << 32_u64)
    elsif len == 1_u32
      (lo >> shift) & 0xFF_u64
    elsif len == 2_u32
      (lo >> shift) & 0xFFFF_u64
    else
      (lo >> shift) & 0xFFFF_FFFF_u64
    end
  end

  def write_reg32!(reg_off: UInt64, val: UInt32)
    if reg_off < AHCI_PORT_BASE
      if reg_off == AHCI_REG_GHC
        if (val & AHCI_GHC_HR) != 0_u32
          hba_reset!
        else
          # CAP.SAM=1 keeps AE permanently set; only IE is writable
          @ghc = AHCI_GHC_AE | (val & AHCI_GHC_IE)
        end
      elsif reg_off == AHCI_REG_IS
        @hba_is = @hba_is & (val ^ 0xFFFF_FFFF_u32)
        update_hba_is!
      elsif reg_off == AHCI_REG_BOHC
        # Immediately grant OS ownership (OOS=1, BOS=0, BB=0)
        @bohc = (val & 0x0000_000E_u32) | 0x0000_0002_u32
      end
      return
    end

    return unless ahci_is_port_reg?(reg_off)
    p = ahci_port_index(reg_off)
    pr = ahci_port_reg_offset(reg_off)

    if pr == PORT_REG_CLB
      @ports[p].clb = val & 0xFFFF_FC00_u32
    elsif pr == PORT_REG_CLBU
      @ports[p].clbu = val
    elsif pr == PORT_REG_FB
      @ports[p].fb = val & 0xFFFF_FF00_u32
    elsif pr == PORT_REG_FBU
      @ports[p].fbu = val
    elsif pr == PORT_REG_IS
      @ports[p].is_reg = @ports[p].is_reg & (val ^ 0xFFFF_FFFF_u32)
      # If port has no more active enabled interrupts, allow HBA.IS bit to clear on W1C
      update_hba_is!
    elsif pr == PORT_REG_IE
      @ports[p].ie_reg = val
      update_hba_is!
    elsif pr == PORT_REG_CMD
      # Writable bits: ST(0), SUD(1), POD(2), FRE(4), ATAPI(24), DLAE(25), ALPE(26), ASP(27)
      wr_mask: UInt32 = 0x0F00_0017_u32
      new_cmd = (@ports[p].cmd_reg & (wr_mask ^ 0xFFFF_FFFF_u32)) | (val & wr_mask)
      # Update RO status mirrors FR (bit 14) and CR (bit 15)
      if (new_cmd & PORT_CMD_FRE) != 0_u32
        new_cmd = new_cmd | PORT_CMD_FR
      else
        new_cmd = new_cmd & (PORT_CMD_FR ^ 0xFFFF_FFFF_u32)
      end
      if (new_cmd & PORT_CMD_ST) != 0_u32
        new_cmd = new_cmd | PORT_CMD_CR
      else
        new_cmd = new_cmd & (PORT_CMD_CR ^ 0xFFFF_FFFF_u32)
        @ports[p].ci = 0_u32
        @ports[p].sact = 0_u32
        @ports[p].async_io_in_flight = false
        @ports[p].async_io_gen += 1_u64
      end
      # Command List Override (CLO, bit 3): clears BSY & DRQ then self-clears
      if (val & PORT_CMD_CLO) != 0_u32
        @ports[p].tfd = @ports[p].tfd & (0x0000_0088_u32 ^ 0xFFFF_FFFF_u32)
      end
      # ICC (bits 31:28) self-clears to 0 (no-op / idle)
      @ports[p].cmd_reg = new_cmd & 0x0FFF_FFFF_u32
    elsif pr == PORT_REG_SCTL
      @ports[p].sctl = val
      det = val & 0x0000_000F_u32
      if det == 1_u32
        # COMRESET asserted
        @ports[p].in_reset = true
        @ports[p].ssts = 0_u32
        @ports[p].ci = 0_u32
        @ports[p].sact = 0_u32
        @ports[p].async_io_in_flight = false
        @ports[p].async_io_gen += 1_u64
      elsif det == 4_u32
        # Interface disabled
        @ports[p].in_reset = false
        @ports[p].ssts = 0_u32
      elsif det == 0_u32 && @ports[p].in_reset
        # COMRESET released -> bring link back up & re-post signature FIS
        @ports[p].in_reset = false
        @ports[p].initial_fis_posted = false
        @ports[p].reset_link_state!
        if @ports[p].attached?
          @ports[p].serr = @ports[p].serr | 0x0001_0000_u32 # DIAG.N (PhyRdy change)
        end
      end
    elsif pr == PORT_REG_SERR
      @ports[p].serr = @ports[p].serr & (val ^ 0xFFFF_FFFF_u32)
    elsif pr == PORT_REG_SACT
      @ports[p].sact = @ports[p].sact | val
    elsif pr == PORT_REG_CI
      @ports[p].ci = @ports[p].ci | val
    end
  end

  # Register-only write (call `process_pending!(mut mem)` afterward to execute DMA)
  pub def mmio_write_reg!(addr: UInt64, len: UInt32, val: UInt64)
    return unless contains?(addr)
    off = addr - @base_gpa
    aligned = off & 0xFFFF_FFFC_u64
    if len == 8_u32 && (off & 3_u64) == 0_u64
      write_reg32!(aligned, (val & 0xFFFF_FFFF_u64).to_u32)
      write_reg32!(aligned + 4_u64, ((val >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
    elsif len == 4_u32
      write_reg32!(aligned, (val & 0xFFFF_FFFF_u64).to_u32)
    elsif len == 1_u32 || len == 2_u32
      shift = (off & 3_u64) * 8_u64
      mask: UInt32 = if len == 1_u32 then 0xFF_u32 else 0xFFFF_u32 end
      cur = read_reg32(aligned)
      # For W1C registers (HBA.IS, PxIS, PxSERR), only write the targeted byte/word bits
      is_w1c = (aligned == AHCI_REG_IS) ||
               (ahci_is_port_reg?(aligned) &&
                 (ahci_port_reg_offset(aligned) == PORT_REG_IS || ahci_port_reg_offset(aligned) == PORT_REG_SERR))
      if is_w1c
        write_reg32!(aligned, ((val.to_u32 & mask) << shift.to_u32))
      else
        merged = (cur & ((mask << shift.to_u32) ^ 0xFFFF_FFFF_u32)) | ((val.to_u32 & mask) << shift.to_u32)
        write_reg32!(aligned, merged)
      end
    end
  end

  # Standard MMIO write with GuestMemory so issued AHCI commands complete synchronously
  pub def mmio_write!(addr: UInt64, len: UInt32, val: UInt64, mut mem: memory.GuestMemory)
    mmio_write_reg!(addr, len, val)
    _ = process_pending!(mut mem)
  end

  # MMIO write that defers SATA disk read/write/flush syscalls for lock-free execution outside mtx_box[0].
  pub def mmio_write_defer_io!(addr: UInt64, len: UInt32, val: UInt64, mut mem: memory.GuestMemory, allow_defer: Bool) -> PendingAhciIo
    mmio_write_reg!(addr, len, val)
    (_, pend) = process_pending_defer_io!(mut mem, allow_defer)
    take pend
  end

  # Process pending initial D2H signature FIS posts and issued command slots, optionally deferring
  # heavy SATA disk pread/pwrite/fdatasync syscalls into a returned `PendingAhciIo`.
  pub def process_pending_defer_io!(mut mem: memory.GuestMemory, allow_defer: Bool) -> (Bool, PendingAhciIo)
    did_work = false
    p = 0_u64
    while p < @ports.size
      # Post initial signature D2H FIS once FRE is enabled and FB is valid
      if @ports[p].attached? && !@ports[p].initial_fis_posted && ((@ports[p].cmd_reg & PORT_CMD_FRE) != 0_u32)
        fb = @ports[p].fb_gpa
        if fb != 0_u64
          post_signature_fis!(p, mut mem, false)
          @ports[p].initial_fis_posted = true
          did_work = true
        end
      end

      # Execute issued command slots when ST is active and no unlocked I/O is already in flight on this port
      if ((@ports[p].cmd_reg & PORT_CMD_ST) != 0_u32) && (@ports[p].ci != 0_u32) && !@ports[p].async_io_in_flight
        slot = 0_u64
        while slot < AHCI_MAX_SLOTS
          bit: UInt32 = 1_u32 << slot.to_u32
          if (@ports[p].ci & bit) != 0_u32
            # Record Current Command Slot (CCS, bits 12:8 of PxCMD)
            @ports[p].cmd_reg = (@ports[p].cmd_reg & (0x0000_1F00_u32 ^ 0xFFFF_FFFF_u32)) | (slot.to_u32 << 8_u32)
            pend = execute_slot_defer!(p, slot, mut mem, allow_defer)
            if pend.active
              update_hba_is!
              return (did_work, take pend)
            end
            @ports[p].ci = @ports[p].ci & (bit ^ 0xFFFF_FFFF_u32)
            @commands_completed += 1_u64
            did_work = true
          end
          slot += 1_u64
        end
        update_hba_is!
      end
      p += 1_u64
    end
    (did_work, PendingAhciIo.empty)
  end

  # Process any pending initial D2H signature FIS posts and issued command slots synchronously
  pub def process_pending!(mut mem: memory.GuestMemory) -> Bool
    (did_work, _) = process_pending_defer_io!(mut mem, false)
    did_work
  end

  # Completes a deferred AHCI SATA read/write/flush after its host syscall finishes outside mtx_box[0].
  pub def complete_pending_io!(io: PendingAhciIo, io_ok: Bool, mut mem: memory.GuestMemory) -> Bool
    return false if !io.active || !ahci_port_valid?(io.port_idx) || io.slot_idx >= AHCI_MAX_SLOTS
    p = io.port_idx
    if io_ok && io.op == AHCI_IO_OP_WRITE
      si = 0_u64
      while si < io.segs.size
        @ports[p].image.hdi_mark_dirty_range!(io.segs[si].disk_off, io.segs[si].len)
        si += 1_u64
      end
    end
    # If the guest reset/stopped the port while unlocked I/O was running, do not post stale FIS/IRQ.
    if @ports[p].async_io_gen != io.io_gen
      return false
    end
    @ports[p].async_io_in_flight = false

    if io.op == AHCI_IO_OP_READ
      transferred = if io_ok then io.total_bytes else 0_u64 end
      guest_write_u32!(mut mem, io.hdr_gpa + 4_u64, transferred.to_u32)
      @bytes_read += transferred
      if io.ioc_triggered
        @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
      end
      if !io_ok
        post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
      else
        if io.is_pio
          tc = if transferred > 65535_u64 then 512_u16 else transferred.to_u16 end
          post_pio_setup_fis!(p, mut mem, ATA_STS_READY | ATA_STS_DRQ, ATA_STS_READY, 0_u8, tc, true, true)
        end
        post_ok_d2h!(p, mut mem)
      end
    elsif io.op == AHCI_IO_OP_WRITE
      transferred = if io_ok then io.total_bytes else 0_u64 end
      guest_write_u32!(mut mem, io.hdr_gpa + 4_u64, transferred.to_u32)
      @bytes_written += transferred
      if io.ioc_triggered
        @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
      end
      if !io_ok
        post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
      else
        if io.is_pio
          tc = if transferred > 65535_u64 then 512_u16 else transferred.to_u16 end
          post_pio_setup_fis!(p, mut mem, ATA_STS_READY | ATA_STS_DRQ, ATA_STS_READY, 0_u8, tc, false, true)
        end
        post_ok_d2h!(p, mut mem)
      end
    elsif io.op == AHCI_IO_OP_FLUSH
      if io_ok
        post_ok_d2h!(p, mut mem)
      else
        post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
      end
    end

    bit: UInt32 = 1_u32 << io.slot_idx.to_u32
    @ports[p].ci = @ports[p].ci & (bit ^ 0xFFFF_FFFF_u32)
    @commands_completed += 1_u64
    update_hba_is!
    true
  end

  pub def port_hdi_needs_superblock_commit?(p: UInt64) -> Bool
    return false unless ahci_port_valid?(p)
    @ports[p].image.hdi_needs_superblock_commit?
  end

  pub def port_hdi_stage_bitmaps_for_sync!(p: UInt64) -> Int32
    return -1_i32 unless ahci_port_valid?(p)
    @ports[p].image.hdi_stage_bitmaps_for_sync!
  end

  pub def port_hdi_stage_superblock_slot_for_sync!(p: UInt64) -> Int32
    return -1_i32 unless ahci_port_valid?(p)
    @ports[p].image.hdi_stage_superblock_slot_for_sync!
  end

  pub def port_async_io_in_flight?(p: UInt64) -> Bool
    return false unless ahci_port_valid?(p)
    @ports[p].async_io_in_flight
  end

  # ==========================================================================
  # Received FIS Construction (D2H Register FIS & PIO Setup FIS)
  # ==========================================================================

  def post_d2h_fis!(
    p: UInt64,
    mut mem: memory.GuestMemory,
    status: UInt8,
    error: UInt8,
    lba0: UInt8,
    lba1: UInt8,
    lba2: UInt8,
    device: UInt8,
    lba3: UInt8,
    lba4: UInt8,
    lba5: UInt8,
    count_lo: UInt8,
    count_hi: UInt8,
    raise_irq: Bool
  )
    @ports[p].tfd = (error.to_u32 << 8_u32) | status.to_u32

    if ((@ports[p].cmd_reg & PORT_CMD_FRE) != 0_u32) && @ports[p].fb_gpa != 0_u64
      match mem.host_ptr_for_gpa(@ports[p].fb_gpa + 0x40_u64, 20_u64)
        when Some(ptr)
          kvm_abi.mem_zero(ptr, 0_u64, 20_u64)
          kvm_abi.mem_write_u8(ptr, 0_u64, FIS_TYPE_REG_D2H)
          kvm_abi.mem_write_u8(ptr, 1_u64, if raise_irq then 0x40_u8 else 0x00_u8 end)
          kvm_abi.mem_write_u8(ptr, 2_u64, status)
          kvm_abi.mem_write_u8(ptr, 3_u64, error)
          kvm_abi.mem_write_u8(ptr, 4_u64, lba0)
          kvm_abi.mem_write_u8(ptr, 5_u64, lba1)
          kvm_abi.mem_write_u8(ptr, 6_u64, lba2)
          kvm_abi.mem_write_u8(ptr, 7_u64, device)
          kvm_abi.mem_write_u8(ptr, 8_u64, lba3)
          kvm_abi.mem_write_u8(ptr, 9_u64, lba4)
          kvm_abi.mem_write_u8(ptr, 10_u64, lba5)
          kvm_abi.mem_write_u8(ptr, 11_u64, 0_u8)
          kvm_abi.mem_write_u8(ptr, 12_u64, count_lo)
          kvm_abi.mem_write_u8(ptr, 13_u64, count_hi)
        when None then nil
      end
    end

    if raise_irq
      @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DHRS
    end
    if (status & ATA_STS_ERR) != 0_u8
      @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_TFES
    end
  end

  def post_pio_setup_fis!(
    p: UInt64,
    mut mem: memory.GuestMemory,
    status: UInt8,
    e_status: UInt8,
    error: UInt8,
    transfer_count: UInt16,
    device_to_host: Bool,
    raise_irq: Bool
  )
    if ((@ports[p].cmd_reg & PORT_CMD_FRE) != 0_u32) && @ports[p].fb_gpa != 0_u64
      match mem.host_ptr_for_gpa(@ports[p].fb_gpa + 0x20_u64, 20_u64)
        when Some(ptr)
          kvm_abi.mem_zero(ptr, 0_u64, 20_u64)
          flags: UInt8 = (if raise_irq then 0x40_u8 else 0x00_u8 end) | (if device_to_host then 0x20_u8 else 0x00_u8 end)
          kvm_abi.mem_write_u8(ptr, 0_u64, FIS_TYPE_PIO_SETUP)
          kvm_abi.mem_write_u8(ptr, 1_u64, flags)
          kvm_abi.mem_write_u8(ptr, 2_u64, status)
          kvm_abi.mem_write_u8(ptr, 3_u64, error)
          kvm_abi.mem_write_u8(ptr, 7_u64, 0x40_u8)
          kvm_abi.mem_write_u8(ptr, 15_u64, e_status)
          kvm_abi.mem_write_u8(ptr, 16_u64, (transfer_count & 0xFF_u16).to_u8)
          kvm_abi.mem_write_u8(ptr, 17_u64, ((transfer_count >> 8_u16) & 0xFF_u16).to_u8)
        when None then nil
      end
    end
    if raise_irq
      @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_PSS
    end
  end

  def post_signature_fis!(p: UInt64, mut mem: memory.GuestMemory, raise_irq: Bool)
    if @ports[p].is_sata?
      @ports[p].sig = AHCI_SIG_SATA
      post_d2h_fis!(p, mut mem, ATA_STS_READY, 0x01_u8, 0x01_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0_u8, 0_u8, 0_u8, 0x01_u8, 0_u8, raise_irq)
    elsif @ports[p].is_atapi?
      @ports[p].sig = AHCI_SIG_ATAPI
      post_d2h_fis!(p, mut mem, ATA_STS_DRDY, 0x01_u8, 0x01_u8, 0x14_u8, 0xEB_u8, 0x00_u8, 0_u8, 0_u8, 0_u8, 0x01_u8, 0_u8, raise_irq)
    end
  end

  def post_ok_d2h!(p: UInt64, mut mem: memory.GuestMemory, count_lo: UInt8 = 0_u8)
    post_d2h_fis!(p, mut mem, ATA_STS_READY, 0x00_u8, 0_u8, 0_u8, 0_u8, 0x40_u8, 0_u8, 0_u8, 0_u8, count_lo, 0_u8, true)
  end

  def post_err_d2h!(p: UInt64, mut mem: memory.GuestMemory, err: UInt8, lbam: UInt8 = 0_u8, lbah: UInt8 = 0_u8)
    post_d2h_fis!(p, mut mem, ATA_STS_READY | ATA_STS_ERR, err, 0_u8, lbam, lbah, 0x40_u8, 0_u8, 0_u8, 0_u8, 0_u8, 0_u8, true)
  end

  # ==========================================================================
  # PRDT Scatter-Gather DMA Engine (Works Across Low <3 GiB & High >=4 GiB RAM)
  # ==========================================================================

  # Write a host byte buffer into guest PRDT scatter-gather segments
  def prdt_write_buf!(
    mut mem: memory.GuestMemory,
    ctba: UInt64,
    prdtl: UInt64,
    src: Array[UInt8],
    max_len: UInt64
  ) -> PrdtTransferResult
    want = if src.size < max_len then src.size else max_len end
    written = 0_u64
    ioc_hit = false
    i = 0_u64
    limit = if prdtl <= AHCI_MAX_PRDT_ENTRIES then prdtl else AHCI_MAX_PRDT_ENTRIES end

    while i < limit && written < want
      ent_gpa = ctba + ahci_prdt_entry_offset(i)
      dba_lo = match guest_read_u32(mem, ent_gpa)
        when Some(v) then v
        when None then return PrdtTransferResult.new(bytes_transferred: written, ioc_triggered: ioc_hit, ok: false)
      end
      dba_hi = match guest_read_u32(mem, ent_gpa + 4_u64)
        when Some(v) then v
        when None then return PrdtTransferResult.new(bytes_transferred: written, ioc_triggered: ioc_hit, ok: false)
      end
      dbc_i = match guest_read_u32(mem, ent_gpa + 12_u64)
        when Some(v) then v
        when None then return PrdtTransferResult.new(bytes_transferred: written, ioc_triggered: ioc_hit, ok: false)
      end

      dba = (dba_hi.to_u64 << 32_u64) | (dba_lo.to_u64 & 0xFFFF_FFFE_u64)
      seg_len = ahci_prdt_byte_count((dbc_i & 0x003F_FFFF_u32).to_u64)
      if (dbc_i & 0x8000_0000_u32) != 0_u32
        ioc_hit = true
      end

      rem = want - written
      n = if rem < seg_len then rem else seg_len end
      if !guest_copy_out!(mut mem, dba, kvm_abi.ptr_offset(src.as_ptr, written), n)
        return PrdtTransferResult.new(bytes_transferred: written, ioc_triggered: ioc_hit, ok: false)
      end
      written += n
      i += 1_u64
    end

    PrdtTransferResult.new(bytes_transferred: written, ioc_triggered: ioc_hit, ok: true)
  end

  # Stream directly from port's BlockImage (raw or QCOW2) into guest PRDT scatter-gather buffers
  def prdt_dma_read_port!(
    p: UInt64,
    mut mem: memory.GuestMemory,
    ctba: UInt64,
    prdtl: UInt64,
    file_off: UInt64,
    total_bytes: UInt64
  ) -> PrdtTransferResult
    transferred = 0_u64
    ioc_hit = false
    i = 0_u64
    limit = if prdtl <= AHCI_MAX_PRDT_ENTRIES then prdtl else AHCI_MAX_PRDT_ENTRIES end

    while i < limit && transferred < total_bytes
      ent_gpa = ctba + ahci_prdt_entry_offset(i)
      dba_lo = match guest_read_u32(mem, ent_gpa)
        when Some(v) then v
        when None then return PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: false)
      end
      dba_hi = match guest_read_u32(mem, ent_gpa + 4_u64)
        when Some(v) then v
        when None then return PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: false)
      end
      dbc_i = match guest_read_u32(mem, ent_gpa + 12_u64)
        when Some(v) then v
        when None then return PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: false)
      end

      dba = (dba_hi.to_u64 << 32_u64) | (dba_lo.to_u64 & 0xFFFF_FFFE_u64)
      seg_len = ahci_prdt_byte_count((dbc_i & 0x003F_FFFF_u32).to_u64)
      if (dbc_i & 0x8000_0000_u32) != 0_u32
        ioc_hit = true
      end

      rem = total_bytes - transferred
      chunk_len = if rem < seg_len then rem else seg_len end
      dst_ptr = match mem.host_ptr_for_gpa(dba, chunk_len)
        when Some(ptr) then ptr
        when None then return PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: false)
      end

      if !@ports[p].image.pread_into_ptr!(file_off + transferred, dst_ptr, chunk_len)
        return PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: false)
      end

      transferred += chunk_len
      i += 1_u64
    end

    PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: true)
  end

  # Stream directly from guest PRDT scatter-gather buffers into port's BlockImage (raw or QCOW2 CoW)
  def prdt_dma_write_port!(
    p: UInt64,
    mut mem: memory.GuestMemory,
    ctba: UInt64,
    prdtl: UInt64,
    file_off: UInt64,
    total_bytes: UInt64
  ) -> PrdtTransferResult
    transferred = 0_u64
    ioc_hit = false
    i = 0_u64
    limit = if prdtl <= AHCI_MAX_PRDT_ENTRIES then prdtl else AHCI_MAX_PRDT_ENTRIES end

    while i < limit && transferred < total_bytes
      ent_gpa = ctba + ahci_prdt_entry_offset(i)
      dba_lo = match guest_read_u32(mem, ent_gpa)
        when Some(v) then v
        when None then return PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: false)
      end
      dba_hi = match guest_read_u32(mem, ent_gpa + 4_u64)
        when Some(v) then v
        when None then return PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: false)
      end
      dbc_i = match guest_read_u32(mem, ent_gpa + 12_u64)
        when Some(v) then v
        when None then return PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: false)
      end

      dba = (dba_hi.to_u64 << 32_u64) | (dba_lo.to_u64 & 0xFFFF_FFFE_u64)
      seg_len = ahci_prdt_byte_count((dbc_i & 0x003F_FFFF_u32).to_u64)
      if (dbc_i & 0x8000_0000_u32) != 0_u32
        ioc_hit = true
      end

      rem = total_bytes - transferred
      chunk_len = if rem < seg_len then rem else seg_len end
      src_ptr = match mem.host_ptr_for_gpa(dba, chunk_len)
        when Some(ptr) then ptr
        when None then return PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: false)
      end

      if !@ports[p].image.pwrite_from_ptr!(file_off + transferred, src_ptr, chunk_len)
        return PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: false)
      end

      transferred += chunk_len
      i += 1_u64
    end

    PrdtTransferResult.new(bytes_transferred: transferred, ioc_triggered: ioc_hit, ok: true)
  end

  # Collect validated host RawPtr scatter-gather segments from guest PRDT for lock-free pread/pwrite.
  def collect_prdt_segs(
    mem: memory.GuestMemory,
    ctba: UInt64,
    prdtl: UInt64,
    file_off: UInt64,
    total_bytes: UInt64
  ) -> (UInt64, Bool, Bool, Array[PendingAhciSeg])
    segs = Array[PendingAhciSeg].new
    collected = 0_u64
    ioc_hit = false
    i = 0_u64
    limit = if prdtl <= AHCI_MAX_PRDT_ENTRIES then prdtl else AHCI_MAX_PRDT_ENTRIES end

    while i < limit && collected < total_bytes
      ent_gpa = ctba + ahci_prdt_entry_offset(i)
      dba_lo = match guest_read_u32(mem, ent_gpa)
        when Some(v) then v
        when None then return (collected, ioc_hit, false, take segs)
      end
      dba_hi = match guest_read_u32(mem, ent_gpa + 4_u64)
        when Some(v) then v
        when None then return (collected, ioc_hit, false, take segs)
      end
      dbc_i = match guest_read_u32(mem, ent_gpa + 12_u64)
        when Some(v) then v
        when None then return (collected, ioc_hit, false, take segs)
      end

      dba = (dba_hi.to_u64 << 32_u64) | (dba_lo.to_u64 & 0xFFFF_FFFE_u64)
      seg_len = ahci_prdt_byte_count((dbc_i & 0x003F_FFFF_u32).to_u64)
      if (dbc_i & 0x8000_0000_u32) != 0_u32
        ioc_hit = true
      end

      rem = total_bytes - collected
      chunk_len = if rem < seg_len then rem else seg_len end
      host_ptr = match mem.host_ptr_for_gpa(dba, chunk_len)
        when Some(ptr) then ptr
        when None then return (collected, ioc_hit, false, take segs)
      end

      segs.push!(PendingAhciSeg.new(disk_off: file_off + collected, host_ptr: host_ptr, len: chunk_len))
      collected += chunk_len
      i += 1_u64
    end

    (collected, ioc_hit, true, take segs)
  end

  # ==========================================================================
  # Command Slot Dispatcher
  # ==========================================================================

  def execute_slot_defer!(p: UInt64, slot: UInt64, mut mem: memory.GuestMemory, allow_defer: Bool) -> PendingAhciIo
    return PendingAhciIo.empty unless ahci_port_valid?(p) && slot < AHCI_MAX_SLOTS
    hdr_gpa = @ports[p].clb_gpa + ahci_cmd_slot_offset(slot)
    dw0 = match guest_read_u32(mem, hdr_gpa)
      when Some(v) then v
      when None then return PendingAhciIo.empty
    end
    ctba_lo = match guest_read_u32(mem, hdr_gpa + 8_u64)
      when Some(v) then v
      when None then return PendingAhciIo.empty
    end
    ctba_hi = match guest_read_u32(mem, hdr_gpa + 12_u64)
      when Some(v) then v
      when None then return PendingAhciIo.empty
    end

    prdtl = ((dw0 >> 16_u32) & 0xFFFF_u32).to_u64
    is_atapi_hdr = (dw0 & 0x0020_u32) != 0_u32
    ctba = (ctba_hi.to_u64 << 32_u64) | (ctba_lo.to_u64 & 0xFFFF_FF80_u64)

    # Clear PRDBC initially
    guest_write_u32!(mut mem, hdr_gpa + 4_u64, 0_u32)

    if !@ports[p].attached?
      post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
      return PendingAhciIo.empty
    end

    cfis = Array[UInt8].new
    if !guest_copy_in!(mem, ctba, mut cfis, 20_u64)
      post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
      return PendingAhciIo.empty
    end
    return PendingAhciIo.empty if cfis.size < 16_u64
    return PendingAhciIo.empty unless cfis[0] == FIS_TYPE_REG_H2D

    # Control Register H2D FIS (C bit = 0): Software Reset (SRST) sequence!
    if (cfis[1] & 0x80_u8) == 0_u8
      srst = (cfis[15] & 0x04_u8) != 0_u8
      if !srst
        # SRST de-asserted -> complete soft reset and post signature D2H FIS
        @ports[p].reset_link_state!
        post_signature_fis!(p, mut mem, true)
      end
      return PendingAhciIo.empty
    end

    cmd = cfis[2]
    if cmd == ATA_CMD_DEVICE_RESET
      @ports[p].reset_link_state!
      post_signature_fis!(p, mut mem, true)
      return PendingAhciIo.empty
    end

    if @ports[p].is_atapi?
      execute_atapi_ata_cmd!(p, hdr_gpa, ctba, prdtl, is_atapi_hdr, cfis, mut mem)
      PendingAhciIo.empty
    else
      execute_sata_cmd_defer!(p, slot, hdr_gpa, ctba, prdtl, cfis, mut mem, allow_defer)
    end
  end

  # ==========================================================================
  # SATA Disk ATA Command Engine
  # ==========================================================================

  def build_sata_identify(p: UInt64) -> Array[UInt8]
    id = Array[UInt8].new
    id.resize!(512_u64)
    total_sec = @ports[p].total_sata_sectors
    lba28_sec = if total_sec > 0x0FFF_FFFF_u64 then 0x0FFF_FFFF_u64 else total_sec end
    chs_sec = if total_sec > 16_514_064_u64 then 16_514_064_u64 else total_sec end

    ata_put_word!(mut id, 0_u64, 0x0040_u16)  # Fixed non-removable disk
    ata_put_word!(mut id, 1_u64, 16383_u16)   # Logical cylinders
    ata_put_word!(mut id, 3_u64, 16_u16)      # Logical heads
    ata_put_word!(mut id, 6_u64, 63_u16)      # Logical sectors/track
    ata_put_string!(mut id, 10_u64, 10_u64, "HYP0000000000000000#{@ports[p].index}")
    ata_put_string!(mut id, 23_u64, 4_u64, "1.0     ")
    ata_put_string!(mut id, 27_u64, 20_u64, "HYPERION AHCI SATA")
    ata_put_word!(mut id, 47_u64, 0x8010_u16) # Max 16 sectors/DRQ multiple
    ata_put_word!(mut id, 49_u64, 0x0F00_u16) # DMA + LBA + IORDY
    ata_put_word!(mut id, 53_u64, 0x0007_u16) # Words 54-58, 64-70, 88 valid
    ata_put_word!(mut id, 54_u64, 16383_u16)
    ata_put_word!(mut id, 55_u64, 16_u16)
    ata_put_word!(mut id, 56_u64, 63_u16)
    put_le32!(mut id, 57_u64 * 2_u64, chs_sec.to_u32)
    ata_put_word!(mut id, 59_u64, 0x0100_u16 | @ports[p].multiple_sectors.to_u16)
    put_le32!(mut id, 60_u64 * 2_u64, lba28_sec.to_u32)
    ata_put_word!(mut id, 63_u64, 0x0407_u16) # MDMA 0..2, MDMA 2 active
    ata_put_word!(mut id, 64_u64, 0x0003_u16) # PIO 3..4
    ata_put_word!(mut id, 65_u64, 120_u16)
    ata_put_word!(mut id, 66_u64, 120_u16)
    ata_put_word!(mut id, 67_u64, 120_u16)
    ata_put_word!(mut id, 68_u64, 120_u16)
    ata_put_word!(mut id, 75_u64, 0x0000_u16) # Queue depth = 1 (NCQ off)
    ata_put_word!(mut id, 76_u64, 0x000E_u16) # SATA Gen1/Gen2/Gen3
    ata_put_word!(mut id, 80_u64, 0x03F0_u16) # ATA/ATAPI-4 .. ACS-2
    ata_put_word!(mut id, 82_u64, 0x7420_u16) # Write cache, PM, look-ahead
    ata_put_word!(mut id, 83_u64, 0x7400_u16) # LBA48 + FLUSH CACHE/EXT
    ata_put_word!(mut id, 84_u64, 0x4000_u16)
    ata_put_word!(mut id, 85_u64, 0x7420_u16)
    ata_put_word!(mut id, 86_u64, 0xB400_u16) # LBA48 enabled
    ata_put_word!(mut id, 87_u64, 0x4000_u16)
    ata_put_word!(mut id, 88_u64, 0x407F_u16) # UDMA 0..6, UDMA 6 active
    ata_put_word!(mut id, 93_u64, 0x6001_u16)
    put_le64!(mut id, 100_u64 * 2_u64, total_sec) # LBA48 total sectors
    ata_put_word!(mut id, 106_u64, 0x4000_u16) # 512B logical/physical sectors
    ata_put_word!(mut id, 217_u64, 0x0001_u16) # Non-rotating SSD
    ata_finalize_identify_checksum!(mut id)
    id
  end

  def execute_sata_cmd_defer!(
    p: UInt64,
    slot: UInt64,
    hdr_gpa: UInt64,
    ctba: UInt64,
    prdtl: UInt64,
    cfis: Array[UInt8],
    mut mem: memory.GuestMemory,
    allow_defer: Bool
  ) -> PendingAhciIo
    cmd = cfis[2]
    lba28: UInt64 = cfis[4].to_u64 |
                    (cfis[5].to_u64 << 8_u64) |
                    (cfis[6].to_u64 << 16_u64) |
                    ((cfis[7] & 0x0F_u8).to_u64 << 24_u64)
    lba48: UInt64 = cfis[4].to_u64 |
                    (cfis[5].to_u64 << 8_u64) |
                    (cfis[6].to_u64 << 16_u64) |
                    (cfis[8].to_u64 << 24_u64) |
                    (cfis[9].to_u64 << 32_u64) |
                    (cfis[10].to_u64 << 40_u64)
    cnt8: UInt64 = if cfis[12] == 0_u8 then 256_u64 else cfis[12].to_u64 end
    cnt16_raw: UInt64 = cfis[12].to_u64 | (cfis[13].to_u64 << 8_u64)
    cnt16: UInt64 = if cnt16_raw == 0_u64 then 65536_u64 else cnt16_raw end
    total_sec = @ports[p].total_sata_sectors

    if cmd == ATA_CMD_IDENTIFY
      id_buf = build_sata_identify(p)
      res = prdt_write_buf!(mut mem, ctba, prdtl, id_buf, 512_u64)
      guest_write_u32!(mut mem, hdr_gpa + 4_u64, res.bytes_transferred.to_u32)
      if res.ioc_triggered
        @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
      end
      post_pio_setup_fis!(p, mut mem, ATA_STS_READY | ATA_STS_DRQ, ATA_STS_READY, 0_u8, 512_u16, true, true)
      post_ok_d2h!(p, mut mem)
    elsif cmd == ATA_CMD_IDENTIFY_PACKET
      # SATA disk must abort IDENTIFY PACKET DEVICE
      post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
    elsif cmd == ATA_CMD_READ_DMA || cmd == ATA_CMD_READ_SECTORS || cmd == ATA_CMD_READ_MULT ||
          cmd == ATA_CMD_READ_DMA_EXT || cmd == ATA_CMD_READ_SECTORS_EXT || cmd == ATA_CMD_READ_MULT_EXT
      is_ext = (cmd == ATA_CMD_READ_DMA_EXT || cmd == ATA_CMD_READ_SECTORS_EXT || cmd == ATA_CMD_READ_MULT_EXT)
      is_pio = (cmd == ATA_CMD_READ_SECTORS || cmd == ATA_CMD_READ_SECTORS_EXT ||
                cmd == ATA_CMD_READ_MULT || cmd == ATA_CMD_READ_MULT_EXT)
      lba = if is_ext then lba48 else lba28 end
      cnt = if is_ext then cnt16 else cnt8 end
      if !ahci_lba_range_valid?(lba, cnt, total_sec) || lba > 0x000F_FFFF_FFFF_u64 || !@ports[p].image.open?
        post_err_d2h!(p, mut mem, ATA_ERR_IDNF)
        return PendingAhciIo.empty
      end
      byte_off = ahci_sector_to_byte_offset(lba, AHCI_SECTOR_SIZE_SATA)
      byte_len = cnt * AHCI_SECTOR_SIZE_SATA
      direct_fd = @ports[p].image.direct_io_fd
      if allow_defer && direct_fd >= 0_i32 && byte_len > 0_u64
        (bytes_col, ioc_hit, col_ok, segs) = collect_prdt_segs(mem, ctba, prdtl, byte_off, byte_len)
        if !col_ok
          guest_write_u32!(mut mem, hdr_gpa + 4_u64, 0_u32)
          if ioc_hit
            @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
          end
          post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
          return PendingAhciIo.empty
        end
        if bytes_col == 0_u64
          guest_write_u32!(mut mem, hdr_gpa + 4_u64, 0_u32)
          if ioc_hit
            @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
          end
          if is_pio
            post_pio_setup_fis!(p, mut mem, ATA_STS_READY | ATA_STS_DRQ, ATA_STS_READY, 0_u8, 0_u16, true, true)
          end
          post_ok_d2h!(p, mut mem)
          return PendingAhciIo.empty
        end
        @ports[p].async_io_in_flight = true
        return PendingAhciIo.new(
          active: true,
          port_idx: p,
          slot_idx: slot,
          io_gen: @ports[p].async_io_gen,
          op: AHCI_IO_OP_READ,
          hdr_gpa: hdr_gpa,
          total_bytes: bytes_col,
          ioc_triggered: ioc_hit,
          is_pio: is_pio,
          data_fd: direct_fd,
          use_fdatasync: @ports[p].image.is_hdi?,
          segs: take segs
        )
      end
      res = prdt_dma_read_port!(p, mut mem, ctba, prdtl, byte_off, byte_len)
      guest_write_u32!(mut mem, hdr_gpa + 4_u64, res.bytes_transferred.to_u32)
      @bytes_read += res.bytes_transferred
      if res.ioc_triggered
        @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
      end
      if !res.ok
        post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
        return PendingAhciIo.empty
      end
      if is_pio
        tc = if res.bytes_transferred > 65535_u64 then 512_u16 else res.bytes_transferred.to_u16 end
        post_pio_setup_fis!(p, mut mem, ATA_STS_READY | ATA_STS_DRQ, ATA_STS_READY, 0_u8, tc, true, true)
      end
      post_ok_d2h!(p, mut mem)
    elsif cmd == ATA_CMD_WRITE_DMA || cmd == ATA_CMD_WRITE_SECTORS || cmd == ATA_CMD_WRITE_MULT ||
          cmd == ATA_CMD_WRITE_DMA_EXT || cmd == ATA_CMD_WRITE_SECTORS_EXT || cmd == ATA_CMD_WRITE_MULT_EXT
      if @ports[p].readonly || !@ports[p].image.open?
        post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
        return PendingAhciIo.empty
      end
      is_ext = (cmd == ATA_CMD_WRITE_DMA_EXT || cmd == ATA_CMD_WRITE_SECTORS_EXT || cmd == ATA_CMD_WRITE_MULT_EXT)
      is_pio = (cmd == ATA_CMD_WRITE_SECTORS || cmd == ATA_CMD_WRITE_SECTORS_EXT ||
                cmd == ATA_CMD_WRITE_MULT || cmd == ATA_CMD_WRITE_MULT_EXT)
      lba = if is_ext then lba48 else lba28 end
      cnt = if is_ext then cnt16 else cnt8 end
      if !ahci_lba_range_valid?(lba, cnt, total_sec) || lba > 0x000F_FFFF_FFFF_u64
        post_err_d2h!(p, mut mem, ATA_ERR_IDNF)
        return PendingAhciIo.empty
      end
      byte_off = ahci_sector_to_byte_offset(lba, AHCI_SECTOR_SIZE_SATA)
      byte_len = cnt * AHCI_SECTOR_SIZE_SATA
      direct_fd = @ports[p].image.direct_io_fd
      if allow_defer && direct_fd >= 0_i32 && byte_len > 0_u64
        (bytes_col, ioc_hit, col_ok, segs) = collect_prdt_segs(mem, ctba, prdtl, byte_off, byte_len)
        if !col_ok
          guest_write_u32!(mut mem, hdr_gpa + 4_u64, 0_u32)
          if ioc_hit
            @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
          end
          post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
          return PendingAhciIo.empty
        end
        if bytes_col == 0_u64
          guest_write_u32!(mut mem, hdr_gpa + 4_u64, 0_u32)
          if ioc_hit
            @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
          end
          if is_pio
            post_pio_setup_fis!(p, mut mem, ATA_STS_READY | ATA_STS_DRQ, ATA_STS_READY, 0_u8, 0_u16, false, true)
          end
          post_ok_d2h!(p, mut mem)
          return PendingAhciIo.empty
        end
        @ports[p].async_io_in_flight = true
        return PendingAhciIo.new(
          active: true,
          port_idx: p,
          slot_idx: slot,
          io_gen: @ports[p].async_io_gen,
          op: AHCI_IO_OP_WRITE,
          hdr_gpa: hdr_gpa,
          total_bytes: bytes_col,
          ioc_triggered: ioc_hit,
          is_pio: is_pio,
          data_fd: direct_fd,
          use_fdatasync: @ports[p].image.is_hdi?,
          segs: take segs
        )
      end
      res = prdt_dma_write_port!(p, mut mem, ctba, prdtl, byte_off, byte_len)
      guest_write_u32!(mut mem, hdr_gpa + 4_u64, res.bytes_transferred.to_u32)
      @bytes_written += res.bytes_transferred
      if res.ioc_triggered
        @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
      end
      if !res.ok
        post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
        return PendingAhciIo.empty
      end
      if is_pio
        tc = if res.bytes_transferred > 65535_u64 then 512_u16 else res.bytes_transferred.to_u16 end
        post_pio_setup_fis!(p, mut mem, ATA_STS_READY | ATA_STS_DRQ, ATA_STS_READY, 0_u8, tc, false, true)
      end
      post_ok_d2h!(p, mut mem)
    elsif cmd == ATA_CMD_FLUSH_CACHE || cmd == ATA_CMD_FLUSH_CACHE_EXT
      if @ports[p].image.open? && !@ports[p].readonly
        ffd = @ports[p].image.flush_data_fd
        if allow_defer && ffd >= 0_i32
          @ports[p].async_io_in_flight = true
          return PendingAhciIo.new(
            active: true,
            port_idx: p,
            slot_idx: slot,
            io_gen: @ports[p].async_io_gen,
            op: AHCI_IO_OP_FLUSH,
            hdr_gpa: hdr_gpa,
            total_bytes: 0_u64,
            ioc_triggered: false,
            is_pio: false,
            data_fd: ffd,
            use_fdatasync: @ports[p].image.is_hdi?,
            segs: Array[PendingAhciSeg].new
          )
        end
        _ = @ports[p].image.flush!
      end
      post_ok_d2h!(p, mut mem)
    elsif cmd == ATA_CMD_READ_VERIFY || cmd == ATA_CMD_READ_VERIFY_EXT
      is_ext = (cmd == ATA_CMD_READ_VERIFY_EXT)
      lba = if is_ext then lba48 else lba28 end
      cnt = if is_ext then cnt16 else cnt8 end
      if !ahci_lba_range_valid?(lba, cnt, total_sec)
        post_err_d2h!(p, mut mem, ATA_ERR_IDNF)
      else
        post_ok_d2h!(p, mut mem)
      end
    elsif cmd == ATA_CMD_SET_FEATURES
      post_ok_d2h!(p, mut mem)
    elsif cmd == ATA_CMD_SET_MULT
      ms = cfis[12]
      @ports[p].multiple_sectors = if ms == 0_u8 || ms > 16_u8 then 16_u8 else ms end
      post_ok_d2h!(p, mut mem)
    elsif cmd == ATA_CMD_CHECK_POWER_MODE
      # Sector count = 0xFF (Active/Idle mode)
      post_ok_d2h!(p, mut mem, 0xFF_u8)
    elsif cmd == ATA_CMD_STANDBY_IMM || cmd == ATA_CMD_IDLE_IMM || cmd == ATA_CMD_SLEEP || cmd == ATA_CMD_INIT_DEV_PARAMS
      post_ok_d2h!(p, mut mem)
    elsif cmd == ATA_CMD_READ_NATIVE_MAX || cmd == ATA_CMD_READ_NATIVE_MAX_EXT
      max_lba = if total_sec > 0_u64 then total_sec - 1_u64 else 0_u64 end
      if cmd == ATA_CMD_READ_NATIVE_MAX && max_lba > 0x0FFF_FFFF_u64
        max_lba = 0x0FFF_FFFF_u64
      end
      post_d2h_fis!(
        p, mut mem, ATA_STS_READY, 0_u8,
        (max_lba & 0xFF_u64).to_u8,
        ((max_lba >> 8_u64) & 0xFF_u64).to_u8,
        ((max_lba >> 16_u64) & 0xFF_u64).to_u8,
        0x40_u8 | (((max_lba >> 24_u64) & 0x0F_u64).to_u8),
        ((max_lba >> 24_u64) & 0xFF_u64).to_u8,
        ((max_lba >> 32_u64) & 0xFF_u64).to_u8,
        ((max_lba >> 40_u64) & 0xFF_u64).to_u8,
        0_u8, 0_u8, true
      )
    else
      post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
    end
    PendingAhciIo.empty
  end

  # ==========================================================================
  # ATAPI CD-ROM Command Engine (IDENTIFY PACKET + SCSI PACKET CDBs)
  # ==========================================================================

  def build_atapi_identify(p: UInt64) -> Array[UInt8]
    id = Array[UInt8].new
    id.resize!(512_u64)
    ata_put_word!(mut id, 0_u64, 0x85C0_u16)  # ATAPI | CD-ROM (0x05) | Removable | 12-byte packet
    ata_put_string!(mut id, 10_u64, 10_u64, "HYPCD00000000000000#{@ports[p].index}")
    ata_put_string!(mut id, 23_u64, 4_u64, "1.0     ")
    ata_put_string!(mut id, 27_u64, 20_u64, "HYPERION AHCI CD-ROM")
    ata_put_word!(mut id, 49_u64, 0x0F00_u16) # DMA + LBA + IORDY
    ata_put_word!(mut id, 53_u64, 0x0007_u16) # Words 64-70, 88 valid
    ata_put_word!(mut id, 63_u64, 0x0407_u16) # MDMA 0..2, MDMA 2 active
    ata_put_word!(mut id, 64_u64, 0x0003_u16) # PIO 3..4
    ata_put_word!(mut id, 65_u64, 120_u16)
    ata_put_word!(mut id, 66_u64, 120_u16)
    ata_put_word!(mut id, 67_u64, 120_u16)
    ata_put_word!(mut id, 68_u64, 120_u16)
    ata_put_word!(mut id, 76_u64, 0x000E_u16) # SATA Gen1/Gen2/Gen3
    ata_put_word!(mut id, 80_u64, 0x03F0_u16) # ATA/ATAPI-4..ACS-2
    ata_put_word!(mut id, 82_u64, 0x0210_u16) # PACKET + DEVICE RESET supported
    ata_put_word!(mut id, 83_u64, 0x4000_u16)
    ata_put_word!(mut id, 84_u64, 0x4000_u16)
    ata_put_word!(mut id, 85_u64, 0x0210_u16) # PACKET + DEVICE RESET enabled
    ata_put_word!(mut id, 87_u64, 0x4000_u16)
    ata_put_word!(mut id, 88_u64, 0x407F_u16) # UDMA 0..6, UDMA 6 active
    ata_put_word!(mut id, 93_u64, 0x6001_u16)
    ata_finalize_identify_checksum!(mut id)
    id
  end

  def atapi_check_condition!(p: UInt64, mut mem: memory.GuestMemory, key: UInt8, asc: UInt8, ascq: UInt8)
    @ports[p].set_sense!(key, asc, ascq)
    # ATAPI D2H FIS encodes sense key in ERR[7:4] and sets STS.ERR
    err_reg: UInt8 = (key << 4_u8)
    post_d2h_fis!(p, mut mem, ATA_STS_READY | ATA_STS_ERR, err_reg, 0_u8, 0_u8, 0_u8, 0x40_u8, 0_u8, 0_u8, 0_u8, 0x03_u8, 0_u8, true)
  end

  def atapi_finish_data!(
    p: UInt64,
    hdr_gpa: UInt64,
    ctba: UInt64,
    prdtl: UInt64,
    is_dma: Bool,
    data: Array[UInt8],
    max_len: UInt64,
    mut mem: memory.GuestMemory
  )
    res = prdt_write_buf!(mut mem, ctba, prdtl, data, max_len)
    _ = mem.write_u32!(hdr_gpa + 4_u64, res.bytes_transferred.to_u32)
    if res.ioc_triggered
      @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
    end
    if !is_dma && res.bytes_transferred > 0_u64
      tc = if res.bytes_transferred > 65535_u64 then 65535_u16 else res.bytes_transferred.to_u16 end
      post_pio_setup_fis!(p, mut mem, ATA_STS_READY | ATA_STS_DRQ, ATA_STS_READY, 0_u8, tc, true, true)
    end
    post_ok_d2h!(p, mut mem, 0x03_u8) # Interrupt reason: CoD | IO (command complete)
  end

  def execute_atapi_ata_cmd!(
    p: UInt64,
    hdr_gpa: UInt64,
    ctba: UInt64,
    prdtl: UInt64,
    _is_atapi_hdr: Bool,
    cfis: Array[UInt8],
    mut mem: memory.GuestMemory
  )
    cmd = cfis[2]
    is_dma = (cfis[3] & 0x01_u8) != 0_u8

    if cmd == ATA_CMD_IDENTIFY
      # Per ATA/ATAPI-8: IDENTIFY DEVICE on ATAPI aborts AND leaves 0x14/0xEB signature in LBA Mid/High!
      post_err_d2h!(p, mut mem, ATA_ERR_ABRT, 0x14_u8, 0xEB_u8)
      return
    elsif cmd == ATA_CMD_IDENTIFY_PACKET
      id_buf = build_atapi_identify(p)
      res = prdt_write_buf!(mut mem, ctba, prdtl, id_buf, 512_u64)
      guest_write_u32!(mut mem, hdr_gpa + 4_u64, res.bytes_transferred.to_u32)
      if res.ioc_triggered
        @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
      end
      post_pio_setup_fis!(p, mut mem, ATA_STS_READY | ATA_STS_DRQ, ATA_STS_READY, 0_u8, 512_u16, true, true)
      post_ok_d2h!(p, mut mem)
      return
    elsif cmd == ATA_CMD_SET_FEATURES || cmd == ATA_CMD_STANDBY_IMM || cmd == ATA_CMD_IDLE_IMM ||
          cmd == ATA_CMD_SLEEP || cmd == ATA_CMD_FLUSH_CACHE || cmd == ATA_CMD_FLUSH_CACHE_EXT
      post_ok_d2h!(p, mut mem)
      return
    elsif cmd == ATA_CMD_CHECK_POWER_MODE
      post_ok_d2h!(p, mut mem, 0xFF_u8)
      return
    elsif cmd != ATA_CMD_PACKET
      post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
      return
    end

    # Read 16-byte ACMD (SCSI CDB) at Command Table + 0x40
    cdb = Array[UInt8].new
    if !guest_copy_in!(mem, ctba + 0x40_u64, mut cdb, 16_u64)
      post_err_d2h!(p, mut mem, ATA_ERR_ABRT)
      return
    end
    return if cdb.size < 12_u64

    opcode = cdb[0]

    # 1. TEST UNIT READY (0x00)
    if opcode == SCSI_CMD_TEST_UNIT_READY
      if !@ports[p].media_present?
        atapi_check_condition!(p, mut mem, SENSE_NOT_READY, 0x3A_u8, 0x00_u8)
      elsif @ports[p].unit_attention
        @ports[p].unit_attention = false
        atapi_check_condition!(p, mut mem, SENSE_UNIT_ATTENTION, 0x28_u8, 0x00_u8)
      else
        post_ok_d2h!(p, mut mem, 0x03_u8)
      end

    # 2. REQUEST SENSE (0x03)
    elsif opcode == SCSI_CMD_REQUEST_SENSE
      alloc = cdb[4].to_u64
      buf = Array[UInt8].new
      buf.resize!(18_u64)
      buf[0] = 0x70_u8 # Current error, fixed format
      buf[2] = @ports[p].sense_key
      buf[7] = 10_u8   # Additional sense length
      buf[12] = @ports[p].sense_asc
      buf[13] = @ports[p].sense_ascq
      @ports[p].clear_sense!
      atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, buf, alloc, mut mem)

    # 3. INQUIRY (0x12)
    elsif opcode == SCSI_CMD_INQUIRY
      evpd = (cdb[1] & 0x01_u8) != 0_u8
      page = cdb[2]
      alloc = read_be16(cdb, 3_u64).to_u64
      alloc = if alloc == 0_u64 then cdb[4].to_u64 else alloc end
      if evpd
        if page == 0x00_u8
          # Supported VPD Pages: 0x00, 0x80, 0x83
          vpd = Array[UInt8].new
          vpd.push!(0x05_u8)
          vpd.push!(0x00_u8)
          vpd.push!(0x00_u8)
          vpd.push!(3_u8)
          vpd.push!(0x00_u8)
          vpd.push!(0x80_u8)
          vpd.push!(0x83_u8)
          atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, vpd, alloc, mut mem)
        elsif page == 0x80_u8
          vpd = Array[UInt8].new
          vpd.resize!(24_u64)
          vpd[0] = 0x05_u8
          vpd[1] = 0x80_u8
          vpd[3] = 20_u8
          put_ascii_padded!(mut vpd, 4_u64, 20_u64, "HYPCD00000000000000#{@ports[p].index}")
          atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, vpd, alloc, mut mem)
        elsif page == 0x83_u8
          vpd = Array[UInt8].new
          vpd.resize!(20_u64)
          vpd[0] = 0x05_u8
          vpd[1] = 0x83_u8
          vpd[3] = 16_u8
          vpd[4] = 0x02_u8 # ASCII
          vpd[5] = 0x01_u8 # T10 Vendor ID based
          vpd[7] = 12_u8
          put_ascii_padded!(mut vpd, 8_u64, 12_u64, "HYPERIONCD0#{@ports[p].index}")
          atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, vpd, alloc, mut mem)
        else
          atapi_check_condition!(p, mut mem, SENSE_ILLEGAL_REQUEST, 0x24_u8, 0x00_u8)
        end
      else
        inq = Array[UInt8].new
        inq.resize!(36_u64)
        inq[0] = 0x05_u8 # CD/DVD peripheral device
        inq[1] = 0x80_u8 # Removable medium (RMB)
        inq[2] = 0x05_u8 # SPC-3
        inq[3] = 0x32_u8 # NormACA | HiSup | Response data format 2
        inq[4] = 31_u8   # Additional length = 36 - 5
        put_ascii_padded!(mut inq, 8_u64, 8_u64, "HYPERION")
        put_ascii_padded!(mut inq, 16_u64, 16_u64, "AHCI CD-ROM")
        put_ascii_padded!(mut inq, 32_u64, 4_u64, "1.0")
        atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, inq, alloc, mut mem)
      end

    # 4. READ CAPACITY(10) (0x25)
    elsif opcode == SCSI_CMD_READ_CAPACITY_10
      if !@ports[p].media_present?
        atapi_check_condition!(p, mut mem, SENSE_NOT_READY, 0x3A_u8, 0x00_u8)
        return
      end
      blocks = @ports[p].total_atapi_blocks
      last_lba: UInt32 = if blocks == 0_u64
        0_u32
      elsif blocks - 1_u64 > 0xFFFF_FFFF_u64
        0xFFFF_FFFF_u32
      else
        (blocks - 1_u64).to_u32
      end
      cap = Array[UInt8].new
      cap.resize!(8_u64)
      put_be32!(mut cap, 0_u64, last_lba)
      put_be32!(mut cap, 4_u64, AHCI_SECTOR_SIZE_ATAPI.to_u32) # 2048 bytes/block
      atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, cap, 8_u64, mut mem)

    # 5. READ(10) (0x28) & READ(12) (0xA8)
    elsif opcode == SCSI_CMD_READ_10 || opcode == SCSI_CMD_READ_12
      if !@ports[p].media_present?
        atapi_check_condition!(p, mut mem, SENSE_NOT_READY, 0x3A_u8, 0x00_u8)
        return
      end
      lba = read_be32(cdb, 2_u64).to_u64
      blocks = if opcode == SCSI_CMD_READ_10
        read_be16(cdb, 7_u64).to_u64
      else
        read_be32(cdb, 6_u64).to_u64
      end
      if blocks == 0_u64
        post_ok_d2h!(p, mut mem, 0x03_u8)
        return
      end
      total_blks = @ports[p].total_atapi_blocks
      if !ahci_lba_range_valid?(lba, blocks, total_blks) || lba > 0x0000_FFFF_FFFF_u64
        atapi_check_condition!(p, mut mem, SENSE_ILLEGAL_REQUEST, 0x21_u8, 0x00_u8)
        return
      end
      byte_off = ahci_sector_to_byte_offset(lba, AHCI_SECTOR_SIZE_ATAPI)
      byte_len = blocks * AHCI_SECTOR_SIZE_ATAPI
      res = prdt_dma_read_port!(p, mut mem, ctba, prdtl, byte_off, byte_len)
      guest_write_u32!(mut mem, hdr_gpa + 4_u64, res.bytes_transferred.to_u32)
      @bytes_read += res.bytes_transferred
      if res.ioc_triggered
        @ports[p].is_reg = @ports[p].is_reg | PORT_IRQ_DPS
      end
      if !res.ok
        atapi_check_condition!(p, mut mem, SENSE_NOT_READY, 0x04_u8, 0x00_u8)
        return
      end
      if !is_dma
        tc = if res.bytes_transferred > 65535_u64 then 2048_u16 else res.bytes_transferred.to_u16 end
        post_pio_setup_fis!(p, mut mem, ATA_STS_READY | ATA_STS_DRQ, ATA_STS_READY, 0_u8, tc, true, true)
      end
      post_ok_d2h!(p, mut mem, 0x03_u8)

    # 6. READ TOC (0x43)
    elsif opcode == SCSI_CMD_READ_TOC
      if !@ports[p].media_present?
        atapi_check_condition!(p, mut mem, SENSE_NOT_READY, 0x3A_u8, 0x00_u8)
        return
      end
      msf = (cdb[1] & 0x02_u8) != 0_u8
      fmt = cdb[2] & 0x0F_u8
      alloc = read_be16(cdb, 7_u64).to_u64
      blocks = @ports[p].total_atapi_blocks
      if fmt == 1_u8
        # Session Information (12 bytes)
        toc = Array[UInt8].new
        toc.resize!(12_u64)
        put_be16!(mut toc, 0_u64, 10_u16)
        toc[2] = 1_u8 # First complete session
        toc[3] = 1_u8 # Last complete session
        toc[5] = 0x14_u8 # Data track
        toc[6] = 1_u8    # First track in last session
        if msf
          lba_to_msf!(mut toc, 8_u64, 0_u64)
        else
          put_be32!(mut toc, 8_u64, 0_u32)
        end
        atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, toc, alloc, mut mem)
      else
        # Format 0: Formatted TOC (20 bytes: 4B header + Track 1 + Lead-out 0xAA)
        toc = Array[UInt8].new
        toc.resize!(20_u64)
        put_be16!(mut toc, 0_u64, 18_u16)
        toc[2] = 1_u8 # First track
        toc[3] = 1_u8 # Last track
        # Track 1 descriptor
        toc[5] = 0x14_u8 # ADR=1, Control=4 (Data track, uninterrupted)
        toc[6] = 1_u8    # Track 1
        if msf
          lba_to_msf!(mut toc, 8_u64, 0_u64)
        else
          put_be32!(mut toc, 8_u64, 0_u32)
        end
        # Lead-out (0xAA) descriptor
        toc[13] = 0x14_u8
        toc[14] = 0xAA_u8
        if msf
          lba_to_msf!(mut toc, 16_u64, blocks)
        else
          blks32: UInt32 = if blocks > 0xFFFF_FFFF_u64 then 0xFFFF_FFFF_u32 else blocks.to_u32 end
          put_be32!(mut toc, 16_u64, blks32)
        end
        atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, toc, alloc, mut mem)
      end

    # 7. GET CONFIGURATION (0x46)
    elsif opcode == SCSI_CMD_GET_CONFIGURATION
      alloc = read_be16(cdb, 7_u64).to_u64
      profile: UInt16 = if !@ports[p].media_present?
        0x0000_u16
      elsif @ports[p].size_bytes > 734_003_200_u64 # > 700 MiB -> DVD-ROM
        0x0010_u16
      else
        0x0008_u16 # CD-ROM
      end
      cfg = Array[UInt8].new
      # 8B Feature Header + Profile List (12B) + Core (12B) + Removable (8B) + Random Readable (12B) = 52B
      cfg.resize!(52_u64)
      put_be32!(mut cfg, 0_u64, 48_u32) # Data length excluding first 4 bytes
      put_be16!(mut cfg, 6_u64, profile)
      # Feature 0x0000: Profile List
      put_be16!(mut cfg, 8_u64, 0x0000_u16)
      cfg[10] = 0x03_u8 # Current + Persistent
      cfg[11] = 8_u8    # 2 profiles * 4B
      put_be16!(mut cfg, 12_u64, 0x0010_u16) # DVD-ROM
      cfg[14] = if profile == 0x0010_u16 then 0x01_u8 else 0x00_u8 end
      put_be16!(mut cfg, 16_u64, 0x0008_u16) # CD-ROM
      cfg[18] = if profile == 0x0008_u16 then 0x01_u8 else 0x00_u8 end
      # Feature 0x0001: Core
      put_be16!(mut cfg, 20_u64, 0x0001_u16)
      cfg[22] = 0x0B_u8
      cfg[23] = 8_u8
      put_be32!(mut cfg, 24_u64, 0x0000_0008_u32) # SATA physical interface
      cfg[28] = 0x01_u8 # DBE
      # Feature 0x0003: Removable Medium
      put_be16!(mut cfg, 32_u64, 0x0003_u16)
      cfg[34] = 0x03_u8
      cfg[35] = 4_u8
      cfg[36] = 0x29_u8 # Tray loading, ejectable, lockable
      # Feature 0x0010: Random Readable
      put_be16!(mut cfg, 40_u64, 0x0010_u16)
      cfg[42] = if @ports[p].media_present? then 0x01_u8 else 0x00_u8 end
      cfg[43] = 8_u8
      put_be32!(mut cfg, 44_u64, 2048_u32)
      put_be16!(mut cfg, 48_u64, 1_u16)
      atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, cfg, alloc, mut mem)

    # 8. GET EVENT STATUS NOTIFICATION (0x4A)
    elsif opcode == SCSI_CMD_GET_EVENT_STATUS
      polled = (cdb[1] & 0x01_u8) != 0_u8
      if !polled
        atapi_check_condition!(p, mut mem, SENSE_ILLEGAL_REQUEST, 0x24_u8, 0x00_u8)
        return
      end
      req_class = cdb[4]
      alloc = read_be16(cdb, 7_u64).to_u64
      if (req_class & 0x10_u8) != 0_u8
        # Class 4: Media events
        ev = Array[UInt8].new
        ev.resize!(8_u64)
        put_be16!(mut ev, 0_u64, 6_u16)
        ev[2] = 0x04_u8 # Media notification class
        ev[3] = 0x10_u8 # Supported classes: Media
        if @ports[p].media_changed
          ev[4] = if @ports[p].media_present? then 0x02_u8 else 0x03_u8 end # NewMedia / MediaRemoval
          @ports[p].media_changed = false
        else
          ev[4] = 0x00_u8 # No change
        end
        ev[5] = if @ports[p].media_present? then 0x02_u8 else 0x00_u8 end # Media present bit
        atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, ev, alloc, mut mem)
      else
        ev = Array[UInt8].new
        ev.resize!(4_u64)
        put_be16!(mut ev, 0_u64, 2_u16)
        ev[2] = 0x80_u8 # NEA = 1 (No Event Available)
        ev[3] = 0x10_u8 # Supported: Media class
        atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, ev, alloc, mut mem)
      end

    # 9. MODE SENSE(10) (0x5A) & MODE SENSE(6) (0x1A)
    elsif opcode == SCSI_CMD_MODE_SENSE_10 || opcode == SCSI_CMD_MODE_SENSE_6
      is_10 = (opcode == SCSI_CMD_MODE_SENSE_10)
      page_code = cdb[2] & 0x3F_u8
      alloc = if is_10 then read_be16(cdb, 7_u64).to_u64 else cdb[4].to_u64 end
      med_type: UInt8 = if @ports[p].media_present? then 0x70_u8 else 0x71_u8 end

      body = Array[UInt8].new
      if page_code == 0x2A_u8 || page_code == 0x3F_u8
        # Page 0x2A: CD/DVD Capabilities & Mechanical Status (26 bytes)
        p2a = Array[UInt8].new
        p2a.resize!(26_u64)
        p2a[0] = 0x2A_u8
        p2a[1] = 24_u8
        p2a[2] = 0x3F_u8 # Reads CD-R/RW, DVD-ROM
        p2a[3] = 0x00_u8
        p2a[4] = 0x71_u8
        p2a[5] = 0x00_u8
        p2a[6] = 0x29_u8 # Tray loading, ejectable, lockable
        put_be16!(mut p2a, 8_u64, 0x1B90_u16)  # Max read speed
        put_be16!(mut p2a, 12_u64, 2048_u16)   # Buffer size KiB
        put_be16!(mut p2a, 14_u64, 0x1B90_u16) # Current read speed
        k = 0_u64
        while k < p2a.size
          body.push!(p2a[k])
          k += 1_u64
        end
      elsif page_code == 0x01_u8
        # Page 0x01: Read/Write Error Recovery (12 bytes)
        p01 = Array[UInt8].new
        p01.resize!(12_u64)
        p01[0] = 0x01_u8
        p01[1] = 10_u8
        k = 0_u64
        while k < p01.size
          body.push!(p01[k])
          k += 1_u64
        end
      end

      ms = Array[UInt8].new
      if is_10
        ms.resize!(8_u64)
        put_be16!(mut ms, 0_u64, (6_u64 + body.size).to_u16)
        ms[2] = med_type
        ms[3] = 0x80_u8 # Write-protected
      else
        ms.resize!(4_u64)
        ms[0] = (3_u64 + body.size).to_u8
        ms[1] = med_type
        ms[2] = 0x80_u8 # Write-protected
      end
      bi = 0_u64
      while bi < body.size
        ms.push!(body[bi])
        bi += 1_u64
      end
      atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, ms, alloc, mut mem)

    # 10. PREVENT ALLOW MEDIUM REMOVAL (0x1E)
    elsif opcode == SCSI_CMD_PREVENT_ALLOW
      @ports[p].locked = (cdb[4] & 0x01_u8) != 0_u8
      post_ok_d2h!(p, mut mem, 0x03_u8)

    # 11. READ DISC INFORMATION (0x51)
    elsif opcode == SCSI_CMD_READ_DISC_INFO
      if !@ports[p].media_present?
        atapi_check_condition!(p, mut mem, SENSE_NOT_READY, 0x3A_u8, 0x00_u8)
        return
      end
      alloc = read_be16(cdb, 7_u64).to_u64
      di = Array[UInt8].new
      di.resize!(34_u64)
      put_be16!(mut di, 0_u64, 32_u16)
      di[2] = 0x0E_u8 # Complete disc, complete last session
      di[3] = 1_u8    # First track
      di[4] = 1_u8    # Number of sessions
      di[5] = 1_u8    # First track in last session
      di[6] = 1_u8    # Last track in last session
      atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, di, alloc, mut mem)

    # 12. READ TRACK INFORMATION (0x52)
    elsif opcode == SCSI_CMD_READ_TRACK_INFO
      if !@ports[p].media_present?
        atapi_check_condition!(p, mut mem, SENSE_NOT_READY, 0x3A_u8, 0x00_u8)
        return
      end
      alloc = read_be16(cdb, 7_u64).to_u64
      ti = Array[UInt8].new
      ti.resize!(36_u64)
      put_be16!(mut ti, 0_u64, 34_u16)
      ti[2] = 1_u8 # Track 1
      ti[3] = 1_u8 # Session 1
      ti[5] = 0x04_u8 # Data track
      ti[6] = 0x01_u8 # Mode 1
      blks32: UInt32 = if @ports[p].total_atapi_blocks > 0xFFFF_FFFF_u64 then 0xFFFF_FFFF_u32 else @ports[p].total_atapi_blocks.to_u32 end
      put_be32!(mut ti, 24_u64, blks32)
      atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, ti, alloc, mut mem)

    # 13. READ FORMAT CAPACITIES (0x23)
    elsif opcode == SCSI_CMD_READ_FORMAT_CAP
      alloc = read_be16(cdb, 7_u64).to_u64
      fc = Array[UInt8].new
      fc.resize!(12_u64)
      fc[3] = 8_u8
      blks32: UInt32 = if @ports[p].total_atapi_blocks > 0xFFFF_FFFF_u64 then 0xFFFF_FFFF_u32 else @ports[p].total_atapi_blocks.to_u32 end
      put_be32!(mut fc, 4_u64, blks32)
      fc[8] = if @ports[p].media_present? then 0x02_u8 else 0x03_u8 end
      fc[10] = 0x08_u8 # 2048 bytes/block
      atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, fc, alloc, mut mem)

    # 14. START STOP UNIT (0x1B)
    elsif opcode == SCSI_CMD_START_STOP_UNIT
      loej = (cdb[4] & 0x02_u8) != 0_u8
      start = (cdb[4] & 0x01_u8) != 0_u8
      if loej && !start && !@ports[p].locked
        _ = eject_port!(@ports[p].index, true)
      end
      post_ok_d2h!(p, mut mem, 0x03_u8)

    # 15. MECHANISM STATUS (0xBD)
    elsif opcode == SCSI_CMD_MECHANISM_STATUS
      alloc = read_be16(cdb, 8_u64).to_u64
      ms = Array[UInt8].new
      ms.resize!(8_u64)
      atapi_finish_data!(p, hdr_gpa, ctba, prdtl, is_dma, ms, alloc, mut mem)

    else
      atapi_check_condition!(p, mut mem, SENSE_ILLEGAL_REQUEST, 0x20_u8, 0x00_u8)
    end
  end
end
