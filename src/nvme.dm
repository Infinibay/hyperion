# Hyperion — Pure-Demantoid Emulated PCIe NVMe 1.4/2.0 Controller
#
# STO-04:
# - BAR0 MMIO Registers (`CAP`, `VS`, `INTMS`, `INTMC`, `CC`, `CSTS`, `NSSR`,
#   `AQA`, `ASQ`, `ACQ`, and Submission/Completion Doorbells at `0x1000+`)
# - Formally verified doorbell offset, queue wrap, AQA decode, phase bit,
#   and LBA range / byte offset math (`dm verify`)
# - Admin Queue commands: `IDENTIFY` (Controller / Namespace / Active NS List),
#   `CREATE_IO_CQ`, `CREATE_IO_SQ`, `DELETE_IO_SQ`, `DELETE_IO_CQ`,
#   `GET_FEATURES` / `SET_FEATURES` (Number of Queues)
# - NVM I/O Queue commands: `READ`, `WRITE`, `FLUSH`, `DSM` (Deallocate / TRIM)
# - Multi-Namespace table with read-only & LBA bounds enforcement

module HyperionNvme

# ============================================================================
# PCIe & NVMe 1.4 / 2.0 Specification Constants
# ============================================================================

pub const NVME_PCI_CLASS_CODE: UInt32 = 0x010802_u32
pub const NVME_PCI_VENDOR_ID: UInt16 = 0x1B36_u16
pub const NVME_PCI_DEVICE_ID: UInt16 = 0x0010_u16

# Version register values (`VS`)
pub const NVME_VS_1_4: UInt32 = 0x0001_0400_u32
pub const NVME_VS_2_0: UInt32 = 0x0002_0000_u32

# BAR0 Controller Register Offsets
pub const NVME_REG_CAP: UInt64 = 0x00_u64
pub const NVME_REG_CAP_HI: UInt64 = 0x04_u64
pub const NVME_REG_VS: UInt64 = 0x08_u64
pub const NVME_REG_INTMS: UInt64 = 0x0C_u64
pub const NVME_REG_INTMC: UInt64 = 0x10_u64
pub const NVME_REG_CC: UInt64 = 0x14_u64
pub const NVME_REG_CSTS: UInt64 = 0x1C_u64
pub const NVME_REG_NSSR: UInt64 = 0x20_u64
pub const NVME_REG_AQA: UInt64 = 0x24_u64
pub const NVME_REG_ASQ: UInt64 = 0x28_u64
pub const NVME_REG_ASQ_HI: UInt64 = 0x2C_u64
pub const NVME_REG_ACQ: UInt64 = 0x30_u64
pub const NVME_REG_ACQ_HI: UInt64 = 0x34_u64
pub const NVME_REG_DBS: UInt64 = 0x1000_u64

# CC / CSTS bits
pub const NVME_CC_EN: UInt32 = 1_u32
pub const NVME_CC_SHN_MASK: UInt32 = 0x0000_C000_u32
pub const NVME_CSTS_RDY: UInt32 = 1_u32
pub const NVME_CSTS_CFS: UInt32 = 2_u32
pub const NVME_CSTS_SHST_COMPLETE: UInt32 = 8_u32

# Admin Command Opcodes
pub const NVME_ADMIN_DELETE_SQ: UInt8 = 0x00_u8
pub const NVME_ADMIN_CREATE_SQ: UInt8 = 0x01_u8
pub const NVME_ADMIN_DELETE_CQ: UInt8 = 0x04_u8
pub const NVME_ADMIN_CREATE_CQ: UInt8 = 0x05_u8
pub const NVME_ADMIN_IDENTIFY: UInt8 = 0x06_u8
pub const NVME_ADMIN_SET_FEATURES: UInt8 = 0x09_u8
pub const NVME_ADMIN_GET_FEATURES: UInt8 = 0x0A_u8

# Identify CNS values
pub const NVME_CNS_NAMESPACE: UInt8 = 0x00_u8
pub const NVME_CNS_CONTROLLER: UInt8 = 0x01_u8
pub const NVME_CNS_ACTIVE_NS_LIST: UInt8 = 0x02_u8

# Feature IDs
pub const NVME_FEAT_NUM_QUEUES: UInt8 = 0x07_u8

# NVM I/O Command Opcodes
pub const NVME_CMD_FLUSH: UInt8 = 0x00_u8
pub const NVME_CMD_WRITE: UInt8 = 0x01_u8
pub const NVME_CMD_READ: UInt8 = 0x02_u8
pub const NVME_CMD_DSM: UInt8 = 0x09_u8

# DSM Attribute bits (CDW11)
pub const NVME_DSM_ATTR_DEALLOCATE: UInt32 = 0x04_u32

# NVMe Status Codes (SCT << 8 | SC)
pub const NVME_SC_SUCCESS: UInt16 = 0x0000_u16
pub const NVME_SC_INVALID_OPCODE: UInt16 = 0x0001_u16
pub const NVME_SC_INVALID_FIELD: UInt16 = 0x0002_u16
pub const NVME_SC_INVALID_NS: UInt16 = 0x000B_u16
pub const NVME_SC_LBA_RANGE: UInt16 = 0x0080_u16
pub const NVME_SC_WRITE_FAULT: UInt16 = 0x0280_u16
pub const NVME_SC_CQ_INVALID: UInt16 = 0x0100_u16
pub const NVME_SC_QID_INVALID: UInt16 = 0x0101_u16
pub const NVME_SC_QUEUE_SIZE: UInt16 = 0x0102_u16

pub const NVME_MAX_QUEUES: UInt16 = 64_u16
pub const NVME_MAX_NAMESPACES: UInt32 = 32_u32

# ============================================================================
# 1. Formally Verified NVMe Register, Doorbell & LBA Math Kernels (`dm verify`)
# ============================================================================

# Doorbell stride in bytes: `4 << dstrd` for `dstrd` in `0..=4` (4, 8, 16, 32, 64 bytes).
pub verified total def nvme_doorbell_stride(dstrd: UInt32) -> res: UInt64
  requires dstrd <= 4
  ensures  res >= 4 && res <= 64
  ensures  (dstrd == 0 ==> res == 4)
  ensures  (dstrd == 1 ==> res == 8)
  ensures  (dstrd == 2 ==> res == 16)
  ensures  (dstrd == 3 ==> res == 32)
  ensures  (dstrd == 4 ==> res == 64)

  match dstrd
    when 0 then 4_u64
    when 1 then 8_u64
    when 2 then 16_u64
    when 3 then 32_u64
    when _ then 64_u64
  end
end

# Exact NVMe BAR0 Doorbell byte offset per NVMe Base Spec Section 3.1.15:
# `0x1000 + (2 * qid + (is_cq ? 1 : 0)) * (4 << dstrd)`
pub verified total def nvme_doorbell_offset(qid: UInt32, is_cq: Bool, dstrd: UInt32) -> res: UInt64
  requires qid <= 1024
  requires dstrd <= 4
  ensures  res >= 0x1000
  ensures  res <= 0x1000 + 2049 * 64
  ensures  (!is_cq ==> res == 0x1000 + (2 * qid) * nvme_doorbell_stride(dstrd))
  ensures  (is_cq ==> res == 0x1000 + (2 * qid + 1) * nvme_doorbell_stride(dstrd))

  stride = nvme_doorbell_stride(dstrd)
  slot = if is_cq then (2_u64 * qid.to_u64 + 1_u64) else (2_u64 * qid.to_u64) end
  0x1000_u64 + slot * stride
end

# Next index in an NVMe circular queue of size `qsize` (`2..=65536`).
pub verified total def nvme_queue_next_idx(idx: UInt32, qsize: UInt32) -> res: UInt32
  requires qsize >= 2 && qsize <= 65536
  requires idx < qsize
  ensures  res < qsize
  ensures  (idx + 1 < qsize ==> res == idx + 1)
  ensures  (idx + 1 == qsize ==> res == 0)

  if idx + 1_u32 < qsize
    idx + 1_u32
  else
    0_u32
  end
end

# Completion queue phase tag flip rule: invert phase on wrap back to slot 0.
pub verified total def nvme_next_phase(phase: Bool, next_idx: UInt32) -> res: Bool
  ensures (next_idx == 0 ==> res == !phase)
  ensures (next_idx != 0 ==> res == phase)

  if next_idx == 0_u32 then !phase else phase end
end

# Decodes Admin Submission Queue Size (ASQS, 1-based) from AQA register bits 11:0.
pub verified total def nvme_aqa_asqs(aqa: UInt32) -> res: UInt32
  ensures res >= 1 && res <= 4096
  ensures res == (aqa & 0xFFF) + 1

  (aqa & 0xFFF_u32) + 1_u32
end

# Decodes Admin Completion Queue Size (ACQS, 1-based) from AQA register bits 27:16.
pub verified total def nvme_aqa_acqs(aqa: UInt32) -> res: UInt32
  ensures res >= 1 && res <= 4096
  ensures res == ((aqa >> 16) & 0xFFF) + 1

  ((aqa >> 16_u32) & 0xFFF_u32) + 1_u32
end

# Overflow-safe LBA range check: `[slba, slba + count) ⊆ [0, total_lbas)`.
pub verified total def nvme_lba_range_valid?(slba: UInt64, count: UInt64, total_lbas: UInt64) -> res: Bool
  ensures res == (count > 0 && slba <= total_lbas && count <= total_lbas - slba)

  count > 0_u64 && slba <= total_lbas && count <= total_lbas - slba
end

# Overflow-safe LBA-to-byte offset translation for 512B or 4096B LBA formats.
pub verified total def nvme_lba_byte_offset(lba: UInt64, block_size: UInt64, disk_bytes: UInt64) -> res: UInt64?
  requires block_size == 512 || block_size == 4096
  ensures match res
    when Some(off) then lba <= UInt64::MAX / block_size && off == lba * block_size && off <= disk_bytes
    when None      then lba > UInt64::MAX / block_size || lba * block_size > disk_bytes
  end

  return nil if lba > UInt64::MAX / block_size
  off = lba * block_size
  return nil if off > disk_bytes
  Some(off)
end

# ============================================================================
# 2. Little-Endian Buffer Helpers
# ============================================================================

def put_le_u16!(mut buf: Array[UInt8], off: UInt64, v: UInt16)
  return if off + 2_u64 > buf.size
  buf[off] = (v & 0xFF_u16).to_u8
  buf[off + 1_u64] = ((v >> 8_u16) & 0xFF_u16).to_u8
end

def put_le_u32!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  return if off + 4_u64 > buf.size
  buf[off] = (v & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((v >> 24_u32) & 0xFF_u32).to_u8
end

def put_le_u64!(mut buf: Array[UInt8], off: UInt64, v: UInt64)
  return if off + 8_u64 > buf.size
  put_le_u32!(mut buf, off, (v & 0xFFFF_FFFF_u64).to_u32)
  put_le_u32!(mut buf, off + 4_u64, ((v >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
end

def put_ascii_padded!(mut buf: Array[UInt8], off: UInt64, width: UInt64, text: StrView)
  i = 0_u64
  while i < width && off + i < buf.size
    if i < text.len.to_u64
      buf[off + i] = text[i.to_i64]
    else
      buf[off + i] = 0x20_u8
    end
    i += 1_u64
  end
end

# ============================================================================
# 3. NVMe SQE, CQE, Queues, and Namespaces
# ============================================================================

pub struct NvmeSqe
  opcode: UInt8
  flags: UInt8
  cid: UInt16
  nsid: UInt32
  prp1: UInt64
  prp2: UInt64
  cdw10: UInt32
  cdw11: UInt32
  cdw12: UInt32
  cdw13: UInt32
  cdw14: UInt32
  cdw15: UInt32
end

impl NvmeSqe
  pub def empty -> NvmeSqe
    NvmeSqe.new(
      opcode: 0_u8, flags: 0_u8, cid: 0_u16, nsid: 0_u32,
      prp1: 0_u64, prp2: 0_u64,
      cdw10: 0_u32, cdw11: 0_u32, cdw12: 0_u32, cdw13: 0_u32, cdw14: 0_u32, cdw15: 0_u32
    )
  end

  pub def identify(cid: UInt16, cns: UInt8, nsid: UInt32 = 0_u32) -> NvmeSqe
    mut sqe = NvmeSqe.empty
    sqe.opcode = NVME_ADMIN_IDENTIFY
    sqe.cid = cid
    sqe.nsid = nsid
    sqe.cdw10 = cns.to_u32
    sqe
  end

  pub def create_io_cq(cid: UInt16, cqid: UInt16, qsize: UInt16, base_addr: UInt64, irq_vec: UInt16 = 0_u16) -> NvmeSqe
    mut sqe = NvmeSqe.empty
    sqe.opcode = NVME_ADMIN_CREATE_CQ
    sqe.cid = cid
    sqe.prp1 = base_addr
    # CDW10: bits 31:16 = QSIZE (0-based), bits 15:0 = QID
    qsize_zero = if qsize > 0_u16 then qsize - 1_u16 else 0_u16 end
    sqe.cdw10 = cqid.to_u32 | (qsize_zero.to_u32 << 16_u32)
    # CDW11: bits 31:16 = IV, bit 1 = IEN, bit 0 = PC
    sqe.cdw11 = (irq_vec.to_u32 << 16_u32) | 3_u32
    sqe
  end

  pub def create_io_sq(cid: UInt16, sqid: UInt16, cqid: UInt16, qsize: UInt16, base_addr: UInt64) -> NvmeSqe
    mut sqe = NvmeSqe.empty
    sqe.opcode = NVME_ADMIN_CREATE_SQ
    sqe.cid = cid
    sqe.prp1 = base_addr
    qsize_zero = if qsize > 0_u16 then qsize - 1_u16 else 0_u16 end
    sqe.cdw10 = sqid.to_u32 | (qsize_zero.to_u32 << 16_u32)
    # CDW11: bits 31:16 = CQID, bit 0 = PC
    sqe.cdw11 = (cqid.to_u32 << 16_u32) | 1_u32
    sqe
  end

  pub def delete_io_sq(cid: UInt16, sqid: UInt16) -> NvmeSqe
    mut sqe = NvmeSqe.empty
    sqe.opcode = NVME_ADMIN_DELETE_SQ
    sqe.cid = cid
    sqe.cdw10 = sqid.to_u32
    sqe
  end

  pub def delete_io_cq(cid: UInt16, cqid: UInt16) -> NvmeSqe
    mut sqe = NvmeSqe.empty
    sqe.opcode = NVME_ADMIN_DELETE_CQ
    sqe.cid = cid
    sqe.cdw10 = cqid.to_u32
    sqe
  end

  pub def io_read(cid: UInt16, nsid: UInt32, slba: UInt64, num_blocks: UInt16) -> NvmeSqe
    mut sqe = NvmeSqe.empty
    sqe.opcode = NVME_CMD_READ
    sqe.cid = cid
    sqe.nsid = nsid
    sqe.cdw10 = (slba & 0xFFFF_FFFF_u64).to_u32
    sqe.cdw11 = ((slba >> 32_u64) & 0xFFFF_FFFF_u64).to_u32
    sqe.cdw12 = if num_blocks > 0_u16 then (num_blocks - 1_u16).to_u32 else 0_u32 end
    sqe
  end

  pub def io_write(cid: UInt16, nsid: UInt32, slba: UInt64, num_blocks: UInt16) -> NvmeSqe
    mut sqe = NvmeSqe.empty
    sqe.opcode = NVME_CMD_WRITE
    sqe.cid = cid
    sqe.nsid = nsid
    sqe.cdw10 = (slba & 0xFFFF_FFFF_u64).to_u32
    sqe.cdw11 = ((slba >> 32_u64) & 0xFFFF_FFFF_u64).to_u32
    sqe.cdw12 = if num_blocks > 0_u16 then (num_blocks - 1_u16).to_u32 else 0_u32 end
    sqe
  end

  pub def io_flush(cid: UInt16, nsid: UInt32) -> NvmeSqe
    mut sqe = NvmeSqe.empty
    sqe.opcode = NVME_CMD_FLUSH
    sqe.cid = cid
    sqe.nsid = nsid
    sqe
  end

  pub def io_dsm_deallocate(cid: UInt16, nsid: UInt32, slba: UInt64, num_blocks: UInt32) -> NvmeSqe
    mut sqe = NvmeSqe.empty
    sqe.opcode = NVME_CMD_DSM
    sqe.cid = cid
    sqe.nsid = nsid
    sqe.cdw10 = 0_u32 # 1 range (0-based)
    sqe.cdw11 = NVME_DSM_ATTR_DEALLOCATE
    # Carry range descriptor directly in prp1 (slba) and cdw12 (nlb) for in-memory execution
    sqe.prp1 = slba
    sqe.cdw12 = num_blocks
    sqe
  end
end

pub struct NvmeCqe
  dw0: UInt32
  dw1: UInt32
  sq_head: UInt16
  sq_id: UInt16
  cid: UInt16
  status_code: UInt16
  phase: Bool
end

impl NvmeCqe
  pub def make(dw0: UInt32, sq_head: UInt16, sq_id: UInt16, cid: UInt16, status: UInt16, phase: Bool) -> NvmeCqe
    NvmeCqe.new(
      dw0: dw0, dw1: 0_u32, sq_head: sq_head, sq_id: sq_id,
      cid: cid, status_code: status, phase: phase
    )
  end

  pub def status_word -> UInt16
    (@status_code << 1_u16) | (if @phase then 1_u16 else 0_u16 end)
  end

  pub def success? -> Bool
    @status_code == NVME_SC_SUCCESS
  end
end

pub struct NvmeSubmissionQueue
  qid: UInt16
  cqid: UInt16
  qsize: UInt32
  base_addr: UInt64
  head: UInt32
  tail: UInt32
  active: Bool
  entries: Array[NvmeSqe]
end

impl NvmeSubmissionQueue
  pub def create(qid: UInt16, cqid: UInt16, qsize: UInt32, base_addr: UInt64) -> NvmeSubmissionQueue
    arr = Array[NvmeSqe].new
    i = 0_u32
    while i < qsize
      arr.push!(NvmeSqe.empty)
      i += 1_u32
    end
    NvmeSubmissionQueue.new(
      qid: qid, cqid: cqid, qsize: qsize, base_addr: base_addr,
      head: 0_u32, tail: 0_u32, active: true, entries: arr
    )
  end

  pub def write_sqe!(slot: UInt32, sqe: NvmeSqe) -> Bool
    return false if slot >= @qsize
    @entries[slot.to_u64] = sqe
    true
  end
end

pub struct NvmeCompletionQueue
  qid: UInt16
  qsize: UInt32
  base_addr: UInt64
  head: UInt32
  tail: UInt32
  phase: Bool
  irq_vector: UInt16
  active: Bool
  entries: Array[NvmeCqe]
end

impl NvmeCompletionQueue
  pub def create(qid: UInt16, qsize: UInt32, base_addr: UInt64, irq_vector: UInt16 = 0_u16) -> NvmeCompletionQueue
    arr = Array[NvmeCqe].new
    i = 0_u32
    while i < qsize
      arr.push!(NvmeCqe.make(0_u32, 0_u16, 0_u16, 0_u16, 0_u16, false))
      i += 1_u32
    end
    NvmeCompletionQueue.new(
      qid: qid, qsize: qsize, base_addr: base_addr,
      head: 0_u32, tail: 0_u32, phase: true, irq_vector: irq_vector,
      active: true, entries: arr
    )
  end

  pub def post_cqe!(dw0: UInt32, sq_head: UInt16, sq_id: UInt16, cid: UInt16, status: UInt16) -> NvmeCqe
    cqe = NvmeCqe.make(dw0, sq_head, sq_id, cid, status, @phase)
    if @tail < @qsize
      @entries[@tail.to_u64] = cqe
    end
    next_t = nvme_queue_next_idx(@tail, @qsize)
    @phase = nvme_next_phase(@phase, next_t)
    @tail = next_t
    cqe
  end

  pub def pop_cqe! -> Option[NvmeCqe]
    return None if @head == @tail
    cqe = @entries[@head.to_u64]
    @head = nvme_queue_next_idx(@head, @qsize)
    Some(cqe)
  end
end

pub struct NvmeNamespace
  nsid: UInt32
  block_size: UInt64
  total_lbas: UInt64
  read_only: Bool
  data: Array[UInt8]
  flush_count: UInt64
  deallocated_lbas: UInt64
end

impl NvmeNamespace
  pub def create(nsid: UInt32, total_lbas: UInt64, block_size: UInt64 = 512_u64, read_only: Bool = false) -> Result[NvmeNamespace, String]
    if nsid == 0_u32 || nsid > NVME_MAX_NAMESPACES
      return Err("invalid NVMe NSID #{nsid}")
    end
    if block_size != 512_u64 && block_size != 4096_u64
      return Err("NVMe block_size must be 512 or 4096 (got #{block_size})")
    end
    buf = Array[UInt8].new
    buf.resize!(total_lbas * block_size)
    Ok(NvmeNamespace.new(
      nsid: nsid,
      block_size: block_size,
      total_lbas: total_lbas,
      read_only: read_only,
      data: buf,
      flush_count: 0_u64,
      deallocated_lbas: 0_u64
    ))
  end

  pub def capacity_bytes -> UInt64
    @total_lbas * @block_size
  end

  pub def read_lbas(slba: UInt64, count: UInt64) -> Result[Array[UInt8], UInt16]
    if !nvme_lba_range_valid?(slba, count, @total_lbas)
      return Err(NVME_SC_LBA_RANGE)
    end
    off_opt = nvme_lba_byte_offset(slba, @block_size, @data.size)
    match off_opt
      when None then Err(NVME_SC_LBA_RANGE)
      when Some(off)
        nbytes = count * @block_size
        out = Array[UInt8].new
        out.resize!(nbytes)
        i = 0_u64
        while i < nbytes
          out[i] = @data[off + i]
          i += 1_u64
        end
        Ok(out)
    end
  end

  pub def write_lbas!(slba: UInt64, count: UInt64, src: Array[UInt8]) -> Result[Unit, UInt16]
    return Err(NVME_SC_WRITE_FAULT) if @read_only
    if !nvme_lba_range_valid?(slba, count, @total_lbas)
      return Err(NVME_SC_LBA_RANGE)
    end
    nbytes = count * @block_size
    return Err(NVME_SC_INVALID_FIELD) if src.size < nbytes
    off_opt = nvme_lba_byte_offset(slba, @block_size, @data.size)
    match off_opt
      when None then Err(NVME_SC_LBA_RANGE)
      when Some(off)
        i = 0_u64
        while i < nbytes
          @data[off + i] = src[i]
          i += 1_u64
        end
        Ok(Unit)
    end
  end

  pub def deallocate_lbas!(slba: UInt64, count: UInt64) -> Result[Unit, UInt16]
    return Err(NVME_SC_WRITE_FAULT) if @read_only
    if !nvme_lba_range_valid?(slba, count, @total_lbas)
      return Err(NVME_SC_LBA_RANGE)
    end
    off_opt = nvme_lba_byte_offset(slba, @block_size, @data.size)
    match off_opt
      when None then Err(NVME_SC_LBA_RANGE)
      when Some(off)
        nbytes = count * @block_size
        i = 0_u64
        while i < nbytes
          @data[off + i] = 0_u8
          i += 1_u64
        end
        @deallocated_lbas += count
        Ok(Unit)
    end
  end
end

# ============================================================================
# 4. `NvmeController` — Full BAR0 MMIO + Admin & I/O Command Engine
# ============================================================================

pub struct NvmeController
  serial: String
  model: String
  firmware_rev: String
  cap: UInt64
  vs: UInt32
  intms: UInt32
  cc: UInt32
  csts: UInt32
  aqa: UInt32
  asq_base: UInt64
  acq_base: UInt64
  dstrd: UInt32
  max_io_queues: UInt16
  sqs: Array[NvmeSubmissionQueue]
  cqs: Array[NvmeCompletionQueue]
  namespaces: Array[NvmeNamespace]
  # Staging buffers for host-side DMA / unit testing
  last_identify_buf: Array[UInt8]
  last_read_buf: Array[UInt8]
  pending_write_buf: Array[UInt8]
  admin_cmds_executed: UInt64
  io_cmds_executed: UInt64
end

impl NvmeController
  pub def create(serial: StrView, model: StrView = "Hyperion NVMe 2.0", nvme_2_0: Bool = true, max_io_queues: UInt16 = 16_u16) -> NvmeController
    # CAP: MQES=255 (256 entries), CQR=1, TO=30 (15s), DSTRD=0 (4B), CSS=NVM (bit 37)
    cap_val = 0x0000_0020_001E_00FF_u64 | (1_u64 << 16_u64)
    vs_val = if nvme_2_0 then NVME_VS_2_0 else NVME_VS_1_4 end
    NvmeController.new(
      serial: serial.to_string,
      model: model.to_string,
      firmware_rev: "HYP20001".to_string,
      cap: cap_val,
      vs: vs_val,
      intms: 0_u32,
      cc: 0_u32,
      csts: 0_u32,
      aqa: 0_u32,
      asq_base: 0_u64,
      acq_base: 0_u64,
      dstrd: 0_u32,
      max_io_queues: max_io_queues,
      sqs: Array[NvmeSubmissionQueue].new,
      cqs: Array[NvmeCompletionQueue].new,
      namespaces: Array[NvmeNamespace].new,
      last_identify_buf: Array[UInt8].new,
      last_read_buf: Array[UInt8].new,
      pending_write_buf: Array[UInt8].new,
      admin_cmds_executed: 0_u64,
      io_cmds_executed: 0_u64
    )
  end

  pub def attach_namespace!(ns: NvmeNamespace) -> Result[Unit, String]
    i = 0_u64
    while i < @namespaces.size
      if @namespaces[i].nsid == ns.nsid
        return Err("NVMe NSID #{ns.nsid} already attached")
      end
      i += 1_u64
    end
    @namespaces.push!(ns)
    Ok(Unit)
  end

  pub def ready? -> Bool
    (@csts & NVME_CSTS_RDY) != 0_u32
  end

  pub def set_pending_write_data!(buf: Array[UInt8])
    @pending_write_buf = buf
  end

  # ---- BAR0 MMIO Read/Write ----

  pub def mmio_read32(offset: UInt64) -> UInt32
    if offset == NVME_REG_CAP
      (@cap & 0xFFFF_FFFF_u64).to_u32
    elsif offset == NVME_REG_CAP_HI
      ((@cap >> 32_u64) & 0xFFFF_FFFF_u64).to_u32
    elsif offset == NVME_REG_VS
      @vs
    elsif offset == NVME_REG_INTMS || offset == NVME_REG_INTMC
      @intms
    elsif offset == NVME_REG_CC
      @cc
    elsif offset == NVME_REG_CSTS
      @csts
    elsif offset == NVME_REG_AQA
      @aqa
    elsif offset == NVME_REG_ASQ
      (@asq_base & 0xFFFF_FFFF_u64).to_u32
    elsif offset == NVME_REG_ASQ_HI
      ((@asq_base >> 32_u64) & 0xFFFF_FFFF_u64).to_u32
    elsif offset == NVME_REG_ACQ
      (@acq_base & 0xFFFF_FFFF_u64).to_u32
    elsif offset == NVME_REG_ACQ_HI
      ((@acq_base >> 32_u64) & 0xFFFF_FFFF_u64).to_u32
    else
      0_u32
    end
  end

  pub def mmio_read64(offset: UInt64) -> UInt64
    if offset == NVME_REG_CAP
      @cap
    elsif offset == NVME_REG_ASQ
      @asq_base
    elsif offset == NVME_REG_ACQ
      @acq_base
    else
      mmio_read32(offset).to_u64
    end
  end

  pub def mmio_write64(offset: UInt64, val: UInt64)
    if offset == NVME_REG_ASQ
      @asq_base = val & 0xFFFF_FFFF_FFFF_F000_u64
    elsif offset == NVME_REG_ACQ
      @acq_base = val & 0xFFFF_FFFF_FFFF_F000_u64
    else
      mmio_write32(offset, (val & 0xFFFF_FFFF_u64).to_u32)
    end
  end

  pub def mmio_write32(offset: UInt64, val: UInt32)
    if offset >= NVME_REG_DBS
      handle_doorbell_write!(offset, val)
      return
    end
    if offset == NVME_REG_INTMS
      @intms = @intms | val
    elsif offset == NVME_REG_INTMC
      @intms = @intms & (val ^ 0xFFFF_FFFF_u32)
    elsif offset == NVME_REG_CC
      handle_cc_write!(val)
    elsif offset == NVME_REG_AQA
      @aqa = val & 0x0FFF_0FFF_u32
    elsif offset == NVME_REG_ASQ
      @asq_base = (@asq_base & 0xFFFF_FFFF_0000_0000_u64) | (val & 0xFFFF_F000_u32).to_u64
    elsif offset == NVME_REG_ASQ_HI
      @asq_base = (@asq_base & 0x0000_0000_FFFF_FFFF_u64) | (val.to_u64 << 32_u64)
    elsif offset == NVME_REG_ACQ
      @acq_base = (@acq_base & 0xFFFF_FFFF_0000_0000_u64) | (val & 0xFFFF_F000_u32).to_u64
    elsif offset == NVME_REG_ACQ_HI
      @acq_base = (@acq_base & 0x0000_0000_FFFF_FFFF_u64) | (val.to_u64 << 32_u64)
    end
  end

  def handle_cc_write!(val: UInt32)
    was_en = (@cc & NVME_CC_EN) != 0_u32
    now_en = (val & NVME_CC_EN) != 0_u32
    @cc = val

    if (val & NVME_CC_SHN_MASK) != 0_u32
      @csts = (@csts & (0xC_u32 ^ 0xFFFF_FFFF_u32)) | NVME_CSTS_SHST_COMPLETE
    end

    if !was_en && now_en
      # Controller enable: instantiate Admin SQ/CQ (QID=0) from AQA/ASQ/ACQ
      asqs = nvme_aqa_asqs(@aqa)
      acqs = nvme_aqa_acqs(@aqa)
      @sqs = Array[NvmeSubmissionQueue].new
      @cqs = Array[NvmeCompletionQueue].new
      if asqs >= 2_u32 && acqs >= 2_u32
        @sqs.push!(NvmeSubmissionQueue.create(0_u16, 0_u16, asqs, @asq_base))
        @cqs.push!(NvmeCompletionQueue.create(0_u16, acqs, @acq_base, 0_u16))
        @csts = NVME_CSTS_RDY
      else
        @csts = NVME_CSTS_CFS
      end
    elsif was_en && !now_en
      # Controller disable / reset
      @sqs = Array[NvmeSubmissionQueue].new
      @cqs = Array[NvmeCompletionQueue].new
      @csts = 0_u32
    end
  end

  # ---- Queue Lookup & Submission Helpers ----

  def find_sq_idx(qid: UInt16) -> Option[UInt64]
    i = 0_u64
    while i < @sqs.size
      return Some(i) if @sqs[i].qid == qid && @sqs[i].active
      i += 1_u64
    end
    None
  end

  def find_cq_idx(qid: UInt16) -> Option[UInt64]
    i = 0_u64
    while i < @cqs.size
      return Some(i) if @cqs[i].qid == qid && @cqs[i].active
      i += 1_u64
    end
    None
  end

  def find_ns_idx(nsid: UInt32) -> Option[UInt64]
    i = 0_u64
    while i < @namespaces.size
      return Some(i) if @namespaces[i].nsid == nsid
      i += 1_u64
    end
    None
  end

  pub def active_sq_count -> UInt32
    count = 0_u32
    i = 0_u64
    while i < @sqs.size
      count += 1_u32 if @sqs[i].active
      i += 1_u64
    end
    count
  end

  pub def active_cq_count -> UInt32
    count = 0_u32
    i = 0_u64
    while i < @cqs.size
      count += 1_u32 if @cqs[i].active
      i += 1_u64
    end
    count
  end

  # Places an SQE into the next tail slot of SQ `qid` and rings its BAR0 SQ Tail Doorbell.
  pub def submit_cmd!(qid: UInt16, sqe: NvmeSqe) -> Result[UInt32, String]
    sq_idx_opt = find_sq_idx(qid)
    match sq_idx_opt
      when None then Err("NVMe SQ #{qid} does not exist")
      when Some(idx)
        slot = @sqs[idx].tail
        @sqs[idx].write_sqe!(slot, sqe)
        new_tail = nvme_queue_next_idx(slot, @sqs[idx].qsize)
        db_off = nvme_doorbell_offset(qid.to_u32, false, @dstrd)
        mmio_write32(db_off, new_tail)
        Ok(new_tail)
    end
  end

  pub def pop_cqe!(cqid: UInt16) -> Option[NvmeCqe]
    match find_cq_idx(cqid)
      when None then None
      when Some(idx) then @cqs[idx].pop_cqe!
    end
  end

  def handle_doorbell_write!(offset: UInt64, val: UInt32)
    stride = nvme_doorbell_stride(@dstrd)
    rel = offset - NVME_REG_DBS
    return if (rel % stride) != 0_u64
    db_idx = rel / stride
    qid = (db_idx / 2_u64).to_u16
    is_cq = (db_idx % 2_u64) == 1_u64

    if is_cq
      match find_cq_idx(qid)
        when Some(ci)
          if val < @cqs[ci].qsize
            @cqs[ci].head = val
          end
        when None then nil
      end
    else
      process_sq_doorbell!(qid, val)
    end
  end

  def process_sq_doorbell!(sqid: UInt16, new_tail: UInt32)
    match find_sq_idx(sqid)
      when None then return
      when Some(si)
        return if new_tail >= @sqs[si].qsize
        @sqs[si].tail = new_tail
        while @sqs[si].head != @sqs[si].tail
          h = @sqs[si].head
          sqe = @sqs[si].entries[h.to_u64]
          next_h = nvme_queue_next_idx(h, @sqs[si].qsize)
          @sqs[si].head = next_h
          cqid = @sqs[si].cqid
          if sqid == 0_u16
            execute_admin_cmd!(sqe, next_h.to_u16)
          else
            execute_io_cmd!(sqid, cqid, sqe, next_h.to_u16)
          end
        end
    end
  end

  def post_completion!(cqid: UInt16, dw0: UInt32, sq_head: UInt16, sq_id: UInt16, cid: UInt16, status: UInt16)
    match find_cq_idx(cqid)
      when Some(ci)
        @cqs[ci].post_cqe!(dw0, sq_head, sq_id, cid, status)
      when None then nil
    end
  end

  # ---- Admin Command Execution ----

  def execute_admin_cmd!(sqe: NvmeSqe, sq_head: UInt16)
    @admin_cmds_executed += 1_u64
    op = sqe.opcode
    if op == NVME_ADMIN_IDENTIFY
      cns = (sqe.cdw10 & 0xFF_u32).to_u8
      status = handle_identify!(cns, sqe.nsid)
      post_completion!(0_u16, 0_u32, sq_head, 0_u16, sqe.cid, status)
    elsif op == NVME_ADMIN_CREATE_CQ
      cqid = (sqe.cdw10 & 0xFFFF_u32).to_u16
      qsize = ((sqe.cdw10 >> 16_u32) & 0xFFFF_u32) + 1_u32
      irq_vec = ((sqe.cdw11 >> 16_u32) & 0xFFFF_u32).to_u16
      status = handle_create_cq!(cqid, qsize, sqe.prp1, irq_vec)
      post_completion!(0_u16, 0_u32, sq_head, 0_u16, sqe.cid, status)
    elsif op == NVME_ADMIN_CREATE_SQ
      sqid = (sqe.cdw10 & 0xFFFF_u32).to_u16
      qsize = ((sqe.cdw10 >> 16_u32) & 0xFFFF_u32) + 1_u32
      cqid = ((sqe.cdw11 >> 16_u32) & 0xFFFF_u32).to_u16
      status = handle_create_sq!(sqid, cqid, qsize, sqe.prp1)
      post_completion!(0_u16, 0_u32, sq_head, 0_u16, sqe.cid, status)
    elsif op == NVME_ADMIN_DELETE_SQ
      sqid = (sqe.cdw10 & 0xFFFF_u32).to_u16
      status = handle_delete_sq!(sqid)
      post_completion!(0_u16, 0_u32, sq_head, 0_u16, sqe.cid, status)
    elsif op == NVME_ADMIN_DELETE_CQ
      cqid = (sqe.cdw10 & 0xFFFF_u32).to_u16
      status = handle_delete_cq!(cqid)
      post_completion!(0_u16, 0_u32, sq_head, 0_u16, sqe.cid, status)
    elsif op == NVME_ADMIN_GET_FEATURES || op == NVME_ADMIN_SET_FEATURES
      fid = (sqe.cdw10 & 0xFF_u32).to_u8
      if fid == NVME_FEAT_NUM_QUEUES
        nq = (@max_io_queues - 1_u16).to_u32
        dw0 = nq | (nq << 16_u32)
        post_completion!(0_u16, dw0, sq_head, 0_u16, sqe.cid, NVME_SC_SUCCESS)
      else
        post_completion!(0_u16, 0_u32, sq_head, 0_u16, sqe.cid, NVME_SC_SUCCESS)
      end
    else
      post_completion!(0_u16, 0_u32, sq_head, 0_u16, sqe.cid, NVME_SC_INVALID_OPCODE)
    end
  end

  def handle_identify!(cns: UInt8, nsid: UInt32) -> UInt16
    buf = Array[UInt8].new
    buf.resize!(4096_u64)

    if cns == NVME_CNS_CONTROLLER
      put_le_u16!(mut buf, 0_u64, NVME_PCI_VENDOR_ID)
      put_le_u16!(mut buf, 2_u64, NVME_PCI_VENDOR_ID)
      put_ascii_padded!(mut buf, 4_u64, 20_u64, @serial)
      put_ascii_padded!(mut buf, 24_u64, 40_u64, @model)
      put_ascii_padded!(mut buf, 64_u64, 8_u64, @firmware_rev)
      buf[77] = 5_u8 # MDTS = 2^5 pages = 128 KiB
      put_le_u32!(mut buf, 80_u64, @vs)
      buf[512] = 0x66_u8 # SQES: min=64B (6), max=64B (6)
      buf[513] = 0x44_u8 # CQES: min=16B (4), max=16B (4)
      put_le_u32!(mut buf, 516_u64, NVME_MAX_NAMESPACES)
      @last_identify_buf = buf
      NVME_SC_SUCCESS
    elsif cns == NVME_CNS_NAMESPACE
      match find_ns_idx(nsid)
        when None then NVME_SC_INVALID_NS
        when Some(ni)
          ns = @namespaces[ni]
          put_le_u64!(mut buf, 0_u64, ns.total_lbas)  # NSZE
          put_le_u64!(mut buf, 8_u64, ns.total_lbas)  # NCAP
          put_le_u64!(mut buf, 16_u64, ns.total_lbas) # NUSE
          buf[25] = 0_u8 # NLBAF = 0 (1 format)
          buf[26] = 0_u8 # FLBAS = format 0
          lbads = if ns.block_size == 4096_u64 then 12_u8 else 9_u8 end
          buf[130] = lbads # LBAF0 LBADS
          @last_identify_buf = buf
          NVME_SC_SUCCESS
      end
    elsif cns == NVME_CNS_ACTIVE_NS_LIST
      off = 0_u64
      i = 0_u64
      while i < @namespaces.size && off + 4_u64 <= 4096_u64
        if @namespaces[i].nsid > nsid
          put_le_u32!(mut buf, off, @namespaces[i].nsid)
          off += 4_u64
        end
        i += 1_u64
      end
      @last_identify_buf = buf
      NVME_SC_SUCCESS
    else
      NVME_SC_INVALID_FIELD
    end
  end

  def handle_create_cq!(cqid: UInt16, qsize: UInt32, base_addr: UInt64, irq_vec: UInt16) -> UInt16
    return NVME_SC_QID_INVALID if cqid == 0_u16 || cqid > @max_io_queues
    return NVME_SC_QUEUE_SIZE if qsize < 2_u32 || qsize > 65536_u32
    match find_cq_idx(cqid)
      when Some(_) then return NVME_SC_QID_INVALID
      when None then nil
    end
    @cqs.push!(NvmeCompletionQueue.create(cqid, qsize, base_addr, irq_vec))
    NVME_SC_SUCCESS
  end

  def handle_create_sq!(sqid: UInt16, cqid: UInt16, qsize: UInt32, base_addr: UInt64) -> UInt16
    return NVME_SC_QID_INVALID if sqid == 0_u16 || sqid > @max_io_queues
    return NVME_SC_QUEUE_SIZE if qsize < 2_u32 || qsize > 65536_u32
    match find_sq_idx(sqid)
      when Some(_) then return NVME_SC_QID_INVALID
      when None then nil
    end
    match find_cq_idx(cqid)
      when None then return NVME_SC_CQ_INVALID
      when Some(_) then nil
    end
    @sqs.push!(NvmeSubmissionQueue.create(sqid, cqid, qsize, base_addr))
    NVME_SC_SUCCESS
  end

  def handle_delete_sq!(sqid: UInt16) -> UInt16
    return NVME_SC_QID_INVALID if sqid == 0_u16
    match find_sq_idx(sqid)
      when None then NVME_SC_QID_INVALID
      when Some(si)
        @sqs[si].active = false
        NVME_SC_SUCCESS
    end
  end

  def handle_delete_cq!(cqid: UInt16) -> UInt16
    return NVME_SC_QID_INVALID if cqid == 0_u16
    # Refuse deleting CQ if an active SQ still references it
    i = 0_u64
    while i < @sqs.size
      if @sqs[i].active && @sqs[i].cqid == cqid
        return NVME_SC_CQ_INVALID
      end
      i += 1_u64
    end
    match find_cq_idx(cqid)
      when None then NVME_SC_QID_INVALID
      when Some(ci)
        @cqs[ci].active = false
        NVME_SC_SUCCESS
    end
  end

  # ---- NVM I/O Command Execution ----

  def execute_io_cmd!(sqid: UInt16, cqid: UInt16, sqe: NvmeSqe, sq_head: UInt16)
    @io_cmds_executed += 1_u64
    match find_ns_idx(sqe.nsid)
      when None
        post_completion!(cqid, 0_u32, sq_head, sqid, sqe.cid, NVME_SC_INVALID_NS)
        return
      when Some(ni)
        slba = sqe.cdw10.to_u64 | (sqe.cdw11.to_u64 << 32_u64)
        nlb = (sqe.cdw12 & 0xFFFF_u32).to_u64 + 1_u64
        op = sqe.opcode
        if op == NVME_CMD_READ
          match @namespaces[ni].read_lbas(slba, nlb)
            when Ok(buf)
              @last_read_buf = buf
              post_completion!(cqid, 0_u32, sq_head, sqid, sqe.cid, NVME_SC_SUCCESS)
            when Err(sc)
              post_completion!(cqid, 0_u32, sq_head, sqid, sqe.cid, sc)
          end
        elsif op == NVME_CMD_WRITE
          match @namespaces[ni].write_lbas!(slba, nlb, @pending_write_buf)
            when Ok(_)
              post_completion!(cqid, 0_u32, sq_head, sqid, sqe.cid, NVME_SC_SUCCESS)
            when Err(sc)
              post_completion!(cqid, 0_u32, sq_head, sqid, sqe.cid, sc)
          end
        elsif op == NVME_CMD_FLUSH
          @namespaces[ni].flush_count += 1_u64
          post_completion!(cqid, 0_u32, sq_head, sqid, sqe.cid, NVME_SC_SUCCESS)
        elsif op == NVME_CMD_DSM
          if (sqe.cdw11 & NVME_DSM_ATTR_DEALLOCATE) != 0_u32
            match @namespaces[ni].deallocate_lbas!(sqe.prp1, sqe.cdw12.to_u64)
              when Ok(_)
                post_completion!(cqid, 0_u32, sq_head, sqid, sqe.cid, NVME_SC_SUCCESS)
              when Err(sc)
                post_completion!(cqid, 0_u32, sq_head, sqid, sqe.cid, sc)
            end
          else
            post_completion!(cqid, 0_u32, sq_head, sqid, sqe.cid, NVME_SC_SUCCESS)
          end
        else
          post_completion!(cqid, 0_u32, sq_head, sqid, sqe.cid, NVME_SC_INVALID_OPCODE)
        end
    end
  end
end
