# Hyperion — Pure-Demantoid Advanced VirtIO Storage Subsystem
#
# Implements:
# - **STO-01 (Part 2)**: Packed Virtqueue (VirtIO 1.1+ wrap-counter & avail/used
#   flag math verified with `dm verify`) + VirtIO-Blk Multi-Queue Dispatcher
#   wired to `IoUringEngine`.
# - **STO-03**: `VirtioFs` device model (hiprio + request queues, 36-byte FUSE
#   tag config, DAX window GPA/size allocator with verified bounds,
#   `vhost-user-fs` binding).
# - **STO-05**: `VirtioScsi` controller (CDB parsing: `TEST_UNIT_READY`, `INQUIRY`,
#   `READ_CAPACITY_10`/`16`, `READ_10`/`16`, `WRITE_10`/`16`, `UNMAP`), hotplug
#   LUN table, online live-resize notifier (`VIRTIO_SCSI_T_PARAM_CHANGE` + Unit
#   Attention), and dual token-bucket IOPS/bandwidth QoS throttler.
# - **STO-06**: Changed Block Tracking (CBT) Persistent Dirty Bitmap engine
#   (verified granularity/bit-index math, mark-dirty, clear, coalesced extent
#   export, merge, rotate, and persistent binary serialization).

module HyperionVirtioStorage

import io_uring

# ============================================================================
# Constants — Packed Virtqueue, VirtIO-FS, VirtIO-SCSI, CBT
# ============================================================================

# Packed Virtqueue descriptor flags (VirtIO 1.1+ Section 2.7.1)
pub const VIRTQ_PACKED_DESC_F_NEXT: UInt16 = 0x0001_u16
pub const VIRTQ_PACKED_DESC_F_WRITE: UInt16 = 0x0002_u16
pub const VIRTQ_PACKED_DESC_F_INDIRECT: UInt16 = 0x0004_u16
pub const VIRTQ_PACKED_DESC_F_AVAIL: UInt16 = 0x0080_u16
pub const VIRTQ_PACKED_DESC_F_USED: UInt16 = 0x8000_u16

# VirtIO-FS constants (VirtIO 1.2 Section 5.11)
pub const VIRTIO_DEV_FS: UInt32 = 26_u32
pub const VIRTIO_FS_TAG_MAX_LEN: UInt64 = 36_u64
pub const VIRTIO_FS_HIPRIO_QUEUE: UInt32 = 0_u32
pub const VIRTIO_FS_REQ_QUEUE_BASE: UInt32 = 1_u32
pub const VIRTIO_FS_DAX_PAGE_SIZE: UInt64 = 4096_u64

# VirtIO-SCSI constants (VirtIO 1.2 Section 5.6)
pub const VIRTIO_DEV_SCSI: UInt32 = 8_u32
pub const VIRTIO_SCSI_S_OK: UInt8 = 0_u8
pub const VIRTIO_SCSI_S_BAD_TARGET: UInt8 = 3_u8
pub const VIRTIO_SCSI_S_BUSY: UInt8 = 5_u8
pub const VIRTIO_SCSI_T_TRANSPORT_RESET: UInt32 = 1_u32
pub const VIRTIO_SCSI_T_PARAM_CHANGE: UInt32 = 3_u32

# SCSI CDB Opcodes
pub const SCSI_OP_TEST_UNIT_READY: UInt8 = 0x00_u8
pub const SCSI_OP_INQUIRY: UInt8 = 0x12_u8
pub const SCSI_OP_READ_CAPACITY_10: UInt8 = 0x25_u8
pub const SCSI_OP_READ_10: UInt8 = 0x28_u8
pub const SCSI_OP_WRITE_10: UInt8 = 0x2A_u8
pub const SCSI_OP_UNMAP: UInt8 = 0x42_u8
pub const SCSI_OP_READ_16: UInt8 = 0x88_u8
pub const SCSI_OP_WRITE_16: UInt8 = 0x8A_u8
pub const SCSI_OP_SERVICE_ACTION_IN_16: UInt8 = 0x9E_u8
pub const SCSI_SAI_READ_CAPACITY_16: UInt8 = 0x10_u8

# SCSI Status & Sense Codes
pub const SCSI_STATUS_GOOD: UInt8 = 0x00_u8
pub const SCSI_STATUS_CHECK_CONDITION: UInt8 = 0x02_u8
pub const SCSI_STATUS_BUSY: UInt8 = 0x08_u8
pub const SCSI_SENSE_NO_SENSE: UInt8 = 0x00_u8
pub const SCSI_SENSE_ILLEGAL_REQUEST: UInt8 = 0x05_u8
pub const SCSI_SENSE_UNIT_ATTENTION: UInt8 = 0x06_u8
pub const SCSI_SENSE_DATA_PROTECT: UInt8 = 0x07_u8
pub const SCSI_ASC_CAPACITY_DATA_CHANGED: UInt8 = 0x2A_u8
pub const SCSI_ASCQ_CAPACITY_DATA_CHANGED: UInt8 = 0x09_u8

# CBT Persistent Dirty Bitmap Magic ("HCBT")
pub const CBT_MAGIC_0: UInt8 = 0x48_u8 # 'H'
pub const CBT_MAGIC_1: UInt8 = 0x43_u8 # 'C'
pub const CBT_MAGIC_2: UInt8 = 0x42_u8 # 'B'
pub const CBT_MAGIC_3: UInt8 = 0x54_u8 # 'T'
pub const CBT_FORMAT_VERSION: UInt32 = 1_u32

# ============================================================================
# 1. Formally Verified Kernels — Packed VQ, DAX, SCSI QoS, CBT (`dm verify`)
# ============================================================================

# ---- STO-01: Packed Virtqueue & Multi-Queue Verified Math ----

# A packed virtqueue descriptor is available to the device iff
# `AVAIL(bit 7) == wrap_counter && USED(bit 15) != wrap_counter`.
pub verified total def packed_desc_is_avail?(flags: UInt16, wrap_counter: Bool) -> res: Bool
  ensures res == ((((flags & 0x0080) != 0) == wrap_counter) && (((flags & 0x8000) != 0) != wrap_counter))

  avail = (flags & 0x0080_u16) != 0_u16
  used = (flags & 0x8000_u16) != 0_u16
  avail == wrap_counter && used != wrap_counter
end

# A packed virtqueue descriptor has been marked used by the device iff
# `AVAIL(bit 7) == wrap_counter && USED(bit 15) == wrap_counter`.
pub verified total def packed_desc_is_used?(flags: UInt16, wrap_counter: Bool) -> res: Bool
  ensures res == ((((flags & 0x0080) != 0) == wrap_counter) && (((flags & 0x8000) != 0) == wrap_counter))

  avail = (flags & 0x0080_u16) != 0_u16
  used = (flags & 0x8000_u16) != 0_u16
  avail == wrap_counter && used == wrap_counter
end

# Builds packed descriptor flags marking a descriptor AVAILABLE for `wrap_counter`
# (preserves VirtIO descriptor base flags NEXT|WRITE|INDIRECT in bits 0..2).
pub verified total def packed_make_avail_flags(base_flags: UInt16, wrap_counter: Bool) -> res: UInt16
  ensures (wrap_counter ==> res == (base_flags & 7) + 128 && res >= 128 && res <= 135)
  ensures (!wrap_counter ==> res == (base_flags & 7) + 32768 && res >= 32768 && res <= 32775)

  clean = base_flags & 7_u16
  if wrap_counter
    clean + 128_u16
  else
    clean + 32768_u16
  end
end

# Builds packed descriptor flags marking a descriptor USED for `wrap_counter`
# (preserves VirtIO descriptor base flags NEXT|WRITE|INDIRECT in bits 0..2).
pub verified total def packed_make_used_flags(base_flags: UInt16, wrap_counter: Bool) -> res: UInt16
  ensures (wrap_counter ==> res == (base_flags & 7) + 32896 && res >= 32896 && res <= 32903)
  ensures (!wrap_counter ==> res == (base_flags & 7) && res <= 7)

  clean = base_flags & 7_u16
  if wrap_counter
    clean + 32896_u16
  else
    clean
  end
end

# Advances packed ring index by `step` modulo `qsize`.
pub verified total def packed_advance_index(idx: UInt32, step: UInt32, qsize: UInt32) -> res: UInt32
  requires qsize >= 1 && qsize <= 32768
  requires idx < qsize && step <= qsize
  ensures  res < qsize
  ensures  (idx + step < qsize ==> res == idx + step)
  ensures  (idx + step >= qsize ==> res == idx + step - qsize)

  if idx + step < qsize
    idx + step
  else
    idx + step - qsize
  end
end

# Returns true iff advancing `idx` by `step` wraps past `qsize` (flipping the wrap counter).
pub verified total def packed_should_flip_wrap?(idx: UInt32, step: UInt32, qsize: UInt32) -> res: Bool
  requires qsize >= 1 && qsize <= 32768
  requires idx < qsize && step <= qsize
  ensures  res == (idx + step >= qsize)

  idx + step >= qsize
end

# Deterministic vCPU-to-VirtIO-Blk queue affinity mapping.
pub verified total def mq_select_queue(vcpu_id: UInt32, num_queues: UInt32) -> res: UInt32
  requires num_queues >= 1 && num_queues <= 256
  ensures  res < num_queues && res == vcpu_id % num_queues

  vcpu_id % num_queues
end

# ---- STO-03: VirtIO-FS DAX Window Verified Bounds ----

# Overflow-safe DAX window offset+length containment check.
pub verified total def dax_region_in_bounds?(offset: UInt64, len: UInt64, window_size: UInt64) -> res: Bool
  ensures res == (len > 0 && offset <= window_size && len <= window_size - offset)

  len > 0_u64 && offset <= window_size && len <= window_size - offset
end

# Translates a DAX window offset to a Guest Physical Address (GPA), proving no overflow.
pub verified total def dax_gpa_for_offset(window_gpa: UInt64, offset: UInt64, len: UInt64, window_size: UInt64) -> res: UInt64?
  requires window_gpa <= UInt64::MAX - window_size
  ensures match res
    when Some(gpa) then len > 0 && offset <= window_size && len <= window_size - offset && gpa == window_gpa + offset && gpa + len <= window_gpa + window_size
    when None      then len == 0 || offset > window_size || len > window_size - offset
  end

  return nil if !dax_region_in_bounds?(offset, len, window_size)
  Some(window_gpa + offset)
end

# Aligns a DAX mapping size up to a 4 KiB page boundary.
pub verified total def dax_align_up_page(size: UInt64) -> res: UInt64
  requires size <= UInt64::MAX - 4096
  ensures  res >= size && res < size + 4096
  ensures  res % 4096 == 0

  rem = size % 4096_u64
  if rem == 0_u64
    size
  else
    size + (4096_u64 - rem)
  end
end

# ---- STO-05: VirtIO-SCSI LBA & Token-Bucket QoS Verified Math ----

pub verified total def scsi_lba_in_bounds?(lba: UInt64, block_count: UInt64, total_blocks: UInt64) -> res: Bool
  ensures res == (lba <= total_blocks && block_count <= total_blocks - lba)

  lba <= total_blocks && block_count <= total_blocks - lba
end

# Overflow-safe token accrual from `(dt_ns, rate_per_sec)` clamped to `burst_cap`.
# Uses 128-bit intermediate multiplication so `dt_ns * rate_per_sec` can NEVER overflow
# for any 64-bit `dt_ns` and `rate_per_sec`.
pub def qos_calc_added_tokens(dt_ns: UInt64, rate_per_sec: UInt64, burst_cap: UInt64) -> UInt64
  return 0_u64 if burst_cap == 0_u64 || rate_per_sec == 0_u64 || dt_ns == 0_u64
  prod = dt_ns.to_u128 * rate_per_sec.to_u128
  toks = prod / 1_000_000_000_u128
  if toks >= burst_cap.to_u128
    burst_cap
  else
    toks.to_u64
  end
end

# Token-bucket refill clamped to `burst_cap`.
pub verified total def qos_refill_tokens(current: UInt64, added: UInt64, burst_cap: UInt64) -> res: UInt64
  requires current <= burst_cap
  requires added <= UInt64::MAX - burst_cap
  ensures  res <= burst_cap
  ensures  res >= current
  ensures  (current + added <= burst_cap ==> res == current + added)
  ensures  (current + added > burst_cap ==> res == burst_cap)

  total = current + added
  if total > burst_cap
    burst_cap
  else
    total
  end
end

# Token-bucket consumption: succeeds iff `available >= cost`.
pub verified total def qos_consume_tokens(available: UInt64, cost: UInt64) -> res: UInt64?
  ensures match res
    when Some(rem) then available >= cost && rem == available - cost
    when None      then available < cost
  end

  return nil if available < cost
  Some(available - cost)
end

# ---- STO-06: CBT Dirty Bitmap Verified Granularity & Indexing Math ----

# Total dirty-bitmap bits required to cover `disk_bytes` at `granularity` (4 KiB..=64 MiB).
pub verified total def cbt_total_bits(disk_bytes: UInt64, granularity: UInt64) -> res: UInt64
  requires granularity >= 4096 && granularity <= 67108864
  requires disk_bytes <= UInt64::MAX - granularity
  ensures  (disk_bytes == 0 ==> res == 0)
  ensures  (disk_bytes > 0 ==> res == (disk_bytes + granularity - 1) / granularity)

  if disk_bytes == 0_u64
    0_u64
  else
    (disk_bytes + granularity - 1_u64) / granularity
  end
end

# Maps a byte offset to its CBT dirty-bitmap bit index.
pub verified total def cbt_bit_index(byte_offset: UInt64, granularity: UInt64) -> res: UInt64
  requires granularity >= 4096 && granularity <= 67108864
  ensures  res == byte_offset / granularity

  byte_offset / granularity
end

# Maps a bit index to its 64-bit backing word index.
pub verified total def cbt_word_index(bit_idx: UInt64) -> res: UInt64
  ensures res == bit_idx / 64

  bit_idx / 64_u64
end

# Maps a bit index to its bit offset within a 64-bit word (`0..63`).
pub verified total def cbt_word_bit(bit_idx: UInt64) -> res: UInt64
  ensures res < 64 && res == bit_idx % 64

  bit_idx % 64_u64
end

# Number of 64-bit words needed to store `total_bits`.
pub verified total def cbt_word_count(total_bits: UInt64) -> res: UInt64
  requires total_bits <= UInt64::MAX - 63
  ensures  (total_bits == 0 ==> res == 0)
  ensures  (total_bits > 0 ==> res == (total_bits + 63) / 64 && res >= 1)

  if total_bits == 0_u64
    0_u64
  else
    (total_bits + 63_u64) / 64_u64
  end
end

# ============================================================================
# Byte Endian Helpers
# ============================================================================

def be_u16(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if off + 2_u64 > buf.size
  (buf[off].to_u16 << 8_u16) | buf[off + 1_u64].to_u16
end

def be_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  (buf[off].to_u32 << 24_u32) |
  (buf[off + 1_u64].to_u32 << 16_u32) |
  (buf[off + 2_u64].to_u32 << 8_u32) |
  buf[off + 3_u64].to_u32
end

def be_u64(buf: Array[UInt8], off: UInt64) -> UInt64
  return 0_u64 if off + 8_u64 > buf.size
  (be_u32(buf, off).to_u64 << 32_u64) | be_u32(buf, off + 4_u64).to_u64
end

def put_be_u32!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  return if off + 4_u64 > buf.size
  buf[off] = ((v >> 24_u32) & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = (v & 0xFF_u32).to_u8
end

def put_be_u64!(mut buf: Array[UInt8], off: UInt64, v: UInt64)
  return if off + 8_u64 > buf.size
  put_be_u32!(mut buf, off, ((v >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
  put_be_u32!(mut buf, off + 4_u64, (v & 0xFFFF_FFFF_u64).to_u32)
end

def push_le_u32!(mut buf: Array[UInt8], v: UInt32)
  buf.push!((v & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
end

def push_le_u64!(mut buf: Array[UInt8], v: UInt64)
  push_le_u32!(mut buf, (v & 0xFFFF_FFFF_u64).to_u32)
  push_le_u32!(mut buf, ((v >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
end

def read_le_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  buf[off].to_u32 |
  (buf[off + 1_u64].to_u32 << 8_u32) |
  (buf[off + 2_u64].to_u32 << 16_u32) |
  (buf[off + 3_u64].to_u32 << 24_u32)
end

def read_le_u64(buf: Array[UInt8], off: UInt64) -> UInt64
  return 0_u64 if off + 8_u64 > buf.size
  read_le_u32(buf, off).to_u64 | (read_le_u32(buf, off + 4_u64).to_u64 << 32_u64)
end

# ============================================================================
# 2. STO-01 (Part 2): Packed Virtqueue & VirtIO-Blk Multi-Queue Dispatcher
# ============================================================================

#[repr(C)]
pub struct PackedVirtqDesc
  addr: UInt64
  len: UInt32
  id: UInt16
  flags: UInt16
end

impl PackedVirtqDesc
  pub def empty -> PackedVirtqDesc
    PackedVirtqDesc.new(addr: 0_u64, len: 0_u32, id: 0_u16, flags: 0_u16)
  end
end

pub struct PackedVirtqueue
  qsize: UInt32
  driver_idx: UInt32
  driver_wrap: Bool
  device_idx: UInt32
  device_wrap: Bool
  used_idx: UInt32
  used_wrap: Bool
  descs: Array[PackedVirtqDesc]
end

impl PackedVirtqueue
  pub def create(qsize: UInt32) -> Result[PackedVirtqueue, String]
    if qsize < 1_u32 || qsize > 32768_u32
      return Err("packed virtqueue size out of range 1..=32768 (got #{qsize})")
    end
    arr = Array[PackedVirtqDesc].new
    i = 0_u32
    while i < qsize
      arr.push!(PackedVirtqDesc.empty)
      i += 1_u32
    end
    # Per VirtIO 1.1+ Section 2.7.1: both driver and device wrap counters start at 1 (true).
    Ok(PackedVirtqueue.new(
      qsize: qsize,
      driver_idx: 0_u32,
      driver_wrap: true,
      device_idx: 0_u32,
      device_wrap: true,
      used_idx: 0_u32,
      used_wrap: true,
      descs: arr
    ))
  end

  # Driver publishes a single descriptor into the packed ring.
  pub def driver_submit!(addr: UInt64, len: UInt32, id: UInt16, base_flags: UInt16 = 0_u16) -> UInt32
    slot = @driver_idx
    flags = packed_make_avail_flags(base_flags, @driver_wrap)
    @descs[slot.to_u64] = PackedVirtqDesc.new(addr: addr, len: len, id: id, flags: flags)
    if packed_should_flip_wrap?(slot, 1_u32, @qsize)
      @driver_wrap = !@driver_wrap
    end
    @driver_idx = packed_advance_index(slot, 1_u32, @qsize)
    slot
  end

  # Device polls the next available descriptor if AVAIL == device_wrap && USED != device_wrap.
  pub def device_poll_avail! -> Option[PackedVirtqDesc]
    slot = @device_idx
    d = @descs[slot.to_u64]
    return None if !packed_desc_is_avail?(d.flags, @device_wrap)
    if packed_should_flip_wrap?(slot, 1_u32, @qsize)
      @device_wrap = !@device_wrap
    end
    @device_idx = packed_advance_index(slot, 1_u32, @qsize)
    Some(d)
  end

  # Device writes a used descriptor back at `used_idx` with AVAIL == used_wrap && USED == used_wrap.
  pub def device_mark_used!(id: UInt16, written_len: UInt32, is_write: Bool = false) -> UInt32
    slot = @used_idx
    base = if is_write then VIRTQ_PACKED_DESC_F_WRITE else 0_u16 end
    flags = packed_make_used_flags(base, @used_wrap)
    @descs[slot.to_u64] = PackedVirtqDesc.new(addr: 0_u64, len: written_len, id: id, flags: flags)
    if packed_should_flip_wrap?(slot, 1_u32, @qsize)
      @used_wrap = !@used_wrap
    end
    @used_idx = packed_advance_index(slot, 1_u32, @qsize)
    slot
  end

  pub def desc_at(slot: UInt32) -> PackedVirtqDesc
    @descs[slot.to_u64]
  end
end

pub struct BlkMqQueue
  queue_id: UInt32
  ring: PackedVirtqueue
  engine: io_uring.IoUringEngine
  dispatched_ops: UInt64
  completed_ops: UInt64
end

pub struct VirtioBlkMqDispatcher
  num_queues: UInt32
  queues: Array[BlkMqQueue]
  total_dispatched: UInt64
  total_completed: UInt64
end

impl VirtioBlkMqDispatcher
  pub def create(num_queues: UInt32, qsize: UInt32 = 64_u32) -> Result[VirtioBlkMqDispatcher, String]
    if num_queues < 1_u32 || num_queues > 256_u32
      return Err("VirtIO-Blk MQ num_queues must be in 1..=256 (got #{num_queues})")
    end
    qs = Array[BlkMqQueue].new
    i = 0_u32
    while i < num_queues
      pvq = try PackedVirtqueue.create(qsize)
      eng = try io_uring.IoUringEngine.create(qsize)
      qs.push!(BlkMqQueue.new(queue_id: i, ring: pvq, engine: eng, dispatched_ops: 0_u64, completed_ops: 0_u64))
      i += 1_u32
    end
    Ok(VirtioBlkMqDispatcher.new(num_queues: num_queues, queues: qs, total_dispatched: 0_u64, total_completed: 0_u64))
  end

  pub def dispatch_read!(vcpu_id: UInt32, req_id: UInt16, offset: UInt64, len: UInt32) -> Result[UInt32, String]
    qid = mq_select_queue(vcpu_id, @num_queues)
    @queues[qid.to_u64].ring.driver_submit!(offset, len, req_id, VIRTQ_PACKED_DESC_F_WRITE)
    match @queues[qid.to_u64].ring.device_poll_avail!
      when Some(desc)
        try @queues[qid.to_u64].engine.submit_read!(0_i32, desc.addr, desc.len, desc.id.to_u64)
        @queues[qid.to_u64].dispatched_ops += 1_u64
        @total_dispatched += 1_u64
        Ok(qid)
      when None
        Err("packed virtqueue poll failed on queue #{qid}")
    end
  end

  pub def dispatch_write!(vcpu_id: UInt32, req_id: UInt16, offset: UInt64, data: Array[UInt8]) -> Result[UInt32, String]
    qid = mq_select_queue(vcpu_id, @num_queues)
    @queues[qid.to_u64].ring.driver_submit!(offset, data.size.to_u32, req_id, 0_u16)
    match @queues[qid.to_u64].ring.device_poll_avail!
      when Some(desc)
        try @queues[qid.to_u64].engine.submit_write!(0_i32, desc.addr, data, desc.id.to_u64)
        @queues[qid.to_u64].dispatched_ops += 1_u64
        @total_dispatched += 1_u64
        Ok(qid)
      when None
        Err("packed virtqueue poll failed on queue #{qid}")
    end
  end

  pub def process_all!(mut backend: io_uring.MemBlockBackend) -> UInt32
    total = 0_u32
    i = 0_u64
    while i < @queues.size
      n = @queues[i].engine.submit_and_process!(mut backend)
      cqes = @queues[i].engine.reap_batch!(n)
      j = 0_u64
      while j < cqes.size
        c = cqes[j]
        wlen = if c.res >= 0_i32 then c.res.to_u32 else 0_u32 end
        @queues[i].ring.device_mark_used!(c.user_data.to_u16, wlen, true)
        @queues[i].completed_ops += 1_u64
        @total_completed += 1_u64
        j += 1_u64
      end
      total += n
      i += 1_u64
    end
    total
  end
end

# ============================================================================
# 3. STO-03: `VirtioFs` Device Model + DAX Window Allocator
# ============================================================================

pub struct DaxFreeRange
  offset: UInt64
  len: UInt64
end

pub struct DaxWindowMapping
  offset: UInt64
  len: UInt64
  gpa: UInt64
  inode: UInt64
  active: Bool
end

pub struct DaxWindowAllocator
  window_gpa: UInt64
  window_size: UInt64
  next_offset: UInt64
  used_bytes: UInt64
  mappings: Array[DaxWindowMapping]
  free_list: Array[DaxFreeRange]
end

impl DaxWindowAllocator
  pub def create(window_gpa: UInt64, window_size: UInt64) -> Result[DaxWindowAllocator, String]
    if window_size == 0_u64 || (window_size % VIRTIO_FS_DAX_PAGE_SIZE) != 0_u64
      return Err("DAX window_size must be a non-zero multiple of 4096")
    end
    if window_gpa > UInt64::MAX - window_size
      return Err("DAX window GPA overflows 64-bit address space")
    end
    Ok(DaxWindowAllocator.new(
      window_gpa: window_gpa,
      window_size: window_size,
      next_offset: 0_u64,
      used_bytes: 0_u64,
      mappings: Array[DaxWindowMapping].new,
      free_list: Array[DaxFreeRange].new
    ))
  end

  # Reclaims freed DAX intervals via first-fit free-list before bumping `next_offset`.
  pub def map_region!(inode: UInt64, raw_len: UInt64) -> Result[DaxWindowMapping, String]
    return Err("DAX mapping length must be > 0") if raw_len == 0_u64
    return Err("DAX mapping length too large") if raw_len > UInt64::MAX - VIRTIO_FS_DAX_PAGE_SIZE
    aligned = dax_align_up_page(raw_len)

    # 1. Try first-fit allocation from reclaimed free_list
    i = 0_u64
    while i < @free_list.size
      if @free_list[i].len >= aligned
        off = @free_list[i].offset
        if @free_list[i].len == aligned
          last = @free_list.size - 1_u64
          if i != last
            @free_list[i] = @free_list[last]
          end
          _ = @free_list.pop!
        else
          @free_list[i].offset += aligned
          @free_list[i].len -= aligned
        end
        gpa_opt = dax_gpa_for_offset(@window_gpa, off, aligned, @window_size)
        match gpa_opt
          when None then return Err("DAX GPA translation overflow")
          when Some(gpa)
            m = DaxWindowMapping.new(offset: off, len: aligned, gpa: gpa, inode: inode, active: true)
            @mappings.push!(m)
            @used_bytes += aligned
            return Ok(m)
        end
      end
      i += 1_u64
    end

    # 2. Fallback to bump allocation from `next_offset`
    if !dax_region_in_bounds?(@next_offset, aligned, @window_size)
      return Err("DAX window exhausted (next=#{@next_offset}, req=#{aligned}, cap=#{@window_size})")
    end
    gpa_opt = dax_gpa_for_offset(@window_gpa, @next_offset, aligned, @window_size)
    match gpa_opt
      when None then Err("DAX GPA translation overflow")
      when Some(gpa)
        m = DaxWindowMapping.new(offset: @next_offset, len: aligned, gpa: gpa, inode: inode, active: true)
        @mappings.push!(m)
        @next_offset += aligned
        @used_bytes += aligned
        Ok(m)
    end
  end

  def reclaim_free_range!(off: UInt64, len: UInt64)
    # Coalesce with any adjacent range already in @free_list
    mut cur_off = off
    mut cur_len = len
    merged = true
    while merged
      merged = false
      i = 0_u64
      while i < @free_list.size
        f = @free_list[i]
        if f.offset + f.len == cur_off
          cur_off = f.offset
          cur_len += f.len
          last = @free_list.size - 1_u64
          if i != last then @free_list[i] = @free_list[last] end
          _ = @free_list.pop!
          merged = true
          break
        elsif cur_off + cur_len == f.offset
          cur_len += f.len
          last = @free_list.size - 1_u64
          if i != last then @free_list[i] = @free_list[last] end
          _ = @free_list.pop!
          merged = true
          break
        end
        i += 1_u64
      end
    end
    # If this free range sits at the very end of the bump watermark, shrink `next_offset` directly
    if cur_off + cur_len == @next_offset
      @next_offset = cur_off
    else
      @free_list.push!(DaxFreeRange.new(offset: cur_off, len: cur_len))
    end
  end

  pub def unmap_by_gpa!(gpa: UInt64) -> Bool
    i = 0_u64
    while i < @mappings.size
      if @mappings[i].active && @mappings[i].gpa == gpa
        off = @mappings[i].offset
        len = @mappings[i].len
        @mappings[i].active = false
        @used_bytes -= len
        reclaim_free_range!(off, len)
        return true
      end
      i += 1_u64
    end
    false
  end

  pub def active_count -> UInt64
    count = 0_u64
    i = 0_u64
    while i < @mappings.size
      count += 1_u64 if @mappings[i].active
      i += 1_u64
    end
    count
  end
end

pub struct VirtioFsConfig
  tag: String
  num_request_queues: UInt32
end

impl VirtioFsConfig
  pub def create(tag: StrView, num_request_queues: UInt32) -> Result[VirtioFsConfig, String]
    if tag.len == 0 || tag.len.to_u64 > VIRTIO_FS_TAG_MAX_LEN
      return Err("virtio-fs tag must be 1..=36 bytes (got #{tag.len})")
    end
    if num_request_queues == 0_u32 || num_request_queues > 64_u32
      return Err("virtio-fs num_request_queues must be 1..=64 (got #{num_request_queues})")
    end
    Ok(VirtioFsConfig.new(tag: tag.to_string, num_request_queues: num_request_queues))
  end

  # Encodes 40-byte VirtIO-FS config space: 36-byte zero-padded UTF-8 tag + 4-byte LE num_request_queues.
  pub def encode -> Array[UInt8]
    out = Array[UInt8].new
    i = 0_u64
    while i < VIRTIO_FS_TAG_MAX_LEN
      if i < @tag.len.to_u64
        out.push!(@tag[i.to_i64])
      else
        out.push!(0_u8)
      end
      i += 1_u64
    end
    push_le_u32!(mut out, @num_request_queues)
    out
  end
end

pub struct VirtioFsDevice
  config: VirtioFsConfig
  dax: DaxWindowAllocator
  vhost_user_socket: String
  vhost_bound: Bool
  hiprio_requests: UInt64
  fuse_requests: UInt64
end

impl VirtioFsDevice
  pub def create(tag: StrView, num_request_queues: UInt32, dax_gpa: UInt64, dax_size: UInt64, socket_path: StrView) -> Result[VirtioFsDevice, String]
    cfg = try VirtioFsConfig.create(tag, num_request_queues)
    dax = try DaxWindowAllocator.create(dax_gpa, dax_size)
    Ok(VirtioFsDevice.new(
      config: cfg,
      dax: dax,
      vhost_user_socket: socket_path.to_string,
      vhost_bound: false,
      hiprio_requests: 0_u64,
      fuse_requests: 0_u64
    ))
  end

  pub def total_queues -> UInt32
    # Queue 0 = hiprio, Queues 1..=num_request_queues = request queues
    1_u32 + @config.num_request_queues
  end

  pub def bind_vhost_user! -> Result[Unit, String]
    return Err("vhost-user-fs socket path is empty") if @vhost_user_socket.len == 0
    @vhost_bound = true
    Ok(Unit)
  end

  pub def dispatch_queue!(queue_idx: UInt32) -> Result[Unit, String]
    if queue_idx >= total_queues
      return Err("virtio-fs queue index #{queue_idx} out of range (total=#{total_queues})")
    end
    if queue_idx == VIRTIO_FS_HIPRIO_QUEUE
      @hiprio_requests += 1_u64
    else
      @fuse_requests += 1_u64
    end
    Ok(Unit)
  end
end

# ============================================================================
# 4. STO-05: `VirtioScsi` Controller + Hotplug + Live Resize + Token-Bucket QoS
# ============================================================================

pub struct TokenBucketQos
  iops_limit: UInt64
  iops_burst: UInt64
  iops_tokens: UInt64
  bps_limit: UInt64
  bps_burst: UInt64
  bps_tokens: UInt64
  last_refill_ns: UInt64
  throttled_ops: UInt64
end

impl TokenBucketQos
  pub def unlimited -> TokenBucketQos
    TokenBucketQos.new(
      iops_limit: 0_u64, iops_burst: 0_u64, iops_tokens: 0_u64,
      bps_limit: 0_u64, bps_burst: 0_u64, bps_tokens: 0_u64,
      last_refill_ns: 0_u64, throttled_ops: 0_u64
    )
  end

  pub def create(iops_limit: UInt64, iops_burst: UInt64, bps_limit: UInt64, bps_burst: UInt64, now_ns: UInt64 = 0_u64) -> TokenBucketQos
    TokenBucketQos.new(
      iops_limit: iops_limit,
      iops_burst: iops_burst,
      iops_tokens: iops_burst,
      bps_limit: bps_limit,
      bps_burst: bps_burst,
      bps_tokens: bps_burst,
      last_refill_ns: now_ns,
      throttled_ops: 0_u64
    )
  end

  pub def refill!(now_ns: UInt64)
    return if now_ns <= @last_refill_ns
    dt_ns = now_ns - @last_refill_ns
    @last_refill_ns = now_ns

    if @iops_limit > 0_u64 && @iops_burst > 0_u64
      capped_rate = if @iops_limit > 10_000_000_000_u64 then 10_000_000_000_u64 else @iops_limit end
      added_iops = qos_calc_added_tokens(dt_ns, capped_rate, @iops_burst)
      if added_iops <= UInt64::MAX - @iops_burst && @iops_tokens <= @iops_burst
        @iops_tokens = qos_refill_tokens(@iops_tokens, added_iops, @iops_burst)
      end
    end

    if @bps_limit > 0_u64 && @bps_burst > 0_u64
      capped_bps = if @bps_limit > 10_000_000_000_u64 then 10_000_000_000_u64 else @bps_limit end
      added_bps = qos_calc_added_tokens(dt_ns, capped_bps, @bps_burst)
      if added_bps <= UInt64::MAX - @bps_burst && @bps_tokens <= @bps_burst
        @bps_tokens = qos_refill_tokens(@bps_tokens, added_bps, @bps_burst)
      end
    end
  end

  pub def try_admit!(ops: UInt64, bytes: UInt64, now_ns: UInt64) -> Bool
    refill!(now_ns)
    if @iops_limit > 0_u64
      match qos_consume_tokens(@iops_tokens, ops)
        when None
          @throttled_ops += 1_u64
          return false
        when Some(_) then nil
      end
    end
    if @bps_limit > 0_u64
      match qos_consume_tokens(@bps_tokens, bytes)
        when None
          @throttled_ops += 1_u64
          return false
        when Some(_) then nil
      end
    end
    if @iops_limit > 0_u64
      @iops_tokens = @iops_tokens - ops
    end
    if @bps_limit > 0_u64
      @bps_tokens = @bps_tokens - bytes
    end
    true
  end
end

pub enum ScsiCommand =
  TestUnitReady |
  Inquiry(UInt16) |
  ReadCapacity10 |
  ReadCapacity16(UInt32) |
  Read10(UInt64, UInt32) |
  Read16(UInt64, UInt32) |
  Write10(UInt64, UInt32) |
  Write16(UInt64, UInt32) |
  Unmap(UInt16)

pub def parse_scsi_cdb(cdb: Array[UInt8]) -> Result[ScsiCommand, String]
  return Err("empty SCSI CDB") if cdb.size == 0_u64
  op = cdb[0]
  if op == SCSI_OP_TEST_UNIT_READY
    Ok(ScsiCommand::TestUnitReady)
  elsif op == SCSI_OP_INQUIRY
    return Err("INQUIRY CDB too short") if cdb.size < 6_u64
    alloc_len = be_u16(cdb, 3_u64)
    Ok(ScsiCommand::Inquiry(alloc_len))
  elsif op == SCSI_OP_READ_CAPACITY_10
    return Err("READ_CAPACITY_10 CDB too short") if cdb.size < 10_u64
    Ok(ScsiCommand::ReadCapacity10)
  elsif op == SCSI_OP_SERVICE_ACTION_IN_16
    return Err("SERVICE_ACTION_IN_16 CDB too short") if cdb.size < 16_u64
    sa = cdb[1] & 0x1F_u8
    return Err("unsupported service action #{sa}") if sa != SCSI_SAI_READ_CAPACITY_16
    alloc_len = be_u32(cdb, 10_u64)
    Ok(ScsiCommand::ReadCapacity16(alloc_len))
  elsif op == SCSI_OP_READ_10
    return Err("READ_10 CDB too short") if cdb.size < 10_u64
    lba = be_u32(cdb, 2_u64).to_u64
    blocks = be_u16(cdb, 7_u64).to_u32
    Ok(ScsiCommand::Read10(lba, blocks))
  elsif op == SCSI_OP_WRITE_10
    return Err("WRITE_10 CDB too short") if cdb.size < 10_u64
    lba = be_u32(cdb, 2_u64).to_u64
    blocks = be_u16(cdb, 7_u64).to_u32
    Ok(ScsiCommand::Write10(lba, blocks))
  elsif op == SCSI_OP_READ_16
    return Err("READ_16 CDB too short") if cdb.size < 16_u64
    lba = be_u64(cdb, 2_u64)
    blocks = be_u32(cdb, 10_u64)
    Ok(ScsiCommand::Read16(lba, blocks))
  elsif op == SCSI_OP_WRITE_16
    return Err("WRITE_16 CDB too short") if cdb.size < 16_u64
    lba = be_u64(cdb, 2_u64)
    blocks = be_u32(cdb, 10_u64)
    Ok(ScsiCommand::Write16(lba, blocks))
  elsif op == SCSI_OP_UNMAP
    return Err("UNMAP CDB too short") if cdb.size < 10_u64
    param_len = be_u16(cdb, 7_u64)
    Ok(ScsiCommand::Unmap(param_len))
  else
    Err("unsupported SCSI opcode #{op}")
  end
end

pub struct ScsiResponse
  response_code: UInt8
  status: UInt8
  sense_key: UInt8
  asc: UInt8
  ascq: UInt8
  data_in: Array[UInt8]
end

impl ScsiResponse
  pub def good(data: Array[UInt8]) -> ScsiResponse
    ScsiResponse.new(
      response_code: VIRTIO_SCSI_S_OK,
      status: SCSI_STATUS_GOOD,
      sense_key: SCSI_SENSE_NO_SENSE,
      asc: 0_u8,
      ascq: 0_u8,
      data_in: data
    )
  end

  pub def check_condition(sense_key: UInt8, asc: UInt8 = 0_u8, ascq: UInt8 = 0_u8) -> ScsiResponse
    ScsiResponse.new(
      response_code: VIRTIO_SCSI_S_OK,
      status: SCSI_STATUS_CHECK_CONDITION,
      sense_key: sense_key,
      asc: asc,
      ascq: ascq,
      data_in: Array[UInt8].new
    )
  end

  pub def busy -> ScsiResponse
    ScsiResponse.new(
      response_code: VIRTIO_SCSI_S_BUSY,
      status: SCSI_STATUS_BUSY,
      sense_key: SCSI_SENSE_NO_SENSE,
      asc: 0_u8,
      ascq: 0_u8,
      data_in: Array[UInt8].new
    )
  end

  pub def bad_target -> ScsiResponse
    ScsiResponse.new(
      response_code: VIRTIO_SCSI_S_BAD_TARGET,
      status: SCSI_STATUS_CHECK_CONDITION,
      sense_key: SCSI_SENSE_ILLEGAL_REQUEST,
      asc: 0_u8,
      ascq: 0_u8,
      data_in: Array[UInt8].new
    )
  end
end

pub struct ScsiEvent
  event_type: UInt32
  target: UInt8
  lun: UInt16
  reason: UInt32
end

pub struct ScsiLun
  target: UInt8
  lun: UInt16
  vendor: String
  product: String
  block_size: UInt64
  total_blocks: UInt64
  read_only: Bool
  online: Bool
  capacity_changed_ua: Bool
  unmapped_blocks: UInt64
  qos: TokenBucketQos
  data: Array[UInt8]
end

impl ScsiLun
  pub def create(target: UInt8, lun: UInt16, total_blocks: UInt64, block_size: UInt64 = 512_u64, read_only: Bool = false, qos: TokenBucketQos = TokenBucketQos.unlimited) -> ScsiLun
    buf = Array[UInt8].new
    buf.resize!(total_blocks * block_size)
    ScsiLun.new(
      target: target,
      lun: lun,
      vendor: "HYPERION".to_string,
      product: "VIRTIO-SCSI DISK".to_string,
      block_size: block_size,
      total_blocks: total_blocks,
      read_only: read_only,
      online: true,
      capacity_changed_ua: false,
      unmapped_blocks: 0_u64,
      qos: qos,
      data: buf
    )
  end
end

pub struct VirtioScsiController
  num_queues: UInt32
  luns: Array[ScsiLun]
  events: Array[ScsiEvent]
end

impl VirtioScsiController
  pub def create(num_queues: UInt32 = 4_u32) -> VirtioScsiController
    VirtioScsiController.new(
      num_queues: num_queues,
      luns: Array[ScsiLun].new,
      events: Array[ScsiEvent].new
    )
  end

  def find_lun_idx(target: UInt8, lun: UInt16) -> Option[UInt64]
    i = 0_u64
    while i < @luns.size
      if @luns[i].online && @luns[i].target == target && @luns[i].lun == lun
        return Some(i)
      end
      i += 1_u64
    end
    None
  end

  pub def attach_lun!(disk: ScsiLun) -> Result[Unit, String]
    match find_lun_idx(disk.target, disk.lun)
      when Some(_) then return Err("SCSI target=#{disk.target} lun=#{disk.lun} already attached")
      when None then nil
    end
    @luns.push!(disk)
    @events.push!(ScsiEvent.new(event_type: VIRTIO_SCSI_T_TRANSPORT_RESET, target: disk.target, lun: disk.lun, reason: 1_u32))
    Ok(Unit)
  end

  pub def detach_lun!(target: UInt8, lun: UInt16) -> Result[Unit, String]
    match find_lun_idx(target, lun)
      when None then Err("SCSI target=#{target} lun=#{lun} not found")
      when Some(idx)
        @luns[idx].online = false
        @events.push!(ScsiEvent.new(event_type: VIRTIO_SCSI_T_TRANSPORT_RESET, target: target, lun: lun, reason: 2_u32))
        Ok(Unit)
    end
  end

  # Online live resize: expands backing store, arms Unit Attention (ASC=0x2A/ASCQ=0x09),
  # and posts `VIRTIO_SCSI_T_PARAM_CHANGE` to the event queue.
  pub def live_resize_lun!(target: UInt8, lun: UInt16, new_total_blocks: UInt64) -> Result[Unit, String]
    match find_lun_idx(target, lun)
      when None then Err("SCSI target=#{target} lun=#{lun} not found")
      when Some(idx)
        if new_total_blocks <= @luns[idx].total_blocks
          return Err("live resize requires new_total_blocks > current (#{@luns[idx].total_blocks})")
        end
        @luns[idx].total_blocks = new_total_blocks
        @luns[idx].data.resize!(new_total_blocks * @luns[idx].block_size)
        @luns[idx].capacity_changed_ua = true
        @events.push!(ScsiEvent.new(event_type: VIRTIO_SCSI_T_PARAM_CHANGE, target: target, lun: lun, reason: 0x2A09_u32))
        Ok(Unit)
    end
  end

  pub def online_lun_count -> UInt64
    c = 0_u64
    i = 0_u64
    while i < @luns.size
      c += 1_u64 if @luns[i].online
      i += 1_u64
    end
    c
  end

  pub def execute_cdb!(target: UInt8, lun: UInt16, cdb: Array[UInt8], data_out: Array[UInt8], now_ns: UInt64 = 0_u64) -> ScsiResponse
    idx_opt = find_lun_idx(target, lun)
    match idx_opt
      when None then return ScsiResponse.bad_target
      when Some(idx)
        cmd_res = parse_scsi_cdb(cdb)
        match cmd_res
          when Err(_) then return ScsiResponse.check_condition(SCSI_SENSE_ILLEGAL_REQUEST)
          when Ok(cmd)
            # Unit Attention delivery (except INQUIRY which always succeeds per SPC-4)
            is_inquiry = match cmd
              when ScsiCommand::Inquiry(_) then true
              when _ then false
            end
            if @luns[idx].capacity_changed_ua && !is_inquiry
              @luns[idx].capacity_changed_ua = false
              return ScsiResponse.check_condition(
                SCSI_SENSE_UNIT_ATTENTION,
                SCSI_ASC_CAPACITY_DATA_CHANGED,
                SCSI_ASCQ_CAPACITY_DATA_CHANGED
              )
            end

            match cmd
              when ScsiCommand::TestUnitReady
                ScsiResponse.good(Array[UInt8].new)
              when ScsiCommand::Inquiry(alloc_len)
                inq = Array[UInt8].new
                inq.resize!(36_u64)
                inq[0] = 0x00_u8 # Direct-access block device
                inq[2] = 0x05_u8 # SPC-3
                inq[3] = 0x02_u8 # Response data format 2
                inq[4] = 31_u8   # Additional length
                # Vendor (8..16) + Product (16..32)
                v = @luns[idx].vendor
                i = 0_u64
                while i < 8_u64
                  inq[8_u64 + i] = if i < v.len.to_u64 then v[i.to_i64] else 0x20_u8 end
                  i += 1_u64
                end
                p = @luns[idx].product
                j = 0_u64
                while j < 16_u64
                  inq[16_u64 + j] = if j < p.len.to_u64 then p[j.to_i64] else 0x20_u8 end
                  j += 1_u64
                end
                if alloc_len.to_u64 < inq.size
                  inq.resize!(alloc_len.to_u64)
                end
                ScsiResponse.good(inq)
              when ScsiCommand::ReadCapacity10
                out = Array[UInt8].new
                out.resize!(8_u64)
                last_lba = if @luns[idx].total_blocks > 0_u64 then @luns[idx].total_blocks - 1_u64 else 0_u64 end
                cap32 = if last_lba > 0xFFFF_FFFF_u64 then 0xFFFF_FFFF_u32 else last_lba.to_u32 end
                put_be_u32!(mut out, 0_u64, cap32)
                put_be_u32!(mut out, 4_u64, @luns[idx].block_size.to_u32)
                ScsiResponse.good(out)
              when ScsiCommand::ReadCapacity16(_)
                out = Array[UInt8].new
                out.resize!(32_u64)
                last_lba = if @luns[idx].total_blocks > 0_u64 then @luns[idx].total_blocks - 1_u64 else 0_u64 end
                put_be_u64!(mut out, 0_u64, last_lba)
                put_be_u32!(mut out, 8_u64, @luns[idx].block_size.to_u32)
                out[14] = 0x80_u8 # LBPME=1 (thin provisioning / UNMAP supported)
                ScsiResponse.good(out)
              when ScsiCommand::Read10(lba, blocks)
                exec_scsi_read!(idx, lba, blocks.to_u64, now_ns)
              when ScsiCommand::Read16(lba, blocks)
                exec_scsi_read!(idx, lba, blocks.to_u64, now_ns)
              when ScsiCommand::Write10(lba, blocks)
                exec_scsi_write!(idx, lba, blocks.to_u64, data_out, now_ns)
              when ScsiCommand::Write16(lba, blocks)
                exec_scsi_write!(idx, lba, blocks.to_u64, data_out, now_ns)
              when ScsiCommand::Unmap(_)
                exec_scsi_unmap!(idx, data_out)
            end
        end
    end
  end

  def exec_scsi_read!(idx: UInt64, lba: UInt64, blocks: UInt64, now_ns: UInt64) -> ScsiResponse
    if !scsi_lba_in_bounds?(lba, blocks, @luns[idx].total_blocks)
      return ScsiResponse.check_condition(SCSI_SENSE_ILLEGAL_REQUEST)
    end
    nbytes = blocks * @luns[idx].block_size
    if !@luns[idx].qos.try_admit!(1_u64, nbytes, now_ns)
      return ScsiResponse.busy
    end
    off = lba * @luns[idx].block_size
    out = Array[UInt8].new
    out.resize!(nbytes)
    i = 0_u64
    while i < nbytes
      out[i] = @luns[idx].data[off + i]
      i += 1_u64
    end
    ScsiResponse.good(out)
  end

  def exec_scsi_write!(idx: UInt64, lba: UInt64, blocks: UInt64, data_out: Array[UInt8], now_ns: UInt64) -> ScsiResponse
    return ScsiResponse.check_condition(SCSI_SENSE_DATA_PROTECT) if @luns[idx].read_only
    if !scsi_lba_in_bounds?(lba, blocks, @luns[idx].total_blocks)
      return ScsiResponse.check_condition(SCSI_SENSE_ILLEGAL_REQUEST)
    end
    nbytes = blocks * @luns[idx].block_size
    return ScsiResponse.check_condition(SCSI_SENSE_ILLEGAL_REQUEST) if data_out.size < nbytes
    if !@luns[idx].qos.try_admit!(1_u64, nbytes, now_ns)
      return ScsiResponse.busy
    end
    off = lba * @luns[idx].block_size
    i = 0_u64
    while i < nbytes
      @luns[idx].data[off + i] = data_out[i]
      i += 1_u64
    end
    ScsiResponse.good(Array[UInt8].new)
  end

  def exec_scsi_unmap!(idx: UInt64, param_list: Array[UInt8]) -> ScsiResponse
    return ScsiResponse.check_condition(SCSI_SENSE_DATA_PROTECT) if @luns[idx].read_only
    # UNMAP parameter list: 8-byte header + N * 16-byte block descriptors (8B LBA + 4B count + 4B rsvd)
    return ScsiResponse.check_condition(SCSI_SENSE_ILLEGAL_REQUEST) if param_list.size < 24_u64
    desc_bytes = be_u16(param_list, 2_u64).to_u64
    pos = 8_u64
    limit = 8_u64 + desc_bytes
    while pos + 16_u64 <= param_list.size && pos + 16_u64 <= limit
      lba = be_u64(param_list, pos)
      cnt = be_u32(param_list, pos + 8_u64).to_u64
      if !scsi_lba_in_bounds?(lba, cnt, @luns[idx].total_blocks)
        return ScsiResponse.check_condition(SCSI_SENSE_ILLEGAL_REQUEST)
      end
      off = lba * @luns[idx].block_size
      nbytes = cnt * @luns[idx].block_size
      i = 0_u64
      while i < nbytes
        @luns[idx].data[off + i] = 0_u8
        i += 1_u64
      end
      @luns[idx].unmapped_blocks += cnt
      pos += 16_u64
    end
    ScsiResponse.good(Array[UInt8].new)
  end
end

# ============================================================================
# 5. STO-06: Changed Block Tracking (CBT) Persistent Dirty Bitmap Engine
# ============================================================================

pub struct DirtyExtent
  offset_bytes: UInt64
  length_bytes: UInt64
end

pub struct DirtyBitmap
  name: String
  disk_bytes: UInt64
  granularity: UInt64
  total_bits: UInt64
  generation: UInt64
  enabled: Bool
  words: Array[UInt64]
end

impl DirtyBitmap
  pub def create(name: StrView, disk_bytes: UInt64, granularity: UInt64 = 65536_u64) -> Result[DirtyBitmap, String]
    if granularity < 4096_u64 || granularity > 67108864_u64 || (granularity & (granularity - 1_u64)) != 0_u64
      return Err("CBT granularity must be a power of 2 in 4 KiB..=64 MiB (got #{granularity})")
    end
    if disk_bytes > UInt64::MAX - granularity
      return Err("CBT disk_bytes too large")
    end
    bits = cbt_total_bits(disk_bytes, granularity)
    if bits > UInt64::MAX - 63_u64
      return Err("CBT bit count overflow")
    end
    wcount = cbt_word_count(bits)
    ws = Array[UInt64].new
    ws.resize!(wcount)
    Ok(DirtyBitmap.new(
      name: name.to_string,
      disk_bytes: disk_bytes,
      granularity: granularity,
      total_bits: bits,
      generation: 1_u64,
      enabled: true,
      words: ws
    ))
  end

  pub def mark_dirty!(byte_offset: UInt64, len: UInt64)
    return if !@enabled || len == 0_u64 || byte_offset >= @disk_bytes
    clamped_end = if len > @disk_bytes - byte_offset then @disk_bytes else byte_offset + len end
    first_bit = cbt_bit_index(byte_offset, @granularity)
    last_bit = cbt_bit_index(clamped_end - 1_u64, @granularity)
    b = first_bit
    while b <= last_bit && b < @total_bits
      wi = cbt_word_index(b)
      wb = cbt_word_bit(b)
      @words[wi] = @words[wi] | (1_u64 << wb)
      b += 1_u64
    end
  end

  pub def bit_dirty?(bit_idx: UInt64) -> Bool
    return false if bit_idx >= @total_bits
    wi = cbt_word_index(bit_idx)
    wb = cbt_word_bit(bit_idx)
    (@words[wi] & (1_u64 << wb)) != 0_u64
  end

  pub def is_dirty?(byte_offset: UInt64) -> Bool
    return false if byte_offset >= @disk_bytes
    bit_dirty?(cbt_bit_index(byte_offset, @granularity))
  end

  pub def dirty_block_count -> UInt64
    count = 0_u64
    b = 0_u64
    while b < @total_bits
      count += 1_u64 if bit_dirty?(b)
      b += 1_u64
    end
    count
  end

  pub def clear!
    i = 0_u64
    while i < @words.size
      @words[i] = 0_u64
      i += 1_u64
    end
  end

  # Exports contiguous dirty runs as coalesced `[offset_bytes, length_bytes]` extents.
  pub def export_extents -> Array[DirtyExtent]
    out = Array[DirtyExtent].new
    in_run = false
    run_start_bit = 0_u64
    b = 0_u64
    while b < @total_bits
      d = bit_dirty?(b)
      if d && !in_run
        in_run = true
        run_start_bit = b
      elsif !d && in_run
        off = run_start_bit * @granularity
        raw_len = (b - run_start_bit) * @granularity
        clamped = if off + raw_len > @disk_bytes then @disk_bytes - off else raw_len end
        out.push!(DirtyExtent.new(offset_bytes: off, length_bytes: clamped))
        in_run = false
      end
      b += 1_u64
    end
    if in_run
      off = run_start_bit * @granularity
      raw_len = (@total_bits - run_start_bit) * @granularity
      clamped = if off + raw_len > @disk_bytes then @disk_bytes - off else raw_len end
      out.push!(DirtyExtent.new(offset_bytes: off, length_bytes: clamped))
    end
    out
  end

  pub def merge_from!(other: DirtyBitmap) -> Result[Unit, String]
    if @disk_bytes != other.disk_bytes || @granularity != other.granularity
      return Err("cannot merge incompatible CBT bitmaps")
    end
    i = 0_u64
    while i < @words.size && i < other.words.size
      @words[i] = @words[i] | other.words[i]
      i += 1_u64
    end
    Ok(Unit)
  end

  # Rotates the active bitmap: returns a frozen copy of the current dirty state
  # for incremental backup streaming, clears self, and increments generation.
  pub def rotate!(snapshot_name: StrView) -> DirtyBitmap
    frozen_words = Array[UInt64].new
    i = 0_u64
    while i < @words.size
      frozen_words.push!(@words[i])
      @words[i] = 0_u64
      i += 1_u64
    end
    frozen = DirtyBitmap.new(
      name: snapshot_name.to_string,
      disk_bytes: @disk_bytes,
      granularity: @granularity,
      total_bits: @total_bits,
      generation: @generation,
      enabled: false,
      words: frozen_words
    )
    @generation += 1_u64
    frozen
  end

  # Binary persistent format:
  # [0..4] "HCBT", [4..8] version=1, [8..16] disk_bytes, [16..24] granularity,
  # [24..32] generation, [32..40] word_count, [40..] word_count * 8B LE words.
  pub def encode_persistent -> Array[UInt8]
    out = Array[UInt8].new
    out.push!(CBT_MAGIC_0)
    out.push!(CBT_MAGIC_1)
    out.push!(CBT_MAGIC_2)
    out.push!(CBT_MAGIC_3)
    push_le_u32!(mut out, CBT_FORMAT_VERSION)
    push_le_u64!(mut out, @disk_bytes)
    push_le_u64!(mut out, @granularity)
    push_le_u64!(mut out, @generation)
    push_le_u64!(mut out, @words.size)
    i = 0_u64
    while i < @words.size
      push_le_u64!(mut out, @words[i])
      i += 1_u64
    end
    out
  end

  pub def decode_persistent(name: StrView, raw: Array[UInt8]) -> Result[DirtyBitmap, String]
    if raw.size < 40_u64
      return Err("CBT persistent image truncated (len=#{raw.size})")
    end
    if raw[0] != CBT_MAGIC_0 || raw[1] != CBT_MAGIC_1 || raw[2] != CBT_MAGIC_2 || raw[3] != CBT_MAGIC_3
      return Err("invalid CBT magic header")
    end
    ver = read_le_u32(raw, 4_u64)
    return Err("unsupported CBT version #{ver}") if ver != CBT_FORMAT_VERSION
    disk_bytes = read_le_u64(raw, 8_u64)
    granularity = read_le_u64(raw, 16_u64)
    generation = read_le_u64(raw, 24_u64)
    wcount = read_le_u64(raw, 32_u64)

    mut bm = try DirtyBitmap.create(name, disk_bytes, granularity)
    if bm.words.size != wcount
      return Err("CBT word count mismatch (header=#{wcount}, expected=#{bm.words.size})")
    end
    if raw.size < 40_u64 + wcount * 8_u64
      return Err("CBT word payload truncated")
    end
    bm.generation = generation
    i = 0_u64
    while i < wcount
      bm.words[i] = read_le_u64(raw, 40_u64 + i * 8_u64)
      i += 1_u64
    end
    Ok(bm)
  end
end
