# Hyperion — Pure-Demantoid Async I/O Engine (`io_uring`)
#
# STO-01 (Part 1):
# - Linux `io_uring` SQE (64 B) & CQE (16 B) ABI layouts (`#[repr(C)]`)
# - Formally verified SQ/CQ ring math, slot wrapping, and I/O bounds (`dm verify`)
# - Submission Queue (`IoUringSq`) & Completion Queue (`IoUringCq`)
# - Async I/O Request Scheduler (`IoUringEngine`) with batching, `IOSQE_IO_LINK`
#   dependency chains, `IOSQE_IO_DRAIN` barriers, and `AsyncBlockBackend` trait.

module HyperionIoUring

import std.os.sys
import kvm_abi

# ============================================================================
# Linux `io_uring` Syscall Numbers, mmap Offsets & FFI
# ============================================================================

pub const SYS_IO_URING_SETUP: Int64 = 425
pub const SYS_IO_URING_ENTER: Int64 = 426
pub const SYS_IO_URING_REGISTER: Int64 = 427
pub const IORING_REGISTER_FILES: UInt32 = 2_u32
pub const IORING_UNREGISTER_FILES: UInt32 = 3_u32
pub const IORING_OFF_SQ_RING: Int64 = 0
pub const IORING_OFF_CQ_RING: Int64 = 0x0800_0000
pub const IORING_OFF_SQES: Int64 = 0x1000_0000
pub const IORING_ENTER_GETEVENTS: UInt32 = 1_u32

extern_spec("uring_libc")
  def c_syscall_setup(nr: Int64, entries: UInt32, params: RawPtr) -> Int64 as "syscall"
  def c_syscall_enter(nr: Int64, fd: UInt32, to_submit: UInt32, min_complete: UInt32, flags: UInt32, sig: RawPtr, sz: Size) -> Int64 as "syscall"
  def c_syscall_register(nr: Int64, fd: UInt32, opcode: UInt32, arg: RawPtr, nr_args: UInt32) -> Int64 as "syscall"
  def c_mmap(addr: RawPtr, len: Size, prot: Int32, flags: Int32, fd: Int32, off: Int64) -> RawPtr as "mmap"
  def c_munmap(addr: RawPtr, len: Size) -> Int32 as "munmap"
  def c_open(path: CStr, flags: Int32, mode: UInt32) -> Int32 as "open"
  def c_close(fd: Int32) -> Int32 as "close"
  def c_unlink(path: CStr) -> Int32 as "unlink"
end

# ============================================================================
# Linux `io_uring` ABI Constants
# ============================================================================

pub const IORING_MAX_ENTRIES: UInt32 = 32768_u32
pub const IORING_SQE_SIZE: UInt64 = 64_u64
pub const IORING_CQE_SIZE: UInt64 = 16_u64

# Setup flags (`io_uring_params.flags`)
pub const IORING_SETUP_IOPOLL: UInt32 = 1_u32
pub const IORING_SETUP_SQPOLL: UInt32 = 2_u32
pub const IORING_SETUP_SQ_AFF: UInt32 = 4_u32
pub const IORING_SETUP_CQSIZE: UInt32 = 8_u32
pub const IORING_SETUP_COOP_TASKRUN: UInt32 = 256_u32
pub const IORING_SETUP_SINGLE_ISSUER: UInt32 = 4096_u32
pub const IORING_SETUP_DEFER_TASKRUN: UInt32 = 8192_u32

# SQE opcodes
pub const IORING_OP_NOP: UInt8 = 0_u8
pub const IORING_OP_READV: UInt8 = 1_u8
pub const IORING_OP_WRITEV: UInt8 = 2_u8
pub const IORING_OP_FSYNC: UInt8 = 3_u8
pub const IORING_OP_READ_FIXED: UInt8 = 4_u8
pub const IORING_OP_WRITE_FIXED: UInt8 = 5_u8
pub const IORING_OP_READ: UInt8 = 22_u8
pub const IORING_OP_WRITE: UInt8 = 23_u8
pub const IORING_OP_FADVISE: UInt8 = 24_u8
pub const IORING_OP_FALLOCATE: UInt8 = 25_u8

# SQE flags (`io_uring_sqe.flags`)
pub const IOSQE_FIXED_FILE: UInt8 = 1_u8
pub const IOSQE_IO_DRAIN: UInt8 = 2_u8
pub const IOSQE_IO_LINK: UInt8 = 4_u8
pub const IOSQE_IO_HARDLINK: UInt8 = 8_u8
pub const IOSQE_ASYNC: UInt8 = 16_u8

# Fsync flags
pub const IORING_FSYNC_DATASYNC: UInt32 = 1_u32

# CQE flags
pub const IORING_CQE_F_BUFFER: UInt32 = 1_u32
pub const IORING_CQE_F_MORE: UInt32 = 2_u32

# POSIX errno values (negated in CQE.res)
pub const IORING_ERR_EIO: Int32 = -5_i32
pub const IORING_ERR_EBADF: Int32 = -9_i32
pub const IORING_ERR_EAGAIN: Int32 = -11_i32
pub const IORING_ERR_EINVAL: Int32 = -22_i32
pub const IORING_ERR_ENOSPC: Int32 = -28_i32
pub const IORING_ERR_EROFS: Int32 = -30_i32
pub const IORING_ERR_EOPNOTSUPP: Int32 = -95_i32
pub const IORING_ERR_ECANCELED: Int32 = -125_i32

# ============================================================================
# 1. Formally Verified `io_uring` Ring Math & I/O Bounds Kernels (`dm verify`)
# ============================================================================

# Power-of-2 ring mask `entries - 1` for `entries` in `1..=32768`.
pub verified total def uring_ring_mask(entries: UInt32) -> res: UInt32
  requires entries >= 1 && entries <= 32768
  ensures  res == entries - 1 && res < entries && res <= 32767

  entries - 1_u32
end

# Wraps a monotonic 32-bit SQ/CQ index into `[0, entries)`.
pub verified total def uring_ring_slot(idx: UInt32, entries: UInt32) -> res: UInt32
  requires entries >= 1 && entries <= 32768
  ensures  res < entries && res == idx % entries

  idx % entries
end

# Number of unconsumed entries currently in the ring when `tail >= head` and `tail - head <= entries`.
pub verified total def uring_ring_pending(head: UInt32, tail: UInt32, entries: UInt32) -> res: UInt32
  requires entries >= 1 && entries <= 32768
  requires tail >= head && tail - head <= entries
  ensures  res == tail - head && res <= entries

  tail - head
end

# Number of free slots remaining in a ring of size `entries`.
pub verified total def uring_ring_free_slots(head: UInt32, tail: UInt32, entries: UInt32) -> res: UInt32
  requires entries >= 1 && entries <= 32768
  requires tail >= head && tail - head <= entries
  ensures  res == entries - (tail - head) && res <= entries

  entries - (tail - head)
end

# Overflow-safe byte address of SQE `slot` in an mmap'd SQE array (64 bytes per SQE).
pub verified total def uring_sqe_byte_offset(sqes_base: UInt64, slot: UInt64) -> res: UInt64
  requires slot < 32768
  requires sqes_base <= UInt64::MAX - 2097152
  ensures  res == sqes_base + slot * 64
  ensures  res >= sqes_base && res + 64 <= sqes_base + 2097152

  sqes_base + slot * 64_u64
end

# Overflow-safe byte address of CQE `slot` in an mmap'd CQ ring (16 bytes per CQE).
pub verified total def uring_cqe_byte_offset(cqes_base: UInt64, slot: UInt64) -> res: UInt64
  requires slot < 32768
  requires cqes_base <= UInt64::MAX - 524288
  ensures  res == cqes_base + slot * 16
  ensures  res >= cqes_base && res + 16 <= cqes_base + 524288

  cqes_base + slot * 16_u64
end

# Overflow-safe I/O range containment check: `[offset, offset + len) ⊆ [0, capacity)`.
pub verified total def uring_io_bounds_valid?(offset: UInt64, len: UInt64, capacity: UInt64) -> res: Bool
  ensures res == (offset <= capacity && len <= capacity - offset)

  offset <= capacity && len <= capacity - offset
end

# Clamps a submission batch count to `min(pending, max_batch)`.
pub verified total def uring_batch_count(pending: UInt32, max_batch: UInt32) -> res: UInt32
  ensures res <= pending && res <= max_batch
  ensures (pending <= max_batch ==> res == pending)
  ensures (pending > max_batch ==> res == max_batch)

  if pending <= max_batch
    pending
  else
    max_batch
  end
end

# Runtime check that ring size is a power of 2 in `1..=32768`.
pub def uring_power_of_two?(entries: UInt32) -> Bool
  entries >= 1_u32 && entries <= IORING_MAX_ENTRIES && (entries & (entries - 1_u32)) == 0_u32
end

# ============================================================================
# 2. Linux `io_uring` SQE (64B) & CQE (16B) Structs
# ============================================================================

#[repr(C)]
pub struct IoUringSqe
  opcode: UInt8
  flags: UInt8
  ioprio: UInt16
  fd: Int32
  off: UInt64
  addr: UInt64
  len: UInt32
  op_flags: UInt32
  user_data: UInt64
  buf_index: UInt16
  personality: UInt16
  splice_fd_in: Int32
  addr3: UInt64
  pad2: UInt64
end

impl IoUringSqe
  pub def nop(user_data: UInt64) -> IoUringSqe
    IoUringSqe.new(
      opcode: IORING_OP_NOP,
      flags: 0_u8,
      ioprio: 0_u16,
      fd: -1_i32,
      off: 0_u64,
      addr: 0_u64,
      len: 0_u32,
      op_flags: 0_u32,
      user_data: user_data,
      buf_index: 0_u16,
      personality: 0_u16,
      splice_fd_in: 0_i32,
      addr3: 0_u64,
      pad2: 0_u64
    )
  end

  pub def read(fd: Int32, offset: UInt64, addr: UInt64, len: UInt32, user_data: UInt64, flags: UInt8 = 0_u8) -> IoUringSqe
    IoUringSqe.new(
      opcode: IORING_OP_READ,
      flags: flags,
      ioprio: 0_u16,
      fd: fd,
      off: offset,
      addr: addr,
      len: len,
      op_flags: 0_u32,
      user_data: user_data,
      buf_index: 0_u16,
      personality: 0_u16,
      splice_fd_in: 0_i32,
      addr3: 0_u64,
      pad2: 0_u64
    )
  end

  pub def write(fd: Int32, offset: UInt64, addr: UInt64, len: UInt32, user_data: UInt64, flags: UInt8 = 0_u8) -> IoUringSqe
    IoUringSqe.new(
      opcode: IORING_OP_WRITE,
      flags: flags,
      ioprio: 0_u16,
      fd: fd,
      off: offset,
      addr: addr,
      len: len,
      op_flags: 0_u32,
      user_data: user_data,
      buf_index: 0_u16,
      personality: 0_u16,
      splice_fd_in: 0_i32,
      addr3: 0_u64,
      pad2: 0_u64
    )
  end

  pub def fsync(fd: Int32, user_data: UInt64, datasync: Bool = false, flags: UInt8 = 0_u8) -> IoUringSqe
    IoUringSqe.new(
      opcode: IORING_OP_FSYNC,
      flags: flags,
      ioprio: 0_u16,
      fd: fd,
      off: 0_u64,
      addr: 0_u64,
      len: 0_u32,
      op_flags: if datasync then IORING_FSYNC_DATASYNC else 0_u32 end,
      user_data: user_data,
      buf_index: 0_u16,
      personality: 0_u16,
      splice_fd_in: 0_i32,
      addr3: 0_u64,
      pad2: 0_u64
    )
  end

  pub def fallocate(fd: Int32, mode: UInt32, offset: UInt64, len: UInt64, user_data: UInt64, flags: UInt8 = 0_u8) -> IoUringSqe
    IoUringSqe.new(
      opcode: IORING_OP_FALLOCATE,
      flags: flags,
      ioprio: 0_u16,
      fd: fd,
      off: offset,
      addr: len,
      len: mode,
      op_flags: 0_u32,
      user_data: user_data,
      buf_index: 0_u16,
      personality: 0_u16,
      splice_fd_in: 0_i32,
      addr3: 0_u64,
      pad2: 0_u64
    )
  end

  pub def linked? -> Bool
    (@flags & IOSQE_IO_LINK) != 0_u8
  end

  pub def drain? -> Bool
    (@flags & IOSQE_IO_DRAIN) != 0_u8
  end
end

#[repr(C)]
pub struct IoUringCqe
  user_data: UInt64
  res: Int32
  flags: UInt32
end

impl IoUringCqe
  pub def ok(user_data: UInt64, res: Int32, flags: UInt32 = 0_u32) -> IoUringCqe
    IoUringCqe.new(user_data: user_data, res: res, flags: flags)
  end

  pub def err(user_data: UInt64, errno_neg: Int32) -> IoUringCqe
    IoUringCqe.new(user_data: user_data, res: errno_neg, flags: 0_u32)
  end

  pub def success? -> Bool
    @res >= 0_i32
  end
end

# ============================================================================
# 3. Submission Queue (`IoUringSq`) & Completion Queue (`IoUringCq`)
# ============================================================================

pub struct IoUringSq
  entries: UInt32
  mask: UInt32
  head: UInt32
  tail: UInt32
  sqes: Array[IoUringSqe]
end

impl IoUringSq
  pub def create(entries: UInt32) -> Result[IoUringSq, String]
    if !uring_power_of_two?(entries)
      return Err("io_uring SQ entries must be a power of 2 in 1..=32768 (got #{entries})")
    end
    mask = uring_ring_mask(entries)
    sqes = Array[IoUringSqe].new
    i = 0_u32
    while i < entries
      sqes.push!(IoUringSqe.nop(0_u64))
      i += 1_u32
    end
    Ok(IoUringSq.new(entries: entries, mask: mask, head: 0_u32, tail: 0_u32, sqes: sqes))
  end

  pub def pending -> UInt32
    @tail - @head
  end

  pub def free_slots -> UInt32
    @entries - (@tail - @head)
  end

  pub def empty? -> Bool
    @head == @tail
  end

  pub def full? -> Bool
    (@tail - @head) >= @entries
  end

  pub def push_sqe!(sqe: IoUringSqe) -> Result[UInt32, String]
    if full?
      return Err("io_uring SQ ring full (entries=#{@entries})")
    end
    slot = uring_ring_slot(@tail, @entries)
    @sqes[slot.to_u64] = sqe
    @tail += 1_u32
    Ok(slot)
  end

  pub def pop_sqe! -> Option[IoUringSqe]
    return None if empty?
    slot = uring_ring_slot(@head, @entries)
    sqe = @sqes[slot.to_u64]
    @head += 1_u32
    Some(sqe)
  end
end

pub struct IoUringCq
  entries: UInt32
  mask: UInt32
  head: UInt32
  tail: UInt32
  overflow_count: UInt64
  cqes: Array[IoUringCqe]
end

impl IoUringCq
  pub def create(entries: UInt32) -> Result[IoUringCq, String]
    if !uring_power_of_two?(entries)
      return Err("io_uring CQ entries must be a power of 2 in 1..=32768 (got #{entries})")
    end
    mask = uring_ring_mask(entries)
    cqes = Array[IoUringCqe].new
    i = 0_u32
    while i < entries
      cqes.push!(IoUringCqe.ok(0_u64, 0_i32))
      i += 1_u32
    end
    Ok(IoUringCq.new(entries: entries, mask: mask, head: 0_u32, tail: 0_u32, overflow_count: 0_u64, cqes: cqes))
  end

  pub def ready -> UInt32
    @tail - @head
  end

  pub def free_slots -> UInt32
    @entries - (@tail - @head)
  end

  pub def empty? -> Bool
    @head == @tail
  end

  pub def full? -> Bool
    (@tail - @head) >= @entries
  end

  pub def push_cqe!(cqe: IoUringCqe) -> Bool
    if full?
      @overflow_count += 1_u64
      return false
    end
    slot = uring_ring_slot(@tail, @entries)
    @cqes[slot.to_u64] = cqe
    @tail += 1_u32
    true
  end

  pub def pop_cqe! -> Option[IoUringCqe]
    return None if empty?
    slot = uring_ring_slot(@head, @entries)
    cqe = @cqes[slot.to_u64]
    @head += 1_u32
    Some(cqe)
  end
end

# ============================================================================
# 4. Async Block Backend Trait & In-Memory Reference Backend
# ============================================================================

pub trait AsyncBlockBackend
  def capacity_bytes -> UInt64
  def read_only? -> Bool
  def read_into(offset: UInt64, len: UInt32, mut dst: Array[UInt8]) -> Result[Int32, Int32]
  def write_at!(offset: UInt64, data: Array[UInt8]) -> Result[Int32, Int32]
  def flush! -> Result[Unit, Int32]
  def discard!(offset: UInt64, len: UInt64) -> Result[Unit, Int32]
end

pub struct MemBlockBackend
  data: Array[UInt8]
  read_only: Bool
  flush_count: UInt64
  discard_count: UInt64
end

impl MemBlockBackend
  pub def create(size_bytes: UInt64, read_only: Bool = false) -> MemBlockBackend
    buf = Array[UInt8].new
    buf.resize!(size_bytes)
    MemBlockBackend.new(data: buf, read_only: read_only, flush_count: 0_u64, discard_count: 0_u64)
  end

  pub def byte_at(off: UInt64) -> UInt8
    return 0_u8 if off >= @data.size
    @data[off]
  end
end

impl AsyncBlockBackend for MemBlockBackend
  pub def capacity_bytes -> UInt64
    @data.size
  end

  pub def read_only? -> Bool
    @read_only
  end

  pub def read_into(offset: UInt64, len: UInt32, mut dst: Array[UInt8]) -> Result[Int32, Int32]
    n = len.to_u64
    if !uring_io_bounds_valid?(offset, n, @data.size)
      return Err(IORING_ERR_EINVAL)
    end
    if dst.size < n
      dst.resize!(n)
    end
    i = 0_u64
    while i < n
      dst[i] = @data[offset + i]
      i += 1_u64
    end
    Ok(n.to_i32)
  end

  pub def write_at!(offset: UInt64, data: Array[UInt8]) -> Result[Int32, Int32]
    return Err(IORING_ERR_EROFS) if @read_only
    n = data.size
    if !uring_io_bounds_valid?(offset, n, @data.size)
      return Err(IORING_ERR_EINVAL)
    end
    i = 0_u64
    while i < n
      @data[offset + i] = data[i]
      i += 1_u64
    end
    Ok(n.to_i32)
  end

  pub def flush! -> Result[Unit, Int32]
    @flush_count += 1_u64
    Ok(Unit)
  end

  pub def discard!(offset: UInt64, len: UInt64) -> Result[Unit, Int32]
    return Err(IORING_ERR_EROFS) if @read_only
    if !uring_io_bounds_valid?(offset, len, @data.size)
      return Err(IORING_ERR_EINVAL)
    end
    i = 0_u64
    while i < len
      @data[offset + i] = 0_u8
      i += 1_u64
    end
    @discard_count += 1_u64
    Ok(Unit)
  end
end

# ============================================================================
# 5. Async I/O Request Scheduler (`IoUringEngine`)
# ============================================================================

pub struct IoUringPayload
  user_data: UInt64
  write_buf: Array[UInt8]
  read_buf: Array[UInt8]
end

pub struct IoUringStats
  submitted_total: UInt64
  completed_total: UInt64
  linked_cancelled: UInt64
  drain_barriers: UInt64
  fsync_total: UInt64
  bytes_read: UInt64
  bytes_written: UInt64
end

pub struct IoUringEngine
  flags: UInt32
  sq: IoUringSq
  cq: IoUringCq
  payloads: Array[IoUringPayload]
  stats: IoUringStats
end

impl IoUringEngine
  pub def create(sq_entries: UInt32, cq_entries: UInt32 = 0_u32, flags: UInt32 = 0_u32) -> Result[IoUringEngine, String]
    sq = try IoUringSq.create(sq_entries)
    actual_cq = if cq_entries == 0_u32
      if sq_entries <= 16384_u32 then sq_entries * 2_u32 else sq_entries end
    else
      cq_entries
    end
    cq = try IoUringCq.create(actual_cq)
    stats = IoUringStats.new(
      submitted_total: 0_u64,
      completed_total: 0_u64,
      linked_cancelled: 0_u64,
      drain_barriers: 0_u64,
      fsync_total: 0_u64,
      bytes_read: 0_u64,
      bytes_written: 0_u64
    )
    Ok(IoUringEngine.new(flags: flags, sq: sq, cq: cq, payloads: Array[IoUringPayload].new, stats: stats))
  end

  pub def submit_nop!(user_data: UInt64, flags: UInt8 = 0_u8) -> Result[UInt32, String]
    mut sqe = IoUringSqe.nop(user_data)
    sqe.flags = flags
    @sq.push_sqe!(sqe)
  end

  pub def submit_read!(fd: Int32, offset: UInt64, len: UInt32, user_data: UInt64, flags: UInt8 = 0_u8) -> Result[UInt32, String]
    sqe = IoUringSqe.read(fd, offset, 0_u64, len, user_data, flags)
    @sq.push_sqe!(sqe)
  end

  pub def submit_write!(fd: Int32, offset: UInt64, data: Array[UInt8], user_data: UInt64, flags: UInt8 = 0_u8) -> Result[UInt32, String]
    sqe = IoUringSqe.write(fd, offset, 0_u64, data.size.to_u32, user_data, flags)
    slot = try @sq.push_sqe!(sqe)
    @payloads.push!(IoUringPayload.new(user_data: user_data, write_buf: data, read_buf: Array[UInt8].new))
    Ok(slot)
  end

  pub def submit_fsync!(fd: Int32, user_data: UInt64, datasync: Bool = false, flags: UInt8 = 0_u8) -> Result[UInt32, String]
    sqe = IoUringSqe.fsync(fd, user_data, datasync, flags)
    @sq.push_sqe!(sqe)
  end

  pub def submit_fallocate!(fd: Int32, mode: UInt32, offset: UInt64, len: UInt64, user_data: UInt64, flags: UInt8 = 0_u8) -> Result[UInt32, String]
    sqe = IoUringSqe.fallocate(fd, mode, offset, len, user_data, flags)
    @sq.push_sqe!(sqe)
  end

  def take_write_payload!(user_data: UInt64) -> Array[UInt8]
    i = 0_u64
    while i < @payloads.size
      if @payloads[i].user_data == user_data
        buf = @payloads[i].write_buf
        # Swap-remove entry so @payloads never leaks unboundedly
        last = @payloads.size - 1_u64
        if i != last
          @payloads[i] = @payloads[last]
        end
        _ = @payloads.pop!
        return buf
      end
      i += 1_u64
    end
    Array[UInt8].new
  end

  def store_read_payload!(user_data: UInt64, data: Array[UInt8])
    @payloads.push!(IoUringPayload.new(user_data: user_data, write_buf: Array[UInt8].new, read_buf: data))
  end

  pub def take_read_result!(user_data: UInt64) -> Option[Array[UInt8]]
    i = 0_u64
    while i < @payloads.size
      if @payloads[i].user_data == user_data && @payloads[i].read_buf.size > 0_u64
        buf = @payloads[i].read_buf
        last = @payloads.size - 1_u64
        if i != last
          @payloads[i] = @payloads[last]
        end
        _ = @payloads.pop!
        return Some(buf)
      end
      i += 1_u64
    end
    None
  end

  pub def pending_payload_count -> UInt64
    @payloads.size
  end

  # Drains up to `max_batch` SQEs from the SQ ring, executes them against `backend`,
  # enforces `IOSQE_IO_LINK` failure cancellation and `IOSQE_IO_DRAIN` accounting,
  # and posts CQEs into the CQ ring. Returns number of SQEs processed.
  pub def submit_and_process!(mut backend: MemBlockBackend, max_batch: UInt32 = 32768_u32) -> UInt32
    count = uring_batch_count(@sq.pending, max_batch)
    processed = 0_u32
    cancel_chain = false

    while processed < count
      sqe_opt = @sq.pop_sqe!
      match sqe_opt
        when None then break
        when Some(sqe)
          @stats.submitted_total += 1_u64
          if sqe.drain?
            @stats.drain_barriers += 1_u64
          end

          if cancel_chain
            @cq.push_cqe!(IoUringCqe.err(sqe.user_data, IORING_ERR_ECANCELED))
            @stats.completed_total += 1_u64
            @stats.linked_cancelled += 1_u64
            # Continue cancelling while chain links persist
            if !sqe.linked?
              cancel_chain = false
            end
            processed += 1_u32
            next
          end

          op = sqe.opcode
          cqe = if op == IORING_OP_NOP
            IoUringCqe.ok(sqe.user_data, 0_i32)
          elsif op == IORING_OP_READ
            mut buf = Array[UInt8].new
            buf.resize!(sqe.len.to_u64)
            match backend.read_into(sqe.off, sqe.len, mut buf)
              when Ok(n)
                @stats.bytes_read += n.to_u64
                store_read_payload!(sqe.user_data, buf)
                IoUringCqe.ok(sqe.user_data, n)
              when Err(e)
                IoUringCqe.err(sqe.user_data, e)
            end
          elsif op == IORING_OP_WRITE
            data = take_write_payload!(sqe.user_data)
            match backend.write_at!(sqe.off, data)
              when Ok(n)
                @stats.bytes_written += n.to_u64
                IoUringCqe.ok(sqe.user_data, n)
              when Err(e)
                IoUringCqe.err(sqe.user_data, e)
            end
          elsif op == IORING_OP_FSYNC
            match backend.flush!
              when Ok(_)
                @stats.fsync_total += 1_u64
                IoUringCqe.ok(sqe.user_data, 0_i32)
              when Err(e)
                IoUringCqe.err(sqe.user_data, e)
            end
          elsif op == IORING_OP_FALLOCATE
            match backend.discard!(sqe.off, sqe.addr)
              when Ok(_)
                IoUringCqe.ok(sqe.user_data, 0_i32)
              when Err(e)
                IoUringCqe.err(sqe.user_data, e)
            end
          else
            IoUringCqe.err(sqe.user_data, IORING_ERR_EOPNOTSUPP)
          end
          @cq.push_cqe!(cqe)
          @stats.completed_total += 1_u64

          if sqe.linked? && !cqe.success?
            cancel_chain = true
          elsif !sqe.linked?
            cancel_chain = false
          end

          processed += 1_u32
      end
    end

    processed
  end

  pub def reap_cqe! -> Option[IoUringCqe]
    @cq.pop_cqe!
  end

  pub def reap_batch!(max_count: UInt32) -> Array[IoUringCqe]
    out = Array[IoUringCqe].new
    i = 0_u32
    while i < max_count
      match @cq.pop_cqe!
        when Some(cqe)
          out.push!(cqe)
          i += 1_u32
        when None
          break
      end
    end
    out
  end
end

# Top-level generic scheduler entry point for any `AsyncBlockBackend` (including mocks).
pub def submit_and_process_backend![B: AsyncBlockBackend](mut eng: IoUringEngine, mut backend: B, max_batch: UInt32 = 32768_u32) -> UInt32
  count = uring_batch_count(eng.sq.pending, max_batch)
  processed = 0_u32
  cancel_chain = false

  while processed < count
    sqe_opt = eng.sq.pop_sqe!
    match sqe_opt
      when None then break
      when Some(sqe)
        eng.stats.submitted_total += 1_u64
        if sqe.drain?
          eng.stats.drain_barriers += 1_u64
        end
        if cancel_chain
          eng.cq.push_cqe!(IoUringCqe.err(sqe.user_data, IORING_ERR_ECANCELED))
          eng.stats.completed_total += 1_u64
          eng.stats.linked_cancelled += 1_u64
          if !sqe.linked?
            cancel_chain = false
          end
          processed += 1_u32
          next
        end
        op = sqe.opcode
        cqe = if op == IORING_OP_NOP
          IoUringCqe.ok(sqe.user_data, 0_i32)
        elsif op == IORING_OP_READ
          mut buf = Array[UInt8].new
          buf.resize!(sqe.len.to_u64)
          match backend.read_into(sqe.off, sqe.len, mut buf)
            when Ok(n)
              eng.stats.bytes_read += n.to_u64
              eng.store_read_payload!(sqe.user_data, buf)
              IoUringCqe.ok(sqe.user_data, n)
            when Err(e)
              IoUringCqe.err(sqe.user_data, e)
          end
        elsif op == IORING_OP_WRITE
          data = eng.take_write_payload!(sqe.user_data)
          match backend.write_at!(sqe.off, data)
            when Ok(n)
              eng.stats.bytes_written += n.to_u64
              IoUringCqe.ok(sqe.user_data, n)
            when Err(e)
              IoUringCqe.err(sqe.user_data, e)
          end
        elsif op == IORING_OP_FSYNC
          match backend.flush!
            when Ok(_)
              eng.stats.fsync_total += 1_u64
              IoUringCqe.ok(sqe.user_data, 0_i32)
            when Err(e)
              IoUringCqe.err(sqe.user_data, e)
          end
        elsif op == IORING_OP_FALLOCATE
          match backend.discard!(sqe.off, sqe.addr)
            when Ok(_)
              IoUringCqe.ok(sqe.user_data, 0_i32)
            when Err(e)
              IoUringCqe.err(sqe.user_data, e)
          end
        else
          IoUringCqe.err(sqe.user_data, IORING_ERR_EOPNOTSUPP)
        end
        eng.cq.push_cqe!(cqe)
        eng.stats.completed_total += 1_u64
        if sqe.linked? && !cqe.success?
          cancel_chain = true
        elsif !sqe.linked?
          cancel_chain = false
        end
        processed += 1_u32
    end
  end
  processed
end

# ============================================================================
# 6. `LiveIoUring` — Real Linux Kernel `io_uring_setup` / `io_uring_enter` + `mmap`
# ============================================================================

def read_params_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  buf[off].to_u32 |
  (buf[off + 1_u64].to_u32 << 8_u32) |
  (buf[off + 2_u64].to_u32 << 16_u32) |
  (buf[off + 3_u64].to_u32 << 24_u32)
end

pub def live_open_rw_create(file_path: StrView) -> Int32
  owned = file_path.to_string
  # O_RDWR | O_CREAT | O_TRUNC (0x242 = 578), mode 0600 (384)
  fd = -1_i32
  trusted(reason: "Open/create temporary file for live Linux io_uring I/O") do
    fd = uring_libc.c_open(owned.as_cstr, 578_i32, 384_u32)
  end
  fd
end

pub def live_close_fd(fd: Int32)
  return if fd < 0_i32
  trusted(reason: "Close POSIX file descriptor") do
    _ = uring_libc.c_close(fd)
  end
end

pub def live_unlink_file(file_path: StrView)
  owned = file_path.to_string
  trusted(reason: "Remove temporary file after live io_uring test") do
    _ = uring_libc.c_unlink(owned.as_cstr)
  end
end

#[repr(C)]
struct UringFdSlot
  fd: Int32
end

pub struct LiveIoUring
  ring_fd: Int32
  sq_entries: UInt32
  cq_entries: UInt32
  sq_ring_ptr: RawPtr
  sq_ring_size: UInt64
  cq_ring_ptr: RawPtr
  cq_ring_size: UInt64
  sqes_ptr: RawPtr
  sqes_size: UInt64
  sq_off_head: UInt64
  sq_off_tail: UInt64
  sq_off_mask: UInt64
  sq_off_array: UInt64
  cq_off_head: UInt64
  cq_off_tail: UInt64
  cq_off_mask: UInt64
  cq_off_cqes: UInt64
  sq_mask: UInt32
  cq_mask: UInt32
  closed: Bool
end

impl LiveIoUring
  pub def setup(entries: UInt32 = 16_u32) -> Result[LiveIoUring, String]
    if !uring_power_of_two?(entries)
      return Err("LiveIoUring entries must be power of 2 in 1..=32768")
    end
    # Linux x86-64 `struct io_uring_params` is exactly 120 bytes.
    # Try SINGLE_ISSUER | DEFER_TASKRUN (Linux 6.1+) first for deterministic low-jitter completions,
    # falling back cleanly to default flags on older kernels.
    mut params = Array[UInt8].new
    params.resize!(120_u64)
    fast_flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN
    params[8] = (fast_flags & 0xFF_u32).to_u8
    params[9] = ((fast_flags >> 8_u32) & 0xFF_u32).to_u8
    params[10] = ((fast_flags >> 16_u32) & 0xFF_u32).to_u8
    params[11] = ((fast_flags >> 24_u32) & 0xFF_u32).to_u8
    fd_raw = -1
    trusted(reason: "Invoke Linux SYS_io_uring_setup(425) with SINGLE_ISSUER|DEFER_TASKRUN") do
      fd_raw = uring_libc.c_syscall_setup(SYS_IO_URING_SETUP, entries, params.as_mut_ptr)
    end
    if fd_raw < 0
      # Fallback to flags=0
      params[8] = 0_u8
      params[9] = 0_u8
      params[10] = 0_u8
      params[11] = 0_u8
      trusted(reason: "Fallback Linux SYS_io_uring_setup(425) with default flags") do
        fd_raw = uring_libc.c_syscall_setup(SYS_IO_URING_SETUP, entries, params.as_mut_ptr)
      end
    end
    if fd_raw < 0
      e = sys.errno
      return Err("io_uring_setup failed (errno=#{e})")
    end
    ring_fd = fd_raw.to_i32

    sq_entries = read_params_u32(params, 0_u64)
    cq_entries = read_params_u32(params, 4_u64)
    sq_off_head = read_params_u32(params, 40_u64).to_u64
    sq_off_tail = read_params_u32(params, 44_u64).to_u64
    sq_off_mask = read_params_u32(params, 48_u64).to_u64
    sq_off_array = read_params_u32(params, 64_u64).to_u64

    cq_off_head = read_params_u32(params, 80_u64).to_u64
    cq_off_tail = read_params_u32(params, 84_u64).to_u64
    cq_off_mask = read_params_u32(params, 88_u64).to_u64
    cq_off_cqes = read_params_u32(params, 100_u64).to_u64

    sq_ring_sz = sq_off_array + sq_entries.to_u64 * 4_u64
    cq_ring_sz = cq_off_cqes + cq_entries.to_u64 * IORING_CQE_SIZE
    sqes_sz = sq_entries.to_u64 * IORING_SQE_SIZE

    prot = kvm_abi.PROT_READ | kvm_abi.PROT_WRITE
    flags = kvm_abi.MAP_SHARED

    mut sq_ptr = Ffi.null
    mut cq_ptr = Ffi.null
    mut sqes_ptr = Ffi.null
    trusted(reason: "mmap Linux io_uring SQ ring, CQ ring, and SQE array from kernel ring_fd") do
      sq_ptr = uring_libc.c_mmap(Ffi.null, sq_ring_sz, prot, flags, ring_fd, IORING_OFF_SQ_RING)
      cq_ptr = uring_libc.c_mmap(Ffi.null, cq_ring_sz, prot, flags, ring_fd, IORING_OFF_CQ_RING)
      sqes_ptr = uring_libc.c_mmap(Ffi.null, sqes_sz, prot, flags, ring_fd, IORING_OFF_SQES)
    end

    if kvm_abi.mmap_failed?(sq_ptr) || kvm_abi.mmap_failed?(cq_ptr) || kvm_abi.mmap_failed?(sqes_ptr)
      trusted(reason: "Cleanup partial io_uring mmap on failure") do
        if !kvm_abi.mmap_failed?(sq_ptr) then _ = uring_libc.c_munmap(sq_ptr, sq_ring_sz) end
        if !kvm_abi.mmap_failed?(cq_ptr) then _ = uring_libc.c_munmap(cq_ptr, cq_ring_sz) end
        if !kvm_abi.mmap_failed?(sqes_ptr) then _ = uring_libc.c_munmap(sqes_ptr, sqes_sz) end
        _ = uring_libc.c_close(ring_fd)
      end
      return Err("io_uring mmap failed (errno=#{sys.errno})")
    end

    sq_mask = kvm_abi.mem_read_u32(sq_ptr, sq_off_mask)
    cq_mask = kvm_abi.mem_read_u32(cq_ptr, cq_off_mask)

    Ok(LiveIoUring.new(
      ring_fd: ring_fd,
      sq_entries: sq_entries,
      cq_entries: cq_entries,
      sq_ring_ptr: sq_ptr,
      sq_ring_size: sq_ring_sz,
      cq_ring_ptr: cq_ptr,
      cq_ring_size: cq_ring_sz,
      sqes_ptr: sqes_ptr,
      sqes_size: sqes_sz,
      sq_off_head: sq_off_head,
      sq_off_tail: sq_off_tail,
      sq_off_mask: sq_off_mask,
      sq_off_array: sq_off_array,
      cq_off_head: cq_off_head,
      cq_off_tail: cq_off_tail,
      cq_off_mask: cq_off_mask,
      cq_off_cqes: cq_off_cqes,
      sq_mask: sq_mask,
      cq_mask: cq_mask,
      closed: false
    ))
  end

  # Register a file descriptor into the kernel fixed-file table (`IORING_REGISTER_FILES`)
  # so SQEs with `IOSQE_FIXED_FILE` bypass atomic `fget`/`fput` on every I/O!
  pub def register_fixed_fd!(fd: Int32) -> Result[Int32, String]
    return Err("LiveIoUring is closed") if @closed
    mut fd_slot = UringFdSlot.new(fd: fd)
    rc = -1
    trusted(reason: "Register fixed file descriptor with SYS_io_uring_register(IORING_REGISTER_FILES)") do
      rc = uring_libc.c_syscall_register(SYS_IO_URING_REGISTER, @ring_fd.to_u32, IORING_REGISTER_FILES, Mem.addr_of(fd_slot), 1_u32)
    end
    if rc < 0
      return Err("io_uring_register(FILES) failed (errno=#{sys.errno})")
    end
    Ok(0_i32)
  end

  # Writes a 64-byte SQE directly in unrolled straight-line stores and advances SQ tail.
  pub def queue_sqe!(opcode: UInt8, fd: Int32, offset: UInt64, buf_addr: UInt64, len: UInt32, op_flags: UInt32, user_data: UInt64, sqe_flags: UInt8 = 0_u8) -> Result[UInt32, String]
    return Err("LiveIoUring is closed") if @closed
    sq_tail = kvm_abi.mem_read_u32(@sq_ring_ptr, @sq_off_tail)
    idx = sq_tail & @sq_mask
    sqe_off = idx.to_u64 * IORING_SQE_SIZE

    # Unrolled 64-byte Linux `struct io_uring_sqe` population (zero loop overhead, zero redundant writes)
    word0 = opcode.to_u64 | (sqe_flags.to_u64 << 8_u64) | (fd.to_u32.to_u64 << 32_u64)
    word3 = len.to_u64 | (op_flags.to_u64 << 32_u64)
    kvm_abi.mem_write_u64(@sqes_ptr, sqe_off + 0_u64, word0)
    kvm_abi.mem_write_u64(@sqes_ptr, sqe_off + 8_u64, offset)
    kvm_abi.mem_write_u64(@sqes_ptr, sqe_off + 16_u64, buf_addr)
    kvm_abi.mem_write_u64(@sqes_ptr, sqe_off + 24_u64, word3)
    kvm_abi.mem_write_u64(@sqes_ptr, sqe_off + 32_u64, user_data)
    kvm_abi.mem_write_u64(@sqes_ptr, sqe_off + 40_u64, 0_u64)
    kvm_abi.mem_write_u64(@sqes_ptr, sqe_off + 48_u64, 0_u64)
    kvm_abi.mem_write_u64(@sqes_ptr, sqe_off + 56_u64, 0_u64)

    # Publish index in SQ array and advance SQ tail
    kvm_abi.mem_write_u32(@sq_ring_ptr, @sq_off_array + idx.to_u64 * 4_u64, idx)
    kvm_abi.mem_write_u32(@sq_ring_ptr, @sq_off_tail, sq_tail + 1_u32)
    Ok(idx)
  end

  pub def submit_nop!(user_data: UInt64) -> Result[UInt32, String]
    queue_sqe!(IORING_OP_NOP, -1_i32, 0_u64, 0_u64, 0_u32, 0_u32, user_data)
  end

  pub def submit_write_buf!(fd: Int32, offset: UInt64, data: Array[UInt8], user_data: UInt64) -> Result[UInt32, String]
    addr = kvm_abi.ptr_to_u64(data.as_ptr)
    queue_sqe!(IORING_OP_WRITE, fd, offset, addr, data.size.to_u32, 0_u32, user_data)
  end

  pub def submit_read_buf!(fd: Int32, offset: UInt64, mut dst: Array[UInt8], user_data: UInt64) -> Result[UInt32, String]
    addr = kvm_abi.ptr_to_u64(dst.as_mut_ptr)
    queue_sqe!(IORING_OP_READ, fd, offset, addr, dst.size.to_u32, 0_u32, user_data)
  end

  pub def submit_fsync!(fd: Int32, user_data: UInt64, datasync: Bool = false) -> Result[UInt32, String]
    f = if datasync then IORING_FSYNC_DATASYNC else 0_u32 end
    queue_sqe!(IORING_OP_FSYNC, fd, 0_u64, 0_u64, 0_u32, f, user_data)
  end

  pub def enter_and_wait!(to_submit: UInt32, min_complete: UInt32) -> Result[UInt32, String]
    return Err("LiveIoUring is closed") if @closed
    rc = -1
    trusted(reason: "Invoke Linux SYS_io_uring_enter(426) to submit SQEs and wait for CQEs") do
      rc = uring_libc.c_syscall_enter(SYS_IO_URING_ENTER, @ring_fd.to_u32, to_submit, min_complete, IORING_ENTER_GETEVENTS, Ffi.null, 0_u64)
    end
    if rc < 0
      return Err("io_uring_enter failed (errno=#{sys.errno})")
    end
    Ok(rc.to_u32)
  end

  pub def reap_cqe! -> Option[IoUringCqe]
    return None if @closed
    cq_head = kvm_abi.mem_read_u32(@cq_ring_ptr, @cq_off_head)
    cq_tail = kvm_abi.mem_read_u32(@cq_ring_ptr, @cq_off_tail)
    return None if cq_head == cq_tail

    idx = cq_head & @cq_mask
    off = @cq_off_cqes + idx.to_u64 * IORING_CQE_SIZE
    ud = kvm_abi.mem_read_u64(@cq_ring_ptr, off)
    res_u32 = kvm_abi.mem_read_u32(@cq_ring_ptr, off + 8_u64)
    flags = kvm_abi.mem_read_u32(@cq_ring_ptr, off + 12_u64)
    kvm_abi.mem_write_u32(@cq_ring_ptr, @cq_off_head, cq_head + 1_u32)
    Some(IoUringCqe.new(user_data: ud, res: res_u32.to_i32, flags: flags))
  end

  pub def close!
    return if @closed
    @closed = true
    trusted(reason: "Unmap Linux io_uring rings and close ring_fd") do
      _ = uring_libc.c_munmap(@sqes_ptr, @sqes_size)
      _ = uring_libc.c_munmap(@cq_ring_ptr, @cq_ring_size)
      _ = uring_libc.c_munmap(@sq_ring_ptr, @sq_ring_size)
      _ = uring_libc.c_close(@ring_fd)
    end
  end
end
