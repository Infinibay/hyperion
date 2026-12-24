# Hyperion — Pure-Demantoid `vhost-user` Protocol Core & `vhost-user-blk` Client
#
# STO-02:
# - Standard `vhost-user` protocol framing (12-byte LE header + payload + `SCM_RIGHTS` FD table)
# - Request opcodes: `GET_FEATURES`, `SET_FEATURES`, `SET_OWNER`, `RESET_OWNER`,
#   `SET_MEM_TABLE`, `SET_VRING_NUM`, `SET_VRING_ADDR`, `SET_VRING_BASE`, `GET_VRING_BASE`,
#   `SET_VRING_KICK`, `SET_VRING_CALL`, `GET/SET_PROTOCOL_FEATURES`, `GET_QUEUE_NUM`,
#   `SET_VRING_ENABLE`, `GET_CONFIG`, `SET_CONFIG`
# - Formally verified framing, memory table, FD count, vring & config bounds (`dm verify`)
# - `VhostUserBlkClient` state machine + mockable `VhostUserTransport` trait +
#   in-process `VhostUserBlkServerStub` (SPDK / Ceph / NVMe-oF backend simulator)

module HyperionVhostUser

import std.os.sys
import kvm_abi

# Linux AF_UNIX + SCM_RIGHTS constants & FFI
pub const VU_AF_UNIX: Int32 = 1_i32
pub const VU_SOCK_STREAM: Int32 = 1_i32
pub const VU_SOL_SOCKET: Int32 = 1_i32
pub const VU_SCM_RIGHTS: Int32 = 1_i32

extern_spec("vu_libc")
  def c_socketpair(domain: Int32, sock_type: Int32, proto: Int32, sv: RawPtr) -> Int32 as "socketpair"
  def c_sendmsg(fd: Int32, msg: RawPtr, flags: Int32) -> Int64 as "sendmsg"
  def c_recvmsg(fd: Int32, msg: RawPtr, flags: Int32) -> Int64 as "recvmsg"
  def c_close(fd: Int32) -> Int32 as "close"
  def c_memfd_create(name: CStr, flags: UInt32) -> Int32 as "memfd_create"
  def c_pwrite(fd: Int32, buf: RawPtr, len: Size, offset: Int64) -> Int64 as "pwrite"
  def c_pread(fd: Int32, buf: RawPtr, len: Size, offset: Int64) -> Int64 as "pread"
end

# ============================================================================
# `vhost-user` Protocol Constants (VirtIO / QEMU vhost-user Specification v1)
# ============================================================================

pub const VHOST_USER_VERSION: UInt32 = 1_u32
pub const VHOST_USER_VERSION_MASK: UInt32 = 0x3_u32
pub const VHOST_USER_FLAG_REPLY: UInt32 = 0x4_u32
pub const VHOST_USER_FLAG_NEED_REPLY: UInt32 = 0x8_u32

pub const VHOST_USER_HDR_SIZE: UInt64 = 12_u64
pub const VHOST_USER_MAX_PAYLOAD: UInt32 = 4096_u32
pub const VHOST_USER_MAX_MEM_SLOTS: UInt32 = 32_u32
pub const VHOST_USER_MAX_FDS: UInt32 = 8_u32
pub const VHOST_USER_VRING_NOFD_MASK: UInt64 = 0x100_u64

# Request codes
pub const VHOST_USER_GET_FEATURES: UInt32 = 1_u32
pub const VHOST_USER_SET_FEATURES: UInt32 = 2_u32
pub const VHOST_USER_SET_OWNER: UInt32 = 3_u32
pub const VHOST_USER_RESET_OWNER: UInt32 = 4_u32
pub const VHOST_USER_SET_MEM_TABLE: UInt32 = 5_u32
pub const VHOST_USER_SET_LOG_BASE: UInt32 = 6_u32
pub const VHOST_USER_SET_LOG_FD: UInt32 = 7_u32
pub const VHOST_USER_SET_VRING_NUM: UInt32 = 8_u32
pub const VHOST_USER_SET_VRING_ADDR: UInt32 = 9_u32
pub const VHOST_USER_SET_VRING_BASE: UInt32 = 10_u32
pub const VHOST_USER_GET_VRING_BASE: UInt32 = 11_u32
pub const VHOST_USER_SET_VRING_KICK: UInt32 = 12_u32
pub const VHOST_USER_SET_VRING_CALL: UInt32 = 13_u32
pub const VHOST_USER_SET_VRING_ERR: UInt32 = 14_u32
pub const VHOST_USER_GET_PROTOCOL_FEATURES: UInt32 = 15_u32
pub const VHOST_USER_SET_PROTOCOL_FEATURES: UInt32 = 16_u32
pub const VHOST_USER_GET_QUEUE_NUM: UInt32 = 17_u32
pub const VHOST_USER_SET_VRING_ENABLE: UInt32 = 18_u32
pub const VHOST_USER_GET_CONFIG: UInt32 = 24_u32
pub const VHOST_USER_SET_CONFIG: UInt32 = 25_u32

# VirtIO feature bit indicating protocol features support (bit 30)
pub const VHOST_USER_F_PROTOCOL_FEATURES: UInt64 = 0x4000_0000_u64

# Protocol feature bits
pub const VHOST_USER_PROTOCOL_F_MQ: UInt64 = 1_u64
pub const VHOST_USER_PROTOCOL_F_LOG_SHMFD: UInt64 = 2_u64
pub const VHOST_USER_PROTOCOL_F_RARP: UInt64 = 4_u64
pub const VHOST_USER_PROTOCOL_F_REPLY_ACK: UInt64 = 8_u64
pub const VHOST_USER_PROTOCOL_F_CONFIG: UInt64 = 512_u64
pub const VHOST_USER_PROTOCOL_F_INFLIGHT_SHMFD: UInt64 = 4096_u64
pub const VHOST_USER_PROTOCOL_F_CONFIGURE_MEM_SLOTS: UInt64 = 32768_u64

# ============================================================================
# 1. Formally Verified `vhost-user` Framing & Bounds Kernels (`dm verify`)
# ============================================================================

# Validates `vhost-user` header version (must be 1) and payload size (<= 4096 B).
pub verified total def vhost_user_header_valid?(flags: UInt32, size: UInt32) -> res: Bool
  ensures res == ((flags & 3) == 1 && size <= 4096)

  (flags & 3_u32) == 1_u32 && size <= 4096_u32
end

# Exact wire frame byte length: 12-byte header + payload_size.
pub verified total def vhost_user_frame_total_bytes(payload_size: UInt32) -> res: UInt64
  requires payload_size <= 4096
  ensures  res == 12 + payload_size && res <= 4108

  12_u64 + payload_size.to_u64
end

# Exact payload size for `VHOST_USER_SET_MEM_TABLE`: 8-byte header + 32 bytes per region.
pub verified total def vhost_user_mem_table_bytes(num_regions: UInt32) -> res: UInt64
  requires num_regions >= 1 && num_regions <= 32
  ensures  res == 8 + num_regions * 32 && res <= 1032

  8_u64 + num_regions.to_u64 * 32_u64
end

# Validates `SCM_RIGHTS` ancillary FD count (`<= 8` per message).
pub verified total def vhost_user_fd_count_valid?(count: UInt32) -> res: Bool
  ensures res == (count <= 8)

  count <= 8_u32
end

# Validates vring queue index and ring size (`1..=32768`).
pub verified total def vhost_user_vring_valid?(index: UInt32, num: UInt32, max_queues: UInt32) -> res: Bool
  ensures res == (index < max_queues && num >= 1 && num <= 32768)

  index < max_queues && num >= 1_u32 && num <= 32768_u32
end

# Overflow-safe VirtIO device config space slice check for `GET_CONFIG`/`SET_CONFIG`.
pub verified total def vhost_user_config_range_valid?(offset: UInt32, size: UInt32, space_len: UInt32) -> res: Bool
  ensures res == (offset <= space_len && size <= space_len - offset)

  offset <= space_len && size <= space_len - offset
end

# ============================================================================
# 2. Little-Endian Wire Helpers
# ============================================================================

def push_le_u16!(mut buf: Array[UInt8], v: UInt16)
  buf.push!((v & 0xFF_u16).to_u8)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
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

def read_le_u16(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if off + 2_u64 > buf.size
  buf[off].to_u16 | (buf[off + 1_u64].to_u16 << 8_u16)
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
# 3. Wire Messages & `SCM_RIGHTS` FD Table
# ============================================================================

pub struct VhostUserHeader
  request: UInt32
  flags: UInt32
  size: UInt32
end

impl VhostUserHeader
  pub def request_hdr(request: UInt32, size: UInt32, need_reply: Bool = false) -> VhostUserHeader
    flags = VHOST_USER_VERSION | (if need_reply then VHOST_USER_FLAG_NEED_REPLY else 0_u32 end)
    VhostUserHeader.new(request: request, flags: flags, size: size)
  end

  pub def reply_hdr(request: UInt32, size: UInt32) -> VhostUserHeader
    VhostUserHeader.new(request: request, flags: VHOST_USER_VERSION | VHOST_USER_FLAG_REPLY, size: size)
  end

  pub def version -> UInt32
    @flags & VHOST_USER_VERSION_MASK
  end

  pub def reply? -> Bool
    (@flags & VHOST_USER_FLAG_REPLY) != 0_u32
  end

  pub def need_reply? -> Bool
    (@flags & VHOST_USER_FLAG_NEED_REPLY) != 0_u32
  end

  pub def encode -> Array[UInt8]
    out = Array[UInt8].new
    push_le_u32!(mut out, @request)
    push_le_u32!(mut out, @flags)
    push_le_u32!(mut out, @size)
    out
  end

  pub def decode(bytes: Array[UInt8]) -> Result[VhostUserHeader, String]
    if bytes.size < VHOST_USER_HDR_SIZE
      return Err("vhost-user header truncated (len=#{bytes.size})")
    end
    req = read_le_u32(bytes, 0_u64)
    flags = read_le_u32(bytes, 4_u64)
    size = read_le_u32(bytes, 8_u64)
    if !vhost_user_header_valid?(flags, size)
      return Err("invalid vhost-user header (flags=#{flags}, size=#{size})")
    end
    Ok(VhostUserHeader.new(request: req, flags: flags, size: size))
  end
end

pub struct ScmRightsFdTable
  fds: Array[Int32]
end

impl ScmRightsFdTable
  pub def empty -> ScmRightsFdTable
    ScmRightsFdTable.new(fds: Array[Int32].new)
  end

  pub def single(fd: Int32) -> ScmRightsFdTable
    arr = Array[Int32].new
    arr.push!(fd)
    ScmRightsFdTable.new(fds: arr)
  end

  pub def count -> UInt32
    @fds.size.to_u32
  end

  pub def full? -> Bool
    @fds.size.to_u32 >= VHOST_USER_MAX_FDS
  end

  pub def push_fd!(fd: Int32) -> Result[Unit, String]
    if fd < 0_i32
      return Err("invalid negative fd #{fd}")
    end
    if !vhost_user_fd_count_valid?(@fds.size.to_u32 + 1_u32)
      return Err("SCM_RIGHTS FD table full (max=#{VHOST_USER_MAX_FDS})")
    end
    @fds.push!(fd)
    Ok(Unit)
  end

  pub def get_fd(idx: UInt32) -> Option[Int32]
    return None if idx.to_u64 >= @fds.size
    Some(@fds[idx.to_u64])
  end

  pub def clear!
    @fds = Array[Int32].new
  end
end

pub struct VhostUserFrame
  header: VhostUserHeader
  payload: Array[UInt8]
  fds: ScmRightsFdTable
end

impl VhostUserFrame
  pub def new_request(request: UInt32, payload: Array[UInt8], fds: ScmRightsFdTable, need_reply: Bool = false) -> Result[VhostUserFrame, String]
    if payload.size > VHOST_USER_MAX_PAYLOAD.to_u64
      return Err("vhost-user payload exceeds max (#{payload.size})")
    end
    hdr = VhostUserHeader.request_hdr(request, payload.size.to_u32, need_reply)
    Ok(VhostUserFrame.new(header: hdr, payload: payload, fds: fds))
  end

  pub def new_reply(request: UInt32, payload: Array[UInt8]) -> Result[VhostUserFrame, String]
    if payload.size > VHOST_USER_MAX_PAYLOAD.to_u64
      return Err("vhost-user reply payload exceeds max (#{payload.size})")
    end
    hdr = VhostUserHeader.reply_hdr(request, payload.size.to_u32)
    Ok(VhostUserFrame.new(header: hdr, payload: payload, fds: ScmRightsFdTable.empty))
  end

  pub def encode_bytes -> Array[UInt8]
    out = @header.encode
    i = 0_u64
    while i < @payload.size
      out.push!(@payload[i])
      i += 1_u64
    end
    out
  end

  pub def payload_u64 -> Result[UInt64, String]
    return Err("vhost-user reply payload too short for u64") if @payload.size < 8_u64
    Ok(read_le_u64(@payload, 0_u64))
  end

  pub def payload_slice(offset: UInt64, len: UInt64) -> Result[Array[UInt8], String]
    if offset > @payload.size || len > @payload.size - offset
      return Err("vhost-user reply payload slice OOB")
    end
    out = Array[UInt8].new
    i = 0_u64
    while i < len
      out.push!(@payload[offset + i])
      i += 1_u64
    end
    Ok(out)
  end

  pub def decode_blk_config -> Result[VhostUserBlkConfig, String]
    cfg_bytes = try payload_slice(12_u64, 36_u64)
    VhostUserBlkConfig.decode(cfg_bytes)
  end

  pub def decode_bytes(raw: Array[UInt8], fds: ScmRightsFdTable) -> Result[VhostUserFrame, String]
    hdr = try VhostUserHeader.decode(raw)
    total = vhost_user_frame_total_bytes(hdr.size)
    if raw.size < total
      return Err("vhost-user frame truncated (got #{raw.size}, expected #{total})")
    end
    payload = Array[UInt8].new
    i = 0_u64
    while i < hdr.size.to_u64
      payload.push!(raw[VHOST_USER_HDR_SIZE + i])
      i += 1_u64
    end
    Ok(VhostUserFrame.new(header: hdr, payload: payload, fds: fds))
  end
end

pub struct VhostUserMemRegion
  guest_phys_addr: UInt64
  memory_size: UInt64
  userspace_addr: UInt64
  mmap_offset: UInt64
  fd: Int32
end

pub struct VhostUserVringAddr
  index: UInt32
  flags: UInt32
  desc_user_addr: UInt64
  used_user_addr: UInt64
  avail_user_addr: UInt64
  log_guest_addr: UInt64
end

pub struct VhostUserVringConfig
  index: UInt32
  num: UInt32
  base: UInt32
  addr: VhostUserVringAddr
  kick_fd: Int32
  call_fd: Int32
  enabled: Bool
end

pub struct VhostUserBlkConfig
  capacity_sectors: UInt64
  size_max: UInt32
  seg_max: UInt32
  blk_size: UInt32
  num_queues: UInt16
  writeback: UInt8
end

impl VhostUserBlkConfig
  pub def default_empty -> VhostUserBlkConfig
    VhostUserBlkConfig.new(
      capacity_sectors: 0_u64,
      size_max: 0_u32,
      seg_max: 0_u32,
      blk_size: 512_u32,
      num_queues: 1_u16,
      writeback: 1_u8
    )
  end

  # Encodes VirtIO-Blk config space (36 bytes covering capacity..num_queues).
  pub def encode -> Array[UInt8]
    out = Array[UInt8].new
    push_le_u64!(mut out, @capacity_sectors)  # 0..8
    push_le_u32!(mut out, @size_max)          # 8..12
    push_le_u32!(mut out, @seg_max)           # 12..16
    push_le_u32!(mut out, 0_u32)              # 16..20 geometry
    push_le_u32!(mut out, @blk_size)          # 20..24
    push_le_u64!(mut out, 0_u64)              # 24..32 topology
    out.push!(@writeback)                     # 32
    out.push!(0_u8)                           # 33 unused0
    push_le_u16!(mut out, @num_queues)        # 34..36
    out
  end

  pub def decode(buf: Array[UInt8]) -> Result[VhostUserBlkConfig, String]
    if buf.size < 36_u64
      return Err("virtio-blk config truncated (len=#{buf.size})")
    end
    Ok(VhostUserBlkConfig.new(
      capacity_sectors: read_le_u64(buf, 0_u64),
      size_max: read_le_u32(buf, 8_u64),
      seg_max: read_le_u32(buf, 12_u64),
      blk_size: read_le_u32(buf, 20_u64),
      num_queues: read_le_u16(buf, 34_u64),
      writeback: buf[32]
    ))
  end
end

# ============================================================================
# 4. Transport Trait & In-Process `VhostUserBlkServerStub`
# ============================================================================

pub trait VhostUserTransport
  def exchange!(frame: VhostUserFrame) -> Result[Option[VhostUserFrame], String]
end

pub struct VhostUserBlkServerStub
  features: UInt64
  protocol_features: UInt64
  acked_features: UInt64
  acked_protocol_features: UInt64
  max_queues: UInt64
  owner_set: Bool
  mem_region_count: UInt32
  configured_vrings: UInt32
  enabled_vrings: UInt32
  blk_config: VhostUserBlkConfig
  requests_handled: UInt64
end

impl VhostUserBlkServerStub
  pub def create(capacity_sectors: UInt64, max_queues: UInt16 = 4_u16, blk_size: UInt32 = 512_u32) -> VhostUserBlkServerStub
    # Advertise VIRTIO_F_VERSION_1 | VHOST_USER_F_PROTOCOL_FEATURES | VIRTIO_BLK_F_MQ | BLK_SIZE | FLUSH
    feats = 0x1_4000_1240_u64
    pfeats = VHOST_USER_PROTOCOL_F_MQ | VHOST_USER_PROTOCOL_F_REPLY_ACK | VHOST_USER_PROTOCOL_F_CONFIG
    cfg = VhostUserBlkConfig.new(
      capacity_sectors: capacity_sectors,
      size_max: 131072_u32,
      seg_max: 128_u32,
      blk_size: blk_size,
      num_queues: max_queues,
      writeback: 1_u8
    )
    VhostUserBlkServerStub.new(
      features: feats,
      protocol_features: pfeats,
      acked_features: 0_u64,
      acked_protocol_features: 0_u64,
      max_queues: max_queues.to_u64,
      owner_set: false,
      mem_region_count: 0_u32,
      configured_vrings: 0_u32,
      enabled_vrings: 0_u32,
      blk_config: cfg,
      requests_handled: 0_u64
    )
  end
end

def u64_payload(v: UInt64) -> Array[UInt8]
  out = Array[UInt8].new
  push_le_u64!(mut out, v)
  out
end

impl VhostUserTransport for VhostUserBlkServerStub
  pub def exchange!(frame: VhostUserFrame) -> Result[Option[VhostUserFrame], String]
    @requests_handled += 1_u64
    req = frame.header.request

    if req == VHOST_USER_GET_FEATURES
      rep = try VhostUserFrame.new_reply(req, u64_payload(@features))
      Ok(Some(rep))
    elsif req == VHOST_USER_SET_FEATURES
      return Err("SET_FEATURES expects 8B payload") if frame.payload.size < 8_u64
      @acked_features = read_le_u64(frame.payload, 0_u64)
      if frame.header.need_reply?
        rep = try VhostUserFrame.new_reply(req, u64_payload(0_u64))
        Ok(Some(rep))
      else
        Ok(None)
      end
    elsif req == VHOST_USER_GET_PROTOCOL_FEATURES
      rep = try VhostUserFrame.new_reply(req, u64_payload(@protocol_features))
      Ok(Some(rep))
    elsif req == VHOST_USER_SET_PROTOCOL_FEATURES
      return Err("SET_PROTOCOL_FEATURES expects 8B payload") if frame.payload.size < 8_u64
      @acked_protocol_features = read_le_u64(frame.payload, 0_u64)
      Ok(None)
    elsif req == VHOST_USER_GET_QUEUE_NUM
      rep = try VhostUserFrame.new_reply(req, u64_payload(@max_queues))
      Ok(Some(rep))
    elsif req == VHOST_USER_SET_OWNER
      @owner_set = true
      if frame.header.need_reply?
        rep = try VhostUserFrame.new_reply(req, u64_payload(0_u64))
        Ok(Some(rep))
      else
        Ok(None)
      end
    elsif req == VHOST_USER_RESET_OWNER
      @owner_set = false
      @mem_region_count = 0_u32
      @configured_vrings = 0_u32
      @enabled_vrings = 0_u32
      Ok(None)
    elsif req == VHOST_USER_SET_MEM_TABLE
      return Err("SET_MEM_TABLE truncated") if frame.payload.size < 8_u64
      n = read_le_u32(frame.payload, 0_u64)
      return Err("SET_MEM_TABLE invalid region count #{n}") if n == 0_u32 || n > VHOST_USER_MAX_MEM_SLOTS
      return Err("SET_MEM_TABLE fd count mismatch") if frame.fds.count != n
      @mem_region_count = n
      if frame.header.need_reply?
        rep = try VhostUserFrame.new_reply(req, u64_payload(0_u64))
        Ok(Some(rep))
      else
        Ok(None)
      end
    elsif req == VHOST_USER_SET_VRING_NUM || req == VHOST_USER_SET_VRING_BASE
      return Err("vring state expects 8B payload") if frame.payload.size < 8_u64
      if req == VHOST_USER_SET_VRING_NUM
        @configured_vrings += 1_u32
      end
      Ok(None)
    elsif req == VHOST_USER_GET_VRING_BASE
      return Err("GET_VRING_BASE expects 8B payload") if frame.payload.size < 8_u64
      rep = try VhostUserFrame.new_reply(req, frame.payload)
      Ok(Some(rep))
    elsif req == VHOST_USER_SET_VRING_ADDR
      return Err("SET_VRING_ADDR expects 40B payload") if frame.payload.size < 40_u64
      Ok(None)
    elsif req == VHOST_USER_SET_VRING_KICK || req == VHOST_USER_SET_VRING_CALL
      return Err("vring kick/call expects 8B payload") if frame.payload.size < 8_u64
      Ok(None)
    elsif req == VHOST_USER_SET_VRING_ENABLE
      return Err("SET_VRING_ENABLE expects 8B payload") if frame.payload.size < 8_u64
      en = read_le_u32(frame.payload, 4_u64)
      if en != 0_u32
        @enabled_vrings += 1_u32
      end
      Ok(None)
    elsif req == VHOST_USER_GET_CONFIG
      return Err("GET_CONFIG expects >= 12B payload") if frame.payload.size < 12_u64
      off = read_le_u32(frame.payload, 0_u64)
      sz = read_le_u32(frame.payload, 4_u64)
      flags = read_le_u32(frame.payload, 8_u64)
      cfg_bytes = @blk_config.encode
      if !vhost_user_config_range_valid?(off, sz, cfg_bytes.size.to_u32)
        return Err("GET_CONFIG range OOB (off=#{off}, sz=#{sz})")
      end
      out = Array[UInt8].new
      push_le_u32!(mut out, off)
      push_le_u32!(mut out, sz)
      push_le_u32!(mut out, flags)
      i = 0_u64
      while i < sz.to_u64
        out.push!(cfg_bytes[off.to_u64 + i])
        i += 1_u64
      end
      rep = try VhostUserFrame.new_reply(req, out)
      Ok(Some(rep))
    else
      Err("unsupported vhost-user request #{req}")
    end
  end
end

# ============================================================================
# 5. `VhostUserBlkClient` State Machine
# ============================================================================

pub enum VhostUserBlkState = Disconnected | Connected | OwnerSet | MemTableSet | VringsConfigured | Active

pub struct VhostUserBlkClient
  socket_path: String
  state: VhostUserBlkState
  backend_features: UInt64
  acked_features: UInt64
  protocol_features: UInt64
  max_queues: UInt32
  mem_regions: Array[VhostUserMemRegion]
  vrings: Array[VhostUserVringConfig]
  blk_config: VhostUserBlkConfig
end

impl VhostUserBlkClient
  pub def create(socket_path: StrView) -> VhostUserBlkClient
    VhostUserBlkClient.new(
      socket_path: socket_path.to_string,
      state: VhostUserBlkState::Disconnected,
      backend_features: 0_u64,
      acked_features: 0_u64,
      protocol_features: 0_u64,
      max_queues: 1_u32,
      mem_regions: Array[VhostUserMemRegion].new,
      vrings: Array[VhostUserVringConfig].new,
      blk_config: VhostUserBlkConfig.default_empty
    )
  end

  pub def connect!(mut transport: VhostUserBlkServerStub) -> Result[Unit, String]
    # 1. GET_FEATURES
    f_req = try VhostUserFrame.new_request(VHOST_USER_GET_FEATURES, Array[UInt8].new, ScmRightsFdTable.empty)
    f_rep = try transport.exchange!(f_req)
    match f_rep
      when Some(rep)
        @backend_features = try rep.payload_u64
      when None
        return Err("GET_FEATURES missing reply")
    end

    # 2. Optional protocol features & queue count negotiation
    if (@backend_features & VHOST_USER_F_PROTOCOL_FEATURES) != 0_u64
      pf_req = try VhostUserFrame.new_request(VHOST_USER_GET_PROTOCOL_FEATURES, Array[UInt8].new, ScmRightsFdTable.empty)
      pf_rep = try transport.exchange!(pf_req)
      match pf_rep
        when Some(rep)
          @protocol_features = try rep.payload_u64
        when None
          return Err("GET_PROTOCOL_FEATURES missing reply")
      end

      set_pf = try VhostUserFrame.new_request(VHOST_USER_SET_PROTOCOL_FEATURES, u64_payload(@protocol_features), ScmRightsFdTable.empty)
      try transport.exchange!(set_pf)

      if (@protocol_features & VHOST_USER_PROTOCOL_F_MQ) != 0_u64
        qn_req = try VhostUserFrame.new_request(VHOST_USER_GET_QUEUE_NUM, Array[UInt8].new, ScmRightsFdTable.empty)
        qn_rep = try transport.exchange!(qn_req)
        match qn_rep
          when Some(rep)
            q = try rep.payload_u64
            @max_queues = if q == 0_u64 then 1_u32 else q.to_u32 end
          when None
            return Err("GET_QUEUE_NUM missing reply")
        end
      end
    end

    @state = VhostUserBlkState::Connected
    Ok(Unit)
  end

  pub def set_owner!(mut transport: VhostUserBlkServerStub) -> Result[Unit, String]
    need_reply = (@protocol_features & VHOST_USER_PROTOCOL_F_REPLY_ACK) != 0_u64
    req = try VhostUserFrame.new_request(VHOST_USER_SET_OWNER, Array[UInt8].new, ScmRightsFdTable.empty, need_reply)
    try transport.exchange!(req)
    @state = VhostUserBlkState::OwnerSet
    Ok(Unit)
  end

  pub def set_features!(mut transport: VhostUserBlkServerStub, features: UInt64) -> Result[Unit, String]
    masked = features & @backend_features
    need_reply = (@protocol_features & VHOST_USER_PROTOCOL_F_REPLY_ACK) != 0_u64
    req = try VhostUserFrame.new_request(VHOST_USER_SET_FEATURES, u64_payload(masked), ScmRightsFdTable.empty, need_reply)
    try transport.exchange!(req)
    @acked_features = masked
    Ok(Unit)
  end

  pub def fetch_blk_config!(mut transport: VhostUserBlkServerStub) -> Result[VhostUserBlkConfig, String]
    if (@protocol_features & VHOST_USER_PROTOCOL_F_CONFIG) == 0_u64
      return Err("backend does not support VHOST_USER_PROTOCOL_F_CONFIG")
    end
    payload = Array[UInt8].new
    push_le_u32!(mut payload, 0_u32)   # offset
    push_le_u32!(mut payload, 36_u32)  # size
    push_le_u32!(mut payload, 0_u32)   # flags
    req = try VhostUserFrame.new_request(VHOST_USER_GET_CONFIG, payload, ScmRightsFdTable.empty)
    rep_opt = try transport.exchange!(req)
    match rep_opt
      when None
        Err("GET_CONFIG missing reply")
      when Some(rep)
        cfg = try rep.decode_blk_config
        @blk_config = cfg
        Ok(cfg)
    end
  end

  pub def set_mem_table!(mut transport: VhostUserBlkServerStub, regions: Array[VhostUserMemRegion]) -> Result[Unit, String]
    n = regions.size.to_u32
    if n == 0_u32 || n > VHOST_USER_MAX_MEM_SLOTS || !vhost_user_fd_count_valid?(n)
      return Err("invalid mem table region count #{n}")
    end
    payload = Array[UInt8].new
    push_le_u32!(mut payload, n)
    push_le_u32!(mut payload, 0_u32) # padding
    mut fds = ScmRightsFdTable.empty
    i = 0_u64
    while i < regions.size
      r = regions[i]
      push_le_u64!(mut payload, r.guest_phys_addr)
      push_le_u64!(mut payload, r.memory_size)
      push_le_u64!(mut payload, r.userspace_addr)
      push_le_u64!(mut payload, r.mmap_offset)
      try fds.push_fd!(r.fd)
      i += 1_u64
    end
    need_reply = (@protocol_features & VHOST_USER_PROTOCOL_F_REPLY_ACK) != 0_u64
    req = try VhostUserFrame.new_request(VHOST_USER_SET_MEM_TABLE, payload, fds, need_reply)
    try transport.exchange!(req)
    @mem_regions = regions
    @state = VhostUserBlkState::MemTableSet
    Ok(Unit)
  end

  pub def configure_vring!(mut transport: VhostUserBlkServerStub, cfg: VhostUserVringConfig) -> Result[Unit, String]
    if !vhost_user_vring_valid?(cfg.index, cfg.num, @max_queues)
      return Err("invalid vring index=#{cfg.index} num=#{cfg.num} max_queues=#{@max_queues}")
    end

    # 1. SET_VRING_NUM
    num_p = Array[UInt8].new
    push_le_u32!(mut num_p, cfg.index)
    push_le_u32!(mut num_p, cfg.num)
    try transport.exchange!(try VhostUserFrame.new_request(VHOST_USER_SET_VRING_NUM, num_p, ScmRightsFdTable.empty))

    # 2. SET_VRING_ADDR (40 bytes)
    addr_p = Array[UInt8].new
    push_le_u32!(mut addr_p, cfg.addr.index)
    push_le_u32!(mut addr_p, cfg.addr.flags)
    push_le_u64!(mut addr_p, cfg.addr.desc_user_addr)
    push_le_u64!(mut addr_p, cfg.addr.used_user_addr)
    push_le_u64!(mut addr_p, cfg.addr.avail_user_addr)
    push_le_u64!(mut addr_p, cfg.addr.log_guest_addr)
    try transport.exchange!(try VhostUserFrame.new_request(VHOST_USER_SET_VRING_ADDR, addr_p, ScmRightsFdTable.empty))

    # 3. SET_VRING_BASE
    base_p = Array[UInt8].new
    push_le_u32!(mut base_p, cfg.index)
    push_le_u32!(mut base_p, cfg.base)
    try transport.exchange!(try VhostUserFrame.new_request(VHOST_USER_SET_VRING_BASE, base_p, ScmRightsFdTable.empty))

    # 4. SET_VRING_KICK
    kick_val = cfg.index.to_u64 | (if cfg.kick_fd < 0_i32 then VHOST_USER_VRING_NOFD_MASK else 0_u64 end)
    kick_fds = if cfg.kick_fd >= 0_i32 then ScmRightsFdTable.single(cfg.kick_fd) else ScmRightsFdTable.empty end
    try transport.exchange!(try VhostUserFrame.new_request(VHOST_USER_SET_VRING_KICK, u64_payload(kick_val), kick_fds))

    # 5. SET_VRING_CALL
    call_val = cfg.index.to_u64 | (if cfg.call_fd < 0_i32 then VHOST_USER_VRING_NOFD_MASK else 0_u64 end)
    call_fds = if cfg.call_fd >= 0_i32 then ScmRightsFdTable.single(cfg.call_fd) else ScmRightsFdTable.empty end
    try transport.exchange!(try VhostUserFrame.new_request(VHOST_USER_SET_VRING_CALL, u64_payload(call_val), call_fds))

    @vrings.push!(cfg)
    @state = VhostUserBlkState::VringsConfigured
    Ok(Unit)
  end

  pub def activate!(mut transport: VhostUserBlkServerStub) -> Result[Unit, String]
    return Err("no vrings configured") if @vrings.size == 0_u64
    i = 0_u64
    while i < @vrings.size
      en_p = Array[UInt8].new
      push_le_u32!(mut en_p, @vrings[i].index)
      push_le_u32!(mut en_p, 1_u32)
      try transport.exchange!(try VhostUserFrame.new_request(VHOST_USER_SET_VRING_ENABLE, en_p, ScmRightsFdTable.empty))
      @vrings[i].enabled = true
      i += 1_u64
    end
    @state = VhostUserBlkState::Active
    Ok(Unit)
  end

  pub def reset_owner!(mut transport: VhostUserBlkServerStub) -> Result[Unit, String]
    req = try VhostUserFrame.new_request(VHOST_USER_RESET_OWNER, Array[UInt8].new, ScmRightsFdTable.empty)
    try transport.exchange!(req)
    @vrings = Array[VhostUserVringConfig].new
    @mem_regions = Array[VhostUserMemRegion].new
    @state = VhostUserBlkState::Connected
    Ok(Unit)
  end
end

# Top-level generic handshake helper for any `VhostUserTransport` (including mocks & AF_UNIX transports).
pub def vhost_user_probe_features[T: VhostUserTransport](mut transport: T) -> Result[UInt64, String]
  f_req = try VhostUserFrame.new_request(VHOST_USER_GET_FEATURES, Array[UInt8].new, ScmRightsFdTable.empty)
  f_rep = try transport.exchange!(f_req)
  match f_rep
    when Some(rep) then rep.payload_u64
    when None      then Err("GET_FEATURES missing reply")
  end
end

# Generic `VhostUserBlkClient` handshake over any `VhostUserTransport`.
pub def vhost_user_client_connect![T: VhostUserTransport](mut client: VhostUserBlkClient, mut transport: T) -> Result[Unit, String]
  feats = try vhost_user_probe_features(mut transport)
  client.backend_features = feats
  if (feats & VHOST_USER_F_PROTOCOL_FEATURES) != 0_u64
    pf_req = try VhostUserFrame.new_request(VHOST_USER_GET_PROTOCOL_FEATURES, Array[UInt8].new, ScmRightsFdTable.empty)
    pf_rep = try transport.exchange!(pf_req)
    match pf_rep
      when Some(rep) then client.protocol_features = try rep.payload_u64
      when None      then return Err("GET_PROTOCOL_FEATURES missing reply")
    end
    set_pf = try VhostUserFrame.new_request(VHOST_USER_SET_PROTOCOL_FEATURES, u64_payload(client.protocol_features), ScmRightsFdTable.empty)
    try transport.exchange!(set_pf)
  end
  client.state = VhostUserBlkState::Connected
  Ok(Unit)
end

# ============================================================================
# 6. `LiveVhostUserSocket` — Real `AF_UNIX` `socketpair` / `sendmsg` / `recvmsg` (`SCM_RIGHTS`)
# ============================================================================

pub def live_create_memfd(name: StrView, initial_bytes: Array[UInt8]) -> Result[Int32, String]
  owned = name.to_string
  fd = -1_i32
  trusted(reason: "Create Linux memfd_create anonymous shared memory FD for SCM_RIGHTS test") do
    fd = vu_libc.c_memfd_create(owned.as_cstr, 1_u32) # MFD_CLOEXEC
  end
  if fd < 0_i32
    return Err("memfd_create failed (errno=#{sys.errno})")
  end
  if initial_bytes.size > 0_u64
    nw = -1
    trusted(reason: "Write initial bytes into memfd") do
      nw = vu_libc.c_pwrite(fd, initial_bytes.as_ptr, initial_bytes.size, 0)
    end
    if nw < 0
      trusted(reason: "Close memfd on write error") do
        _ = vu_libc.c_close(fd)
      end
      return Err("memfd pwrite failed (errno=#{sys.errno})")
    end
  end
  Ok(fd)
end

pub def live_pread_fd(fd: Int32, len: UInt64, offset: Int64 = 0) -> Result[Array[UInt8], String]
  mut buf = Array[UInt8].new
  buf.resize!(len)
  nr = -1
  trusted(reason: "Read bytes from received SCM_RIGHTS file descriptor") do
    nr = vu_libc.c_pread(fd, buf.as_mut_ptr, len, offset)
  end
  if nr < 0
    return Err("pread failed on fd=#{fd} (errno=#{sys.errno})")
  end
  buf.resize!(nr.to_u64)
  Ok(buf)
end

pub def live_close_fd(fd: Int32)
  return if fd < 0_i32
  trusted(reason: "Close POSIX file descriptor") do
    _ = vu_libc.c_close(fd)
  end
end

pub struct LiveVhostUserSocket
  fd: Int32
  closed: Bool
end

pub struct LiveVhostUserPair
  client: LiveVhostUserSocket
  server: LiveVhostUserSocket
end

impl LiveVhostUserSocket
  pub def create_pair -> Result[LiveVhostUserPair, String]
    mut sv = Array[UInt8].new
    sv.resize!(8_u64)
    rc = -1_i32
    trusted(reason: "Create AF_UNIX SOCK_STREAM socketpair for live vhost-user IPC") do
      rc = vu_libc.c_socketpair(VU_AF_UNIX, VU_SOCK_STREAM, 0_i32, sv.as_mut_ptr)
    end
    if rc < 0_i32
      return Err("socketpair(AF_UNIX) failed (errno=#{sys.errno})")
    end
    fd0 = read_le_u32(sv, 0_u64).to_i32
    fd1 = read_le_u32(sv, 4_u64).to_i32
    Ok(LiveVhostUserPair.new(
      client: LiveVhostUserSocket.new(fd: fd0, closed: false),
      server: LiveVhostUserSocket.new(fd: fd1, closed: false)
    ))
  end

  # Sends a vhost-user frame + any attached `SCM_RIGHTS` file descriptors via `sendmsg(2)`.
  pub def send_frame!(frame: VhostUserFrame) -> Result[UInt64, String]
    return Err("LiveVhostUserSocket is closed") if @closed
    wire = frame.encode_bytes

    # struct iovec (16 bytes): [0..8] iov_base, [8..16] iov_len
    mut iov = Array[UInt8].new
    iov.resize!(16_u64)
    kvm_abi.mem_write_u64(iov.as_mut_ptr, 0_u64, kvm_abi.ptr_to_u64(wire.as_ptr))
    kvm_abi.mem_write_u64(iov.as_mut_ptr, 8_u64, wire.size)

    # Optional SCM_RIGHTS control message buffer (aligned to 8 bytes)
    nfds = frame.fds.count
    mut cmsg = Array[UInt8].new
    ctrl_ptr = 0_u64
    ctrl_len = 0_u64
    if nfds > 0_u32
      data_len = nfds.to_u64 * 4_u64
      cmsg_len = 16_u64 + data_len
      cmsg_space = ((cmsg_len + 7_u64) / 8_u64) * 8_u64
      cmsg.resize!(cmsg_space)
      kvm_abi.mem_write_u64(cmsg.as_mut_ptr, 0_u64, cmsg_len)
      kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 8_u64, VU_SOL_SOCKET.to_u32)
      kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 12_u64, VU_SCM_RIGHTS.to_u32)
      i = 0_u32
      while i < nfds
        match frame.fds.get_fd(i)
          when Some(f)
            kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 16_u64 + i.to_u64 * 4_u64, f.to_u32)
          when None then nil
        end
        i += 1_u32
      end
      ctrl_ptr = kvm_abi.ptr_to_u64(cmsg.as_mut_ptr)
      ctrl_len = cmsg_space
    end

    # struct msghdr (56 bytes on x86-64 Linux)
    mut msg = Array[UInt8].new
    msg.resize!(56_u64)
    kvm_abi.mem_write_u64(msg.as_mut_ptr, 16_u64, kvm_abi.ptr_to_u64(iov.as_mut_ptr)) # msg_iov
    kvm_abi.mem_write_u64(msg.as_mut_ptr, 24_u64, 1_u64)                              # msg_iovlen
    kvm_abi.mem_write_u64(msg.as_mut_ptr, 32_u64, ctrl_ptr)                           # msg_control
    kvm_abi.mem_write_u64(msg.as_mut_ptr, 40_u64, ctrl_len)                           # msg_controllen

    sent = -1
    trusted(reason: "Send vhost-user frame and SCM_RIGHTS FDs via Linux sendmsg(2)") do
      sent = vu_libc.c_sendmsg(@fd, msg.as_mut_ptr, 0_i32)
    end
    if sent < 0
      return Err("sendmsg failed (errno=#{sys.errno})")
    end
    Ok(sent.to_u64)
  end

  # Receives a vhost-user frame + any ancillary `SCM_RIGHTS` file descriptors via `recvmsg(2)`.
  pub def recv_frame! -> Result[VhostUserFrame, String]
    return Err("LiveVhostUserSocket is closed") if @closed
    mut data = Array[UInt8].new
    data.resize!(4108_u64)

    mut iov = Array[UInt8].new
    iov.resize!(16_u64)
    kvm_abi.mem_write_u64(iov.as_mut_ptr, 0_u64, kvm_abi.ptr_to_u64(data.as_mut_ptr))
    kvm_abi.mem_write_u64(iov.as_mut_ptr, 8_u64, data.size)

    # Control buffer large enough for up to 8 SCM_RIGHTS FDs (16 + 32 = 48B; allocate 64B)
    mut cmsg = Array[UInt8].new
    cmsg.resize!(64_u64)

    mut msg = Array[UInt8].new
    msg.resize!(56_u64)
    kvm_abi.mem_write_u64(msg.as_mut_ptr, 16_u64, kvm_abi.ptr_to_u64(iov.as_mut_ptr))
    kvm_abi.mem_write_u64(msg.as_mut_ptr, 24_u64, 1_u64)
    kvm_abi.mem_write_u64(msg.as_mut_ptr, 32_u64, kvm_abi.ptr_to_u64(cmsg.as_mut_ptr))
    kvm_abi.mem_write_u64(msg.as_mut_ptr, 40_u64, cmsg.size)

    got = -1
    trusted(reason: "Receive vhost-user frame and SCM_RIGHTS FDs via Linux recvmsg(2)") do
      got = vu_libc.c_recvmsg(@fd, msg.as_mut_ptr, 0_i32)
    end
    if got <= 0
      return Err("recvmsg failed or EOF (got=#{got}, errno=#{sys.errno})")
    end
    data.resize!(got.to_u64)

    # Parse received SCM_RIGHTS ancillary FDs from cmsghdr
    mut fds = ScmRightsFdTable.empty
    recv_clen = kvm_abi.mem_read_u64(msg.as_mut_ptr, 40_u64)
    if recv_clen >= 16_u64
      cmsg_len = kvm_abi.mem_read_u64(cmsg.as_mut_ptr, 0_u64)
      cmsg_level = kvm_abi.mem_read_u32(cmsg.as_mut_ptr, 8_u64).to_i32
      cmsg_type = kvm_abi.mem_read_u32(cmsg.as_mut_ptr, 12_u64).to_i32
      if cmsg_level == VU_SOL_SOCKET && cmsg_type == VU_SCM_RIGHTS && cmsg_len > 16_u64 && cmsg_len <= recv_clen
        nfds = (cmsg_len - 16_u64) / 4_u64
        i = 0_u64
        while i < nfds && !fds.full?
          rfd = kvm_abi.mem_read_u32(cmsg.as_mut_ptr, 16_u64 + i * 4_u64).to_i32
          try fds.push_fd!(rfd)
          i += 1_u64
        end
      end
    end

    VhostUserFrame.decode_bytes(data, fds)
  end

  pub def close!
    return if @closed
    @closed = true
    live_close_fd(@fd)
  end
end

impl VhostUserTransport for LiveVhostUserSocket
  pub def exchange!(frame: VhostUserFrame) -> Result[Option[VhostUserFrame], String]
    try send_frame!(frame)
    if frame.header.need_reply? || frame.header.request == VHOST_USER_GET_FEATURES || frame.header.request == VHOST_USER_GET_PROTOCOL_FEATURES || frame.header.request == VHOST_USER_GET_QUEUE_NUM || frame.header.request == VHOST_USER_GET_CONFIG
      rep = try recv_frame!
      Ok(Some(rep))
    else
      Ok(None)
    end
  end
end
