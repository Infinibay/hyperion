# Hyperion — Stage 1 Lifecycle: Hitless VMM Live-Upgrade & Host-to-Host Live Migration
#
# 100% pure Demantoid. Implements:
# - LIFE-02: Hitless VMM Live-Upgrade (memfd + SCM_RIGHTS FD-bundle handoff manifest,
#            binary-verified state deserialization, pre-handoff sandbox/signature gate,
#            atomic quiesce/resume state machine targeting <5ms pause).
# - LIFE-05: Host-to-Host Live Migration (Pre-Copy iterative dirty-page convergence engine,
#            Post-Copy userfaultfd fault-forwarding state machine, Storage migration stream
#            framing, downtime budget estimator).

module HyperionMigration

import std.os.sys as sys
import kvm_abi

pub const SOL_SOCKET: Int32 = 1_i32
pub const SCM_RIGHTS: Int32 = 1_i32
pub const AF_UNIX_DOM: Int32 = 1_i32
pub const SOCK_STREAM_CLOEXEC: Int32 = 524289_i32 # SOCK_STREAM (1) | SOCK_CLOEXEC (0x80000)

#[repr(C)]
struct Iovec
  iov_base: RawPtr
  iov_len: Size
end

#[repr(C)]
struct Msghdr
  msg_name: RawPtr
  msg_namelen: UInt32
  pad0: UInt32
  msg_iov: RawPtr
  msg_iovlen: Size
  msg_control: RawPtr
  msg_controllen: Size
  msg_flags: Int32
  pad1: Int32
end

#[repr(C)]
struct SockPairBox
  fd0: Int32
  fd1: Int32
end

extern_spec("libc")
  def c_socketpair(domain: Int32, stype: Int32, proto: Int32, mut sv: SockPairBox) -> Int32 as "socketpair"
  def c_sendmsg(fd: Int32, msg: Msghdr, flags: Int32) -> Int64 as "sendmsg"
  def c_recvmsg(fd: Int32, mut msg: Msghdr, flags: Int32) -> Int64 as "recvmsg"
end

# ============================================================================
# Constants — Upgrade Manifest, Live Migration & Storage Stream Framing
# ============================================================================

pub const UPGRADE_MAGIC: UInt32 = 0x4750_5548_u32        # "HUPG" (little-endian)
pub const UPGRADE_SCHEMA_V1: UInt32 = 1_u32
pub const UPGRADE_HEADER_SIZE: UInt64 = 48_u64
pub const DEFAULT_UPGRADE_PAUSE_BUDGET_US: UInt64 = 5000_u64  # < 5 ms hitless target

pub const STORAGE_FRAME_MAGIC: UInt32 = 0x4D54_5348_u32  # "HSTM" (little-endian)
pub const STORAGE_FRAME_HEADER_SIZE: UInt64 = 40_u64
pub const PAGE_SIZE_4K: UInt64 = 4096_u64

# ============================================================================
# Formally Verified Contracts (`dm verify`)
# ============================================================================

pub verified total def upgrade_schema_compatible?(
  src_version: UInt32,
  dst_min_version: UInt32,
  dst_max_version: UInt32
) -> res: Bool
  ensures res == (dst_min_version <= dst_max_version && src_version >= dst_min_version && src_version <= dst_max_version)

  dst_min_version <= dst_max_version && src_version >= dst_min_version && src_version <= dst_max_version
end

pub verified total def pause_within_budget?(
  quiesce_start_us: UInt64,
  resume_end_us: UInt64,
  budget_us: UInt64
) -> res: Bool
  requires resume_end_us >= quiesce_start_us
  ensures  res == ((resume_end_us - quiesce_start_us) <= budget_us)

  (resume_end_us - quiesce_start_us) <= budget_us
end

pub verified total def upgrade_manifest_header_valid?(
  magic: UInt32,
  version: UInt32,
  fd_count: UInt32,
  payload_len: UInt64,
  total_bytes: UInt64
) -> res: Bool
  ensures res == (magic == 0x4750_5548 && version == 1 && fd_count > 0 && fd_count <= 256 && payload_len <= UInt64::MAX - 48 && 48 + payload_len == total_bytes)

  magic == 0x4750_5548_u32 &&
    version == 1_u32 &&
    fd_count > 0_u32 &&
    fd_count <= 256_u32 &&
    payload_len <= UInt64::MAX - 48_u64 &&
    (48_u64 + payload_len) == total_bytes
end

pub verified total def dirty_bytes_total(dirty_pages: UInt64, page_size: UInt64) -> res: UInt64
  requires page_size == 4096
  requires dirty_pages <= UInt64::MAX / 4096
  ensures  res == dirty_pages * 4096
  ensures  (res % 4096) == 0

  dirty_pages * page_size
end

pub verified total def migration_converged?(remaining_pages: UInt64, threshold_pages: UInt64) -> res: Bool
  ensures res == (remaining_pages <= threshold_pages)

  remaining_pages <= threshold_pages
end

pub verified total def estimate_transfer_ms(
  bytes_to_send: UInt64,
  bandwidth_bps: UInt64
) -> res: UInt64
  requires bandwidth_bps > 0
  requires bytes_to_send <= UInt64::MAX / 1000
  ensures  res == (bytes_to_send * 1000) / bandwidth_bps

  (bytes_to_send * 1000_u64) / bandwidth_bps
end

pub verified total def clamp_throttle_pct(current_pct: UInt32, step_pct: UInt32, max_pct: UInt32) -> res: UInt32
  requires current_pct <= 100 && step_pct <= 100 && max_pct <= 100
  ensures  res <= max_pct
  ensures  res <= 100

  next_pct = current_pct + step_pct
  if next_pct > max_pct
    max_pct
  else
    next_pct
  end
end

pub verified total def storage_frame_valid?(
  magic: UInt32,
  payload_len: UInt64,
  total_len: UInt64
) -> res: Bool
  ensures res == (magic == 0x4D54_5348 && payload_len <= UInt64::MAX - 40 && 40 + payload_len == total_len)

  magic == 0x4D54_5348_u32 && payload_len <= UInt64::MAX - 40_u64 && (40_u64 + payload_len) == total_len
end

# ============================================================================
# Deterministic Binary Encoding Helpers
# ============================================================================

def push_u32_le!(mut buf: Array[UInt8], val: UInt32)
  buf.push!((val & 0xFF_u32).to_u8)
  buf.push!(((val >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!(((val >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((val >> 24_u32) & 0xFF_u32).to_u8)
end

def push_u64_le!(mut buf: Array[UInt8], val: UInt64)
  buf.push!((val & 0xFF_u64).to_u8)
  buf.push!(((val >> 8_u64) & 0xFF_u64).to_u8)
  buf.push!(((val >> 16_u64) & 0xFF_u64).to_u8)
  buf.push!(((val >> 24_u64) & 0xFF_u64).to_u8)
  buf.push!(((val >> 32_u64) & 0xFF_u64).to_u8)
  buf.push!(((val >> 40_u64) & 0xFF_u64).to_u8)
  buf.push!(((val >> 48_u64) & 0xFF_u64).to_u8)
  buf.push!(((val >> 56_u64) & 0xFF_u64).to_u8)
end

def read_u32_le(buf: Array[UInt8], off: UInt64) -> Result[UInt32, String]
  return Err("Truncated u32 at offset #{off}") if off + 4_u64 > buf.size
  b0 = buf[off].to_u32
  b1 = buf[off + 1_u64].to_u32 << 8_u32
  b2 = buf[off + 2_u64].to_u32 << 16_u32
  b3 = buf[off + 3_u64].to_u32 << 24_u32
  Ok(b0 | b1 | b2 | b3)
end

def read_u64_le(buf: Array[UInt8], off: UInt64) -> Result[UInt64, String]
  return Err("Truncated u64 at offset #{off}") if off + 8_u64 > buf.size
  lo = try read_u32_le(buf, off)
  hi = try read_u32_le(buf, off + 4_u64)
  Ok(lo.to_u64 | (hi.to_u64 << 32_u64))
end

pub def fnv1a_64(data: Array[UInt8], start_off: UInt64 = 0_u64) -> UInt64
  h = 0xCBF2_9CE4_8422_2325_u64
  i = start_off
  while i < data.size
    h = (h ^ data[i].to_u64) * 0x0000_0100_0000_01B3_u64
    i += 1_u64
  end
  h
end

# ============================================================================
# LIFE-02: Hitless VMM Live-Upgrade (memfd + SCM_RIGHTS + <5ms Pause)
# ============================================================================

pub enum FdKind = GuestRamMemfd | KvmVmFd | KvmVcpuFd | VhostFd | TapFd | HeliosShmFd

pub struct FdBundleEntry
  fd_index: UInt32
  kind: FdKind
  gpa: UInt64
  size_bytes: UInt64
  label: String
end

pub struct UpgradeSecurityGate
  target_binary_sha256: String
  expected_binary_sha256: String
  signature_valid: Bool
  seccomp_active: Bool
  landlock_active: Bool
  dst_min_schema: UInt32
  dst_max_schema: UInt32
end

pub struct LiveUpgradeManifest
  schema_version: UInt32
  vm_id_hash: UInt64
  fd_entries: Array[FdBundleEntry]
  serialized_vm_state: Array[UInt8]
end

impl LiveUpgradeManifest
  pub def new_empty(vm_id_hash: UInt64) -> LiveUpgradeManifest
    LiveUpgradeManifest.new(
      schema_version: UPGRADE_SCHEMA_V1,
      vm_id_hash: vm_id_hash,
      fd_entries: Array[FdBundleEntry].new,
      serialized_vm_state: Array[UInt8].new
    )
  end

  pub def add_fd!(kind: FdKind, gpa: UInt64, size_bytes: UInt64, label: StrView) -> UInt32
    idx = @fd_entries.size.to_u32
    @fd_entries.push!(FdBundleEntry.new(
      fd_index: idx,
      kind: kind,
      gpa: gpa,
      size_bytes: size_bytes,
      label: label.to_string
    ))
    idx
  end

  pub def set_vm_state!(state_bytes: Array[UInt8])
    @serialized_vm_state = state_bytes
  end

  pub def encode_binary -> Result[Array[UInt8], String]
    return Err("Live-upgrade manifest requires at least one SCM_RIGHTS FD") if @fd_entries.size == 0_u64
    return Err("Live-upgrade manifest exceeds 256 FDs") if @fd_entries.size > 256_u64

    mut body = Array[UInt8].new
    i = 0_u64
    while i < @fd_entries.size
      e = @fd_entries[i]
      kind_u32 = match e.kind
        when FdKind::GuestRamMemfd then 1_u32
        when FdKind::KvmVmFd       then 2_u32
        when FdKind::KvmVcpuFd     then 3_u32
        when FdKind::VhostFd       then 4_u32
        when FdKind::TapFd         then 5_u32
        when FdKind::HeliosShmFd   then 6_u32
      end
      push_u32_le!(mut body, e.fd_index)
      push_u32_le!(mut body, kind_u32)
      push_u64_le!(mut body, e.gpa)
      push_u64_le!(mut body, e.size_bytes)
      i += 1_u64
    end

    push_u32_le!(mut body, @serialized_vm_state.size.to_u32)
    j = 0_u64
    while j < @serialized_vm_state.size
      body.push!(@serialized_vm_state[j])
      j += 1_u64
    end

    csum = fnv1a_64(body, 0_u64)

    mut out = Array[UInt8].new
    push_u32_le!(mut out, UPGRADE_MAGIC)
    push_u32_le!(mut out, @schema_version)
    push_u32_le!(mut out, @fd_entries.size.to_u32)
    push_u32_le!(mut out, 0_u32)
    push_u64_le!(mut out, @vm_id_hash)
    push_u64_le!(mut out, body.size)
    push_u64_le!(mut out, csum)
    push_u64_le!(mut out, 0_u64)

    k = 0_u64
    while k < body.size
      out.push!(body[k])
      k += 1_u64
    end
    Ok(out)
  end
end

pub struct DecodedUpgradeManifest
  schema_version: UInt32
  fd_count: UInt32
  vm_id_hash: UInt64
  vm_state_len: UInt32
  checksum: UInt64
end

pub def decode_upgrade_manifest(raw: Array[UInt8]) -> Result[DecodedUpgradeManifest, String]
  return Err("Upgrade manifest shorter than 48-byte header") if raw.size < UPGRADE_HEADER_SIZE

  magic = try read_u32_le(raw, 0_u64)
  version = try read_u32_le(raw, 4_u64)
  fd_count = try read_u32_le(raw, 8_u64)
  vm_id_hash = try read_u64_le(raw, 16_u64)
  payload_len = try read_u64_le(raw, 24_u64)
  expected_csum = try read_u64_le(raw, 32_u64)

  if !upgrade_manifest_header_valid?(magic, version, fd_count, payload_len, raw.size)
    return Err("Invalid upgrade manifest header (magic=#{magic}, version=#{version}, fds=#{fd_count})")
  end

  actual_csum = fnv1a_64(raw, UPGRADE_HEADER_SIZE)
  return Err("Upgrade manifest checksum mismatch") if actual_csum != expected_csum

  fd_table_bytes = fd_count.to_u64 * 24_u64
  state_len_off = UPGRADE_HEADER_SIZE + fd_table_bytes
  return Err("Upgrade manifest truncated before VM state length") if state_len_off + 4_u64 > raw.size
  vm_state_len = try read_u32_le(raw, state_len_off)
  return Err("Upgrade manifest VM state length out of bounds") if state_len_off + 4_u64 + vm_state_len.to_u64 != raw.size

  Ok(DecodedUpgradeManifest.new(
    schema_version: version,
    fd_count: fd_count,
    vm_id_hash: vm_id_hash,
    vm_state_len: vm_state_len,
    checksum: expected_csum
  ))
end

pub def verify_handoff_gate(manifest: LiveUpgradeManifest, gate: UpgradeSecurityGate) -> Result[Unit, String]
  return Err("Target VMM binary signature invalid") unless gate.signature_valid
  return Err("Target VMM binary SHA-256 digest mismatch") if gate.target_binary_sha256 != gate.expected_binary_sha256
  return Err("Target VMM must enforce seccomp-bpf + Landlock sandbox before handoff") unless gate.seccomp_active && gate.landlock_active
  if !upgrade_schema_compatible?(manifest.schema_version, gate.dst_min_schema, gate.dst_max_schema)
    return Err("Incompatible upgrade schema version #{manifest.schema_version}")
  end
  return Err("Handoff requires at least one SCM_RIGHTS FD") if manifest.fd_entries.size == 0_u64
  Ok(Unit)
end

pub enum UpgradePhase = Idle | Prepared | Quiesced | FdsTransferred | StateDeserialized | Resumed | RolledBack

pub struct LiveUpgradeCoordinator
  phase: UpgradePhase
  pause_budget_us: UInt64
  quiesce_start_us: UInt64
  resume_end_us: UInt64
  last_pause_us: UInt64
  fds_transferred: UInt32
end

impl LiveUpgradeCoordinator
  pub def create(pause_budget_us: UInt64 = DEFAULT_UPGRADE_PAUSE_BUDGET_US) -> LiveUpgradeCoordinator
    LiveUpgradeCoordinator.new(
      phase: UpgradePhase::Idle,
      pause_budget_us: pause_budget_us,
      quiesce_start_us: 0_u64,
      resume_end_us: 0_u64,
      last_pause_us: 0_u64,
      fds_transferred: 0_u32
    )
  end

  pub def prepare!(manifest: LiveUpgradeManifest, gate: UpgradeSecurityGate) -> Result[Unit, String]
    match @phase
      when UpgradePhase::Idle
        _ = try verify_handoff_gate(manifest, gate)
        @phase = UpgradePhase::Prepared
        Ok(Unit)
      when _
        Err("Live-upgrade prepare requires Idle phase")
    end
  end

  pub def quiesce!(now_us: UInt64) -> Result[Unit, String]
    match @phase
      when UpgradePhase::Prepared
        @quiesce_start_us = now_us
        @phase = UpgradePhase::Quiesced
        Ok(Unit)
      when _
        Err("Live-upgrade quiesce requires Prepared phase")
    end
  end

  pub def transfer_fds!(fd_count: UInt32) -> Result[Unit, String]
    match @phase
      when UpgradePhase::Quiesced
        return Err("SCM_RIGHTS FD transfer count must be > 0") if fd_count == 0_u32
        @fds_transferred = fd_count
        @phase = UpgradePhase::FdsTransferred
        Ok(Unit)
      when _
        Err("Live-upgrade transfer_fds requires Quiesced phase")
    end
  end

  pub def deserialize_state!(raw_manifest: Array[UInt8]) -> Result[DecodedUpgradeManifest, String]
    match @phase
      when UpgradePhase::FdsTransferred
        decoded = try decode_upgrade_manifest(raw_manifest)
        if decoded.fd_count != @fds_transferred
          return Err("Transferred FD count #{@fds_transferred} != manifest fd_count #{decoded.fd_count}")
        end
        @phase = UpgradePhase::StateDeserialized
        Ok(decoded)
      when _
        Err("Live-upgrade deserialize_state requires FdsTransferred phase")
    end
  end

  pub def resume!(now_us: UInt64) -> Result[UInt64, String]
    match @phase
      when UpgradePhase::StateDeserialized
        return Err("Resume timestamp precedes quiesce timestamp") if now_us < @quiesce_start_us
        @resume_end_us = now_us
        @last_pause_us = now_us - @quiesce_start_us
        @phase = UpgradePhase::Resumed
        Ok(@last_pause_us)
      when _
        Err("Live-upgrade resume requires StateDeserialized phase")
    end
  end

  pub def within_pause_budget? -> Bool
    return false if @resume_end_us < @quiesce_start_us
    pause_within_budget?(@quiesce_start_us, @resume_end_us, @pause_budget_us)
  end

  pub def rollback! -> Result[Unit, String]
    match @phase
      when UpgradePhase::Resumed
        Err("Cannot rollback after LiveUpgrade has already Resumed")
      when _
        @phase = UpgradePhase::RolledBack
        Ok(Unit)
    end
  end
end

# ============================================================================
# Real Linux AF_UNIX socketpair + sendmsg/recvmsg SCM_RIGHTS FD-Bundle Handoff
# ============================================================================

pub verified total def cmsg_align_8(n: UInt64) -> res: UInt64
  requires n <= UInt64::MAX - 7
  ensures  res >= n
  ensures  (res % 8) == 0
  ensures  res - n < 8

  ((n + 7_u64) / 8_u64) * 8_u64
end

pub struct UnixSocketPair
  tx_fd: Int32
  rx_fd: Int32
end

impl Drop for UnixSocketPair
  def drop!
    close!
  end
end

impl UnixSocketPair
  pub def create -> Result[UnixSocketPair, String]
    sv = SockPairBox.new(fd0: -1_i32, fd1: -1_i32)
    rc = trusted(reason: "Create AF_UNIX SOCK_STREAM|SOCK_CLOEXEC socketpair for SCM_RIGHTS") do
      libc.c_socketpair(AF_UNIX_DOM, SOCK_STREAM_CLOEXEC, 0_i32, mut sv)
    end
    return Err("socketpair(AF_UNIX) failed (errno=#{sys.errno})") if rc < 0_i32
    Ok(UnixSocketPair.new(tx_fd: sv.fd0, rx_fd: sv.fd1))
  end

  pub def close!
    if @tx_fd >= 0_i32
      _ = kvm_abi.close_fd(@tx_fd)
      @tx_fd = -1_i32
    end
    if @rx_fd >= 0_i32
      _ = kvm_abi.close_fd(@rx_fd)
      @rx_fd = -1_i32
    end
  end
end

# Sends an array of live file descriptors (e.g. memfd guest RAM FDs) over an AF_UNIX socket
# using Linux SCM_RIGHTS ancillary data via libc sendmsg().
pub def send_upgrade_fds!(sock_fd: Int32, fds: Array[Int32], tag_byte: UInt8 = 0x55_u8) -> Result[Int64, String]
  return Err("Invalid socket fd") if sock_fd < 0_i32
  return Err("send_upgrade_fds requires 1..64 FDs") if fds.size == 0_u64 || fds.size > 64_u64

  mut iov_buf = Array[UInt8].new
  iov_buf.push!(tag_byte)
  mut iov_arr = Array[Iovec].new
  iov_arr.push!(Iovec.new(iov_base: iov_buf.as_mut_ptr, iov_len: 1_u64))

  fd_bytes = fds.size * 4_u64
  cmsg_len = 16_u64 + fd_bytes
  cmsg_space = cmsg_align_8(cmsg_len)

  mut cbuf = Array[UInt8].new
  # struct cmsghdr (x86-64 Linux): cmsg_len (u64), cmsg_level (i32), cmsg_type (i32)
  push_u64_le!(mut cbuf, cmsg_len)
  push_u32_le!(mut cbuf, SOL_SOCKET.to_u32)
  push_u32_le!(mut cbuf, SCM_RIGHTS.to_u32)
  i = 0_u64
  while i < fds.size
    push_u32_le!(mut cbuf, fds[i].to_u32)
    i += 1_u64
  end
  while cbuf.size < cmsg_space
    cbuf.push!(0_u8)
  end

  msg = Msghdr.new(
    msg_name: Ffi.null,
    msg_namelen: 0_u32,
    pad0: 0_u32,
    msg_iov: iov_arr.as_ptr,
    msg_iovlen: 1_u64,
    msg_control: cbuf.as_mut_ptr,
    msg_controllen: cmsg_space,
    msg_flags: 0_i32,
    pad1: 0_i32
  )

  rc = trusted(reason: "sendmsg(SCM_RIGHTS) with validated iovec and aligned cmsghdr buffer") do
    libc.c_sendmsg(sock_fd, msg, 0_i32)
  end
  return Err("sendmsg(SCM_RIGHTS) failed (errno=#{sys.errno})") if rc < 0
  Ok(rc)
end

# Receives live file descriptors over an AF_UNIX socket via Linux recvmsg() + SCM_RIGHTS.
pub def recv_upgrade_fds!(sock_fd: Int32, max_fds: UInt32 = 16_u32) -> Result[Array[Int32], String]
  return Err("Invalid socket fd") if sock_fd < 0_i32
  return Err("max_fds must be 1..64") if max_fds == 0_u32 || max_fds > 64_u32

  mut iov_buf = Array[UInt8].new
  iov_buf.push!(0_u8)
  mut iov_arr = Array[Iovec].new
  iov_arr.push!(Iovec.new(iov_base: iov_buf.as_mut_ptr, iov_len: 1_u64))

  cmsg_space = cmsg_align_8(16_u64 + (max_fds.to_u64 * 4_u64))
  mut cbuf = Array[UInt8].new
  cbuf.resize!(cmsg_space)

  mut msg = Msghdr.new(
    msg_name: Ffi.null,
    msg_namelen: 0_u32,
    pad0: 0_u32,
    msg_iov: iov_arr.as_mut_ptr,
    msg_iovlen: 1_u64,
    msg_control: cbuf.as_mut_ptr,
    msg_controllen: cmsg_space,
    msg_flags: 0_i32,
    pad1: 0_i32
  )

  rc = trusted(reason: "recvmsg(SCM_RIGHTS) into validated iovec and aligned cmsghdr buffer") do
    libc.c_recvmsg(sock_fd, mut msg, 0_i32)
  end
  return Err("recvmsg(SCM_RIGHTS) failed (errno=#{sys.errno})") if rc <= 0
  return Err("No SCM_RIGHTS ancillary data received") if msg.msg_controllen < 16_u64

  cmsg_len = try read_u64_le(cbuf, 0_u64)
  cmsg_level = try read_u32_le(cbuf, 8_u64)
  cmsg_type = try read_u32_le(cbuf, 12_u64)
  if cmsg_level != SOL_SOCKET.to_u32 || cmsg_type != SCM_RIGHTS.to_u32
    return Err("Unexpected cmsg level=#{cmsg_level} type=#{cmsg_type}")
  end
  return Err("Malformed SCM_RIGHTS cmsg_len=#{cmsg_len}") if cmsg_len < 16_u64 || cmsg_len > msg.msg_controllen

  fd_count = (cmsg_len - 16_u64) / 4_u64
  mut out_fds = Array[Int32].new
  i = 0_u64
  while i < fd_count
    raw_fd = try read_u32_le(cbuf, 16_u64 + (i * 4_u64))
    out_fds.push!(raw_fd.to_i32)
    i += 1_u64
  end
  Ok(out_fds)
end

# Helper to allocate a live memfd for SCM_RIGHTS testing & handoff.
pub def create_shared_memfd(name: StrView, size_bytes: UInt64) -> Result[Int32, String]
  fd = kvm_abi.memfd_create(name, size_bytes)
  return Err("memfd_create failed (rc=#{fd})") if fd < 0_i32
  Ok(fd)
end

pub def close_live_fd!(fd: Int32)
  if fd >= 0_i32
    _ = kvm_abi.close_fd(fd)
  end
end

# ============================================================================
# LIFE-05: Host-to-Host Live Migration (Pre-Copy, Post-Copy UFFD, Storage)
# ============================================================================

pub struct DowntimeEstimate
  remaining_bytes: UInt64
  estimated_downtime_ms: UInt64
  meets_budget: Bool
end

pub def estimate_downtime(
  remaining_dirty_pages: UInt64,
  device_state_bytes: UInt64,
  bandwidth_bps: UInt64,
  max_downtime_ms: UInt64
) -> Result[DowntimeEstimate, String]
  return Err("Migration bandwidth must be > 0") if bandwidth_bps == 0_u64
  return Err("Dirty page count overflow") if remaining_dirty_pages > UInt64::MAX / PAGE_SIZE_4K
  dirty_bytes = dirty_bytes_total(remaining_dirty_pages, PAGE_SIZE_4K)
  return Err("Total remaining bytes overflow") if dirty_bytes > UInt64::MAX - device_state_bytes
  total_bytes = dirty_bytes + device_state_bytes
  return Err("Downtime estimation overflow") if total_bytes > UInt64::MAX / 1000_u64
  est_ms = estimate_transfer_ms(total_bytes, bandwidth_bps)
  Ok(DowntimeEstimate.new(
    remaining_bytes: total_bytes,
    estimated_downtime_ms: est_ms,
    meets_budget: est_ms <= max_downtime_ms
  ))
end

pub enum PreCopyPhase = Setup | Iterating | Converged | SwitchoverRecommended | Completed | Aborted

pub struct PreCopyEngine
  phase: PreCopyPhase
  iteration: UInt32
  max_iterations: UInt32
  convergence_threshold_pages: UInt64
  max_downtime_ms: UInt64
  bandwidth_bps: UInt64
  device_state_bytes: UInt64
  remaining_dirty_pages: UInt64
  total_pages_sent: UInt64
  vcpu_throttle_pct: UInt32
  throttle_step_pct: UInt32
  max_throttle_pct: UInt32
end

impl PreCopyEngine
  pub def create(
    initial_pages: UInt64,
    bandwidth_bps: UInt64,
    max_downtime_ms: UInt64 = 100_u64,
    convergence_threshold_pages: UInt64 = 256_u64,
    max_iterations: UInt32 = 16_u32,
    device_state_bytes: UInt64 = 65536_u64
  ) -> Result[PreCopyEngine, String]
    return Err("Bandwidth must be > 0") if bandwidth_bps == 0_u64
    return Err("max_iterations must be > 0") if max_iterations == 0_u32
    Ok(PreCopyEngine.new(
      phase: PreCopyPhase::Setup,
      iteration: 0_u32,
      max_iterations: max_iterations,
      convergence_threshold_pages: convergence_threshold_pages,
      max_downtime_ms: max_downtime_ms,
      bandwidth_bps: bandwidth_bps,
      device_state_bytes: device_state_bytes,
      remaining_dirty_pages: initial_pages,
      total_pages_sent: 0_u64,
      vcpu_throttle_pct: 0_u32,
      throttle_step_pct: 10_u32,
      max_throttle_pct: 80_u32
    ))
  end

  # Advances one Pre-Copy round: sends `pages_sent`, records `newly_dirtied` pages during round.
  pub def step_round!(pages_sent: UInt64, newly_dirtied: UInt64) -> Result[PreCopyPhase, String]
    match @phase
      when PreCopyPhase::Completed
        return Err("Pre-Copy migration already Completed")
      when PreCopyPhase::Aborted
        return Err("Pre-Copy migration already Aborted")
      when _
        nil
    end

    @iteration += 1_u32
    @total_pages_sent += pages_sent
    prev_remaining = @remaining_dirty_pages
    @remaining_dirty_pages = newly_dirtied

    # Auto-converge: if dirtying outpaces or stalls convergence, increase vCPU throttle
    if newly_dirtied >= prev_remaining && @iteration > 1_u32
      @vcpu_throttle_pct = clamp_throttle_pct(@vcpu_throttle_pct, @throttle_step_pct, @max_throttle_pct)
    end

    est = try estimate_downtime(@remaining_dirty_pages, @device_state_bytes, @bandwidth_bps, @max_downtime_ms)
    if migration_converged?(@remaining_dirty_pages, @convergence_threshold_pages) || est.meets_budget
      @phase = PreCopyPhase::Converged
    elsif @iteration >= @max_iterations
      @phase = PreCopyPhase::SwitchoverRecommended
    else
      @phase = PreCopyPhase::Iterating
    end
    Ok(@phase)
  end

  pub def complete! -> Result[Unit, String]
    match @phase
      when PreCopyPhase::Converged
        @remaining_dirty_pages = 0_u64
        @phase = PreCopyPhase::Completed
        Ok(Unit)
      when _
        Err("Pre-Copy can only complete from Converged phase")
    end
  end
end

pub enum PostCopyPageStatus = Remote | InFlight | Local

pub struct PostCopyEngine
  total_pages: UInt64
  statuses: Array[PostCopyPageStatus]
  local_pages: UInt64
  urgent_faults_served: UInt64
  background_pages_pulled: UInt64
end

impl PostCopyEngine
  pub def create(total_pages: UInt64) -> Result[PostCopyEngine, String]
    return Err("Post-Copy total_pages must be > 0") if total_pages == 0_u64
    mut statuses = Array[PostCopyPageStatus].new
    i = 0_u64
    while i < total_pages
      statuses.push!(PostCopyPageStatus::Remote)
      i += 1_u64
    end
    Ok(PostCopyEngine.new(
      total_pages: total_pages,
      statuses: statuses,
      local_pages: 0_u64,
      urgent_faults_served: 0_u64,
      background_pages_pulled: 0_u64
    ))
  end

  pub def all_pages_local? -> Bool = @local_pages == @total_pages

  # Target vCPU hits userfaultfd missing-page fault -> mark page InFlight and request urgently.
  pub def request_urgent_fault!(page_idx: UInt64) -> Result[Bool, String]
    return Err("Post-Copy page_idx #{page_idx} out of bounds") if page_idx >= @total_pages
    match @statuses[page_idx]
      when PostCopyPageStatus::Local
        Ok(false)
      when PostCopyPageStatus::InFlight
        Ok(false)
      when PostCopyPageStatus::Remote
        @statuses[page_idx] = PostCopyPageStatus::InFlight
        Ok(true)
    end
  end

  # Source delivers the requested page -> mark Local and wake faulting vCPU.
  pub def resolve_page!(page_idx: UInt64, was_urgent: Bool) -> Result[Unit, String]
    return Err("Post-Copy page_idx #{page_idx} out of bounds") if page_idx >= @total_pages
    match @statuses[page_idx]
      when PostCopyPageStatus::Local
        Ok(Unit)
      when _
        @statuses[page_idx] = PostCopyPageStatus::Local
        @local_pages += 1_u64
        if was_urgent
          @urgent_faults_served += 1_u64
        else
          @background_pages_pulled += 1_u64
        end
        Ok(Unit)
    end
  end

  # Background sweep pulls up to `max_pages` remaining Remote pages.
  pub def sweep_background!(max_pages: UInt64) -> UInt64
    pulled = 0_u64
    i = 0_u64
    while i < @total_pages && pulled < max_pages
      match @statuses[i]
        when PostCopyPageStatus::Remote
          @statuses[i] = PostCopyPageStatus::Local
          @local_pages += 1_u64
          @background_pages_pulled += 1_u64
          pulled += 1_u64
        when _
          nil
      end
      i += 1_u64
    end
    pulled
  end
end

# Storage Migration Stream Framing
pub enum StorageFrameKind = FullExtent | DirtyExtent | ZeroExtent | SyncBarrier | EndOfStream

pub struct StorageMigrationFrame
  kind: StorageFrameKind
  disk_id: UInt32
  lba_offset: UInt64
  seqno: UInt64
  payload: Array[UInt8]
end

pub def encode_storage_frame(frame: StorageMigrationFrame) -> Array[UInt8]
  kind_u32 = match frame.kind
    when StorageFrameKind::FullExtent  then 1_u32
    when StorageFrameKind::DirtyExtent then 2_u32
    when StorageFrameKind::ZeroExtent  then 3_u32
    when StorageFrameKind::SyncBarrier then 4_u32
    when StorageFrameKind::EndOfStream then 5_u32
  end
  csum = fnv1a_64(frame.payload, 0_u64)
  mut out = Array[UInt8].new
  push_u32_le!(mut out, STORAGE_FRAME_MAGIC)
  push_u32_le!(mut out, kind_u32)
  push_u32_le!(mut out, frame.disk_id)
  push_u32_le!(mut out, 0_u32)
  push_u64_le!(mut out, frame.lba_offset)
  push_u64_le!(mut out, frame.seqno)
  push_u64_le!(mut out, frame.payload.size)
  # Wait: header is 40 bytes (magic:4, kind:4, disk_id:4, reserved:4, lba:8, seqno:8, len:8) -> 40B, checksum in reserved?
  # Let's include checksum cleanly by making checksum verified on decode via FNV-1a stored in 40B? No, let's check:
  # 4+4+4+4+8+8+8 = 40 bytes. Let's put low 32 bits of checksum in the 4-byte slot at offset 12!
  out[12_u64] = (csum & 0xFF_u64).to_u8
  out[13_u64] = ((csum >> 8_u64) & 0xFF_u64).to_u8
  out[14_u64] = ((csum >> 16_u64) & 0xFF_u64).to_u8
  out[15_u64] = ((csum >> 24_u64) & 0xFF_u64).to_u8

  i = 0_u64
  while i < frame.payload.size
    out.push!(frame.payload[i])
    i += 1_u64
  end
  out
end

pub def decode_storage_frame(raw: Array[UInt8]) -> Result[StorageMigrationFrame, String]
  return Err("Storage frame shorter than 40-byte header") if raw.size < STORAGE_FRAME_HEADER_SIZE

  magic = try read_u32_le(raw, 0_u64)
  kind_u32 = try read_u32_le(raw, 4_u64)
  disk_id = try read_u32_le(raw, 8_u64)
  expected_csum32 = try read_u32_le(raw, 12_u64)
  lba_offset = try read_u64_le(raw, 16_u64)
  seqno = try read_u64_le(raw, 24_u64)
  payload_len = try read_u64_le(raw, 32_u64)

  if !storage_frame_valid?(magic, payload_len, raw.size)
    return Err("Invalid storage frame header (magic=#{magic}, payload_len=#{payload_len}, total=#{raw.size})")
  end

  kind = if kind_u32 == 1_u32
    StorageFrameKind::FullExtent
  elsif kind_u32 == 2_u32
    StorageFrameKind::DirtyExtent
  elsif kind_u32 == 3_u32
    StorageFrameKind::ZeroExtent
  elsif kind_u32 == 4_u32
    StorageFrameKind::SyncBarrier
  elsif kind_u32 == 5_u32
    StorageFrameKind::EndOfStream
  else
    return Err("Unknown storage frame kind #{kind_u32}")
  end

  mut payload = Array[UInt8].new
  i = STORAGE_FRAME_HEADER_SIZE
  while i < raw.size
    payload.push!(raw[i])
    i += 1_u64
  end

  actual_csum32 = (fnv1a_64(payload, 0_u64) & 0xFFFF_FFFF_u64).to_u32
  return Err("Storage frame checksum mismatch") if actual_csum32 != expected_csum32

  Ok(StorageMigrationFrame.new(
    kind: kind,
    disk_id: disk_id,
    lba_offset: lba_offset,
    seqno: seqno,
    payload: payload
  ))
end
