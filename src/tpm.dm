# Hyperion — Pure Demantoid TPM 2.0 CRB & TIS Device Subsystem
#
# Zero QEMU, zero custom C files.
# Implements TCG PC Client Platform TPM Profile (PTP) 2.0:
# - Formally verified locality/register/buffer/NV offset bounds kernels
# - Full TPM 2.0 CRB (0xFED4_0000..0xFED4_4FFF) & TIS state machine for Windows 11 & Linux
#   with 64-bit CRB data transfer capability and dynamic CMD/RSP PA handling
# - Built-in pure-Demantoid TPM 2.0 command processor supporting Windows 11 `tpm.sys`
#   and Windows 11 Setup WITHOUT external `swtpm`:
#   Startup, Shutdown, SelfTest, GetTestResult, GetCapability (ALGS, HANDLES, COMMANDS,
#   PCRS, TPM_PROPERTIES, PCR_PROPERTIES, ECC_CURVES), GetRandom, StirRandom,
#   PCR_Read, PCR_Extend, ClearControl, HierarchyControl, HierarchyChangeAuth, Clear,
#   DictionaryAttackLockReset, CreatePrimary, ReadPublic, FlushContext,
#   StartAuthSession, NV_DefineSpace, NV_UndefineSpace, NV_ReadPublic, NV_Write,
#   NV_Read, EvictControl
# - Full `swtpm` Unix socket control/data protocol (`CMD_GET_CAPABILITY`, `CMD_SET_DATAFD`
#   via SCM_RIGHTS, `CMD_SET_BUFFERSIZE`, `CMD_INIT`, `CMD_SHUTDOWN`) plus raw stream fallback

module HyperionTpm

import kvm_abi
import std.os.sys
import std.crypto
import std.crypto.rand

# ============================================================================
# Minimal libc FFI for swtpm SCM_RIGHTS socketpair + poll/read/write
# ============================================================================

#[repr(C)]
struct TpmIovec
  iov_base: RawPtr
  iov_len: Size
end

#[repr(C)]
struct TpmMsghdr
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
struct TpmPollfd
  fd: Int32
  events: Int16
  revents: Int16
end

extern_spec("libc")
  def tpm_c_socketpair(domain: Int32, stype: Int32, proto: Int32, sv: RawPtr) -> Int32 as "socketpair"
  def tpm_c_sendmsg(fd: Int32, msg: TpmMsghdr, flags: Int32) -> Int64 as "sendmsg"
  def tpm_c_poll(mut fds: TpmPollfd, nfds: UInt64, timeout: Int32) -> Int32 as "poll"
  def tpm_c_read(fd: Int32, buf: RawPtr, len: Size) -> Int64 as "read"
  def tpm_c_write(fd: Int32, buf: RawPtr, len: Size) -> Int64 as "write"
end

# ============================================================================
# TCG PTP 2.0 CRB / TIS Physical Addresses & Register Constants
# ============================================================================

pub const TPM_BASE_GPA: UInt64 = 0xFED4_0000_u64
pub const TPM_REGION_SIZE: UInt64 = 0x0000_5000_u64
pub const TPM_CRB_CTRL_AREA_GPA: UInt64 = 0xFED4_0040_u64
pub const TPM_CRB_DATA_GPA: UInt64 = 0xFED4_0080_u64
pub const TPM_CRB_DATA_SIZE: UInt32 = 3968_u32

# CRB Register Offsets within Locality Window (0x000..0xFFF)
pub const CRB_LOC_STATE: UInt64 = 0x00_u64
pub const CRB_LOC_CTRL: UInt64 = 0x08_u64
pub const CRB_LOC_STS: UInt64 = 0x0C_u64
pub const CRB_INTF_ID: UInt64 = 0x30_u64
pub const CRB_INTF_ID_HI: UInt64 = 0x34_u64
pub const CRB_CTRL_EXT: UInt64 = 0x38_u64
pub const CRB_CTRL_REQ: UInt64 = 0x40_u64
pub const CRB_CTRL_STS: UInt64 = 0x44_u64
pub const CRB_CTRL_CANCEL: UInt64 = 0x48_u64
pub const CRB_CTRL_START: UInt64 = 0x4C_u64
pub const CRB_CTRL_INT_ENABLE: UInt64 = 0x50_u64
pub const CRB_CTRL_INT_STS: UInt64 = 0x54_u64
pub const CRB_CTRL_CMD_SIZE: UInt64 = 0x58_u64
pub const CRB_CTRL_CMD_PA_LO: UInt64 = 0x5C_u64
pub const CRB_CTRL_CMD_PA_HI: UInt64 = 0x60_u64
pub const CRB_CTRL_RSP_SIZE: UInt64 = 0x64_u64
pub const CRB_CTRL_RSP_PA_LO: UInt64 = 0x68_u64
pub const CRB_CTRL_RSP_PA_HI: UInt64 = 0x6C_u64
pub const CRB_DATA_BUFFER: UInt64 = 0x80_u64

# CRB Interface ID:
#   InterfaceType=1 (CRB, bits 3:0)
#   InterfaceVersion=1 (CRB 2.0, bits 7:4)
#   CapLocality=1 (Localities 0..4, bit 8)
#   CapDataXferSizeSupport=3 (64-bit / up to 64B transfer supported, bits 12:11 = 0x1800)
#   CapCRB=1 (bit 14 = 0x4000)
pub const TPM_CRB_INTF_ID_VAL: UInt32 = 0x0000_5911_u32
pub const TPM_HYPERION_VID: UInt32 = 0x0001_4859_u32

# TIS Register Offsets (for TIS mode compatibility)
pub const TIS_ACCESS: UInt64 = 0x00_u64
pub const TIS_INT_ENABLE: UInt64 = 0x08_u64
pub const TIS_STS: UInt64 = 0x18_u64
pub const TIS_DATA_FIFO: UInt64 = 0x24_u64
pub const TIS_DID_VID: UInt64 = 0xF00_u64

# swtpm Control Channel Commands (Big-Endian 32-bit PTM_* opcodes)
pub const SWTPM_CMD_GET_CAPABILITY: UInt32 = 0x0000_0001_u32
pub const SWTPM_CMD_INIT: UInt32 = 0x0000_0002_u32
pub const SWTPM_CMD_SHUTDOWN: UInt32 = 0x0000_0003_u32
pub const SWTPM_CMD_SET_DATAFD: UInt32 = 0x0000_0010_u32
pub const SWTPM_CMD_SET_BUFFERSIZE: UInt32 = 0x0000_0011_u32

# TPM 2.0 Tags, Command Codes & Return Codes (Big-Endian Wire Format)
pub const TPM_ST_NO_SESSIONS: UInt16 = 0x8001_u16
pub const TPM_ST_SESSIONS: UInt16 = 0x8002_u16
pub const TPM_ST_CREATION: UInt16 = 0x8021_u16

pub const TPM_CC_EVICT_CONTROL: UInt32 = 0x0000_0120_u32
pub const TPM_CC_HIERARCHY_CONTROL: UInt32 = 0x0000_0121_u32
pub const TPM_CC_NV_UNDEFINE_SPACE: UInt32 = 0x0000_0122_u32
pub const TPM_CC_CLEAR: UInt32 = 0x0000_0126_u32
pub const TPM_CC_CLEAR_CONTROL: UInt32 = 0x0000_0127_u32
pub const TPM_CC_HIERARCHY_CHANGE_AUTH: UInt32 = 0x0000_0129_u32
pub const TPM_CC_NV_DEFINE_SPACE: UInt32 = 0x0000_012A_u32
pub const TPM_CC_CREATE_PRIMARY: UInt32 = 0x0000_0131_u32
pub const TPM_CC_NV_WRITE: UInt32 = 0x0000_0137_u32
pub const TPM_CC_DA_LOCK_RESET: UInt32 = 0x0000_0139_u32
pub const TPM_CC_SELF_TEST: UInt32 = 0x0000_0143_u32
pub const TPM_CC_STARTUP: UInt32 = 0x0000_0144_u32
pub const TPM_CC_SHUTDOWN: UInt32 = 0x0000_0145_u32
pub const TPM_CC_STIR_RANDOM: UInt32 = 0x0000_0146_u32
pub const TPM_CC_NV_READ: UInt32 = 0x0000_014E_u32
pub const TPM_CC_FLUSH_CONTEXT: UInt32 = 0x0000_0165_u32
pub const TPM_CC_NV_READ_PUBLIC: UInt32 = 0x0000_0169_u32
pub const TPM_CC_READ_PUBLIC: UInt32 = 0x0000_0173_u32
pub const TPM_CC_START_AUTH_SESSION: UInt32 = 0x0000_0176_u32
pub const TPM_CC_GET_CAPABILITY: UInt32 = 0x0000_017A_u32
pub const TPM_CC_GET_RANDOM: UInt32 = 0x0000_017B_u32
pub const TPM_CC_GET_TEST_RESULT: UInt32 = 0x0000_017C_u32
pub const TPM_CC_PCR_READ: UInt32 = 0x0000_017E_u32
pub const TPM_CC_PCR_EXTEND: UInt32 = 0x0000_0182_u32

pub const TPM_RC_SUCCESS: UInt32 = 0x0000_0000_u32
pub const TPM_RC_INITIALIZE: UInt32 = 0x0000_0100_u32
pub const TPM_RC_FAILURE: UInt32 = 0x0000_0101_u32
pub const TPM_RC_COMMAND_SIZE: UInt32 = 0x0000_0142_u32
pub const TPM_RC_COMMAND_CODE: UInt32 = 0x0000_0143_u32
pub const TPM_RC_NV_RANGE: UInt32 = 0x0000_0146_u32
pub const TPM_RC_NV_SPACE: UInt32 = 0x0000_014B_u32
pub const TPM_RC_NV_DEFINED: UInt32 = 0x0000_014C_u32
pub const TPM_RC_HANDLE: UInt32 = 0x0000_018B_u32
pub const TPM_RC_VALUE: UInt32 = 0x0000_0084_u32
pub const TPM_RC_MEMORY: UInt32 = 0x0000_0902_u32

# TPM 2.0 Capabilities
pub const TPM_CAP_ALGS: UInt32 = 0x0000_0000_u32
pub const TPM_CAP_HANDLES: UInt32 = 0x0000_0001_u32
pub const TPM_CAP_COMMANDS: UInt32 = 0x0000_0002_u32
pub const TPM_CAP_PCRS: UInt32 = 0x0000_0005_u32
pub const TPM_CAP_TPM_PROPERTIES: UInt32 = 0x0000_0006_u32
pub const TPM_CAP_PCR_PROPERTIES: UInt32 = 0x0000_0007_u32
pub const TPM_CAP_ECC_CURVES: UInt32 = 0x0000_0008_u32

# TPM 2.0 Algorithm IDs
pub const TPM_ALG_RSA: UInt16 = 0x0001_u16
pub const TPM_ALG_SHA1: UInt16 = 0x0004_u16
pub const TPM_ALG_HMAC: UInt16 = 0x0005_u16
pub const TPM_ALG_AES: UInt16 = 0x0006_u16
pub const TPM_ALG_KEYEDHASH: UInt16 = 0x0008_u16
pub const TPM_ALG_SHA256: UInt16 = 0x000B_u16
pub const TPM_ALG_SHA384: UInt16 = 0x000C_u16
pub const TPM_ALG_SHA512: UInt16 = 0x000D_u16
pub const TPM_ALG_NULL: UInt16 = 0x0010_u16
pub const TPM_ALG_RSASSA: UInt16 = 0x0014_u16
pub const TPM_ALG_OAEP: UInt16 = 0x0017_u16
pub const TPM_ALG_ECDSA: UInt16 = 0x0018_u16
pub const TPM_ALG_ECC: UInt16 = 0x0023_u16
pub const TPM_ALG_CFB: UInt16 = 0x0043_u16

# TPM 2.0 ECC Curves & Hierarchies
pub const TPM_ECC_NIST_P256: UInt16 = 0x0003_u16
pub const TPM_ECC_NIST_P384: UInt16 = 0x0004_u16

pub const TPM_RH_OWNER: UInt32 = 0x4000_0001_u32
pub const TPM_RH_NULL: UInt32 = 0x4000_0007_u32
pub const TPM_RH_LOCKOUT: UInt32 = 0x4000_000A_u32
pub const TPM_RH_ENDORSEMENT: UInt32 = 0x4000_000B_u32
pub const TPM_RH_PLATFORM: UInt32 = 0x4000_000C_u32
pub const TPM_RH_PLATFORM_NV: UInt32 = 0x4000_000D_u32

pub const TPM_HT_PCR: UInt32 = 0x00_u32
pub const TPM_HT_NV_INDEX: UInt32 = 0x01_u32
pub const TPM_HT_HMAC_SESSION: UInt32 = 0x02_u32
pub const TPM_HT_POLICY_SESSION: UInt32 = 0x03_u32
pub const TPM_HT_TRANSIENT: UInt32 = 0x80_u32
pub const TPM_HT_PERSISTENT: UInt32 = 0x81_u32

pub const TPMA_NV_WRITTEN: UInt32 = 0x2000_0000_u32

# ============================================================================
# Formally Verified TPM 2.0 Address, Buffer & NV Bounds Kernels (`dm verify`)
# ============================================================================

pub verified total def tpm_locality(offset: UInt64) -> res: UInt64
  requires offset < 20480
  ensures  res <= 4 && res == offset / 4096

  offset / 4096
end

pub verified total def tpm_reg_offset(offset: UInt64) -> res: UInt64
  requires offset < 20480
  ensures  res < 4096 && res == offset % 4096

  offset % 4096
end

pub verified total def tpm_crb_data_offset(reg_off: UInt64) -> res: UInt64
  requires reg_off >= 128 && reg_off < 4096
  ensures  res < 3968 && res == reg_off - 128

  reg_off - 128
end

pub verified total def tpm_crb_pa_in_window?(pa: UInt64, base_gpa: UInt64) -> res: Bool
  requires base_gpa <= UInt64::MAX - 4096
  ensures  res == (pa >= base_gpa + 128 && pa < base_gpa + 4096)

  pa >= base_gpa + 128 && pa < base_gpa + 4096
end

pub verified total def tpm_crb_pa_to_buf_offset(pa: UInt64, base_gpa: UInt64) -> res: UInt64
  requires base_gpa <= UInt64::MAX - 4096
  requires pa >= base_gpa + 128 && pa < base_gpa + 4096
  ensures  res < 3968 && res == pa - (base_gpa + 128)

  pa - (base_gpa + 128)
end

pub verified total def tpm_cmd_size_valid?(size: UInt64, max_buf: UInt64) -> res: Bool
  requires max_buf <= 3968
  ensures  res == (size >= 10 && size <= max_buf)

  size >= 10 && size <= max_buf
end

pub verified total def tpm_nv_range_valid?(offset: UInt64, len: UInt64, total_size: UInt64) -> res: Bool
  ensures res == (offset <= total_size && len <= total_size - offset)

  offset <= total_size && len <= total_size - offset
end

pub verified total def tpm_pcr_index_valid?(pcr: UInt64) -> res: Bool
  ensures res == (pcr < 24)

  pcr < 24
end

pub verified total def tpm_alg_digest_len(alg: UInt64) -> res: UInt64
  ensures res <= 64
  ensures (alg == 4 ==> res == 20)
  ensures (alg == 11 ==> res == 32)
  ensures (alg == 12 ==> res == 48)
  ensures (alg == 13 ==> res == 64)

  if alg == 4
    20
  elsif alg == 11
    32
  elsif alg == 12
    48
  elsif alg == 13
    64
  else
    0
  end
end

# ============================================================================
# Internal TPM 2.0 State Structs (Objects, Sessions, NV Indices)
# ============================================================================

struct TpmObject
  handle: UInt32
  persistent: Bool
  public_area: Array[UInt8]
  name: Array[UInt8]
end

struct TpmSession
  handle: UInt32
  session_type: UInt8
  auth_hash: UInt16
end

struct TpmNvIndex
  nv_index: UInt32
  name_alg: UInt16
  attributes: UInt32
  public_raw: Array[UInt8]
  data: Array[UInt8]
end

# ============================================================================
# Big-Endian TPM Wire Codec Helpers
# ============================================================================

def be_read_u16(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if off + 2_u64 > buf.size
  (buf[off].to_u16 << 8_u16) | buf[off + 1_u64].to_u16
end

def be_read_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  (buf[off].to_u32 << 24_u32) |
  (buf[off + 1_u64].to_u32 << 16_u32) |
  (buf[off + 2_u64].to_u32 << 8_u32) |
  buf[off + 3_u64].to_u32
end

def be_push_u16!(mut buf: Array[UInt8], v: UInt16)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
  buf.push!((v & 0xFF_u16).to_u8)
end

def be_push_u32!(mut buf: Array[UInt8], v: UInt32)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!((v & 0xFF_u32).to_u8)
end

def push_bytes!(mut dst: Array[UInt8], src: Array[UInt8])
  i = 0_u64
  while i < src.size
    dst.push!(src[i])
    i += 1_u64
  end
end

def push_tpm2b!(mut dst: Array[UInt8], body: Array[UInt8])
  be_push_u16!(mut dst, body.size.to_u16)
  push_bytes!(mut dst, body)
end

def copy_bytes(src: Array[UInt8]) -> Array[UInt8]
  out = Array[UInt8].new
  push_bytes!(mut out, src)
  out
end

def sha256_bytes(data: Array[UInt8]) -> Array[UInt8]
  h = crypto.Sha256Hasher.new
  i = 0_u64
  while i < data.size
    h.update_byte!(data[i])
    i += 1_u64
  end
  raw = h.finalize
  out = Array[UInt8].new
  k = 0_u64
  while k < 32_u64
    out.push!(raw[k])
    k += 1_u64
  end
  out
end

def compute_tpm_name(name_alg: UInt16, body: Array[UInt8]) -> Array[UInt8]
  out = Array[UInt8].new
  be_push_u16!(mut out, name_alg)
  digest = sha256_bytes(body)
  dlen = tpm_alg_digest_len(name_alg.to_u64)
  n = if dlen == 0_u64 || dlen > digest.size then digest.size else dlen end
  i = 0_u64
  while i < n
    out.push!(digest[i])
    i += 1_u64
  end
  out
end

def build_tpm_response(tag: UInt16, rc: UInt32, payload: Array[UInt8]) -> Array[UInt8]
  rsp = Array[UInt8].new
  total = 10_u32 + payload.size.to_u32
  be_push_u16!(mut rsp, tag)
  be_push_u32!(mut rsp, total)
  be_push_u32!(mut rsp, rc)
  push_bytes!(mut rsp, payload)
  rsp
end

# Count authorization sessions inside a TPM_ST_SESSIONS authorizationArea
def count_auth_sessions(cmd: Array[UInt8], auth_start: UInt64, auth_size: UInt64) -> UInt64
  return 1_u64 if auth_size == 0_u64
  auth_end = auth_start + auth_size
  return 1_u64 if auth_end > cmd.size
  pos = auth_start
  cnt = 0_u64
  while pos + 9_u64 <= auth_end && cnt < 8_u64
    # sessionHandle(4) + nonceCaller(2+n) + sessionAttributes(1) + hmac(2+m)
    pos += 4_u64
    n_len = be_read_u16(cmd, pos).to_u64
    pos += 2_u64
    break if pos + n_len + 3_u64 > auth_end
    pos += n_len + 1_u64
    h_len = be_read_u16(cmd, pos).to_u64
    pos += 2_u64
    break if pos + h_len > auth_end
    pos += h_len
    cnt += 1_u64
  end
  if cnt == 0_u64 then 1_u64 else cnt end
end

def build_tpm_session_response(handles: Array[UInt32], params: Array[UInt8], session_count: UInt64) -> Array[UInt8]
  sc = if session_count == 0_u64 then 1_u64 else session_count end
  rsp = Array[UInt8].new
  total: UInt32 = 10_u32 + (handles.size * 4_u64).to_u32 + 4_u32 + params.size.to_u32 + (sc * 5_u64).to_u32
  be_push_u16!(mut rsp, TPM_ST_SESSIONS)
  be_push_u32!(mut rsp, total)
  be_push_u32!(mut rsp, TPM_RC_SUCCESS)
  hi = 0_u64
  while hi < handles.size
    be_push_u32!(mut rsp, handles[hi])
    hi += 1_u64
  end
  be_push_u32!(mut rsp, params.size.to_u32)
  push_bytes!(mut rsp, params)
  si = 0_u64
  while si < sc
    be_push_u16!(mut rsp, 0_u16) # nonceTpm.size = 0
    rsp.push!(1_u8)              # sessionAttributes: continueSession
    be_push_u16!(mut rsp, 0_u16) # hmac.size = 0
    si += 1_u64
  end
  rsp
end

def build_tpm_sessions_ok(session_count: UInt64 = 1_u64) -> Array[UInt8]
  build_tpm_session_response(Array[UInt32].new, Array[UInt8].new, session_count)
end

def push_pt!(mut out: Array[UInt8], prop: UInt32, val: UInt32)
  be_push_u32!(mut out, prop)
  be_push_u32!(mut out, val)
end

def sort_u32_asc!(mut arr: Array[UInt32])
  n = arr.size
  return if n < 2_u64
  i = 1_u64
  while i < n
    key = arr[i]
    j = i
    while j > 0_u64 && arr[j - 1_u64] > key
      arr[j] = arr[j - 1_u64]
      j -= 1_u64
    end
    arr[j] = key
    i += 1_u64
  end
end

# ============================================================================
# Low-Level Stream / swtpm Control Protocol Helpers
# ============================================================================

def sock_write_exact(fd: Int32, data: Array[UInt8]) -> Bool
  return false if fd < 0_i32 || data.size == 0_u64
  sent = 0_u64
  while sent < data.size
    rem = data.size - sent
    p = kvm_abi.ptr_offset(data.as_ptr, sent)
    n = trusted(reason: "POSIX write() full frame to TPM/swtpm Unix socket") do
      libc.tpm_c_write(fd, p, rem)
    end
    if n < 0
      return false unless sys.errno == kvm_abi.EINTR
    elsif n == 0
      return false
    else
      sent += n.to_u64
    end
  end
  true
end

def sock_read_exact(fd: Int32, len: UInt64, timeout_ms: Int32) -> Array[UInt8]
  out = Array[UInt8].new
  return out if fd < 0_i32 || len == 0_u64
  out.resize!(len)
  got = 0_u64
  while got < len
    if timeout_ms >= 0_i32
      pfd = TpmPollfd.new(fd: fd, events: 1_i16, revents: 0_i16) # POLLIN = 1
      prc = trusted(reason: "POSIX poll() waiting for TPM/swtpm socket response") do
        libc.tpm_c_poll(mut pfd, 1_u64, timeout_ms)
      end
      if prc <= 0_i32
        out.resize!(0_u64)
        return out
      end
    end
    rem = len - got
    p = kvm_abi.ptr_offset(out.as_mut_ptr, got)
    n = trusted(reason: "POSIX read() exact bytes from TPM/swtpm Unix socket") do
      libc.tpm_c_read(fd, p, rem)
    end
    if n < 0
      if sys.errno == kvm_abi.EINTR
        next
      end
      out.resize!(0_u64)
      return out
    elsif n == 0
      out.resize!(0_u64)
      return out
    else
      got += n.to_u64
    end
  end
  out
end

def swtpm_send_cmd_u32(ctrl_fd: Int32, cmd: UInt32) -> Bool
  req = Array[UInt8].new
  be_push_u32!(mut req, cmd)
  sock_write_exact(ctrl_fd, req)
end

def swtpm_send_cmd_u32_arg(ctrl_fd: Int32, cmd: UInt32, arg: UInt32) -> Bool
  req = Array[UInt8].new
  be_push_u32!(mut req, cmd)
  be_push_u32!(mut req, arg)
  sock_write_exact(ctrl_fd, req)
end

# Send swtpm CMD_SET_DATAFD (0x10) with SCM_RIGHTS file descriptor passing
def swtpm_send_datafd(ctrl_fd: Int32, peer_data_fd: Int32) -> Bool
  cmd_buf = Array[UInt8].new
  be_push_u32!(mut cmd_buf, SWTPM_CMD_SET_DATAFD)

  iov = TpmIovec.new(iov_base: cmd_buf.as_ptr, iov_len: 4_u64)

  # x86-64 Linux struct cmsghdr (16B) + int fd (4B) + 4B alignment pad = 24B
  cmsg = Array[UInt8].new
  cmsg.resize!(24_u64)
  kvm_abi.mem_write_u64(cmsg.as_mut_ptr, 0_u64, 20_u64)  # CMSG_LEN(4) = 20
  kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 8_u64, 1_u32)   # SOL_SOCKET = 1
  kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 12_u64, 1_u32)  # SCM_RIGHTS = 1
  kvm_abi.mem_write_u32(cmsg.as_mut_ptr, 16_u64, peer_data_fd.to_u32)

  iov_raw = Array[UInt8].new
  iov_raw.resize!(16_u64)
  kvm_abi.mem_write_u64(iov_raw.as_mut_ptr, 0_u64, kvm_abi.ptr_to_u64(iov.iov_base))
  kvm_abi.mem_write_u64(iov_raw.as_mut_ptr, 8_u64, iov.iov_len)

  msg = TpmMsghdr.new(
    msg_name: Ffi.null,
    msg_namelen: 0_u32,
    pad0: 0_u32,
    msg_iov: iov_raw.as_ptr,
    msg_iovlen: 1_u64,
    msg_control: cmsg.as_mut_ptr,
    msg_controllen: 24_u64,
    msg_flags: 0_i32,
    pad1: 0_i32
  )

  rc = trusted(reason: "POSIX sendmsg(SCM_RIGHTS) passing swtpm data socketpair fd") do
    libc.tpm_c_sendmsg(ctrl_fd, msg, 0_i32)
  end
  return false if rc != 4
  rsp = sock_read_exact(ctrl_fd, 4_u64, 2000_i32)
  rsp.size == 4_u64 && be_read_u32(rsp, 0_u64) == 0_u32
end

# ============================================================================
# Tpm2Crb — Complete TPM 2.0 CRB + TIS State Machine & Command Processor
# ============================================================================

pub struct Tpm2Crb
  base_gpa: UInt64
  tis_mode: Bool
  active_locality: UInt8
  locality_granted: Bool
  idle: Bool
  started: Bool
  self_test_done: Bool
  disable_clear: Bool
  startup_clear: UInt32
  lockout_counter: UInt32
  ctrl_int_enable: UInt32
  ctrl_int_sts: UInt32
  cmd_size: UInt32
  cmd_pa: UInt64
  rsp_size: UInt32
  rsp_pa: UInt64
  tis_sts: UInt32
  tis_fifo_in: Array[UInt8]
  tis_fifo_out: Array[UInt8]
  tis_fifo_out_pos: UInt64
  data_buf: Array[UInt8]
  pcrs_sha256: Array[Array[UInt8]]
  pcrs_sha1: Array[Array[UInt8]]
  pcr_update_counter: UInt32
  objects: Array[TpmObject]
  next_transient_handle: UInt32
  sessions: Array[TpmSession]
  next_hmac_session: UInt32
  next_policy_session: UInt32
  nv_indices: Array[TpmNvIndex]
  commands_processed: UInt64
  socket: sys.OwnedFd
  swtpm_ctrl: sys.OwnedFd
  swtpm_mode: Bool
end

impl Tpm2Crb
  pub def create(base_gpa: UInt64 = TPM_BASE_GPA, tis_mode: Bool = false) -> Tpm2Crb
    buf = Array[UInt8].new
    buf.resize!(TPM_CRB_DATA_SIZE.to_u64)

    pcrs256 = Array[Array[UInt8]].new
    pcrs1 = Array[Array[UInt8]].new
    i = 0_u64
    while i < 24_u64
      p256 = Array[UInt8].new
      p256.resize!(32_u64)
      pcrs256.push!(p256)
      p1 = Array[UInt8].new
      p1.resize!(20_u64)
      pcrs1.push!(p1)
      i += 1_u64
    end

    default_pa = base_gpa + CRB_DATA_BUFFER
    Tpm2Crb.new(
      base_gpa: base_gpa,
      tis_mode: tis_mode,
      active_locality: 0_u8,
      locality_granted: true,
      idle: false,
      started: false,
      self_test_done: false,
      disable_clear: false,
      startup_clear: 0x8000_000F_u32, # orderly | phEnableNV | ehEnable | shEnable | phEnable
      lockout_counter: 0_u32,
      ctrl_int_enable: 0_u32,
      ctrl_int_sts: 0_u32,
      cmd_size: TPM_CRB_DATA_SIZE,
      cmd_pa: default_pa,
      rsp_size: TPM_CRB_DATA_SIZE,
      rsp_pa: default_pa,
      tis_sts: 0x80_u32, # stsValid
      tis_fifo_in: Array[UInt8].new,
      tis_fifo_out: Array[UInt8].new,
      tis_fifo_out_pos: 0_u64,
      data_buf: buf,
      pcrs_sha256: pcrs256,
      pcrs_sha1: pcrs1,
      pcr_update_counter: 1_u32,
      objects: Array[TpmObject].new,
      next_transient_handle: 0x8000_0000_u32,
      sessions: Array[TpmSession].new,
      next_hmac_session: 0x0200_0000_u32,
      next_policy_session: 0x0300_0000_u32,
      nv_indices: Array[TpmNvIndex].new,
      commands_processed: 0_u64,
      socket: sys.OwnedFd.invalid,
      swtpm_ctrl: sys.OwnedFd.invalid,
      swtpm_mode: false
    )
  end

  # Connect to an external swtpm control Unix socket (`swtpm socket --ctrl type=unixio,path=...`)
  # with automatic fallback to raw TPM 2.0 Unix stream socket if peer is a data socket.
  pub def connect_socket!(path: StrView) -> Result[Unit, String]
    disconnect_socket!
    fd = kvm_abi.unix_connect(path)
    if fd < 0_i32
      return Err("failed to connect TPM Unix socket: #{path}")
    end

    # Probe swtpm control channel via CMD_GET_CAPABILITY (short 250ms timeout)
    if swtpm_send_cmd_u32(fd, SWTPM_CMD_GET_CAPABILITY)
      cap_rsp = sock_read_exact(fd, 8_u64, 250_i32)
      if cap_rsp.size == 8_u64
        # Create AF_UNIX socketpair for swtpm data channel
        sv = Array[UInt8].new
        sv.resize!(8_u64)
        sprc = trusted(reason: "POSIX socketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0) for swtpm data channel") do
          libc.tpm_c_socketpair(kvm_abi.AF_UNIX, kvm_abi.SOCK_STREAM | kvm_abi.SOCK_CLOEXEC, 0_i32, sv.as_mut_ptr)
        end
        if sprc == 0_i32
          local_fd = kvm_abi.mem_read_u32(sv.as_ptr, 0_u64).to_i32
          peer_fd = kvm_abi.mem_read_u32(sv.as_ptr, 4_u64).to_i32
          if swtpm_send_datafd(fd, peer_fd)
            _ = kvm_abi.close_fd(peer_fd)
            # Negotiate 4096B buffer size & initialize swtpm instance
            if swtpm_send_cmd_u32_arg(fd, SWTPM_CMD_SET_BUFFERSIZE, 4096_u32)
              _ = sock_read_exact(fd, 16_u64, 2000_i32)
            end
            if swtpm_send_cmd_u32_arg(fd, SWTPM_CMD_INIT, 0_u32)
              init_rsp = sock_read_exact(fd, 4_u64, 2000_i32)
              if init_rsp.size == 4_u64 && be_read_u32(init_rsp, 0_u64) == 0_u32
                @swtpm_ctrl = sys.OwnedFd.from_raw(fd)
                @socket = sys.OwnedFd.from_raw(local_fd)
                @swtpm_mode = true
                return Ok(Unit)
              end
            end
            _ = kvm_abi.close_fd(local_fd)
          else
            _ = kvm_abi.close_fd(local_fd)
            _ = kvm_abi.close_fd(peer_fd)
          end
        end
        # Control handshake failed mid-way: reconnect cleanly as raw stream fallback
        _ = kvm_abi.close_fd(fd)
        raw_fd = kvm_abi.unix_connect(path)
        if raw_fd < 0_i32
          return Err("failed to initialize swtpm control channel on #{path}")
        end
        @socket = sys.OwnedFd.from_raw(raw_fd)
        @swtpm_mode = false
        return Ok(Unit)
      end
    end

    # Peer did not speak swtpm control protocol -> reconnect cleanly as raw TPM data socket
    _ = kvm_abi.close_fd(fd)
    raw_fd = kvm_abi.unix_connect(path)
    if raw_fd < 0_i32
      return Err("failed to reconnect raw TPM Unix socket: #{path}")
    end
    @socket = sys.OwnedFd.from_raw(raw_fd)
    @swtpm_mode = false
    Ok(Unit)
  end

  pub def disconnect_socket!
    if @swtpm_mode && @swtpm_ctrl.valid?
      _ = swtpm_send_cmd_u32(@swtpm_ctrl.raw_fd, SWTPM_CMD_SHUTDOWN)
      _ = sock_read_exact(@swtpm_ctrl.raw_fd, 4_u64, 200_i32)
    end
    _ = @socket.close!
    _ = @swtpm_ctrl.close!
    @swtpm_mode = false
  end

  pub def socket_connected? -> Bool
    @socket.valid?
  end

  pub def swtpm_active? -> Bool
    @swtpm_mode && @socket.valid? && @swtpm_ctrl.valid?
  end

  pub def object_count -> UInt64
    @objects.size
  end

  pub def nv_index_count -> UInt64
    @nv_indices.size
  end

  pub def session_count -> UInt64
    @sessions.size
  end

  pub def contains?(addr: UInt64) -> Bool
    addr >= @base_gpa && (addr - @base_gpa) < TPM_REGION_SIZE
  end

  # Process a raw big-endian TPM 2.0 command frame and return response bytes
  pub def execute_command!(cmd: Array[UInt8]) -> Array[UInt8]
    # If an external swtpm / Unix socket backend is connected, forward frame directly
    if @socket.valid?
      forwarded = forward_via_socket!(cmd)
      if forwarded.size >= 10_u64
        @commands_processed += 1_u64
        return forwarded
      end
    end

    empty = Array[UInt8].new
    if !tpm_cmd_size_valid?(cmd.size, TPM_CRB_DATA_SIZE.to_u64)
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty)
    end

    tag = be_read_u16(cmd, 0_u64)
    declared_size = be_read_u32(cmd, 2_u64).to_u64
    cc = be_read_u32(cmd, 6_u64)
    if declared_size < 10_u64 || declared_size > cmd.size
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty)
    end

    @commands_processed += 1_u64

    if cc == TPM_CC_STARTUP
      @started = true
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    elsif cc == TPM_CC_SHUTDOWN
      @started = false
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    elsif cc == TPM_CC_SELF_TEST
      @self_test_done = true
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    elsif cc == TPM_CC_GET_TEST_RESULT
      payload = Array[UInt8].new
      be_push_u16!(mut payload, 0_u16)          # outData.size = 0
      be_push_u32!(mut payload, TPM_RC_SUCCESS) # testResult = TPM_RC_SUCCESS
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, payload)
    elsif cc == TPM_CC_GET_RANDOM
      handle_get_random(tag, cmd, declared_size)
    elsif cc == TPM_CC_STIR_RANDOM
      handle_stir_random(tag, cmd, declared_size)
    elsif cc == TPM_CC_GET_CAPABILITY
      handle_get_capability(cmd)
    elsif cc == TPM_CC_PCR_READ
      handle_pcr_read(cmd)
    elsif cc == TPM_CC_PCR_EXTEND
      handle_pcr_extend!(tag, cmd, declared_size)
    elsif cc == TPM_CC_CLEAR_CONTROL
      handle_clear_control!(tag, cmd, declared_size)
    elsif cc == TPM_CC_CLEAR
      handle_clear!(tag, cmd, declared_size)
    elsif cc == TPM_CC_HIERARCHY_CONTROL
      handle_hierarchy_control!(tag, cmd, declared_size)
    elsif cc == TPM_CC_HIERARCHY_CHANGE_AUTH
      handle_hierarchy_change_auth!(tag, cmd, declared_size)
    elsif cc == TPM_CC_DA_LOCK_RESET
      handle_da_lock_reset!(tag, cmd, declared_size)
    elsif cc == TPM_CC_CREATE_PRIMARY
      handle_create_primary!(tag, cmd, declared_size)
    elsif cc == TPM_CC_READ_PUBLIC
      handle_read_public(tag, cmd, declared_size)
    elsif cc == TPM_CC_FLUSH_CONTEXT
      handle_flush_context!(cmd, declared_size)
    elsif cc == TPM_CC_START_AUTH_SESSION
      handle_start_auth_session!(tag, cmd, declared_size)
    elsif cc == TPM_CC_NV_DEFINE_SPACE
      handle_nv_define_space!(tag, cmd, declared_size)
    elsif cc == TPM_CC_NV_UNDEFINE_SPACE
      handle_nv_undefine_space!(tag, cmd, declared_size)
    elsif cc == TPM_CC_NV_READ_PUBLIC
      handle_nv_read_public(tag, cmd, declared_size)
    elsif cc == TPM_CC_NV_WRITE
      handle_nv_write!(tag, cmd, declared_size)
    elsif cc == TPM_CC_NV_READ
      handle_nv_read(tag, cmd, declared_size)
    elsif cc == TPM_CC_EVICT_CONTROL
      handle_evict_control!(tag, cmd, declared_size)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_CODE, empty)
    end
  end

  pub def pcr_sha256_at(pcr_idx: UInt32) -> Array[UInt8]
    out = Array[UInt8].new
    return out unless tpm_pcr_index_valid?(pcr_idx.to_u64)
    i = 0_u64
    while i < 32_u64
      out.push!(@pcrs_sha256[pcr_idx.to_u64][i])
      i += 1_u64
    end
    out
  end

  # ==========================================================================
  # External swtpm / Unix Socket Framing (Length-Aware Exact Read/Write)
  # ==========================================================================

  def forward_via_socket!(cmd: Array[UInt8]) -> Array[UInt8]
    rsp = Array[UInt8].new
    return rsp unless @socket.valid?
    return rsp if cmd.size < 10_u64

    fd = @socket.raw_fd
    return rsp unless sock_write_exact(fd, cmd)

    # Read 10-byte TPM 2.0 response header first to know exact response frame size
    hdr = sock_read_exact(fd, 10_u64, 5000_i32)
    return rsp if hdr.size < 10_u64

    total_len = be_read_u32(hdr, 2_u64).to_u64
    return rsp if total_len < 10_u64 || total_len > TPM_CRB_DATA_SIZE.to_u64

    push_bytes!(mut rsp, hdr)
    if total_len > 10_u64
      body = sock_read_exact(fd, total_len - 10_u64, 5000_i32)
      if body.size != total_len - 10_u64
        rsp.resize!(0_u64)
        return rsp
      end
      push_bytes!(mut rsp, body)
    end
    rsp
  end

  # ==========================================================================
  # Built-in Pure-Demantoid TPM 2.0 Command Handlers (Windows 11 Ready!)
  # ==========================================================================

  def count_objects_by_persistence(persistent: Bool) -> UInt32
    cnt = 0_u32
    i = 0_u64
    while i < @objects.size
      if @objects[i].persistent == persistent
        cnt += 1_u32
      end
      i += 1_u64
    end
    cnt
  end

  def find_object_index(handle: UInt32) -> Int64
    i = 0_u64
    while i < @objects.size
      if @objects[i].handle == handle
        return i.to_int
      end
      i += 1_u64
    end
    -1
  end

  def find_nv_index(nv_idx: UInt32) -> Int64
    i = 0_u64
    while i < @nv_indices.size
      if @nv_indices[i].nv_index == nv_idx
        return i.to_int
      end
      i += 1_u64
    end
    -1
  end

  def handle_pcr_extend!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 18_u64
    pcr_handle = be_read_u32(cmd, 10_u64).to_u64
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_VALUE, empty) unless tpm_pcr_index_valid?(pcr_handle)

    pos = 14_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if auth_size > cmd_len || pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end

    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
    digest_count = be_read_u32(cmd, pos).to_u64
    pos += 4_u64

    i = 0_u64
    while i < digest_count
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 2_u64 > cmd_len
      alg = be_read_u16(cmd, pos).to_u64
      pos += 2_u64
      dlen = tpm_alg_digest_len(alg)
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_VALUE, empty) if dlen == 0_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + dlen > cmd_len

      if alg == TPM_ALG_SHA256.to_u64
        # Real cryptographic PCR extend: PCR_new = SHA256(PCR_old[32B] || digest[32B])
        h = crypto.Sha256Hasher.new
        k = 0_u64
        while k < 32_u64
          h.update_byte!(@pcrs_sha256[pcr_handle][k])
          k += 1_u64
        end
        m = 0_u64
        while m < 32_u64
          h.update_byte!(cmd[pos + m])
          m += 1_u64
        end
        new_digest = h.finalize
        n = 0_u64
        while n < 32_u64
          @pcrs_sha256[pcr_handle][n] = new_digest[n]
          n += 1_u64
        end
        @pcr_update_counter += 1_u32
      elsif alg == TPM_ALG_SHA1.to_u64
        h = crypto.Sha256Hasher.new
        k = 0_u64
        while k < 20_u64
          h.update_byte!(@pcrs_sha1[pcr_handle][k])
          k += 1_u64
        end
        m = 0_u64
        while m < 20_u64
          h.update_byte!(cmd[pos + m])
          m += 1_u64
        end
        new_digest = h.finalize
        n = 0_u64
        while n < 20_u64
          @pcrs_sha1[pcr_handle][n] = new_digest[n]
          n += 1_u64
        end
        @pcr_update_counter += 1_u32
      end
      pos += dlen
      i += 1_u64
    end

    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  def handle_get_random(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    pos = 10_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 2_u64 > cmd_len
    req_len = be_read_u16(cmd, pos).to_u64
    actual = if req_len > 64_u64 then 64_u64 else req_len end
    entropy = rand.csprng_bytes(actual.to_int)
    payload = Array[UInt8].new
    be_push_u16!(mut payload, entropy.size.to_u16)
    push_bytes!(mut payload, entropy)
    if tag == TPM_ST_SESSIONS
      build_tpm_session_response(Array[UInt32].new, payload, sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, payload)
    end
  end

  def handle_stir_random(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    pos = 10_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 2_u64 > cmd_len
    in_len = be_read_u16(cmd, pos).to_u64
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 2_u64 + in_len > cmd_len
    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  def handle_clear_control!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 15_u64
    pos = 14_u64 # skip auth handle (4B)
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 1_u64 > cmd_len
    @disable_clear = (cmd[pos] != 0_u8)
    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  def handle_clear!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 14_u64
    pos = 14_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
    end
    @objects.clear!
    @nv_indices.clear!
    @lockout_counter = 0_u32
    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  def handle_hierarchy_control!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 19_u64
    pos = 14_u64 # skip authHandle (4B)
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 5_u64 > cmd_len
    enable_h = be_read_u32(cmd, pos)
    state = cmd[pos + 4_u64] != 0_u8
    bit: UInt32 = if enable_h == TPM_RH_PLATFORM
      0x0000_0001_u32
    elsif enable_h == TPM_RH_OWNER
      0x0000_0002_u32
    elsif enable_h == TPM_RH_ENDORSEMENT
      0x0000_0004_u32
    elsif enable_h == TPM_RH_PLATFORM_NV
      0x0000_0008_u32
    else
      0_u32
    end
    if bit != 0_u32
      if state
        @startup_clear = @startup_clear | bit
      else
        @startup_clear = @startup_clear & (bit ^ 0xFFFF_FFFF_u32)
      end
    end
    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  def handle_hierarchy_change_auth!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 16_u64
    pos = 14_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
    end
    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  def handle_da_lock_reset!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 14_u64
    pos = 14_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
    end
    @lockout_counter = 0_u32
    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  # Construct a valid TPMT_PUBLIC from the caller's inPublic template by populating
  # the algorithm-appropriate `unique` public key bytes (RSA-2048 modulus / ECC P-256 point).
  def synthesize_public_area(in_pub: Array[UInt8], seed_handle: UInt32) -> Array[UInt8]
    out = Array[UInt8].new
    if in_pub.size < 14_u64
      # Fallback minimal RSA-2048 storage key public area
      be_push_u16!(mut out, TPM_ALG_RSA)
      be_push_u16!(mut out, TPM_ALG_SHA256)
      be_push_u32!(mut out, 0x0003_0072_u32) # fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|restricted|decrypt
      be_push_u16!(mut out, 0_u16)           # authPolicy.size = 0
      be_push_u16!(mut out, TPM_ALG_AES)     # symmetric = AES-128-CFB
      be_push_u16!(mut out, 128_u16)
      be_push_u16!(mut out, TPM_ALG_CFB)
      be_push_u16!(mut out, TPM_ALG_NULL)    # scheme = NULL
      be_push_u16!(mut out, 2048_u16)        # keyBits = 2048
      be_push_u32!(mut out, 0_u32)           # exponent = default 65537
      be_push_u16!(mut out, 256_u16)         # unique.rsa.size = 256
      modulus = rand.csprng_bytes(256)
      if modulus.size == 256_u64
        modulus[0] = modulus[0] | 0x80_u8
        modulus[255] = modulus[255] | 0x01_u8
      end
      push_bytes!(mut out, modulus)
      return out
    end

    alg_type = be_read_u16(in_pub, 0_u64)
    # Parse header: type(2) + nameAlg(2) + objectAttributes(4) + authPolicy(2 + N)
    p = 8_u64
    auth_pol_len = be_read_u16(in_pub, p).to_u64
    p += 2_u64 + auth_pol_len
    if p > in_pub.size
      return copy_bytes(in_pub)
    end

    if alg_type == TPM_ALG_RSA
      # Parse TPMS_RSA_PARMS: symmetric(TPMT_SYM_DEF_OBJECT) + scheme(TPMT_RSA_SCHEME) + keyBits(2) + exponent(4)
      sym_alg = be_read_u16(in_pub, p)
      p += 2_u64
      if sym_alg != TPM_ALG_NULL && p + 4_u64 <= in_pub.size
        p += 4_u64 # keyBits(2) + mode(2)
      end
      if p + 2_u64 <= in_pub.size
        scheme_alg = be_read_u16(in_pub, p)
        p += 2_u64
        if scheme_alg != TPM_ALG_NULL && p + 2_u64 <= in_pub.size
          p += 2_u64 # hashAlg(2)
        end
      end
      key_bits: UInt16 = if p + 2_u64 <= in_pub.size then be_read_u16(in_pub, p) else 2048_u16 end
      p += 6_u64 # keyBits(2) + exponent(4)
      if p > in_pub.size
        return copy_bytes(in_pub)
      end

      # Copy template header + parameters verbatim
      k = 0_u64
      while k < p
        out.push!(in_pub[k])
        k += 1_u64
      end
      mod_len: UInt64 = if key_bits == 1024_u16 then 128_u64 elsif key_bits == 3072_u16 then 384_u64 else 256_u64 end
      be_push_u16!(mut out, mod_len.to_u16)
      modulus = rand.csprng_bytes(mod_len.to_int)
      if modulus.size == mod_len && mod_len >= 2_u64
        modulus[0] = modulus[0] | 0x80_u8
        modulus[mod_len - 1_u64] = modulus[mod_len - 1_u64] | 0x01_u8
      end
      push_bytes!(mut out, modulus)
      out
    elsif alg_type == TPM_ALG_ECC
      # Parse TPMS_ECC_PARMS: symmetric + scheme + curveID(2) + kdf(2)
      sym_alg = be_read_u16(in_pub, p)
      p += 2_u64
      if sym_alg != TPM_ALG_NULL && p + 4_u64 <= in_pub.size
        p += 4_u64
      end
      if p + 2_u64 <= in_pub.size
        scheme_alg = be_read_u16(in_pub, p)
        p += 2_u64
        if scheme_alg != TPM_ALG_NULL && p + 2_u64 <= in_pub.size
          p += 2_u64
        end
      end
      curve_id: UInt16 = if p + 2_u64 <= in_pub.size then be_read_u16(in_pub, p) else TPM_ECC_NIST_P256 end
      p += 2_u64
      if p + 2_u64 <= in_pub.size
        kdf_alg = be_read_u16(in_pub, p)
        p += 2_u64
        if kdf_alg != TPM_ALG_NULL && p + 2_u64 <= in_pub.size
          p += 2_u64
        end
      end
      if p > in_pub.size
        return copy_bytes(in_pub)
      end

      k = 0_u64
      while k < p
        out.push!(in_pub[k])
        k += 1_u64
      end
      coord_len: UInt64 = if curve_id == TPM_ECC_NIST_P384 then 48_u64 else 32_u64 end
      # TPMS_ECC_POINT: x (TPM2B) + y (TPM2B)
      x_bytes = rand.csprng_bytes(coord_len.to_int)
      y_bytes = rand.csprng_bytes(coord_len.to_int)
      push_tpm2b!(mut out, x_bytes)
      push_tpm2b!(mut out, y_bytes)
      out
    else
      # Preserve template for SYMCIPHER / KEYEDHASH with deterministic non-empty unique if needed
      _ = seed_handle
      copy_bytes(in_pub)
    end
  end

  def handle_create_primary!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 22_u64
    primary_handle = be_read_u32(cmd, 10_u64)

    pos = 14_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end

    # Skip inSensitive (TPM2B_SENSITIVE_CREATE)
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 2_u64 > cmd_len
    sens_len = be_read_u16(cmd, pos).to_u64
    pos += 2_u64
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + sens_len + 2_u64 > cmd_len
    pos += sens_len

    # Read inPublic (TPM2B_PUBLIC)
    pub_len = be_read_u16(cmd, pos).to_u64
    pos += 2_u64
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + pub_len > cmd_len
    in_pub = Array[UInt8].new
    pi = 0_u64
    while pi < pub_len
      in_pub.push!(cmd[pos + pi])
      pi += 1_u64
    end

    # Allocate transient object handle (0x8000_0000+)
    if count_objects_by_persistence(false) >= 32_u32
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_MEMORY, empty)
    end
    obj_handle = @next_transient_handle
    @next_transient_handle += 1_u32
    if @next_transient_handle >= 0x8000_FFFF_u32
      @next_transient_handle = 0x8000_0000_u32
    end

    out_pub = synthesize_public_area(in_pub, obj_handle)
    name_alg: UInt16 = if out_pub.size >= 4_u64 then be_read_u16(out_pub, 2_u64) else TPM_ALG_SHA256 end
    obj_name = compute_tpm_name(name_alg, out_pub)

    # Store transient object in TPM object table
    @objects.push!(TpmObject.new(
      handle: obj_handle,
      persistent: false,
      public_area: copy_bytes(out_pub),
      name: copy_bytes(obj_name)
    ))

    # Build valid TPMS_CREATION_DATA
    creation_data = Array[UInt8].new
    be_push_u32!(mut creation_data, 0_u32)          # pcrSelect.count = 0
    be_push_u16!(mut creation_data, 0_u16)          # pcrDigest.size = 0
    creation_data.push!(0x01_u8)                    # locality = LOC_ZERO
    be_push_u16!(mut creation_data, TPM_ALG_NULL)   # parentNameAlg = NULL
    be_push_u16!(mut creation_data, 0_u16)          # parentName.size = 0
    be_push_u16!(mut creation_data, 0_u16)          # parentQualifiedName.size = 0
    be_push_u16!(mut creation_data, 0_u16)          # outsideInfo.size = 0
    creation_hash = sha256_bytes(creation_data)

    # Response parameters: outPublic + creationData + creationHash + creationTicket + name
    params = Array[UInt8].new
    push_tpm2b!(mut params, out_pub)
    push_tpm2b!(mut params, creation_data)
    push_tpm2b!(mut params, creation_hash)
    # TPMT_TK_CREATION: tag(2=0x8021) + hierarchy(4) + digest(TPM2B_DIGEST)
    be_push_u16!(mut params, TPM_ST_CREATION)
    be_push_u32!(mut params, primary_handle)
    push_tpm2b!(mut params, creation_hash)
    push_tpm2b!(mut params, obj_name)

    handles = Array[UInt32].new
    handles.push!(obj_handle)
    if tag == TPM_ST_SESSIONS
      build_tpm_session_response(handles, params, sc)
    else
      full = Array[UInt8].new
      be_push_u32!(mut full, obj_handle)
      push_bytes!(mut full, params)
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, full)
    end
  end

  def handle_read_public(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 14_u64
    obj_handle = be_read_u32(cmd, 10_u64)

    sc = 1_u64
    if tag == TPM_ST_SESSIONS && cmd_len >= 18_u64
      auth_size = be_read_u32(cmd, 14_u64).to_u64
      if 18_u64 + auth_size <= cmd_len
        sc = count_auth_sessions(cmd, 18_u64, auth_size)
      end
    end

    idx = find_object_index(obj_handle)
    if idx < 0
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_HANDLE, empty)
    end
    u_idx = idx.to_u64

    params = Array[UInt8].new
    push_tpm2b!(mut params, @objects[u_idx].public_area)
    push_tpm2b!(mut params, @objects[u_idx].name)
    push_tpm2b!(mut params, @objects[u_idx].name) # qualifiedName

    if tag == TPM_ST_SESSIONS
      build_tpm_session_response(Array[UInt32].new, params, sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, params)
    end
  end

  def handle_flush_context!(cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 14_u64
    flush_handle = be_read_u32(cmd, 10_u64)
    ht = (flush_handle >> 24_u32) & 0xFF_u32

    if ht == TPM_HT_TRANSIENT
      kept = Array[TpmObject].new
      i = 0_u64
      while i < @objects.size
        if @objects[i].handle != flush_handle || @objects[i].persistent
          kept.push!(TpmObject.new(
            handle: @objects[i].handle,
            persistent: @objects[i].persistent,
            public_area: copy_bytes(@objects[i].public_area),
            name: copy_bytes(@objects[i].name)
          ))
        end
        i += 1_u64
      end
      @objects = take kept
    elsif ht == TPM_HT_HMAC_SESSION || ht == TPM_HT_POLICY_SESSION
      kept_s = Array[TpmSession].new
      i = 0_u64
      while i < @sessions.size
        if @sessions[i].handle != flush_handle
          kept_s.push!(TpmSession.new(
            handle: @sessions[i].handle,
            session_type: @sessions[i].session_type,
            auth_hash: @sessions[i].auth_hash
          ))
        end
        i += 1_u64
      end
      @sessions = take kept_s
    end
    build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
  end

  def handle_start_auth_session!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    # Header(10) + tpmKey(4) + bind(4) + nonceCaller(>=2) + encryptedSalt(>=2) + sessionType(1) + sym(>=2) + authHash(2)
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 27_u64
    pos = 18_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end

    # Skip nonceCaller & encryptedSalt
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 2_u64 > cmd_len
    n_len = be_read_u16(cmd, pos).to_u64
    pos += 2_u64 + n_len
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 2_u64 > cmd_len
    s_len = be_read_u16(cmd, pos).to_u64
    pos += 2_u64 + s_len
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 5_u64 > cmd_len

    sess_type = cmd[pos]
    pos += 1_u64
    sym_alg = be_read_u16(cmd, pos)
    pos += 2_u64
    if sym_alg != TPM_ALG_NULL && pos + 4_u64 <= cmd_len
      pos += 4_u64
    end
    auth_hash: UInt16 = if pos + 2_u64 <= cmd_len then be_read_u16(cmd, pos) else TPM_ALG_SHA256 end

    sess_handle: UInt32 = if sess_type == 0x00_u8
      h = @next_hmac_session
      @next_hmac_session += 1_u32
      h
    else
      h = @next_policy_session
      @next_policy_session += 1_u32
      h
    end

    @sessions.push!(TpmSession.new(handle: sess_handle, session_type: sess_type, auth_hash: auth_hash))

    dlen = tpm_alg_digest_len(auth_hash.to_u64)
    nonce_len = if dlen == 0_u64 then 32_u64 else dlen end
    nonce_tpm = rand.csprng_bytes(nonce_len.to_int)
    params = Array[UInt8].new
    push_tpm2b!(mut params, nonce_tpm)

    handles = Array[UInt32].new
    handles.push!(sess_handle)
    if tag == TPM_ST_SESSIONS
      build_tpm_session_response(handles, params, sc)
    else
      full = Array[UInt8].new
      be_push_u32!(mut full, sess_handle)
      push_bytes!(mut full, params)
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, full)
    end
  end

  def handle_nv_define_space!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 20_u64
    pos = 14_u64 # skip authHandle(4)
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end

    # Skip auth (TPM2B_AUTH)
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 2_u64 > cmd_len
    auth_len = be_read_u16(cmd, pos).to_u64
    pos += 2_u64 + auth_len
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 2_u64 > cmd_len

    # Read publicInfo (TPM2B_NV_PUBLIC): nvIndex(4) + nameAlg(2) + attributes(4) + authPolicy(2+N) + dataSize(2)
    pub_len = be_read_u16(cmd, pos).to_u64
    pos += 2_u64
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pub_len < 14_u64 || pos + pub_len > cmd_len

    pub_raw = Array[UInt8].new
    i = 0_u64
    while i < pub_len
      pub_raw.push!(cmd[pos + i])
      i += 1_u64
    end

    nv_idx = be_read_u32(pub_raw, 0_u64)
    name_alg = be_read_u16(pub_raw, 4_u64)
    attrs = be_read_u32(pub_raw, 6_u64)
    pol_len = be_read_u16(pub_raw, 10_u64).to_u64
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_VALUE, empty) if 12_u64 + pol_len + 2_u64 > pub_raw.size
    data_size = be_read_u16(pub_raw, 12_u64 + pol_len).to_u64
    if data_size > 2048_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_NV_SPACE, empty)
    end
    if find_nv_index(nv_idx) >= 0
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_NV_DEFINED, empty)
    end

    nv_buf = Array[UInt8].new
    nv_buf.resize!(data_size)
    @nv_indices.push!(TpmNvIndex.new(
      nv_index: nv_idx,
      name_alg: name_alg,
      attributes: attrs,
      public_raw: take pub_raw,
      data: take nv_buf
    ))

    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  def handle_nv_undefine_space!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 18_u64
    nv_idx = be_read_u32(cmd, 14_u64)
    pos = 18_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
    end

    if find_nv_index(nv_idx) < 0
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_HANDLE, empty)
    end

    kept = Array[TpmNvIndex].new
    i = 0_u64
    while i < @nv_indices.size
      if @nv_indices[i].nv_index != nv_idx
        kept.push!(TpmNvIndex.new(
          nv_index: @nv_indices[i].nv_index,
          name_alg: @nv_indices[i].name_alg,
          attributes: @nv_indices[i].attributes,
          public_raw: copy_bytes(@nv_indices[i].public_raw),
          data: copy_bytes(@nv_indices[i].data)
        ))
      end
      i += 1_u64
    end
    @nv_indices = take kept

    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  def handle_nv_read_public(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 14_u64
    nv_idx = be_read_u32(cmd, 10_u64)
    sc = 1_u64
    if tag == TPM_ST_SESSIONS && cmd_len >= 18_u64
      auth_size = be_read_u32(cmd, 14_u64).to_u64
      if 18_u64 + auth_size <= cmd_len
        sc = count_auth_sessions(cmd, 18_u64, auth_size)
      end
    end

    idx = find_nv_index(nv_idx)
    if idx < 0
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_HANDLE, empty)
    end
    u_idx = idx.to_u64
    nv_name = compute_tpm_name(@nv_indices[u_idx].name_alg, @nv_indices[u_idx].public_raw)

    params = Array[UInt8].new
    push_tpm2b!(mut params, @nv_indices[u_idx].public_raw)
    push_tpm2b!(mut params, nv_name)
    if tag == TPM_ST_SESSIONS
      build_tpm_session_response(Array[UInt32].new, params, sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, params)
    end
  end

  def handle_nv_write!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 22_u64
    nv_idx = be_read_u32(cmd, 14_u64) # handles: authHandle(10..13), nvIndex(14..17)
    pos = 18_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end

    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 2_u64 > cmd_len
    w_len = be_read_u16(cmd, pos).to_u64
    pos += 2_u64
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + w_len + 2_u64 > cmd_len
    w_off = be_read_u16(cmd, pos + w_len).to_u64

    idx = find_nv_index(nv_idx)
    if idx < 0
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_HANDLE, empty)
    end
    u_idx = idx.to_u64
    if !tpm_nv_range_valid?(w_off, w_len, @nv_indices[u_idx].data.size)
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_NV_RANGE, empty)
    end

    i = 0_u64
    while i < w_len
      @nv_indices[u_idx].data[w_off + i] = cmd[pos + i]
      i += 1_u64
    end
    # Mark TPMA_NV_WRITTEN in attributes & public_raw
    new_attrs = @nv_indices[u_idx].attributes | TPMA_NV_WRITTEN
    @nv_indices[u_idx].attributes = new_attrs
    if @nv_indices[u_idx].public_raw.size >= 10_u64
      @nv_indices[u_idx].public_raw[6] = ((new_attrs >> 24_u32) & 0xFF_u32).to_u8
      @nv_indices[u_idx].public_raw[7] = ((new_attrs >> 16_u32) & 0xFF_u32).to_u8
      @nv_indices[u_idx].public_raw[8] = ((new_attrs >> 8_u32) & 0xFF_u32).to_u8
      @nv_indices[u_idx].public_raw[9] = (new_attrs & 0xFF_u32).to_u8
    end

    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  def handle_nv_read(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 22_u64
    nv_idx = be_read_u32(cmd, 14_u64) # handles: authHandle(10..13), nvIndex(14..17)
    pos = 18_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end

    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
    r_size = be_read_u16(cmd, pos).to_u64
    r_off = be_read_u16(cmd, pos + 2_u64).to_u64

    idx = find_nv_index(nv_idx)
    if idx < 0
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_HANDLE, empty)
    end
    u_idx = idx.to_u64
    if !tpm_nv_range_valid?(r_off, r_size, @nv_indices[u_idx].data.size)
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_NV_RANGE, empty)
    end

    slice = Array[UInt8].new
    i = 0_u64
    while i < r_size
      slice.push!(@nv_indices[u_idx].data[r_off + i])
      i += 1_u64
    end
    params = Array[UInt8].new
    push_tpm2b!(mut params, slice)

    if tag == TPM_ST_SESSIONS
      build_tpm_session_response(Array[UInt32].new, params, sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, params)
    end
  end

  def handle_evict_control!(tag: UInt16, cmd: Array[UInt8], cmd_len: UInt64) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd_len < 22_u64
    obj_handle = be_read_u32(cmd, 14_u64) # handles: auth(10..13), objectHandle(14..17)
    pos = 18_u64
    sc = 1_u64
    if tag == TPM_ST_SESSIONS
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
      auth_size = be_read_u32(cmd, pos).to_u64
      pos += 4_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + auth_size > cmd_len
      sc = count_auth_sessions(cmd, pos, auth_size)
      pos += auth_size
    end
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 4_u64 > cmd_len
    pers_handle = be_read_u32(cmd, pos)

    ht_obj = (obj_handle >> 24_u32) & 0xFF_u32
    ht_pers = (pers_handle >> 24_u32) & 0xFF_u32
    if ht_pers != TPM_HT_PERSISTENT
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_VALUE, empty)
    end

    if ht_obj == TPM_HT_TRANSIENT
      src_idx = find_object_index(obj_handle)
      if src_idx < 0
        return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_HANDLE, empty)
      end
      if find_object_index(pers_handle) >= 0
        return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_NV_DEFINED, empty)
      end
      u_src = src_idx.to_u64
      @objects.push!(TpmObject.new(
        handle: pers_handle,
        persistent: true,
        public_area: copy_bytes(@objects[u_src].public_area),
        name: copy_bytes(@objects[u_src].name)
      ))
    elsif ht_obj == TPM_HT_PERSISTENT
      # Evict existing persistent handle
      if find_object_index(obj_handle) < 0
        return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_HANDLE, empty)
      end
      kept = Array[TpmObject].new
      i = 0_u64
      while i < @objects.size
        if @objects[i].handle != obj_handle
          kept.push!(TpmObject.new(
            handle: @objects[i].handle,
            persistent: @objects[i].persistent,
            public_area: copy_bytes(@objects[i].public_area),
            name: copy_bytes(@objects[i].name)
          ))
        end
        i += 1_u64
      end
      @objects = take kept
    else
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_HANDLE, empty)
    end

    if tag == TPM_ST_SESSIONS
      build_tpm_sessions_ok(sc)
    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, empty)
    end
  end

  def handle_get_capability(cmd: Array[UInt8]) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd.size < 22_u64
    cap = be_read_u32(cmd, 10_u64)
    prop = be_read_u32(cmd, 14_u64)
    prop_count = be_read_u32(cmd, 18_u64)

    payload = Array[UInt8].new
    if cap == TPM_CAP_TPM_PROPERTIES
      keys = Array[UInt32].new
      vals = Array[UInt32].new
      # Fixed TPM Properties (0x100..0x12E)
      keys.push!(0x0000_0100_u32); vals.push!(0x322E_3000_u32) # TPM_PT_FAMILY_INDICATOR ("2.0\0")
      keys.push!(0x0000_0101_u32); vals.push!(0_u32)           # TPM_PT_LEVEL
      keys.push!(0x0000_0102_u32); vals.push!(159_u32)         # TPM_PT_REVISION (1.59)
      keys.push!(0x0000_0103_u32); vals.push!(357_u32)         # TPM_PT_DAY_OF_YEAR
      keys.push!(0x0000_0104_u32); vals.push!(2026_u32)        # TPM_PT_YEAR
      keys.push!(0x0000_0105_u32); vals.push!(0x4859_5052_u32) # TPM_PT_MANUFACTURER ("HYPR")
      keys.push!(0x0000_0106_u32); vals.push!(0x4879_7065_u32) # TPM_PT_VENDOR_STRING_1 ("Hype")
      keys.push!(0x0000_0107_u32); vals.push!(0x7269_6F6E_u32) # TPM_PT_VENDOR_STRING_2 ("rion")
      keys.push!(0x0000_0108_u32); vals.push!(0x5450_4D32_u32) # TPM_PT_VENDOR_STRING_3 ("TPM2")
      keys.push!(0x0000_0109_u32); vals.push!(0x0000_0000_u32) # TPM_PT_VENDOR_STRING_4
      keys.push!(0x0000_010A_u32); vals.push!(1_u32)           # TPM_PT_VENDOR_TPM_TYPE
      keys.push!(0x0000_010B_u32); vals.push!(0x0001_0000_u32) # TPM_PT_FIRMWARE_VERSION_1 (1.0)
      keys.push!(0x0000_010C_u32); vals.push!(0x0000_0001_u32) # TPM_PT_FIRMWARE_VERSION_2
      keys.push!(0x0000_010D_u32); vals.push!(1024_u32)        # TPM_PT_INPUT_BUFFER
      keys.push!(0x0000_010E_u32); vals.push!(3_u32)           # TPM_PT_HR_TRANSIENT_MIN
      keys.push!(0x0000_010F_u32); vals.push!(7_u32)           # TPM_PT_HR_PERSISTENT_MIN
      keys.push!(0x0000_0110_u32); vals.push!(3_u32)           # TPM_PT_HR_LOADED_MIN
      keys.push!(0x0000_0111_u32); vals.push!(64_u32)          # TPM_PT_ACTIVE_SESSIONS_MAX
      keys.push!(0x0000_0112_u32); vals.push!(24_u32)          # TPM_PT_PCR_COUNT
      keys.push!(0x0000_0113_u32); vals.push!(3_u32)           # TPM_PT_PCR_SELECT_MIN
      keys.push!(0x0000_0114_u32); vals.push!(0x0000_FFFF_u32) # TPM_PT_CONTEXT_GAP_MAX
      keys.push!(0x0000_0116_u32); vals.push!(0x0000_000B_u32) # TPM_PT_CONTEXT_HASH (SHA256)
      keys.push!(0x0000_0117_u32); vals.push!(0x0000_0006_u32) # TPM_PT_CONTEXT_SYM (AES)
      keys.push!(0x0000_0118_u32); vals.push!(128_u32)         # TPM_PT_CONTEXT_SYM_SIZE
      keys.push!(0x0000_0119_u32); vals.push!(255_u32)         # TPM_PT_ORDERLY_COUNT
      keys.push!(0x0000_011E_u32); vals.push!(TPM_CRB_DATA_SIZE) # TPM_PT_MAX_COMMAND_SIZE
      keys.push!(0x0000_011F_u32); vals.push!(TPM_CRB_DATA_SIZE) # TPM_PT_MAX_RESPONSE_SIZE
      keys.push!(0x0000_0120_u32); vals.push!(32_u32)          # TPM_PT_MAX_DIGEST
      keys.push!(0x0000_0121_u32); vals.push!(1024_u32)        # TPM_PT_MAX_OBJECT_CONTEXT
      keys.push!(0x0000_0122_u32); vals.push!(256_u32)         # TPM_PT_MAX_SESSION_CONTEXT
      keys.push!(0x0000_0123_u32); vals.push!(1_u32)           # TPM_PT_PS_FAMILY_INDICATOR (PC Client)
      keys.push!(0x0000_0124_u32); vals.push!(0_u32)           # TPM_PT_PS_LEVEL
      keys.push!(0x0000_0125_u32); vals.push!(0x0000_0104_u32) # TPM_PT_PS_REVISION (1.04)
      keys.push!(0x0000_0126_u32); vals.push!(357_u32)         # TPM_PT_PS_DAY_OF_YEAR
      keys.push!(0x0000_0127_u32); vals.push!(2026_u32)        # TPM_PT_PS_YEAR
      keys.push!(0x0000_0128_u32); vals.push!(128_u32)         # TPM_PT_SPLIT_MAX
      keys.push!(0x0000_0129_u32); vals.push!(24_u32)          # TPM_PT_TOTAL_COMMANDS
      keys.push!(0x0000_012A_u32); vals.push!(24_u32)          # TPM_PT_LIBRARY_COMMANDS
      keys.push!(0x0000_012B_u32); vals.push!(0_u32)           # TPM_PT_VENDOR_COMMANDS
      keys.push!(0x0000_012C_u32); vals.push!(2048_u32)        # TPM_PT_NV_BUFFER_MAX
      keys.push!(0x0000_012D_u32); vals.push!(0_u32)           # TPM_PT_MODES
      keys.push!(0x0000_012E_u32); vals.push!(1024_u32)        # TPM_PT_MAX_CAP_BUFFER

      # Variable TPM Properties (0x200..0x214)
      perm_flags: UInt32 = if @disable_clear then 0x0000_0100_u32 else 0_u32 end
      tr_cnt = count_objects_by_persistence(false)
      ps_cnt = count_objects_by_persistence(true)
      tr_avail: UInt32 = if tr_cnt < 32_u32 then 32_u32 - tr_cnt else 0_u32 end
      ps_avail: UInt32 = if ps_cnt < 32_u32 then 32_u32 - ps_cnt else 0_u32 end
      sess_cnt = @sessions.size.to_u32
      sess_avail: UInt32 = if sess_cnt < 64_u32 then 64_u32 - sess_cnt else 0_u32 end

      keys.push!(0x0000_0200_u32); vals.push!(perm_flags)           # TPM_PT_PERMANENT
      keys.push!(0x0000_0201_u32); vals.push!(@startup_clear)       # TPM_PT_STARTUP_CLEAR
      keys.push!(0x0000_0202_u32); vals.push!(@nv_indices.size.to_u32) # TPM_PT_HR_NV_INDEX
      keys.push!(0x0000_0203_u32); vals.push!(tr_cnt)               # TPM_PT_HR_LOADED
      keys.push!(0x0000_0204_u32); vals.push!(tr_avail)             # TPM_PT_HR_LOADED_AVAIL
      keys.push!(0x0000_0205_u32); vals.push!(sess_cnt)             # TPM_PT_HR_ACTIVE
      keys.push!(0x0000_0206_u32); vals.push!(sess_avail)           # TPM_PT_HR_ACTIVE_AVAIL
      keys.push!(0x0000_0207_u32); vals.push!(tr_avail)             # TPM_PT_HR_TRANSIENT_AVAIL
      keys.push!(0x0000_0208_u32); vals.push!(ps_cnt)               # TPM_PT_HR_PERSISTENT
      keys.push!(0x0000_0209_u32); vals.push!(ps_avail)             # TPM_PT_HR_PERSISTENT_AVAIL
      keys.push!(0x0000_020A_u32); vals.push!(0_u32)                # TPM_PT_NV_COUNTERS
      keys.push!(0x0000_020B_u32); vals.push!(16_u32)               # TPM_PT_NV_COUNTERS_AVAIL
      keys.push!(0x0000_020C_u32); vals.push!(0_u32)                # TPM_PT_ALGORITHM_SET
      keys.push!(0x0000_020D_u32); vals.push!(2_u32)                # TPM_PT_LOADED_CURVES
      keys.push!(0x0000_020E_u32); vals.push!(@lockout_counter)     # TPM_PT_LOCKOUT_COUNTER
      keys.push!(0x0000_020F_u32); vals.push!(32_u32)               # TPM_PT_MAX_AUTH_FAIL
      keys.push!(0x0000_0210_u32); vals.push!(7200_u32)             # TPM_PT_LOCKOUT_INTERVAL
      keys.push!(0x0000_0211_u32); vals.push!(7200_u32)             # TPM_PT_LOCKOUT_RECOVERY
      keys.push!(0x0000_0212_u32); vals.push!(0_u32)                # TPM_PT_NV_WRITE_RECOVERY
      keys.push!(0x0000_0213_u32); vals.push!(0_u32)                # TPM_PT_AUDIT_COUNTER_0
      keys.push!(0x0000_0214_u32); vals.push!(0_u32)                # TPM_PT_AUDIT_COUNTER_1

      matched_k = Array[UInt32].new
      matched_v = Array[UInt32].new
      more_data: UInt8 = 0_u8
      i = 0_u64
      while i < keys.size
        if keys[i] >= prop
          if matched_k.size.to_u32 < prop_count
            matched_k.push!(keys[i])
            matched_v.push!(vals[i])
          else
            more_data = 1_u8
          end
        end
        i += 1_u64
      end

      payload.push!(more_data)
      be_push_u32!(mut payload, cap)
      be_push_u32!(mut payload, matched_k.size.to_u32)
      j = 0_u64
      while j < matched_k.size
        push_pt!(mut payload, matched_k[j], matched_v[j])
        j += 1_u64
      end
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, payload)

    elsif cap == TPM_CAP_PCRS
      payload.push!(0_u8) # moreData = NO
      be_push_u32!(mut payload, cap)
      be_push_u32!(mut payload, 1_u32) # 1 active PCR bank (SHA-256)
      be_push_u16!(mut payload, TPM_ALG_SHA256)
      payload.push!(3_u8) # sizeofSelect = 3 (24 PCRs)
      payload.push!(0xFF_u8)
      payload.push!(0xFF_u8)
      payload.push!(0xFF_u8)
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, payload)

    elsif cap == TPM_CAP_ALGS
      algs = Array[UInt16].new
      aprops = Array[UInt32].new
      algs.push!(TPM_ALG_RSA);       aprops.push!(0x0000_0001_u32) # asymmetric
      algs.push!(TPM_ALG_SHA1);      aprops.push!(0x0000_0004_u32) # hash
      algs.push!(TPM_ALG_HMAC);      aprops.push!(0x0000_0004_u32) # hash/signing
      algs.push!(TPM_ALG_AES);       aprops.push!(0x0000_0002_u32) # symmetric
      algs.push!(TPM_ALG_KEYEDHASH); aprops.push!(0x0000_000C_u32) # hash | object
      algs.push!(TPM_ALG_SHA256);    aprops.push!(0x0000_0004_u32) # hash
      algs.push!(TPM_ALG_SHA384);    aprops.push!(0x0000_0004_u32) # hash
      algs.push!(TPM_ALG_RSASSA);    aprops.push!(0x0000_0101_u32) # asymmetric | signing
      algs.push!(TPM_ALG_OAEP);      aprops.push!(0x0000_0201_u32) # asymmetric | encrypting
      algs.push!(TPM_ALG_ECDSA);     aprops.push!(0x0000_0101_u32) # asymmetric | signing
      algs.push!(TPM_ALG_ECC);       aprops.push!(0x0000_0009_u32) # asymmetric | object
      algs.push!(TPM_ALG_CFB);       aprops.push!(0x0000_0202_u32) # symmetric | encrypting

      m_algs = Array[UInt16].new
      m_props = Array[UInt32].new
      more_a: UInt8 = 0_u8
      ai = 0_u64
      while ai < algs.size
        if algs[ai].to_u32 >= prop
          if m_algs.size.to_u32 < prop_count
            m_algs.push!(algs[ai])
            m_props.push!(aprops[ai])
          else
            more_a = 1_u8
          end
        end
        ai += 1_u64
      end
      payload.push!(more_a)
      be_push_u32!(mut payload, cap)
      be_push_u32!(mut payload, m_algs.size.to_u32)
      aj = 0_u64
      while aj < m_algs.size
        be_push_u16!(mut payload, m_algs[aj])
        be_push_u32!(mut payload, m_props[aj])
        aj += 1_u64
      end
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, payload)

    elsif cap == TPM_CAP_HANDLES
      ht = (prop >> 24_u32) & 0xFF_u32
      all_h = Array[UInt32].new
      if ht == TPM_HT_TRANSIENT
        i = 0_u64
        while i < @objects.size
          if !@objects[i].persistent
            all_h.push!(@objects[i].handle)
          end
          i += 1_u64
        end
      elsif ht == TPM_HT_PERSISTENT
        i = 0_u64
        while i < @objects.size
          if @objects[i].persistent
            all_h.push!(@objects[i].handle)
          end
          i += 1_u64
        end
      elsif ht == TPM_HT_NV_INDEX
        i = 0_u64
        while i < @nv_indices.size
          all_h.push!(@nv_indices[i].nv_index)
          i += 1_u64
        end
      elsif ht == TPM_HT_HMAC_SESSION || ht == TPM_HT_POLICY_SESSION
        i = 0_u64
        while i < @sessions.size
          if ((@sessions[i].handle >> 24_u32) & 0xFF_u32) == ht
            all_h.push!(@sessions[i].handle)
          end
          i += 1_u64
        end
      elsif ht == TPM_HT_PCR
        p = 0_u32
        while p < 24_u32
          all_h.push!(p)
          p += 1_u32
        end
      end

      sort_u32_asc!(mut all_h)
      matched_h = Array[UInt32].new
      more_h: UInt8 = 0_u8
      hi = 0_u64
      while hi < all_h.size
        if all_h[hi] >= prop
          if matched_h.size.to_u32 < prop_count
            matched_h.push!(all_h[hi])
          else
            more_h = 1_u8
          end
        end
        hi += 1_u64
      end

      payload.push!(more_h)
      be_push_u32!(mut payload, cap)
      be_push_u32!(mut payload, matched_h.size.to_u32)
      hj = 0_u64
      while hj < matched_h.size
        be_push_u32!(mut payload, matched_h[hj])
        hj += 1_u64
      end
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, payload)

    elsif cap == TPM_CAP_COMMANDS
      # Supported TPMA_CC entries in ascending commandIndex order (cHandles in bits 27:25, rHandle bit 28)
      all_cc = Array[UInt32].new
      all_cc.push!(TPM_CC_EVICT_CONTROL | 0x0400_0000_u32)         # cHandles = 2
      all_cc.push!(TPM_CC_HIERARCHY_CONTROL | 0x0200_0000_u32)     # cHandles = 1
      all_cc.push!(TPM_CC_NV_UNDEFINE_SPACE | 0x0400_0000_u32)     # cHandles = 2
      all_cc.push!(TPM_CC_CLEAR | 0x0200_0000_u32)                 # cHandles = 1
      all_cc.push!(TPM_CC_CLEAR_CONTROL | 0x0200_0000_u32)         # cHandles = 1
      all_cc.push!(TPM_CC_HIERARCHY_CHANGE_AUTH | 0x0200_0000_u32) # cHandles = 1
      all_cc.push!(TPM_CC_NV_DEFINE_SPACE | 0x0200_0000_u32)       # cHandles = 1
      all_cc.push!(TPM_CC_CREATE_PRIMARY | 0x1200_0000_u32)        # cHandles = 1, rHandle = 1
      all_cc.push!(TPM_CC_NV_WRITE | 0x0400_0000_u32)              # cHandles = 2
      all_cc.push!(TPM_CC_DA_LOCK_RESET | 0x0200_0000_u32)         # cHandles = 1
      all_cc.push!(TPM_CC_SELF_TEST)
      all_cc.push!(TPM_CC_STARTUP)
      all_cc.push!(TPM_CC_SHUTDOWN)
      all_cc.push!(TPM_CC_STIR_RANDOM)
      all_cc.push!(TPM_CC_NV_READ | 0x0400_0000_u32)               # cHandles = 2
      all_cc.push!(TPM_CC_FLUSH_CONTEXT)
      all_cc.push!(TPM_CC_NV_READ_PUBLIC | 0x0200_0000_u32)        # cHandles = 1
      all_cc.push!(TPM_CC_READ_PUBLIC | 0x0200_0000_u32)           # cHandles = 1
      all_cc.push!(TPM_CC_START_AUTH_SESSION | 0x1400_0000_u32)    # cHandles = 2, rHandle = 1
      all_cc.push!(TPM_CC_GET_CAPABILITY)
      all_cc.push!(TPM_CC_GET_RANDOM)
      all_cc.push!(TPM_CC_GET_TEST_RESULT)
      all_cc.push!(TPM_CC_PCR_READ)
      all_cc.push!(TPM_CC_PCR_EXTEND | 0x0200_0000_u32)            # cHandles = 1

      matched_cc = Array[UInt32].new
      more_cc: UInt8 = 0_u8
      ci = 0_u64
      while ci < all_cc.size
        idx_code = all_cc[ci] & 0x0000_FFFF_u32
        if idx_code >= prop
          if matched_cc.size.to_u32 < prop_count
            matched_cc.push!(all_cc[ci])
          else
            more_cc = 1_u8
          end
        end
        ci += 1_u64
      end

      payload.push!(more_cc)
      be_push_u32!(mut payload, cap)
      be_push_u32!(mut payload, matched_cc.size.to_u32)
      cj = 0_u64
      while cj < matched_cc.size
        be_push_u32!(mut payload, matched_cc[cj])
        cj += 1_u64
      end
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, payload)

    elsif cap == TPM_CAP_PCR_PROPERTIES
      # TPML_TAGGED_PCR_PROPERTY: tag(4) + sizeofSelect(1=3) + select(3)
      tags = Array[UInt32].new
      s0 = Array[UInt8].new
      s1 = Array[UInt8].new
      s2 = Array[UInt8].new
      # 0x00 TPM_PT_PCR_SAVE (PCR 0..15)
      tags.push!(0_u32); s0.push!(0xFF_u8); s1.push!(0xFF_u8); s2.push!(0x00_u8)
      # 0x01 TPM_PT_PCR_EXTEND_L0 (PCR 0..16, 23)
      tags.push!(1_u32); s0.push!(0xFF_u8); s1.push!(0xFF_u8); s2.push!(0x81_u8)
      # 0x02 TPM_PT_PCR_RESET_L0 (PCR 16, 23)
      tags.push!(2_u32); s0.push!(0x00_u8); s1.push!(0x00_u8); s2.push!(0x81_u8)
      # 0x03 TPM_PT_PCR_EXTEND_L1 (PCR 0..16, 20, 23)
      tags.push!(3_u32); s0.push!(0xFF_u8); s1.push!(0xFF_u8); s2.push!(0x91_u8)
      # 0x04 TPM_PT_PCR_RESET_L1 (PCR 16, 23)
      tags.push!(4_u32); s0.push!(0x00_u8); s1.push!(0x00_u8); s2.push!(0x81_u8)
      # 0x05 TPM_PT_PCR_EXTEND_L2 (PCR 0..22, 23)
      tags.push!(5_u32); s0.push!(0xFF_u8); s1.push!(0xFF_u8); s2.push!(0xFF_u8)
      # 0x06 TPM_PT_PCR_RESET_L2 (PCR 16, 20..23)
      tags.push!(6_u32); s0.push!(0x00_u8); s1.push!(0x00_u8); s2.push!(0xF1_u8)

      m_idx = Array[UInt64].new
      more_p: UInt8 = 0_u8
      pi = 0_u64
      while pi < tags.size
        if tags[pi] >= prop
          if m_idx.size.to_u32 < prop_count
            m_idx.push!(pi)
          else
            more_p = 1_u8
          end
        end
        pi += 1_u64
      end
      payload.push!(more_p)
      be_push_u32!(mut payload, cap)
      be_push_u32!(mut payload, m_idx.size.to_u32)
      pj = 0_u64
      while pj < m_idx.size
        k = m_idx[pj]
        be_push_u32!(mut payload, tags[k])
        payload.push!(3_u8)
        payload.push!(s0[k])
        payload.push!(s1[k])
        payload.push!(s2[k])
        pj += 1_u64
      end
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, payload)

    elsif cap == TPM_CAP_ECC_CURVES
      curves = Array[UInt16].new
      curves.push!(TPM_ECC_NIST_P256)
      curves.push!(TPM_ECC_NIST_P384)
      m_curves = Array[UInt16].new
      more_e: UInt8 = 0_u8
      ei = 0_u64
      while ei < curves.size
        if curves[ei].to_u32 >= prop
          if m_curves.size.to_u32 < prop_count
            m_curves.push!(curves[ei])
          else
            more_e = 1_u8
          end
        end
        ei += 1_u64
      end
      payload.push!(more_e)
      be_push_u32!(mut payload, cap)
      be_push_u32!(mut payload, m_curves.size.to_u32)
      ej = 0_u64
      while ej < m_curves.size
        be_push_u16!(mut payload, m_curves[ej])
        ej += 1_u64
      end
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, payload)

    else
      build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_VALUE, empty)
    end
  end

  def handle_pcr_read(cmd: Array[UInt8]) -> Array[UInt8]
    empty = Array[UInt8].new
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if cmd.size < 14_u64
    count = be_read_u32(cmd, 10_u64).to_u64
    return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_VALUE, empty) if count == 0_u64 || count > 8_u64

    pos = 14_u64
    out_algs = Array[UInt16].new
    out_s0 = Array[UInt8].new
    out_s1 = Array[UInt8].new
    out_s2 = Array[UInt8].new
    digests = Array[Array[UInt8]].new

    bi = 0_u64
    while bi < count
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_COMMAND_SIZE, empty) if pos + 3_u64 > cmd.size
      alg = be_read_u16(cmd, pos)
      sel_size = cmd[pos + 2_u64].to_u64
      pos += 3_u64
      return build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_VALUE, empty) if sel_size > 4_u64 || pos + sel_size > cmd.size

      sel0: UInt8 = if sel_size >= 1_u64 then cmd[pos] else 0_u8 end
      sel1: UInt8 = if sel_size >= 2_u64 then cmd[pos + 1_u64] else 0_u8 end
      sel2: UInt8 = if sel_size >= 3_u64 then cmd[pos + 2_u64] else 0_u8 end
      pos += sel_size

      out_algs.push!(alg)
      if alg == TPM_ALG_SHA256 || alg == TPM_ALG_SHA1
        out_s0.push!(sel0)
        out_s1.push!(sel1)
        out_s2.push!(sel2)
        idx = 0_u64
        while idx < 24_u64
          byte_val = if idx < 8_u64 then sel0 elsif idx < 16_u64 then sel1 else sel2 end
          bit = (1_u8 << (idx % 8_u64).to_u8)
          if (byte_val & bit) != 0_u8 && digests.size < 8_u64
            if alg == TPM_ALG_SHA256
              digests.push!(copy_bytes(@pcrs_sha256[idx]))
            else
              digests.push!(copy_bytes(@pcrs_sha1[idx]))
            end
          end
          idx += 1_u64
        end
      else
        out_s0.push!(0_u8)
        out_s1.push!(0_u8)
        out_s2.push!(0_u8)
      end
      bi += 1_u64
    end

    payload = Array[UInt8].new
    be_push_u32!(mut payload, @pcr_update_counter)
    # pcrSelectionOut (TPML_PCR_SELECTION)
    be_push_u32!(mut payload, out_algs.size.to_u32)
    si = 0_u64
    while si < out_algs.size
      be_push_u16!(mut payload, out_algs[si])
      payload.push!(3_u8)
      payload.push!(out_s0[si])
      payload.push!(out_s1[si])
      payload.push!(out_s2[si])
      si += 1_u64
    end
    # pcrValues (TPML_DIGEST)
    be_push_u32!(mut payload, digests.size.to_u32)
    di = 0_u64
    while di < digests.size
      push_tpm2b!(mut payload, digests[di])
      di += 1_u64
    end
    build_tpm_response(TPM_ST_NO_SESSIONS, TPM_RC_SUCCESS, payload)
  end

  # ==========================================================================
  # CRB Dynamic Buffer Execution & Register Access (32-bit & 64-bit)
  # ==========================================================================

  def resolve_crb_buf_offset(pa: UInt64) -> UInt64
    if @base_gpa <= UInt64::MAX - 4096_u64 && tpm_crb_pa_in_window?(pa, @base_gpa)
      tpm_crb_pa_to_buf_offset(pa, @base_gpa)
    else
      0_u64
    end
  end

  # Execute command currently staged in CRB buffer at @cmd_pa and write response to @rsp_pa
  def execute_crb_buffer!
    cmd_off = resolve_crb_buf_offset(@cmd_pa)
    rsp_off = resolve_crb_buf_offset(@rsp_pa)
    max_cmd_avail = if cmd_off < @data_buf.size then @data_buf.size - cmd_off else 0_u64 end
    cmd_limit = if @cmd_size.to_u64 < max_cmd_avail then @cmd_size.to_u64 else max_cmd_avail end
    return if cmd_limit < 10_u64

    cmd_size = be_read_u32(@data_buf, cmd_off + 2_u64).to_u64
    copy_len = if cmd_size <= cmd_limit then cmd_size else cmd_limit end
    cmd = Array[UInt8].new
    i = 0_u64
    while i < copy_len
      cmd.push!(@data_buf[cmd_off + i])
      i += 1_u64
    end

    rsp = execute_command!(cmd)
    max_rsp_avail = if rsp_off < @data_buf.size then @data_buf.size - rsp_off else 0_u64 end
    rsp_limit = if @rsp_size.to_u64 < max_rsp_avail then @rsp_size.to_u64 else max_rsp_avail end
    j = 0_u64
    while j < rsp.size && j < rsp_limit
      @data_buf[rsp_off + j] = rsp[j]
      j += 1_u64
    end
  end

  def read_crb_reg32(loc: UInt8, reg: UInt64) -> UInt32
    if reg == CRB_LOC_STATE
      assigned: UInt32 = if @locality_granted then 0x02_u32 else 0x00_u32 end
      0x81_u32 | assigned | ((@active_locality.to_u32 & 7_u32) << 2_u32)
    elsif reg == CRB_LOC_STS
      if @locality_granted && loc == @active_locality then 0x01_u32 else 0x00_u32 end
    elsif reg == CRB_INTF_ID
      TPM_CRB_INTF_ID_VAL
    elsif reg == CRB_INTF_ID_HI
      TPM_HYPERION_VID
    elsif reg == CRB_CTRL_REQ
      0_u32 # Transitions complete synchronously
    elsif reg == CRB_CTRL_STS
      if @idle then 0x02_u32 else 0x00_u32 end
    elsif reg == CRB_CTRL_CANCEL
      0_u32
    elsif reg == CRB_CTRL_START
      0_u32 # Execution finishes synchronously
    elsif reg == CRB_CTRL_INT_ENABLE
      @ctrl_int_enable
    elsif reg == CRB_CTRL_INT_STS
      @ctrl_int_sts
    elsif reg == CRB_CTRL_CMD_SIZE
      @cmd_size
    elsif reg == CRB_CTRL_CMD_PA_LO
      (@cmd_pa & 0xFFFF_FFFF_u64).to_u32
    elsif reg == CRB_CTRL_CMD_PA_HI
      ((@cmd_pa >> 32_u64) & 0xFFFF_FFFF_u64).to_u32
    elsif reg == CRB_CTRL_RSP_SIZE
      @rsp_size
    elsif reg == CRB_CTRL_RSP_PA_LO
      (@rsp_pa & 0xFFFF_FFFF_u64).to_u32
    elsif reg == CRB_CTRL_RSP_PA_HI
      ((@rsp_pa >> 32_u64) & 0xFFFF_FFFF_u64).to_u32
    else
      0_u32
    end
  end

  def write_crb_reg32!(loc: UInt8, reg: UInt64, v32: UInt32)
    if reg == CRB_LOC_CTRL
      if (v32 & 0x01_u32) != 0_u32
        @active_locality = loc
        @locality_granted = true
      elsif (v32 & 0x02_u32) != 0_u32
        @locality_granted = false
      end
    elsif reg == CRB_CTRL_REQ
      if (v32 & 0x01_u32) != 0_u32
        @idle = false
      elsif (v32 & 0x02_u32) != 0_u32
        @idle = true
      end
    elsif reg == CRB_CTRL_START
      if (v32 & 0x01_u32) != 0_u32
        execute_crb_buffer!
      end
    elsif reg == CRB_CTRL_INT_ENABLE
      @ctrl_int_enable = v32
    elsif reg == CRB_CTRL_INT_STS
      @ctrl_int_sts = @ctrl_int_sts & (v32 ^ 0xFFFF_FFFF_u32)
    elsif reg == CRB_CTRL_CMD_SIZE
      @cmd_size = if v32 == 0_u32 || v32 > TPM_CRB_DATA_SIZE then TPM_CRB_DATA_SIZE else v32 end
    elsif reg == CRB_CTRL_CMD_PA_LO
      @cmd_pa = (@cmd_pa & 0xFFFF_FFFF_0000_0000_u64) | v32.to_u64
    elsif reg == CRB_CTRL_CMD_PA_HI
      @cmd_pa = (@cmd_pa & 0x0000_0000_FFFF_FFFF_u64) | (v32.to_u64 << 32_u64)
    elsif reg == CRB_CTRL_RSP_SIZE
      @rsp_size = if v32 == 0_u32 || v32 > TPM_CRB_DATA_SIZE then TPM_CRB_DATA_SIZE else v32 end
    elsif reg == CRB_CTRL_RSP_PA_LO
      @rsp_pa = (@rsp_pa & 0xFFFF_FFFF_0000_0000_u64) | v32.to_u64
    elsif reg == CRB_CTRL_RSP_PA_HI
      @rsp_pa = (@rsp_pa & 0x0000_0000_FFFF_FFFF_u64) | (v32.to_u64 << 32_u64)
    end
  end

  # MMIO Read (CRB default with 8/16/32/64-bit access, plus TIS compatibility mode)
  pub def mmio_read(addr: UInt64, len: UInt32) -> UInt64
    return 0_u64 unless contains?(addr)
    off = addr - @base_gpa
    return 0_u64 if off >= 20480_u64
    loc = tpm_locality(off).to_u8
    reg = tpm_reg_offset(off)

    if @tis_mode
      return tis_read(loc, reg, len)
    end

    # CRB Data Buffer (0x80..0xFFF)
    if reg >= CRB_DATA_BUFFER
      d_off = tpm_crb_data_offset(reg)
      n = if len > 8_u32 then 8_u64 else len.to_u64 end
      acc = 0_u64
      i = 0_u64
      while i < n && (d_off + i) < @data_buf.size
        acc = acc | (@data_buf[d_off + i].to_u64 << (i * 8_u64))
        i += 1_u64
      end
      return acc
    end

    aligned = reg & 0xFFFF_FFFC_u64
    shift = (reg & 3_u64) * 8_u64
    lo = read_crb_reg32(loc, aligned).to_u64
    if len == 8_u32 && shift == 0_u64
      hi = read_crb_reg32(loc, aligned + 4_u64).to_u64
      lo | (hi << 32_u64)
    elsif len == 1_u32
      (lo >> shift) & 0xFF_u64
    elsif len == 2_u32
      (lo >> shift) & 0xFFFF_u64
    else
      (lo >> shift) & 0xFFFF_FFFF_u64
    end
  end

  def tis_read(loc: UInt8, reg: UInt64, len: UInt32) -> UInt64
    if reg == TIS_ACCESS
      active: UInt32 = if @locality_granted && loc == @active_locality then 0x20_u32 else 0x00_u32 end
      (0x81_u32 | active).to_u64
    elsif reg == TIS_STS
      avail: UInt32 = if @tis_fifo_out_pos < @tis_fifo_out.size then 0x10_u32 else 0x00_u32 end
      (@tis_sts | avail | 0x0040_0000_u32).to_u64 # burstCount >= 64
    elsif reg == TIS_DID_VID
      TPM_HYPERION_VID.to_u64
    elsif reg == TIS_DATA_FIFO
      n = if len == 0_u32 then 1_u64 elsif len > 4_u32 then 4_u64 else len.to_u64 end
      acc = 0_u64
      i = 0_u64
      while i < n
        b = if @tis_fifo_out_pos < @tis_fifo_out.size
          v = @tis_fifo_out[@tis_fifo_out_pos]
          @tis_fifo_out_pos += 1_u64
          v
        else
          0_u8
        end
        acc = acc | (b.to_u64 << (i * 8_u64))
        i += 1_u64
      end
      if @tis_fifo_out_pos >= @tis_fifo_out.size
        @tis_sts = @tis_sts & (0x10_u32 ^ 0xFFFF_FFFF_u32)
      end
      acc
    else
      0_u64
    end
  end

  # MMIO Write (CRB default with 8/16/32/64-bit access, plus TIS compatibility mode)
  pub def mmio_write!(addr: UInt64, len: UInt32, val: UInt64)
    return unless contains?(addr)
    off = addr - @base_gpa
    return if off >= 20480_u64
    loc = tpm_locality(off).to_u8
    reg = tpm_reg_offset(off)

    if @tis_mode
      tis_write!(loc, reg, val)
      return
    end

    # CRB Data Buffer (0x80..0xFFF)
    if reg >= CRB_DATA_BUFFER
      d_off = tpm_crb_data_offset(reg)
      n = if len > 8_u32 then 8_u64 else len.to_u64 end
      i = 0_u64
      while i < n && (d_off + i) < @data_buf.size
        @data_buf[d_off + i] = ((val >> (i * 8_u64)) & 0xFF_u64).to_u8
        i += 1_u64
      end
      return
    end

    aligned = reg & 0xFFFF_FFFC_u64
    if len == 8_u32 && (reg & 3_u64) == 0_u64
      write_crb_reg32!(loc, aligned, (val & 0xFFFF_FFFF_u64).to_u32)
      write_crb_reg32!(loc, aligned + 4_u64, ((val >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
    else
      write_crb_reg32!(loc, aligned, (val & 0xFFFF_FFFF_u64).to_u32)
    end
  end

  def tis_write!(loc: UInt8, reg: UInt64, val: UInt64)
    v32 = (val & 0xFFFF_FFFF_u64).to_u32
    if reg == TIS_ACCESS
      if (v32 & 0x02_u32) != 0_u32
        @active_locality = loc
        @locality_granted = true
      elsif (v32 & 0x20_u32) != 0_u32
        @locality_granted = false
      end
    elsif reg == TIS_STS
      if (v32 & 0x40_u32) != 0_u32
        # commandReady
        @tis_fifo_in.resize!(0_u64)
        @tis_fifo_out.resize!(0_u64)
        @tis_fifo_out_pos = 0_u64
        @tis_sts = 0xC8_u32 # stsValid | commandReady | expect
      elsif (v32 & 0x20_u32) != 0_u32
        # tpmGo
        @tis_fifo_out = execute_command!(@tis_fifo_in)
        @tis_fifo_out_pos = 0_u64
        @tis_fifo_in.resize!(0_u64)
        @tis_sts = 0x90_u32 # stsValid | dataAvail
      end
    elsif reg == TIS_DATA_FIFO
      @tis_fifo_in.push!((val & 0xFF_u64).to_u8)
    end
  end

  pub def tis_fifo_pop! -> UInt8
    if @tis_fifo_out_pos < @tis_fifo_out.size
      b = @tis_fifo_out[@tis_fifo_out_pos]
      @tis_fifo_out_pos += 1_u64
      b
    else
      0_u8
    end
  end
end
