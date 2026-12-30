# Hyperion — Pure Demantoid Jailer, Strict Sandboxing & Device-Process Isolation
#
# Implements Stage 1 Security features:
# - SEC-01: Jailer & Strict Sandboxing — device-driven seccomp-bpf BPF instruction
#   program generator (with formally verified jump/filter bounds), Landlock path
#   ruleset builder, and Linux namespace / chroot / privilege-drop execution planner.
# - SEC-04: Device-Process Isolation — unprivileged worker sandbox manifests &
#   vhost-user Unix socket privilege boundary enforcement.

module HyperionJailer

import std.os.sys as sys
import std.os.ffi as ffi

# ============================================================================
# Linux Kernel FFI for Live seccomp-bpf, Landlock, rlimit & fork/waitpid
# ============================================================================

pub const PR_SET_NO_NEW_PRIVS: Int32      = 38_i32
pub const SYS_SECCOMP_NR: Int64           = 317
pub const SECCOMP_SET_MODE_FILTER: UInt64 = 1_u64
pub const SYS_LANDLOCK_CREATE_RULESET: Int64 = 444
pub const SYS_LANDLOCK_ADD_RULE: Int64       = 445
pub const SYS_LANDLOCK_RESTRICT_SELF: Int64  = 446
pub const LANDLOCK_RULE_PATH_BENEATH: UInt64 = 1_u64
pub const O_PATH_CLOEXEC: Int32              = 0x280000_i32 # O_PATH (010000000) | O_CLOEXEC (02000000)
pub const RLIMIT_CORE: Int32                 = 4_i32
pub const RLIMIT_NOFILE: Int32               = 7_i32
pub const SYS_GETPID: UInt32                 = 39_u32

#[repr(C)]
struct SockFprog
  len: UInt16
  pad0: UInt16
  pad1: UInt32
  filter: RawPtr
end

#[repr(C)]
struct JailRlimit
  rlim_cur: UInt64
  rlim_max: UInt64
end

#[repr(C)]
struct LandlockRulesetAttr
  handled_access_fs: UInt64
end

#[repr(C)]
struct WaitStatusBox
  status: Int32
end

extern_spec("libc")
  def jailer_c_prctl(option: Int32, a2: UInt64, a3: UInt64, a4: UInt64, a5: UInt64) -> Int32 as "prctl"
  def jailer_c_seccomp(nr: Int64, op: UInt64, flags: UInt64, mut prog: SockFprog) -> Int64 as "syscall"
  def jailer_c_ll_create(nr: Int64, mut attr: LandlockRulesetAttr, size: UInt64, flags: UInt32) -> Int64 as "syscall"
  def jailer_c_ll_add(nr: Int64, ruleset_fd: Int32, rule_type: UInt64, rule_attr: RawPtr, flags: UInt32) -> Int64 as "syscall"
  def jailer_c_ll_restrict(nr: Int64, ruleset_fd: Int32, flags: UInt32) -> Int64 as "syscall"
  def jailer_c_raw_syscall0(nr: Int64) -> Int64 as "syscall"
  def jailer_c_setrlimit(resource: Int32, mut rlim: JailRlimit) -> Int32 as "setrlimit"
  def jailer_c_fork -> Int32 as "fork"
  def jailer_c_waitpid(pid: Int32, mut st: WaitStatusBox, options: Int32) -> Int32 as "waitpid"
  def jailer_c_exit(code: Int32) as "_exit"
  def jailer_c_open(path: ffi.CStr, flags: Int32) -> Int32 as "open"
  def jailer_c_close(fd: Int32) -> Int32 as "close"
end

# ============================================================================
# Linux seccomp-bpf, Landlock & Namespace Constants
# ============================================================================

pub const AUDIT_ARCH_X86_64: UInt32  = 0xC000_003E_u32
pub const AUDIT_ARCH_AARCH64: UInt32 = 0xC000_00B7_u32

# Classic BPF instruction opcodes (Linux <linux/filter.h>)
pub const BPF_LD: UInt16  = 0x00_u16
pub const BPF_W: UInt16   = 0x00_u16
pub const BPF_ABS: UInt16 = 0x20_u16
pub const BPF_JMP: UInt16 = 0x05_u16
pub const BPF_JEQ: UInt16 = 0x10_u16
pub const BPF_K: UInt16   = 0x00_u16
pub const BPF_RET: UInt16 = 0x06_u16

pub const BPF_LD_W_ABS: UInt16  = 0x20_u16 # BPF_LD | BPF_W | BPF_ABS
pub const BPF_JMP_JEQ_K: UInt16 = 0x15_u16 # BPF_JMP | BPF_JEQ | BPF_K
pub const BPF_RET_K: UInt16     = 0x06_u16 # BPF_RET | BPF_K

# struct seccomp_data offsets
pub const SECCOMP_DATA_NR_OFF: UInt32   = 0_u32
pub const SECCOMP_DATA_ARCH_OFF: UInt32 = 4_u32

# seccomp return actions
pub const SECCOMP_RET_KILL_PROCESS: UInt32 = 0x8000_0000_u32
pub const SECCOMP_RET_TRAP: UInt32         = 0x0003_0000_u32
pub const SECCOMP_RET_ERRNO_BASE: UInt32   = 0x0005_0000_u32
pub const SECCOMP_RET_ALLOW: UInt32        = 0x7FFF_0000_u32

pub const BPF_MAXINSNS: UInt64 = 4096_u64

# Linux x86-64 syscall numbers used by Hyperion VMM & device workers
pub const SYS_READ: UInt32           = 0_u32
pub const SYS_WRITE: UInt32          = 1_u32
pub const SYS_CLOSE: UInt32          = 3_u32
pub const SYS_FSTAT: UInt32          = 5_u32
pub const SYS_POLL: UInt32           = 7_u32
pub const SYS_LSEEK: UInt32          = 8_u32
pub const SYS_MMAP: UInt32           = 9_u32
pub const SYS_MPROTECT: UInt32       = 10_u32
pub const SYS_MUNMAP: UInt32         = 11_u32
pub const SYS_BRK: UInt32            = 12_u32
pub const SYS_RT_SIGRETURN: UInt32   = 15_u32
pub const SYS_IOCTL: UInt32          = 16_u32
pub const SYS_PREAD64: UInt32        = 17_u32
pub const SYS_PWRITE64: UInt32       = 18_u32
pub const SYS_READV: UInt32          = 19_u32
pub const SYS_WRITEV: UInt32         = 20_u32
pub const SYS_MADVISE: UInt32        = 28_u32
pub const SYS_SENDMSG: UInt32        = 46_u32
pub const SYS_RECVMSG: UInt32        = 47_u32
pub const SYS_EXECVE: UInt32         = 59_u32
pub const SYS_EXIT: UInt32           = 60_u32
pub const SYS_FCNTL: UInt32          = 72_u32
pub const SYS_FSYNC: UInt32          = 74_u32
pub const SYS_FDATASYNC: UInt32      = 75_u32
pub const SYS_PTRACE: UInt32         = 101_u32
pub const SYS_MOUNT: UInt32          = 165_u32
pub const SYS_FUTEX: UInt32          = 202_u32
pub const SYS_CLOCK_GETTIME: UInt32  = 228_u32
pub const SYS_EXIT_GROUP: UInt32     = 231_u32
pub const SYS_EPOLL_WAIT: UInt32     = 232_u32
pub const SYS_EPOLL_CTL: UInt32      = 233_u32
pub const SYS_OPENAT: UInt32         = 257_u32
pub const SYS_EPOLL_PWAIT: UInt32    = 281_u32
pub const SYS_TIMERFD_CREATE: UInt32 = 283_u32
pub const SYS_FALLOCATE: UInt32      = 285_u32
pub const SYS_TIMERFD_SETTIME: UInt32 = 286_u32
pub const SYS_EVENTFD2: UInt32       = 290_u32
pub const SYS_ACCEPT4: UInt32        = 288_u32
pub const SYS_GETRANDOM: UInt32      = 318_u32
pub const SYS_IO_URING_ENTER: UInt32 = 426_u32

# Landlock FS access rights (ABI v1..v4)
pub const LANDLOCK_ACCESS_FS_EXECUTE: UInt64     = 1_u64 << 0_u64
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: UInt64  = 1_u64 << 1_u64
pub const LANDLOCK_ACCESS_FS_READ_FILE: UInt64   = 1_u64 << 2_u64
pub const LANDLOCK_ACCESS_FS_READ_DIR: UInt64    = 1_u64 << 3_u64
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: UInt64  = 1_u64 << 4_u64
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: UInt64 = 1_u64 << 5_u64
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: UInt64   = 1_u64 << 6_u64
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: UInt64    = 1_u64 << 7_u64
pub const LANDLOCK_ACCESS_FS_MAKE_REG: UInt64    = 1_u64 << 8_u64
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: UInt64   = 1_u64 << 9_u64
pub const LANDLOCK_ACCESS_FS_REFER: UInt64       = 1_u64 << 13_u64
pub const LANDLOCK_ACCESS_FS_TRUNCATE: UInt64    = 1_u64 << 14_u64
pub const LANDLOCK_ACCESS_FS_ALL_V4: UInt64      = 0x7FFF_u64

pub const LANDLOCK_RO_MASK: UInt64   = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR
pub const LANDLOCK_RW_MASK: UInt64   = LANDLOCK_RO_MASK | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE
pub const LANDLOCK_SOCK_MASK: UInt64 = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_MAKE_SOCK

# Linux clone namespace flags
pub const CLONE_NEWNS: UInt64     = 0x0002_0000_u64
pub const CLONE_NEWCGROUP: UInt64 = 0x0200_0000_u64
pub const CLONE_NEWUTS: UInt64    = 0x0400_0000_u64
pub const CLONE_NEWIPC: UInt64    = 0x0800_0000_u64
pub const CLONE_NEWUSER: UInt64   = 0x1000_0000_u64
pub const CLONE_NEWPID: UInt64    = 0x2000_0000_u64
pub const CLONE_NEWNET: UInt64    = 0x4000_0000_u64
pub const CLONE_NS_ALL_STRICT: UInt64 = CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET

# ============================================================================
# Formally Verified Jailer & BPF Bounds Kernels (`dm verify`)
# ============================================================================

pub verified total def bpf_prog_len_valid?(len: UInt64) -> res: Bool
  ensures res == (len >= 1 && len <= 4096)

  len >= 1_u64 && len <= 4096_u64
end

pub verified total def bpf_jump_in_bounds?(pc: UInt64, jt: UInt64, jf: UInt64, prog_len: UInt64) -> res: Bool
  requires prog_len >= 1 && prog_len <= 4096
  ensures  res == (pc < prog_len && jt <= 255 && jf <= 255 && pc + 1 + jt < prog_len && pc + 1 + jf < prog_len)

  pc < prog_len && jt <= 255_u64 && jf <= 255_u64 && pc + 1_u64 + jt < prog_len && pc + 1_u64 + jf < prog_len
end

pub verified total def bpf_syscall_nr_valid?(nr: UInt64) -> res: Bool
  ensures res == (nr <= 512)

  nr <= 512_u64
end

pub verified total def bpf_allow_jump_offset(idx: UInt64, total_syscalls: UInt64) -> res: UInt64
  requires total_syscalls >= 1 && total_syscalls <= 250
  requires idx < total_syscalls
  ensures  res == total_syscalls - idx && res >= 1 && res <= 250

  total_syscalls - idx
end

pub verified total def uid_gid_non_root?(uid: UInt32, gid: UInt32) -> res: Bool
  ensures res == (uid > 0 && gid > 0)

  uid > 0_u32 && gid > 0_u32
end

pub verified total def uid_gid_isolated?(uid: UInt32, gid: UInt32) -> res: Bool
  ensures res == (uid >= 1000 && gid >= 1000)

  uid >= 1000_u32 && gid >= 1000_u32
end

pub verified total def landlock_access_valid?(mask: UInt64, max_abi_mask: UInt64) -> res: Bool
  ensures res == ((mask & max_abi_mask) == mask)

  (mask & max_abi_mask) == mask
end

pub verified total def vhost_socket_perm_valid?(mode: UInt32) -> res: Bool
  ensures res == ((mode & 7) == 0 && (mode & 511) == mode && mode > 0)

  (mode & 7_u32) == 0_u32 && (mode & 511_u32) == mode && mode > 0_u32
end

# ============================================================================
# SEC-01: Classic BPF seccomp-bpf Instruction Generator & Evaluator
# ============================================================================

#[repr(C)]
pub struct SockFilter
  code: UInt16
  jt: UInt8
  jf: UInt8
  k: UInt32
end

pub enum DeviceCapability = KvmCore | VirtioBlk | VirtioNet | VirtioVsock | VirtioGpu | VirtioFs | TpmCrb | SerialConsole | VhostUser | VmmRuntime

pub enum SeccompAction = KillProcess | Trap | Errno(UInt16) | Allow

pub def seccomp_action_code(action: SeccompAction) -> UInt32
  match action
    when SeccompAction::KillProcess then SECCOMP_RET_KILL_PROCESS
    when SeccompAction::Trap        then SECCOMP_RET_TRAP
    when SeccompAction::Errno(e)    then SECCOMP_RET_ERRNO_BASE | e.to_u32
    when SeccompAction::Allow       then SECCOMP_RET_ALLOW
  end
end

pub struct SeccompProgram
  arch: UInt32
  default_action: SeccompAction
  allowed_syscalls: Array[UInt32]
  insns: Array[SockFilter]
end

def push_unique_u32!(mut arr: Array[UInt32], val: UInt32)
  i = 0_u64
  while i < arr.size
    return if arr[i] == val
    i += 1_u64
  end
  arr.push!(val)
end

def sort_u32!(mut arr: Array[UInt32])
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

pub struct SeccompBuilder
  arch: UInt32
  default_action: SeccompAction
  syscalls: Array[UInt32]
end

impl SeccompBuilder
  pub def create(arch: UInt32 = AUDIT_ARCH_X86_64, default_action: SeccompAction = SeccompAction::KillProcess) -> SeccompBuilder
    base = Array[UInt32].new
    # Minimal baseline required by any Demantoid/Linux thread
    push_unique_u32!(mut base, SYS_EXIT)
    push_unique_u32!(mut base, SYS_EXIT_GROUP)
    push_unique_u32!(mut base, SYS_RT_SIGRETURN)
    push_unique_u32!(mut base, SYS_FUTEX)
    push_unique_u32!(mut base, SYS_CLOCK_GETTIME)
    SeccompBuilder.new(arch: arch, default_action: default_action, syscalls: base)
  end

  pub def allow_syscall!(nr: UInt32) -> Result[Unit, String]
    if !bpf_syscall_nr_valid?(nr.to_u64)
      return Err("syscall number #{nr} exceeds verified upper bound 512")
    end
    push_unique_u32!(mut @syscalls, nr)
    Ok(Unit)
  end

  pub def add_device_profile!(cap: DeviceCapability)
    match cap
      when DeviceCapability::KvmCore
        push_unique_u32!(mut @syscalls, SYS_IOCTL)
        push_unique_u32!(mut @syscalls, SYS_MMAP)
        push_unique_u32!(mut @syscalls, SYS_MUNMAP)
        push_unique_u32!(mut @syscalls, SYS_MPROTECT)
        push_unique_u32!(mut @syscalls, SYS_MADVISE)
        push_unique_u32!(mut @syscalls, SYS_EVENTFD2)
        push_unique_u32!(mut @syscalls, SYS_CLOSE)
      when DeviceCapability::VirtioBlk
        push_unique_u32!(mut @syscalls, SYS_PREAD64)
        push_unique_u32!(mut @syscalls, SYS_PWRITE64)
        push_unique_u32!(mut @syscalls, SYS_FDATASYNC)
        push_unique_u32!(mut @syscalls, SYS_FSYNC)
        push_unique_u32!(mut @syscalls, SYS_LSEEK)
        push_unique_u32!(mut @syscalls, SYS_FSTAT)
        push_unique_u32!(mut @syscalls, SYS_FALLOCATE)
        push_unique_u32!(mut @syscalls, SYS_IO_URING_ENTER)
      when DeviceCapability::VirtioNet
        push_unique_u32!(mut @syscalls, SYS_READ)
        push_unique_u32!(mut @syscalls, SYS_WRITE)
        push_unique_u32!(mut @syscalls, SYS_READV)
        push_unique_u32!(mut @syscalls, SYS_WRITEV)
        push_unique_u32!(mut @syscalls, SYS_POLL)
        push_unique_u32!(mut @syscalls, SYS_EPOLL_WAIT)
        push_unique_u32!(mut @syscalls, SYS_EPOLL_PWAIT)
        push_unique_u32!(mut @syscalls, SYS_EPOLL_CTL)
      when DeviceCapability::VirtioVsock
        push_unique_u32!(mut @syscalls, SYS_READ)
        push_unique_u32!(mut @syscalls, SYS_WRITE)
        push_unique_u32!(mut @syscalls, SYS_SENDMSG)
        push_unique_u32!(mut @syscalls, SYS_RECVMSG)
        push_unique_u32!(mut @syscalls, SYS_POLL)
      when DeviceCapability::VirtioGpu
        push_unique_u32!(mut @syscalls, SYS_MMAP)
        push_unique_u32!(mut @syscalls, SYS_MUNMAP)
        push_unique_u32!(mut @syscalls, SYS_SENDMSG)
        push_unique_u32!(mut @syscalls, SYS_RECVMSG)
        push_unique_u32!(mut @syscalls, SYS_POLL)
        push_unique_u32!(mut @syscalls, SYS_EVENTFD2)
        push_unique_u32!(mut @syscalls, SYS_TIMERFD_CREATE)
        push_unique_u32!(mut @syscalls, SYS_TIMERFD_SETTIME)
      when DeviceCapability::VirtioFs
        push_unique_u32!(mut @syscalls, SYS_OPENAT)
        push_unique_u32!(mut @syscalls, SYS_PREAD64)
        push_unique_u32!(mut @syscalls, SYS_PWRITE64)
        push_unique_u32!(mut @syscalls, SYS_FSTAT)
        push_unique_u32!(mut @syscalls, SYS_CLOSE)
      when DeviceCapability::TpmCrb
        push_unique_u32!(mut @syscalls, SYS_GETRANDOM)
        push_unique_u32!(mut @syscalls, SYS_SENDMSG)
        push_unique_u32!(mut @syscalls, SYS_RECVMSG)
        push_unique_u32!(mut @syscalls, SYS_POLL)
      when DeviceCapability::SerialConsole
        push_unique_u32!(mut @syscalls, SYS_READ)
        push_unique_u32!(mut @syscalls, SYS_WRITE)
        push_unique_u32!(mut @syscalls, SYS_POLL)
      when DeviceCapability::VhostUser
        push_unique_u32!(mut @syscalls, SYS_SENDMSG)
        push_unique_u32!(mut @syscalls, SYS_RECVMSG)
        push_unique_u32!(mut @syscalls, SYS_ACCEPT4)
        push_unique_u32!(mut @syscalls, SYS_POLL)
        push_unique_u32!(mut @syscalls, SYS_EPOLL_WAIT)
        push_unique_u32!(mut @syscalls, SYS_EPOLL_CTL)
        push_unique_u32!(mut @syscalls, SYS_EVENTFD2)
        push_unique_u32!(mut @syscalls, SYS_MMAP)
        push_unique_u32!(mut @syscalls, SYS_MUNMAP)
        push_unique_u32!(mut @syscalls, SYS_CLOSE)
      when DeviceCapability::VmmRuntime
        # Threading, signals & scheduling for concurrent vCPU pthreads + reactor
        push_unique_u32!(mut @syscalls, 56_u32)  # clone
        push_unique_u32!(mut @syscalls, 435_u32) # clone3
        push_unique_u32!(mut @syscalls, 334_u32) # rseq
        push_unique_u32!(mut @syscalls, 273_u32) # set_robust_list
        push_unique_u32!(mut @syscalls, 13_u32)  # rt_sigaction
        push_unique_u32!(mut @syscalls, 14_u32)  # rt_sigprocmask
        push_unique_u32!(mut @syscalls, 234_u32) # tgkill
        push_unique_u32!(mut @syscalls, 200_u32) # tkill
        push_unique_u32!(mut @syscalls, 186_u32) # gettid
        push_unique_u32!(mut @syscalls, 39_u32)  # getpid
        push_unique_u32!(mut @syscalls, 24_u32)  # sched_yield
        push_unique_u32!(mut @syscalls, 203_u32) # sched_setaffinity
        push_unique_u32!(mut @syscalls, 204_u32) # sched_getaffinity
        push_unique_u32!(mut @syscalls, 35_u32)  # nanosleep
        push_unique_u32!(mut @syscalls, 230_u32) # clock_nanosleep
        push_unique_u32!(mut @syscalls, 157_u32) # prctl
        push_unique_u32!(mut @syscalls, 131_u32) # sigaltstack
        push_unique_u32!(mut @syscalls, 25_u32)  # mremap
        # HyperionCtl AF_UNIX reactor, snapshot & pidfile filesystem ops
        push_unique_u32!(mut @syscalls, 43_u32)  # accept
        push_unique_u32!(mut @syscalls, 288_u32) # accept4
        push_unique_u32!(mut @syscalls, 45_u32)  # recvfrom
        push_unique_u32!(mut @syscalls, 44_u32)  # sendto
        push_unique_u32!(mut @syscalls, 47_u32)  # recvmsg
        push_unique_u32!(mut @syscalls, 46_u32)  # sendmsg
        push_unique_u32!(mut @syscalls, 48_u32)  # shutdown
        push_unique_u32!(mut @syscalls, 51_u32)  # getsockname
        push_unique_u32!(mut @syscalls, 52_u32)  # getpeername
        push_unique_u32!(mut @syscalls, 55_u32)  # getsockopt
        push_unique_u32!(mut @syscalls, 54_u32)  # setsockopt
        push_unique_u32!(mut @syscalls, 72_u32)  # fcntl
        push_unique_u32!(mut @syscalls, 12_u32)  # brk
        push_unique_u32!(mut @syscalls, 257_u32) # openat
        push_unique_u32!(mut @syscalls, 262_u32) # newfstatat
        push_unique_u32!(mut @syscalls, 332_u32) # statx
        push_unique_u32!(mut @syscalls, 4_u32)   # stat
        push_unique_u32!(mut @syscalls, 6_u32)   # lstat
        push_unique_u32!(mut @syscalls, 21_u32)  # access
        push_unique_u32!(mut @syscalls, 87_u32)  # unlink
        push_unique_u32!(mut @syscalls, 263_u32) # unlinkat
        push_unique_u32!(mut @syscalls, 82_u32)  # rename
        push_unique_u32!(mut @syscalls, 264_u32) # renameat
        push_unique_u32!(mut @syscalls, 77_u32)  # ftruncate
        push_unique_u32!(mut @syscalls, 318_u32) # getrandom
        push_unique_u32!(mut @syscalls, 293_u32) # pipe2
        push_unique_u32!(mut @syscalls, 291_u32) # epoll_create1
        push_unique_u32!(mut @syscalls, SYS_EVENTFD2)        # eventfd2 (290)
        push_unique_u32!(mut @syscalls, SYS_TIMERFD_CREATE)  # timerfd_create (283)
        push_unique_u32!(mut @syscalls, SYS_TIMERFD_SETTIME) # timerfd_settime (286)
        push_unique_u32!(mut @syscalls, 319_u32) # memfd_create
        push_unique_u32!(mut @syscalls, 32_u32)  # dup
        push_unique_u32!(mut @syscalls, 33_u32)  # dup2
        push_unique_u32!(mut @syscalls, 292_u32) # dup3
        push_unique_u32!(mut @syscalls, 8_u32)   # lseek
        push_unique_u32!(mut @syscalls, 20_u32)  # writev
        push_unique_u32!(mut @syscalls, 19_u32)  # readv
    end
  end

  pub def build -> Result[SeccompProgram, String]
    sorted = Array[UInt32].new
    i = 0_u64
    while i < @syscalls.size
      sorted.push!(@syscalls[i])
      i += 1_u64
    end
    sort_u32!(mut sorted)

    if sorted.size == 0_u64 || sorted.size > 250_u64
      return Err("seccomp syscall list size #{sorted.size} outside supported single-stage range 1..250")
    end

    insns = Array[SockFilter].new
    # [0] Load seccomp_data.arch
    insns.push!(SockFilter.new(code: BPF_LD_W_ABS, jt: 0_u8, jf: 0_u8, k: SECCOMP_DATA_ARCH_OFF))
    # [1] Verify architecture; if match skip KILL (jt=1), else fall through to KILL (jf=0)
    insns.push!(SockFilter.new(code: BPF_JMP_JEQ_K, jt: 1_u8, jf: 0_u8, k: @arch))
    # [2] Wrong arch -> KILL_PROCESS
    insns.push!(SockFilter.new(code: BPF_RET_K, jt: 0_u8, jf: 0_u8, k: SECCOMP_RET_KILL_PROCESS))
    # [3] Load seccomp_data.nr
    insns.push!(SockFilter.new(code: BPF_LD_W_ABS, jt: 0_u8, jf: 0_u8, k: SECCOMP_DATA_NR_OFF))

    # [4 .. 4+N-1] Compare against each allowed syscall; jump to ALLOW at [4+N+1]
    n = sorted.size
    idx = 0_u64
    while idx < n
      jt_off = bpf_allow_jump_offset(idx, n)
      insns.push!(SockFilter.new(code: BPF_JMP_JEQ_K, jt: jt_off.to_u8, jf: 0_u8, k: sorted[idx]))
      idx += 1_u64
    end

    # [4+N] Default deny action
    insns.push!(SockFilter.new(code: BPF_RET_K, jt: 0_u8, jf: 0_u8, k: seccomp_action_code(@default_action)))
    # [4+N+1] Allow action
    insns.push!(SockFilter.new(code: BPF_RET_K, jt: 0_u8, jf: 0_u8, k: SECCOMP_RET_ALLOW))

    try verify_bpf_program(insns)
    Ok(SeccompProgram.new(
      arch: @arch,
      default_action: @default_action,
      allowed_syscalls: sorted,
      insns: insns
    ))
  end
end

impl SeccompProgram
  pub def allows_syscall?(nr: UInt32) -> Bool
    i = 0_u64
    while i < @allowed_syscalls.size
      return true if @allowed_syscalls[i] == nr
      i += 1_u64
    end
    false
  end

  pub def evaluate(arch: UInt32, syscall_nr: UInt32) -> UInt32
    evaluate_seccomp(@insns, arch, syscall_nr)
  end

  # Encodes the classic BPF instruction array into little-endian struct sock_filter bytes (8B each).
  pub def encode_bpf_bytes -> Array[UInt8]
    out = Array[UInt8].new
    i = 0_u64
    while i < @insns.size
      inst = @insns[i]
      out.push!((inst.code & 0xFF_u16).to_u8)
      out.push!(((inst.code >> 8_u16) & 0xFF_u16).to_u8)
      out.push!(inst.jt)
      out.push!(inst.jf)
      out.push!((inst.k & 0xFF_u32).to_u8)
      out.push!(((inst.k >> 8_u32) & 0xFF_u32).to_u8)
      out.push!(((inst.k >> 16_u32) & 0xFF_u32).to_u8)
      out.push!(((inst.k >> 24_u32) & 0xFF_u32).to_u8)
      i += 1_u64
    end
    out
  end

  # Live Linux kernel enforcement: PR_SET_NO_NEW_PRIVS + syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER).
  pub def apply_live! -> Result[Unit, String]
    try verify_bpf_program(@insns)
    raw = encode_bpf_bytes
    pr_rc = trusted(reason: "POSIX prctl(PR_SET_NO_NEW_PRIVS, 1) required before seccomp filter") do
      libc.jailer_c_prctl(PR_SET_NO_NEW_PRIVS, 1_u64, 0_u64, 0_u64, 0_u64)
    end
    if pr_rc != 0_i32
      return Err("prctl(PR_SET_NO_NEW_PRIVS) failed with errno=#{sys.errno}")
    end
    mut fprog = SockFprog.new(
      len: @insns.size.to_u16,
      pad0: 0_u16,
      pad1: 0_u32,
      filter: raw.as_ptr
    )
    sc_rc = trusted(reason: "Linux syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER) installing verified cBPF filter") do
      libc.jailer_c_seccomp(SYS_SECCOMP_NR, SECCOMP_SET_MODE_FILTER, 0_u64, mut fprog)
    end
    if sc_rc != 0
      return Err("seccomp(SECCOMP_SET_MODE_FILTER) failed with errno=#{sys.errno}")
    end
    Ok(Unit)
  end
end

# Forked child-process live kernel seccomp-bpf verification helper.
# Installs a real kernel filter returning EPERM (or `expected_errno`) for `blocked_syscall_nr`,
# invokes `syscall(blocked_syscall_nr)` directly in the child, and verifies the kernel enforced it.
pub def test_live_seccomp_in_forked_child(blocked_syscall_nr: UInt32, expected_errno: UInt16 = 1_u16) -> Result[Bool, String]
  sb = SeccompBuilder.create(AUDIT_ARCH_X86_64, SeccompAction::Errno(expected_errno))
  prog = try sb.build
  if prog.allows_syscall?(blocked_syscall_nr)
    return Err("blocked_syscall_nr #{blocked_syscall_nr} is in baseline allowlist")
  end

  pid = trusted(reason: "POSIX fork() isolating live kernel seccomp-bpf enforcement test in child process") do
    libc.jailer_c_fork
  end
  if pid < 0_i32
    return Err("fork() failed with errno=#{sys.errno}")
  end
  if pid == 0_i32
    # Child process: install real kernel seccomp filter, invoke blocked syscall, exit 0 iff enforced
    match prog.apply_live!
      when Err(_)
        trusted(reason: "POSIX _exit(2) on seccomp install failure") do
          libc.jailer_c_exit(2_i32)
        end
      when Ok(_) then nil
    end
    rc = trusted(reason: "direct raw syscall() probing kernel seccomp-bpf enforcement") do
      libc.jailer_c_raw_syscall0(blocked_syscall_nr.to_i64)
    end
    err = sys.errno
    code = if rc == -1 && err == expected_errno.to_i32 then 0_i32 else 3_i32 end
    trusted(reason: "POSIX _exit() reporting seccomp enforcement status to parent") do
      libc.jailer_c_exit(code)
    end
  end

  mut ws = WaitStatusBox.new(status: 0_i32)
  wrc = trusted(reason: "POSIX waitpid() reaping seccomp test child process") do
    libc.jailer_c_waitpid(pid, mut ws, 0_i32)
  end
  if wrc != pid
    return Err("waitpid() failed for child #{pid}")
  end
  exited_normally = (ws.status & 0x7F_i32) == 0_i32
  exit_code = (ws.status >> 8_i32) & 0xFF_i32
  if !exited_normally || exit_code != 0_i32
    return Err("child seccomp enforcement failed (status=#{ws.status}, exit_code=#{exit_code})")
  end
  Ok(true)
end

pub def verify_bpf_program(insns: Array[SockFilter]) -> Result[Unit, String]
  n = insns.size
  if !bpf_prog_len_valid?(n)
    return Err("invalid BPF program length: #{n}")
  end
  # Final instruction must be BPF_RET_K
  if insns[n - 1_u64].code != BPF_RET_K
    return Err("BPF program must terminate with BPF_RET_K")
  end
  pc = 0_u64
  while pc < n
    inst = insns[pc]
    if inst.code == BPF_JMP_JEQ_K
      if !bpf_jump_in_bounds?(pc, inst.jt.to_u64, inst.jf.to_u64, n)
        return Err("BPF jump out of bounds at pc=#{pc} (jt=#{inst.jt}, jf=#{inst.jf}, len=#{n})")
      end
    elsif inst.code != BPF_LD_W_ABS && inst.code != BPF_RET_K
      return Err("unsupported BPF opcode #{inst.code} at pc=#{pc}")
    end
    pc += 1_u64
  end
  Ok(Unit)
end

pub def evaluate_seccomp(insns: Array[SockFilter], arch: UInt32, syscall_nr: UInt32) -> UInt32
  n = insns.size
  return SECCOMP_RET_KILL_PROCESS if !bpf_prog_len_valid?(n)
  pc = 0_u64
  acc = 0_u32
  steps = 0_u64
  while pc < n && steps <= n
    inst = insns[pc]
    if inst.code == BPF_LD_W_ABS
      if inst.k == SECCOMP_DATA_ARCH_OFF
        acc = arch
      elsif inst.k == SECCOMP_DATA_NR_OFF
        acc = syscall_nr
      else
        return SECCOMP_RET_KILL_PROCESS
      end
      pc += 1_u64
    elsif inst.code == BPF_JMP_JEQ_K
      if !bpf_jump_in_bounds?(pc, inst.jt.to_u64, inst.jf.to_u64, n)
        return SECCOMP_RET_KILL_PROCESS
      end
      if acc == inst.k
        pc = pc + 1_u64 + inst.jt.to_u64
      else
        pc = pc + 1_u64 + inst.jf.to_u64
      end
    elsif inst.code == BPF_RET_K
      return inst.k
    else
      return SECCOMP_RET_KILL_PROCESS
    end
    steps += 1_u64
  end
  SECCOMP_RET_KILL_PROCESS
end

# ============================================================================
# SEC-01: Landlock Path Ruleset Builder
# ============================================================================

def path_has_traversal?(p: StrView) -> Bool
  return true if p.byte_len == 0
  # Reject relative paths and any ".." component
  return true if p[0] != 47_u8 # '/'
  n = p.byte_len
  i = 0
  while i + 1 < n
    if p[i] == 46_u8 && p[i + 1] == 46_u8
      prev_sep = i == 0 || p[i - 1] == 47_u8
      next_sep = (i + 2 == n) || p[i + 2] == 47_u8
      return true if prev_sep && next_sep
    end
    i += 1
  end
  false
end

def path_matches_prefix?(target: StrView, prefix: StrView) -> Bool
  return false if prefix.byte_len == 0 || target.byte_len < prefix.byte_len
  i = 0
  while i < prefix.byte_len
    return false if target[i] != prefix[i]
    i += 1
  end
  return true if target.byte_len == prefix.byte_len
  return true if prefix[prefix.byte_len - 1] == 47_u8
  target[prefix.byte_len] == 47_u8
end

pub struct LandlockRule
  path: String
  access_rights: UInt64
  read_only: Bool
end

pub struct LandlockRuleset
  abi_version: UInt32
  handled_access_fs: UInt64
  rules: Array[LandlockRule]
end

impl LandlockRuleset
  pub def create(abi_version: UInt32 = 4_u32) -> LandlockRuleset
    LandlockRuleset.new(
      abi_version: abi_version,
      handled_access_fs: LANDLOCK_ACCESS_FS_ALL_V4,
      rules: Array[LandlockRule].new
    )
  end

  pub def add_rule!(path: StrView, access_rights: UInt64) -> Result[Unit, String]
    if path_has_traversal?(path)
      return Err("Landlock rule path must be absolute and free of traversal: #{path}")
    end
    if !landlock_access_valid?(access_rights, @handled_access_fs)
      return Err("Landlock access mask exceeds ABI handled rights")
    end
    ro = (access_rights & LANDLOCK_ACCESS_FS_WRITE_FILE) == 0_u64 &&
         (access_rights & LANDLOCK_ACCESS_FS_TRUNCATE) == 0_u64 &&
         (access_rights & LANDLOCK_ACCESS_FS_REMOVE_FILE) == 0_u64
    @rules.push!(LandlockRule.new(
      path: path.to_string,
      access_rights: access_rights,
      read_only: ro
    ))
    Ok(Unit)
  end

  pub def allow_read_only!(path: StrView) -> Result[Unit, String]
    add_rule!(path, LANDLOCK_RO_MASK)
  end

  pub def allow_read_write!(path: StrView) -> Result[Unit, String]
    add_rule!(path, LANDLOCK_RW_MASK)
  end

  pub def allow_socket!(path: StrView) -> Result[Unit, String]
    add_rule!(path, LANDLOCK_SOCK_MASK)
  end

  pub def validate -> Result[Unit, String]
    if @abi_version < 1_u32 || @abi_version > 5_u32
      return Err("unsupported Landlock ABI version: #{@abi_version}")
    end
    i = 0_u64
    while i < @rules.size
      r = @rules[i]
      if path_has_traversal?(r.path)
        return Err("invalid Landlock path: #{r.path}")
      end
      if !landlock_access_valid?(r.access_rights, @handled_access_fs)
        return Err("Landlock rule rights out of handled mask for #{r.path}")
      end
      i += 1_u64
    end
    Ok(Unit)
  end

  pub def check_access?(target_path: StrView, requested_rights: UInt64) -> Bool
    return false if path_has_traversal?(target_path)
    return false if !landlock_access_valid?(requested_rights, @handled_access_fs)
    i = 0_u64
    while i < @rules.size
      r = @rules[i]
      if path_matches_prefix?(target_path, r.path) && (r.access_rights & requested_rights) == requested_rights
        return true
      end
      i += 1_u64
    end
    false
  end

  # Live Linux kernel Landlock enforcement:
  # prctl(PR_SET_NO_NEW_PRIVS) -> landlock_create_ruleset -> landlock_add_rule -> landlock_restrict_self
  pub def apply_live! -> Result[Unit, String]
    try validate
    pr_rc = trusted(reason: "POSIX prctl(PR_SET_NO_NEW_PRIVS, 1) required before Landlock") do
      libc.jailer_c_prctl(PR_SET_NO_NEW_PRIVS, 1_u64, 0_u64, 0_u64, 0_u64)
    end
    if pr_rc != 0_i32
      return Err("prctl(PR_SET_NO_NEW_PRIVS) failed with errno=#{sys.errno}")
    end

    mut attr = LandlockRulesetAttr.new(handled_access_fs: @handled_access_fs)
    rfd = trusted(reason: "Linux syscall(SYS_landlock_create_ruleset)") do
      libc.jailer_c_ll_create(SYS_LANDLOCK_CREATE_RULESET, mut attr, 8_u64, 0_u32)
    end
    if rfd < 0
      return Err("landlock_create_ruleset failed with errno=#{sys.errno}")
    end

    i = 0_u64
    while i < @rules.size
      r = @rules[i]
      cpath = r.path.clone
      pfd = trusted(reason: "POSIX open(O_PATH|O_CLOEXEC) for Landlock path_beneath rule") do
        libc.jailer_c_open(cpath.as_cstr, O_PATH_CLOEXEC)
      end
      if pfd < 0_i32
        _ = trusted(reason: "close Landlock ruleset fd on open error") do
          libc.jailer_c_close(rfd.to_i32)
        end
        return Err("failed to open Landlock rule path '#{r.path}' (errno=#{sys.errno})")
      end
      # Packed 12-byte struct landlock_path_beneath_attr { u64 allowed_access; s32 parent_fd; }
      pattr = Array[UInt8].new
      pattr.push!((r.access_rights & 0xFF_u64).to_u8)
      pattr.push!(((r.access_rights >> 8_u64) & 0xFF_u64).to_u8)
      pattr.push!(((r.access_rights >> 16_u64) & 0xFF_u64).to_u8)
      pattr.push!(((r.access_rights >> 24_u64) & 0xFF_u64).to_u8)
      pattr.push!(((r.access_rights >> 32_u64) & 0xFF_u64).to_u8)
      pattr.push!(((r.access_rights >> 40_u64) & 0xFF_u64).to_u8)
      pattr.push!(((r.access_rights >> 48_u64) & 0xFF_u64).to_u8)
      pattr.push!(((r.access_rights >> 56_u64) & 0xFF_u64).to_u8)
      pfd_u = pfd.to_u32
      pattr.push!((pfd_u & 0xFF_u32).to_u8)
      pattr.push!(((pfd_u >> 8_u32) & 0xFF_u32).to_u8)
      pattr.push!(((pfd_u >> 16_u32) & 0xFF_u32).to_u8)
      pattr.push!(((pfd_u >> 24_u32) & 0xFF_u32).to_u8)

      add_rc = trusted(reason: "Linux syscall(SYS_landlock_add_rule)") do
        libc.jailer_c_ll_add(SYS_LANDLOCK_ADD_RULE, rfd.to_i32, LANDLOCK_RULE_PATH_BENEATH, pattr.as_ptr, 0_u32)
      end
      _ = trusted(reason: "close Landlock path fd") do
        libc.jailer_c_close(pfd)
      end
      if add_rc != 0
        _ = trusted(reason: "close Landlock ruleset fd on add_rule error") do
          libc.jailer_c_close(rfd.to_i32)
        end
        return Err("landlock_add_rule failed for '#{r.path}' (errno=#{sys.errno})")
      end
      i += 1_u64
    end

    res_rc = trusted(reason: "Linux syscall(SYS_landlock_restrict_self)") do
      libc.jailer_c_ll_restrict(SYS_LANDLOCK_RESTRICT_SELF, rfd.to_i32, 0_u32)
    end
    _ = trusted(reason: "close Landlock ruleset fd") do
      libc.jailer_c_close(rfd.to_i32)
    end
    if res_rc != 0
      return Err("landlock_restrict_self failed with errno=#{sys.errno}")
    end
    Ok(Unit)
  end
end

# ============================================================================
# SEC-01: Namespace / Chroot / Privilege-Drop Config & Execution Planner
# ============================================================================

pub struct ResourceLimits
  max_open_fds: UInt64
  max_as_bytes: UInt64
  max_fsize_bytes: UInt64
  core_dump_bytes: UInt64
end

impl ResourceLimits
  pub def strict_default -> ResourceLimits
    ResourceLimits.new(
      max_open_fds: 1024_u64,
      max_as_bytes: 8_589_934_592_u64, # 8 GiB
      max_fsize_bytes: 68_719_476_736_u64, # 64 GiB
      core_dump_bytes: 0_u64
    )
  end

  pub def apply_live! -> Result[Unit, String]
    mut rl_core = JailRlimit.new(rlim_cur: @core_dump_bytes, rlim_max: @core_dump_bytes)
    rc1 = trusted(reason: "POSIX setrlimit(RLIMIT_CORE)") do
      libc.jailer_c_setrlimit(RLIMIT_CORE, mut rl_core)
    end
    if rc1 != 0_i32
      return Err("setrlimit(RLIMIT_CORE) failed with errno=#{sys.errno}")
    end
    mut rl_nofile = JailRlimit.new(rlim_cur: @max_open_fds, rlim_max: @max_open_fds)
    rc2 = trusted(reason: "POSIX setrlimit(RLIMIT_NOFILE)") do
      libc.jailer_c_setrlimit(RLIMIT_NOFILE, mut rl_nofile)
    end
    if rc2 != 0_i32
      return Err("setrlimit(RLIMIT_NOFILE) failed with errno=#{sys.errno}")
    end
    Ok(Unit)
  end
end

pub enum JailStepKind = ValidateConfig | CreateChroot | EnterNamespaces | PivotRoot | ApplyResourceLimits | ApplyLandlock | DropPrivileges | SetNoNewPrivs | LoadSeccomp | ExecVmm

pub struct JailStep
  order: UInt32
  kind: JailStepKind
  detail: String
end

pub struct JailExecutionPlan
  vm_id: String
  chroot_dir: String
  uid: UInt32
  gid: UInt32
  namespaces: UInt64
  steps: Array[JailStep]
  seccomp: SeccompProgram
end

pub struct JailerConfig
  vm_id: String
  chroot_base: String
  uid: UInt32
  gid: UInt32
  namespaces: UInt64
  drop_all_caps: Bool
  no_new_privs: Bool
  limits: ResourceLimits
  devices: Array[DeviceCapability]
  landlock: LandlockRuleset
end

def valid_vm_id?(vm_id: StrView) -> Bool
  return false if vm_id.byte_len == 0 || vm_id.byte_len > 64
  i = 0
  while i < vm_id.byte_len
    b = vm_id[i]
    is_alnum = (b >= 48_u8 && b <= 57_u8) || (b >= 65_u8 && b <= 90_u8) || (b >= 97_u8 && b <= 122_u8)
    is_sep = b == 45_u8 || b == 95_u8 # '-' or '_'
    return false if !is_alnum && !is_sep
    i += 1
  end
  true
end

impl JailerConfig
  pub def create(vm_id: StrView, chroot_base: StrView, uid: UInt32, gid: UInt32) -> JailerConfig
    devs = Array[DeviceCapability].new
    devs.push!(DeviceCapability::KvmCore)
    devs.push!(DeviceCapability::SerialConsole)
    JailerConfig.new(
      vm_id: vm_id.to_string,
      chroot_base: chroot_base.to_string,
      uid: uid,
      gid: gid,
      namespaces: CLONE_NS_ALL_STRICT,
      drop_all_caps: true,
      no_new_privs: true,
      limits: ResourceLimits.strict_default,
      devices: devs,
      landlock: LandlockRuleset.create(4_u32)
    )
  end

  pub def add_device!(cap: DeviceCapability)
    @devices.push!(cap)
  end

  pub def build_plan -> Result[JailExecutionPlan, String]
    if !valid_vm_id?(@vm_id)
      return Err("invalid vm_id for jailer: #{@vm_id}")
    end
    if path_has_traversal?(@chroot_base)
      return Err("invalid chroot_base path: #{@chroot_base}")
    end
    if !uid_gid_non_root?(@uid, @gid)
      return Err("jailer refuses to run VMM as root (uid=#{@uid}, gid=#{@gid})")
    end
    if !@no_new_privs
      return Err("jailer requires PR_SET_NO_NEW_PRIVS before seccomp")
    end
    if !@drop_all_caps
      return Err("jailer requires dropping all Linux capabilities")
    end
    if (@namespaces & CLONE_NEWNS) == 0_u64 || (@namespaces & CLONE_NEWPID) == 0_u64
      return Err("jailer requires at least mount (CLONE_NEWNS) and PID (CLONE_NEWPID) namespaces")
    end

    try @landlock.validate

    sb = SeccompBuilder.create(AUDIT_ARCH_X86_64, SeccompAction::KillProcess)
    i = 0_u64
    while i < @devices.size
      sb.add_device_profile!(@devices[i])
      i += 1_u64
    end
    prog = try sb.build

    chroot_dir = "#{@chroot_base}/#{@vm_id}/root"
    steps = Array[JailStep].new
    steps.push!(JailStep.new(order: 1_u32, kind: JailStepKind::ValidateConfig, detail: "validated vm_id=#{@vm_id} uid=#{@uid} gid=#{@gid}"))
    steps.push!(JailStep.new(order: 2_u32, kind: JailStepKind::CreateChroot, detail: "mkdir+bind #{chroot_dir}"))
    steps.push!(JailStep.new(order: 3_u32, kind: JailStepKind::EnterNamespaces, detail: "unshare flags=#{@namespaces}"))
    steps.push!(JailStep.new(order: 4_u32, kind: JailStepKind::PivotRoot, detail: "pivot_root #{chroot_dir}"))
    steps.push!(JailStep.new(order: 5_u32, kind: JailStepKind::ApplyResourceLimits, detail: "RLIMIT_NOFILE=#{@limits.max_open_fds} RLIMIT_CORE=#{@limits.core_dump_bytes}"))
    steps.push!(JailStep.new(order: 6_u32, kind: JailStepKind::ApplyLandlock, detail: "landlock abi=#{@landlock.abi_version} rules=#{@landlock.rules.size}"))
    steps.push!(JailStep.new(order: 7_u32, kind: JailStepKind::DropPrivileges, detail: "setgroups(0) + setresgid(#{@gid}) + setresuid(#{@uid}) + capset(0)"))
    steps.push!(JailStep.new(order: 8_u32, kind: JailStepKind::SetNoNewPrivs, detail: "prctl(PR_SET_NO_NEW_PRIVS, 1)"))
    steps.push!(JailStep.new(order: 9_u32, kind: JailStepKind::LoadSeccomp, detail: "seccomp(SECCOMP_SET_MODE_FILTER, insns=#{prog.insns.size})"))
    steps.push!(JailStep.new(order: 10_u32, kind: JailStepKind::ExecVmm, detail: "execve hyperion-vmm"))

    Ok(JailExecutionPlan.new(
      vm_id: @vm_id.clone,
      chroot_dir: chroot_dir,
      uid: @uid,
      gid: @gid,
      namespaces: @namespaces,
      steps: steps,
      seccomp: prog
    ))
  end
end

# ============================================================================
# SEC-04: Device-Process Isolation (`vhost-user` Worker Manifest & Boundary)
# ============================================================================

pub enum WorkerKind = VhostUserBlk | VhostUserNet | VhostUserFs | VhostUserGpu | VhostUserRng

pub struct VhostSocketPolicy
  socket_path: String
  owner_uid: UInt32
  owner_gid: UInt32
  mode: UInt32
  max_inflight_fds: UInt32
  allow_shm_regions: Bool
end

pub struct DeviceWorkerManifest
  worker_id: String
  kind: WorkerKind
  uid: UInt32
  gid: UInt32
  chroot_dir: String
  socket: VhostSocketPolicy
  seccomp: SeccompProgram
  landlock: LandlockRuleset
  shared_mem_readonly: Bool
end

impl DeviceWorkerManifest
  pub def for_device(worker_id: StrView, kind: WorkerKind, uid: UInt32, gid: UInt32, run_dir: StrView) -> Result[DeviceWorkerManifest, String]
    if !valid_vm_id?(worker_id)
      return Err("invalid worker_id: #{worker_id}")
    end
    if path_has_traversal?(run_dir)
      return Err("invalid run_dir: #{run_dir}")
    end
    if !uid_gid_isolated?(uid, gid)
      return Err("device worker must use isolated unprivileged uid/gid >= 1000")
    end

    sb = SeccompBuilder.create(AUDIT_ARCH_X86_64, SeccompAction::KillProcess)
    sb.add_device_profile!(DeviceCapability::VhostUser)
    match kind
      when WorkerKind::VhostUserBlk then sb.add_device_profile!(DeviceCapability::VirtioBlk)
      when WorkerKind::VhostUserNet then sb.add_device_profile!(DeviceCapability::VirtioNet)
      when WorkerKind::VhostUserFs  then sb.add_device_profile!(DeviceCapability::VirtioFs)
      when WorkerKind::VhostUserGpu then sb.add_device_profile!(DeviceCapability::VirtioGpu)
      when WorkerKind::VhostUserRng
        try sb.allow_syscall!(SYS_GETRANDOM)
    end
    prog = try sb.build

    sock_path = "#{run_dir}/#{worker_id}.sock"
    chroot_dir = "#{run_dir}/#{worker_id}/jail"
    ll = LandlockRuleset.create(4_u32)
    try ll.allow_socket!(sock_path)
    try ll.allow_read_only!(chroot_dir)

    sock_pol = VhostSocketPolicy.new(
      socket_path: sock_path,
      owner_uid: uid,
      owner_gid: gid,
      mode: 0o660_u32,
      max_inflight_fds: 16_u32,
      allow_shm_regions: true
    )

    Ok(DeviceWorkerManifest.new(
      worker_id: worker_id.to_string,
      kind: kind,
      uid: uid,
      gid: gid,
      chroot_dir: chroot_dir,
      socket: sock_pol,
      seccomp: prog,
      landlock: ll,
      shared_mem_readonly: false
    ))
  end
end

pub struct VhostBoundaryEnforcer
  allowed_run_dir: String
  require_distinct_uid: Bool
end

impl VhostBoundaryEnforcer
  pub def create(allowed_run_dir: StrView, require_distinct_uid: Bool = true) -> VhostBoundaryEnforcer
    VhostBoundaryEnforcer.new(
      allowed_run_dir: allowed_run_dir.to_string,
      require_distinct_uid: require_distinct_uid
    )
  end

  pub def validate_handoff(vmm_uid: UInt32, manifest: DeviceWorkerManifest) -> Result[Unit, String]
    if !uid_gid_isolated?(manifest.uid, manifest.gid)
      return Err("worker uid=#{manifest.uid} gid=#{manifest.gid} violates unprivileged isolation floor (>=1000)")
    end
    if @require_distinct_uid && manifest.uid == vmm_uid
      return Err("worker uid=#{manifest.uid} must be distinct from VMM uid=#{vmm_uid}")
    end
    if !vhost_socket_perm_valid?(manifest.socket.mode)
      return Err("vhost-user socket permissions #{manifest.socket.mode} are overly permissive or invalid")
    end
    if path_has_traversal?(manifest.socket.socket_path) || !path_matches_prefix?(manifest.socket.socket_path, @allowed_run_dir)
      return Err("vhost-user socket path #{manifest.socket.socket_path} escapes allowed dir #{@allowed_run_dir}")
    end
    # Device workers must never be granted KVM ioctl, execve, mount, or ptrace
    if manifest.seccomp.allows_syscall?(SYS_IOCTL) || manifest.seccomp.allows_syscall?(SYS_EXECVE) ||
       manifest.seccomp.allows_syscall?(SYS_MOUNT) || manifest.seccomp.allows_syscall?(SYS_PTRACE)
      return Err("device worker seccomp policy contains forbidden privileged syscalls")
    end
    try verify_bpf_program(manifest.seccomp.insns)
    try manifest.landlock.validate
    Ok(Unit)
  end
end
