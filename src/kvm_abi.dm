# Hyperion — 100% Pure Demantoid Linux Kernel KVM / VFIO / Vhost / TAP Syscall ABI
#
# Zero QEMU, zero libvirt, zero custom C files.
# Invokes Linux kernel syscalls (`open`, `ioctl`, `mmap`, `pread`, `pwrite`, `eventfd`,
# `memfd_create`, `madvise`, `fallocate`, `sched_setaffinity`) directly through standard libc.

module HyperionKvmAbi

import std.os.sys

# ============================================================================
# Linux x86-64 Kernel Constants & ioctl Request Numbers (<linux/kvm.h>)
# ============================================================================

pub const KVM_API_VERSION: Int32 = 12_i32

# System KVM ioctls
pub const KVM_GET_API_VERSION: UInt64 = 0xAE00_u64
pub const KVM_CREATE_VM: UInt64 = 0xAE01_u64
pub const KVM_CHECK_EXTENSION: UInt64 = 0xAE03_u64
pub const KVM_GET_VCPU_MMAP_SIZE: UInt64 = 0xAE04_u64
pub const KVM_GET_SUPPORTED_CPUID: UInt64 = 0xC008AE05_u64

# VM KVM ioctls
pub const KVM_CREATE_VCPU: UInt64 = 0xAE41_u64
pub const KVM_SET_USER_MEMORY_REGION: UInt64 = 0x4020AE46_u64
pub const KVM_SET_TSS_ADDR: UInt64 = 0xAE47_u64
pub const KVM_SET_IDENTITY_MAP_ADDR: UInt64 = 0x4008AE48_u64
pub const KVM_CREATE_IRQCHIP: UInt64 = 0xAE60_u64
pub const KVM_IRQ_LINE: UInt64 = 0x4008AE61_u64
pub const KVM_IRQFD: UInt64 = 0x4020AE76_u64
pub const KVM_CREATE_PIT2: UInt64 = 0x4040AE77_u64
pub const KVM_IOEVENTFD: UInt64 = 0x4040AE79_u64
pub const KVM_ENABLE_CAP: UInt64 = 0x4068AEA3_u64
pub const KVM_SIGNAL_MSI: UInt64 = 0x4020AEA5_u64

# vCPU KVM ioctls
pub const KVM_RUN: UInt64 = 0xAE80_u64
pub const KVM_GET_REGS: UInt64 = 0x8090AE81_u64
pub const KVM_SET_REGS: UInt64 = 0x4090AE82_u64
pub const KVM_GET_SREGS: UInt64 = 0x8138AE83_u64
pub const KVM_SET_SREGS: UInt64 = 0x4138AE84_u64
pub const KVM_GET_MSRS: UInt64 = 0xC008AE88_u64
pub const KVM_SET_MSRS: UInt64 = 0x4008AE89_u64
pub const KVM_SET_CPUID2: UInt64 = 0x4008AE90_u64
pub const KVM_GET_MP_STATE: UInt64 = 0x8004AE98_u64
pub const KVM_SET_MP_STATE: UInt64 = 0x4004AE99_u64

# TAP, Vhost & VFIO kernel ioctls
pub const TUNSETIFF: UInt64 = 0x400454CA_u64
pub const TUNSETOFFLOAD: UInt64 = 0x400454D0_u64
pub const TUNSETVNETHDRSZ: UInt64 = 0x400454D8_u64
pub const TUN_F_CSUM: UInt64 = 0x01_u64
pub const TUN_F_TSO4: UInt64 = 0x02_u64
pub const TUN_F_TSO6: UInt64 = 0x04_u64
pub const TUN_F_TSO_ECN: UInt64 = 0x08_u64
pub const TUN_F_UFO: UInt64 = 0x10_u64
pub const VHOST_GET_FEATURES: UInt64 = 0x8008AF00_u64
pub const VHOST_SET_FEATURES: UInt64 = 0x4008AF00_u64
pub const VHOST_SET_OWNER: UInt64 = 0xAF01_u64
pub const VHOST_RESET_OWNER: UInt64 = 0xAF02_u64
pub const VHOST_SET_MEM_TABLE: UInt64 = 0x4008AF03_u64
pub const VHOST_SET_VRING_NUM: UInt64 = 0x4008AF10_u64
pub const VHOST_SET_VRING_ADDR: UInt64 = 0x4028AF11_u64
pub const VHOST_SET_VRING_BASE: UInt64 = 0x4008AF12_u64
pub const VHOST_GET_VRING_BASE: UInt64 = 0xC008AF12_u64
pub const VHOST_SET_VRING_KICK: UInt64 = 0x4008AF20_u64
pub const VHOST_SET_VRING_CALL: UInt64 = 0x4008AF21_u64
pub const VHOST_SET_VRING_ERR: UInt64 = 0x4008AF22_u64
pub const VHOST_NET_SET_BACKEND: UInt64 = 0x4008AF30_u64
pub const VHOST_VSOCK_SET_GUEST_CID: UInt64 = 0x4008AF60_u64
pub const VHOST_VSOCK_SET_RUNNING: UInt64 = 0x4004AF61_u64
pub const VFIO_GET_API_VERSION: UInt64 = 0x3B64_u64
pub const VFIO_CHECK_EXTENSION: UInt64 = 0x3B65_u64

# Linux POSIX / mmap / open / eventfd / tun flags
pub const O_RDONLY: Int32 = 0_i32
pub const O_RDWR: Int32 = 2_i32
pub const O_CREAT: Int32 = 64_i32
pub const O_NONBLOCK: Int32 = 2048_i32
pub const O_CLOEXEC: Int32 = 524288_i32

pub const PROT_READ: Int32 = 1_i32
pub const PROT_WRITE: Int32 = 2_i32
pub const MAP_SHARED: Int32 = 1_i32
pub const MAP_PRIVATE: Int32 = 2_i32
pub const MAP_ANONYMOUS: Int32 = 32_i32
pub const MAP_HUGETLB: Int32 = 262144_i32
pub const MADV_DONTNEED: Int32 = 4_i32
pub const EFD_NONBLOCK: Int32 = 2048_i32
pub const EFD_CLOEXEC: Int32 = 524288_i32
pub const MFD_CLOEXEC: UInt32 = 1_u32
pub const SEEK_END: Int32 = 2_i32
pub const FALLOC_PUNCH_HOLE_KEEP_SIZE: Int32 = 3_i32

pub const IFF_TAP: UInt16 = 0x0002_u16
pub const IFF_MULTI_QUEUE: UInt16 = 0x0100_u16
pub const IFF_NO_PI: UInt16 = 0x1000_u16
pub const IFF_VNET_HDR: UInt16 = 0x4000_u16

pub const AF_UNIX: Int32 = 1_i32
pub const SOCK_STREAM: Int32 = 1_i32
pub const SOCK_NONBLOCK: Int32 = 2048_i32
pub const SOCK_CLOEXEC: Int32 = 524288_i32
pub const ENOENT: Int32 = 2_i32
pub const EINTR: Int32 = 4_i32
pub const EAGAIN: Int32 = 11_i32

# POSIX signals
pub const SIGHUP: Int32 = 1_i32
pub const SIGINT: Int32 = 2_i32
pub const SIGKILL: Int32 = 9_i32
pub const SIGUSR1: Int32 = 10_i32
pub const SIGPIPE: Int32 = 13_i32
pub const SIGTERM: Int32 = 15_i32

# KVM extensions (KVM_CAP_*)
pub const KVM_CAP_IRQCHIP: Int32 = 0_i32
pub const KVM_CAP_HLT: Int32 = 1_i32
pub const KVM_CAP_USER_MEMORY: Int32 = 3_i32
pub const KVM_CAP_SET_TSS_ADDR: Int32 = 4_i32
pub const KVM_CAP_EXT_CPUID: Int32 = 7_i32
pub const KVM_CAP_NR_VCPUS: Int32 = 9_i32
pub const KVM_CAP_NR_MEMSLOTS: Int32 = 10_i32
pub const KVM_CAP_COALESCED_MMIO: Int32 = 15_i32
pub const KVM_CAP_IRQFD: Int32 = 32_i32
pub const KVM_CAP_PIT2: Int32 = 33_i32
pub const KVM_CAP_IOEVENTFD: Int32 = 36_i32
pub const KVM_CAP_SET_IDENTITY_MAP_ADDR: Int32 = 37_i32
pub const KVM_CAP_HYPERV: Int32 = 44_i32
pub const KVM_CAP_HYPERV_VAPIC: Int32 = 45_i32
pub const KVM_CAP_HYPERV_SPIN: Int32 = 46_i32
pub const KVM_CAP_MAX_VCPUS: Int32 = 66_i32
pub const KVM_CAP_SIGNAL_MSI: Int32 = 77_i32
pub const KVM_CAP_HYPERV_TIME: Int32 = 96_i32
pub const KVM_CAP_SPLIT_IRQCHIP: Int32 = 121_i32
pub const KVM_CAP_HYPERV_SYNIC: Int32 = 123_i32
pub const KVM_CAP_HYPERV_VP_INDEX: Int32 = 124_i32
pub const KVM_CAP_HYPERV_EVENTFD: Int32 = 125_i32
pub const KVM_CAP_HYPERV_TLBFLUSH: Int32 = 126_i32
pub const KVM_CAP_X2APIC_API: Int32 = 129_i32
pub const KVM_CAP_IMMEDIATE_EXIT: Int32 = 136_i32
pub const KVM_CAP_HYPERV_SYNIC2: Int32 = 148_i32
pub const KVM_CAP_HYPERV_SEND_IPI: Int32 = 157_i32

# Memory slot / PIT / IRQFD / IOEVENTFD / CPUID flags
pub const KVM_MEM_LOG_DIRTY_PAGES: UInt32 = 1_u32
pub const KVM_MEM_READONLY: UInt32 = 2_u32
pub const KVM_PIT_SPEAKER_DUMMY: UInt32 = 1_u32
pub const KVM_IRQFD_FLAG_DEASSIGN: UInt32 = 1_u32
pub const KVM_IRQFD_FLAG_RESAMPLE: UInt32 = 2_u32
pub const KVM_IOEVENTFD_FLAG_DATAMATCH: UInt32 = 1_u32
pub const KVM_IOEVENTFD_FLAG_PIO: UInt32 = 2_u32
pub const KVM_IOEVENTFD_FLAG_DEASSIGN: UInt32 = 4_u32
pub const KVM_CPUID_FLAG_SIGNIFCANT_INDEX: UInt32 = 1_u32

# vCPU MP States
pub const KVM_MP_STATE_RUNNABLE: UInt32 = 0_u32
pub const KVM_MP_STATE_UNINITIALIZED: UInt32 = 1_u32
pub const KVM_MP_STATE_INIT_RECEIVED: UInt32 = 2_u32
pub const KVM_MP_STATE_HALTED: UInt32 = 3_u32
pub const KVM_MP_STATE_SIPI_RECEIVED: UInt32 = 4_u32

# KVM_RUN exit reasons
pub const KVM_EXIT_UNKNOWN: UInt32 = 0_u32
pub const KVM_EXIT_EXCEPTION: UInt32 = 1_u32
pub const KVM_EXIT_IO: UInt32 = 2_u32
pub const KVM_EXIT_HYPERCALL: UInt32 = 3_u32
pub const KVM_EXIT_DEBUG: UInt32 = 4_u32
pub const KVM_EXIT_HLT: UInt32 = 5_u32
pub const KVM_EXIT_MMIO: UInt32 = 6_u32
pub const KVM_EXIT_IRQ_WINDOW_OPEN: UInt32 = 7_u32
pub const KVM_EXIT_SHUTDOWN: UInt32 = 8_u32
pub const KVM_EXIT_FAIL_ENTRY: UInt32 = 9_u32
pub const KVM_EXIT_INTR: UInt32 = 10_u32
pub const KVM_EXIT_INTERNAL_ERROR: UInt32 = 17_u32
pub const KVM_EXIT_SYSTEM_EVENT: UInt32 = 24_u32
pub const KVM_EXIT_IOAPIC_EOI: UInt32 = 26_u32
pub const KVM_EXIT_HYPERV: UInt32 = 27_u32
pub const KVM_EXIT_X86_RDMSR: UInt32 = 29_u32
pub const KVM_EXIT_X86_WRMSR: UInt32 = 30_u32

pub const KVM_EXIT_IO_IN: UInt8 = 0_u8
pub const KVM_EXIT_IO_OUT: UInt8 = 1_u8

# KVM_EXIT_SYSTEM_EVENT types (<linux/kvm.h>)
pub const KVM_SYSTEM_EVENT_SHUTDOWN: UInt32 = 1_u32
pub const KVM_SYSTEM_EVENT_RESET: UInt32 = 2_u32
pub const KVM_SYSTEM_EVENT_CRASH: UInt32 = 3_u32

# Exact byte offsets inside Linux x86-64 `struct kvm_run`
pub const KVM_RUN_OFF_IMMEDIATE_EXIT: UInt64 = 1_u64
pub const KVM_RUN_OFF_EXIT_REASON: UInt64 = 8_u64
pub const KVM_RUN_OFF_IO_DIRECTION: UInt64 = 32_u64
pub const KVM_RUN_OFF_IO_SIZE: UInt64 = 33_u64
pub const KVM_RUN_OFF_IO_PORT: UInt64 = 34_u64
pub const KVM_RUN_OFF_IO_COUNT: UInt64 = 36_u64
pub const KVM_RUN_OFF_IO_DATA_OFFSET: UInt64 = 40_u64
pub const KVM_RUN_OFF_MMIO_PHYS_ADDR: UInt64 = 32_u64
pub const KVM_RUN_OFF_MMIO_DATA: UInt64 = 40_u64
pub const KVM_RUN_OFF_MMIO_LEN: UInt64 = 48_u64
pub const KVM_RUN_OFF_MMIO_IS_WRITE: UInt64 = 52_u64
pub const KVM_RUN_OFF_FAIL_ENTRY_REASON: UInt64 = 32_u64
pub const KVM_RUN_OFF_INTERNAL_SUBERROR: UInt64 = 32_u64
pub const KVM_RUN_OFF_SYSTEM_EVENT_TYPE: UInt64 = 32_u64

# ============================================================================
# Formally Verified Linux `_IOC` Request Encoder & Civil UTC Date Kernel
# ============================================================================

pub verified total def ioc_encode(dir: UInt64, magic: UInt64, nr: UInt64, size: UInt64) -> res: UInt64
  requires dir <= 3 && magic <= 255 && nr <= 255 && size <= 16383
  ensures  (res & 255) == nr
  ensures  ((res >> 8) & 255) == magic
  ensures  ((res >> 16) & 16383) == size
  ensures  ((res >> 30) & 3) == dir

  dir * 1073741824_u64 + size * 65536_u64 + magic * 256_u64 + nr
end

# ============================================================================
# Exact Linux Kernel ABI Structs (#[repr(C)])
# ============================================================================

#[repr(C)]
struct PtrBox
  ptr: RawPtr
end

#[repr(C)]
struct U64Box
  val: UInt64
end

#[repr(C)]
struct U32Box
  val: UInt32
end

#[repr(C)]
struct U16Box
  val: UInt16
end

#[repr(C)]
struct U8Box
  val: UInt8
end

#[repr(C)]
pub struct KvmRegs
  rax: UInt64
  rbx: UInt64
  rcx: UInt64
  rdx: UInt64
  rsi: UInt64
  rdi: UInt64
  rsp: UInt64
  rbp: UInt64
  r8: UInt64
  r9: UInt64
  r10: UInt64
  r11: UInt64
  r12: UInt64
  r13: UInt64
  r14: UInt64
  r15: UInt64
  rip: UInt64
  rflags: UInt64
end

#[repr(C)]
pub struct KvmSegment
  base: UInt64
  limit: UInt32
  selector: UInt16
  seg_type: UInt8
  present: UInt8
  dpl: UInt8
  db: UInt8
  s: UInt8
  l: UInt8
  g: UInt8
  avl: UInt8
  unusable: UInt8
  padding: UInt8
end

#[repr(C)]
pub struct KvmDtable
  base: UInt64
  limit: UInt16
  pad0: UInt16
  pad1: UInt16
  pad2: UInt16
end

#[repr(C)]
pub struct KvmSregs
  cs: KvmSegment
  ds: KvmSegment
  es: KvmSegment
  fs: KvmSegment
  gs: KvmSegment
  ss: KvmSegment
  tr: KvmSegment
  ldt: KvmSegment
  gdt: KvmDtable
  idt: KvmDtable
  cr0: UInt64
  cr2: UInt64
  cr3: UInt64
  cr4: UInt64
  cr8: UInt64
  efer: UInt64
  apic_base: UInt64
  int_bm0: UInt64
  int_bm1: UInt64
  int_bm2: UInt64
  int_bm3: UInt64
end

#[repr(C)]
pub struct KvmUserspaceMemoryRegion
  slot: UInt32
  flags: UInt32
  guest_phys_addr: UInt64
  memory_size: UInt64
  userspace_addr: UInt64
end

#[repr(C)]
pub struct KvmCpuidEntry2
  function: UInt32
  index: UInt32
  flags: UInt32
  eax: UInt32
  ebx: UInt32
  ecx: UInt32
  edx: UInt32
  pad0: UInt32
  pad1: UInt32
  pad2: UInt32
end

#[repr(C)]
pub struct KvmMsi
  address_lo: UInt32
  address_hi: UInt32
  data: UInt32
  flags: UInt32
  devid: UInt32
  pad0: UInt32
  pad1: UInt32
  pad2: UInt32
end

#[repr(C)]
pub struct KvmIrqLevel
  irq: UInt32
  level: UInt32
end

#[repr(C)]
pub struct KvmIrqfd
  fd: UInt32
  gsi: UInt32
  flags: UInt32
  resamplefd: UInt32
  pad0: UInt64
  pad1: UInt64
end

#[repr(C)]
pub struct KvmIoeventfd
  datamatch: UInt64
  addr: UInt64
  len: UInt32
  fd: Int32
  flags: UInt32
  pad0: UInt32
  pad1: UInt64
  pad2: UInt64
  pad3: UInt64
  pad4: UInt64
end

#[repr(C)]
pub struct KvmPitConfig
  flags: UInt32
  pad0: UInt32
  pad1: UInt64
  pad2: UInt64
  pad3: UInt64
  pad4: UInt64
  pad5: UInt64
  pad6: UInt64
  pad7: UInt64
end

#[repr(C)]
pub struct KvmMpState
  mp_state: UInt32
end

#[repr(C)]
pub struct KvmSingleMsr
  nmsrs: UInt32
  pad: UInt32
  index: UInt32
  reserved: UInt32
  data: UInt64
end

#[repr(C)]
pub struct KvmEnableCap
  cap: UInt32
  flags: UInt32
  arg0: UInt64
  arg1: UInt64
  arg2: UInt64
  arg3: UInt64
  pad0: UInt64
  pad1: UInt64
  pad2: UInt64
  pad3: UInt64
  pad4: UInt64
  pad5: UInt64
  pad6: UInt64
  pad7: UInt64
end

# Exact Linux <linux/vhost.h> ABI Structs (#[repr(C)])
#[repr(C)]
pub struct VhostVringState
  index: UInt32
  num: UInt32
end

#[repr(C)]
pub struct VhostVringFile
  index: UInt32
  fd: Int32
end

#[repr(C)]
pub struct VhostVringAddr
  index: UInt32
  flags: UInt32
  desc_user_addr: UInt64
  used_user_addr: UInt64
  avail_user_addr: UInt64
  log_guest_addr: UInt64
end

#[repr(C)]
pub struct VhostMemoryRegion
  guest_phys_addr: UInt64
  memory_size: UInt64
  userspace_addr: UInt64
  flags_padding: UInt64
end

pub struct KvmIoExitInfo
  direction: UInt8
  size: UInt8
  port: UInt16
  count: UInt32
  data_offset: UInt64
end

# ============================================================================
# Direct Standard `libc` Linux Syscall Bindings (ZERO custom C files!)
# ============================================================================

extern_spec("libc")
  def c_open(path: CStr, flags: Int32, mode: Int32) -> Int32 as "open"
  def c_close(fd: Int32) -> Int32 as "close"
  def c_ioctl(fd: Int32, req: UInt64, arg: RawPtr) -> Int32 as "ioctl"
  def c_ioctl_regs(fd: Int32, req: UInt64, mut regs: KvmRegs) -> Int32 as "ioctl"
  def c_ioctl_sregs(fd: Int32, req: UInt64, mut sregs: KvmSregs) -> Int32 as "ioctl"
  def c_ioctl_mem(fd: Int32, req: UInt64, reg: KvmUserspaceMemoryRegion) -> Int32 as "ioctl"
  def c_ioctl_irq(fd: Int32, req: UInt64, irq: KvmIrqLevel) -> Int32 as "ioctl"
  def c_ioctl_irqfd(fd: Int32, req: UInt64, req_s: KvmIrqfd) -> Int32 as "ioctl"
  def c_ioctl_ioeventfd(fd: Int32, req: UInt64, req_s: KvmIoeventfd) -> Int32 as "ioctl"
  def c_ioctl_pit(fd: Int32, req: UInt64, cfg: KvmPitConfig) -> Int32 as "ioctl"
  def c_ioctl_msi(fd: Int32, req: UInt64, msi: KvmMsi) -> Int32 as "ioctl"
  def c_ioctl_mp(fd: Int32, req: UInt64, mut st: KvmMpState) -> Int32 as "ioctl"
  def c_ioctl_msr(fd: Int32, req: UInt64, mut msr: KvmSingleMsr) -> Int32 as "ioctl"
  def c_ioctl_cap(fd: Int32, req: UInt64, cap: KvmEnableCap) -> Int32 as "ioctl"
  def c_ioctl_u64box(fd: Int32, req: UInt64, mut box: U64Box) -> Int32 as "ioctl"
  def c_ioctl_u32box(fd: Int32, req: UInt64, mut box: U32Box) -> Int32 as "ioctl"
  def c_ioctl_vhost_state(fd: Int32, req: UInt64, mut st: VhostVringState) -> Int32 as "ioctl"
  def c_ioctl_vhost_file(fd: Int32, req: UInt64, vf: VhostVringFile) -> Int32 as "ioctl"
  def c_ioctl_vhost_addr(fd: Int32, req: UInt64, va: VhostVringAddr) -> Int32 as "ioctl"

  def c_mmap(addr: RawPtr, len: Size, prot: Int32, flags: Int32, fd: Int32, offset: Int64) -> RawPtr as "mmap"
  def c_munmap(addr: RawPtr, len: Size) -> Int32 as "munmap"
  def c_madvise(addr: RawPtr, len: Size, advice: Int32) -> Int32 as "madvise"

  def c_pread(fd: Int32, buf: RawPtr, len: Size, offset: Int64) -> Int64 as "pread"
  def c_pwrite(fd: Int32, buf: RawPtr, len: Size, offset: Int64) -> Int64 as "pwrite"
  def c_lseek(fd: Int32, offset: Int64, whence: Int32) -> Int64 as "lseek"
  def c_ftruncate(fd: Int32, len: Int64) -> Int32 as "ftruncate"
  def c_fsync(fd: Int32) -> Int32 as "fsync"
  def c_fallocate(fd: Int32, mode: Int32, offset: Int64, len: Int64) -> Int32 as "fallocate"
  def c_read(fd: Int32, buf: RawPtr, len: Size) -> Int64 as "read"
  def c_write(fd: Int32, buf: RawPtr, len: Size) -> Int64 as "write"
  def c_unlink(path: CStr) -> Int32 as "unlink"
  def c_chmod(path: CStr, mode: UInt32) -> Int32 as "chmod"
  def c_chdir(path: CStr) -> Int32 as "chdir"

  def c_fork -> Int32 as "fork"
  def c_setsid -> Int32 as "setsid"
  def c_dup2(oldfd: Int32, newfd: Int32) -> Int32 as "dup2"
  def c_umask(mask: UInt32) -> UInt32 as "umask"
  def c_kill(pid: Int32, sig: Int32) -> Int32 as "kill"
  def c_getpid -> Int32 as "getpid"
  def c_gettid -> Int32 as "gettid"
  def c_exit(code: Int32) as "_exit"
  def c_pthread_create(mut tid: U64Box, attr: RawPtr, start_routine: RawPtr, arg: RawPtr) -> Int32 as "pthread_create"
  def c_pthread_join(tid: UInt64, retval: RawPtr) -> Int32 as "pthread_join"
  def c_pthread_kill(tid: UInt64, sig: Int32) -> Int32 as "pthread_kill"
  def c_pthread_self -> UInt64 as "pthread_self"

  def c_eventfd(initval: UInt32, flags: Int32) -> Int32 as "eventfd"
  def c_memfd_create(name: CStr, flags: UInt32) -> Int32 as "memfd_create"
  def c_socket(domain: Int32, sock_type: Int32, proto: Int32) -> Int32 as "socket"
  def c_connect(fd: Int32, addr: RawPtr, addrlen: UInt32) -> Int32 as "connect"
  def c_bind(fd: Int32, addr: RawPtr, addrlen: UInt32) -> Int32 as "bind"
  def c_listen(fd: Int32, backlog: Int32) -> Int32 as "listen"
  def c_accept4(fd: Int32, addr: RawPtr, addrlen: RawPtr, flags: Int32) -> Int32 as "accept4"
  def c_sched_setaffinity(pid: Int32, cpusetsize: Size, mask: RawPtr) -> Int32 as "sched_setaffinity"
  def c_time(tloc: RawPtr) -> Int64 as "time"

  def c_memmove(dst: RawPtr, src: RawPtr, n: Size) -> RawPtr as "memmove"
  def c_memset(dst: RawPtr, ch: Int32, n: Size) -> RawPtr as "memset"
  def c_memcpy_ptr_to_u64(mut dst: U64Box, src: PtrBox, n: Size) -> RawPtr as "memcpy"
  def c_memcpy_u64_to_ptr(mut dst: PtrBox, src: U64Box, n: Size) -> RawPtr as "memcpy"
  def c_memcpy_from_mem_u8(mut dst: U8Box, src: RawPtr, n: Size) -> RawPtr as "memcpy"
  def c_memcpy_from_mem_u16(mut dst: U16Box, src: RawPtr, n: Size) -> RawPtr as "memcpy"
  def c_memcpy_from_mem_u32(mut dst: U32Box, src: RawPtr, n: Size) -> RawPtr as "memcpy"
  def c_memcpy_from_mem_u64(mut dst: U64Box, src: RawPtr, n: Size) -> RawPtr as "memcpy"
  def c_memcpy_to_mem_u8(dst: RawPtr, src: U8Box, n: Size) -> RawPtr as "memcpy"
  def c_memcpy_to_mem_u16(dst: RawPtr, src: U16Box, n: Size) -> RawPtr as "memcpy"
  def c_memcpy_to_mem_u32(dst: RawPtr, src: U32Box, n: Size) -> RawPtr as "memcpy"
  def c_memcpy_to_mem_u64(dst: RawPtr, src: U64Box, n: Size) -> RawPtr as "memcpy"
end

# ============================================================================
# Pure-Demantoid Pointer & Memory Primitives (Zero C!)
# ============================================================================

def neg_errno_i32 -> Int32
  e = sys.errno
  if e > 0_i32 then 0_i32 - e else -5_i32 end
end

def neg_errno_i64 -> Int64
  e = sys.errno
  if e > 0_i32 then 0 - e.to_int else -5 end
end

pub def ptr_to_u64(p: RawPtr) -> UInt64
  src = PtrBox.new(ptr: p)
  dst = U64Box.new(val: 0_u64)
  trusted(reason: "Reinterpret 8-byte RawPtr as UInt64 via libc memcpy") do
    _ = libc.c_memcpy_ptr_to_u64(mut dst, src, 8_u64)
  end
  dst.val
end

pub def u64_to_ptr(addr: UInt64) -> RawPtr
  src = U64Box.new(val: addr)
  dst = PtrBox.new(ptr: Ffi.null)
  trusted(reason: "Reinterpret 8-byte UInt64 address as RawPtr via libc memcpy") do
    _ = libc.c_memcpy_u64_to_ptr(mut dst, src, 8_u64)
  end
  dst.ptr
end

pub def ptr_offset(base: RawPtr, offset: UInt64) -> RawPtr
  u64_to_ptr(ptr_to_u64(base) + offset)
end

pub def mmap_failed?(p: RawPtr) -> Bool
  addr = ptr_to_u64(p)
  addr == 0_u64 || addr == 0xFFFFFFFFFFFFFFFF_u64
end

pub def mem_read_u8(base: RawPtr, offset: UInt64) -> UInt8
  dst = U8Box.new(val: 0_u8)
  src = ptr_offset(base, offset)
  trusted(reason: "Caller validated [offset, offset+1) inside mapped guest/kernel region") do
    _ = libc.c_memcpy_from_mem_u8(mut dst, src, 1_u64)
  end
  dst.val
end

pub def mem_read_u16(base: RawPtr, offset: UInt64) -> UInt16
  dst = U16Box.new(val: 0_u16)
  src = ptr_offset(base, offset)
  trusted(reason: "Caller validated [offset, offset+2) inside mapped guest/kernel region") do
    _ = libc.c_memcpy_from_mem_u16(mut dst, src, 2_u64)
  end
  dst.val
end

pub def mem_read_u32(base: RawPtr, offset: UInt64) -> UInt32
  dst = U32Box.new(val: 0_u32)
  src = ptr_offset(base, offset)
  trusted(reason: "Caller validated [offset, offset+4) inside mapped guest/kernel region") do
    _ = libc.c_memcpy_from_mem_u32(mut dst, src, 4_u64)
  end
  dst.val
end

pub def mem_read_u64(base: RawPtr, offset: UInt64) -> UInt64
  dst = U64Box.new(val: 0_u64)
  src = ptr_offset(base, offset)
  trusted(reason: "Caller validated [offset, offset+8) inside mapped guest/kernel region") do
    _ = libc.c_memcpy_from_mem_u64(mut dst, src, 8_u64)
  end
  dst.val
end

pub def mem_write_u8(base: RawPtr, offset: UInt64, v: UInt8)
  src = U8Box.new(val: v)
  dst = ptr_offset(base, offset)
  trusted(reason: "Caller validated [offset, offset+1) inside writable mapped region") do
    _ = libc.c_memcpy_to_mem_u8(dst, src, 1_u64)
  end
end

pub def mem_write_u16(base: RawPtr, offset: UInt64, v: UInt16)
  src = U16Box.new(val: v)
  dst = ptr_offset(base, offset)
  trusted(reason: "Caller validated [offset, offset+2) inside writable mapped region") do
    _ = libc.c_memcpy_to_mem_u16(dst, src, 2_u64)
  end
end

pub def mem_write_u32(base: RawPtr, offset: UInt64, v: UInt32)
  src = U32Box.new(val: v)
  dst = ptr_offset(base, offset)
  trusted(reason: "Caller validated [offset, offset+4) inside writable mapped region") do
    _ = libc.c_memcpy_to_mem_u32(dst, src, 4_u64)
  end
end

pub def mem_write_u64(base: RawPtr, offset: UInt64, v: UInt64)
  src = U64Box.new(val: v)
  dst = ptr_offset(base, offset)
  trusted(reason: "Caller validated [offset, offset+8) inside writable mapped region") do
    _ = libc.c_memcpy_to_mem_u64(dst, src, 8_u64)
  end
end

pub def mem_copy(dst_base: RawPtr, dst_off: UInt64, src_base: RawPtr, src_off: UInt64, len: UInt64)
  return if len == 0_u64
  dst = ptr_offset(dst_base, dst_off)
  src = ptr_offset(src_base, src_off)
  trusted(reason: "Caller validated dst and src spans for len bytes") do
    _ = libc.c_memmove(dst, src, len)
  end
end

pub def mem_zero(base: RawPtr, offset: UInt64, len: UInt64)
  return if len == 0_u64
  dst = ptr_offset(base, offset)
  trusted(reason: "Caller validated [offset, offset+len) inside writable mapped region") do
    _ = libc.c_memset(dst, 0_i32, len)
  end
end

# ============================================================================
# Direct Linux Kernel Syscall Wrappers (Returning Value or -errno)
# ============================================================================

pub def open_rw(path: StrView) -> Int32
  owned_path = path.to_string
  rc = trusted(reason: "POSIX open(path, O_RDWR|O_CLOEXEC, 0)") do
    libc.c_open(owned_path.as_cstr, O_RDWR | O_CLOEXEC, 0_i32)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

# Opens an EXISTING file read/write with O_RDWR|O_CLOEXEC (NEVER O_CREAT, NEVER O_TRUNC).
# Required for pre-initialized external shared-memory files (e.g. ivshmem BAR2).
pub def open_existing_rw(path: StrView) -> Int32
  open_rw(path)
end

pub def open_ro(path: StrView) -> Int32
  owned_path = path.to_string
  rc = trusted(reason: "POSIX open(path, O_RDONLY|O_CLOEXEC, 0)") do
    libc.c_open(owned_path.as_cstr, O_RDONLY | O_CLOEXEC, 0_i32)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def open_create_rw(path: StrView, mode: Int32) -> Int32
  owned_path = path.to_string
  rc = trusted(reason: "POSIX open(path, O_RDWR|O_CREAT|O_CLOEXEC, mode)") do
    libc.c_open(owned_path.as_cstr, O_RDWR | O_CREAT | O_CLOEXEC, mode)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def close_fd(fd: Int32) -> Int32
  return 0_i32 if fd < 0_i32
  rc = trusted(reason: "POSIX close(fd) on owned descriptor") do
    libc.c_close(fd)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def file_size(fd: Int32) -> Int64
  rc = trusted(reason: "POSIX lseek(fd, 0, SEEK_END) queries byte length of seekable fd") do
    libc.c_lseek(fd, 0, SEEK_END)
  end
  if rc < 0 then neg_errno_i64 else rc end
end

pub def ftruncate_fd(fd: Int32, size: Int64) -> Int32
  rc = trusted(reason: "POSIX ftruncate(fd, size)") do
    libc.c_ftruncate(fd, size)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def fsync_fd(fd: Int32) -> Int32
  rc = trusted(reason: "POSIX fsync(fd)") do
    libc.c_fsync(fd)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def pread_fd(fd: Int32, buf: RawPtr, len: UInt64, offset: UInt64) -> Int64
  rc = trusted(reason: "POSIX pread(fd, buf, len, offset) into validated guest/host buffer") do
    libc.c_pread(fd, buf, len, offset.to_int)
  end
  if rc < 0 then neg_errno_i64 else rc end
end

pub def pwrite_fd(fd: Int32, buf: RawPtr, len: UInt64, offset: UInt64) -> Int64
  rc = trusted(reason: "POSIX pwrite(fd, buf, len, offset) from validated guest/host buffer") do
    libc.c_pwrite(fd, buf, len, offset.to_int)
  end
  if rc < 0 then neg_errno_i64 else rc end
end

pub def punch_hole(fd: Int32, offset: UInt64, len: UInt64) -> Int32
  rc = trusted(reason: "Linux fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)") do
    libc.c_fallocate(fd, FALLOC_PUNCH_HOLE_KEEP_SIZE, offset.to_int, len.to_int)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def eventfd_create(initval: UInt32, nonblock: Bool) -> Int32
  flags = EFD_CLOEXEC | (if nonblock then EFD_NONBLOCK else 0_i32 end)
  rc = trusted(reason: "Linux eventfd(initval, flags)") do
    libc.c_eventfd(initval, flags)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def eventfd_signal(fd: Int32) -> Int32
  buf = Array[UInt8].new
  buf.resize!(8_u64)
  buf[0] = 1_u8
  rc = trusted(reason: "Write 8-byte counter=1 to eventfd") do
    libc.c_write(fd, buf.as_ptr, 8_u64)
  end
  if rc == 8 then 0_i32 else neg_errno_i32 end
end

# Reads the 8-byte eventfd counter. Returns counter value (>= 0), or -errno (e.g. -EAGAIN).
pub def eventfd_read(fd: Int32) -> Int64
  return -9 if fd < 0_i32
  dst = U64Box.new(val: 0_u64)
  buf = Array[UInt8].new
  buf.resize!(8_u64)
  rc = trusted(reason: "Read 8-byte counter from eventfd") do
    libc.c_read(fd, buf.as_mut_ptr, 8_u64)
  end
  return neg_errno_i64 if rc < 0
  return 0 if rc < 8
  dst.val = mem_read_u64(buf.as_ptr, 0_u64)
  dst.val.to_int
end

pub def memfd_create(name: StrView, size: UInt64) -> Int32
  owned_name = name.to_string
  fd = trusted(reason: "Linux memfd_create(name, MFD_CLOEXEC)") do
    libc.c_memfd_create(owned_name.as_cstr, MFD_CLOEXEC)
  end
  return neg_errno_i32 if fd < 0_i32
  if size > 0_u64
    rc = ftruncate_fd(fd, size.to_int)
    if rc < 0_i32
      _ = close_fd(fd)
      return rc
    end
  end
  fd
end

pub def mmap_anon(len: UInt64, hugepages: Bool) -> RawPtr
  flags = MAP_PRIVATE | MAP_ANONYMOUS | (if hugepages then MAP_HUGETLB else 0_i32 end)
  p = trusted(reason: "Linux mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)") do
    libc.c_mmap(Ffi.null, len, PROT_READ | PROT_WRITE, flags, -1_i32, 0)
  end
  if mmap_failed?(p) then Ffi.null else p end
end

pub def mmap_fd(fd: Int32, len: UInt64, offset: UInt64, shared: Bool, writable: Bool) -> RawPtr
  prot = PROT_READ | (if writable then PROT_WRITE else 0_i32 end)
  flags = if shared then MAP_SHARED else MAP_PRIVATE end
  p = trusted(reason: "Linux mmap(NULL, len, prot, flags, fd, offset)") do
    libc.c_mmap(Ffi.null, len, prot, flags, fd, offset.to_int)
  end
  if mmap_failed?(p) then Ffi.null else p end
end

# Maps an existing file/SHM descriptor PROT_READ|PROT_WRITE with MAP_SHARED at offset 0.
pub def mmap_file_shared(fd: Int32, size: UInt64) -> RawPtr
  return Ffi.null if fd < 0_i32 || size == 0_u64
  mmap_fd(fd, size, 0_u64, true, true)
end

pub def munmap_ptr(ptr: RawPtr, len: UInt64) -> Int32
  return 0_i32 if Ffi.null?(ptr) || len == 0_u64
  rc = trusted(reason: "Linux munmap(ptr, len)") do
    libc.c_munmap(ptr, len)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def madvise_dontneed(base: RawPtr, offset: UInt64, len: UInt64) -> Int32
  return 0_i32 if Ffi.null?(base) || len == 0_u64
  rc = trusted(reason: "Linux madvise(base+offset, len, MADV_DONTNEED) for VirtIO balloon reclaim") do
    libc.c_madvise(ptr_offset(base, offset), len, MADV_DONTNEED)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

# ============================================================================
# Pure-Demantoid KVM ioctl Wrappers
# ============================================================================

pub def kvm_ioctl_val(fd: Int32, req: UInt64, val: UInt64) -> Int32
  rc = trusted(reason: "Linux KVM ioctl(fd, req, val)") do
    libc.c_ioctl(fd, req, u64_to_ptr(val))
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_ioctl_ptr(fd: Int32, req: UInt64, arg: RawPtr) -> Int32
  rc = trusted(reason: "Linux KVM ioctl(fd, req, ptr)") do
    libc.c_ioctl(fd, req, arg)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_get_api_version(kvm_fd: Int32) -> Int32
  kvm_ioctl_val(kvm_fd, KVM_GET_API_VERSION, 0_u64)
end

pub def kvm_check_extension(fd: Int32, cap: Int32) -> Int32
  kvm_ioctl_val(fd, KVM_CHECK_EXTENSION, cap.to_u64)
end

pub def kvm_create_vm(kvm_fd: Int32, machine_type: UInt64) -> Int32
  kvm_ioctl_val(kvm_fd, KVM_CREATE_VM, machine_type)
end

pub def kvm_get_vcpu_mmap_size(kvm_fd: Int32) -> Int32
  kvm_ioctl_val(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0_u64)
end

pub def kvm_set_tss_addr(vm_fd: Int32, addr: UInt64) -> Int32
  kvm_ioctl_val(vm_fd, KVM_SET_TSS_ADDR, addr)
end

pub def kvm_set_identity_map_addr(vm_fd: Int32, addr: UInt64) -> Int32
  box = U64Box.new(val: addr)
  rc = trusted(reason: "KVM_SET_IDENTITY_MAP_ADDR ioctl") do
    libc.c_ioctl_u64box(vm_fd, KVM_SET_IDENTITY_MAP_ADDR, mut box)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_create_irqchip(vm_fd: Int32) -> Int32
  kvm_ioctl_val(vm_fd, KVM_CREATE_IRQCHIP, 0_u64)
end

pub def kvm_create_pit2(vm_fd: Int32, flags: UInt32) -> Int32
  cfg = KvmPitConfig.new(
    flags: flags, pad0: 0_u32,
    pad1: 0_u64, pad2: 0_u64, pad3: 0_u64, pad4: 0_u64,
    pad5: 0_u64, pad6: 0_u64, pad7: 0_u64
  )
  rc = trusted(reason: "KVM_CREATE_PIT2 ioctl") do
    libc.c_ioctl_pit(vm_fd, KVM_CREATE_PIT2, cfg)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_set_user_memory_region(vm_fd: Int32, region: KvmUserspaceMemoryRegion) -> Int32
  rc = trusted(reason: "KVM_SET_USER_MEMORY_REGION ioctl with verified host mapping") do
    libc.c_ioctl_mem(vm_fd, KVM_SET_USER_MEMORY_REGION, region)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_irq_line(vm_fd: Int32, irq: UInt32, level: UInt32) -> Int32
  req = KvmIrqLevel.new(irq: irq, level: level)
  rc = trusted(reason: "KVM_IRQ_LINE ioctl") do
    libc.c_ioctl_irq(vm_fd, KVM_IRQ_LINE, req)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_irqfd(vm_fd: Int32, fd: UInt32, gsi: UInt32, flags: UInt32, resamplefd: UInt32) -> Int32
  req = KvmIrqfd.new(fd: fd, gsi: gsi, flags: flags, resamplefd: resamplefd, pad0: 0_u64, pad1: 0_u64)
  rc = trusted(reason: "KVM_IRQFD ioctl") do
    libc.c_ioctl_irqfd(vm_fd, KVM_IRQFD, req)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_ioeventfd(vm_fd: Int32, datamatch: UInt64, addr: UInt64, len: UInt32, fd: Int32, flags: UInt32) -> Int32
  req = KvmIoeventfd.new(
    datamatch: datamatch, addr: addr, len: len, fd: fd, flags: flags,
    pad0: 0_u32, pad1: 0_u64, pad2: 0_u64, pad3: 0_u64, pad4: 0_u64
  )
  rc = trusted(reason: "KVM_IOEVENTFD ioctl") do
    libc.c_ioctl_ioeventfd(vm_fd, KVM_IOEVENTFD, req)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_signal_msi(vm_fd: Int32, msi: KvmMsi) -> Int32
  rc = trusted(reason: "KVM_SIGNAL_MSI ioctl") do
    libc.c_ioctl_msi(vm_fd, KVM_SIGNAL_MSI, msi)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_enable_cap(fd: Int32, cap: UInt32, arg0: UInt64, arg1: UInt64) -> Int32
  req = KvmEnableCap.new(
    cap: cap, flags: 0_u32,
    arg0: arg0, arg1: arg1, arg2: 0_u64, arg3: 0_u64,
    pad0: 0_u64, pad1: 0_u64, pad2: 0_u64, pad3: 0_u64,
    pad4: 0_u64, pad5: 0_u64, pad6: 0_u64, pad7: 0_u64
  )
  rc = trusted(reason: "KVM_ENABLE_CAP ioctl") do
    libc.c_ioctl_cap(fd, KVM_ENABLE_CAP, req)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_create_vcpu(vm_fd: Int32, vcpu_id: UInt32) -> Int32
  kvm_ioctl_val(vm_fd, KVM_CREATE_VCPU, vcpu_id.to_u64)
end

pub def kvm_run(vcpu_fd: Int32) -> Int32
  kvm_ioctl_val(vcpu_fd, KVM_RUN, 0_u64)
end

pub def kvm_get_regs(vcpu_fd: Int32, mut regs: KvmRegs) -> Int32
  rc = trusted(reason: "KVM_GET_REGS ioctl") do
    libc.c_ioctl_regs(vcpu_fd, KVM_GET_REGS, mut regs)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_set_regs(vcpu_fd: Int32, regs: KvmRegs) -> Int32
  r = regs
  rc = trusted(reason: "KVM_SET_REGS ioctl") do
    libc.c_ioctl_regs(vcpu_fd, KVM_SET_REGS, mut r)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_get_sregs(vcpu_fd: Int32, mut sregs: KvmSregs) -> Int32
  rc = trusted(reason: "KVM_GET_SREGS ioctl") do
    libc.c_ioctl_sregs(vcpu_fd, KVM_GET_SREGS, mut sregs)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_set_sregs(vcpu_fd: Int32, sregs: KvmSregs) -> Int32
  s = sregs
  rc = trusted(reason: "KVM_SET_SREGS ioctl") do
    libc.c_ioctl_sregs(vcpu_fd, KVM_SET_SREGS, mut s)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_get_mp_state(vcpu_fd: Int32, mut out_state: UInt32) -> Int32
  st = KvmMpState.new(mp_state: 0_u32)
  rc = trusted(reason: "KVM_GET_MP_STATE ioctl") do
    libc.c_ioctl_mp(vcpu_fd, KVM_GET_MP_STATE, mut st)
  end
  if rc < 0_i32
    neg_errno_i32
  else
    out_state = st.mp_state
    rc
  end
end

pub def kvm_set_mp_state(vcpu_fd: Int32, state: UInt32) -> Int32
  st = KvmMpState.new(mp_state: state)
  rc = trusted(reason: "KVM_SET_MP_STATE ioctl") do
    libc.c_ioctl_mp(vcpu_fd, KVM_SET_MP_STATE, mut st)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def kvm_get_msr(vcpu_fd: Int32, index: UInt32, mut out_val: UInt64) -> Int32
  req = KvmSingleMsr.new(nmsrs: 1_u32, pad: 0_u32, index: index, reserved: 0_u32, data: 0_u64)
  rc = trusted(reason: "KVM_GET_MSRS ioctl (single entry)") do
    libc.c_ioctl_msr(vcpu_fd, KVM_GET_MSRS, mut req)
  end
  if rc < 0_i32
    neg_errno_i32
  else
    out_val = req.data
    rc
  end
end

pub def kvm_set_msr(vcpu_fd: Int32, index: UInt32, val: UInt64) -> Int32
  req = KvmSingleMsr.new(nmsrs: 1_u32, pad: 0_u32, index: index, reserved: 0_u32, data: val)
  rc = trusted(reason: "KVM_SET_MSRS ioctl (single entry)") do
    libc.c_ioctl_msr(vcpu_fd, KVM_SET_MSRS, mut req)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

# CPUID2 layout in Linux kernel:
#   u32 nent, u32 padding, followed by nent * 40-byte KvmCpuidEntry2 entries.
pub def kvm_get_supported_cpuid(kvm_fd: Int32, max_entries: UInt32) -> Array[KvmCpuidEntry2]
  out = Array[KvmCpuidEntry2].new
  return out if max_entries == 0_u32
  buf_len = 8_u64 + max_entries.to_u64 * 40_u64
  raw = Array[UInt8].new
  raw.resize!(buf_len)
  mem_write_u32(raw.as_mut_ptr, 0_u64, max_entries)
  mem_write_u32(raw.as_mut_ptr, 4_u64, 0_u32)
  rc = kvm_ioctl_ptr(kvm_fd, KVM_GET_SUPPORTED_CPUID, raw.as_mut_ptr)
  return out if rc < 0_i32
  nent = mem_read_u32(raw.as_mut_ptr, 0_u64)
  count = if nent <= max_entries then nent else max_entries end
  i = 0_u32
  while i < count
    off = 8_u64 + i.to_u64 * 40_u64
    out.push!(KvmCpuidEntry2.new(
      function: mem_read_u32(raw.as_mut_ptr, off),
      index: mem_read_u32(raw.as_mut_ptr, off + 4_u64),
      flags: mem_read_u32(raw.as_mut_ptr, off + 8_u64),
      eax: mem_read_u32(raw.as_mut_ptr, off + 12_u64),
      ebx: mem_read_u32(raw.as_mut_ptr, off + 16_u64),
      ecx: mem_read_u32(raw.as_mut_ptr, off + 20_u64),
      edx: mem_read_u32(raw.as_mut_ptr, off + 24_u64),
      pad0: 0_u32, pad1: 0_u32, pad2: 0_u32
    ))
    i += 1_u32
  end
  out
end

pub def kvm_set_cpuid2(vcpu_fd: Int32, entries: Array[KvmCpuidEntry2]) -> Int32
  count = entries.size
  return -22_i32 if count == 0_u64
  buf_len = 8_u64 + count * 40_u64
  raw = Array[UInt8].new
  raw.resize!(buf_len)
  mem_write_u32(raw.as_mut_ptr, 0_u64, count.to_u32)
  mem_write_u32(raw.as_mut_ptr, 4_u64, 0_u32)
  i = 0_u64
  while i < count
    e = entries[i]
    off = 8_u64 + i * 40_u64
    mem_write_u32(raw.as_mut_ptr, off, e.function)
    mem_write_u32(raw.as_mut_ptr, off + 4_u64, e.index)
    mem_write_u32(raw.as_mut_ptr, off + 8_u64, e.flags)
    mem_write_u32(raw.as_mut_ptr, off + 12_u64, e.eax)
    mem_write_u32(raw.as_mut_ptr, off + 16_u64, e.ebx)
    mem_write_u32(raw.as_mut_ptr, off + 20_u64, e.ecx)
    mem_write_u32(raw.as_mut_ptr, off + 24_u64, e.edx)
    i += 1_u64
  end
  kvm_ioctl_ptr(vcpu_fd, KVM_SET_CPUID2, raw.as_mut_ptr)
end

# ============================================================================
# Zero-Copy `struct kvm_run` Shared Page Accessors (Pure Demantoid)
# ============================================================================

pub def kvm_run_exit_reason(run_ptr: RawPtr) -> UInt32
  mem_read_u32(run_ptr, KVM_RUN_OFF_EXIT_REASON)
end

pub def kvm_run_set_immediate_exit(run_ptr: RawPtr, val: UInt8)
  mem_write_u8(run_ptr, KVM_RUN_OFF_IMMEDIATE_EXIT, val)
end

pub def kvm_run_io_direction(run_ptr: RawPtr) -> UInt8
  mem_read_u8(run_ptr, KVM_RUN_OFF_IO_DIRECTION)
end

pub def kvm_run_io_size(run_ptr: RawPtr) -> UInt8
  mem_read_u8(run_ptr, KVM_RUN_OFF_IO_SIZE)
end

pub def kvm_run_io_port(run_ptr: RawPtr) -> UInt16
  mem_read_u16(run_ptr, KVM_RUN_OFF_IO_PORT)
end

pub def kvm_run_io_count(run_ptr: RawPtr) -> UInt32
  mem_read_u32(run_ptr, KVM_RUN_OFF_IO_COUNT)
end

pub def kvm_run_io_data_offset(run_ptr: RawPtr) -> UInt64
  mem_read_u64(run_ptr, KVM_RUN_OFF_IO_DATA_OFFSET)
end

pub def kvm_run_io_read_val(run_ptr: RawPtr) -> UInt32
  sz = kvm_run_io_size(run_ptr)
  off = kvm_run_io_data_offset(run_ptr)
  if sz == 1_u8
    mem_read_u8(run_ptr, off).to_u32
  elsif sz == 2_u8
    mem_read_u16(run_ptr, off).to_u32
  elsif sz == 4_u8
    mem_read_u32(run_ptr, off)
  else
    0_u32
  end
end

pub def kvm_run_io_write_val(run_ptr: RawPtr, val: UInt32)
  sz = kvm_run_io_size(run_ptr)
  off = kvm_run_io_data_offset(run_ptr)
  if sz == 1_u8
    mem_write_u8(run_ptr, off, (val & 0xFF_u32).to_u8)
  elsif sz == 2_u8
    mem_write_u16(run_ptr, off, (val & 0xFFFF_u32).to_u16)
  elsif sz == 4_u8
    mem_write_u32(run_ptr, off, val)
  end
end

pub def decode_io_exit(run_ptr: RawPtr) -> KvmIoExitInfo
  KvmIoExitInfo.new(
    direction: kvm_run_io_direction(run_ptr),
    size: kvm_run_io_size(run_ptr),
    port: kvm_run_io_port(run_ptr),
    count: kvm_run_io_count(run_ptr),
    data_offset: kvm_run_io_data_offset(run_ptr)
  )
end

# Indexed element reader for string PIO (`rep outs`, count > 1).
pub def kvm_run_io_read_elem(run_ptr: RawPtr, idx: UInt32) -> UInt32
  sz = kvm_run_io_size(run_ptr)
  off = kvm_run_io_data_offset(run_ptr) + idx.to_u64 * sz.to_u64
  if sz == 1_u8
    mem_read_u8(run_ptr, off).to_u32
  elsif sz == 2_u8
    mem_read_u16(run_ptr, off).to_u32
  elsif sz == 4_u8
    mem_read_u32(run_ptr, off)
  else
    0_u32
  end
end

# Indexed element writer for string PIO (`rep ins`, count > 1).
pub def kvm_run_io_write_elem(run_ptr: RawPtr, idx: UInt32, val: UInt32)
  sz = kvm_run_io_size(run_ptr)
  off = kvm_run_io_data_offset(run_ptr) + idx.to_u64 * sz.to_u64
  if sz == 1_u8
    mem_write_u8(run_ptr, off, (val & 0xFF_u32).to_u8)
  elsif sz == 2_u8
    mem_write_u16(run_ptr, off, (val & 0xFFFF_u32).to_u16)
  elsif sz == 4_u8
    mem_write_u32(run_ptr, off, val)
  end
end

# Bulk reader for string PIO (`rep outs`): returns `count * size` bytes bounded by `mmap_size`.
pub def kvm_run_io_read_bytes(run_ptr: RawPtr, mmap_size: UInt64) -> Array[UInt8]
  out = Array[UInt8].new
  return out if Ffi.null?(run_ptr)
  sz = kvm_run_io_size(run_ptr).to_u64
  cnt = kvm_run_io_count(run_ptr).to_u64
  off = kvm_run_io_data_offset(run_ptr)
  total = sz * cnt
  return out if total == 0_u64 || off > mmap_size || total > mmap_size - off
  out.resize!(total)
  mem_copy(out.as_mut_ptr, 0_u64, run_ptr, off, total)
  out
end

# Bulk writer for string PIO (`rep ins`): copies `data` into `run_ptr + data_offset` bounded by `mmap_size`.
pub def kvm_run_io_write_bytes(run_ptr: RawPtr, mmap_size: UInt64, data: Array[UInt8]) -> Bool
  return false if Ffi.null?(run_ptr)
  sz = kvm_run_io_size(run_ptr).to_u64
  cnt = kvm_run_io_count(run_ptr).to_u64
  off = kvm_run_io_data_offset(run_ptr)
  cap = sz * cnt
  n = if data.size < cap then data.size else cap end
  return true if n == 0_u64
  return false if off > mmap_size || n > mmap_size - off
  mem_copy(run_ptr, off, data.as_ptr, 0_u64, n)
  true
end

pub def kvm_run_mmio_addr(run_ptr: RawPtr) -> UInt64
  mem_read_u64(run_ptr, KVM_RUN_OFF_MMIO_PHYS_ADDR)
end

pub def kvm_run_mmio_len(run_ptr: RawPtr) -> UInt32
  mem_read_u32(run_ptr, KVM_RUN_OFF_MMIO_LEN)
end

pub def kvm_run_mmio_is_write(run_ptr: RawPtr) -> UInt8
  mem_read_u8(run_ptr, KVM_RUN_OFF_MMIO_IS_WRITE)
end

pub def kvm_run_mmio_read_data(run_ptr: RawPtr) -> UInt64
  n = kvm_run_mmio_len(run_ptr)
  if n == 1_u32
    mem_read_u8(run_ptr, KVM_RUN_OFF_MMIO_DATA).to_u64
  elsif n == 2_u32
    mem_read_u16(run_ptr, KVM_RUN_OFF_MMIO_DATA).to_u64
  elsif n == 4_u32
    mem_read_u32(run_ptr, KVM_RUN_OFF_MMIO_DATA).to_u64
  else
    mem_read_u64(run_ptr, KVM_RUN_OFF_MMIO_DATA)
  end
end

pub def kvm_run_mmio_write_data(run_ptr: RawPtr, val: UInt64)
  n = kvm_run_mmio_len(run_ptr)
  if n == 1_u32
    mem_write_u8(run_ptr, KVM_RUN_OFF_MMIO_DATA, (val & 0xFF_u64).to_u8)
  elsif n == 2_u32
    mem_write_u16(run_ptr, KVM_RUN_OFF_MMIO_DATA, (val & 0xFFFF_u64).to_u16)
  elsif n == 4_u32
    mem_write_u32(run_ptr, KVM_RUN_OFF_MMIO_DATA, (val & 0xFFFFFFFF_u64).to_u32)
  else
    mem_write_u64(run_ptr, KVM_RUN_OFF_MMIO_DATA, val)
  end
end

pub def kvm_run_fail_entry_reason(run_ptr: RawPtr) -> UInt64
  mem_read_u64(run_ptr, KVM_RUN_OFF_FAIL_ENTRY_REASON)
end

pub def kvm_run_internal_suberror(run_ptr: RawPtr) -> UInt32
  mem_read_u32(run_ptr, KVM_RUN_OFF_INTERNAL_SUBERROR)
end

pub def kvm_run_system_event_type(run_ptr: RawPtr) -> UInt32
  mem_read_u32(run_ptr, KVM_RUN_OFF_SYSTEM_EVENT_TYPE)
end

# ============================================================================
# Pure-Demantoid TAP, Vhost, VFIO, CPU Pinning, Unix Socket & UTC Clock
# ============================================================================

pub def tap_open(ifname: StrView, vnet_hdr: Bool) -> Int32
  tun_dev = "/dev/net/tun".to_string
  fd = trusted(reason: "Open /dev/net/tun O_RDWR|O_NONBLOCK|O_CLOEXEC") do
    libc.c_open(tun_dev.as_cstr, O_RDWR | O_NONBLOCK | O_CLOEXEC, 0_i32)
  end
  return neg_errno_i32 if fd < 0_i32

  # Linux struct ifreq is 40 bytes on x86-64: char ifr_name[16] + short ifr_flags at offset 16.
  ifr = Array[UInt8].new
  ifr.resize!(40_u64)
  name_bytes = ifname.as_bytes
  max_n = if name_bytes.size < 15_u64 then name_bytes.size else 15_u64 end
  i = 0_u64
  while i < max_n
    ifr[i] = name_bytes[i]
    i += 1_u64
  end
  flags: UInt16 = IFF_TAP | IFF_NO_PI | (if vnet_hdr then IFF_VNET_HDR else 0_u16 end)
  mem_write_u16(ifr.as_mut_ptr, 16_u64, flags)

  rc = kvm_ioctl_ptr(fd, TUNSETIFF, ifr.as_mut_ptr)
  if rc < 0_i32
    _ = close_fd(fd)
    return rc
  end
  if vnet_hdr
    # Configure exact 12-byte VirtIO 1.2 virtio_net_hdr_v1 size.
    # Keep kernel RX offloads (TUNSETOFFLOAD) at 0 so every host->guest RX frame has valid
    # checksums and standard MTU framing (prevents Windows NetKVM.sys RSC/UFO BSODs while
    # preserving guest->host TX CSUM/TSO4/TSO6 offloads).
    _ = tap_set_vnet_hdr_sz(fd, 12_i32)
    _ = tap_set_offload(fd, 0_u64)
  end
  fd
end

pub def tap_set_vnet_hdr_sz(fd: Int32, hdr_sz: Int32) -> Int32
  buf = Array[UInt8].new
  buf.resize!(4_u64)
  mem_write_u32(buf.as_mut_ptr, 0_u64, hdr_sz.to_u32)
  kvm_ioctl_ptr(fd, TUNSETVNETHDRSZ, buf.as_mut_ptr)
end

pub def tap_set_offload(fd: Int32, flags: UInt64) -> Int32
  kvm_ioctl_val(fd, TUNSETOFFLOAD, flags)
end

pub def vhost_set_owner(vhost_fd: Int32) -> Int32
  kvm_ioctl_val(vhost_fd, VHOST_SET_OWNER, 0_u64)
end

pub def vhost_reset_owner(vhost_fd: Int32) -> Int32
  kvm_ioctl_val(vhost_fd, VHOST_RESET_OWNER, 0_u64)
end

pub def vhost_get_features(vhost_fd: Int32, mut out_features: UInt64) -> Int32
  box = U64Box.new(val: 0_u64)
  rc = trusted(reason: "VHOST_GET_FEATURES ioctl") do
    libc.c_ioctl_u64box(vhost_fd, VHOST_GET_FEATURES, mut box)
  end
  if rc < 0_i32
    neg_errno_i32
  else
    out_features = box.val
    rc
  end
end

pub def vhost_set_features(vhost_fd: Int32, features: UInt64) -> Int32
  box = U64Box.new(val: features)
  rc = trusted(reason: "VHOST_SET_FEATURES ioctl") do
    libc.c_ioctl_u64box(vhost_fd, VHOST_SET_FEATURES, mut box)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

# Linux struct vhost_memory: u32 nregions, u32 padding, followed by nregions * 32-byte vhost_memory_region.
pub def vhost_set_mem_table(vhost_fd: Int32, regions: Array[VhostMemoryRegion]) -> Int32
  n = regions.size
  return -22_i32 if n == 0_u64 || n > 512_u64
  buf_len = 8_u64 + n * 32_u64
  raw = Array[UInt8].new
  raw.resize!(buf_len)
  mem_write_u32(raw.as_mut_ptr, 0_u64, n.to_u32)
  mem_write_u32(raw.as_mut_ptr, 4_u64, 0_u32)
  i = 0_u64
  while i < n
    r = regions[i]
    off = 8_u64 + i * 32_u64
    mem_write_u64(raw.as_mut_ptr, off, r.guest_phys_addr)
    mem_write_u64(raw.as_mut_ptr, off + 8_u64, r.memory_size)
    mem_write_u64(raw.as_mut_ptr, off + 16_u64, r.userspace_addr)
    mem_write_u64(raw.as_mut_ptr, off + 24_u64, r.flags_padding)
    i += 1_u64
  end
  kvm_ioctl_ptr(vhost_fd, VHOST_SET_MEM_TABLE, raw.as_mut_ptr)
end

pub def vhost_set_vring_num(vhost_fd: Int32, index: UInt32, num: UInt32) -> Int32
  st = VhostVringState.new(index: index, num: num)
  rc = trusted(reason: "VHOST_SET_VRING_NUM ioctl") do
    libc.c_ioctl_vhost_state(vhost_fd, VHOST_SET_VRING_NUM, mut st)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def vhost_set_vring_addr(
  vhost_fd: Int32,
  index: UInt32,
  flags: UInt32,
  desc_hva: UInt64,
  used_hva: UInt64,
  avail_hva: UInt64,
  log_gpa: UInt64 = 0_u64
) -> Int32
  va = VhostVringAddr.new(
    index: index,
    flags: flags,
    desc_user_addr: desc_hva,
    used_user_addr: used_hva,
    avail_user_addr: avail_hva,
    log_guest_addr: log_gpa
  )
  rc = trusted(reason: "VHOST_SET_VRING_ADDR ioctl") do
    libc.c_ioctl_vhost_addr(vhost_fd, VHOST_SET_VRING_ADDR, va)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def vhost_set_vring_base(vhost_fd: Int32, index: UInt32, num: UInt32) -> Int32
  st = VhostVringState.new(index: index, num: num)
  rc = trusted(reason: "VHOST_SET_VRING_BASE ioctl") do
    libc.c_ioctl_vhost_state(vhost_fd, VHOST_SET_VRING_BASE, mut st)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def vhost_get_vring_base(vhost_fd: Int32, index: UInt32, mut out_num: UInt32) -> Int32
  st = VhostVringState.new(index: index, num: 0_u32)
  rc = trusted(reason: "VHOST_GET_VRING_BASE ioctl") do
    libc.c_ioctl_vhost_state(vhost_fd, VHOST_GET_VRING_BASE, mut st)
  end
  if rc < 0_i32
    neg_errno_i32
  else
    out_num = st.num
    rc
  end
end

pub def vhost_set_vring_kick(vhost_fd: Int32, index: UInt32, fd: Int32) -> Int32
  vf = VhostVringFile.new(index: index, fd: fd)
  rc = trusted(reason: "VHOST_SET_VRING_KICK ioctl") do
    libc.c_ioctl_vhost_file(vhost_fd, VHOST_SET_VRING_KICK, vf)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def vhost_set_vring_call(vhost_fd: Int32, index: UInt32, fd: Int32) -> Int32
  vf = VhostVringFile.new(index: index, fd: fd)
  rc = trusted(reason: "VHOST_SET_VRING_CALL ioctl") do
    libc.c_ioctl_vhost_file(vhost_fd, VHOST_SET_VRING_CALL, vf)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def vhost_set_vring_err(vhost_fd: Int32, index: UInt32, fd: Int32) -> Int32
  vf = VhostVringFile.new(index: index, fd: fd)
  rc = trusted(reason: "VHOST_SET_VRING_ERR ioctl") do
    libc.c_ioctl_vhost_file(vhost_fd, VHOST_SET_VRING_ERR, vf)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def vhost_net_set_backend(vhost_fd: Int32, index: UInt32, tap_fd: Int32) -> Int32
  vf = VhostVringFile.new(index: index, fd: tap_fd)
  rc = trusted(reason: "VHOST_NET_SET_BACKEND ioctl") do
    libc.c_ioctl_vhost_file(vhost_fd, VHOST_NET_SET_BACKEND, vf)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def vhost_vsock_set_cid(vhost_fd: Int32, guest_cid: UInt64) -> Int32
  box = U64Box.new(val: guest_cid)
  rc = trusted(reason: "VHOST_VSOCK_SET_GUEST_CID ioctl") do
    libc.c_ioctl_u64box(vhost_fd, VHOST_VSOCK_SET_GUEST_CID, mut box)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def vhost_vsock_set_running(vhost_fd: Int32, start: Bool) -> Int32
  box = U32Box.new(val: if start then 1_u32 else 0_u32 end)
  rc = trusted(reason: "VHOST_VSOCK_SET_RUNNING ioctl") do
    libc.c_ioctl_u32box(vhost_fd, VHOST_VSOCK_SET_RUNNING, mut box)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

# ============================================================================
# POSIX Process Daemonize, Signal Flag & OS Thread (pthread) Wrappers
# ============================================================================

pub def fork_process -> Int32
  rc = trusted(reason: "POSIX fork() for --daemonize process detachment") do
    libc.c_fork
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def setsid_process -> Int32
  rc = trusted(reason: "POSIX setsid() creates a new session in daemonized child") do
    libc.c_setsid
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def dup2_fd(oldfd: Int32, newfd: Int32) -> Int32
  rc = trusted(reason: "POSIX dup2(oldfd, newfd) redirects stdio descriptors") do
    libc.c_dup2(oldfd, newfd)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def umask_set(mask: UInt32) -> UInt32
  trusted(reason: "POSIX umask(mask) sets file creation mask") do
    libc.c_umask(mask)
  end
end

pub def chmod_path(path: StrView, mode: UInt32) -> Int32
  owned_path = path.to_string
  rc = trusted(reason: "POSIX chmod(path, mode)") do
    libc.c_chmod(owned_path.as_cstr, mode)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def chdir_path(path: StrView) -> Int32
  owned_path = path.to_string
  rc = trusted(reason: "POSIX chdir(path)") do
    libc.c_chdir(owned_path.as_cstr)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def getpid -> Int32
  trusted(reason: "POSIX getpid()") do
    libc.c_getpid
  end
end

pub def gettid -> Int32
  trusted(reason: "Linux gettid() returns OS thread ID for vm.vcpus thread_id") do
    libc.c_gettid
  end
end

pub def exit_immediate!(code: Int32)
  trusted(reason: "POSIX _exit(code) terminates parent immediately after fork without running child atexit handlers") do
    libc.c_exit(code)
  end
end

pub def kill_pid(pid: Int32, sig: Int32) -> Int32
  rc = trusted(reason: "POSIX kill(pid, sig)") do
    libc.c_kill(pid, sig)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

# Installs async-signal-safe SIGTERM + SIGINT flags and ignores SIGPIPE (via std.os.sys).
pub def install_sigterm_flag -> Int32
  _ = sys.ignore_pipe!
  r1 = sys.install_flag!(sys.SIGTERM)
  r2 = sys.install_flag!(sys.SIGINT)
  if r1.err? || r2.err? then -22_i32 else 0_i32 end
end

pub def sigterm_received? -> Bool
  sys.check_flag?(sys.SIGTERM) || sys.check_flag?(sys.SIGINT)
end

pub def take_sigterm_flag! -> Bool
  t = sys.take_flag!(sys.SIGTERM)
  i = sys.take_flag!(sys.SIGINT)
  t || i
end

# Redirects stdin (0), stdout (1), and stderr (2) to /dev/null.
pub def redirect_stdio_devnull -> Int32
  null_fd = open_rw("/dev/null")
  return null_fd if null_fd < 0_i32
  _ = dup2_fd(null_fd, 0_i32)
  _ = dup2_fd(null_fd, 1_i32)
  _ = dup2_fd(null_fd, 2_i32)
  if null_fd > 2_i32
    _ = close_fd(null_fd)
  end
  0_i32
end

# Direct POSIX pthread_create / pthread_join / pthread_kill wrappers.
pub def pthread_create(start_routine: RawPtr, arg: RawPtr, mut out_tid: UInt64) -> Int32
  return -22_i32 if Ffi.null?(start_routine)
  tid = U64Box.new(val: 0_u64)
  rc = trusted(reason: "POSIX pthread_create(&tid, NULL, start_routine, arg)") do
    libc.c_pthread_create(mut tid, Ffi.null, start_routine, arg)
  end
  if rc != 0_i32
    if rc > 0_i32 then 0_i32 - rc else rc end
  else
    out_tid = tid.val
    0_i32
  end
end

pub def pthread_join(tid: UInt64) -> Int32
  rc = trusted(reason: "POSIX pthread_join(tid, NULL)") do
    libc.c_pthread_join(tid, Ffi.null)
  end
  if rc != 0_i32
    if rc > 0_i32 then 0_i32 - rc else rc end
  else
    0_i32
  end
end

pub def pthread_kill(tid: UInt64, sig: Int32) -> Int32
  rc = trusted(reason: "POSIX pthread_kill(tid, sig) to kick vCPU out of KVM_RUN") do
    libc.c_pthread_kill(tid, sig)
  end
  if rc != 0_i32
    if rc > 0_i32 then 0_i32 - rc else rc end
  else
    0_i32
  end
end

pub def pthread_self -> UInt64
  trusted(reason: "POSIX pthread_self()") do
    libc.c_pthread_self
  end
end

pub def vfio_get_api_version(container_fd: Int32) -> Int32
  kvm_ioctl_val(container_fd, VFIO_GET_API_VERSION, 0_u64)
end

pub def vfio_check_extension(container_fd: Int32, ext: Int32) -> Int32
  kvm_ioctl_val(container_fd, VFIO_CHECK_EXTENSION, ext.to_u64)
end

pub def pin_current_thread(host_cpu: Int32) -> Int32
  return -22_i32 if host_cpu < 0_i32 || host_cpu >= 1024_i32
  mask = Array[UInt8].new
  mask.resize!(128_u64)
  byte_idx = (host_cpu / 8_i32).to_u64
  bit_idx = (host_cpu % 8_i32).to_u8
  mask[byte_idx] = (1_u8 << bit_idx)
  rc = trusted(reason: "Linux sched_setaffinity(0, 128, mask) pins current vCPU thread") do
    libc.c_sched_setaffinity(0_i32, 128_u64, mask.as_ptr)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

pub def unlink_path(path: StrView) -> Int32
  owned_path = path.to_string
  rc = trusted(reason: "POSIX unlink(path) removes stale Unix socket path") do
    libc.c_unlink(owned_path.as_cstr)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

def build_sockaddr_un(path: StrView) -> Array[UInt8]
  # Linux struct sockaddr_un: u16 sun_family (offset 0), char sun_path[108] (offset 2). Total 110 bytes.
  sa = Array[UInt8].new
  sa.resize!(110_u64)
  mem_write_u16(sa.as_mut_ptr, 0_u64, AF_UNIX.to_u16)
  pb = path.as_bytes
  max_n = if pb.size < 107_u64 then pb.size else 107_u64 end
  i = 0_u64
  while i < max_n
    sa[2_u64 + i] = pb[i]
    i += 1_u64
  end
  sa
end

pub def unix_connect(path: StrView) -> Int32
  fd = trusted(reason: "POSIX socket(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC, 0)") do
    libc.c_socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0_i32)
  end
  return neg_errno_i32 if fd < 0_i32

  sa = build_sockaddr_un(path)
  rc = trusted(reason: "POSIX connect() to AF_UNIX socket") do
    libc.c_connect(fd, sa.as_ptr, 110_u32)
  end
  if rc < 0_i32
    _ = close_fd(fd)
    return neg_errno_i32
  end
  fd
end

pub def unix_listen(path: StrView, backlog: Int32 = 8_i32) -> Int32
  _ = unlink_path(path)
  fd = trusted(reason: "POSIX socket(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0)") do
    libc.c_socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0_i32)
  end
  return neg_errno_i32 if fd < 0_i32

  sa = build_sockaddr_un(path)
  brc = trusted(reason: "POSIX bind() on AF_UNIX listening socket") do
    libc.c_bind(fd, sa.as_ptr, 110_u32)
  end
  if brc < 0_i32
    err = neg_errno_i32
    _ = close_fd(fd)
    return err
  end

  lrc = trusted(reason: "POSIX listen() on AF_UNIX listening socket") do
    libc.c_listen(fd, if backlog > 0_i32 then backlog else 8_i32 end)
  end
  if lrc < 0_i32
    err = neg_errno_i32
    _ = close_fd(fd)
    return err
  end
  fd
end

pub def unix_accept(listen_fd: Int32) -> Int32
  return -9_i32 if listen_fd < 0_i32
  rc = trusted(reason: "Linux accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK|SOCK_CLOEXEC)") do
    libc.c_accept4(listen_fd, Ffi.null, Ffi.null, SOCK_NONBLOCK | SOCK_CLOEXEC)
  end
  if rc < 0_i32 then neg_errno_i32 else rc end
end

# Non-blocking read from fd:
# - Returns `Ok(bytes)` with `bytes.size > 0` when data was read
# - Returns `Ok(empty)` on `EAGAIN` / `EINTR` (no data ready yet)
# - Returns `Err(0)` on peer EOF (`read == 0`)
# - Returns `Err(-errno)` on fatal I/O error
pub def fd_read_nonblock(fd: Int32, max_len: UInt64) -> Result[Array[UInt8], Int32]
  return Err(-9_i32) if fd < 0_i32
  return Ok(Array[UInt8].new) if max_len == 0_u64

  buf = Array[UInt8].new
  buf.resize!(max_len)
  n = trusted(reason: "POSIX read(fd, buf, max_len) on non-blocking socket/fd") do
    libc.c_read(fd, buf.as_mut_ptr, max_len)
  end
  if n < 0
    e = sys.errno
    if e == EAGAIN || e == EINTR
      return Ok(Array[UInt8].new)
    end
    return Err(if e > 0_i32 then 0_i32 - e else -5_i32 end)
  end
  return Err(0_i32) if n == 0
  buf.resize!(n.to_u64)
  Ok(buf)
end

pub def fd_write_all(fd: Int32, data: Bytes) -> Int32
  return -9_i32 if fd < 0_i32
  total = data.size
  return 0_i32 if total == 0_u64

  written = 0_u64
  eagain_retries = 0_i32
  while written < total
    slice = data.slice(written, total)
    rem = total - written
    n = trusted(reason: "POSIX write(fd, slice, rem) for complete frame delivery") do
      libc.c_write(fd, slice.as_ptr, rem)
    end
    if n < 0
      e = sys.errno
      if e == EINTR
        next
      elsif e == EAGAIN && eagain_retries < 64_i32
        eagain_retries += 1_i32
        next
      elsif e == EAGAIN && written > 0_u64
        # Return partial sent byte count before -EAGAIN so callers advance their TX buffer
        # instead of re-sending already-delivered bytes.
        return written.to_i32
      else
        err = if e > 0_i32 then 0_i32 - e else -5_i32 end
        return err
      end
    elsif n == 0
      return -32_i32
    else
      written += n.to_u64
      eagain_retries = 0_i32
    end
  end
  0_i32
end

pub def fd_write_bytes(fd: Int32, data: Array[UInt8]) -> Int32
  return -9_i32 if fd < 0_i32
  total = data.size
  return 0_i32 if total == 0_u64

  written = 0_u64
  eagain_retries = 0_i32
  while written < total
    rem = total - written
    p = ptr_offset(data.as_ptr, written)
    n = trusted(reason: "POSIX write(fd, data+written, rem) for complete buffer delivery") do
      libc.c_write(fd, p, rem)
    end
    if n < 0
      e = sys.errno
      if e == EINTR
        next
      elsif e == EAGAIN && eagain_retries < 64_i32
        eagain_retries += 1_i32
        next
      elsif e == EAGAIN && written > 0_u64
        # Return partial sent byte count before -EAGAIN so callers advance their TX buffer
        # instead of re-sending already-delivered bytes.
        return written.to_i32
      else
        err = if e > 0_i32 then 0_i32 - e else -5_i32 end
        return err
      end
    elsif n == 0
      return -32_i32
    else
      written += n.to_u64
      eagain_retries = 0_i32
    end
  end
  0_i32
end

pub struct UtcDateTime
  year: Int32
  mon: Int32
  mday: Int32
  wday: Int32
  hour: Int32
  min: Int32
  sec: Int32
end

# Monotonic host clock in nanoseconds (used by virtio-net firewall, conntrack, and QoS token buckets).
pub def clock_monotonic_ns -> UInt64
  ns = Clock.monotonic_ns
  if ns > 0 then ns.to_u64 else 0_u64 end
end

# Pure-Demantoid Howard Hinnant civil-from-days UTC calendar conversion (zero libc tm struct!)
pub def utc_now -> UtcDateTime
  epoch = trusted(reason: "POSIX time(NULL) returns current UTC epoch seconds") do
    libc.c_time(Ffi.null)
  end
  secs = if epoch < 0 then 0 else epoch end
  days = secs / 86400
  rem = secs % 86400
  hour = rem / 3600
  min = (rem % 3600) / 60
  sec = rem % 60
  # 1970-01-01 was Thursday (day-of-week 5 in 1=Sun..7=Sat)
  wday = ((days + 4) % 7) + 1

  z = days + 719468
  era = (if z >= 0 then z else z - 146096 end) / 146097
  doe = z - era * 146097
  yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
  y = yoe + era * 400
  doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
  mp = (5 * doy + 2) / 153
  d = doy - (153 * mp + 2) / 5 + 1
  m = if mp < 10 then mp + 3 else mp - 9 end
  year = if m <= 2 then y + 1 else y end

  UtcDateTime.new(
    year: year.to_i32, mon: m.to_i32, mday: d.to_i32, wday: wday.to_i32,
    hour: hour.to_i32, min: min.to_i32, sec: sec.to_i32
  )
end

# ============================================================================
# Zero-initialized ABI Struct Constructors
# ============================================================================

pub def zero_regs -> KvmRegs
  KvmRegs.new(
    rax: 0_u64, rbx: 0_u64, rcx: 0_u64, rdx: 0_u64,
    rsi: 0_u64, rdi: 0_u64, rsp: 0_u64, rbp: 0_u64,
    r8: 0_u64, r9: 0_u64, r10: 0_u64, r11: 0_u64,
    r12: 0_u64, r13: 0_u64, r14: 0_u64, r15: 0_u64,
    rip: 0_u64, rflags: 2_u64
  )
end

pub def zero_segment -> KvmSegment
  KvmSegment.new(
    base: 0_u64, limit: 0_u32, selector: 0_u16,
    seg_type: 0_u8, present: 0_u8, dpl: 0_u8, db: 0_u8,
    s: 0_u8, l: 0_u8, g: 0_u8, avl: 0_u8,
    unusable: 1_u8, padding: 0_u8
  )
end

pub def zero_dtable -> KvmDtable
  KvmDtable.new(base: 0_u64, limit: 0_u16, pad0: 0_u16, pad1: 0_u16, pad2: 0_u16)
end

pub def zero_sregs -> KvmSregs
  KvmSregs.new(
    cs: zero_segment, ds: zero_segment, es: zero_segment,
    fs: zero_segment, gs: zero_segment, ss: zero_segment,
    tr: zero_segment, ldt: zero_segment,
    gdt: zero_dtable, idt: zero_dtable,
    cr0: 0_u64, cr2: 0_u64, cr3: 0_u64, cr4: 0_u64, cr8: 0_u64,
    efer: 0_u64, apic_base: 0_u64,
    int_bm0: 0_u64, int_bm1: 0_u64, int_bm2: 0_u64, int_bm3: 0_u64
  )
end

pub def zero_cpuid_entry -> KvmCpuidEntry2
  KvmCpuidEntry2.new(
    function: 0_u32, index: 0_u32, flags: 0_u32,
    eax: 0_u32, ebx: 0_u32, ecx: 0_u32, edx: 0_u32,
    pad0: 0_u32, pad1: 0_u32, pad2: 0_u32
  )
end
