# Hyperion — x86-64 vCPU CPUID, Hyper-V Enlightenments & Boot State Setup
#
# 100% pure Demantoid. Builds filtered KVM CPUID2 tables with SMP topology,
# KVM paravirtualization signature, and full Windows 11 Hyper-V enlightenments
# (0x40000000..0x4000000A), plus real-mode UEFI reset, arbitrary real-mode,
# 64-bit long-mode identity paging + GDT setup, and host CPU pinning.

module HyperionX86Cpu

import kvm_abi
import kvm
import memory
import std.os.sys

# Local Linux KVM ioctl for querying host-supported Hyper-V CPUID leaves
# (_IOWR(KVMIO, 0xc1, struct kvm_cpuid2) = 0xC008AEC1, per <linux/kvm.h>)
pub const KVM_GET_SUPPORTED_HV_CPUID: UInt64 = 0xC008AEC1_u64

# ============================================================================
# x86-64 Control Register & Page Table Bit Constants
# ============================================================================

pub const CR0_PE: UInt64 = 0x0000_0001_u64
pub const CR0_MP: UInt64 = 0x0000_0002_u64
pub const CR0_ET: UInt64 = 0x0000_0010_u64
pub const CR0_NE: UInt64 = 0x0000_0020_u64
pub const CR0_WP: UInt64 = 0x0001_0000_u64
pub const CR0_AM: UInt64 = 0x0004_0000_u64
pub const CR0_NW: UInt64 = 0x2000_0000_u64
pub const CR0_CD: UInt64 = 0x4000_0000_u64
pub const CR0_PG: UInt64 = 0x8000_0000_u64

pub const CR4_PAE: UInt64 = 0x0000_0020_u64
pub const CR4_PGE: UInt64 = 0x0000_0080_u64
pub const CR4_OSFXSR: UInt64 = 0x0000_0200_u64
pub const CR4_OSXMMEXCPT: UInt64 = 0x0000_0400_u64

pub const EFER_SCE: UInt64 = 0x0000_0001_u64
pub const EFER_LME: UInt64 = 0x0000_0100_u64
pub const EFER_LMA: UInt64 = 0x0000_0400_u64
pub const EFER_NXE: UInt64 = 0x0000_0800_u64

pub const PTE_PRESENT: UInt64 = 0x001_u64
pub const PTE_WRITABLE: UInt64 = 0x002_u64
pub const PTE_USER: UInt64 = 0x004_u64
pub const PTE_PS_2M: UInt64 = 0x080_u64

# Hyper-V TLFS CPUID feature & recommendation bit constants (0x40000003 / 0x40000004)
pub const HV_VP_RUNTIME: UInt32 = 0x0000_0001_u32
pub const HV_TIME_REF_COUNT: UInt32 = 0x0000_0002_u32
pub const HV_SYNIC: UInt32 = 0x0000_0004_u32
pub const HV_STIMER: UInt32 = 0x0000_0008_u32
pub const HV_APIC_ACCESS: UInt32 = 0x0000_0010_u32
pub const HV_HYPERCALL: UInt32 = 0x0000_0020_u32
pub const HV_VP_INDEX: UInt32 = 0x0000_0040_u32
pub const HV_RESET: UInt32 = 0x0000_0080_u32
pub const HV_TIME_REF_TSC: UInt32 = 0x0000_0200_u32
pub const HV_FREQUENCIES: UInt32 = 0x0000_0800_u32

pub const HV_REC_TLBFLUSH_LOCAL: UInt32 = 0x0000_0002_u32
pub const HV_REC_TLBFLUSH_REMOTE: UInt32 = 0x0000_0004_u32
pub const HV_REC_VAPIC: UInt32 = 0x0000_0008_u32
pub const HV_REC_RESET: UInt32 = 0x0000_0010_u32
pub const HV_REC_RELAXED: UInt32 = 0x0000_0020_u32
pub const HV_REC_IPI: UInt32 = 0x0000_0400_u32
pub const HV_REC_EX_PROC_MASKS: UInt32 = 0x0000_1000_u32

pub const HV_DEFAULT_SPINLOCKS: UInt32 = 0x1FFF_u32

# ============================================================================
# Formally Verified x86-64 Topology, CPUID Packing & Paging Kernels (`dm verify`)
# ============================================================================

pub verified total def topology_valid?(vcpu_id: UInt32, vcpu_count: UInt32, cores: UInt32, threads: UInt32) -> res: Bool
  ensures res == (vcpu_count >= 1 && vcpu_count <= 255 && vcpu_id < vcpu_count && cores >= 1 && threads >= 1 && cores <= vcpu_count && threads <= 2)

  vcpu_count >= 1_u32 && vcpu_count <= 255_u32 && vcpu_id < vcpu_count && cores >= 1_u32 && threads >= 1_u32 && cores <= vcpu_count && threads <= 2_u32
end

pub verified total def pack_cpuid1_ebx(apic_id: UInt32, max_logical: UInt32, clflush_chunks: UInt32, brand_idx: UInt32) -> res: UInt32
  requires apic_id <= 255 && max_logical <= 255 && clflush_chunks <= 255 && brand_idx <= 255
  ensures  (res & 255) == brand_idx
  ensures  ((res >> 8) & 255) == clflush_chunks
  ensures  ((res >> 16) & 255) == max_logical
  ensures  ((res >> 24) & 255) == apic_id

  apic_id * 16777216_u32 + max_logical * 65536_u32 + clflush_chunks * 256_u32 + brand_idx
end

# Verified AMD CPUID 0x80000008 ECX packer:
# ECX[7:0] = NC (vcpu_count - 1), ECX[15:12] = ApicIdSize (apic_id_bits), ECX[31:16] = hi16.
pub verified total def pack_amd_80000008_ecx(hi16: UInt32, vcpu_count: UInt32, apic_id_bits: UInt32) -> res: UInt32
  requires hi16 <= 65535
  requires vcpu_count >= 1 && vcpu_count <= 256
  requires apic_id_bits <= 15
  ensures  (res & 255) == vcpu_count - 1
  ensures  ((res >> 12) & 15) == apic_id_bits
  ensures  (res >> 16) == hi16

  hi16 * 65536_u32 + apic_id_bits * 4096_u32 + (vcpu_count - 1_u32)
end

# Verified AMD CPUID 0x8000001E EBX packer:
# EBX[7:0] = CoreId, EBX[15:8] = ThreadsPerCore - 1.
pub verified total def pack_amd_8000001e_ebx(core_id: UInt32, threads_per_core: UInt32) -> res: UInt32
  requires core_id <= 255
  requires threads_per_core >= 1 && threads_per_core <= 256
  ensures  (res & 255) == core_id
  ensures  ((res >> 8) & 255) == threads_per_core - 1

  (threads_per_core - 1_u32) * 256_u32 + core_id
end

# Verified AMD CPUID 0x8000001D EAX cache-sharing packer:
# EAX[13:0] = lo14 (cache type/level/flags), EAX[25:14] = sharing_threads - 1, EAX[31:26] = hi6.
pub verified total def pack_amd_8000001d_eax(lo14: UInt32, sharing_threads: UInt32, hi6: UInt32) -> res: UInt32
  requires lo14 <= 16383
  requires sharing_threads >= 1 && sharing_threads <= 4096
  requires hi6 <= 63
  ensures  (res & 16383) == lo14
  ensures  ((res >> 14) & 4095) == sharing_threads - 1
  ensures  (res >> 26) == hi6

  hi6 * 67108864_u32 + (sharing_threads - 1_u32) * 16384_u32 + lo14
end

pub verified total def pt_entry_4k(next_table_gpa: UInt64, writable: Bool, user: Bool) -> res: UInt64
  requires (next_table_gpa % 4096) == 0
  requires next_table_gpa <= 0x000F_FFFF_FFFF_F000
  ensures  (res & 1) == 1
  ensures  (writable ==> ((res >> 1) & 1) == 1)
  ensures  (!writable ==> ((res >> 1) & 1) == 0)
  ensures  (user ==> ((res >> 2) & 1) == 1)
  ensures  (!user ==> ((res >> 2) & 1) == 0)
  ensures  (res / 4096) * 4096 == next_table_gpa

  w = if writable then 2_u64 else 0_u64 end
  u = if user then 4_u64 else 0_u64 end
  next_table_gpa + 1_u64 + w + u
end

pub verified total def pde_2m_entry(phys_2m_base: UInt64, writable: Bool, user: Bool) -> res: UInt64
  requires (phys_2m_base % 2097152) == 0
  requires phys_2m_base <= 0x000F_FFFF_FFE0_0000
  ensures  (res & 1) == 1
  ensures  ((res >> 7) & 1) == 1
  ensures  (writable ==> ((res >> 1) & 1) == 1)
  ensures  (!writable ==> ((res >> 1) & 1) == 0)
  ensures  (res / 2097152) * 2097152 == phys_2m_base

  w = if writable then 2_u64 else 0_u64 end
  u = if user then 4_u64 else 0_u64 end
  phys_2m_base + 129_u64 + w + u
end

pub verified total def gdt_limit_for_entries(num_entries: UInt64) -> res: UInt64
  requires num_entries >= 1 && num_entries <= 8192
  ensures  res == num_entries * 8 - 1
  ensures  res <= 65535

  num_entries * 8_u64 - 1_u64
end

pub verified total def real_mode_seg_base(selector: UInt64) -> res: UInt64
  requires selector <= 0xFFFF
  ensures  res == selector * 16
  ensures  res <= 0xFFFF0

  selector * 16_u64
end

pub verified total def sipi_cs_selector(start_page: UInt64) -> res: UInt64
  requires start_page <= 255
  ensures  res == start_page * 256
  ensures  res <= 0xFF00

  start_page * 256_u64
end

pub verified total def sipi_cs_base(start_page: UInt64) -> res: UInt64
  requires start_page <= 255
  ensures  res == start_page * 4096
  ensures  (res % 4096) == 0
  ensures  res <= 0xFF000

  start_page * 4096_u64
end

# ============================================================================
# Topology & Hyper-V Configuration Structs
# ============================================================================

pub struct CpuTopology
  vcpu_id: UInt32
  vcpu_count: UInt32
  cores_per_socket: UInt32
  threads_per_core: UInt32
end

impl CpuTopology
  pub def smp(vcpu_id: UInt32, vcpu_count: UInt32, threads_per_core: UInt32 = 1_u32) -> CpuTopology
    cnt = if vcpu_count == 0_u32 then 1_u32 else vcpu_count end
    t = if threads_per_core >= 2_u32 && cnt >= 2_u32 then 2_u32 else 1_u32 end
    cores = cnt / t
    CpuTopology.new(
      vcpu_id: vcpu_id,
      vcpu_count: cnt,
      cores_per_socket: if cores == 0_u32 then 1_u32 else cores end,
      threads_per_core: t
    )
  end
end

pub struct HypervConfig
  enabled: Bool
  relaxed: Bool
  vapic: Bool
  spinlocks: UInt32
  vp_index: Bool
  time_ref_count: Bool
  synic: Bool
  stimer: Bool
  apic_access: Bool
  reset: Bool
  frequencies: Bool
  tlbflush: Bool
  ipi: Bool
end

impl HypervConfig
  pub def disabled -> HypervConfig
    HypervConfig.new(
      enabled: false,
      relaxed: false,
      vapic: false,
      spinlocks: 0xFFFFFFFF_u32,
      vp_index: false,
      time_ref_count: false,
      synic: false,
      stimer: false,
      apic_access: false,
      reset: false,
      frequencies: false,
      tlbflush: false,
      ipi: false
    )
  end

  pub def win11_defaults -> HypervConfig
    HypervConfig.new(
      enabled: true,
      relaxed: true,
      vapic: true,
      spinlocks: HV_DEFAULT_SPINLOCKS,
      vp_index: true,
      time_ref_count: true,
      synic: true,
      stimer: true,
      apic_access: true,
      reset: true,
      frequencies: true,
      tlbflush: true,
      ipi: true
    )
  end
end

# ============================================================================
# CPUID Builder (SMP + KVM Paravirt + Windows 11 Hyper-V Enlightenments)
# ============================================================================

def make_cpuid_entry(function: UInt32, index: UInt32, flags: UInt32, eax: UInt32, ebx: UInt32, ecx: UInt32, edx: UInt32) -> kvm_abi.KvmCpuidEntry2
  kvm_abi.KvmCpuidEntry2.new(
    function: function,
    index: index,
    flags: flags,
    eax: eax,
    ebx: ebx,
    ecx: ecx,
    edx: edx,
    pad0: 0_u32,
    pad1: 0_u32,
    pad2: 0_u32
  )
end

def ceil_log2_u32(n: UInt32) -> UInt32
  return 0_u32 if n <= 1_u32
  shift = 0_u32
  v = 1_u32
  while v < n && shift < 31_u32
    v = v << 1_u32
    shift += 1_u32
  end
  shift
end

def next_pow2_u32(n: UInt32) -> UInt32
  return 1_u32 if n <= 1_u32
  v = 1_u32
  while v < n && v < 128_u32
    v = v << 1_u32
  end
  v
end

# Packs 4 ASCII bytes of a 48-byte NUL-padded CPUID brand string (0x80000002..0x80000004)
pub def pack_brand_u32(brand: StrView, word_idx: UInt64) -> UInt32
  b = brand.as_bytes
  base = word_idx * 4_u64
  acc = 0_u32
  k = 0_u64
  while k < 4_u64
    idx = base + k
    ch: UInt32 = if idx < b.size && idx < 47_u64 then b[idx].to_u32 else 0_u32 end
    acc = acc | (ch << (k * 8_u64).to_u32)
    k += 1_u64
  end
  acc
end

def make_brand_leaf(function: UInt32, brand: StrView, first_word: UInt64) -> kvm_abi.KvmCpuidEntry2
  make_cpuid_entry(
    function,
    0_u32,
    0_u32,
    pack_brand_u32(brand, first_word),
    pack_brand_u32(brand, first_word + 1_u64),
    pack_brand_u32(brand, first_word + 2_u64),
    pack_brand_u32(brand, first_word + 3_u64)
  )
end

# Query KVM_GET_SUPPORTED_HV_CPUID (0xC008AE0F) directly via `std.os.sys.ioctl_ptr`
# Works on either `/dev/kvm` system fd (Linux >= 5.10) or a vCPU fd.
pub def query_supported_hv_cpuid(fd: Int32, max_entries: UInt32 = 64_u32) -> Array[kvm_abi.KvmCpuidEntry2]
  out = Array[kvm_abi.KvmCpuidEntry2].new
  return out if fd < 0_i32 || max_entries == 0_u32
  buf_len = 8_u64 + max_entries.to_u64 * 40_u64
  raw = Array[UInt8].new
  raw.resize!(buf_len)
  kvm_abi.mem_write_u32(raw.as_mut_ptr, 0_u64, max_entries)
  kvm_abi.mem_write_u32(raw.as_mut_ptr, 4_u64, 0_u32)
  rc = sys.ioctl_ptr(fd, KVM_GET_SUPPORTED_HV_CPUID, raw.as_mut_ptr)
  return out if rc.err?
  nent = kvm_abi.mem_read_u32(raw.as_mut_ptr, 0_u64)
  count = if nent <= max_entries then nent else max_entries end
  i = 0_u32
  while i < count
    off = 8_u64 + i.to_u64 * 40_u64
    out.push!(kvm_abi.KvmCpuidEntry2.new(
      function: kvm_abi.mem_read_u32(raw.as_mut_ptr, off),
      index: kvm_abi.mem_read_u32(raw.as_mut_ptr, off + 4_u64),
      flags: kvm_abi.mem_read_u32(raw.as_mut_ptr, off + 8_u64),
      eax: kvm_abi.mem_read_u32(raw.as_mut_ptr, off + 12_u64),
      ebx: kvm_abi.mem_read_u32(raw.as_mut_ptr, off + 16_u64),
      ecx: kvm_abi.mem_read_u32(raw.as_mut_ptr, off + 20_u64),
      edx: kvm_abi.mem_read_u32(raw.as_mut_ptr, off + 24_u64),
      pad0: 0_u32, pad1: 0_u32, pad2: 0_u32
    ))
    i += 1_u32
  end
  out
end

def find_cpuid_leaf(entries: Array[kvm_abi.KvmCpuidEntry2], function: UInt32) -> Option[kvm_abi.KvmCpuidEntry2]
  i = 0_u64
  while i < entries.size
    return Some(entries[i]) if entries[i].function == function
    i += 1_u64
  end
  None
end

pub def hv_cpuid_supports_synic?(hv_entries: Array[kvm_abi.KvmCpuidEntry2]) -> Bool
  match find_cpuid_leaf(hv_entries, 0x40000003_u32)
    when Some(e) then (e.eax & HV_SYNIC) != 0_u32
    when None    then false
  end
end

pub def filter_cpuid_entries(
  host_entries: Array[kvm_abi.KvmCpuidEntry2],
  topo: CpuTopology,
  hv: HypervConfig,
  caps: kvm.KvmCaps,
  hv_supported: Array[kvm_abi.KvmCpuidEntry2],
  brand_string: StrView = "Hyperion Virtual CPU"
) -> Array[kvm_abi.KvmCpuidEntry2]
  out = Array[kvm_abi.KvmCpuidEntry2].new

  brand = if brand_string.empty? then "Hyperion Virtual CPU" else brand_string end
  has_hv_ioctl = hv_supported.size > 0_u64
  use_hv = hv.enabled && (has_hv_ioctl || caps.hyperv)
  kvm_features_eax = 0_u32
  tpc_clamped = if topo.threads_per_core == 0_u32 then 1_u32 elsif topo.threads_per_core > 256_u32 then 256_u32 else topo.threads_per_core end
  vcpu_cnt_clamped = if topo.vcpu_count == 0_u32 then 1_u32 elsif topo.vcpu_count > 256_u32 then 256_u32 else topo.vcpu_count end
  smt_shift = ceil_log2_u32(tpc_clamped)
  logical_per_pkg = topo.cores_per_socket * tpc_clamped
  eff_logical = if logical_per_pkg < vcpu_cnt_clamped then vcpu_cnt_clamped else logical_per_pkg end
  core_shift = ceil_log2_u32(eff_logical)
  amd_apic_bits = if vcpu_cnt_clamped > 1_u32 then core_shift else 0_u32 end
  amd_apic_bits_clamped = if amd_apic_bits <= 15_u32 then amd_apic_bits else 15_u32 end
  core_id = (topo.vcpu_id / tpc_clamped) & 0xFF_u32
  max_logical_pow2 = next_pow2_u32(eff_logical)

  emitted_0b = false
  emitted_brand2 = false
  emitted_brand3 = false
  emitted_brand4 = false
  max_basic_leaf = 0_u32
  max_ext_leaf = 0_u32
  is_amd_vendor = match find_cpuid_leaf(host_entries, 0x00000000_u32)
    when Some(l0)
      # "AuthenticAMD": EBX="Auth", EDX="enti", ECX="cAMD"
      l0.ebx == 0x68747541_u32 && l0.edx == 0x69746E65_u32 && l0.ecx == 0x444D4163_u32
    when None
      false
  end

  i = 0_u64
  while i < host_entries.size
    e = host_entries[i]
    fn_num = e.function

    if fn_num == 0x00000000_u32
      max_basic_leaf = e.eax
    elsif fn_num == 0x80000000_u32
      max_ext_leaf = e.eax
    end

    # Capture host KVM paravirt features leaf before stripping 0x40000000..0x400001FF
    if fn_num == 0x40000001_u32
      kvm_features_eax = e.eax
    end

    if fn_num >= 0x40000000_u32 && fn_num <= 0x400001FF_u32
      i += 1_u64
      next
    end

    if fn_num == 0x00000001_u32
      # Full host CPU feature passthrough (-cpu host): preserve ALL host ECX/EDX feature bits
      # (SSE4.2/AES/AVX/FMA/F16C/XSAVE/RDRAND/POPCNT/X2APIC/TSC-Deadline/etc.), patching only
      # per-vCPU APIC ID, max addressable logical IDs per package, HTT, and Hypervisor Present.
      brand_idx = e.ebx & 0xFF_u32
      clflush = (e.ebx >> 8_u32) & 0xFF_u32
      apic = topo.vcpu_id & 0xFF_u32
      max_l = max_logical_pow2 & 0xFF_u32
      new_ebx = pack_cpuid1_ebx(apic, max_l, clflush, brand_idx)
      # Set ECX bit 31 (Hypervisor Present)
      new_ecx = e.ecx | 0x8000_0000_u32
      # Set EDX bit 28 (HTT) when SMP > 1 so OS reads EBX[23:16] logical processor count
      new_edx = if vcpu_cnt_clamped > 1_u32 then e.edx | 0x1000_0000_u32 else e.edx end
      out.push!(make_cpuid_entry(fn_num, e.index, e.flags, e.eax, new_ebx, new_ecx, new_edx))
    elsif fn_num == 0x00000004_u32
      # Intel Deterministic Cache Parameters: align EAX[25:14] (max addressable logical IDs sharing
      # cache - 1) and EAX[31:26] (max addressable core IDs per package - 1) with guest topology.
      cache_type = e.eax & 0x1F_u32
      if cache_type != 0_u32
        cache_level = (e.eax >> 5_u32) & 0x07_u32
        sharing = if cache_level >= 3_u32 then eff_logical else tpc_clamped end
        sharing_clamped = if sharing == 0_u32 then 1_u32 elsif sharing > 4096_u32 then 4096_u32 else sharing end
        cores_clamped = if topo.cores_per_socket == 0_u32 then 1_u32 elsif topo.cores_per_socket > 64_u32 then 64_u32 else topo.cores_per_socket end
        lo14 = e.eax & 0x3FFF_u32
        hi6 = cores_clamped - 1_u32
        new_eax = pack_amd_8000001d_eax(lo14, sharing_clamped, hi6)
        out.push!(make_cpuid_entry(fn_num, e.index, e.flags, new_eax, e.ebx, e.ecx, e.edx))
      else
        out.push!(e)
      end
    elsif fn_num == 0x0000000B_u32
      # Emit complete 3-subleaf Extended Topology Enumeration once (KVM_GET_SUPPORTED_CPUID
      # often returns only idx=0 on AMD hosts, omitting idx=1 Core level which caused Linux
      # to report 1 core per socket / N sockets!).
      if !emitted_0b
        out.push!(make_cpuid_entry(0x0000000B_u32, 0_u32, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, smt_shift, tpc_clamped, 0x0100_u32, topo.vcpu_id))
        out.push!(make_cpuid_entry(0x0000000B_u32, 1_u32, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, core_shift, eff_logical, 0x0201_u32, topo.vcpu_id))
        out.push!(make_cpuid_entry(0x0000000B_u32, 2_u32, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, 0_u32, 0_u32, 0x0002_u32, topo.vcpu_id))
        emitted_0b = true
      end
    elsif fn_num == 0x0000001F_u32
      # Intel V2 Extended Topology Enumeration leaf (if exposed by host)
      if e.index == 0_u32
        out.push!(make_cpuid_entry(fn_num, 0_u32, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, smt_shift, tpc_clamped, 0x0100_u32, topo.vcpu_id))
      elsif e.index == 1_u32
        out.push!(make_cpuid_entry(fn_num, 1_u32, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, core_shift, eff_logical, 0x0201_u32, topo.vcpu_id))
      else
        out.push!(make_cpuid_entry(fn_num, e.index, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, 0_u32, 0_u32, e.index & 0xFF_u32, topo.vcpu_id))
      end
    elsif fn_num == 0x80000002_u32
      out.push!(make_brand_leaf(0x80000002_u32, brand, 0_u64))
      emitted_brand2 = true
    elsif fn_num == 0x80000003_u32
      out.push!(make_brand_leaf(0x80000003_u32, brand, 4_u64))
      emitted_brand3 = true
    elsif fn_num == 0x80000004_u32
      out.push!(make_brand_leaf(0x80000004_u32, brand, 8_u64))
      emitted_brand4 = true
    elsif fn_num == 0x80000008_u32
      if is_amd_vendor
        # AMD Extended Address Size & Core Count: preserve EAX (phys/virt addr bits) & EBX (features),
        # set ECX[7:0] = NC (vcpu_count - 1) and ECX[15:12] = ApicIdSize (core_shift) for 1-socket SMP.
        ecx_hi16 = (e.ecx >> 16_u32) & 0xFFFF_u32
        new_ecx = pack_amd_80000008_ecx(ecx_hi16, vcpu_cnt_clamped, amd_apic_bits_clamped)
        out.push!(make_cpuid_entry(fn_num, e.index, e.flags, e.eax, e.ebx, new_ecx, e.edx))
      else
        # On non-AMD (Intel) hosts, CPUID 0x80000008.ECX is reserved; preserve host value untouched.
        out.push!(e)
      end
    elsif fn_num == 0x8000001D_u32
      # AMD Extended Cache Properties: align NumSharingCache (EAX[25:14]) with guest topology
      cache_type = e.eax & 0x1F_u32
      if cache_type != 0_u32
        cache_level = (e.eax >> 5_u32) & 0x07_u32
        sharing = if cache_level >= 3_u32 then eff_logical else tpc_clamped end
        lo14 = e.eax & 0x3FFF_u32
        hi6 = (e.eax >> 26_u32) & 0x3F_u32
        new_eax = pack_amd_8000001d_eax(lo14, sharing, hi6)
        out.push!(make_cpuid_entry(fn_num, e.index, e.flags, new_eax, e.ebx, e.ecx, e.edx))
      else
        out.push!(e)
      end
    elsif fn_num == 0x8000001E_u32
      # AMD Extended APIC ID & Core/Thread/Node Topology (single socket: NodeId=0, NodesPerProcessor=0)
      new_ebx = pack_amd_8000001e_ebx(core_id, tpc_clamped)
      out.push!(make_cpuid_entry(fn_num, e.index, e.flags, topo.vcpu_id, new_ebx, 0_u32, 0_u32))
    else
      # Pass all other host leaves straight through (0x07 AVX2/AVX-512/BMI/SHA/FSGSBASE,
      # 0x0D XSAVE subleaves, 0x80000001 LZCNT/SSE4A/1GB-pages/NX/SYSCALL, 0x80000007 invariant TSC, etc.)
      out.push!(e)
    end
    i += 1_u64
  end

  # Ensure 0x0B and brand string leaves exist even if omitted by host KVM_GET_SUPPORTED_CPUID
  if !emitted_0b && max_basic_leaf >= 0x0000000B_u32
    out.push!(make_cpuid_entry(0x0000000B_u32, 0_u32, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, smt_shift, tpc_clamped, 0x0100_u32, topo.vcpu_id))
    out.push!(make_cpuid_entry(0x0000000B_u32, 1_u32, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, core_shift, eff_logical, 0x0201_u32, topo.vcpu_id))
    out.push!(make_cpuid_entry(0x0000000B_u32, 2_u32, KVM_CPUID_FLAG_SIGNIFCANT_INDEX, 0_u32, 0_u32, 0x0002_u32, topo.vcpu_id))
  end
  if max_ext_leaf >= 0x80000004_u32
    if !emitted_brand2
      out.push!(make_brand_leaf(0x80000002_u32, brand, 0_u64))
    end
    if !emitted_brand3
      out.push!(make_brand_leaf(0x80000003_u32, brand, 4_u64))
    end
    if !emitted_brand4
      out.push!(make_brand_leaf(0x80000004_u32, brand, 8_u64))
    end
  end

  if use_hv
    # Hyper-V Signature & Enlightenments at 0x40000000..0x4000000A
    # 0x40000000: "Microsoft Hv"
    out.push!(make_cpuid_entry(0x40000000_u32, 0_u32, 0_u32, 0x4000000A_u32, 0x7263694D_u32, 0x666F736F_u32, 0x76482074_u32))
    # 0x40000001: "Hv#1"
    out.push!(make_cpuid_entry(0x40000001_u32, 0_u32, 0_u32, 0x31237648_u32, 0_u32, 0_u32, 0_u32))
    # 0x40000002: Hypervisor System Identity (Windows 10/11 compatible build)
    out.push!(make_cpuid_entry(0x40000002_u32, 0_u32, 0_u32, 0x00004A65_u32, 0x000A0000_u32, 0_u32, 0_u32))

    # 0x40000003: Feature Identification (intersected with KVM_GET_SUPPORTED_HV_CPUID when available)
    feat_eax = HV_VP_RUNTIME | HV_HYPERCALL
    feat_ebx = 0_u32
    feat_edx = 0_u32

    if has_hv_ioctl
      sup3 = find_cpuid_leaf(hv_supported, 0x40000003_u32)
      sup3_eax = match sup3 when Some(l) then l.eax when None then 0_u32 end
      sup3_ebx = match sup3 when Some(l) then l.ebx when None then 0_u32 end
      sup3_edx = match sup3 when Some(l) then l.edx when None then 0_u32 end

      req_eax = HV_VP_RUNTIME | HV_HYPERCALL
      req_edx = 0_u32
      if hv.time_ref_count
        req_eax = req_eax | HV_TIME_REF_COUNT | HV_TIME_REF_TSC
      end
      if hv.synic
        req_eax = req_eax | HV_SYNIC
      end
      if hv.stimer
        req_eax = req_eax | HV_STIMER
        req_edx = req_edx | 0x0008_0000_u32 # STIMER_DIRECT
      end
      if hv.apic_access
        req_eax = req_eax | HV_APIC_ACCESS
      end
      if hv.vp_index
        req_eax = req_eax | HV_VP_INDEX
      end
      if hv.reset
        req_eax = req_eax | HV_RESET
      end
      if hv.frequencies
        req_eax = req_eax | HV_FREQUENCIES
        req_edx = req_edx | 0x0000_0008_u32 # FREQUENCY_REGS_AVAILABLE
      end
      feat_eax = req_eax & sup3_eax
      feat_ebx = sup3_ebx
      feat_edx = req_edx & sup3_edx
    else
      if hv.time_ref_count && caps.hyperv_time
        feat_eax = feat_eax | HV_TIME_REF_COUNT | HV_TIME_REF_TSC
      end
      if hv.synic && caps.hyperv_synic2
        feat_eax = feat_eax | HV_SYNIC
      end
      if hv.stimer && caps.hyperv_synic2
        feat_eax = feat_eax | HV_STIMER
        feat_edx = feat_edx | 0x0008_0000_u32
      end
      if hv.apic_access
        feat_eax = feat_eax | HV_APIC_ACCESS
      end
      if hv.vp_index && caps.hyperv_vp_index
        feat_eax = feat_eax | HV_VP_INDEX
      end
      if hv.reset
        feat_eax = feat_eax | HV_RESET
      end
      if hv.frequencies
        feat_eax = feat_eax | HV_FREQUENCIES
        feat_edx = feat_edx | 0x0000_0008_u32
      end
    end
    out.push!(make_cpuid_entry(0x40000003_u32, 0_u32, 0_u32, feat_eax, feat_ebx, 0_u32, feat_edx))

    # 0x40000004: Implementation Recommendations
    rec_eax = 0_u32
    if has_hv_ioctl
      sup4 = find_cpuid_leaf(hv_supported, 0x40000004_u32)
      sup4_eax = match sup4 when Some(l) then l.eax when None then 0_u32 end
      req_rec = 0_u32
      if hv.relaxed
        req_rec = req_rec | HV_REC_RELAXED
      end
      if hv.vapic
        req_rec = req_rec | HV_REC_VAPIC
      end
      if hv.reset
        req_rec = req_rec | HV_REC_RESET
      end
      if hv.tlbflush
        req_rec = req_rec | HV_REC_TLBFLUSH_LOCAL | HV_REC_TLBFLUSH_REMOTE | HV_REC_EX_PROC_MASKS
      end
      if hv.ipi
        req_rec = req_rec | HV_REC_IPI | HV_REC_EX_PROC_MASKS
      end
      rec_eax = req_rec & sup4_eax
    else
      if hv.relaxed
        rec_eax = rec_eax | HV_REC_RELAXED
      end
      if hv.vapic
        rec_eax = rec_eax | HV_REC_VAPIC
      end
      if hv.reset
        rec_eax = rec_eax | HV_REC_RESET
      end
      if hv.tlbflush && caps.hyperv_tlbflush
        rec_eax = rec_eax | HV_REC_TLBFLUSH_LOCAL | HV_REC_TLBFLUSH_REMOTE | HV_REC_EX_PROC_MASKS
      end
      if hv.ipi && caps.hyperv_send_ipi
        rec_eax = rec_eax | HV_REC_IPI | HV_REC_EX_PROC_MASKS
      end
    end
    out.push!(make_cpuid_entry(0x40000004_u32, 0_u32, 0_u32, rec_eax, hv.spinlocks, 0_u32, 0_u32))

    # 0x40000005: Implementation Limits
    max_vp = if caps.max_vcpus > 0_i32 then caps.max_vcpus.to_u32 else 64_u32 end
    lim_eax = max_vp
    lim_ebx = max_vp
    if has_hv_ioctl
      match find_cpuid_leaf(hv_supported, 0x40000005_u32)
        when Some(l)
          lim_eax = if l.eax > 0_u32 then l.eax else max_vp end
          lim_ebx = if l.ebx > 0_u32 then l.ebx else max_vp end
        when None
          nil
      end
    end
    out.push!(make_cpuid_entry(0x40000005_u32, 0_u32, 0_u32, lim_eax, lim_ebx, 0_u32, 0_u32))

    # 0x40000006: Hardware Features
    hw_eax = 0x0000_0007_u32
    if has_hv_ioctl
      match find_cpuid_leaf(hv_supported, 0x40000006_u32)
        when Some(l) then hw_eax = l.eax
        when None    then nil
      end
    end
    out.push!(make_cpuid_entry(0x40000006_u32, 0_u32, 0_u32, hw_eax, 0_u32, 0_u32, 0_u32))

    # 0x40000007..0x4000000A: Enlightenment / Nested leaves
    out.push!(make_cpuid_entry(0x40000007_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u32))
    out.push!(make_cpuid_entry(0x40000008_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u32))
    out.push!(make_cpuid_entry(0x40000009_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u32))
    out.push!(make_cpuid_entry(0x4000000A_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u32))

    # Secondary KVM paravirt signature at 0x40000100 ("KVMKVMKVM\0\0\0")
    out.push!(make_cpuid_entry(0x40000100_u32, 0_u32, 0_u32, 0x40000101_u32, 0x4B4D564B_u32, 0x564B4D56_u32, 0x0000004D_u32))
    out.push!(make_cpuid_entry(0x40000101_u32, 0_u32, 0_u32, kvm_features_eax, 0_u32, 0_u32, 0_u32))
  else
    # Primary KVM paravirt signature at 0x40000000 ("KVMKVMKVM\0\0\0")
    out.push!(make_cpuid_entry(0x40000000_u32, 0_u32, 0_u32, 0x40000001_u32, 0x4B4D564B_u32, 0x564B4D56_u32, 0x0000004D_u32))
    out.push!(make_cpuid_entry(0x40000001_u32, 0_u32, 0_u32, kvm_features_eax, 0_u32, 0_u32, 0_u32))
  end

  out
end

pub def build_cpuid_with_hv_entries(
  sys: kvm.KvmSystem,
  topo: CpuTopology,
  hv: HypervConfig,
  caps: kvm.KvmCaps,
  hv_supported: Array[kvm_abi.KvmCpuidEntry2],
  brand_string: StrView = "Hyperion Virtual CPU"
) -> Array[kvm_abi.KvmCpuidEntry2]
  host_entries = sys.supported_cpuid(512_u32)
  filter_cpuid_entries(host_entries, topo, hv, caps, hv_supported, brand_string: brand_string)
end

pub def apply_synic_enable_result(hv: HypervConfig, synic2_enabled: Bool) -> HypervConfig
  mut out = hv
  if !synic2_enabled
    out.synic = false
    out.stimer = false
  end
  out
end

pub def build_cpuid(
  sys: kvm.KvmSystem,
  topo: CpuTopology,
  hv: HypervConfig,
  caps: kvm.KvmCaps,
  brand_string: StrView = "Hyperion Virtual CPU"
) -> Array[kvm_abi.KvmCpuidEntry2]
  hv_supported = if hv.enabled then query_supported_hv_cpuid(sys.raw_fd, 64_u32) else Array[kvm_abi.KvmCpuidEntry2].new end
  build_cpuid_with_hv_entries(sys, topo, hv, caps, hv_supported, brand_string: brand_string)
end

pub def configure_vcpu_cpuid!(
  sys: kvm.KvmSystem,
  mut vcpu: kvm.KvmVcpu,
  topo: CpuTopology,
  hv: HypervConfig,
  caps: kvm.KvmCaps,
  brand_string: StrView = "Hyperion Virtual CPU"
) -> Result[Unit, String]
  hv_supported = if hv.enabled
    from_sys = query_supported_hv_cpuid(sys.raw_fd, 64_u32)
    if from_sys.size > 0_u64 then from_sys else query_supported_hv_cpuid(vcpu.raw_fd, 64_u32) end
  else
    Array[kvm_abi.KvmCpuidEntry2].new
  end

  synic2_ok = if hv.enabled && hv.synic && (caps.hyperv_synic2 || hv_cpuid_supports_synic?(hv_supported))
    vcpu.enable_cap(KVM_CAP_HYPERV_SYNIC2.to_u32, 0_u64, 0_u64).ok?
  else
    false
  end
  effective_hv = apply_synic_enable_result(hv, synic2_ok)
  entries = build_cpuid_with_hv_entries(sys, topo, effective_hv, caps, hv_supported, brand_string: brand_string)
  vcpu.set_cpuid2(entries)
end

# ============================================================================
# vCPU Architectural State Setup Helpers
# ============================================================================

def make_real_mode_segment(selector: UInt16, base: UInt64, code: Bool) -> kvm_abi.KvmSegment
  kvm_abi.KvmSegment.new(
    base: base,
    limit: 0xFFFF_u32,
    selector: selector,
    seg_type: if code then 11_u8 else 3_u8 end,
    present: 1_u8,
    dpl: 0_u8,
    db: 0_u8,
    s: 1_u8,
    l: 0_u8,
    g: 0_u8,
    avl: 0_u8,
    unusable: 0_u8,
    padding: 0_u8
  )
end

def make_long_mode_code_segment(selector: UInt16) -> kvm_abi.KvmSegment
  kvm_abi.KvmSegment.new(
    base: 0_u64,
    limit: 0xFFFF_FFFF_u32,
    selector: selector,
    seg_type: 11_u8,
    present: 1_u8,
    dpl: 0_u8,
    db: 0_u8,
    s: 1_u8,
    l: 1_u8,
    g: 1_u8,
    avl: 0_u8,
    unusable: 0_u8,
    padding: 0_u8
  )
end

def make_long_mode_data_segment(selector: UInt16) -> kvm_abi.KvmSegment
  kvm_abi.KvmSegment.new(
    base: 0_u64,
    limit: 0xFFFF_FFFF_u32,
    selector: selector,
    seg_type: 3_u8,
    present: 1_u8,
    dpl: 0_u8,
    db: 1_u8,
    s: 1_u8,
    l: 0_u8,
    g: 1_u8,
    avl: 0_u8,
    unusable: 0_u8,
    padding: 0_u8
  )
end

def make_tss64_segment(selector: UInt16) -> kvm_abi.KvmSegment
  kvm_abi.KvmSegment.new(
    base: 0_u64,
    limit: 0xFFFF_u32,
    selector: selector,
    seg_type: 11_u8,
    present: 1_u8,
    dpl: 0_u8,
    db: 0_u8,
    s: 0_u8,
    l: 0_u8,
    g: 0_u8,
    avl: 0_u8,
    unusable: 0_u8,
    padding: 0_u8
  )
end

# x86-64 architectural power-on reset vector for UEFI firmware:
# CS:IP = F000:FFF0 with hidden CS.base = 0xFFFF_0000 (linear 0xFFFF_FFF0).
pub def setup_real_mode_uefi_reset!(mut vcpu: kvm.KvmVcpu) -> Result[Unit, String]
  sregs = try vcpu.get_sregs
  sregs.cs = make_real_mode_segment(0xF000_u16, 0xFFFF_0000_u64, true)
  data_seg = make_real_mode_segment(0_u16, 0_u64, false)
  sregs.ds = data_seg
  sregs.es = data_seg
  sregs.fs = data_seg
  sregs.gs = data_seg
  sregs.ss = data_seg
  sregs.cr0 = CR0_CD | CR0_NW | CR0_ET
  sregs.cr3 = 0_u64
  sregs.cr4 = 0_u64
  sregs.efer = 0_u64
  _ = try vcpu.set_sregs(sregs)

  regs = kvm_abi.zero_regs
  regs.rip = 0xFFF0_u64
  regs.rdx = 0x0000_0600_u64
  regs.rflags = 2_u64
  vcpu.set_regs(regs)
end

# 16-bit Real Mode entry at arbitrary CS:IP with flat data/stack segments.
pub def setup_real_mode_at!(mut vcpu: kvm.KvmVcpu, cs_selector: UInt16, ip: UInt64, sp: UInt64 = 0x7C00_u64) -> Result[Unit, String]
  sregs = try vcpu.get_sregs
  sregs.cs = make_real_mode_segment(cs_selector, real_mode_seg_base(cs_selector.to_u64), true)
  data_seg = make_real_mode_segment(0_u16, 0_u64, false)
  sregs.ds = data_seg
  sregs.es = data_seg
  sregs.fs = data_seg
  sregs.gs = data_seg
  sregs.ss = data_seg
  sregs.cr0 = CR0_ET
  sregs.cr3 = 0_u64
  sregs.cr4 = 0_u64
  sregs.efer = 0_u64
  _ = try vcpu.set_sregs(sregs)

  regs = kvm_abi.zero_regs
  regs.rip = ip
  regs.rsp = sp
  regs.rflags = 2_u64
  vcpu.set_regs(regs)
end

# Standard x86 SIPI startup vector for an AP (Application Processor):
# CS = start_page << 8, CS.base = start_page << 12, IP = 0.
pub def setup_ap_real_mode!(mut vcpu: kvm.KvmVcpu, start_page: UInt8) -> Result[Unit, String]
  sel = sipi_cs_selector(start_page.to_u64).to_u16
  base = sipi_cs_base(start_page.to_u64)

  sregs = try vcpu.get_sregs
  sregs.cs = make_real_mode_segment(sel, base, true)
  data_seg = make_real_mode_segment(0_u16, 0_u64, false)
  sregs.ds = data_seg
  sregs.es = data_seg
  sregs.fs = data_seg
  sregs.gs = data_seg
  sregs.ss = data_seg
  sregs.cr0 = CR0_ET
  sregs.cr3 = 0_u64
  sregs.cr4 = 0_u64
  sregs.efer = 0_u64
  _ = try vcpu.set_sregs(sregs)

  regs = kvm_abi.zero_regs
  regs.rip = 0_u64
  regs.rsp = 0_u64
  regs.rflags = 2_u64
  vcpu.set_regs(regs)
end

# Create and configure SMP vCPUs 0...count with per-vCPU APIC IDs, CPUID topology,
# Hyper-V enlightenments, MP states (BSP RUNNABLE, APs UNINITIALIZED unless
# `runnable_aps: true`), and optional host CPU pinning assignments.
pub def setup_smp_vcpus_for_vm(
  vm: kvm.KvmVm,
  sys: kvm.KvmSystem,
  count: UInt32,
  hv: HypervConfig,
  caps: kvm.KvmCaps,
  pin_cpus: Array[Int32] = Array[Int32].new,
  runnable_aps: Bool = false,
  brand_string: StrView = "Hyperion Virtual CPU"
) -> Result[Array[kvm.KvmVcpu], String]
  return Err("SMP vCPU count must be in 1..255") if count == 0_u32 || count > 255_u32
  if caps.max_vcpus > 0_i32 && count > caps.max_vcpus.to_u32
    return Err("Requested #{count} vCPUs exceeds host KVM max_vcpus=#{caps.max_vcpus}")
  end

  vcpus = Array[kvm.KvmVcpu].new
  id = 0_u32
  while id < count
    vcpu = try vm.create_vcpu(id)
    topo = CpuTopology.smp(id, count)
    _ = try configure_vcpu_cpuid!(sys, mut vcpu, topo, hv, caps, brand_string: brand_string)

    mp_state = if id == 0_u32 || runnable_aps
      KVM_MP_STATE_RUNNABLE
    else
      KVM_MP_STATE_UNINITIALIZED
    end
    mp_res = vcpu.set_mp_state(mp_state)
    if mp_res.err? && mp_state != KVM_MP_STATE_RUNNABLE
      _ = try mp_res
    end

    if id.to_u64 < pin_cpus.size
      host_cpu = pin_cpus[id.to_u64]
      if host_cpu >= 0_i32
        vcpu.set_pin_cpu!(host_cpu)
        if id == 0_u32
          _ = try pin_vcpu_thread!(host_cpu)
        end
      end
    end

    vcpus.push!(take vcpu)
    id += 1_u32
  end

  Ok(vcpus)
end

extend kvm.KvmVm
  pub def setup_smp_vcpus(
    sys: kvm.KvmSystem,
    count: UInt32,
    hv: HypervConfig,
    caps: kvm.KvmCaps,
    pin_cpus: Array[Int32] = Array[Int32].new,
    runnable_aps: Bool = false,
    brand_string: StrView = "Hyperion Virtual CPU"
  ) -> Result[Array[kvm.KvmVcpu], String]
    setup_smp_vcpus_for_vm(self, sys, count, hv, caps, pin_cpus: pin_cpus, runnable_aps: runnable_aps, brand_string: brand_string)
  end
end

# 64-bit Long Mode setup:
# Builds 4-level identity page tables (PML4 -> PDPT -> PD with 2 MiB pages)
# and a 64-bit GDT inside `GuestMemory`, then enables PAE/PGE/LME/LMA/PE/PG.
pub def setup_long_mode_64!(
  mut vcpu: kvm.KvmVcpu,
  mut mem: memory.GuestMemory,
  entry_rip: UInt64,
  stack_rsp: UInt64,
  pml4_gpa: UInt64 = 0x9000_u64,
  gdt_gpa: UInt64 = 0x0500_u64,
  map_gib: UInt64 = 4_u64,
  rsi: UInt64 = 0_u64
) -> Result[Unit, String]
  if !memory.aligned_4k?(pml4_gpa)
    return Err("PML4 GPA must be 4 KiB aligned")
  end
  gib = if map_gib == 0_u64
    1_u64
  elsif map_gib > 64_u64
    64_u64
  else
    map_gib
  end

  pdpt_gpa = pml4_gpa + 0x1000_u64
  pd_base_gpa = pml4_gpa + 0x2000_u64
  total_pt_bytes = (2_u64 + gib) * 0x1000_u64

  # Zero page-table region
  _ = try mem.zero_range!(pml4_gpa, total_pt_bytes)

  # PML4[0] -> PDPT
  _ = try mem.write_u64!(pml4_gpa, pt_entry_4k(pdpt_gpa, true, false))

  # PDPT[g] -> PD[g], PD[g][e] -> 2 MiB identity page
  g = 0_u64
  while g < gib
    pd_gpa = pd_base_gpa + g * 0x1000_u64
    _ = try mem.write_u64!(pdpt_gpa + g * 8_u64, pt_entry_4k(pd_gpa, true, false))

    e = 0_u64
    while e < 512_u64
      phys = g * 0x4000_0000_u64 + e * PAGE_SIZE_2M
      _ = try mem.write_u64!(pd_gpa + e * 8_u64, pde_2m_entry(phys, true, false))
      e += 1_u64
    end
    g += 1_u64
  end

  # Install minimal 64-bit GDT (4 entries: null, 0x08 code64, 0x10 data64, 0x18 tss)
  _ = try mem.write_u64!(gdt_gpa + 0_u64, 0_u64)
  _ = try mem.write_u64!(gdt_gpa + 8_u64, 0x00AF_9A00_0000_FFFF_u64)
  _ = try mem.write_u64!(gdt_gpa + 16_u64, 0x00CF_9200_0000_FFFF_u64)
  _ = try mem.write_u64!(gdt_gpa + 24_u64, 0x0000_8B00_0000_FFFF_u64)

  sregs = try vcpu.get_sregs
  sregs.cs = make_long_mode_code_segment(0x08_u16)
  data_seg = make_long_mode_data_segment(0x10_u16)
  sregs.ds = data_seg
  sregs.es = data_seg
  sregs.fs = data_seg
  sregs.gs = data_seg
  sregs.ss = data_seg
  sregs.tr = make_tss64_segment(0x18_u16)
  sregs.gdt = kvm_abi.KvmDtable.new(
    base: gdt_gpa,
    limit: gdt_limit_for_entries(4_u64).to_u16,
    pad0: 0_u16, pad1: 0_u16, pad2: 0_u16
  )
  sregs.cr3 = pml4_gpa
  sregs.cr4 = CR4_PAE | CR4_PGE | CR4_OSFXSR | CR4_OSXMMEXCPT
  sregs.efer = EFER_LME | EFER_LMA
  sregs.cr0 = CR0_PE | CR0_MP | CR0_ET | CR0_NE | CR0_WP | CR0_AM | CR0_PG
  _ = try vcpu.set_sregs(sregs)

  regs = kvm_abi.zero_regs
  regs.rip = entry_rip
  regs.rsp = stack_rsp
  regs.rsi = rsi
  regs.rflags = 2_u64
  vcpu.set_regs(regs)
end

pub def pin_vcpu_thread!(host_cpu: Int32) -> Result[Unit, String]
  rc = kvm_abi.pin_current_thread(host_cpu)
  if rc < 0_i32
    Err("sched_setaffinity failed for host CPU #{host_cpu} (rc=#{rc})")
  else
    Ok(Unit)
  end
end
