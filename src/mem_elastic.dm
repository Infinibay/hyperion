# Hyperion — Stage 1 Advanced Memory & Elasticity (`MEM-01`..`MEM-05`)
#
# 100% pure Demantoid. Implements:
# - MEM-01: virtio-mem Elastic Memory (block plug/unplug state machine w/ verified alignment).
# - MEM-02: virtio-pmem / Virtual NVDIMM (persistent region & flush queue).
# - MEM-03: KSM (MADV_MERGEABLE) & Overcommit Policy Guard (disabled in strict multi-tenant & TEE).
# - MEM-04: Modern Dirty-Page Tracking (KVM_CAP_DIRTY_LOG_RING per-vCPU dirty ring consumer & verified slot math).
# - MEM-05: 1 GiB Hugepages (align_up_1g verified) & Controlled Pre-Fault Planner.

module HyperionMemElastic

import std.os.sys as sys
import kvm_abi

pub const MADV_MERGEABLE: Int32 = 12_i32
pub const MS_SYNC: Int32 = 4_i32
pub const MAP_HUGE_2MB_FLAG: Int32 = 1409286144_i32  # 21 << 26
pub const MAP_HUGE_1GB_FLAG: Int32 = 2013265920_i32  # 30 << 26

extern_spec("libc")
  def c_madvise_mem(addr: RawPtr, len: Size, advice: Int32) -> Int32 as "madvise"
  def c_msync(addr: RawPtr, len: Size, flags: Int32) -> Int32 as "msync"
  def c_mmap_huge(addr: RawPtr, len: Size, prot: Int32, flags: Int32, fd: Int32, offset: Int64) -> RawPtr as "mmap"
  def c_munmap_huge(addr: RawPtr, len: Size) -> Int32 as "munmap"
end

# ============================================================================
# Constants — Page Sizes, Dirty Ring Limits & Isolation Modes
# ============================================================================

pub const PAGE_SIZE_4K: UInt64 = 4096_u64
pub const PAGE_SIZE_2M: UInt64 = 2_097_152_u64
pub const PAGE_SIZE_1G: UInt64 = 1_073_741_824_u64

pub const DIRTY_RING_MIN_ENTRIES: UInt32 = 1024_u32
pub const DIRTY_RING_MAX_ENTRIES: UInt32 = 65536_u32
pub const KVM_DIRTY_GFN_F_DIRTY: UInt32 = 0x1_u32
pub const KVM_DIRTY_GFN_F_RESET: UInt32 = 0x2_u32

pub const ISOLATION_SINGLE_TENANT: UInt8 = 0_u8
pub const ISOLATION_MULTI_STANDARD: UInt8 = 1_u8
pub const ISOLATION_MULTI_STRICT: UInt8 = 2_u8
pub const ISOLATION_CONFIDENTIAL_TEE: UInt8 = 3_u8

# ============================================================================
# Formally Verified Memory Elasticity Contracts (`dm verify`)
# ============================================================================

pub verified total def aligned_1g?(addr: UInt64) -> res: Bool
  ensures res == ((addr % 1_073_741_824) == 0)

  (addr & 1_073_741_823_u64) == 0_u64
end

pub verified total def align_up_1g(addr: UInt64) -> res: UInt64
  requires addr <= UInt64::MAX - 1_073_741_823
  ensures  res >= addr
  ensures  (res % 1_073_741_824) == 0
  ensures  res - addr < 1_073_741_824

  ((addr + 1_073_741_823_u64) / 1_073_741_824_u64) * 1_073_741_824_u64
end

pub verified total def hugepage_1g_count(size: UInt64) -> res: UInt64
  requires (size % 1_073_741_824) == 0
  ensures  res * 1_073_741_824 == size

  size / 1_073_741_824_u64
end

pub verified total def prefault_chunk_len(remaining: UInt64, batch_bytes: UInt64) -> res: UInt64
  requires batch_bytes > 0
  ensures  res <= remaining
  ensures  res <= batch_bytes
  ensures  (remaining > 0 ==> res > 0)

  if remaining < batch_bytes
    remaining
  else
    batch_bytes
  end
end

pub verified total def virtio_mem_block_aligned?(addr: UInt64, block_size: UInt64) -> res: Bool
  requires block_size > 0
  ensures  res == ((addr % block_size) == 0)

  (addr % block_size) == 0_u64
end

pub verified total def virtio_mem_request_valid?(
  requested_size: UInt64,
  usable_size: UInt64,
  block_size: UInt64
) -> res: Bool
  requires block_size > 0
  ensures  res == (requested_size <= usable_size && (requested_size % block_size) == 0)

  requested_size <= usable_size && (requested_size % block_size) == 0_u64
end

pub verified total def virtio_mem_block_gpa(
  region_gpa: UInt64,
  block_idx: UInt64,
  block_size: UInt64
) -> res: UInt64
  requires block_size > 0
  requires block_idx <= UInt64::MAX / block_size
  requires region_gpa <= UInt64::MAX - (block_idx * block_size)
  ensures  res == region_gpa + (block_idx * block_size)
  ensures  res >= region_gpa

  region_gpa + (block_idx * block_size)
end

pub verified total def pmem_range_valid?(offset: UInt64, len: UInt64, region_size: UInt64) -> res: Bool
  ensures res == (len > 0 && offset <= UInt64::MAX - len && offset + len <= region_size)

  len > 0_u64 && offset <= UInt64::MAX - len && (offset + len) <= region_size
end

pub verified total def ksm_allowed_by_policy?(
  isolation_mode: UInt8,
  hugepage_backed: Bool,
  explicit_opt_in: Bool
) -> res: Bool
  ensures res == (explicit_opt_in && !hugepage_backed && isolation_mode != 2 && isolation_mode != 3)

  explicit_opt_in && !hugepage_backed && isolation_mode != 2_u8 && isolation_mode != 3_u8
end

pub verified total def overcommit_within_limit?(
  host_ram_mb: UInt64,
  committed_ram_mb: UInt64,
  max_overcommit_pct: UInt32
) -> res: Bool
  requires host_ram_mb > 0
  requires host_ram_mb <= UInt64::MAX / 1000
  requires committed_ram_mb <= UInt64::MAX / 100
  requires max_overcommit_pct <= 1000
  ensures  res == (committed_ram_mb * 100 <= host_ram_mb * max_overcommit_pct.to_u64)

  (committed_ram_mb * 100_u64) <= (host_ram_mb * max_overcommit_pct.to_u64)
end

pub verified total def dirty_ring_size_valid?(ring_entries: UInt32) -> res: Bool
  ensures res == (ring_entries >= 1024 && ring_entries <= 65536 && (ring_entries & (ring_entries - 1)) == 0)

  ring_entries >= 1024_u32 &&
    ring_entries <= 65536_u32 &&
    (ring_entries & (ring_entries - 1_u32)) == 0_u32
end

pub verified total def dirty_ring_slot_index(cursor: UInt64, ring_entries: UInt64) -> res: UInt64
  requires ring_entries > 0
  ensures  res < ring_entries
  ensures  res == (cursor % ring_entries)

  cursor % ring_entries
end

pub verified total def dirty_ring_pending_count(head: UInt64, tail: UInt64) -> res: UInt64
  requires tail >= head
  ensures  res == tail - head

  tail - head
end

pub verified total def dirty_gfn_to_gpa(gfn: UInt64) -> res: UInt64
  requires gfn <= UInt64::MAX / 4096
  ensures  res == gfn * 4096
  ensures  (res % 4096) == 0

  gfn * 4096_u64
end

# ============================================================================
# MEM-01: virtio-mem Elastic Memory Device
# ============================================================================

pub enum VirtioMemBlockState = Unplugged | Plugged

pub struct VirtioMemDevice
  region_gpa: UInt64
  region_size: UInt64
  usable_region_size: UInt64
  block_size: UInt64
  requested_size: UInt64
  plugged_size: UInt64
  blocks: Array[VirtioMemBlockState]
end

impl VirtioMemDevice
  pub def create(
    region_gpa: UInt64,
    region_size: UInt64,
    usable_region_size: UInt64,
    block_size: UInt64 = PAGE_SIZE_2M
  ) -> Result[VirtioMemDevice, String]
    return Err("virtio-mem block_size must be non-zero and 4 KiB aligned") if block_size == 0_u64 || (block_size & 4095_u64) != 0_u64
    return Err("virtio-mem region_gpa must be block_size aligned") unless virtio_mem_block_aligned?(region_gpa, block_size)
    return Err("virtio-mem region_size must be non-zero and block_size aligned") if region_size == 0_u64 || !virtio_mem_block_aligned?(region_size, block_size)
    return Err("virtio-mem usable_region_size exceeds region_size or is misaligned") if usable_region_size > region_size || !virtio_mem_block_aligned?(usable_region_size, block_size)

    num_blocks = region_size / block_size
    mut blocks = Array[VirtioMemBlockState].new
    i = 0_u64
    while i < num_blocks
      blocks.push!(VirtioMemBlockState::Unplugged)
      i += 1_u64
    end

    Ok(VirtioMemDevice.new(
      region_gpa: region_gpa,
      region_size: region_size,
      usable_region_size: usable_region_size,
      block_size: block_size,
      requested_size: 0_u64,
      plugged_size: 0_u64,
      blocks: blocks
    ))
  end

  pub def block_count -> UInt64 = @blocks.size

  pub def request_size!(target_bytes: UInt64) -> Result[Unit, String]
    return Err("Invalid virtio-mem block_size") if @block_size == 0_u64
    if !virtio_mem_request_valid?(target_bytes, @usable_region_size, @block_size)
      return Err("virtio-mem requested_size #{target_bytes} exceeds usable #{@usable_region_size} or is not aligned to #{@block_size}")
    end
    @requested_size = target_bytes
    Ok(Unit)
  end

  pub def plug_block!(block_idx: UInt64) -> Result[UInt64, String]
    return Err("Block index #{block_idx} out of range") if block_idx >= @blocks.size
    return Err("Invalid block_size") if @block_size == 0_u64
    return Err("Block GPA overflow") if block_idx > UInt64::MAX / @block_size || @region_gpa > UInt64::MAX - (block_idx * @block_size)
    gpa = virtio_mem_block_gpa(@region_gpa, block_idx, @block_size)
    return Err("Cannot plug beyond usable_region_size") if (block_idx + 1_u64) * @block_size > @usable_region_size

    match @blocks[block_idx]
      when VirtioMemBlockState::Plugged
        return Err("Block #{block_idx} is already plugged")
      when VirtioMemBlockState::Unplugged
        return Err("Plugging block #{block_idx} would exceed requested_size #{@requested_size}") if @plugged_size + @block_size > @requested_size
        @blocks[block_idx] = VirtioMemBlockState::Plugged
        @plugged_size += @block_size
        Ok(gpa)
    end
  end

  pub def unplug_block!(block_idx: UInt64) -> Result[UInt64, String]
    return Err("Block index #{block_idx} out of range") if block_idx >= @blocks.size
    return Err("Invalid block_size") if @block_size == 0_u64
    return Err("Block GPA overflow") if block_idx > UInt64::MAX / @block_size || @region_gpa > UInt64::MAX - (block_idx * @block_size)
    gpa = virtio_mem_block_gpa(@region_gpa, block_idx, @block_size)

    match @blocks[block_idx]
      when VirtioMemBlockState::Unplugged
        return Err("Block #{block_idx} is already unplugged")
      when VirtioMemBlockState::Plugged
        @blocks[block_idx] = VirtioMemBlockState::Unplugged
        @plugged_size -= @block_size
        Ok(gpa)
    end
  end

  pub def unplug_all! -> UInt64
    freed = 0_u64
    i = 0_u64
    while i < @blocks.size
      match @blocks[i]
        when VirtioMemBlockState::Plugged
          @blocks[i] = VirtioMemBlockState::Unplugged
          freed += @block_size
        when VirtioMemBlockState::Unplugged
          nil
      end
      i += 1_u64
    end
    @plugged_size = 0_u64
    freed
  end
end

# ============================================================================
# MEM-02: virtio-pmem / Virtual NVDIMM Persistent Region & Flush Queue
# ============================================================================

pub enum PmemFlushStatus = Queued | Flushed | Failed

pub struct PmemFlushOp
  req_id: UInt64
  offset: UInt64
  length: UInt64
  status: PmemFlushStatus
end

pub struct VirtioPmemDevice
  gpa: UInt64
  size_bytes: UInt64
  backing_path: String
  readonly: Bool
  flush_queue: Array[PmemFlushOp]
  completed_flushes: UInt64
  sync_epoch: UInt64
end

impl VirtioPmemDevice
  pub def create(gpa: UInt64, size_bytes: UInt64, backing_path: StrView, readonly: Bool = false) -> Result[VirtioPmemDevice, String]
    return Err("virtio-pmem GPA and size must be non-zero and 4 KiB aligned") if size_bytes == 0_u64 || (gpa & 4095_u64) != 0_u64 || (size_bytes & 4095_u64) != 0_u64
    return Err("virtio-pmem backing_path must not be empty") if backing_path.size == 0
    Ok(VirtioPmemDevice.new(
      gpa: gpa,
      size_bytes: size_bytes,
      backing_path: backing_path.to_string,
      readonly: readonly,
      flush_queue: Array[PmemFlushOp].new,
      completed_flushes: 0_u64,
      sync_epoch: 0_u64
    ))
  end

  pub def pending_flushes -> UInt64 = @flush_queue.size

  pub def enqueue_flush!(req_id: UInt64, offset: UInt64, length: UInt64) -> Result[Unit, String]
    return Err("Cannot flush read-only virtio-pmem region") if @readonly
    if !pmem_range_valid?(offset, length, @size_bytes)
      return Err("virtio-pmem flush range [#{offset}, +#{length}) out of bounds for size #{@size_bytes}")
    end
    @flush_queue.push!(PmemFlushOp.new(
      req_id: req_id,
      offset: offset,
      length: length,
      status: PmemFlushStatus::Queued
    ))
    Ok(Unit)
  end

  pub def process_flushes! -> UInt64
    processed = 0_u64
    i = 0_u64
    while i < @flush_queue.size
      match @flush_queue[i].status
        when PmemFlushStatus::Queued
          @flush_queue[i].status = PmemFlushStatus::Flushed
          processed += 1_u64
        when _
          nil
      end
      i += 1_u64
    end
    if processed > 0_u64
      @completed_flushes += processed
      @sync_epoch += 1_u64
      @flush_queue.clear!
    end
    processed
  end

  # Real Linux msync(MS_SYNC) flush on a live MAP_SHARED backing file.
  pub def flush_backing_file_live!(offset: UInt64, length: UInt64) -> Result[UInt64, String]
    return Err("Cannot flush read-only virtio-pmem region") if @readonly
    if !pmem_range_valid?(offset, length, @size_bytes)
      return Err("virtio-pmem live flush range out of bounds")
    end

    fd = kvm_abi.open_create_rw(@backing_path, 384_i32)  # 0600
    return Err("Failed to open virtio-pmem backing file #{@backing_path} (rc=#{fd})") if fd < 0_i32
    ftrunc_rc = kvm_abi.ftruncate_fd(fd, @size_bytes.to_int)
    if ftrunc_rc < 0_i32
      _ = kvm_abi.close_fd(fd)
      return Err("ftruncate failed on virtio-pmem backing file (rc=#{ftrunc_rc})")
    end

    ptr = kvm_abi.mmap_file_shared(fd, @size_bytes)
    if Ffi.null?(ptr)
      _ = kvm_abi.close_fd(fd)
      return Err("mmap(MAP_SHARED) failed on virtio-pmem backing file")
    end

    page_off = (offset / PAGE_SIZE_4K) * PAGE_SIZE_4K
    sync_len = length + (offset - page_off)
    sync_ptr = kvm_abi.ptr_offset(ptr, page_off)
    rc = trusted(reason: "msync(MS_SYNC) on page-aligned range inside MAP_SHARED pmem mapping") do
      libc.c_msync(sync_ptr, sync_len, MS_SYNC)
    end
    msync_err = if rc < 0_i32 then sys.errno else 0_i32 end

    _ = kvm_abi.munmap_ptr(ptr, @size_bytes)
    _ = kvm_abi.close_fd(fd)
    return Err("msync(MS_SYNC) failed (errno=#{msync_err})") if rc < 0_i32

    @completed_flushes += 1_u64
    @sync_epoch += 1_u64
    Ok(@sync_epoch)
  end
end

# ============================================================================
# MEM-03: KSM (MADV_MERGEABLE) Policy Guard & Overcommit Controls
# ============================================================================

pub enum TenantIsolationMode = SingleTenant | MultiTenantStandard | MultiTenantStrict | ConfidentialTee

pub enum KsmDecision = Allowed | DeniedMultiTenantStrict | DeniedConfidentialTee | DeniedHugepage | DeniedOptOut

pub struct KsmPolicyGuard
  isolation_mode: TenantIsolationMode
  explicit_opt_in: Bool
  max_overcommit_pct: UInt32
  madvise_applied_slots: UInt64
end

impl KsmPolicyGuard
  pub def create(
    isolation_mode: TenantIsolationMode,
    explicit_opt_in: Bool = false,
    max_overcommit_pct: UInt32 = 125_u32
  ) -> KsmPolicyGuard
    KsmPolicyGuard.new(
      isolation_mode: isolation_mode,
      explicit_opt_in: explicit_opt_in,
      max_overcommit_pct: max_overcommit_pct,
      madvise_applied_slots: 0_u64
    )
  end

  pub def isolation_code -> UInt8
    match @isolation_mode
      when TenantIsolationMode::SingleTenant        then ISOLATION_SINGLE_TENANT
      when TenantIsolationMode::MultiTenantStandard then ISOLATION_MULTI_STANDARD
      when TenantIsolationMode::MultiTenantStrict   then ISOLATION_MULTI_STRICT
      when TenantIsolationMode::ConfidentialTee     then ISOLATION_CONFIDENTIAL_TEE
    end
  end

  pub def evaluate_slot(hugepage_backed: Bool) -> KsmDecision
    match @isolation_mode
      when TenantIsolationMode::ConfidentialTee
        return KsmDecision::DeniedConfidentialTee
      when TenantIsolationMode::MultiTenantStrict
        return KsmDecision::DeniedMultiTenantStrict
      when _
        nil
    end
    return KsmDecision::DeniedHugepage if hugepage_backed
    return KsmDecision::DeniedOptOut unless @explicit_opt_in
    if ksm_allowed_by_policy?(isolation_code, hugepage_backed, @explicit_opt_in)
      KsmDecision::Allowed
    else
      KsmDecision::DeniedOptOut
    end
  end

  pub def check_overcommit(host_ram_mb: UInt64, committed_ram_mb: UInt64) -> Result[Unit, String]
    return Err("host_ram_mb must be > 0") if host_ram_mb == 0_u64
    return Err("Overcommit inputs exceed safe range") if host_ram_mb > UInt64::MAX / 1000_u64 || committed_ram_mb > UInt64::MAX / 100_u64 || @max_overcommit_pct > 1000_u32
    if !overcommit_within_limit?(host_ram_mb, committed_ram_mb, @max_overcommit_pct)
      return Err("Memory overcommit #{committed_ram_mb} MiB exceeds #{@max_overcommit_pct}% of #{host_ram_mb} MiB host RAM")
    end
    Ok(Unit)
  end

  pub def apply_madv_mergeable!(hugepage_backed: Bool) -> Result[Bool, String]
    match evaluate_slot(hugepage_backed)
      when KsmDecision::Allowed
        @madvise_applied_slots += 1_u64
        Ok(true)
      when KsmDecision::DeniedMultiTenantStrict
        Err("KSM (MADV_MERGEABLE) is strictly forbidden in MultiTenantStrict isolation mode")
      when KsmDecision::DeniedConfidentialTee
        Err("KSM (MADV_MERGEABLE) is strictly forbidden in ConfidentialTee isolation mode")
      when KsmDecision::DeniedHugepage
        Err("KSM (MADV_MERGEABLE) cannot be applied to hugetlbfs-backed memory")
      when KsmDecision::DeniedOptOut
        Ok(false)
    end
  end

  # Enforces isolation policy + max_overcommit_pct and invokes real Linux madvise(MADV_MERGEABLE=12).
  pub def apply_madv_mergeable_live!(
    addr: RawPtr,
    len: UInt64,
    hugepage_backed: Bool,
    host_ram_mb: UInt64,
    committed_ram_mb: UInt64
  ) -> Result[Bool, String]
    _ = try check_overcommit(host_ram_mb, committed_ram_mb)
    return Err("Null address or zero length for madvise") if Ffi.null?(addr) || len == 0_u64
    allowed = try apply_madv_mergeable!(hugepage_backed)
    return Ok(false) unless allowed

    rc = trusted(reason: "Invoke Linux madvise(MADV_MERGEABLE) on caller-owned anonymous mapping") do
      libc.c_madvise_mem(addr, len, MADV_MERGEABLE)
    end
    # EINVAL (22) can occur if host kernel was built without CONFIG_KSM; treat cleanly if rc == 0 else report errno
    if rc < 0_i32
      e = sys.errno
      return Err("madvise(MADV_MERGEABLE) failed (errno=#{e})")
    end
    Ok(true)
  end
end

# ============================================================================
# MEM-04: Modern Dirty-Page Tracking (KVM_CAP_DIRTY_LOG_RING)
# ============================================================================

pub struct DirtyGfnEntry
  flags: UInt32
  slot: UInt32
  offset: UInt64
end

pub struct DirtyRingBuffer
  vcpu_id: UInt32
  ring_entries: UInt32
  head: UInt64
  tail: UInt64
  slots: Array[DirtyGfnEntry]
  total_harvested: UInt64
  total_reset: UInt64
end

impl DirtyRingBuffer
  pub def create(vcpu_id: UInt32, ring_entries: UInt32 = 4096_u32) -> Result[DirtyRingBuffer, String]
    if !dirty_ring_size_valid?(ring_entries)
      return Err("KVM dirty ring size #{ring_entries} must be a power of 2 in [1024, 65536]")
    end
    mut slots = Array[DirtyGfnEntry].new
    i = 0_u32
    while i < ring_entries
      slots.push!(DirtyGfnEntry.new(flags: 0_u32, slot: 0_u32, offset: 0_u64))
      i += 1_u32
    end
    Ok(DirtyRingBuffer.new(
      vcpu_id: vcpu_id,
      ring_entries: ring_entries,
      head: 0_u64,
      tail: 0_u64,
      slots: slots,
      total_harvested: 0_u64,
      total_reset: 0_u64
    ))
  end

  pub def pending -> UInt64
    return 0_u64 if @tail < @head
    dirty_ring_pending_count(@head, @tail)
  end

  pub def full? -> Bool
    pending >= @ring_entries.to_u64
  end

  # Simulates KVM kernel writing a dirty GFN entry into the per-vCPU dirty ring.
  pub def push_dirty_gfn!(slot_id: UInt32, gfn_offset: UInt64) -> Result[Unit, String]
    return Err("Dirty ring for vCPU #{@vcpu_id} is full (KVM_EXIT_DIRTY_RING_FULL)") if full?
    return Err("Invalid ring_entries") if @ring_entries == 0_u32
    idx = dirty_ring_slot_index(@tail, @ring_entries.to_u64)
    @slots[idx] = DirtyGfnEntry.new(
      flags: KVM_DIRTY_GFN_F_DIRTY,
      slot: slot_id,
      offset: gfn_offset
    )
    @tail += 1_u64
    Ok(Unit)
  end

  # VMM consumer harvests dirty entries and marks them KVM_DIRTY_GFN_F_RESET for KVM_RESET_DIRTY_RINGS.
  pub def harvest_dirty_gpas!(slot_base_gpa: UInt64, max_batch: UInt64 = 1024_u64) -> Result[Array[UInt64], String]
    mut gpas = Array[UInt64].new
    return Ok(gpas) if @ring_entries == 0_u32
    count = 0_u64
    while @head < @tail && count < max_batch
      idx = dirty_ring_slot_index(@head, @ring_entries.to_u64)
      entry = @slots[idx]
      if (entry.flags & KVM_DIRTY_GFN_F_DIRTY) != 0_u32
        return Err("Dirty GFN overflow") if entry.offset > UInt64::MAX / PAGE_SIZE_4K
        rel_gpa = dirty_gfn_to_gpa(entry.offset)
        gpas.push!(slot_base_gpa + rel_gpa)
        @slots[idx].flags = KVM_DIRTY_GFN_F_RESET
        @total_harvested += 1_u64
        @total_reset += 1_u64
      end
      @head += 1_u64
      count += 1_u64
    end
    Ok(gpas)
  end
end

# ============================================================================
# MEM-05: 1 GiB Hugepages (hugetlbfs) & Controlled Pre-Fault Planner
# ============================================================================

pub enum PageTier = Huge1G | Huge2M | Base4K

pub struct HugepageAllocationPlan
  requested_bytes: UInt64
  pages_1g: UInt64
  pages_2m: UInt64
  pages_4k: UInt64
  total_backed_bytes: UInt64
  primary_tier: PageTier
end

pub def plan_hugepage_backing(
  requested_bytes: UInt64,
  available_1g_pages: UInt64,
  available_2m_pages: UInt64
) -> Result[HugepageAllocationPlan, String]
  return Err("Requested RAM must be non-zero and 4 KiB aligned") if requested_bytes == 0_u64 || (requested_bytes & 4095_u64) != 0_u64

  rem = requested_bytes
  want_1g = rem / PAGE_SIZE_1G
  use_1g = if want_1g <= available_1g_pages then want_1g else available_1g_pages end
  rem -= use_1g * PAGE_SIZE_1G

  want_2m = rem / PAGE_SIZE_2M
  use_2m = if want_2m <= available_2m_pages then want_2m else available_2m_pages end
  rem -= use_2m * PAGE_SIZE_2M

  use_4k = rem / PAGE_SIZE_4K
  backed = (use_1g * PAGE_SIZE_1G) + (use_2m * PAGE_SIZE_2M) + (use_4k * PAGE_SIZE_4K)

  tier = if use_1g > 0_u64
    PageTier::Huge1G
  elsif use_2m > 0_u64
    PageTier::Huge2M
  else
    PageTier::Base4K
  end

  Ok(HugepageAllocationPlan.new(
    requested_bytes: requested_bytes,
    pages_1g: use_1g,
    pages_2m: use_2m,
    pages_4k: use_4k,
    total_backed_bytes: backed,
    primary_tier: tier
  ))
end

pub struct PrefaultBatch
  gpa_start: UInt64
  length_bytes: UInt64
  batch_index: UInt64
end

pub struct PrefaultPlanner
  base_gpa: UInt64
  total_bytes: UInt64
  batch_bytes: UInt64
  cursor_bytes: UInt64
  batches_issued: UInt64
end

impl PrefaultPlanner
  pub def create(base_gpa: UInt64, total_bytes: UInt64, batch_bytes: UInt64 = 67_108_864_u64) -> Result[PrefaultPlanner, String]
    return Err("Pre-fault batch_bytes must be > 0 and 4 KiB aligned") if batch_bytes == 0_u64 || (batch_bytes & 4095_u64) != 0_u64
    return Err("Pre-fault total_bytes must be 4 KiB aligned") if (total_bytes & 4095_u64) != 0_u64
    return Err("Pre-fault GPA overflow") if base_gpa > UInt64::MAX - total_bytes
    Ok(PrefaultPlanner.new(
      base_gpa: base_gpa,
      total_bytes: total_bytes,
      batch_bytes: batch_bytes,
      cursor_bytes: 0_u64,
      batches_issued: 0_u64
    ))
  end

  pub def done? -> Bool = @cursor_bytes >= @total_bytes

  pub def remaining_bytes -> UInt64
    if @cursor_bytes >= @total_bytes then 0_u64 else @total_bytes - @cursor_bytes end
  end

  pub def next_batch! -> Option[PrefaultBatch]
    rem = remaining_bytes
    return None if rem == 0_u64 || @batch_bytes == 0_u64
    chunk = prefault_chunk_len(rem, @batch_bytes)
    batch = PrefaultBatch.new(
      gpa_start: @base_gpa + @cursor_bytes,
      length_bytes: chunk,
      batch_index: @batches_issued
    )
    @cursor_bytes += chunk
    @batches_issued += 1_u64
    Some(batch)
  end
end

# ============================================================================
# Real Linux HugepageAllocator (`mmap(MAP_HUGETLB)` w/ 1G -> 2M -> 4K Fallback)
# ============================================================================

pub struct LiveHugepageAllocation
  ptr: RawPtr
  size_bytes: UInt64
  tier: PageTier
end

impl Drop for LiveHugepageAllocation
  def drop!
    release!
  end
end

impl LiveHugepageAllocation
  pub def valid? -> Bool = !Ffi.null?(@ptr) && @size_bytes > 0_u64

  pub def release!
    if !Ffi.null?(@ptr) && @size_bytes > 0_u64
      _ = trusted(reason: "munmap live hugepage/anonymous allocation on Drop") do
        libc.c_munmap_huge(@ptr, @size_bytes)
      end
      @ptr = Ffi.null
      @size_bytes = 0_u64
    end
  end
end

pub def allocate_hugepage_live(size_bytes: UInt64, prefer_1g: Bool = true) -> Result[LiveHugepageAllocation, String]
  return Err("Hugepage allocation size must be non-zero and 4 KiB aligned") if size_bytes == 0_u64 || (size_bytes & 4095_u64) != 0_u64

  base_flags = kvm_abi.MAP_PRIVATE | kvm_abi.MAP_ANONYMOUS
  prot = kvm_abi.PROT_READ | kvm_abi.PROT_WRITE

  # 1. Try 1 GiB MAP_HUGETLB if size is 1G-aligned
  if prefer_1g && aligned_1g?(size_bytes)
    p1g = trusted(reason: "mmap(MAP_HUGETLB | MAP_HUGE_1GB) anonymous hugepage region") do
      libc.c_mmap_huge(Ffi.null, size_bytes, prot, base_flags | kvm_abi.MAP_HUGETLB | MAP_HUGE_1GB_FLAG, -1_i32, 0)
    end
    if !kvm_abi.mmap_failed?(p1g)
      return Ok(LiveHugepageAllocation.new(ptr: p1g, size_bytes: size_bytes, tier: PageTier::Huge1G))
    end
  end

  # 2. Try 2 MiB MAP_HUGETLB if size is 2M-aligned
  if (size_bytes & (PAGE_SIZE_2M - 1_u64)) == 0_u64
    p2m = trusted(reason: "mmap(MAP_HUGETLB | MAP_HUGE_2MB) anonymous hugepage region") do
      libc.c_mmap_huge(Ffi.null, size_bytes, prot, base_flags | kvm_abi.MAP_HUGETLB | MAP_HUGE_2MB_FLAG, -1_i32, 0)
    end
    if !kvm_abi.mmap_failed?(p2m)
      return Ok(LiveHugepageAllocation.new(ptr: p2m, size_bytes: size_bytes, tier: PageTier::Huge2M))
    end
  end

  # 3. Graceful fallback to standard 4 KiB anonymous pages
  p4k = trusted(reason: "mmap(MAP_PRIVATE | MAP_ANONYMOUS) 4KiB fallback region") do
    libc.c_mmap_huge(Ffi.null, size_bytes, prot, base_flags, -1_i32, 0)
  end
  return Err("mmap fallback failed (errno=#{sys.errno})") if kvm_abi.mmap_failed?(p4k)
  Ok(LiveHugepageAllocation.new(ptr: p4k, size_bytes: size_bytes, tier: PageTier::Base4K))
end
