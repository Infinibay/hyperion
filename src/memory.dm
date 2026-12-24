# Hyperion — Formally Verified x86-64 Guest Physical Memory Manager
#
# 100% pure Demantoid. Manages guest physical address (GPA) layout, verified
# 4 KiB / 2 MiB alignment, low-RAM (<3 GiB) / high-RAM (>=4 GiB) split math,
# non-overlapping memslot checks, anonymous/hugepage/memfd/firmware/external-SHM/VRAM
# backing allocations, bounds-checked guest reads/writes, and RAII cleanup.

module HyperionMemory

import kvm_abi

# ============================================================================
# Standard x86-64 Physical Memory Layout Constants (Ubuntu & Windows 11)
# ============================================================================

pub const PAGE_SIZE_4K: UInt64 = 0x1000_u64
pub const PAGE_SIZE_2M: UInt64 = 0x20_0000_u64

pub const LOW_RAM_MAX: UInt64 = 0xC000_0000_u64        # 3 GiB low-RAM ceiling
pub const PCI_MMIO32_BASE: UInt64 = 0xC000_0000_u64    # 32-bit PCI MMIO window (0xC000_0000..0xDFFF_FFFF)
pub const PCIE_ECAM_BASE: UInt64 = 0xE000_0000_u64     # 256 MiB PCIe ECAM window
pub const IOAPIC_BASE: UInt64 = 0xFEC0_0000_u64        # I/O APIC MMIO
pub const HPET_BASE: UInt64 = 0xFED0_0000_u64          # HPET MMIO
pub const TPM_CRB_BASE: UInt64 = 0xFED4_0000_u64       # TPM 2.0 CRB MMIO
pub const LAPIC_BASE: UInt64 = 0xFEE0_0000_u64         # Local APIC MMIO
pub const UEFI_FLASH_TOP: UInt64 = 0x1_0000_0000_u64   # 4 GiB top-of-flash ceiling
pub const HIGH_RAM_BASE: UInt64 = 0x1_0000_0000_u64    # >= 4 GiB high-RAM base

pub const KVM_TSS_ADDR: UInt64 = 0xFFFBD000_u64
pub const KVM_IDENTITY_MAP_ADDR: UInt64 = 0xFFFBC000_u64

# ============================================================================
# Formally Verified Physical Address & Slot Invariants (`dm verify`)
# ============================================================================

pub struct RamSplit
  low_size: UInt64
  high_size: UInt64
  high_base: UInt64
end

pub verified total def aligned_4k?(addr: UInt64) -> res: Bool
  ensures res == ((addr % 4096) == 0)

  (addr & 4095) == 0
end

pub verified total def aligned_2m?(addr: UInt64) -> res: Bool
  ensures res == ((addr % 2097152) == 0)

  (addr & 2097151) == 0
end

pub verified total def align_down_4k(addr: UInt64) -> res: UInt64
  ensures res <= addr
  ensures (res % 4096) == 0
  ensures addr - res < 4096

  (addr / 4096_u64) * 4096_u64
end

pub verified total def align_up_4k(addr: UInt64) -> res: UInt64
  requires addr <= UInt64::MAX - 4095
  ensures  res >= addr
  ensures  (res % 4096) == 0
  ensures  res - addr < 4096

  ((addr + 4095_u64) / 4096_u64) * 4096_u64
end

pub verified total def align_up_2m(addr: UInt64) -> res: UInt64
  requires addr <= UInt64::MAX - 2097151
  ensures  res >= addr
  ensures  (res % 2097152) == 0
  ensures  res - addr < 2097152

  ((addr + 2097151_u64) / 2097152_u64) * 2097152_u64
end

pub verified total def compute_low_ram_size(total_bytes: UInt64) -> res: UInt64
  ensures res <= 0xC000_0000
  ensures res <= total_bytes
  ensures (total_bytes <= 0xC000_0000 ==> res == total_bytes)
  ensures (total_bytes > 0xC000_0000 ==> res == 0xC000_0000)

  if total_bytes <= 0xC000_0000_u64
    total_bytes
  else
    0xC000_0000_u64
  end
end

pub verified total def compute_high_ram_size(total_bytes: UInt64) -> res: UInt64
  ensures (total_bytes <= 0xC000_0000 ==> res == 0)
  ensures (total_bytes > 0xC000_0000 ==> res == total_bytes - 0xC000_0000)
  ensures compute_low_ram_size(total_bytes) + res == total_bytes

  if total_bytes <= 0xC000_0000_u64
    0_u64
  else
    total_bytes - 0xC000_0000_u64
  end
end

pub verified total def compute_ram_split(total_bytes: UInt64) -> res: RamSplit
  requires (total_bytes % 4096) == 0
  ensures  res.low_size <= 0xC000_0000
  ensures  res.low_size + res.high_size == total_bytes
  ensures  (res.low_size % 4096) == 0
  ensures  (res.high_size % 4096) == 0
  ensures  res.high_base == 0x1_0000_0000

  low = compute_low_ram_size(total_bytes)
  high = compute_high_ram_size(total_bytes)
  RamSplit.new(low_size: low, high_size: high, high_base: 0x1_0000_0000_u64)
end

pub verified total def slot_valid_range?(gpa: UInt64, size: UInt64) -> res: Bool
  ensures res == (size > 0 && (gpa % 4096) == 0 && (size % 4096) == 0 && gpa <= UInt64::MAX - size)

  size > 0_u64 && aligned_4k?(gpa) && aligned_4k?(size) && gpa <= UInt64::MAX - size
end

pub verified total def ranges_disjoint?(a_start: UInt64, a_len: UInt64, b_start: UInt64, b_len: UInt64) -> res: Bool
  requires a_len > 0 && b_len > 0
  requires a_start <= UInt64::MAX - a_len
  requires b_start <= UInt64::MAX - b_len
  ensures  res == (a_start + a_len <= b_start || b_start + b_len <= a_start)

  a_end = a_start + a_len
  b_end = b_start + b_len
  a_end <= b_start || b_end <= a_start
end

pub verified total def gpa_in_slot?(gpa: UInt64, access_len: UInt64, slot_gpa: UInt64, slot_size: UInt64) -> res: Bool
  requires slot_gpa <= UInt64::MAX - slot_size
  ensures  res == (access_len > 0 && gpa >= slot_gpa && access_len <= slot_size && gpa - slot_gpa <= slot_size - access_len)

  return false if access_len == 0_u64
  return false if gpa < slot_gpa
  return false if access_len > slot_size
  (gpa - slot_gpa) <= (slot_size - access_len)
end

pub verified total def gpa_to_offset(gpa: UInt64, access_len: UInt64, slot_gpa: UInt64, slot_size: UInt64) -> res: Option[UInt64]
  requires slot_gpa <= UInt64::MAX - slot_size
  ensures  match res
    when Some(off) then access_len > 0 && gpa >= slot_gpa && off == gpa - slot_gpa && off <= slot_size - access_len
    when None      then !gpa_in_slot?(gpa, access_len, slot_gpa, slot_size)
  end

  if gpa_in_slot?(gpa, access_len, slot_gpa, slot_size)
    Some(gpa - slot_gpa)
  else
    None
  end
end

pub verified total def uefi_flash_base(flash_size: UInt64) -> res: UInt64
  requires flash_size > 0 && flash_size <= 0x1000_0000
  requires (flash_size % 4096) == 0
  ensures  res + flash_size == 0x1_0000_0000
  ensures  (res % 4096) == 0
  ensures  res >= 0xF000_0000

  0x1_0000_0000_u64 - flash_size
end

pub verified total def slot_relocation_valid?(new_gpa: UInt64, size: UInt64) -> res: Bool
  ensures res == (size > 0 && (new_gpa % 4096) == 0 && (size % 4096) == 0 && new_gpa <= UInt64::MAX - size)

  slot_valid_range?(new_gpa, size)
end

# ============================================================================
# Guest Physical Memory Slots & RAII `GuestMemory`
# ============================================================================

pub enum MemSlotKind = AnonRam | SharedMemfd | FirmwareRo | FirmwareRw | ExternalShm | Vram

pub struct MappedSlotResult
  slot_id: UInt32
  gpa: UInt64
  size: UInt64
  host_ptr: RawPtr
  userspace_addr: UInt64
  created_new: Bool
end

pub struct SparseRamChunk
  slot_id: UInt32
  gpa: UInt64
  data: Array[UInt8]
end

pub struct MemSlot
  slot_id: UInt32
  gpa: UInt64
  size: UInt64
  host_ptr: RawPtr
  readonly: Bool
  fd: Int32
  kind: MemSlotKind
  label: String
end

impl MemSlot
  pub def userspace_addr -> UInt64
    kvm_abi.ptr_to_u64(@host_ptr)
  end

  pub def kvm_flags -> UInt32
    if @readonly then KVM_MEM_READONLY else 0_u32 end
  end

  pub def end_gpa -> UInt64
    @gpa + @size
  end

  pub def contains?(gpa: UInt64, len: UInt64) -> Bool
    return false if @gpa > UInt64::MAX - @size
    gpa_in_slot?(gpa, len, @gpa, @size)
  end

  pub def ram? -> Bool
    match @kind
      when MemSlotKind::AnonRam then true
      when MemSlotKind::SharedMemfd then true
      when _ then false
    end
  end

  pub def to_kvm_region -> kvm_abi.KvmUserspaceMemoryRegion
    kvm_abi.KvmUserspaceMemoryRegion.new(
      slot: @slot_id,
      flags: kvm_flags,
      guest_phys_addr: @gpa,
      memory_size: @size,
      userspace_addr: userspace_addr
    )
  end
end

pub struct GuestMemory
  slots: Array[MemSlot]
  next_slot_id: UInt32
  low_ram_bytes: UInt64
  high_ram_bytes: UInt64
end

impl Drop for GuestMemory
  def drop!
    close!
  end
end

impl GuestMemory
  pub def new_empty -> GuestMemory
    GuestMemory.new(
      slots: Array[MemSlot].new,
      next_slot_id: 0_u32,
      low_ram_bytes: 0_u64,
      high_ram_bytes: 0_u64
    )
  end

  pub def allocate_ram(total_bytes: UInt64, hugepages: Bool = false) -> Result[GuestMemory, String]
    if total_bytes == 0_u64 || !aligned_4k?(total_bytes)
      return Err("Guest RAM size must be non-zero and 4 KiB aligned")
    end
    split = compute_ram_split(total_bytes)
    mem = GuestMemory.new_empty
    _ = try mem.add_anon_slot!(0_u64, split.low_size, hugepages: hugepages, label: "low-ram")
    mem.low_ram_bytes = split.low_size
    if split.high_size > 0_u64
      _ = try mem.add_anon_slot!(split.high_base, split.high_size, hugepages: hugepages, label: "high-ram")
      mem.high_ram_bytes = split.high_size
    end
    Ok(mem)
  end

  pub def allocate_shared_ram(total_bytes: UInt64, name: StrView = "hyperion-ram") -> Result[GuestMemory, String]
    if total_bytes == 0_u64 || !aligned_4k?(total_bytes)
      return Err("Shared guest RAM size must be non-zero and 4 KiB aligned")
    end
    split = compute_ram_split(total_bytes)
    mem = GuestMemory.new_empty
    _ = try mem.add_memfd_slot!(0_u64, split.low_size, name: name, readonly: false)
    mem.low_ram_bytes = split.low_size
    if split.high_size > 0_u64
      _ = try mem.add_memfd_slot!(split.high_base, split.high_size, name: name, readonly: false)
      mem.high_ram_bytes = split.high_size
    end
    Ok(mem)
  end

  pub def slot_count -> UInt64 = @slots.size

  pub def low_ram_size -> UInt64 = @low_ram_bytes

  pub def high_ram_size -> UInt64 = @high_ram_bytes

  pub def total_ram_bytes -> UInt64 = @low_ram_bytes + @high_ram_bytes

  pub def slot_at(idx: UInt64) -> Option[MemSlot]
    return None if idx >= @slots.size
    Some(@slots[idx])
  end

  pub def overlaps?(gpa: UInt64, size: UInt64) -> Bool
    return true unless slot_valid_range?(gpa, size)
    i = 0_u64
    while i < @slots.size
      s = @slots[i]
      if s.size > 0_u64 && s.gpa <= UInt64::MAX - s.size
        return true unless ranges_disjoint?(gpa, size, s.gpa, s.size)
      end
      i += 1_u64
    end
    false
  end

  pub def add_anon_slot!(gpa: UInt64, size: UInt64, hugepages: Bool = false, label: StrView = "ram") -> Result[UInt32, String]
    return Err("Invalid memslot range or alignment") unless slot_valid_range?(gpa, size)
    return Err("Memslot overlaps existing GPA range") if overlaps?(gpa, size)

    use_huge = hugepages && aligned_2m?(size)
    ptr = kvm_abi.mmap_anon(size, use_huge)
    if Ffi.null?(ptr) && use_huge
      # Graceful fallback to standard 4 KiB anonymous pages if hugetlbfs pool is empty
      ptr = kvm_abi.mmap_anon(size, false)
    end
    return Err("mmap_anon failed for guest memory slot") if Ffi.null?(ptr)

    id = @next_slot_id
    @next_slot_id += 1_u32
    @slots.push!(MemSlot.new(
      slot_id: id,
      gpa: gpa,
      size: size,
      host_ptr: ptr,
      readonly: false,
      fd: -1_i32,
      kind: MemSlotKind::AnonRam,
      label: label.to_string
    ))
    Ok(id)
  end

  pub def add_memfd_slot!(gpa: UInt64, size: UInt64, name: StrView = "hyperion-memfd", readonly: Bool = false) -> Result[UInt32, String]
    return Err("Invalid memslot range or alignment") unless slot_valid_range?(gpa, size)
    return Err("Memslot overlaps existing GPA range") if overlaps?(gpa, size)

    fd = kvm_abi.memfd_create(name, size)
    return Err("memfd_create failed (rc=#{fd})") if fd < 0_i32

    ptr = kvm_abi.mmap_fd(fd, size, 0_u64, true, true)
    if Ffi.null?(ptr)
      _ = kvm_abi.close_fd(fd)
      return Err("mmap_fd failed for memfd slot")
    end

    id = @next_slot_id
    @next_slot_id += 1_u32
    @slots.push!(MemSlot.new(
      slot_id: id,
      gpa: gpa,
      size: size,
      host_ptr: ptr,
      readonly: readonly,
      fd: fd,
      kind: MemSlotKind::SharedMemfd,
      label: name.to_string
    ))
    Ok(id)
  end

  pub def add_firmware_ro_slot!(gpa: UInt64, size: UInt64, label: StrView = "uefi-code") -> Result[UInt32, String]
    return Err("Invalid firmware RO slot range or alignment") unless slot_valid_range?(gpa, size)
    return Err("Firmware RO slot overlaps existing GPA range") if overlaps?(gpa, size)

    ptr = kvm_abi.mmap_anon(size, false)
    return Err("mmap_anon failed for firmware RO slot") if Ffi.null?(ptr)

    id = @next_slot_id
    @next_slot_id += 1_u32
    @slots.push!(MemSlot.new(
      slot_id: id,
      gpa: gpa,
      size: size,
      host_ptr: ptr,
      readonly: true,
      fd: -1_i32,
      kind: MemSlotKind::FirmwareRo,
      label: label.to_string
    ))
    Ok(id)
  end

  pub def add_firmware_rw_slot!(gpa: UInt64, size: UInt64, label: StrView = "uefi-vars") -> Result[UInt32, String]
    return Err("Invalid firmware RW slot range or alignment") unless slot_valid_range?(gpa, size)
    return Err("Firmware RW slot overlaps existing GPA range") if overlaps?(gpa, size)

    ptr = kvm_abi.mmap_anon(size, false)
    return Err("mmap_anon failed for firmware RW slot") if Ffi.null?(ptr)

    id = @next_slot_id
    @next_slot_id += 1_u32
    @slots.push!(MemSlot.new(
      slot_id: id,
      gpa: gpa,
      size: size,
      host_ptr: ptr,
      readonly: false,
      fd: -1_i32,
      kind: MemSlotKind::FirmwareRw,
      label: label.to_string
    ))
    Ok(id)
  end

  pub def add_external_shm_slot!(gpa: UInt64, size: UInt64, shm_path: StrView) -> Result[UInt32, String]
    res = try map_external_shm!(shm_path, gpa, size, create_if_missing: true)
    Ok(res.slot_id)
  end

  # Maps an existing external SHM file (e.g. /dev/shm/<name>.shm) with O_RDWR + MAP_SHARED.
  # NEVER calls O_TRUNC or zeroes an existing file (preserves pre-initialized host SHM headers!).
  # Only when `create_if_missing` is true AND the file does not exist (-ENOENT), creates & sizes it.
  pub def map_external_shm!(
    path: StrView,
    gpa: UInt64,
    size_bytes: UInt64,
    create_if_missing: Bool = false
  ) -> Result[MappedSlotResult, String]
    return Err("Invalid external SHM slot range or alignment") unless slot_valid_range?(gpa, size_bytes)
    return Err("External SHM slot overlaps existing GPA range") if overlaps?(gpa, size_bytes)

    created = false
    fd = kvm_abi.open_existing_rw(path)
    if fd < 0_i32
      if fd == -2_i32 && create_if_missing
        # File does not exist yet (standalone test mode): create 0660 and size once.
        fd = kvm_abi.open_create_rw(path, 432_i32)
        return Err("Failed to create external SHM #{path} (rc=#{fd})") if fd < 0_i32
        rc = kvm_abi.ftruncate_fd(fd, size_bytes.to_int)
        if rc < 0_i32
          _ = kvm_abi.close_fd(fd)
          return Err("ftruncate failed on newly created SHM #{path} (rc=#{rc})")
        end
        created = true
      else
        return Err("Failed to open existing external SHM #{path} (rc=#{fd})")
      end
    else
      # Existing file: verify size without EVER truncating or zeroing it.
      actual_sz = kvm_abi.file_size(fd)
      if actual_sz < 0
        _ = kvm_abi.close_fd(fd)
        return Err("Failed to query size of external SHM #{path} (rc=#{actual_sz})")
      end
      if actual_sz.to_u64 < size_bytes
        _ = kvm_abi.close_fd(fd)
        return Err("Existing external SHM #{path} size #{actual_sz} < requested #{size_bytes}")
      end
    end

    ptr = kvm_abi.mmap_file_shared(fd, size_bytes)
    if Ffi.null?(ptr)
      _ = kvm_abi.close_fd(fd)
      return Err("mmap(MAP_SHARED) failed on external SHM #{path}")
    end

    id = @next_slot_id
    @next_slot_id += 1_u32
    @slots.push!(MemSlot.new(
      slot_id: id,
      gpa: gpa,
      size: size_bytes,
      host_ptr: ptr,
      readonly: false,
      fd: fd,
      kind: MemSlotKind::ExternalShm,
      label: path.to_string
    ))
    Ok(MappedSlotResult.new(
      slot_id: id,
      gpa: gpa,
      size: size_bytes,
      host_ptr: ptr,
      userspace_addr: kvm_abi.ptr_to_u64(ptr),
      created_new: created
    ))
  end

  # Allocates a page-aligned host RAM/VRAM buffer (e.g. 16 MiB) for Bochs-VBE linear framebuffer
  # so UEFI GOP and Windows BasicDisplay.sys render directly into KVM memory without MMIO exits.
  pub def alloc_vram_slot!(
    gpa: UInt64,
    size_bytes: UInt64,
    label: StrView = "bochs-vbe-vram"
  ) -> Result[MappedSlotResult, String]
    return Err("Invalid VRAM slot range or alignment") unless slot_valid_range?(gpa, size_bytes)
    return Err("VRAM slot overlaps existing GPA range") if overlaps?(gpa, size_bytes)

    ptr = kvm_abi.mmap_anon(size_bytes, false)
    return Err("mmap_anon failed for VRAM slot (#{size_bytes} bytes)") if Ffi.null?(ptr)

    id = @next_slot_id
    @next_slot_id += 1_u32
    @slots.push!(MemSlot.new(
      slot_id: id,
      gpa: gpa,
      size: size_bytes,
      host_ptr: ptr,
      readonly: false,
      fd: -1_i32,
      kind: MemSlotKind::Vram,
      label: label.to_string
    ))
    Ok(MappedSlotResult.new(
      slot_id: id,
      gpa: gpa,
      size: size_bytes,
      host_ptr: ptr,
      userspace_addr: kvm_abi.ptr_to_u64(ptr),
      created_new: true
    ))
  end

  pub def slot_by_id(slot_id: UInt32) -> Option[MemSlot]
    i = 0_u64
    while i < @slots.size
      if @slots[i].slot_id == slot_id
        s = @slots[i]
        return Some(MemSlot.new(
          slot_id: s.slot_id,
          gpa: s.gpa,
          size: s.size,
          host_ptr: s.host_ptr,
          readonly: s.readonly,
          fd: s.fd,
          kind: s.kind,
          label: s.label.to_string
        ))
      end
      i += 1_u64
    end
    None
  end

  # Tracks a dynamic GPA relocation for an existing memslot (e.g. PCIe BAR2 SHM or BAR0 VRAM move).
  # Validates alignment & non-overlap with all other slots and returns the updated MemSlot metadata.
  pub def relocate_slot!(slot_id: UInt32, new_gpa: UInt64) -> Result[MemSlot, String]
    found_idx = -1
    i = 0_u64
    while i < @slots.size
      if @slots[i].slot_id == slot_id
        found_idx = i.to_int
        break
      end
      i += 1_u64
    end
    return Err("Unknown memslot id #{slot_id}") if found_idx < 0

    idx = found_idx.to_u64
    sz = @slots[idx].size
    return Err("Invalid relocated GPA #{new_gpa} for slot #{slot_id} (size=#{sz})") unless slot_relocation_valid?(new_gpa, sz)

    j = 0_u64
    while j < @slots.size
      if j != idx
        other = @slots[j]
        if other.size > 0_u64 && other.gpa <= UInt64::MAX - other.size
          return Err("Relocated slot #{slot_id} at GPA #{new_gpa} overlaps slot #{other.slot_id}") unless ranges_disjoint?(new_gpa, sz, other.gpa, other.size)
        end
      end
      j += 1_u64
    end

    @slots[idx].gpa = new_gpa
    s = @slots[idx]
    Ok(MemSlot.new(
      slot_id: s.slot_id,
      gpa: s.gpa,
      size: s.size,
      host_ptr: s.host_ptr,
      readonly: s.readonly,
      fd: s.fd,
      kind: s.kind,
      label: s.label.to_string
    ))
  end

  pub def host_ptr_for_gpa(gpa: UInt64, len: UInt64) -> Option[RawPtr]
    return None if len == 0_u64
    i = 0_u64
    while i < @slots.size
      s = @slots[i]
      if !Ffi.null?(s.host_ptr) && s.gpa <= UInt64::MAX - s.size
        match gpa_to_offset(gpa, len, s.gpa, s.size)
          when Some(off) then return Some(kvm_abi.ptr_offset(s.host_ptr, off))
          when None      then nil
        end
      end
      i += 1_u64
    end
    None
  end

  pub def read_u8(gpa: UInt64) -> Result[UInt8, String]
    match host_ptr_for_gpa(gpa, 1_u64)
      when Some(p) then Ok(kvm_abi.mem_read_u8(p, 0_u64))
      when None    then Err("Guest read_u8 out of bounds at GPA #{gpa}")
    end
  end

  pub def read_u16(gpa: UInt64) -> Result[UInt16, String]
    match host_ptr_for_gpa(gpa, 2_u64)
      when Some(p) then Ok(kvm_abi.mem_read_u16(p, 0_u64))
      when None    then Err("Guest read_u16 out of bounds at GPA #{gpa}")
    end
  end

  pub def read_u32(gpa: UInt64) -> Result[UInt32, String]
    match host_ptr_for_gpa(gpa, 4_u64)
      when Some(p) then Ok(kvm_abi.mem_read_u32(p, 0_u64))
      when None    then Err("Guest read_u32 out of bounds at GPA #{gpa}")
    end
  end

  pub def read_u64(gpa: UInt64) -> Result[UInt64, String]
    match host_ptr_for_gpa(gpa, 8_u64)
      when Some(p) then Ok(kvm_abi.mem_read_u64(p, 0_u64))
      when None    then Err("Guest read_u64 out of bounds at GPA #{gpa}")
    end
  end

  pub def write_u8!(gpa: UInt64, val: UInt8) -> Result[Unit, String]
    match host_ptr_for_gpa(gpa, 1_u64)
      when Some(p)
        kvm_abi.mem_write_u8(p, 0_u64, val)
        Ok(Unit)
      when None
        Err("Guest write_u8 out of bounds at GPA #{gpa}")
    end
  end

  pub def write_u16!(gpa: UInt64, val: UInt16) -> Result[Unit, String]
    match host_ptr_for_gpa(gpa, 2_u64)
      when Some(p)
        kvm_abi.mem_write_u16(p, 0_u64, val)
        Ok(Unit)
      when None
        Err("Guest write_u16 out of bounds at GPA #{gpa}")
    end
  end

  pub def write_u32!(gpa: UInt64, val: UInt32) -> Result[Unit, String]
    match host_ptr_for_gpa(gpa, 4_u64)
      when Some(p)
        kvm_abi.mem_write_u32(p, 0_u64, val)
        Ok(Unit)
      when None
        Err("Guest write_u32 out of bounds at GPA #{gpa}")
    end
  end

  pub def write_u64!(gpa: UInt64, val: UInt64) -> Result[Unit, String]
    match host_ptr_for_gpa(gpa, 8_u64)
      when Some(p)
        kvm_abi.mem_write_u64(p, 0_u64, val)
        Ok(Unit)
      when None
        Err("Guest write_u64 out of bounds at GPA #{gpa}")
    end
  end

  pub def write_bytes!(gpa: UInt64, data: Array[UInt8]) -> Result[Unit, String]
    n = data.size
    return Ok(Unit) if n == 0_u64
    match host_ptr_for_gpa(gpa, n)
      when Some(p)
        kvm_abi.mem_copy(p, 0_u64, data.as_ptr, 0_u64, n)
        Ok(Unit)
      when None
        Err("Guest write_bytes out of bounds at GPA #{gpa} len=#{n}")
    end
  end

  pub def read_bytes(gpa: UInt64, len: UInt64) -> Result[Array[UInt8], String]
    out = Array[UInt8].new
    return Ok(out) if len == 0_u64
    match host_ptr_for_gpa(gpa, len)
      when Some(p)
        out.resize!(len)
        kvm_abi.mem_copy(out.as_mut_ptr, 0_u64, p, 0_u64, len)
        Ok(out)
      when None
        Err("Guest read_bytes out of bounds at GPA #{gpa} len=#{len}")
    end
  end

  pub def copy_to_guest!(gpa: UInt64, src: RawPtr, len: UInt64) -> Result[Unit, String]
    return Ok(Unit) if len == 0_u64
    return Err("copy_to_guest received null source pointer") if Ffi.null?(src)
    match host_ptr_for_gpa(gpa, len)
      when Some(p)
        kvm_abi.mem_copy(p, 0_u64, src, 0_u64, len)
        Ok(Unit)
      when None
        Err("Guest copy_to_guest out of bounds at GPA #{gpa} len=#{len}")
    end
  end

  pub def copy_from_guest!(gpa: UInt64, dst: RawPtr, len: UInt64) -> Result[Unit, String]
    return Ok(Unit) if len == 0_u64
    return Err("copy_from_guest received null destination pointer") if Ffi.null?(dst)
    match host_ptr_for_gpa(gpa, len)
      when Some(p)
        kvm_abi.mem_copy(dst, 0_u64, p, 0_u64, len)
        Ok(Unit)
      when None
        Err("Guest copy_from_guest out of bounds at GPA #{gpa} len=#{len}")
    end
  end

  pub def zero_range!(gpa: UInt64, len: UInt64) -> Result[Unit, String]
    return Ok(Unit) if len == 0_u64
    match host_ptr_for_gpa(gpa, len)
      when Some(p)
        kvm_abi.mem_zero(p, 0_u64, len)
        Ok(Unit)
      when None
        Err("Guest zero_range out of bounds at GPA #{gpa} len=#{len}")
    end
  end

  pub def load_file_at!(gpa: UInt64, path: StrView) -> Result[UInt64, String]
    fd = kvm_abi.open_ro(path)
    return Err("Failed to open file #{path} (rc=#{fd})") if fd < 0_i32

    fsize = kvm_abi.file_size(fd)
    if fsize < 0
      _ = kvm_abi.close_fd(fd)
      return Err("Failed to determine file size of #{path} (rc=#{fsize})")
    end
    _ = kvm_abi.close_fd(fd)
    load_file_slice_at!(gpa, path, 0_u64, fsize.to_u64)
  end

  # Zero-copy pread loader: streams `len` bytes from `file_offset` in `path` directly
  # into the GuestMemory slot `host_ptr` at `gpa` (zero intermediate heap Array allocation).
  pub def load_file_slice_at!(
    gpa: UInt64,
    path: StrView,
    file_offset: UInt64,
    len: UInt64
  ) -> Result[UInt64, String]
    return Ok(0_u64) if len == 0_u64
    fd = kvm_abi.open_ro(path)
    return Err("Failed to open file #{path} (rc=#{fd})") if fd < 0_i32

    fsize = kvm_abi.file_size(fd)
    if fsize < 0
      _ = kvm_abi.close_fd(fd)
      return Err("Failed to determine file size of #{path} (rc=#{fsize})")
    end
    total_fsize = fsize.to_u64
    if file_offset > total_fsize || len > total_fsize - file_offset
      _ = kvm_abi.close_fd(fd)
      return Err("File slice [#{file_offset}, +#{len}) out of bounds for #{path} (size=#{total_fsize})")
    end

    dst = match host_ptr_for_gpa(gpa, len)
      when Some(p) then p
      when None
        _ = kvm_abi.close_fd(fd)
        return Err("File slice #{path} (#{len} bytes) does not fit at GPA #{gpa}")
    end

    loaded = 0_u64
    while loaded < len
      n = kvm_abi.pread_fd(fd, kvm_abi.ptr_offset(dst, loaded), len - loaded, file_offset + loaded)
      if n <= 0
        _ = kvm_abi.close_fd(fd)
        return Err("pread failed while loading #{path} at offset #{file_offset + loaded} (rc=#{n})")
      end
      loaded += n.to_u64
    end
    _ = kvm_abi.close_fd(fd)
    Ok(loaded)
  end

  def page_nonzero?(base: RawPtr, page_off: UInt64) -> Bool
    w = 0_u64
    while w < PAGE_SIZE_4K
      return true if kvm_abi.mem_read_u64(base, page_off + w) != 0_u64
      w += 8_u64
    end
    false
  end

  # Fast sparse non-zero page scanner: scans RAM slots in 4 KiB pages using 64-bit word
  # checks to skip untouched zero pages in microseconds and coalesces contiguous non-zero
  # pages into compact chunks copied via a single bulk mem_copy.
  pub def collect_nonzero_ram_chunks(max_scan_bytes: UInt64 = 0_u64) -> Result[Array[SparseRamChunk], String]
    mut chunks = Array[SparseRamChunk].new
    mut scanned_total = 0_u64
    si = 0_u64
    while si < @slots.size
      s = @slots[si]
      if s.ram? && !Ffi.null?(s.host_ptr) && s.size >= PAGE_SIZE_4K
        slot_limit = s.size
        if max_scan_bytes > 0_u64
          break if scanned_total >= max_scan_bytes
          rem_budget = max_scan_bytes - scanned_total
          if rem_budget < slot_limit
            slot_limit = align_down_4k(rem_budget)
          end
        end

        mut off = 0_u64
        mut in_run = false
        mut run_start = 0_u64
        while off + PAGE_SIZE_4K <= slot_limit
          nz = page_nonzero?(s.host_ptr, off)
          if nz
            if !in_run
              in_run = true
              run_start = off
            end
          else
            if in_run
              run_len = off - run_start
              mut buf = Array[UInt8].new
              buf.resize!(run_len)
              kvm_abi.mem_copy(buf.as_mut_ptr, 0_u64, kvm_abi.ptr_offset(s.host_ptr, run_start), 0_u64, run_len)
              chunks.push!(SparseRamChunk.new(slot_id: s.slot_id, gpa: s.gpa + run_start, data: buf))
              in_run = false
            end
          end
          off += PAGE_SIZE_4K
        end

        if in_run
          run_len = off - run_start
          mut buf = Array[UInt8].new
          buf.resize!(run_len)
          kvm_abi.mem_copy(buf.as_mut_ptr, 0_u64, kvm_abi.ptr_offset(s.host_ptr, run_start), 0_u64, run_len)
          chunks.push!(SparseRamChunk.new(slot_id: s.slot_id, gpa: s.gpa + run_start, data: buf))
        end

        scanned_total += off
      end
      si += 1_u64
    end
    Ok(chunks)
  end

  pub def reclaim_pages!(gpa: UInt64, len: UInt64) -> Result[Unit, String]
    return Ok(Unit) if len == 0_u64
    return Err("reclaim_pages requires 4 KiB aligned GPA and length") unless aligned_4k?(gpa) && aligned_4k?(len)
    match host_ptr_for_gpa(gpa, len)
      when Some(p)
        rc = kvm_abi.madvise_dontneed(p, 0_u64, len)
        if rc < 0_i32
          Err("madvise(MADV_DONTNEED) failed (rc=#{rc})")
        else
          Ok(Unit)
        end
      when None
        Err("reclaim_pages out of bounds at GPA #{gpa} len=#{len}")
    end
  end

  pub def close!
    i = 0_u64
    while i < @slots.size
      s = @slots[i]
      if !Ffi.null?(s.host_ptr) && s.size > 0_u64
        _ = kvm_abi.munmap_ptr(s.host_ptr, s.size)
      end
      if s.fd >= 0_i32
        _ = kvm_abi.close_fd(s.fd)
      end
      i += 1_u64
    end
    @slots.clear!
    @low_ram_bytes = 0_u64
    @high_ram_bytes = 0_u64
  end
end
