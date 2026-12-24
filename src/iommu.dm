# Hyperion — Formally Verified vIOMMU (HW-02)
#
# 100% pure Demantoid. Zero QEMU, zero custom C files.
# Implements:
# - Formally verified `verified total def` IOVA->GPA page translation, permission checks,
#   and cross-domain isolation proofs (`dm verify`).
# - OASIS VirtIO-IOMMU 1.2 device (`ATTACH`, `DETACH`, `MAP`, `UNMAP`, `PROBE`) with
#   endpoint-to-domain bindings, reserved-region probe descriptors, and fault logging.
# - Intel VT-d ACPI `DMAR` binary table generator (DRHD + RMRR + Device Scope entries)
#   with verified 8-bit modular ACPI checksum.

module HyperionIommu

# ============================================================================
# VirtIO-IOMMU 1.2 Protocol Constants
# ============================================================================

pub const VIRTIO_IOMMU_T_ATTACH: UInt8 = 1_u8
pub const VIRTIO_IOMMU_T_DETACH: UInt8 = 2_u8
pub const VIRTIO_IOMMU_T_MAP: UInt8 = 3_u8
pub const VIRTIO_IOMMU_T_UNMAP: UInt8 = 4_u8
pub const VIRTIO_IOMMU_T_PROBE: UInt8 = 5_u8

pub const VIRTIO_IOMMU_S_OK: UInt8 = 0_u8
pub const VIRTIO_IOMMU_S_IOERR: UInt8 = 1_u8
pub const VIRTIO_IOMMU_S_UNSUPP: UInt8 = 2_u8
pub const VIRTIO_IOMMU_S_DEVERR: UInt8 = 3_u8
pub const VIRTIO_IOMMU_S_INVAL: UInt8 = 4_u8
pub const VIRTIO_IOMMU_S_RANGE: UInt8 = 5_u8
pub const VIRTIO_IOMMU_S_NOENT: UInt8 = 6_u8
pub const VIRTIO_IOMMU_S_FAULT: UInt8 = 7_u8

pub const VIRTIO_IOMMU_MAP_F_READ: UInt32 = 1_u32
pub const VIRTIO_IOMMU_MAP_F_WRITE: UInt32 = 2_u32
pub const VIRTIO_IOMMU_MAP_F_MMIO: UInt32 = 4_u32

pub const VIRTIO_IOMMU_RESV_MEM_T_RESERVED: UInt8 = 0_u8
pub const VIRTIO_IOMMU_RESV_MEM_T_MSI: UInt8 = 1_u8

# Intel VT-d DMAR ACPI constants
pub const DMAR_REMAPPING_DRHD: UInt16 = 0_u16
pub const DMAR_REMAPPING_RMRR: UInt16 = 1_u16
pub const DMAR_DRHD_INCLUDE_PCI_ALL: UInt8 = 1_u8
pub const DMAR_DEV_SCOPE_PCI_ENDPOINT: UInt8 = 1_u8
pub const DMAR_DEV_SCOPE_IOAPIC: UInt8 = 3_u8
pub const DMAR_DEV_SCOPE_HPET: UInt8 = 4_u8

# ============================================================================
# Formally Verified IOVA -> GPA Translation & Domain Isolation Proofs (`dm verify`)
# ============================================================================

pub verified total def iova_range_valid?(virt_start: UInt64, virt_end: UInt64, page_size: UInt64) -> res: Bool
  requires page_size == 4096 || page_size == 2097152
  ensures  res == (virt_start < virt_end && (virt_start % page_size) == 0 && ((virt_end - virt_start) % page_size) == 0)

  virt_start < virt_end && (virt_start % page_size) == 0 && ((virt_end - virt_start) % page_size) == 0
end

# Proves exact offset-preserving IOVA->GPA translation inside a verified mapping window.
pub verified total def iova_translate_in_mapping(
  iova: UInt64,
  virt_start: UInt64,
  virt_end: UInt64,
  phys_start: UInt64
) -> res: UInt64
  requires virt_start < virt_end
  requires iova >= virt_start && iova < virt_end
  requires phys_start <= UInt64::MAX - (virt_end - virt_start)
  ensures  res >= phys_start
  ensures  res < phys_start + (virt_end - virt_start)
  ensures  res - phys_start == iova - virt_start

  phys_start + (iova - virt_start)
end

# Proves that a DMA access of (req_read, req_write) is permitted iff the mapping flags grant it.
pub verified total def iommu_perm_allowed?(map_flags: UInt32, req_read: Bool, req_write: Bool) -> res: Bool
  ensures res == ((!req_read || (map_flags & 1) != 0) && (!req_write || (map_flags & 2) != 0))

  r_ok = !req_read || (map_flags & 1_u32) != 0_u32
  w_ok = !req_write || (map_flags & 2_u32) != 0_u32
  r_ok && w_ok
end

# Proves strict domain isolation: an endpoint in domain `ep_domain` can NEVER access
# a mapping belonging to `map_domain` when `ep_domain != map_domain`.
pub verified total def iommu_domain_isolated?(ep_domain: UInt32, map_domain: UInt32) -> res: Bool
  ensures res == (ep_domain == map_domain)
  ensures (ep_domain != map_domain) ==> !res

  ep_domain == map_domain
end

# Proves two IOVA mappings [s1, e1) and [s2, e2) do not overlap.
pub verified total def iova_mappings_disjoint?(s1: UInt64, e1: UInt64, s2: UInt64, e2: UInt64) -> res: Bool
  requires s1 < e1 && s2 < e2
  ensures  res == (e1 <= s2 || e2 <= s1)

  e1 <= s2 || e2 <= s1
end

pub verified total def iommu_acpi_checksum_byte(sum: UInt64) -> res: UInt64
  ensures res < 256
  ensures ((sum + res) % 256) == 0

  (256 - (sum % 256)) % 256
end

# ============================================================================
# VirtIO-IOMMU State Machine (Domains, Endpoints, Mappings, Reserved Regions)
# ============================================================================

pub struct IommuMapping
  domain_id: UInt32
  virt_start: UInt64
  virt_end: UInt64 # exclusive
  phys_start: UInt64
  flags: UInt32
end

pub struct IommuEndpointBinding
  endpoint_id: UInt32
  domain_id: UInt32
end

pub struct IommuReservedRegion
  kind: UInt8
  start_addr: UInt64
  end_addr: UInt64
end

pub struct IommuFaultRecord
  endpoint_id: UInt32
  domain_id: UInt32
  iova: UInt64
  is_write: Bool
  reason: UInt8
end

pub struct VirtioIommu
  page_size_mask: UInt64
  input_range_start: UInt64
  input_range_end: UInt64
  domain_range_end: UInt32
  bindings: Array[IommuEndpointBinding]
  mappings: Array[IommuMapping]
  reserved_regions: Array[IommuReservedRegion]
  faults: Array[IommuFaultRecord]
  translations_ok: UInt64
  translations_fault: UInt64
end

impl VirtioIommu
  pub def create(input_range_end: UInt64 = 0x0000_FFFF_FFFF_FFFF_u64, max_domains: UInt32 = 1024_u32) -> VirtioIommu
    resv = Array[IommuReservedRegion].new
    # Standard x86 MSI doorbell window (0xFEE0_0000 .. 0xFEEF_FFFF)
    resv.push!(IommuReservedRegion.new(
      kind: VIRTIO_IOMMU_RESV_MEM_T_MSI,
      start_addr: 0xFEE0_0000_u64,
      end_addr: 0xFEEF_FFFF_u64
    ))
    VirtioIommu.new(
      page_size_mask: 0x0020_1000_u64, # 4 KiB + 2 MiB
      input_range_start: 0_u64,
      input_range_end: input_range_end,
      domain_range_end: max_domains,
      bindings: Array[IommuEndpointBinding].new,
      mappings: Array[IommuMapping].new,
      reserved_regions: resv,
      faults: Array[IommuFaultRecord].new,
      translations_ok: 0_u64,
      translations_fault: 0_u64
    )
  end

  pub def endpoint_domain(endpoint_id: UInt32) -> Option[UInt32]
    i = 0_u64
    while i < @bindings.size
      return Some(@bindings[i].domain_id) if @bindings[i].endpoint_id == endpoint_id
      i += 1_u64
    end
    None
  end

  pub def attach!(domain_id: UInt32, endpoint_id: UInt32) -> UInt8
    return VIRTIO_IOMMU_S_RANGE if domain_id > @domain_range_end
    i = 0_u64
    while i < @bindings.size
      if @bindings[i].endpoint_id == endpoint_id
        @bindings[i].domain_id = domain_id
        return VIRTIO_IOMMU_S_OK
      end
      i += 1_u64
    end
    @bindings.push!(IommuEndpointBinding.new(endpoint_id: endpoint_id, domain_id: domain_id))
    VIRTIO_IOMMU_S_OK
  end

  pub def detach!(domain_id: UInt32, endpoint_id: UInt32) -> UInt8
    kept = Array[IommuEndpointBinding].new
    found = false
    i = 0_u64
    while i < @bindings.size
      b = @bindings[i]
      if b.endpoint_id == endpoint_id && b.domain_id == domain_id
        found = true
      else
        kept.push!(b)
      end
      i += 1_u64
    end
    return VIRTIO_IOMMU_S_NOENT unless found
    @bindings = take kept
    VIRTIO_IOMMU_S_OK
  end

  pub def map!(domain_id: UInt32, virt_start: UInt64, virt_end: UInt64, phys_start: UInt64, flags: UInt32) -> UInt8
    return VIRTIO_IOMMU_S_RANGE if domain_id > @domain_range_end
    return VIRTIO_IOMMU_S_INVAL if !iova_range_valid?(virt_start, virt_end, 4096_u64)
    return VIRTIO_IOMMU_S_RANGE if virt_start < @input_range_start || virt_end > @input_range_end
    span = virt_end - virt_start
    return VIRTIO_IOMMU_S_RANGE if phys_start > UInt64::MAX - span

    i = 0_u64
    while i < @mappings.size
      m = @mappings[i]
      if m.domain_id == domain_id && !iova_mappings_disjoint?(m.virt_start, m.virt_end, virt_start, virt_end)
        return VIRTIO_IOMMU_S_INVAL
      end
      i += 1_u64
    end
    @mappings.push!(IommuMapping.new(
      domain_id: domain_id,
      virt_start: virt_start,
      virt_end: virt_end,
      phys_start: phys_start,
      flags: flags
    ))
    VIRTIO_IOMMU_S_OK
  end

  pub def unmap!(domain_id: UInt32, virt_start: UInt64, virt_end: UInt64) -> UInt8
    return VIRTIO_IOMMU_S_INVAL if !iova_range_valid?(virt_start, virt_end, 4096_u64)
    kept = Array[IommuMapping].new
    removed = false
    i = 0_u64
    while i < @mappings.size
      m = @mappings[i]
      if m.domain_id == domain_id && m.virt_start >= virt_start && m.virt_end <= virt_end
        removed = true
      else
        kept.push!(m)
      end
      i += 1_u64
    end
    return VIRTIO_IOMMU_S_NOENT unless removed
    @mappings = take kept
    VIRTIO_IOMMU_S_OK
  end

  pub def probe(endpoint_id: UInt32) -> Array[IommuReservedRegion]
    _ = endpoint_id
    out = Array[IommuReservedRegion].new
    i = 0_u64
    while i < @reserved_regions.size
      r = @reserved_regions[i]
      out.push!(IommuReservedRegion.new(kind: r.kind, start_addr: r.start_addr, end_addr: r.end_addr))
      i += 1_u64
    end
    out
  end

  pub def translate!(endpoint_id: UInt32, iova: UInt64, req_read: Bool, req_write: Bool) -> Result[UInt64, UInt8]
    dom = match endpoint_domain(endpoint_id)
      when Some(d) then d
      when None
        @translations_fault += 1_u64
        @faults.push!(IommuFaultRecord.new(
          endpoint_id: endpoint_id, domain_id: 0xFFFFFFFF_u32, iova: iova, is_write: req_write, reason: VIRTIO_IOMMU_S_NOENT
        ))
        return Err(VIRTIO_IOMMU_S_NOENT)
    end

    i = 0_u64
    while i < @mappings.size
      m = @mappings[i]
      if iommu_domain_isolated?(dom, m.domain_id) && iova >= m.virt_start && iova < m.virt_end
        if !iommu_perm_allowed?(m.flags, req_read, req_write)
          @translations_fault += 1_u64
          @faults.push!(IommuFaultRecord.new(
            endpoint_id: endpoint_id, domain_id: dom, iova: iova, is_write: req_write, reason: VIRTIO_IOMMU_S_FAULT
          ))
          return Err(VIRTIO_IOMMU_S_FAULT)
        end
        span = m.virt_end - m.virt_start
        if m.phys_start <= UInt64::MAX - span
          gpa = iova_translate_in_mapping(iova, m.virt_start, m.virt_end, m.phys_start)
          @translations_ok += 1_u64
          return Ok(gpa)
        end
      end
      i += 1_u64
    end

    @translations_fault += 1_u64
    @faults.push!(IommuFaultRecord.new(
      endpoint_id: endpoint_id, domain_id: dom, iova: iova, is_write: req_write, reason: VIRTIO_IOMMU_S_FAULT
    ))
    Err(VIRTIO_IOMMU_S_FAULT)
  end

  pub def mapping_count -> UInt64 = @mappings.size
  pub def binding_count -> UInt64 = @bindings.size
  pub def fault_count -> UInt64 = @faults.size
end

# ============================================================================
# Intel VT-d DMAR ACPI Table Builder (Verified 8-bit Checksum)
# ============================================================================

pub struct DmarDrhdEntry
  flags: UInt8
  segment: UInt16
  register_base: UInt64
end

pub struct DmarRmrrEntry
  segment: UInt16
  base_addr: UInt64
  limit_addr: UInt64
  pci_bus: UInt8
  pci_dev: UInt8
  pci_fn: UInt8
end

def push_u16_le!(mut buf: Array[UInt8], v: UInt16)
  buf.push!((v & 0xFF_u16).to_u8)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
end

def push_u32_le!(mut buf: Array[UInt8], v: UInt32)
  buf.push!((v & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
end

def push_u64_le!(mut buf: Array[UInt8], v: UInt64)
  push_u32_le!(mut buf, (v & 0xFFFFFFFF_u64).to_u32)
  push_u32_le!(mut buf, ((v >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
end

def push_ascii_fixed!(mut buf: Array[UInt8], s: StrView, width: UInt64)
  b = s.as_bytes
  i = 0_u64
  while i < width
    buf.push!(if i < b.size then b[i] else 0x20_u8 end)
    i += 1_u64
  end
end

pub def build_dmar_table(
  host_addr_width: UInt8,
  intr_remap: Bool,
  drhds: Array[DmarDrhdEntry],
  rmrrs: Array[DmarRmrrEntry]
) -> Array[UInt8]
  buf = Array[UInt8].new
  # Standard 36-byte ACPI SDT Header
  push_ascii_fixed!(mut buf, "DMAR", 4_u64)
  push_u32_le!(mut buf, 0_u32) # Length patched below
  buf.push!(1_u8)              # Revision 1
  buf.push!(0_u8)              # Checksum patched below
  push_ascii_fixed!(mut buf, "HYPRN ", 6_u64)
  push_ascii_fixed!(mut buf, "HYPVTD  ", 8_u64)
  push_u32_le!(mut buf, 1_u32) # OEM Revision
  push_ascii_fixed!(mut buf, "HYPR", 4_u64)
  push_u32_le!(mut buf, 1_u32) # Creator Revision

  # DMAR-specific 12-byte header (offset 36..47)
  haw = if host_addr_width > 0_u8 then host_addr_width - 1_u8 else 38_u8 end
  buf.push!(haw)
  buf.push!(if intr_remap then 1_u8 else 0_u8 end) # Flags: bit 0 = INTR_REMAP
  z = 0_u64
  while z < 10_u64
    buf.push!(0_u8)
    z += 1_u64
  end

  # Emit DRHD (Type 0) structures (16 bytes each)
  i = 0_u64
  while i < drhds.size
    d = drhds[i]
    push_u16_le!(mut buf, DMAR_REMAPPING_DRHD)
    push_u16_le!(mut buf, 16_u16)
    buf.push!(d.flags)
    buf.push!(0_u8)
    push_u16_le!(mut buf, d.segment)
    push_u64_le!(mut buf, d.register_base)
    i += 1_u64
  end

  # Emit RMRR (Type 1) structures (24 bytes + 8-byte PCI Endpoint Device Scope = 32 bytes)
  j = 0_u64
  while j < rmrrs.size
    r = rmrrs[j]
    push_u16_le!(mut buf, DMAR_REMAPPING_RMRR)
    push_u16_le!(mut buf, 32_u16)
    push_u16_le!(mut buf, 0_u16) # Reserved
    push_u16_le!(mut buf, r.segment)
    push_u64_le!(mut buf, r.base_addr)
    push_u64_le!(mut buf, r.limit_addr)
    # Device Scope (8 bytes)
    buf.push!(DMAR_DEV_SCOPE_PCI_ENDPOINT)
    buf.push!(8_u8)
    push_u16_le!(mut buf, 0_u16)
    buf.push!(0_u8) # Enumeration ID
    buf.push!(r.pci_bus)
    buf.push!(r.pci_dev)
    buf.push!(r.pci_fn)
    j += 1_u64
  end

  # Patch Length (offset 4..7)
  total_len = buf.size.to_u32
  buf[4] = (total_len & 0xFF_u32).to_u8
  buf[5] = ((total_len >> 8_u32) & 0xFF_u32).to_u8
  buf[6] = ((total_len >> 16_u32) & 0xFF_u32).to_u8
  buf[7] = ((total_len >> 24_u32) & 0xFF_u32).to_u8

  # Compute and patch ACPI 8-bit checksum (offset 9)
  sum = 0_u64
  k = 0_u64
  while k < buf.size
    sum += buf[k].to_u64
    k += 1_u64
  end
  buf[9] = iommu_acpi_checksum_byte(sum).to_u8
  buf
end

pub def verify_dmar_checksum?(table: Array[UInt8]) -> Bool
  return false if table.size < 48_u64
  sum = 0_u64
  i = 0_u64
  while i < table.size
    sum += table[i].to_u64
    i += 1_u64
  end
  (sum % 256_u64) == 0_u64
end
