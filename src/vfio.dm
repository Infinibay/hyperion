# Hyperion — VFIO / iommufd PCIe Passthrough (HW-01) & Native PCIe Hotplug Root Port (HW-03)
#
# 100% pure Demantoid. Zero QEMU, zero custom C files.
# Implements:
# - HW-01: VFIO legacy container/group/device + modern Linux `iommufd` ioctl wrappers,
#   BAR MMIO memslot mapping, DMA map/unmap tracking, MSI/MSI-X `irqfd` routing,
#   Function Level Reset (FLR), and PCIe Option ROM loader/validator.
# - HW-03: Native PCIe Hotplug Root Port controller (PCIe Slot Cap/Ctrl/Status registers,
#   attention/power/presence/EMI state machine, hot-add/hot-remove transitions, and
#   ACPI `_EJ0` / `_STA` AML descriptor builders).

module HyperionVfio

import std.os.sys

# ============================================================================
# Linux VFIO & iommufd Ioctl Constants (<linux/vfio.h>, <linux/iommufd.h>)
# ============================================================================

pub const VFIO_API_VERSION: UInt32 = 0_u32
pub const VFIO_TYPE1_IOMMU: UInt64 = 1_u64
pub const VFIO_TYPE1v2_IOMMU: UInt64 = 3_u64

# VFIO container / group / device ioctl request codes (';' = 0x3B, base = 100)
pub const VFIO_GET_API_VERSION: UInt64 = 0x3B64_u64
pub const VFIO_CHECK_EXTENSION: UInt64 = 0x3B65_u64
pub const VFIO_SET_IOMMU: UInt64 = 0x3B66_u64
pub const VFIO_GROUP_GET_STATUS: UInt64 = 0x3B67_u64
pub const VFIO_GROUP_SET_CONTAINER: UInt64 = 0x3B68_u64
pub const VFIO_GROUP_UNSET_CONTAINER: UInt64 = 0x3B69_u64
pub const VFIO_GROUP_GET_DEVICE_FD: UInt64 = 0x3B6A_u64
pub const VFIO_DEVICE_GET_INFO: UInt64 = 0x3B6B_u64
pub const VFIO_DEVICE_GET_REGION_INFO: UInt64 = 0x3B6C_u64
pub const VFIO_DEVICE_GET_IRQ_INFO: UInt64 = 0x3B6D_u64
pub const VFIO_DEVICE_SET_IRQS: UInt64 = 0x3B6E_u64
pub const VFIO_DEVICE_RESET: UInt64 = 0x3B6F_u64
pub const VFIO_IOMMU_GET_INFO: UInt64 = 0x3B70_u64
pub const VFIO_IOMMU_MAP_DMA: UInt64 = 0x3B71_u64
pub const VFIO_IOMMU_UNMAP_DMA: UInt64 = 0x3B72_u64
pub const VFIO_DEVICE_BIND_IOMMUFD: UInt64 = 0x3B76_u64
pub const VFIO_DEVICE_ATTACH_IOMMUFD_PT: UInt64 = 0x3B77_u64
pub const VFIO_DEVICE_DETACH_IOMMUFD_PT: UInt64 = 0x3B78_u64

# Modern Linux iommufd ioctls (';' = 0x3B, base = 0x80)
pub const IOMMU_DESTROY: UInt64 = 0x3B80_u64
pub const IOMMU_IOAS_ALLOC: UInt64 = 0x3B81_u64
pub const IOMMU_IOAS_IOVA_RANGES: UInt64 = 0x3B82_u64
pub const IOMMU_IOAS_MAP: UInt64 = 0x3B85_u64
pub const IOMMU_IOAS_UNMAP: UInt64 = 0x3B86_u64

# VFIO DMA flags
pub const VFIO_DMA_MAP_FLAG_READ: UInt32 = 1_u32
pub const VFIO_DMA_MAP_FLAG_WRITE: UInt32 = 2_u32

# VFIO PCI Region Indices
pub const VFIO_PCI_BAR0_REGION_INDEX: UInt32 = 0_u32
pub const VFIO_PCI_BAR1_REGION_INDEX: UInt32 = 1_u32
pub const VFIO_PCI_BAR2_REGION_INDEX: UInt32 = 2_u32
pub const VFIO_PCI_BAR3_REGION_INDEX: UInt32 = 3_u32
pub const VFIO_PCI_BAR4_REGION_INDEX: UInt32 = 4_u32
pub const VFIO_PCI_BAR5_REGION_INDEX: UInt32 = 5_u32
pub const VFIO_PCI_ROM_REGION_INDEX: UInt32 = 6_u32
pub const VFIO_PCI_CONFIG_REGION_INDEX: UInt32 = 7_u32

# VFIO PCI IRQ Indices
pub const VFIO_PCI_INTX_IRQ_INDEX: UInt32 = 0_u32
pub const VFIO_PCI_MSI_IRQ_INDEX: UInt32 = 1_u32
pub const VFIO_PCI_MSIX_IRQ_INDEX: UInt32 = 2_u32
pub const VFIO_PCI_ERR_IRQ_INDEX: UInt32 = 3_u32
pub const VFIO_PCI_REQ_IRQ_INDEX: UInt32 = 4_u32

# VFIO IRQ Set flags
pub const VFIO_IRQ_SET_DATA_NONE: UInt32 = 1_u32
pub const VFIO_IRQ_SET_DATA_BOOL: UInt32 = 2_u32
pub const VFIO_IRQ_SET_DATA_EVENTFD: UInt32 = 4_u32
pub const VFIO_IRQ_SET_ACTION_MASK: UInt32 = 8_u32
pub const VFIO_IRQ_SET_ACTION_UNMASK: UInt32 = 16_u32
pub const VFIO_IRQ_SET_ACTION_TRIGGER: UInt32 = 32_u32

# PCIe Option ROM constants
pub const PCIE_ROM_SIGNATURE: UInt16 = 0xAA55_u16
pub const PCIE_ROM_MAX_SIZE: UInt64 = 16777216_u64 # 16 MiB

# PCIe Hotplug Slot Capability / Control / Status register bit masks (PCIe Base Spec 7.5.3.9-11)
pub const PCIE_SLTCAP_ABP: UInt32 = 0x0000_0001_u32   # Attention Button Present
pub const PCIE_SLTCAP_PCP: UInt32 = 0x0000_0002_u32   # Power Controller Present
pub const PCIE_SLTCAP_MRLSP: UInt32 = 0x0000_0004_u32 # MRL Sensor Present
pub const PCIE_SLTCAP_AIP: UInt32 = 0x0000_0008_u32   # Attention Indicator Present
pub const PCIE_SLTCAP_PIP: UInt32 = 0x0000_0010_u32   # Power Indicator Present
pub const PCIE_SLTCAP_HPS: UInt32 = 0x0000_0020_u32   # Hot-Plug Surprise
pub const PCIE_SLTCAP_HPC: UInt32 = 0x0000_0040_u32   # Hot-Plug Capable
pub const PCIE_SLTCAP_EIP: UInt32 = 0x0002_0000_u32   # Electromechanical Interlock Present
pub const PCIE_SLTCAP_NCCS: UInt32 = 0x0004_0000_u32  # No Command Completed Support

pub const PCIE_SLTCTL_ABPE: UInt16 = 0x0001_u16       # Attention Button Pressed Enable
pub const PCIE_SLTCTL_PFDE: UInt16 = 0x0002_u16       # Power Fault Detected Enable
pub const PCIE_SLTCTL_MRLSCE: UInt16 = 0x0004_u16     # MRL Sensor Changed Enable
pub const PCIE_SLTCTL_PDCE: UInt16 = 0x0008_u16       # Presence Detect Changed Enable
pub const PCIE_SLTCTL_CCIE: UInt16 = 0x0010_u16       # Command Completed Interrupt Enable
pub const PCIE_SLTCTL_HPIE: UInt16 = 0x0020_u16       # Hot-Plug Interrupt Enable
pub const PCIE_SLTCTL_AIC_MASK: UInt16 = 0x00C0_u16   # Attention Indicator Control (bits 7:6)
pub const PCIE_SLTCTL_PIC_MASK: UInt16 = 0x0300_u16   # Power Indicator Control (bits 9:8)
pub const PCIE_SLTCTL_PCC: UInt16 = 0x0400_u16        # Power Controller Control (0=On, 1=Off)
pub const PCIE_SLTCTL_EIC: UInt16 = 0x0800_u16        # Electromechanical Interlock Control
pub const PCIE_SLTCTL_DLLSCE: UInt16 = 0x1000_u16     # Data Link Layer State Changed Enable

pub const PCIE_SLTSTA_ABP: UInt16 = 0x0001_u16        # Attention Button Pressed
pub const PCIE_SLTSTA_PFD: UInt16 = 0x0002_u16        # Power Fault Detected
pub const PCIE_SLTSTA_MRLSC: UInt16 = 0x0004_u16      # MRL Sensor Changed
pub const PCIE_SLTSTA_PDC: UInt16 = 0x0008_u16        # Presence Detect Changed
pub const PCIE_SLTSTA_CC: UInt16 = 0x0010_u16         # Command Completed
pub const PCIE_SLTSTA_MRLSS: UInt16 = 0x0020_u16      # MRL Sensor State
pub const PCIE_SLTSTA_PDS: UInt16 = 0x0040_u16        # Presence Detect State
pub const PCIE_SLTSTA_EIS: UInt16 = 0x0080_u16        # Electromechanical Interlock Status
pub const PCIE_SLTSTA_DLLSC: UInt16 = 0x0100_u16      # Data Link Layer State Changed

# Indicator states (2-bit encodings for AIC / PIC)
pub const PCIE_IND_ON: UInt8 = 1_u8
pub const PCIE_IND_BLINK: UInt8 = 2_u8
pub const PCIE_IND_OFF: UInt8 = 3_u8

# ============================================================================
# Formally Verified VFIO DMA, BAR Alignment, Option ROM & Hotplug Kernels
# ============================================================================

pub verified total def vfio_dma_range_valid?(iova: UInt64, size: UInt64) -> res: Bool
  ensures res == (size > 0 && (iova % 4096) == 0 && (size % 4096) == 0 && iova <= UInt64::MAX - size)

  size > 0 && (iova % 4096) == 0 && (size % 4096) == 0 && iova <= UInt64::MAX - size
end

pub verified total def vfio_ranges_disjoint?(base_a: UInt64, size_a: UInt64, base_b: UInt64, size_b: UInt64) -> res: Bool
  requires size_a > 0 && base_a <= UInt64::MAX - size_a
  requires size_b > 0 && base_b <= UInt64::MAX - size_b
  ensures  res == (base_a + size_a <= base_b || base_b + size_b <= base_a)

  base_a + size_a <= base_b || base_b + size_b <= base_a
end

pub verified total def vfio_bar_memslot_valid?(gpa: UInt64, size: UInt64, bar_idx: UInt32) -> res: Bool
  ensures res == (bar_idx <= 5 && size >= 4096 && (gpa % 4096) == 0 && (size % 4096) == 0 && gpa <= UInt64::MAX - size)

  bar_idx <= 5 && size >= 4096 && (gpa % 4096) == 0 && (size % 4096) == 0 && gpa <= UInt64::MAX - size
end

pub verified total def vfio_msix_vector_valid?(vector: UInt32, max_vectors: UInt32) -> res: Bool
  requires max_vectors <= 2048
  ensures  res == (vector < max_vectors)

  vector < max_vectors
end

pub verified total def option_rom_size_valid?(rom_len: UInt64) -> res: Bool
  ensures res == (rom_len >= 512 && rom_len <= 16777216 && (rom_len % 512) == 0)

  rom_len >= 512 && rom_len <= 16777216 && (rom_len % 512) == 0
end

pub verified total def pcie_slot_cap_pack(slot_num: UInt32, base_flags: UInt32) -> res: UInt32
  requires slot_num <= 8191
  requires base_flags <= 0x0007FFFF
  ensures  (res >> 19) == slot_num
  ensures  (res & 0x0007FFFF) == base_flags

  (slot_num * 524288_u32) + base_flags
end

pub verified total def pcie_hotplug_irq_asserted?(sltctl: UInt16, sltsta: UInt16) -> res: Bool
  ensures res == (((sltctl & 0x0020) != 0) && (((sltctl & 0x001F) & (sltsta & 0x001F)) != 0))

  ((sltctl & 0x0020_u16) != 0_u16) && (((sltctl & 0x001F_u16) & (sltsta & 0x001F_u16)) != 0_u16)
end

pub verified total def acpi_sta_value(present: Bool, enabled: Bool) -> res: UInt32
  ensures (present && enabled) ==> res == 15
  ensures (present && !enabled) ==> res == 13
  ensures (!present) ==> res == 0

  if !present
    0_u32
  elsif enabled
    15_u32
  else
    13_u32
  end
end

# ============================================================================
# HW-01: Linux Kernel #[repr(C)] VFIO & iommufd Ioctl ABI Structs
# ============================================================================

pub const IOMMU_IOAS_MAP_FIXED_IOVA: UInt32 = 1_u32
pub const IOMMU_IOAS_MAP_WRITEABLE: UInt32 = 2_u32
pub const IOMMU_IOAS_MAP_READABLE: UInt32 = 4_u32

#[repr(C)]
pub struct VfioFdArg
  fd: Int32
end

#[repr(C)]
pub struct VfioIommuType1DmaMap
  argsz: UInt32
  flags: UInt32
  vaddr: UInt64
  iova: UInt64
  size: UInt64
end

#[repr(C)]
pub struct VfioIommuType1DmaUnmap
  argsz: UInt32
  flags: UInt32
  iova: UInt64
  size: UInt64
end

#[repr(C)]
pub struct VfioDeviceBindIommufd
  argsz: UInt32
  flags: UInt32
  iommufd: Int32
  out_devid: UInt32
end

#[repr(C)]
pub struct VfioDeviceAttachIommufdPt
  argsz: UInt32
  flags: UInt32
  pt_id: UInt32
end

#[repr(C)]
pub struct IommuIoasAlloc
  size: UInt32
  flags: UInt32
  out_ioas_id: UInt32
end

#[repr(C)]
pub struct IommuIoasMap
  size: UInt32
  flags: UInt32
  ioas_id: UInt32
  pad: UInt32
  user_va: UInt64
  length: UInt64
  iova: UInt64
end

#[repr(C)]
pub struct IommuIoasUnmap
  size: UInt32
  flags: UInt32
  ioas_id: UInt32
  pad: UInt32
  iova: UInt64
  length: UInt64
end

# ============================================================================
# HW-01: VFIO / iommufd Backend Types & State
# ============================================================================

pub enum IommuBackend = LegacyVfioType1 | ModernIommufd

pub struct VfioDmaMapping
  iova: UInt64
  vaddr: UInt64
  size: UInt64
  readable: Bool
  writable: Bool
end

pub struct VfioBarRegion
  bar_index: UInt32
  size: UInt64
  region_offset: UInt64
  guest_gpa: UInt64
  memslot_id: UInt32
  mmap_capable: Bool
  mapped: Bool
end

pub struct VfioIrqRoute
  irq_index: UInt32
  vector: UInt32
  gsi: UInt32
  eventfd: Int32
  masked: Bool
  active: Bool
end

pub struct PciOptionRom
  bytes: Array[UInt8]
  vendor_id: UInt16
  device_id: UInt16
  code_type: UInt8
  image_size: UInt64
  verified_checksum: Bool
end

impl PciOptionRom
  pub def load_from_bytes(raw: Array[UInt8]) -> Result[PciOptionRom, String]
    if !option_rom_size_valid?(raw.size)
      return Err("invalid PCIe Option ROM size #{raw.size} (must be 512B..16MiB multiple of 512)")
    end
    sig = raw[0].to_u16 | (raw[1].to_u16 << 8_u16)
    if sig != PCIE_ROM_SIGNATURE
      return Err("invalid Option ROM signature 0x#{sig} (expected 0xAA55)")
    end
    pcir_off = (raw[0x18].to_u64 | (raw[0x19].to_u64 << 8_u64))
    vendor_id = 0_u16
    device_id = 0_u16
    code_type = 0_u8
    if pcir_off + 24_u64 <= raw.size
      if raw[pcir_off] == 0x50_u8 && raw[pcir_off + 1_u64] == 0x43_u8 && raw[pcir_off + 2_u64] == 0x49_u8 && raw[pcir_off + 3_u64] == 0x52_u8
        vendor_id = raw[pcir_off + 4_u64].to_u16 | (raw[pcir_off + 5_u64].to_u16 << 8_u16)
        device_id = raw[pcir_off + 6_u64].to_u16 | (raw[pcir_off + 7_u64].to_u16 << 8_u16)
        code_type = raw[pcir_off + 20_u64]
      end
    end
    # 8-bit modular checksum over ROM image
    sum = 0_u64
    i = 0_u64
    while i < raw.size
      sum = (sum + raw[i].to_u64) & 0xFF_u64
      i += 1_u64
    end
    copy = Array[UInt8].new
    j = 0_u64
    while j < raw.size
      copy.push!(raw[j])
      j += 1_u64
    end
    Ok(PciOptionRom.new(
      bytes: copy,
      vendor_id: vendor_id,
      device_id: device_id,
      code_type: code_type,
      image_size: raw.size,
      verified_checksum: sum == 0_u64
    ))
  end

  pub def read_u32(offset: UInt64) -> UInt32
    return 0xFFFFFFFF_u32 if offset + 4_u64 > @bytes.size
    b0 = @bytes[offset].to_u32
    b1 = @bytes[offset + 1_u64].to_u32
    b2 = @bytes[offset + 2_u64].to_u32
    b3 = @bytes[offset + 3_u64].to_u32
    b0 | (b1 << 8_u32) | (b2 << 16_u32) | (b3 << 24_u32)
  end
end

pub struct VfioContainer
  backend: IommuBackend
  container_fd: Int32
  iommufd_fd: Int32
  ioas_id: UInt32
  group_fds: Array[Int32]
  dma_mappings: Array[VfioDmaMapping]
  api_version: UInt32
  dry_run: Bool
end

impl VfioContainer
  pub def create_virtual(backend: IommuBackend = IommuBackend::ModernIommufd) -> VfioContainer
    VfioContainer.new(
      backend: backend,
      container_fd: -1_i32,
      iommufd_fd: -1_i32,
      ioas_id: 1_u32,
      group_fds: Array[Int32].new,
      dma_mappings: Array[VfioDmaMapping].new,
      api_version: VFIO_API_VERSION,
      dry_run: true
    )
  end

  pub def open_legacy -> Result[VfioContainer, String]
    fd = match sys.open("/dev/vfio/vfio", sys.O_RDWR | sys.O_CLOEXEC, 0_u32)
      when Ok(f)  then f
      when Err(e) then return Err("failed to open /dev/vfio/vfio: #{e}")
    end
    ver = match sys.ioctl_u64(fd, VFIO_GET_API_VERSION, 0_u64)
      when Ok(v)  then v.to_u32
      when Err(e)
        _ = sys.close(fd)
        return Err("VFIO_GET_API_VERSION failed: #{e}")
    end
    Ok(VfioContainer.new(
      backend: IommuBackend::LegacyVfioType1,
      container_fd: fd,
      iommufd_fd: -1_i32,
      ioas_id: 0_u32,
      group_fds: Array[Int32].new,
      dma_mappings: Array[VfioDmaMapping].new,
      api_version: ver,
      dry_run: false
    ))
  end

  pub def open_iommufd -> Result[VfioContainer, String]
    fd = match sys.open("/dev/iommu", sys.O_RDWR | sys.O_CLOEXEC, 0_u32)
      when Ok(f)  then f
      when Err(e) then return Err("failed to open /dev/iommu: #{e}")
    end
    mut alloc = IommuIoasAlloc.new(
      size: Mem.size_of[IommuIoasAlloc]().to_u32,
      flags: 0_u32,
      out_ioas_id: 0_u32
    )
    rc = sys.ioctl_ptr(fd, IOMMU_IOAS_ALLOC, Mem.addr_of(mut alloc))
    if rc.err?
      _ = sys.close(fd)
      return Err("IOMMU_IOAS_ALLOC failed")
    end
    Ok(VfioContainer.new(
      backend: IommuBackend::ModernIommufd,
      container_fd: -1_i32,
      iommufd_fd: fd,
      ioas_id: alloc.out_ioas_id,
      group_fds: Array[Int32].new,
      dma_mappings: Array[VfioDmaMapping].new,
      api_version: VFIO_API_VERSION,
      dry_run: false
    ))
  end

  pub def attach_group!(group_fd: Int32) -> Result[Unit, String]
    return Err("invalid VFIO group fd") if !@dry_run && group_fd < 0_i32
    if !@dry_run && @container_fd >= 0_i32
      mut cfd_arg = VfioFdArg.new(fd: @container_fd)
      rc = sys.ioctl_ptr(group_fd, VFIO_GROUP_SET_CONTAINER, Mem.addr_of(mut cfd_arg))
      return Err("VFIO_GROUP_SET_CONTAINER failed") if rc.err?
      _ = sys.ioctl_u64(@container_fd, VFIO_SET_IOMMU, VFIO_TYPE1v2_IOMMU)
    end
    @group_fds.push!(group_fd)
    Ok(Unit)
  end

  pub def map_dma!(iova: UInt64, vaddr: UInt64, size: UInt64, readable: Bool = true, writable: Bool = true) -> Result[Unit, String]
    if !vfio_dma_range_valid?(iova, size)
      return Err("VFIO DMA mapping must be 4KiB-aligned and non-overflowing")
    end
    i = 0_u64
    while i < @dma_mappings.size
      m = @dma_mappings[i]
      if !vfio_ranges_disjoint?(m.iova, m.size, iova, size)
        return Err("VFIO DMA IOVA range overlaps existing mapping at 0x#{m.iova}")
      end
      i += 1_u64
    end
    if !@dry_run
      if @backend == IommuBackend::ModernIommufd && @iommufd_fd >= 0_i32
        mut ioas_flags = IOMMU_IOAS_MAP_FIXED_IOVA
        ioas_flags = ioas_flags | IOMMU_IOAS_MAP_READABLE if readable
        ioas_flags = ioas_flags | IOMMU_IOAS_MAP_WRITEABLE if writable
        mut req = IommuIoasMap.new(
          size: Mem.size_of[IommuIoasMap]().to_u32,
          flags: ioas_flags,
          ioas_id: @ioas_id,
          pad: 0_u32,
          user_va: vaddr,
          length: size,
          iova: iova
        )
        rc = sys.ioctl_ptr(@iommufd_fd, IOMMU_IOAS_MAP, Mem.addr_of(mut req))
        return Err("IOMMU_IOAS_MAP ioctl failed") if rc.err?
      elsif @container_fd >= 0_i32
        mut dma_flags = 0_u32
        dma_flags = dma_flags | VFIO_DMA_MAP_FLAG_READ if readable
        dma_flags = dma_flags | VFIO_DMA_MAP_FLAG_WRITE if writable
        mut req = VfioIommuType1DmaMap.new(
          argsz: Mem.size_of[VfioIommuType1DmaMap]().to_u32,
          flags: dma_flags,
          vaddr: vaddr,
          iova: iova,
          size: size
        )
        rc = sys.ioctl_ptr(@container_fd, VFIO_IOMMU_MAP_DMA, Mem.addr_of(mut req))
        return Err("VFIO_IOMMU_MAP_DMA ioctl failed") if rc.err?
      end
    end
    @dma_mappings.push!(VfioDmaMapping.new(
      iova: iova, vaddr: vaddr, size: size, readable: readable, writable: writable
    ))
    Ok(Unit)
  end

  pub def unmap_dma!(iova: UInt64, size: UInt64) -> Result[UInt64, String]
    if !vfio_dma_range_valid?(iova, size)
      return Err("VFIO DMA unmap range invalid")
    end
    kept = Array[VfioDmaMapping].new
    removed = 0_u64
    i = 0_u64
    while i < @dma_mappings.size
      m = @dma_mappings[i]
      if m.iova == iova && m.size == size
        removed += m.size
      else
        kept.push!(m)
      end
      i += 1_u64
    end
    return Err("VFIO DMA mapping not found for unmap") if removed == 0_u64
    if !@dry_run
      if @backend == IommuBackend::ModernIommufd && @iommufd_fd >= 0_i32
        mut req = IommuIoasUnmap.new(
          size: Mem.size_of[IommuIoasUnmap]().to_u32,
          flags: 0_u32,
          ioas_id: @ioas_id,
          pad: 0_u32,
          iova: iova,
          length: size
        )
        rc = sys.ioctl_ptr(@iommufd_fd, IOMMU_IOAS_UNMAP, Mem.addr_of(mut req))
        return Err("IOMMU_IOAS_UNMAP ioctl failed") if rc.err?
      elsif @container_fd >= 0_i32
        mut req = VfioIommuType1DmaUnmap.new(
          argsz: Mem.size_of[VfioIommuType1DmaUnmap]().to_u32,
          flags: 0_u32,
          iova: iova,
          size: size
        )
        rc = sys.ioctl_ptr(@container_fd, VFIO_IOMMU_UNMAP_DMA, Mem.addr_of(mut req))
        return Err("VFIO_IOMMU_UNMAP_DMA ioctl failed") if rc.err?
      end
    end
    @dma_mappings = take kept
    Ok(removed)
  end

  pub def dma_mapping_count -> UInt64 = @dma_mappings.size

  pub def translate_iova(iova: UInt64) -> Option[UInt64]
    i = 0_u64
    while i < @dma_mappings.size
      m = @dma_mappings[i]
      if iova >= m.iova && (iova - m.iova) < m.size
        return Some(m.vaddr + (iova - m.iova))
      end
      i += 1_u64
    end
    None
  end
end

pub struct VfioPciDevice
  bdf: String
  device_fd: Int32
  vendor_id: UInt16
  device_id: UInt16
  bars: Array[VfioBarRegion]
  irq_routes: Array[VfioIrqRoute]
  max_msix_vectors: UInt32
  flr_supported: Bool
  flr_count: UInt64
  option_rom: Option[PciOptionRom]
  iommufd_attached: Bool
  dry_run: Bool
end

impl VfioPciDevice
  pub def create_virtual(bdf: StrView, vendor_id: UInt16, device_id: UInt16, max_msix: UInt32 = 16_u32) -> VfioPciDevice
    clamped_msix = if max_msix > 2048_u32 then 2048_u32 else max_msix end
    VfioPciDevice.new(
      bdf: bdf.to_string,
      device_fd: -1_i32,
      vendor_id: vendor_id,
      device_id: device_id,
      bars: Array[VfioBarRegion].new,
      irq_routes: Array[VfioIrqRoute].new,
      max_msix_vectors: clamped_msix,
      flr_supported: true,
      flr_count: 0_u64,
      option_rom: None,
      iommufd_attached: false,
      dry_run: true
    )
  end

  pub def bind_iommufd!(container: VfioContainer) -> Result[Unit, String]
    if !@dry_run && @device_fd >= 0_i32 && container.iommufd_fd >= 0_i32
      mut bind_req = VfioDeviceBindIommufd.new(
        argsz: Mem.size_of[VfioDeviceBindIommufd]().to_u32,
        flags: 0_u32,
        iommufd: container.iommufd_fd,
        out_devid: 0_u32
      )
      rc = sys.ioctl_ptr(@device_fd, VFIO_DEVICE_BIND_IOMMUFD, Mem.addr_of(mut bind_req))
      return Err("VFIO_DEVICE_BIND_IOMMUFD failed") if rc.err?
      mut attach_req = VfioDeviceAttachIommufdPt.new(
        argsz: Mem.size_of[VfioDeviceAttachIommufdPt]().to_u32,
        flags: 0_u32,
        pt_id: container.ioas_id
      )
      rc2 = sys.ioctl_ptr(@device_fd, VFIO_DEVICE_ATTACH_IOMMUFD_PT, Mem.addr_of(mut attach_req))
      return Err("VFIO_DEVICE_ATTACH_IOMMUFD_PT failed") if rc2.err?
    end
    @iommufd_attached = true
    Ok(Unit)
  end

  pub def map_bar_memslot!(bar_index: UInt32, guest_gpa: UInt64, size: UInt64, memslot_id: UInt32, region_offset: UInt64 = 0_u64) -> Result[Unit, String]
    if !vfio_bar_memslot_valid?(guest_gpa, size, bar_index)
      return Err("invalid VFIO BAR memslot parameters")
    end
    i = 0_u64
    while i < @bars.size
      if @bars[i].bar_index == bar_index
        return Err("BAR#{bar_index} already mapped")
      end
      i += 1_u64
    end
    @bars.push!(VfioBarRegion.new(
      bar_index: bar_index,
      size: size,
      region_offset: region_offset,
      guest_gpa: guest_gpa,
      memslot_id: memslot_id,
      mmap_capable: true,
      mapped: true
    ))
    Ok(Unit)
  end

  pub def route_msix_irqfd!(vector: UInt32, gsi: UInt32, eventfd: Int32) -> Result[Unit, String]
    if !vfio_msix_vector_valid?(vector, @max_msix_vectors)
      return Err("MSI-X vector #{vector} out of bounds (max #{@max_msix_vectors})")
    end
    i = 0_u64
    while i < @irq_routes.size
      if @irq_routes[i].irq_index == VFIO_PCI_MSIX_IRQ_INDEX && @irq_routes[i].vector == vector
        @irq_routes[i].gsi = gsi
        @irq_routes[i].eventfd = eventfd
        @irq_routes[i].active = true
        return Ok(Unit)
      end
      i += 1_u64
    end
    @irq_routes.push!(VfioIrqRoute.new(
      irq_index: VFIO_PCI_MSIX_IRQ_INDEX,
      vector: vector,
      gsi: gsi,
      eventfd: eventfd,
      masked: false,
      active: true
    ))
    Ok(Unit)
  end

  pub def set_msix_mask!(vector: UInt32, masked: Bool) -> Result[Unit, String]
    i = 0_u64
    while i < @irq_routes.size
      if @irq_routes[i].irq_index == VFIO_PCI_MSIX_IRQ_INDEX && @irq_routes[i].vector == vector
        @irq_routes[i].masked = masked
        return Ok(Unit)
      end
      i += 1_u64
    end
    Err("MSI-X vector #{vector} not routed")
  end

  pub def reset_flr! -> Result[Unit, String]
    return Err("device does not support Function Level Reset") unless @flr_supported
    if !@dry_run && @device_fd >= 0_i32
      rc = sys.ioctl_u64(@device_fd, VFIO_DEVICE_RESET, 0_u64)
      return Err("VFIO_DEVICE_RESET failed") if rc.err?
    end
    @flr_count += 1_u64
    i = 0_u64
    while i < @irq_routes.size
      @irq_routes[i].masked = true
      i += 1_u64
    end
    Ok(Unit)
  end

  pub def load_option_rom!(raw: Array[UInt8]) -> Result[Unit, String]
    rom = try PciOptionRom.load_from_bytes(raw)
    @option_rom = Some(rom)
    Ok(Unit)
  end

  pub def bar_count -> UInt64 = @bars.size
  pub def irq_route_count -> UInt64 = @irq_routes.size
end

# ============================================================================
# HW-03: Native PCIe Hotplug Root Port Controller & ACPI _EJ0/_STA Descriptors
# ============================================================================

pub enum HotplugSlotState =
  Empty |
  InsertedPowerOff |
  Active |
  EjectPending |
  PowerFault

pub struct PcieHotplugRootPort
  slot_number: UInt16
  bus_num: UInt8
  dev_num: UInt8
  sltcap: UInt32
  sltctl: UInt16
  sltsta: UInt16
  state: HotplugSlotState
  attached_device_id: String
  irq_pending: Bool
  ej0_invocations: UInt64
end

impl PcieHotplugRootPort
  pub def create(slot_number: UInt16, bus_num: UInt8 = 0_u8, dev_num: UInt8 = 1_u8) -> PcieHotplugRootPort
    sn = if slot_number > 8191_u16 then 8191_u16 else slot_number end
    base_caps = PCIE_SLTCAP_ABP | PCIE_SLTCAP_PCP | PCIE_SLTCAP_AIP | PCIE_SLTCAP_PIP | PCIE_SLTCAP_HPC | PCIE_SLTCAP_EIP
    cap = pcie_slot_cap_pack(sn.to_u32, base_caps)
    # Default Slot Control: power off (PCC=1), indicators off (AIC=3, PIC=3), interrupts disabled
    ctl: UInt16 = PCIE_SLTCTL_PCC | (PCIE_IND_OFF.to_u16 << 6_u16) | (PCIE_IND_OFF.to_u16 << 8_u16)
    PcieHotplugRootPort.new(
      slot_number: sn,
      bus_num: bus_num,
      dev_num: dev_num,
      sltcap: cap,
      sltctl: ctl,
      sltsta: 0_u16,
      state: HotplugSlotState::Empty,
      attached_device_id: "".to_string,
      irq_pending: false,
      ej0_invocations: 0_u64
    )
  end

  pub def write_sltctl!(val: UInt16)
    @sltctl = val
    # Mark Command Completed (CC) in Slot Status
    @sltsta = @sltsta | PCIE_SLTSTA_CC
    power_on = (@sltctl & PCIE_SLTCTL_PCC) == 0_u16
    present = (@sltsta & PCIE_SLTSTA_PDS) != 0_u16
    if present && power_on && @state != HotplugSlotState::PowerFault
      @state = HotplugSlotState::Active
    elsif present && !power_on && @state == HotplugSlotState::Active
      @state = HotplugSlotState::InsertedPowerOff
    end
    @irq_pending = pcie_hotplug_irq_asserted?(@sltctl, @sltsta)
  end

  # Write-1-to-Clear (RW1C) for status event bits [4:0] and [8]
  pub def write_sltsta!(w1c: UInt16)
    rw1c_mask = w1c & 0x011F_u16
    @sltsta = @sltsta & (rw1c_mask ^ 0xFFFF_u16)
    @irq_pending = pcie_hotplug_irq_asserted?(@sltctl, @sltsta)
  end

  pub def hot_plug!(device_id: StrView) -> Result[Unit, String]
    if (@sltsta & PCIE_SLTSTA_PDS) != 0_u16
      return Err("PCIe slot #{@slot_number} already occupied by '#{@attached_device_id}'")
    end
    @attached_device_id = device_id.to_string
    @sltsta = @sltsta | PCIE_SLTSTA_PDS | PCIE_SLTSTA_PDC | PCIE_SLTSTA_DLLSC
    power_on = (@sltctl & PCIE_SLTCTL_PCC) == 0_u16
    @state = if power_on then HotplugSlotState::Active else HotplugSlotState::InsertedPowerOff end
    @irq_pending = pcie_hotplug_irq_asserted?(@sltctl, @sltsta)
    Ok(Unit)
  end

  pub def press_attention_button!
    @sltsta = @sltsta | PCIE_SLTSTA_ABP
    if @state == HotplugSlotState::Active
      @state = HotplugSlotState::EjectPending
    end
    @irq_pending = pcie_hotplug_irq_asserted?(@sltctl, @sltsta)
  end

  pub def complete_hot_unplug! -> Result[String, String]
    if (@sltsta & PCIE_SLTSTA_PDS) == 0_u16
      return Err("PCIe slot #{@slot_number} is already empty")
    end
    removed = @attached_device_id.to_string
    @attached_device_id = "".to_string
    @sltsta = (@sltsta & (PCIE_SLTSTA_PDS ^ 0xFFFF_u16)) | PCIE_SLTSTA_PDC | PCIE_SLTSTA_DLLSC
    @sltctl = @sltctl | PCIE_SLTCTL_PCC
    @state = HotplugSlotState::Empty
    @ej0_invocations += 1_u64
    @irq_pending = pcie_hotplug_irq_asserted?(@sltctl, @sltsta)
    Ok(removed)
  end

  pub def acpi_sta -> UInt32
    present = (@sltsta & PCIE_SLTSTA_PDS) != 0_u16
    enabled = @state == HotplugSlotState::Active
    acpi_sta_value(present, enabled)
  end

  pub def power_indicator -> UInt8
    ((@sltctl & PCIE_SLTCTL_PIC_MASK) >> 8_u16).to_u8
  end

  pub def attention_indicator -> UInt8
    ((@sltctl & PCIE_SLTCTL_AIC_MASK) >> 6_u16).to_u8
  end

  # Generates a minimal ACPI AML descriptor block declaring `_ADR`, `_STA`, and `_EJ0`
  # for this hotplug root port slot.
  pub def build_acpi_hotplug_aml -> Array[UInt8]
    out = Array[UInt8].new
    # DeviceOp (0x5B 0x82), PkgLength placeholder, NameSeg "RP00"
    out.push!(0x5B_u8)
    out.push!(0x82_u8)
    out.push!(0x24_u8) # PkgLength (36 bytes)
    out.push!(0x52_u8) # 'R'
    out.push!(0x50_u8) # 'P'
    out.push!(0x30_u8 + ((@slot_number / 10_u16) % 10_u16).to_u8)
    out.push!(0x30_u8 + (@slot_number % 10_u16).to_u8)
    # NameOp (_ADR): dev << 16
    out.push!(0x08_u8)
    out.push!(0x5F_u8); out.push!(0x41_u8); out.push!(0x44_u8); out.push!(0x52_u8) # "_ADR"
    out.push!(0x0C_u8) # DWordPrefix
    adr = @dev_num.to_u32 << 16_u32
    out.push!((adr & 0xFF_u32).to_u8)
    out.push!(((adr >> 8_u32) & 0xFF_u32).to_u8)
    out.push!(((adr >> 16_u32) & 0xFF_u32).to_u8)
    out.push!(((adr >> 24_u32) & 0xFF_u32).to_u8)
    # MethodOp (_STA, 0 args): Return(acpi_sta)
    out.push!(0x14_u8)
    out.push!(0x09_u8)
    out.push!(0x5F_u8); out.push!(0x53_u8); out.push!(0x54_u8); out.push!(0x41_u8) # "_STA"
    out.push!(0x00_u8) # 0 args
    out.push!(0xA4_u8) # ReturnOp
    out.push!(0x0A_u8) # BytePrefix
    out.push!(acpi_sta.to_u8)
    # MethodOp (_EJ0, 1 arg): Return(0)
    out.push!(0x14_u8)
    out.push!(0x08_u8)
    out.push!(0x5F_u8); out.push!(0x45_u8); out.push!(0x4A_u8); out.push!(0x30_u8) # "_EJ0"
    out.push!(0x01_u8) # 1 arg
    out.push!(0xA4_u8) # ReturnOp
    out.push!(0x00_u8) # ZeroOp
    out
  end
end
