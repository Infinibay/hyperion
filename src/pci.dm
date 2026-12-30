# Hyperion — Pure Demantoid PCIe ECAM & Legacy PCI Bus Subsystem
#
# Zero QEMU, zero custom C files.
# Implements:
# - Formally verified PCIe ECAM BDF packing, decoding, and BAR alignment/mask math
# - PciBar & PciDeviceConfig (4096-byte PCIe config space, BAR probe sizing, MSI-X, VirtIO 1.2 caps)
# - PciBus supporting both Legacy Mechanism #1 (0xCF8/0xCFC) and PCIe ECAM MMIO (0xE000_0000..0xEFFF_FFFF)
# - Standard Root Complex (00:00.0) & LPC/ISA Bridge (00:1F.0) + Intel Q35/ICH9 chipset
# - Generic IvshmemPci shared-memory PCI device (`1AF4:1110`, BAR0 256B + 64-bit BAR2 SHM)

module HyperionPci

# ============================================================================
# PCI / PCIe & Hyperion Native Device Constants
# ============================================================================

pub const PCIE_ECAM_BASE: UInt64 = 0xE000_0000_u64
pub const PCIE_ECAM_SIZE: UInt64 = 0x1000_0000_u64
pub const PCI_CONFIG_ADDR_PORT: UInt16 = 0x0CF8_u16
pub const PCI_CONFIG_DATA_PORT: UInt16 = 0x0CFC_u16

# Hyperion Native Vendor & Device IDs
pub const HYPERION_VENDOR_ID: UInt16 = 0x4859_u16
pub const HYPERION_DEV_HOST_BRIDGE: UInt16 = 0x0001_u16
pub const HYPERION_DEV_LPC_BRIDGE: UInt16 = 0x0002_u16
pub const HYPERION_DEV_SHM: UInt16 = 0x0100_u16
pub const HYPERION_DEV_FRAMEBUFFER: UInt16 = 0x0101_u16
pub const HYPERION_DEV_ACCEL: UInt16 = 0x0200_u16
pub const HYPERION_DEV_HELIOS_GPU: UInt16 = 0x0201_u16

# Canonical Helios WDDM 2.x Unified Virtual GPU PCI Identity (RFC-0003 HYP-02/HYP-03)
pub const HELIOS_GPU_SUBSYS_VENDOR: UInt16 = 0x4859_u16
pub const HELIOS_GPU_SUBSYS_DEVICE: UInt16 = 0x0001_u16
pub const HELIOS_GPU_REV_ID: UInt8 = 0x01_u8
pub const HELIOS_GPU_CLASS_DISPLAY: UInt8 = 0x03_u8
pub const HELIOS_GPU_SUBCLASS_VGA: UInt8 = 0x00_u8
pub const HELIOS_GPU_SUBCLASS_3D: UInt8 = 0x02_u8
pub const HELIOS_GPU_PROGIF: UInt8 = 0x00_u8
pub const HELIOS_GPU_BAR0_SIZE: UInt64 = 16_777_216_u64
pub const HELIOS_GPU_BAR2_SIZE: UInt64 = 65_536_u64
pub const HELIOS_GPU_MSIX_VECTORS: UInt16 = 4_u16
pub const PCI_ROM_BAR_INDEX: UInt8 = 6_u8

# Generic PCI Accelerator / SHM Profile Kinds & Feature Flags
pub const ACCEL_KIND_SHM: UInt32 = 1_u32
pub const ACCEL_KIND_GPU: UInt32 = 2_u32
pub const ACCEL_KIND_VIRTIO_GPU: UInt32 = 3_u32

pub const GPU_FEAT_SHM_ZERO_COPY: UInt64 = 1_u64
pub const GPU_FEAT_VSYNC_FENCE: UInt64 = 2_u64
pub const GPU_FEAT_CMD_RING: UInt64 = 4_u64
pub const GPU_FEAT_DMA_BUF: UInt64 = 8_u64

pub const PCI_ACCEL_MAGIC: UInt32 = 0x48594143_u32   # "HYAC"
pub const PCI_ACCEL_VERSION: UInt32 = 0x00010000_u32

# OASIS VirtIO 1.2 Specification PCI Vendor & Modern Device ID Base (0x1040 + dev_id)
pub const VIRTIO_PCI_VENDOR_ID: UInt16 = 0x1AF4_u16
pub const VIRTIO_PCI_MODERN_BASE: UInt16 = 0x1040_u16
pub const VIRTIO_PCI_SUBSYS_VENDOR: UInt16 = 0x1AF4_u16
pub const VIRTIO_PCI_SUBSYS_DEVICE: UInt16 = 0x1100_u16
pub const VIRTIO_PCI_DEV_GPU: UInt16 = 0x1050_u16
pub const VIRTIO_PCI_DEV_VSOCK: UInt16 = 0x1053_u16

# Intel Q35 / ICH9 Chipset PCI IDs (for stock OVMF / Linux / Windows 11 compatibility)
pub const INTEL_VENDOR_ID: UInt16 = 0x8086_u16
pub const Q35_MCH_DEVICE_ID: UInt16 = 0x29C0_u16
pub const ICH9_LPC_DEVICE_ID: UInt16 = 0x2918_u16
pub const ICH9_AHCI_DEVICE_ID: UInt16 = 0x2922_u16
pub const INTEL_HDA_DEVICE_ID: UInt16 = 0x293E_u16

# Standard QEMU/Red Hat PCIe xHCI 1.0/1.2 USB 3.0 Host Controller (1B36:000D, Class 0x0C0330)
pub const XHCI_PCI_VENDOR_ID: UInt16 = 0x1B36_u16
pub const XHCI_PCI_DEVICE_ID: UInt16 = 0x000D_u16
pub const XHCI_PCI_SUBSYS_VENDOR: UInt16 = 0x1AF4_u16
pub const XHCI_PCI_SUBSYS_DEVICE: UInt16 = 0x1100_u16

# Standard Inter-VM Shared Memory (ivshmem-plain) PCI IDs
pub const IVSHMEM_VENDOR_ID: UInt16 = 0x1AF4_u16
pub const IVSHMEM_DEVICE_ID: UInt16 = 0x1110_u16
pub const IVSHMEM_SUBSYS_VENDOR: UInt16 = 0x1AF4_u16
pub const IVSHMEM_SUBSYS_DEVICE: UInt16 = 0x1100_u16
pub const IVSHMEM_BAR0_SIZE: UInt64 = 256_u64

# 32-bit & 64-bit PCI MMIO aperture bases (cleanly above 3 GiB LOW_RAM_MAX and below ECAM / above high RAM)
pub const PCI_MMIO32_APERTURE_BASE: UInt64 = 0xC000_0000_u64
pub const PCI_MMIO64_APERTURE_BASE: UInt64 = 0x40_0000_0000_u64

# Standard PCI Capability IDs
pub const PCI_CAP_ID_VNDR: UInt8 = 0x09_u8
pub const PCI_CAP_ID_PCIE: UInt8 = 0x10_u8
pub const PCI_CAP_ID_MSIX: UInt8 = 0x11_u8

# VirtIO 1.2 PCI Capability cfg_type values
pub const VIRTIO_PCI_CAP_COMMON_CFG: UInt8 = 1_u8
pub const VIRTIO_PCI_CAP_NOTIFY_CFG: UInt8 = 2_u8
pub const VIRTIO_PCI_CAP_ISR_CFG: UInt8 = 3_u8
pub const VIRTIO_PCI_CAP_DEVICE_CFG: UInt8 = 4_u8
pub const VIRTIO_PCI_CAP_PCI_CFG: UInt8 = 5_u8
pub const VIRTIO_PCI_CAP_SHARED_MEMORY_CFG: UInt8 = 8_u8

# Generic Shared-Memory PCI Status Flags
pub const IVSHMEM_STATUS_READY: UInt32 = 1_u32
pub const IVSHMEM_STATUS_MAPPED: UInt32 = 2_u32
pub const IVSHMEM_STATUS_DOORBELL_PENDING: UInt32 = 4_u32

# ============================================================================
# Formally Verified PCIe ECAM BDF Packing & BAR Alignment/Mask Kernels
# ============================================================================

pub verified total def pci_bdf(bus: UInt64, dev: UInt64, fn_num: UInt64) -> res: UInt64
  requires bus <= 255 && dev <= 31 && fn_num <= 7
  ensures  res <= 65535
  ensures  (res / 256) == bus
  ensures  ((res / 8) % 32) == dev
  ensures  (res % 8) == fn_num

  bus * 256 + dev * 8 + fn_num
end

pub verified total def ecam_offset(bus: UInt64, dev: UInt64, fn_num: UInt64, reg: UInt64) -> res: UInt64
  requires bus <= 255 && dev <= 31 && fn_num <= 7 && reg <= 4095
  ensures  res < 268435456
  ensures  (res / 1048576) == bus
  ensures  ((res / 32768) % 32) == dev
  ensures  ((res / 4096) % 8) == fn_num
  ensures  (res % 4096) == reg

  bus * 1048576 + dev * 32768 + fn_num * 4096 + reg
end

pub verified total def ecam_decode_bus(offset: UInt64) -> res: UInt64
  requires offset < 268435456
  ensures  res <= 255 && res == offset / 1048576

  offset / 1048576
end

pub verified total def ecam_decode_dev(offset: UInt64) -> res: UInt64
  requires offset < 268435456
  ensures  res <= 31 && res == (offset / 32768) % 32

  (offset / 32768) % 32
end

pub verified total def ecam_decode_fn(offset: UInt64) -> res: UInt64
  requires offset < 268435456
  ensures  res <= 7 && res == (offset / 4096) % 8

  (offset / 4096) % 8
end

pub verified total def ecam_decode_reg(offset: UInt64) -> res: UInt64
  requires offset < 268435456
  ensures  res <= 4095 && res == offset % 4096

  offset % 4096
end

pub verified total def bar_align_up(addr: UInt64, size: UInt64) -> res: UInt64
  requires size > 0 && addr <= UInt64::MAX - size
  ensures  ((addr % size) == 0 ==> res == addr)
  ensures  ((addr % size) != 0 ==> res == addr + (size - (addr % size)))
  ensures  res >= addr && res < addr + size

  rem = addr % size
  if rem == 0
    addr
  else
    addr + (size - rem)
  end
end

pub verified total def bar_align_4k(addr: UInt64) -> res: UInt64
  requires addr <= UInt64::MAX - 4096
  ensures  res >= addr && res < addr + 4096 && (res % 4096) == 0

  rem = addr % 4096
  if rem == 0
    addr
  else
    addr + (4096 - rem)
  end
end

pub verified total def bar_aligned?(addr: UInt64, size: UInt64) -> res: Bool
  requires size > 0
  ensures  res == ((addr % size) == 0)

  (addr % size) == 0
end

# Power-of-2 BAR size mask for 32-bit BAR probing: ~(size - 1) = 0xFFFFFFFF - (size - 1)
pub verified total def bar_mask32(size: UInt64) -> res: UInt64
  requires size >= 16 && size <= 0x80000000_u64 && (size % 16) == 0
  ensures  res <= 0xFFFFFFFF_u64
  ensures  res + (size - 1) == 0xFFFFFFFF_u64
  ensures  (res % 16) == 0

  0xFFFFFFFF_u64 - (size - 1)
end

# Power-of-2 BAR size mask for 64-bit BAR probing: ~(size - 1) = UInt64::MAX - (size - 1)
pub verified total def bar_mask64(size: UInt64) -> res: UInt64
  requires size >= 16 && (size % 16) == 0
  ensures  res + (size - 1) == UInt64::MAX
  ensures  (res % 16) == 0

  UInt64::MAX - (size - 1)
end

pub verified total def bar_probe_value32(size: UInt64, flags: UInt64) -> res: UInt64
  requires size >= 16 && size <= 0x80000000_u64 && (size % 16) == 0 && flags <= 15
  ensures  res <= 0xFFFFFFFF_u64
  ensures  (res % 16) == flags

  mask = bar_mask32(size)
  mask + flags
end

pub verified total def bar_probe_hi32(size: UInt64) -> res: UInt64
  requires size >= 16 && (size % 16) == 0
  ensures  res <= 0xFFFFFFFF_u64

  (UInt64::MAX - (size - 1)) / 4294967296
end

# PCI 3.0 Expansion ROM BAR (0x30) sizing probe value: bits [31:11] size mask, bit 0 enable
pub verified total def rom_bar_probe_value(size: UInt64, enabled: Bool) -> res: UInt64
  requires size >= 2048 && size <= 0x80000000_u64 && (size % 2048) == 0
  ensures  res <= 0xFFFFFFFF_u64
  ensures  (enabled ==> (res % 2) == 1)
  ensures  (!enabled ==> (res % 2) == 0)

  mask = 0xFFFFFFFF_u64 - (size - 1)
  if enabled
    mask + 1
  else
    mask
  end
end

pub verified total def pci_slot_valid?(dev: UInt64, fn_num: UInt64) -> res: Bool
  requires dev <= 255 && fn_num <= 255
  ensures  res == (dev <= 31 && fn_num <= 7)

  dev <= 31 && fn_num <= 7
end

# Formally verified MSI-X Table & PBA indexing kernels (PCIe 16-byte entry layout)
pub verified total def msix_entry_index(offset: UInt64) -> res: UInt64
  requires offset < 4096
  ensures  res < 256 && res == offset / 16

  offset / 16
end

pub verified total def msix_entry_dword(offset: UInt64) -> res: UInt64
  requires offset < 4096
  ensures  res < 4 && res == (offset % 16) / 4

  (offset % 16) / 4
end

pub verified total def msix_entry_offset(vector: UInt64) -> res: UInt64
  requires vector < 256
  ensures  res + 16 <= 4096 && (res % 16) == 0

  vector * 16
end

pub verified total def msix_pba_word(vector: UInt64) -> res: UInt64
  requires vector < 256
  ensures  res < 4 && res == vector / 64

  vector / 64
end

pub verified total def msix_pba_bit(vector: UInt64) -> res: UInt64
  requires vector < 256
  ensures  res < 64 && res == vector % 64

  vector % 64
end

pub verified total def legacy_cf8_enabled?(cf8: UInt64) -> res: Bool
  requires cf8 <= 0xFFFFFFFF_u64
  ensures  res == (cf8 >= 0x80000000_u64)

  cf8 >= 0x80000000_u64
end

pub def next_pow2_bar_size(raw_size: UInt64) -> UInt64
  return 4096_u64 if raw_size <= 4096_u64
  sz = 4096_u64
  while sz < raw_size && sz < 0x4000_0000_0000_0000_u64
    sz = sz << 1_u64
  end
  sz
end

# Power-of-2 BAR sizing with 16-byte PCI minimum (e.g. 256B ivshmem BAR0 stub).
pub def next_pow2_bar_size_min16(raw_size: UInt64) -> UInt64
  return 16_u64 if raw_size <= 16_u64
  sz = 16_u64
  while sz < raw_size && sz < 0x4000_0000_0000_0000_u64
    sz = sz << 1_u64
  end
  sz
end

# ============================================================================
# PciBar & Dynamic BAR Relocation Event (`PciBarChange`)
# ============================================================================

pub struct PciBarChange
  bus: UInt8
  dev_slot: UInt8
  fn_num: UInt8
  bar_index: UInt8
  old_base: UInt64
  new_base: UInt64
  size: UInt64
  is_64bit: Bool
  is_io: Bool
  mem_enabled: Bool
end

pub struct PciBar
  index: UInt8
  base: UInt64
  committed_base: UInt64
  size: UInt64
  is_io: Bool
  is_64bit: Bool
  prefetchable: Bool
  sizing_lo: Bool
  sizing_hi: Bool
end

impl PciBar
  pub def mmio32(index: UInt8, base: UInt64, size: UInt64, prefetchable: Bool = false) -> PciBar
    norm_size = next_pow2_bar_size(size)
    PciBar.new(
      index: index, base: base, committed_base: base, size: norm_size,
      is_io: false, is_64bit: false, prefetchable: prefetchable,
      sizing_lo: false, sizing_hi: false
    )
  end

  # 32-bit MMIO BAR allowing sub-4KiB power-of-2 sizes down to 16 bytes (e.g. 256B ivshmem BAR0).
  pub def mmio32_exact(index: UInt8, base: UInt64, size: UInt64, prefetchable: Bool = false) -> PciBar
    norm_size = next_pow2_bar_size_min16(size)
    PciBar.new(
      index: index, base: base, committed_base: base, size: norm_size,
      is_io: false, is_64bit: false, prefetchable: prefetchable,
      sizing_lo: false, sizing_hi: false
    )
  end

  pub def mmio64(index: UInt8, base: UInt64, size: UInt64, prefetchable: Bool = true) -> PciBar
    norm_size = next_pow2_bar_size(size)
    PciBar.new(
      index: index, base: base, committed_base: base, size: norm_size,
      is_io: false, is_64bit: true, prefetchable: prefetchable,
      sizing_lo: false, sizing_hi: false
    )
  end

  pub def io_bar(index: UInt8, base: UInt64, size: UInt64) -> PciBar
    norm_size = if size < 16_u64 then 16_u64 else next_pow2_bar_size_min16(size) end
    PciBar.new(
      index: index, base: base, committed_base: base, size: norm_size,
      is_io: true, is_64bit: false, prefetchable: false,
      sizing_lo: false, sizing_hi: false
    )
  end

  pub def flags_bits -> UInt32
    if @is_io
      1_u32
    else
      t = if @is_64bit then 0x04_u32 else 0x00_u32 end
      p = if @prefetchable then 0x08_u32 else 0x00_u32 end
      t | p
    end
  end

  pub def contains?(addr: UInt64) -> Bool
    addr >= @base && (addr - @base) < @size
  end

  pub def sizing? -> Bool
    @sizing_lo || @sizing_hi
  end

  pub def reset_sizing!
    @sizing_lo = false
    @sizing_hi = false
  end

  pub def read_lo32 -> UInt32
    if @sizing_lo
      mask = (0xFFFFFFFFFFFFFFFF_u64 - (@size - 1_u64)) & 0xFFFFFFFF_u64
      if @is_io
        ((mask & 0xFFFFFFFC_u64) | 1_u64).to_u32
      else
        ((mask & 0xFFFFFFF0_u64) | flags_bits.to_u64).to_u32
      end
    else
      if @is_io
        ((@base & 0xFFFFFFFC_u64) | 1_u64).to_u32
      else
        ((@base & 0xFFFFFFF0_u64) | flags_bits.to_u64).to_u32
      end
    end
  end

  pub def read_hi32 -> UInt32
    return 0_u32 unless @is_64bit
    if @sizing_hi
      mask = 0xFFFFFFFFFFFFFFFF_u64 - (@size - 1_u64)
      ((mask >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    else
      ((@base >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    end
  end

  pub def write_lo32!(val: UInt32)
    mask_check = if @is_io then 0xFFFFFFFC_u32 else 0xFFFFFFF0_u32 end
    if (val & mask_check) == mask_check
      @sizing_lo = true
    else
      @sizing_lo = false
      align_mask = 0xFFFFFFFFFFFFFFFF_u64 - (@size - 1_u64)
      lo = val.to_u64 & align_mask & 0xFFFFFFFF_u64
      hi = @base & 0xFFFFFFFF00000000_u64
      @base = hi | lo
    end
  end

  pub def write_hi32!(val: UInt32)
    return unless @is_64bit
    if val == 0xFFFFFFFF_u32
      @sizing_hi = true
    else
      @sizing_hi = false
      align_mask = 0xFFFFFFFFFFFFFFFF_u64 - (@size - 1_u64)
      hi = (val.to_u64 << 32_u64) & align_mask
      lo = @base & 0xFFFFFFFF_u64
      @base = hi | lo
    end
  end
end

# ============================================================================
# MsixEntry & MsixTable (PCIe BAR0 MMIO Table 0x0000..0x0FFF + PBA 0x1000..0x1FFF)
# ============================================================================

pub struct MsixEntry
  addr_lo: UInt32
  addr_hi: UInt32
  data: UInt32
  vector_ctrl: UInt32
end

impl MsixEntry
  pub def default_masked -> MsixEntry
    MsixEntry.new(addr_lo: 0_u32, addr_hi: 0_u32, data: 0_u32, vector_ctrl: 1_u32)
  end

  pub def masked? -> Bool
    (@vector_ctrl & 1_u32) != 0_u32
  end

  pub def configured? -> Bool
    @addr_lo != 0_u32 || @addr_hi != 0_u32
  end
end

pub struct MsixTable
  num_vectors: UInt16
  table_off: UInt64
  pba_off: UInt64
  entries: Array[MsixEntry]
  pba_words: Array[UInt64]
end

impl MsixTable
  pub def create(num_vectors: UInt16 = 4_u16, table_off: UInt64 = 0x0000_u64, pba_off: UInt64 = 0x1000_u64) -> MsixTable
    n = if num_vectors == 0_u16 then 1_u16 elsif num_vectors > 256_u16 then 256_u16 else num_vectors end
    ents = Array[MsixEntry].new
    i = 0_u16
    while i < n
      ents.push!(MsixEntry.default_masked)
      i += 1_u16
    end
    pba = Array[UInt64].new
    pba.resize!(4_u64) # up to 256 vectors (4 * 64 bits)
    MsixTable.new(
      num_vectors: n,
      table_off: table_off,
      pba_off: pba_off,
      entries: ents,
      pba_words: pba
    )
  end

  pub def vector_count -> UInt16 = @num_vectors

  pub def entry_at(vector: UInt16) -> Option[MsixEntry]
    return None if vector >= @num_vectors
    e = @entries[vector.to_u64]
    Some(MsixEntry.new(addr_lo: e.addr_lo, addr_hi: e.addr_hi, data: e.data, vector_ctrl: e.vector_ctrl))
  end

  pub def vector_masked?(vector: UInt16) -> Bool
    return true if vector >= @num_vectors
    @entries[vector.to_u64].masked?
  end

  pub def set_pending!(vector: UInt16)
    return if vector >= @num_vectors || vector.to_u64 >= 256_u64
    w = msix_pba_word(vector.to_u64)
    b = msix_pba_bit(vector.to_u64)
    @pba_words[w] = @pba_words[w] | (1_u64 << b)
  end

  pub def clear_pending!(vector: UInt16)
    return if vector >= @num_vectors || vector.to_u64 >= 256_u64
    w = msix_pba_word(vector.to_u64)
    b = msix_pba_bit(vector.to_u64)
    mask = (1_u64 << b) ^ 0xFFFFFFFFFFFFFFFF_u64
    @pba_words[w] = @pba_words[w] & mask
  end

  pub def pending?(vector: UInt16) -> Bool
    return false if vector >= @num_vectors || vector.to_u64 >= 256_u64
    w = msix_pba_word(vector.to_u64)
    b = msix_pba_bit(vector.to_u64)
    ((@pba_words[w] >> b) & 1_u64) != 0_u64
  end

  def read_table_dword(rel_off: UInt64) -> UInt32
    return 0_u32 if rel_off >= 4096_u64
    idx = msix_entry_index(rel_off)
    return 0_u32 if idx >= @entries.size
    dw = msix_entry_dword(rel_off)
    e = @entries[idx]
    if dw == 0_u64
      e.addr_lo
    elsif dw == 1_u64
      e.addr_hi
    elsif dw == 2_u64
      e.data
    else
      e.vector_ctrl
    end
  end

  def write_table_dword!(rel_off: UInt64, v: UInt32)
    return if rel_off >= 4096_u64
    idx = msix_entry_index(rel_off)
    return if idx >= @entries.size
    dw = msix_entry_dword(rel_off)
    if dw == 0_u64
      @entries[idx].addr_lo = v & 0xFFFFFFFC_u32
    elsif dw == 1_u64
      @entries[idx].addr_hi = v
    elsif dw == 2_u64
      @entries[idx].data = v
    else
      @entries[idx].vector_ctrl = v & 1_u32
    end
  end

  pub def mmio_read(offset: UInt64, len: UInt32) -> UInt64
    table_span = @num_vectors.to_u64 * 16_u64
    if offset >= @table_off && offset < @table_off + table_span
      rel = offset - @table_off
      if len == 8_u32
        lo = read_table_dword(rel).to_u64
        hi = read_table_dword(rel + 4_u64).to_u64
        return lo | (hi << 32_u64)
      else
        return read_table_dword(rel).to_u64
      end
    end
    if offset >= @pba_off && offset < @pba_off + 256_u64
      rel = offset - @pba_off
      w_idx = rel / 8_u64
      return 0_u64 if w_idx >= @pba_words.size
      word = @pba_words[w_idx]
      if len == 8_u32
        return word
      elsif (rel & 4_u64) != 0_u64
        return (word >> 32_u64) & 0xFFFFFFFF_u64
      else
        return word & 0xFFFFFFFF_u64
      end
    end
    0_u64
  end

  pub def mmio_write!(offset: UInt64, len: UInt32, val: UInt64)
    table_span = @num_vectors.to_u64 * 16_u64
    if offset >= @table_off && offset < @table_off + table_span
      rel = offset - @table_off
      if len == 8_u32
        write_table_dword!(rel, (val & 0xFFFFFFFF_u64).to_u32)
        write_table_dword!(rel + 4_u64, ((val >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
      else
        write_table_dword!(rel, (val & 0xFFFFFFFF_u64).to_u32)
      end
    end
  end
end

# ============================================================================
# PciDeviceConfig (Full 4096-byte PCIe Extended Config Space)
# ============================================================================

pub struct PciDeviceConfig
  bus: UInt8
  dev: UInt8
  fn_num: UInt8
  name: String
  config: Array[UInt8]
  bars: Array[PciBar]
  next_cap_ptr: UInt8
  last_cap_next_off: UInt8
  msix_cap_off: UInt8
  has_rom: Bool
  rom_base: UInt64
  rom_committed_base: UInt64
  rom_size: UInt64
  rom_enabled: Bool
  rom_committed_enabled: Bool
  rom_sizing: Bool
end

impl PciDeviceConfig
  pub def create(
    bus: UInt8,
    dev: UInt8,
    fn_num: UInt8,
    name: StrView,
    vendor_id: UInt16,
    device_id: UInt16,
    class_code: UInt8,
    subclass: UInt8,
    prog_if: UInt8 = 0_u8,
    rev_id: UInt8 = 1_u8,
    header_type: UInt8 = 0_u8
  ) -> PciDeviceConfig
    cfg = Array[UInt8].new
    cfg.resize!(4096_u64)

    # Vendor ID (0x00) & Device ID (0x02)
    cfg[0] = (vendor_id & 0xFF_u16).to_u8
    cfg[1] = ((vendor_id >> 8_u16) & 0xFF_u16).to_u8
    cfg[2] = (device_id & 0xFF_u16).to_u8
    cfg[3] = ((device_id >> 8_u16) & 0xFF_u16).to_u8

    # Command (0x04): IO + Memory + Bus Master enabled by default
    cfg[4] = 0x07_u8
    cfg[5] = 0x00_u8
    # Status (0x06)
    cfg[6] = 0x00_u8
    cfg[7] = 0x00_u8

    # Revision, Prog IF, Subclass, Class Code (0x08..0x0B)
    cfg[8] = rev_id
    cfg[9] = prog_if
    cfg[10] = subclass
    cfg[11] = class_code

    # Header Type (0x0E)
    cfg[14] = header_type

    # Subsystem Vendor/ID default to Vendor/Device ID
    cfg[0x2C] = cfg[0]
    cfg[0x2D] = cfg[1]
    cfg[0x2E] = cfg[2]
    cfg[0x2F] = cfg[3]

    PciDeviceConfig.new(
      bus: bus, dev: dev, fn_num: fn_num,
      name: name.to_string,
      config: cfg,
      bars: Array[PciBar].new,
      next_cap_ptr: 0x40_u8,
      last_cap_next_off: 0x34_u8,
      msix_cap_off: 0_u8,
      has_rom: false,
      rom_base: 0_u64,
      rom_committed_base: 0_u64,
      rom_size: 0_u64,
      rom_enabled: false,
      rom_committed_enabled: false,
      rom_sizing: false
    )
  end

  pub def bdf -> UInt16
    pci_bdf(@bus.to_u64, @dev.to_u64, @fn_num.to_u64).to_u16
  end

  pub def set_subsystem!(subsys_vendor: UInt16, subsys_id: UInt16)
    @config[0x2C] = (subsys_vendor & 0xFF_u16).to_u8
    @config[0x2D] = ((subsys_vendor >> 8_u16) & 0xFF_u16).to_u8
    @config[0x2E] = (subsys_id & 0xFF_u16).to_u8
    @config[0x2F] = ((subsys_id >> 8_u16) & 0xFF_u16).to_u8
  end

  pub def set_irq!(line: UInt8, pin: UInt8)
    @config[0x3C] = line
    @config[0x3D] = pin
  end

  pub def add_bar!(bar: PciBar)
    @bars.push!(bar)
    sync_bar_to_config!(bar)
  end

  pub def set_expansion_rom!(rom_base: UInt64, rom_size: UInt64, enabled: Bool = false)
    return if rom_size == 0_u64
    norm_size = next_pow2_bar_size(rom_size)
    align_mask = 0xFFFFFFFFFFFFFFFF_u64 - (norm_size - 1_u64)
    aligned_base = rom_base & align_mask & 0xFFFFF800_u64
    @has_rom = true
    @rom_base = aligned_base
    @rom_committed_base = aligned_base
    @rom_size = norm_size
    @rom_enabled = enabled
    @rom_committed_enabled = enabled && mem_enabled?
    @rom_sizing = false
    sync_rom_to_config!
  end

  def sync_rom_to_config!
    dw = read_rom_bar_dword
    @config[0x30] = (dw & 0xFF_u32).to_u8
    @config[0x31] = ((dw >> 8_u32) & 0xFF_u32).to_u8
    @config[0x32] = ((dw >> 16_u32) & 0xFF_u32).to_u8
    @config[0x33] = ((dw >> 24_u32) & 0xFF_u32).to_u8
  end

  def read_rom_bar_dword -> UInt32
    return 0_u32 unless @has_rom
    en_bit = if @rom_enabled then 1_u64 else 0_u64 end
    if @rom_sizing
      mask = (0xFFFFFFFF_u64 - (@rom_size - 1_u64)) & 0xFFFFF800_u64
      (mask | en_bit).to_u32
    else
      ((@rom_base & 0xFFFFF800_u64) | en_bit).to_u32
    end
  end

  def write_rom_bar_dword!(val: UInt32)
    return unless @has_rom
    @rom_enabled = (val & 1_u32) != 0_u32
    if (val & 0xFFFFF800_u32) == 0xFFFFF800_u32
      @rom_sizing = true
    else
      @rom_sizing = false
      align_mask = 0xFFFFFFFFFFFFFFFF_u64 - (@rom_size - 1_u64)
      @rom_base = val.to_u64 & align_mask & 0xFFFFF800_u64
    end
    sync_rom_to_config!
  end

  pub def has_rom_bar? -> Bool = @has_rom
  pub def rom_bar_base -> UInt64 = @rom_base
  pub def rom_bar_size -> UInt64 = @rom_size
  pub def rom_bar_enabled? -> Bool = @has_rom && @rom_enabled

  # Walks the PCI capability linked list starting at config[0x34] and returns true iff `cap_id` is present.
  pub def has_cap?(cap_id: UInt8) -> Bool
    return false if (@config[0x06] & 0x10_u8) == 0_u8
    mut ptr = @config[0x34] & 0xFC_u8
    mut steps = 0_u32
    while ptr >= 0x40_u8 && steps < 48_u32
      return true if @config[ptr.to_u64] == cap_id
      nxt = @config[ptr.to_u64 + 1_u64] & 0xFC_u8
      break if nxt == 0_u8 || nxt == ptr
      ptr = nxt
      steps += 1_u32
    end
    false
  end

  def sync_bar_to_config!(bar: PciBar)
    return if bar.index > 5_u8
    off = 0x10_u64 + bar.index.to_u64 * 4_u64
    lo = bar.read_lo32
    @config[off] = (lo & 0xFF_u32).to_u8
    @config[off + 1_u64] = ((lo >> 8_u32) & 0xFF_u32).to_u8
    @config[off + 2_u64] = ((lo >> 16_u32) & 0xFF_u32).to_u8
    @config[off + 3_u64] = ((lo >> 24_u32) & 0xFF_u32).to_u8
    if bar.is_64bit && bar.index < 5_u8
      hi = bar.read_hi32
      hi_off = off + 4_u64
      @config[hi_off] = (hi & 0xFF_u32).to_u8
      @config[hi_off + 1_u64] = ((hi >> 8_u32) & 0xFF_u32).to_u8
      @config[hi_off + 2_u64] = ((hi >> 16_u32) & 0xFF_u32).to_u8
      @config[hi_off + 3_u64] = ((hi >> 24_u32) & 0xFF_u32).to_u8
    end
  end

  pub def bar_base(index: UInt8) -> UInt64
    i = 0_u64
    while i < @bars.size
      if @bars[i].index == index
        return @bars[i].base
      end
      i += 1_u64
    end
    0_u64
  end

  pub def bar_size(index: UInt8) -> UInt64
    i = 0_u64
    while i < @bars.size
      if @bars[i].index == index
        return @bars[i].size
      end
      i += 1_u64
    end
    0_u64
  end

  pub def bar_count -> UInt64 = @bars.size

  pub def bar_at(index: UInt8) -> Option[PciBar]
    i = 0_u64
    while i < @bars.size
      if @bars[i].index == index
        b = @bars[i]
        return Some(PciBar.new(
          index: b.index, base: b.base, committed_base: b.committed_base, size: b.size,
          is_io: b.is_io, is_64bit: b.is_64bit, prefetchable: b.prefetchable,
          sizing_lo: b.sizing_lo, sizing_hi: b.sizing_hi
        ))
      end
      i += 1_u64
    end
    None
  end

  pub def command_reg -> UInt16
    read_u16(0x04_u16)
  end

  pub def mem_enabled? -> Bool
    (command_reg & 0x0002_u16) != 0_u16
  end

  pub def io_enabled? -> Bool
    (command_reg & 0x0001_u16) != 0_u16
  end

  def alloc_cap_slot!(cap_id: UInt8, cap_len: UInt8) -> UInt8
    off = @next_cap_ptr
    aligned = ((cap_len.to_u64 + 3_u64) / 4_u64) * 4_u64
    return 0_u8 if off.to_u64 + aligned > 0xFF_u64
    # Mark Capabilities List bit in Status register (0x06 bit 4)
    @config[0x06] = @config[0x06] | 0x10_u8
    # Link previous pointer to this capability
    @config[@last_cap_next_off.to_u64] = off
    @config[off.to_u64] = cap_id
    @config[off.to_u64 + 1_u64] = 0_u8
    @last_cap_next_off = (off.to_u64 + 1_u64).to_u8
    @next_cap_ptr = (off.to_u64 + aligned).to_u8
    off
  end

  pub def add_pcie_cap!(dev_type: UInt8 = 0_u8) -> UInt8
    off = alloc_cap_slot!(PCI_CAP_ID_PCIE, 0x3C_u8)
    return 0_u8 if off == 0_u8
    o = off.to_u64
    # PCIe Capabilities Register (version 2, device/port type in bits 7:4)
    pcie_caps: UInt16 = 0x0002_u16 | ((dev_type.to_u16 & 0x0F_u16) << 4_u16)
    @config[o + 2_u64] = (pcie_caps & 0xFF_u16).to_u8
    @config[o + 3_u64] = ((pcie_caps >> 8_u16) & 0xFF_u16).to_u8
    off
  end

  pub def add_msix_cap!(
    table_size: UInt16,
    table_bar: UInt8,
    table_off: UInt32,
    pba_bar: UInt8,
    pba_off: UInt32
  ) -> UInt8
    off = alloc_cap_slot!(PCI_CAP_ID_MSIX, 12_u8)
    return 0_u8 if off == 0_u8
    @msix_cap_off = off
    o = off.to_u64
    n_minus_1 = if table_size > 0_u16 then table_size - 1_u16 else 0_u16 end
    msg_ctrl: UInt16 = n_minus_1 & 0x07FF_u16
    @config[o + 2_u64] = (msg_ctrl & 0xFF_u16).to_u8
    @config[o + 3_u64] = ((msg_ctrl >> 8_u16) & 0xFF_u16).to_u8
    tbl = (table_off & 0xFFFFFFF8_u32) | (table_bar.to_u32 & 7_u32)
    @config[o + 4_u64] = (tbl & 0xFF_u32).to_u8
    @config[o + 5_u64] = ((tbl >> 8_u32) & 0xFF_u32).to_u8
    @config[o + 6_u64] = ((tbl >> 16_u32) & 0xFF_u32).to_u8
    @config[o + 7_u64] = ((tbl >> 24_u32) & 0xFF_u32).to_u8
    pba = (pba_off & 0xFFFFFFF8_u32) | (pba_bar.to_u32 & 7_u32)
    @config[o + 8_u64] = (pba & 0xFF_u32).to_u8
    @config[o + 9_u64] = ((pba >> 8_u32) & 0xFF_u32).to_u8
    @config[o + 10_u64] = ((pba >> 16_u32) & 0xFF_u32).to_u8
    @config[o + 11_u64] = ((pba >> 24_u32) & 0xFF_u32).to_u8
    off
  end

  pub def msix_cap_offset -> UInt8 = @msix_cap_off

  pub def msix_msg_ctrl -> UInt16
    return 0_u16 if @msix_cap_off == 0_u8
    read_u16(@msix_cap_off.to_u16 + 2_u16)
  end

  pub def msix_enabled? -> Bool
    @msix_cap_off != 0_u8 && ((msix_msg_ctrl & 0x8000_u16) != 0_u16)
  end

  pub def msix_function_masked? -> Bool
    @msix_cap_off != 0_u8 && ((msix_msg_ctrl & 0x4000_u16) != 0_u16)
  end

  pub def msix_can_deliver? -> Bool
    msix_enabled? && !msix_function_masked?
  end

  # VirtIO 1.2 Modern PCI Capability (struct virtio_pci_cap / virtio_pci_notify_cap)
  pub def add_virtio_cap!(
    cfg_type: UInt8,
    bar: UInt8,
    offset: UInt32,
    length: UInt32,
    notify_mult: UInt32 = 0_u32
  ) -> UInt8
    cap_len = if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG then 20_u8 else 16_u8 end
    off = alloc_cap_slot!(PCI_CAP_ID_VNDR, cap_len)
    return 0_u8 if off == 0_u8
    o = off.to_u64
    @config[o + 2_u64] = cap_len
    @config[o + 3_u64] = cfg_type
    @config[o + 4_u64] = bar
    @config[o + 5_u64] = 0_u8
    @config[o + 6_u64] = 0_u8
    @config[o + 7_u64] = 0_u8
    @config[o + 8_u64] = (offset & 0xFF_u32).to_u8
    @config[o + 9_u64] = ((offset >> 8_u32) & 0xFF_u32).to_u8
    @config[o + 10_u64] = ((offset >> 16_u32) & 0xFF_u32).to_u8
    @config[o + 11_u64] = ((offset >> 24_u32) & 0xFF_u32).to_u8
    @config[o + 12_u64] = (length & 0xFF_u32).to_u8
    @config[o + 13_u64] = ((length >> 8_u32) & 0xFF_u32).to_u8
    @config[o + 14_u64] = ((length >> 16_u32) & 0xFF_u32).to_u8
    @config[o + 15_u64] = ((length >> 24_u32) & 0xFF_u32).to_u8
    if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG
      @config[o + 16_u64] = (notify_mult & 0xFF_u32).to_u8
      @config[o + 17_u64] = ((notify_mult >> 8_u32) & 0xFF_u32).to_u8
      @config[o + 18_u64] = ((notify_mult >> 16_u32) & 0xFF_u32).to_u8
      @config[o + 19_u64] = ((notify_mult >> 24_u32) & 0xFF_u32).to_u8
    end
    off
  end

  # Standard Root Complex (00:00.0)
  pub def root_complex -> PciDeviceConfig
    d = PciDeviceConfig.create(
      0_u8, 0_u8, 0_u8, "hyperion-root-complex",
      HYPERION_VENDOR_ID, HYPERION_DEV_HOST_BRIDGE,
      0x06_u8, 0x00_u8, 0x00_u8, 1_u8, 0x00_u8
    )
    _ = d.add_pcie_cap!(0x04_u8)
    d
  end

  # Standard LPC / ISA Bridge (00:1F.0)
  pub def lpc_bridge -> PciDeviceConfig
    PciDeviceConfig.create(
      0_u8, 0x1F_u8, 0_u8, "hyperion-lpc-bridge",
      HYPERION_VENDOR_ID, HYPERION_DEV_LPC_BRIDGE,
      0x06_u8, 0x01_u8, 0x00_u8, 1_u8, 0x00_u8
    )
  end

  # Intel Q35 MCH Host Bridge (00:00.0, 8086:29C0) with PCIEXBAR at 0x60 = 0xE000_0001 (256 MiB ECAM).
  pub def q35_host_bridge -> PciDeviceConfig
    d = PciDeviceConfig.create(
      0_u8, 0_u8, 0_u8, "q35-host-bridge",
      INTEL_VENDOR_ID, Q35_MCH_DEVICE_ID,
      0x06_u8, 0x00_u8, 0x00_u8, 0_u8, 0x00_u8
    )
    d.set_subsystem!(VIRTIO_PCI_SUBSYS_VENDOR, VIRTIO_PCI_SUBSYS_DEVICE)
    # PCIEXBAR (0x60..0x67): 0xE000_0001 (256 MiB ECAM at 0xE000_0000, bit 0 enabled)
    d.config[0x60] = 0x01_u8
    d.config[0x61] = 0x00_u8
    d.config[0x62] = 0x00_u8
    d.config[0x63] = 0xE0_u8
    d.config[0x64] = 0x00_u8
    d.config[0x65] = 0x00_u8
    d.config[0x66] = 0x00_u8
    d.config[0x67] = 0x00_u8
    # Standard Q35 SMRAM (0x9D) default = 0x02
    d.config[0x9D] = 0x02_u8
    d
  end

  # Intel ICH9 LPC Bridge (00:1F.0, 8086:2918, Class 0x060100) with PMBASE=0x0601 and ACPI_CNTL=0x80.
  pub def ich9_lpc_bridge -> PciDeviceConfig
    d = PciDeviceConfig.create(
      0_u8, 0x1F_u8, 0_u8, "ich9-lpc-bridge",
      INTEL_VENDOR_ID, ICH9_LPC_DEVICE_ID,
      0x06_u8, 0x01_u8, 0x00_u8, 2_u8, 0x80_u8
    )
    d.set_subsystem!(VIRTIO_PCI_SUBSYS_VENDOR, VIRTIO_PCI_SUBSYS_DEVICE)
    # PMBASE (0x40..0x43) = 0x0601 (ACPI PM I/O base 0x600, bit 0 = I/O space indicator)
    d.config[0x40] = 0x01_u8
    d.config[0x41] = 0x06_u8
    d.config[0x42] = 0x00_u8
    d.config[0x43] = 0x00_u8
    # ACPI_CNTL (0x44) = 0x80 (bit 7 = ACPI I/O space decode enabled)
    d.config[0x44] = 0x80_u8
    # ICH9 PIRQ routing defaults (disabled in APIC mode = 0x80)
    d.config[0x60] = 0x80_u8
    d.config[0x61] = 0x80_u8
    d.config[0x62] = 0x80_u8
    d.config[0x63] = 0x80_u8
    d.config[0x68] = 0x80_u8
    d.config[0x69] = 0x80_u8
    d.config[0x6A] = 0x80_u8
    d.config[0x6B] = 0x80_u8
    d
  end

  # Intel ICH9 AHCI 1.0 SATA HBA (8086:2922, Class 0x010601, BAR5 = 4 KiB ABAR).
  pub def ahci_hba(
    slot: UInt8,
    bar5_base: UInt64,
    irq: UInt8,
    bus: UInt8 = 0_u8,
    fn_num: UInt8 = 0_u8
  ) -> PciDeviceConfig
    d = PciDeviceConfig.create(
      bus, slot, fn_num, "ich9-ahci",
      INTEL_VENDOR_ID, ICH9_AHCI_DEVICE_ID,
      0x01_u8, 0x06_u8, 0x01_u8, 2_u8, 0x00_u8
    )
    d.set_subsystem!(VIRTIO_PCI_SUBSYS_VENDOR, VIRTIO_PCI_SUBSYS_DEVICE)
    d.set_irq!(irq, 1_u8)
    d.add_bar!(PciBar.mmio32(5_u8, bar5_base, 4096_u64, false))
    # ICH9 SATA MAP (0x90) = 0x40 (AHCI mode), PCS (0x92) = 0x0F (4 ports enabled)
    d.config[0x90] = 0x40_u8
    d.config[0x92] = 0x0F_u8
    d
  end

  # Intel ICH9 HD Audio Controller (8086:293E, Class 0x040300, BAR0 = 16 KiB 32-bit MMIO, SubSys 4859:0403).
  pub def ich9_hda(
    slot: UInt8,
    bar0_base: UInt64,
    irq: UInt8,
    bus: UInt8 = 0_u8,
    fn_num: UInt8 = 0_u8
  ) -> PciDeviceConfig
    d = PciDeviceConfig.create(
      bus, slot, fn_num, "ich9-hda",
      INTEL_VENDOR_ID, INTEL_HDA_DEVICE_ID,
      0x04_u8, 0x03_u8, 0x00_u8, 3_u8, 0x00_u8
    )
    d.set_subsystem!(HYPERION_VENDOR_ID, 0x0403_u16)
    d.set_irq!(irq, 1_u8)
    d.add_bar!(PciBar.mmio32(0_u8, bar0_base, 16384_u64, false))
    d
  end

  # Standard xHCI 1.0/1.2 USB 3.0 Host Controller (1B36:000D, Class 0x0C0330, BAR0 = 16 KiB 64-bit MMIO + MSI-X).
  # Supported natively out of the box by Windows 11 `USBXHCI.SYS` and Linux `xhci_hcd`.
  pub def xhci(
    slot: UInt8,
    bar0_base: UInt64,
    irq: UInt8,
    bus: UInt8 = 0_u8,
    fn_num: UInt8 = 0_u8,
    msix_vectors: UInt16 = 4_u16
  ) -> PciDeviceConfig
    d = PciDeviceConfig.create(
      bus, slot, fn_num, "qemu-xhci",
      XHCI_PCI_VENDOR_ID, XHCI_PCI_DEVICE_ID,
      0x0C_u8, 0x03_u8, 0x30_u8, 1_u8, 0x00_u8
    )
    d.set_subsystem!(XHCI_PCI_SUBSYS_VENDOR, XHCI_PCI_SUBSYS_DEVICE)
    d.set_irq!(irq, 1_u8)
    # Serial Bus Release Number (SBRN=0x30 USB 3.0) + Frame Length Adjustment (FLADJ=0x20)
    d.config[0x60] = 0x30_u8
    d.config[0x61] = 0x20_u8
    # BAR0: 16 KiB 64-bit non-prefetchable MMIO (Caps 0x00, Op 0x40, ExtCaps 0x400, Ports 0x440, RT 0x1000, DB 0x2000, MSI-X 0x3000)
    d.add_bar!(PciBar.mmio64(0_u8, bar0_base, 16384_u64, false))
    if msix_vectors > 0_u16
      _ = d.add_msix_cap!(msix_vectors, 0_u8, 0x3000_u32, 0_u8, 0x3800_u32)
    end
    d
  end

  # VirtIO-VGA Display Controller (1AF4:1050, SubSys 1AF4:1100, Class 0x030000):
  # - BAR0: 16 MiB 32-bit prefetchable linear VRAM (Bochs-VBE / UEFI GOP / BasicDisplay.sys)
  # - BAR2: 16 KiB page-isolated MMIO: Bochs-VBE (0x0000..0x0FFF), MSI-X Table (0x1000), PBA (0x2000)
  # - BAR4: 16 KiB 64-bit prefetchable VirtIO 1.0 Modern capabilities
  pub def virtio_vga(
    slot: UInt8,
    bar0_vram_base: UInt64,
    bar0_vram_size: UInt64,
    bar2_mmio_base: UInt64,
    bar4_virtio_base: UInt64,
    irq: UInt8,
    bus: UInt8 = 0_u8,
    fn_num: UInt8 = 0_u8,
    msix_vectors: UInt16 = 4_u16
  ) -> PciDeviceConfig
    d = PciDeviceConfig.create(
      bus, slot, fn_num, "virtio-vga",
      VIRTIO_PCI_VENDOR_ID, VIRTIO_PCI_DEV_GPU,
      0x03_u8, 0x00_u8, 0x00_u8, 1_u8, 0x00_u8
    )
    d.set_subsystem!(VIRTIO_PCI_SUBSYS_VENDOR, VIRTIO_PCI_SUBSYS_DEVICE)
    d.set_irq!(irq, 1_u8)
    vram_sz = if bar0_vram_size == 0_u64 then 16777216_u64 else bar0_vram_size end
    d.add_bar!(PciBar.mmio32(0_u8, bar0_vram_base, vram_sz, true))
    d.add_bar!(PciBar.mmio32(2_u8, bar2_mmio_base, 16384_u64, false))
    d.add_bar!(PciBar.mmio64(4_u8, bar4_virtio_base, 16384_u64, true))
    _ = d.add_msix_cap!(msix_vectors, 2_u8, 0x1000_u32, 2_u8, 0x2000_u32)
    _ = d.add_virtio_cap!(VIRTIO_PCI_CAP_COMMON_CFG, 4_u8, 0x0000_u32, 0x1000_u32, 0_u32)
    _ = d.add_virtio_cap!(VIRTIO_PCI_CAP_NOTIFY_CFG, 4_u8, 0x1000_u32, 0x1000_u32, 4_u32)
    _ = d.add_virtio_cap!(VIRTIO_PCI_CAP_ISR_CFG, 4_u8, 0x2000_u32, 0x1000_u32, 0_u32)
    _ = d.add_virtio_cap!(VIRTIO_PCI_CAP_DEVICE_CFG, 4_u8, 0x3000_u32, 0x1000_u32, 0_u32)
    d
  end

  # Helios Unified Virtual GPU PCI Device (RFC-0003 HYP-01..HYP-04):
  # - VEN_4859 / DEV_0201 / SUBSYS_00014859 / REV_01 / Class 0x03/0x00/0x00 (or 0x03/0x02/0x00 bring-up)
  # - BAR0: 16 MiB 32-bit prefetchable linear Bochs/GOP/BSOD framebuffer
  # - BAR2: 64 KiB 32-bit non-prefetchable MMIO (0x0000 Bochs/EDID, 0x1000 MSI-X Table, 0x2000 PBA, 0x3000 KMD Regs)
  # - BAR4+BAR5: 64-bit prefetchable SHM aperture (256 MiB..4 GiB inside ACPI _CRS 0x40_0000_0000+)
  # - Expansion ROM BAR (0x30): HeliosGop.rom UEFI PE32+ GOP driver
  # - MSI-X (0x11, 4 vectors) ONLY — strictly ZERO orphan PCIe Endpoint cap (0x10) on Root Bus 0!
  pub def helios_gpu(
    slot: UInt8,
    bar0_fb_base: UInt64,
    bar0_fb_size: UInt64,
    bar2_mmio_base: UInt64,
    bar4_shm_base: UInt64,
    bar4_shm_size: UInt64,
    irq: UInt8,
    bus: UInt8 = 0_u8,
    fn_num: UInt8 = 0_u8,
    subclass: UInt8 = HELIOS_GPU_SUBCLASS_VGA,
    rom_base: UInt64 = 0_u64,
    rom_size: UInt64 = 0_u64
  ) -> PciDeviceConfig
    d = PciDeviceConfig.create(
      bus, slot, fn_num, "helios-gpu",
      HYPERION_VENDOR_ID, HYPERION_DEV_HELIOS_GPU,
      HELIOS_GPU_CLASS_DISPLAY, subclass, HELIOS_GPU_PROGIF, HELIOS_GPU_REV_ID, 0x00_u8
    )
    d.set_subsystem!(HELIOS_GPU_SUBSYS_VENDOR, HELIOS_GPU_SUBSYS_DEVICE)
    d.set_irq!(irq, 1_u8)
    fb_sz = if bar0_fb_size == 0_u64 then HELIOS_GPU_BAR0_SIZE else bar0_fb_size end
    d.add_bar!(PciBar.mmio32(0_u8, bar0_fb_base, fb_sz, true))
    d.add_bar!(PciBar.mmio32(2_u8, bar2_mmio_base, HELIOS_GPU_BAR2_SIZE, false))
    if bar4_shm_size > 0_u64
      d.add_bar!(PciBar.mmio64(4_u8, bar4_shm_base, bar4_shm_size, true))
    end
    if rom_size > 0_u64
      d.set_expansion_rom!(rom_base, rom_size, false)
    end
    # MSI-X capability ONLY (4 vectors, Table at BAR2+0x1000, PBA at BAR2+0x2000).
    # NEVER attach PCIe cap 0x10 on Root Bus 0 (avoids Windows STATUS_DEVICE_ENUMERATION_ERROR 0xC0000366).
    _ = d.add_msix_cap!(HELIOS_GPU_MSIX_VECTORS, 2_u8, 0x1000_u32, 2_u8, 0x2000_u32)
    d
  end

  # VirtIO 1.0 Modern Vsock PCI Device (1AF4:1053, SubSys 1AF4:1100, Linux vmw_vsock + Win viosock.sys).
  pub def virtio_vsock(
    slot: UInt8,
    bar0_msix_base: UInt64,
    bar4_mmio_base: UInt64,
    irq: UInt8,
    bus: UInt8 = 0_u8,
    fn_num: UInt8 = 0_u8,
    msix_vectors: UInt16 = 4_u16
  ) -> PciDeviceConfig
    d = virtio_modern(
      bus, slot, fn_num, "virtio-vsock",
      19_u16, 0x02_u8, 0x80_u8,
      bar0_msix_base, bar4_mmio_base, 16384_u64,
      irq, 1_u8, msix_vectors
    )
    d.set_subsystem!(VIRTIO_PCI_SUBSYS_VENDOR, VIRTIO_PCI_SUBSYS_DEVICE)
    d
  end

  # VirtIO 1.2 Modern PCI Device Builder (OASIS spec, non-transitional modern-only)
  pub def virtio_modern(
    bus: UInt8,
    dev: UInt8,
    fn_num: UInt8,
    name: StrView,
    virtio_dev_id: UInt16,
    class_code: UInt8,
    subclass: UInt8,
    bar0_msix_base: UInt64,
    bar4_mmio_base: UInt64,
    bar4_mmio_size: UInt64,
    irq_line: UInt8,
    irq_pin: UInt8 = 1_u8,
    msix_vectors: UInt16 = 4_u16
  ) -> PciDeviceConfig
    pci_dev_id = VIRTIO_PCI_MODERN_BASE + virtio_dev_id
    d = PciDeviceConfig.create(
      bus, dev, fn_num, name,
      VIRTIO_PCI_VENDOR_ID, pci_dev_id,
      class_code, subclass, 0_u8, 1_u8, 0_u8
    )
    # VirtIO 1.0/1.2 Spec Section 4.1.2.1: non-transitional modern devices (0x1040..0x107F, Rev >= 1)
    # MUST expose PCI Subsystem Device ID >= 0x40 (standard 0x1100) for OVMF Virtio10Dxe & guest drivers.
    d.set_subsystem!(VIRTIO_PCI_SUBSYS_VENDOR, VIRTIO_PCI_SUBSYS_DEVICE)
    d.set_irq!(irq_line, irq_pin)

    # BAR0: MSI-X Table + PBA (8 KiB, 32-bit MMIO)
    d.add_bar!(PciBar.mmio32(0_u8, bar0_msix_base, 8192_u64, false))
    # BAR4: 64-bit prefetchable VirtIO 1.2 Modern MMIO region (Common/Notify/ISR/Device)
    mmio_sz = if bar4_mmio_size < 16384_u64 then 16384_u64 else bar4_mmio_size end
    d.add_bar!(PciBar.mmio64(4_u8, bar4_mmio_base, mmio_sz, true))

    _ = d.add_msix_cap!(msix_vectors, 0_u8, 0x0000_u32, 0_u8, 0x1000_u32)
    _ = d.add_virtio_cap!(VIRTIO_PCI_CAP_COMMON_CFG, 4_u8, 0x0000_u32, 0x1000_u32, 0_u32)
    _ = d.add_virtio_cap!(VIRTIO_PCI_CAP_NOTIFY_CFG, 4_u8, 0x1000_u32, 0x1000_u32, 4_u32)
    _ = d.add_virtio_cap!(VIRTIO_PCI_CAP_ISR_CFG, 4_u8, 0x2000_u32, 0x1000_u32, 0_u32)
    _ = d.add_virtio_cap!(VIRTIO_PCI_CAP_DEVICE_CFG, 4_u8, 0x3000_u32, 0x1000_u32, 0_u32)
    d
  end

  # Helios Unified Virtual GPU PCI Device (RFC-0003 HYP-01..HYP-04):
  # - VEN_4859 / DEV_0201 / SUBSYS_00014859 / REV_01 / Class 0x03/0x00/0x00 (or 0x03/0x02/0x00 bring-up)
  # - BAR0: 16 MiB 32-bit prefetchable linear Bochs/GOP/BSOD framebuffer
  # - BAR2: 64 KiB 32-bit non-prefetchable MMIO (0x0000 Bochs/EDID, 0x1000 MSI-X Table, 0x2000 PBA, 0x3000 KMD Regs)
  # - BAR4+BAR5: 64-bit prefetchable SHM aperture (256 MiB..4 GiB inside ACPI _CRS 0x40_0000_0000+)
  # - Expansion ROM BAR (0x30): HeliosGop.rom UEFI PE32+ GOP driver
  # - MSI-X (0x11, 4 vectors) ONLY — strictly ZERO orphan PCIe Endpoint cap (0x10) on Root Bus 0!
  pub def helios_gpu(
    slot: UInt8,
    bar0_fb_base: UInt64,
    bar0_fb_size: UInt64,
    bar2_mmio_base: UInt64,
    bar4_shm_base: UInt64,
    bar4_shm_size: UInt64,
    irq: UInt8,
    bus: UInt8 = 0_u8,
    fn_num: UInt8 = 0_u8,
    subclass: UInt8 = HELIOS_GPU_SUBCLASS_VGA,
    rom_base: UInt64 = 0_u64,
    rom_size: UInt64 = 0_u64
  ) -> PciDeviceConfig
    d = PciDeviceConfig.create(
      bus, slot, fn_num, "helios-gpu",
      HYPERION_VENDOR_ID, HYPERION_DEV_HELIOS_GPU,
      HELIOS_GPU_CLASS_DISPLAY, subclass, HELIOS_GPU_PROGIF, HELIOS_GPU_REV_ID, 0x00_u8
    )
    d.set_subsystem!(HELIOS_GPU_SUBSYS_VENDOR, HELIOS_GPU_SUBSYS_DEVICE)
    d.set_irq!(irq, 1_u8)
    fb_sz = if bar0_fb_size == 0_u64 then HELIOS_GPU_BAR0_SIZE else bar0_fb_size end
    d.add_bar!(PciBar.mmio32(0_u8, bar0_fb_base, fb_sz, true))
    d.add_bar!(PciBar.mmio32(2_u8, bar2_mmio_base, HELIOS_GPU_BAR2_SIZE, false))
    if bar4_shm_size > 0_u64
      d.add_bar!(PciBar.mmio64(4_u8, bar4_shm_base, bar4_shm_size, true))
    end
    if rom_size > 0_u64
      d.set_expansion_rom!(rom_base, rom_size, false)
    end
    # MSI-X capability ONLY (4 vectors, Table at BAR2+0x1000, PBA at BAR2+0x2000).
    # NEVER attach PCIe cap 0x10 on Root Bus 0 (avoids Windows STATUS_DEVICE_ENUMERATION_ERROR 0xC0000366).
    _ = d.add_msix_cap!(HELIOS_GPU_MSIX_VECTORS, 2_u8, 0x1000_u32, 2_u8, 0x2000_u32)
    d
  end

  def read_bar_dword(bar_idx: UInt8) -> UInt32
    i = 0_u64
    while i < @bars.size
      b = @bars[i]
      if b.index == bar_idx
        return b.read_lo32
      elsif b.is_64bit && (b.index + 1_u8) == bar_idx
        return b.read_hi32
      end
      i += 1_u64
    end
    0_u32
  end

  pub def read_u8(reg: UInt16) -> UInt8
    return 0xFF_u8 if reg >= 4096_u16
    if reg >= 0x10_u16 && reg < 0x28_u16
      bar_idx = ((reg - 0x10_u16) / 4_u16).to_u8
      dw = read_bar_dword(bar_idx)
      shift = ((reg & 3_u16) * 8_u16).to_u32
      return ((dw >> shift) & 0xFF_u32).to_u8
    end
    if reg >= 0x30_u16 && reg < 0x34_u16
      dw = read_rom_bar_dword
      shift = ((reg & 3_u16) * 8_u16).to_u32
      return ((dw >> shift) & 0xFF_u32).to_u8
    end
    @config[reg.to_u64]
  end

  pub def read_u16(reg: UInt16) -> UInt16
    b0 = read_u8(reg).to_u16
    b1 = read_u8(reg + 1_u16).to_u16
    b0 | (b1 << 8_u16)
  end

  pub def read_u32(reg: UInt16) -> UInt32
    b0 = read_u8(reg).to_u32
    b1 = read_u8(reg + 1_u16).to_u32
    b2 = read_u8(reg + 2_u16).to_u32
    b3 = read_u8(reg + 3_u16).to_u32
    b0 | (b1 << 8_u32) | (b2 << 16_u32) | (b3 << 24_u32)
  end

  def write_bar_dword!(bar_idx: UInt8, val: UInt32)
    i = 0_u64
    while i < @bars.size
      if @bars[i].index == bar_idx
        @bars[i].write_lo32!(val)
        sync_bar_to_config!(@bars[i])
        return
      elsif @bars[i].is_64bit && (@bars[i].index + 1_u8) == bar_idx
        @bars[i].write_hi32!(val)
        sync_bar_to_config!(@bars[i])
        return
      end
      i += 1_u64
    end
  end

  pub def write_u8!(reg: UInt16, val: UInt8)
    return if reg >= 4096_u16
    # PCI 3.0 Header Read-Only fields:
    # - 0x00..0x03: Vendor ID / Device ID
    # - 0x06:       Status low byte (bit 4 = Capabilities List, RO — must never be cleared by 32-bit CMD+STS writes!)
    # - 0x08..0x0B: Revision ID / Prog IF / Subclass / Class Code
    # - 0x0E:       Header Type
    # - 0x2C..0x2F: Subsystem Vendor ID / Subsystem ID
    # - 0x30..0x33: Expansion ROM BAR (unimplemented, reads 0)
    # - 0x34..0x37: Capabilities Pointer + Reserved
    # - 0x3D..0x3F: Interrupt Pin / Min_Gnt / Max_Lat
    return if reg < 0x04_u16
    return if reg == 0x06_u16
    if reg == 0x07_u16
      # Status high byte: bits 15,14,13,12,11,8 (0xF9) are RW1C; bits 10:9 (DEVSEL) are RO.
      @config[0x07] = @config[0x07] & ((val & 0xF9_u8) ^ 0xFF_u8)
      return
    end
    return if reg >= 0x08_u16 && reg <= 0x0B_u16
    return if reg == 0x0E_u16
    return if reg >= 0x2C_u16 && reg <= 0x2F_u16
    if reg >= 0x30_u16 && reg <= 0x33_u16
      return unless @has_rom
      dw = read_rom_bar_dword
      shift = ((reg & 3_u16) * 8_u16).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFFFFFF_u32
      new_dw = (dw & mask) | (val.to_u32 << shift)
      write_rom_bar_dword!(new_dw)
      return
    end
    return if reg >= 0x34_u16 && reg <= 0x37_u16
    return if reg >= 0x3D_u16 && reg <= 0x3F_u16

    # MSI-X Message Control: Table Size (bits 10:0) is RO; Enable (bit 15) & Function Mask (bit 14) are RW
    if @msix_cap_off != 0_u8
      ctrl_lo = @msix_cap_off.to_u16 + 2_u16
      ctrl_hi = @msix_cap_off.to_u16 + 3_u16
      return if reg == ctrl_lo
      if reg == ctrl_hi
        old_hi = @config[ctrl_hi.to_u64]
        @config[ctrl_hi.to_u64] = (old_hi & 0x3F_u8) | (val & 0xC0_u8)
        return
      end
    end

    if reg >= 0x10_u16 && reg < 0x28_u16
      bar_idx = ((reg - 0x10_u16) / 4_u16).to_u8
      dw = read_bar_dword(bar_idx)
      shift = ((reg & 3_u16) * 8_u16).to_u32
      mask = (0xFF_u32 << shift) ^ 0xFFFFFFFF_u32
      new_dw = (dw & mask) | (val.to_u32 << shift)
      write_bar_dword!(bar_idx, new_dw)
      return
    end
    @config[reg.to_u64] = val
  end

  pub def write_u16!(reg: UInt16, val: UInt16)
    write_u8!(reg, (val & 0xFF_u16).to_u8)
    write_u8!(reg + 1_u16, ((val >> 8_u16) & 0xFF_u16).to_u8)
  end

  pub def write_u32!(reg: UInt16, val: UInt32)
    if reg >= 0x10_u16 && reg < 0x28_u16 && (reg & 3_u16) == 0_u16
      bar_idx = ((reg - 0x10_u16) / 4_u16).to_u8
      write_bar_dword!(bar_idx, val)
      return
    end
    if reg == 0x30_u16 && @has_rom
      write_rom_bar_dword!(val)
      return
    end
    write_u8!(reg, (val & 0xFF_u32).to_u8)
    write_u8!(reg + 1_u16, ((val >> 8_u32) & 0xFF_u32).to_u8)
    write_u8!(reg + 2_u16, ((val >> 16_u32) & 0xFF_u32).to_u8)
    write_u8!(reg + 3_u16, ((val >> 24_u32) & 0xFF_u32).to_u8)
  end
end

# ============================================================================
# Generic Inter-VM Shared Memory PCI Device (`IvshmemPci`, 1AF4:1110)
# ============================================================================
# Exposes:
# - BAR0 (32-bit MMIO, 256 B): standard ivshmem-plain register stub (reads 0, ignores writes)
# - BAR2+BAR3 (64-bit prefetchable MMIO): host-backed MAP_SHARED memory window

pub struct IvshmemPci
  id: String
  dev_slot: UInt8
  shm_path: String
  ctrl_gpa: UInt64
  shm_gpa: UInt64
  shm_size: UInt64
  vsock_cid: UInt32
  irq_line: UInt8
  status: UInt32
  irq_mask: UInt32
  irq_status: UInt32
  host_doorbell_count: UInt64
  guest_doorbell_val: UInt32
  frame_seq: UInt32
end

impl IvshmemPci
  pub def create(
    dev_slot: UInt8,
    shm_path: StrView,
    ctrl_gpa: UInt64,
    shm_gpa: UInt64,
    shm_size: UInt64,
    vsock_cid: UInt32 = 0_u32,
    irq_line: UInt8 = 11_u8,
    id: StrView = "shm0"
  ) -> IvshmemPci
    norm_size = next_pow2_bar_size(shm_size)
    IvshmemPci.new(
      id: id.to_string,
      dev_slot: dev_slot,
      shm_path: shm_path.to_string,
      ctrl_gpa: ctrl_gpa,
      shm_gpa: shm_gpa,
      shm_size: norm_size,
      vsock_cid: vsock_cid,
      irq_line: irq_line,
      status: IVSHMEM_STATUS_READY | IVSHMEM_STATUS_MAPPED,
      irq_mask: 0_u32,
      irq_status: 0_u32,
      host_doorbell_count: 0_u64,
      guest_doorbell_val: 0_u32,
      frame_seq: 0_u32
    )
  end

  pub def to_pci_config -> PciDeviceConfig
    # Standard ivshmem-plain PCI identity: Vendor 0x1AF4, Device 0x1110, Rev 0x01,
    # SubVendor 0x1AF4, SubDevice 0x1100, Class 0x050000 (Memory Controller / RAM).
    d = PciDeviceConfig.create(
      0_u8, @dev_slot, 0_u8, "hyperion-ivshmem",
      IVSHMEM_VENDOR_ID, IVSHMEM_DEVICE_ID,
      0x05_u8, 0x00_u8, 0x00_u8, 1_u8, 0_u8
    )
    d.set_subsystem!(IVSHMEM_SUBSYS_VENDOR, IVSHMEM_SUBSYS_DEVICE)
    # ivshmem-plain (Rev 0x01) has no interrupts (Interrupt Pin = 0)
    d.set_irq!(0_u8, 0_u8)
    # BAR0 (0x10): 256-byte 32-bit non-prefetchable MMIO ivshmem register stub
    d.add_bar!(PciBar.mmio32_exact(0_u8, @ctrl_gpa, IVSHMEM_BAR0_SIZE, false))
    # BAR2+BAR3 (0x18..0x1C): 64-bit prefetchable MMIO SHM window (flags 0x0C)
    d.add_bar!(PciBar.mmio64(2_u8, @shm_gpa, @shm_size, true))
    # Do NOT add a PCIe Endpoint cap (type 0x0) on Root Bus 0: matches QEMU ivshmem-plain
    # and all working VirtIO devices, and avoids Windows pci.sys failing IRP_MN_START_DEVICE
    # with STATUS_DEVICE_ENUMERATION_ERROR (0xC0000366) due to an orphan PCIe Endpoint with
    # zero Link/Device Capabilities.
    d
  end

  pub def set_ctrl_gpa!(new_gpa: UInt64)
    @ctrl_gpa = new_gpa
  end

  pub def set_shm_gpa!(new_gpa: UInt64)
    @shm_gpa = new_gpa
  end

  pub def ctrl_contains?(addr: UInt64) -> Bool
    addr >= @ctrl_gpa && (addr - @ctrl_gpa) < IVSHMEM_BAR0_SIZE
  end

  # ivshmem-plain BAR0 register stub (256B): reads return 0.
  pub def mmio_read(addr: UInt64, len: UInt32) -> UInt64
    _ = addr
    _ = len
    0_u64
  end

  # ivshmem-plain BAR0 register stub (256B): writes are ignored.
  pub def mmio_write!(addr: UInt64, len: UInt32, val: UInt64) -> Bool
    _ = addr
    _ = len
    _ = val
    false
  end

  pub def ring_guest_doorbell!(seq_val: UInt32)
    @guest_doorbell_val = seq_val
    @status = @status | IVSHMEM_STATUS_DOORBELL_PENDING
    @irq_status = @irq_status | 1_u32
  end
end

# ============================================================================
# Pluggable PCIe Device Descriptors & Generic SHM / Accelerator Devices
# ============================================================================

pub struct BarSpec
  index: UInt8
  size: UInt64
  is_io: Bool
  is_64bit: Bool
  prefetchable: Bool
  fixed_base: UInt64
end

impl BarSpec
  pub def mmio32(index: UInt8, size: UInt64, prefetchable: Bool = false, fixed_base: UInt64 = 0_u64) -> BarSpec
    BarSpec.new(
      index: index, size: next_pow2_bar_size(size),
      is_io: false, is_64bit: false, prefetchable: prefetchable, fixed_base: fixed_base
    )
  end

  pub def mmio64(index: UInt8, size: UInt64, prefetchable: Bool = true, fixed_base: UInt64 = 0_u64) -> BarSpec
    BarSpec.new(
      index: index, size: next_pow2_bar_size(size),
      is_io: false, is_64bit: true, prefetchable: prefetchable, fixed_base: fixed_base
    )
  end

  pub def io(index: UInt8, size: UInt64, fixed_base: UInt64 = 0_u64) -> BarSpec
    norm = if size < 16_u64 then 16_u64 else next_pow2_bar_size(size) end
    BarSpec.new(
      index: index, size: norm,
      is_io: true, is_64bit: false, prefetchable: false, fixed_base: fixed_base
    )
  end
end

pub struct DeviceDescriptor
  name: String
  vendor_id: UInt16
  device_id: UInt16
  subsys_vendor_id: UInt16
  subsys_id: UInt16
  class_code: UInt8
  subclass: UInt8
  prog_if: UInt8
  rev_id: UInt8
  bus: UInt8
  dev_slot: UInt8
  fn_num: UInt8
  irq_line: UInt8
  irq_pin: UInt8
  msix_vectors: UInt16
  msix_bar: UInt8
  msix_table_off: UInt32
  msix_pba_off: UInt32
  pcie_cap: Bool
  bar_specs: Array[BarSpec]
end

impl DeviceDescriptor
  pub def create(
    name: StrView,
    vendor_id: UInt16,
    device_id: UInt16,
    class_code: UInt8,
    subclass: UInt8,
    irq_line: UInt8 = 11_u8
  ) -> DeviceDescriptor
    DeviceDescriptor.new(
      name: name.to_string,
      vendor_id: vendor_id,
      device_id: device_id,
      subsys_vendor_id: vendor_id,
      subsys_id: device_id,
      class_code: class_code,
      subclass: subclass,
      prog_if: 0_u8,
      rev_id: 1_u8,
      bus: 0_u8,
      dev_slot: 0xFF_u8, # 0xFF = auto-assign next free slot on PciBus
      fn_num: 0_u8,
      irq_line: irq_line,
      irq_pin: 1_u8,
      msix_vectors: 0_u16,
      msix_bar: 0_u8,
      msix_table_off: 0x1000_u32,
      msix_pba_off: 0x1800_u32,
      pcie_cap: true,
      bar_specs: Array[BarSpec].new
    )
  end

  pub def set_slot!(dev_slot: UInt8, fn_num: UInt8 = 0_u8)
    @dev_slot = dev_slot
    @fn_num = fn_num
  end

  pub def set_subsystem!(subsys_vendor: UInt16, subsys_id: UInt16)
    @subsys_vendor_id = subsys_vendor
    @subsys_id = subsys_id
  end

  pub def set_msix!(vectors: UInt16, bar: UInt8 = 0_u8, table_off: UInt32 = 0x1000_u32, pba_off: UInt32 = 0x1800_u32)
    @msix_vectors = vectors
    @msix_bar = bar
    @msix_table_off = table_off
    @msix_pba_off = pba_off
  end

  pub def add_bar!(spec: BarSpec)
    @bar_specs.push!(spec)
  end
end

pub struct PciShmDevice
  name: String
  shm_path: String
  shm_size: UInt64
  vsock_cid: UInt32
  irq_line: UInt8
end

impl PciShmDevice
  pub def create(
    name: StrView,
    shm_path: StrView,
    shm_size: UInt64,
    vsock_cid: UInt32 = 0_u32,
    irq_line: UInt8 = 11_u8
  ) -> PciShmDevice
    PciShmDevice.new(
      name: name.to_string,
      shm_path: shm_path.to_string,
      shm_size: next_pow2_bar_size(shm_size),
      vsock_cid: vsock_cid,
      irq_line: irq_line
    )
  end

  pub def to_device_descriptor -> DeviceDescriptor
    desc = DeviceDescriptor.create(@name, IVSHMEM_VENDOR_ID, IVSHMEM_DEVICE_ID, 0x05_u8, 0x00_u8, @irq_line)
    desc.set_subsystem!(IVSHMEM_SUBSYS_VENDOR, IVSHMEM_SUBSYS_DEVICE)
    desc.add_bar!(BarSpec.mmio32(0_u8, IVSHMEM_BAR0_SIZE, false, 0_u64))
    if @shm_size > 0_u64
      desc.add_bar!(BarSpec.mmio64(2_u8, @shm_size, true, 0_u64))
    end
    desc
  end
end

pub struct PciAccelDevice
  name: String
  kind: UInt32
  vendor_id: UInt16
  device_id: UInt16
  ctrl_bar_size: UInt64
  vram_bar_size: UInt64
  doorbell_bar_size: UInt64
  msix_vectors: UInt16
  irq_line: UInt8
  shm_path: String
  vsock_cid: UInt32
  max_width: UInt32
  max_height: UInt32
  features: UInt64
end

impl PciAccelDevice
  pub def shm_device(
    shm_path: StrView,
    shm_size: UInt64,
    vsock_cid: UInt32 = 0_u32,
    irq_line: UInt8 = 11_u8,
    name: StrView = "hyperion-ivshmem"
  ) -> PciAccelDevice
    PciAccelDevice.new(
      name: name.to_string,
      kind: ACCEL_KIND_SHM,
      vendor_id: IVSHMEM_VENDOR_ID,
      device_id: IVSHMEM_DEVICE_ID,
      ctrl_bar_size: IVSHMEM_BAR0_SIZE,
      vram_bar_size: next_pow2_bar_size(shm_size),
      doorbell_bar_size: 0_u64,
      msix_vectors: 0_u16,
      irq_line: irq_line,
      shm_path: shm_path.to_string,
      vsock_cid: vsock_cid,
      max_width: 3840_u32,
      max_height: 2160_u32,
      features: GPU_FEAT_SHM_ZERO_COPY | GPU_FEAT_VSYNC_FENCE
    )
  end

  pub def accel_device(
    name: StrView = "hyperion-accel",
    vram_mib: UInt64 = 256_u64,
    shm_path: StrView = "/dev/shm/hyperion/accel0",
    vsock_cid: UInt32 = 0_u32,
    msix_vectors: UInt16 = 8_u16,
    irq_line: UInt8 = 11_u8
  ) -> PciAccelDevice
    vram_bytes = next_pow2_bar_size(vram_mib * 1048576_u64)
    PciAccelDevice.new(
      name: name.to_string,
      kind: ACCEL_KIND_GPU,
      vendor_id: HYPERION_VENDOR_ID,
      device_id: HYPERION_DEV_ACCEL,
      ctrl_bar_size: 16384_u64,     # BAR0: Control regs + MSI-X table/PBA
      vram_bar_size: vram_bytes,    # BAR2: 64-bit prefetchable VRAM/SHM aperture
      doorbell_bar_size: 65536_u64, # BAR4: 64-bit command-ring doorbells & fences
      msix_vectors: msix_vectors,
      irq_line: irq_line,
      shm_path: shm_path.to_string,
      vsock_cid: vsock_cid,
      max_width: 7680_u32,
      max_height: 4320_u32,
      features: GPU_FEAT_SHM_ZERO_COPY | GPU_FEAT_VSYNC_FENCE | GPU_FEAT_CMD_RING | GPU_FEAT_DMA_BUF
    )
  end

  pub def to_device_descriptor -> DeviceDescriptor
    # Display Controller (0x03) / 3D Controller (0x02) for generic accelerator; Memory Controller (0x05/0x00) for SHM
    cls: UInt8 = if @kind == ACCEL_KIND_SHM then 0x05_u8 else 0x03_u8 end
    sub: UInt8 = if @kind == ACCEL_KIND_SHM then 0x00_u8 else 0x02_u8 end
    desc = DeviceDescriptor.create(@name, @vendor_id, @device_id, cls, sub, @irq_line)
    if @kind == ACCEL_KIND_SHM
      desc.set_subsystem!(IVSHMEM_SUBSYS_VENDOR, IVSHMEM_SUBSYS_DEVICE)
    end
    desc.add_bar!(BarSpec.mmio32(0_u8, @ctrl_bar_size, false, 0_u64))
    if @vram_bar_size > 0_u64
      desc.add_bar!(BarSpec.mmio64(2_u8, @vram_bar_size, true, 0_u64))
    end
    if @doorbell_bar_size > 0_u64
      desc.add_bar!(BarSpec.mmio64(4_u8, @doorbell_bar_size, false, 0_u64))
    end
    if @msix_vectors > 0_u16
      desc.set_msix!(@msix_vectors, 0_u8, 0x2000_u32, 0x3000_u32)
    end
    desc
  end
end

pub struct RegisteredPciDevice
  dev_index: UInt64
  name: String
  bus: UInt8
  dev_slot: UInt8
  fn_num: UInt8
  bdf: UInt16
  irq_line: UInt8
  msix_vectors: UInt16
  bar0_gpa: UInt64
  bar0_size: UInt64
  bar2_gpa: UInt64
  bar2_size: UInt64
  bar4_gpa: UInt64
  bar4_size: UInt64
end

# ============================================================================
# PciBus (Legacy Config Mechanism #1 + PCIe ECAM MMIO)
# ============================================================================

pub struct PciBus
  devices: Array[PciDeviceConfig]
  cf8_addr: UInt32
  ecam_base: UInt64
  ecam_size: UInt64
  next_mmio32: UInt64
  next_mmio64: UInt64
  next_dev_slot: UInt8
  pending_bar_changes: Array[PciBarChange]
end

impl PciBus
  pub def new_standard -> PciBus
    devs = Array[PciDeviceConfig].new
    devs.push!(PciDeviceConfig.root_complex)
    devs.push!(PciDeviceConfig.lpc_bridge)
    PciBus.new(
      devices: devs,
      cf8_addr: 0_u32,
      ecam_base: PCIE_ECAM_BASE,
      ecam_size: PCIE_ECAM_SIZE,
      next_mmio32: PCI_MMIO32_APERTURE_BASE,
      next_mmio64: PCI_MMIO64_APERTURE_BASE,
      next_dev_slot: 1_u8,
      pending_bar_changes: Array[PciBarChange].new
    )
  end

  # Intel Q35/ICH9 PCIe bus (00:00.0 8086:29C0 + 00:1F.0 8086:2918) for stock OVMF, Ubuntu & Win11.
  pub def new_q35 -> PciBus
    devs = Array[PciDeviceConfig].new
    devs.push!(PciDeviceConfig.q35_host_bridge)
    devs.push!(PciDeviceConfig.ich9_lpc_bridge)
    PciBus.new(
      devices: devs,
      cf8_addr: 0_u32,
      ecam_base: PCIE_ECAM_BASE,
      ecam_size: PCIE_ECAM_SIZE,
      next_mmio32: PCI_MMIO32_APERTURE_BASE,
      next_mmio64: PCI_MMIO64_APERTURE_BASE,
      next_dev_slot: 1_u8,
      pending_bar_changes: Array[PciBarChange].new
    )
  end

  pub def has_bar_changes? -> Bool = @pending_bar_changes.size > 0_u64

  pub def pending_bar_change_count -> UInt64 = @pending_bar_changes.size

  pub def take_bar_changes! -> Array[PciBarChange]
    out = Array[PciBarChange].new
    i = 0_u64
    while i < @pending_bar_changes.size
      c = @pending_bar_changes[i]
      out.push!(PciBarChange.new(
        bus: c.bus,
        dev_slot: c.dev_slot,
        fn_num: c.fn_num,
        bar_index: c.bar_index,
        old_base: c.old_base,
        new_base: c.new_base,
        size: c.size,
        is_64bit: c.is_64bit,
        is_io: c.is_io,
        mem_enabled: c.mem_enabled
      ))
      i += 1_u64
    end
    @pending_bar_changes.clear!
    out
  end

  pub def device_count -> UInt64 = @devices.size

  pub def add_device!(dev: PciDeviceConfig)
    @devices.push!(dev)
  end

  # Register any custom PCIe device (SHM, accelerators, VirtIO) via DeviceDescriptor
  pub def register_custom_device!(desc: DeviceDescriptor) -> RegisteredPciDevice
    slot = if desc.dev_slot == 0xFF_u8 then alloc_dev_slot! else desc.dev_slot end
    cfg = PciDeviceConfig.create(
      desc.bus, slot, desc.fn_num, desc.name,
      desc.vendor_id, desc.device_id,
      desc.class_code, desc.subclass, desc.prog_if, desc.rev_id, 0_u8
    )
    cfg.set_subsystem!(desc.subsys_vendor_id, desc.subsys_id)
    cfg.set_irq!(desc.irq_line, desc.irq_pin)

    b0_gpa = 0_u64
    b0_sz = 0_u64
    b2_gpa = 0_u64
    b2_sz = 0_u64
    b4_gpa = 0_u64
    b4_sz = 0_u64

    i = 0_u64
    while i < desc.bar_specs.size
      spec = desc.bar_specs[i]
      assigned = if spec.fixed_base != 0_u64
        spec.fixed_base
      elsif spec.is_io
        0xC000_u64 + slot.to_u64 * 256_u64 + spec.index.to_u64 * 32_u64
      elsif spec.is_64bit
        alloc_mmio64!(spec.size)
      else
        alloc_mmio32!(spec.size)
      end

      bar = if spec.is_io
        PciBar.io_bar(spec.index, assigned, spec.size)
      elsif spec.is_64bit
        PciBar.mmio64(spec.index, assigned, spec.size, spec.prefetchable)
      else
        PciBar.mmio32(spec.index, assigned, spec.size, spec.prefetchable)
      end
      cfg.add_bar!(bar)

      if spec.index == 0_u8
        b0_gpa = bar.base
        b0_sz = bar.size
      elsif spec.index == 2_u8
        b2_gpa = bar.base
        b2_sz = bar.size
      elsif spec.index == 4_u8
        b4_gpa = bar.base
        b4_sz = bar.size
      end
      i += 1_u64
    end

    if desc.pcie_cap
      # Root Complex Integrated Endpoint (0x09) on Bus 0; PCIe Endpoint (0x00) behind a Root Port.
      pcie_type = if desc.bus == 0_u8 then 0x09_u8 else 0x00_u8 end
      _ = cfg.add_pcie_cap!(pcie_type)
    end
    if desc.msix_vectors > 0_u16
      _ = cfg.add_msix_cap!(desc.msix_vectors, desc.msix_bar, desc.msix_table_off, desc.msix_bar, desc.msix_pba_off)
    end

    bdf_val = cfg.bdf
    dev_idx = @devices.size
    @devices.push!(cfg)

    RegisteredPciDevice.new(
      dev_index: dev_idx,
      name: desc.name.to_string,
      bus: desc.bus,
      dev_slot: slot,
      fn_num: desc.fn_num,
      bdf: bdf_val,
      irq_line: desc.irq_line,
      msix_vectors: desc.msix_vectors,
      bar0_gpa: b0_gpa,
      bar0_size: b0_sz,
      bar2_gpa: b2_gpa,
      bar2_size: b2_sz,
      bar4_gpa: b4_gpa,
      bar4_size: b4_sz
    )
  end

  pub def register_accel_device!(profile: PciAccelDevice) -> RegisteredPciDevice
    desc = profile.to_device_descriptor
    register_custom_device!(desc)
  end

  pub def register_shm_device!(dev: PciShmDevice) -> RegisteredPciDevice
    desc = dev.to_device_descriptor
    register_custom_device!(desc)
  end

  pub def device_bar_base(dev_idx: UInt64, bar_idx: UInt8) -> UInt64
    return 0_u64 if dev_idx >= @devices.size
    @devices[dev_idx].bar_base(bar_idx)
  end

  pub def device_bar_size(dev_idx: UInt64, bar_idx: UInt8) -> UInt64
    return 0_u64 if dev_idx >= @devices.size
    @devices[dev_idx].bar_size(bar_idx)
  end

  pub def device_msix_enabled?(bus: UInt8, dev: UInt8, fn_num: UInt8) -> Bool
    idx = find_device_index(bus, dev, fn_num)
    return false if idx < 0
    @devices[idx.to_u64].msix_enabled?
  end

  pub def device_msix_function_masked?(bus: UInt8, dev: UInt8, fn_num: UInt8) -> Bool
    idx = find_device_index(bus, dev, fn_num)
    return true if idx < 0
    @devices[idx.to_u64].msix_function_masked?
  end

  pub def device_msix_can_deliver?(bus: UInt8, dev: UInt8, fn_num: UInt8) -> Bool
    idx = find_device_index(bus, dev, fn_num)
    return false if idx < 0
    @devices[idx.to_u64].msix_can_deliver?
  end

  pub def alloc_dev_slot! -> UInt8
    slot = @next_dev_slot
    if @next_dev_slot < 30_u8
      @next_dev_slot += 1_u8
    end
    slot
  end

  pub def alloc_mmio32!(size: UInt64) -> UInt64
    sz = next_pow2_bar_size(size)
    addr = bar_align_up(@next_mmio32, sz)
    @next_mmio32 = addr + sz
    addr
  end

  pub def alloc_mmio64!(size: UInt64) -> UInt64
    sz = next_pow2_bar_size(size)
    addr = bar_align_up(@next_mmio64, sz)
    @next_mmio64 = addr + sz
    addr
  end

  pub def find_device_index(bus: UInt8, dev: UInt8, fn_num: UInt8) -> Int64
    i = 0_u64
    while i < @devices.size
      d = @devices[i]
      if d.bus == bus && d.dev == dev && d.fn_num == fn_num
        return i.to_int
      end
      i += 1_u64
    end
    -1
  end

  pub def ecam_contains?(addr: UInt64) -> Bool
    addr >= @ecam_base && (addr - @ecam_base) < @ecam_size
  end

  pub def ecam_read(addr: UInt64, len: UInt32) -> UInt64
    return 0xFFFFFFFF_u64 unless ecam_contains?(addr)
    off = addr - @ecam_base
    return 0xFFFFFFFF_u64 if off >= 268435456_u64
    bus = ecam_decode_bus(off).to_u8
    dev = ecam_decode_dev(off).to_u8
    fn_num = ecam_decode_fn(off).to_u8
    reg = ecam_decode_reg(off).to_u16
    idx = find_device_index(bus, dev, fn_num)
    if idx < 0
      return match len
        when 1_u32 then 0xFF_u64
        when 2_u32 then 0xFFFF_u64
        when 4_u32 then 0xFFFFFFFF_u64
        when _ then 0xFFFFFFFFFFFFFFFF_u64
      end
    end
    d = @devices[idx.to_u64]
    if len == 1_u32
      d.read_u8(reg).to_u64
    elsif len == 2_u32
      d.read_u16(reg).to_u64
    elsif len == 4_u32
      d.read_u32(reg).to_u64
    else
      lo = d.read_u32(reg).to_u64
      hi = d.read_u32(reg + 4_u16).to_u64
      lo | (hi << 32_u64)
    end
  end

  # Shared config-space write dispatcher that tracks PCI Command MSE toggles (0x04 bit 1)
  # and dynamic BAR base relocations (0x10..0x27) across BOTH ECAM MMIO and legacy 0xCFC PIO.
  def write_device_config_tracked!(idx: UInt64, reg: UInt16, len: UInt32, val: UInt64)
    old_mse = @devices[idx].mem_enabled?
    if len == 1_u32
      @devices[idx].write_u8!(reg, (val & 0xFF_u64).to_u8)
    elsif len == 2_u32
      @devices[idx].write_u16!(reg, (val & 0xFFFF_u64).to_u16)
    elsif len == 4_u32
      @devices[idx].write_u32!(reg, (val & 0xFFFFFFFF_u64).to_u32)
    else
      @devices[idx].write_u32!(reg, (val & 0xFFFFFFFF_u64).to_u32)
      @devices[idx].write_u32!(reg + 4_u16, ((val >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
    end

    new_mse = @devices[idx].mem_enabled?
    bus_id = @devices[idx].bus
    dev_slot = @devices[idx].dev
    fn_num = @devices[idx].fn_num
    end_reg = reg.to_u32 + len

    # 1. Check for BAR writes completing sizing or changing base address
    if reg < 0x28_u16 && end_reg > 0x10_u32
      bi = 0_u64
      while bi < @devices[idx].bars.size
        if !@devices[idx].bars[bi].sizing?
          cur_base = @devices[idx].bars[bi].base
          prev_base = @devices[idx].bars[bi].committed_base
          if cur_base != prev_base
            @devices[idx].bars[bi].committed_base = cur_base
            @pending_bar_changes.push!(PciBarChange.new(
              bus: bus_id,
              dev_slot: dev_slot,
              fn_num: fn_num,
              bar_index: @devices[idx].bars[bi].index,
              old_base: prev_base,
              new_base: cur_base,
              size: @devices[idx].bars[bi].size,
              is_64bit: @devices[idx].bars[bi].is_64bit,
              is_io: @devices[idx].bars[bi].is_io,
              mem_enabled: new_mse
            ))
          end
        end
        bi += 1_u64
      end
    end

    # 2. Check for PCI Command Memory Space Enable (MSE, bit 1 at 0x04) transitions
    if reg < 0x06_u16 && end_reg > 0x04_u32 && old_mse != new_mse
      bi = 0_u64
      while bi < @devices[idx].bars.size
        if !@devices[idx].bars[bi].is_io && !@devices[idx].bars[bi].sizing?
          cur_base = @devices[idx].bars[bi].base
          @devices[idx].bars[bi].committed_base = cur_base
          @pending_bar_changes.push!(PciBarChange.new(
            bus: bus_id,
            dev_slot: dev_slot,
            fn_num: fn_num,
            bar_index: @devices[idx].bars[bi].index,
            old_base: cur_base,
            new_base: cur_base,
            size: @devices[idx].bars[bi].size,
            is_64bit: @devices[idx].bars[bi].is_64bit,
            is_io: false,
            mem_enabled: new_mse
          ))
        end
        bi += 1_u64
      end
    end

    # 3. Check for Expansion ROM BAR (0x30..0x33) relocation or enable/MSE transitions
    if @devices[idx].has_rom && !@devices[idx].rom_sizing
      rom_touched = (reg < 0x34_u16 && end_reg > 0x30_u32) || (reg < 0x06_u16 && end_reg > 0x04_u32 && old_mse != new_mse)
      if rom_touched
        cur_rom_base = @devices[idx].rom_base
        prev_rom_base = @devices[idx].rom_committed_base
        eff_rom_en = new_mse && @devices[idx].rom_enabled
        prev_rom_en = @devices[idx].rom_committed_enabled
        if cur_rom_base != prev_rom_base || eff_rom_en != prev_rom_en
          @devices[idx].rom_committed_base = cur_rom_base
          @devices[idx].rom_committed_enabled = eff_rom_en
          @pending_bar_changes.push!(PciBarChange.new(
            bus: bus_id,
            dev_slot: dev_slot,
            fn_num: fn_num,
            bar_index: PCI_ROM_BAR_INDEX,
            old_base: prev_rom_base,
            new_base: cur_rom_base,
            size: @devices[idx].rom_size,
            is_64bit: false,
            is_io: false,
            mem_enabled: eff_rom_en
          ))
        end
      end
    end
  end

  pub def ecam_write!(addr: UInt64, len: UInt32, val: UInt64)
    return unless ecam_contains?(addr)
    off = addr - @ecam_base
    return if off >= 268435456_u64
    bus = ecam_decode_bus(off).to_u8
    dev = ecam_decode_dev(off).to_u8
    fn_num = ecam_decode_fn(off).to_u8
    reg = ecam_decode_reg(off).to_u16
    idx = find_device_index(bus, dev, fn_num)
    return if idx < 0
    write_device_config_tracked!(idx.to_u64, reg, len, val)
  end

  # Legacy PCI Config Mechanism #1 (ports 0xCF8..0xCFF)
  pub def io_read(port: UInt16, size: UInt8) -> UInt32
    if port == PCI_CONFIG_ADDR_PORT
      return @cf8_addr
    end
    if port >= PCI_CONFIG_DATA_PORT && port <= 0x0CFF_u16
      if !legacy_cf8_enabled?(@cf8_addr.to_u64)
        return match size
          when 1_u8 then 0xFF_u32
          when 2_u8 then 0xFFFF_u32
          when _ then 0xFFFFFFFF_u32
        end
      end
      bus = ((@cf8_addr >> 16_u32) & 0xFF_u32).to_u8
      dev = ((@cf8_addr >> 11_u32) & 0x1F_u32).to_u8
      fn_num = ((@cf8_addr >> 8_u32) & 0x07_u32).to_u8
      reg_base = (@cf8_addr & 0xFC_u32).to_u16
      reg = reg_base + (port - PCI_CONFIG_DATA_PORT)
      idx = find_device_index(bus, dev, fn_num)
      if idx < 0
        return match size
          when 1_u8 then 0xFF_u32
          when 2_u8 then 0xFFFF_u32
          when _ then 0xFFFFFFFF_u32
        end
      end
      d = @devices[idx.to_u64]
      if size == 1_u8
        return d.read_u8(reg).to_u32
      elsif size == 2_u8
        return d.read_u16(reg).to_u32
      else
        return d.read_u32(reg)
      end
    end
    0xFFFFFFFF_u32
  end

  pub def io_write!(port: UInt16, size: UInt8, val: UInt32)
    if port == PCI_CONFIG_ADDR_PORT && size == 4_u8
      @cf8_addr = val
      return
    end
    if port >= PCI_CONFIG_DATA_PORT && port <= 0x0CFF_u16
      return unless legacy_cf8_enabled?(@cf8_addr.to_u64)
      bus = ((@cf8_addr >> 16_u32) & 0xFF_u32).to_u8
      dev = ((@cf8_addr >> 11_u32) & 0x1F_u32).to_u8
      fn_num = ((@cf8_addr >> 8_u32) & 0x07_u32).to_u8
      reg_base = (@cf8_addr & 0xFC_u32).to_u16
      reg = reg_base + (port - PCI_CONFIG_DATA_PORT)
      idx = find_device_index(bus, dev, fn_num)
      return if idx < 0
      write_device_config_tracked!(idx.to_u64, reg, size.to_u32, val.to_u64)
    end
  end
end
