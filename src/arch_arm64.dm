# Hyperion — Stage 2 CPU-04: ARM64 (`aarch64`) KVM Machine Architecture
#
# 100% pure Demantoid. Implements:
# - ARM64 `virt` physical memory map (UEFI AA64 Flash0/Flash1, RAM >= 0x4000_0000,
#   GICv3 GICD/GICR/ITS, PL011 UART, VirtIO-MMIO, PCIe ECAM).
# - Formally verified address, alignment, GICR stride, SPI INTID, and FDT bounds kernels.
# - GICv3 Distributor/Redistributor MMIO & IRQ routing controller.
# - ARM PrimeCell PL011 UART MMIO emulation.
# - Real Big-Endian Flattened Device Tree (FDT/DTB v17) binary builder & verifier.
# - ACPI 6.4 GTDT & MADT (GICC + GICD + GICR) binary table builders with 0 checksum.

module HyperionArchArm64

# ============================================================================
# ARM64 `virt` Physical Memory Map Constants
# ============================================================================

pub const ARM64_PAGE_SIZE_4K: UInt64 = 4096_u64
pub const ARM64_PAGE_SIZE_64K: UInt64 = 65536_u64

pub const ARM64_FLASH0_BASE: UInt64 = 0x0000_0000_u64        # UEFI AA64 CODE (64 MiB)
pub const ARM64_FLASH0_SIZE: UInt64 = 0x0400_0000_u64
pub const ARM64_FLASH1_BASE: UInt64 = 0x0400_0000_u64        # UEFI AA64 VARS (64 MiB)
pub const ARM64_FLASH1_SIZE: UInt64 = 0x0400_0000_u64

pub const ARM64_GICD_BASE: UInt64 = 0x0800_0000_u64          # GICv3 Distributor (64 KiB)
pub const ARM64_GICD_SIZE: UInt64 = 0x0001_0000_u64
pub const ARM64_GITS_BASE: UInt64 = 0x0808_0000_u64          # GICv3 ITS (128 KiB)
pub const ARM64_GITS_SIZE: UInt64 = 0x0002_0000_u64
pub const ARM64_GICR_BASE: UInt64 = 0x080A_0000_u64          # GICv3 Redistributor base
pub const ARM64_GICR_STRIDE: UInt64 = 0x0002_0000_u64        # 128 KiB per vCPU

pub const ARM64_PL011_BASE: UInt64 = 0x0900_0000_u64         # PL011 UART0 (4 KiB)
pub const ARM64_PL011_SIZE: UInt64 = 0x0000_1000_u64
pub const ARM64_PL011_SPI: UInt32 = 1_u32                    # INTID 33

pub const ARM64_RTC_BASE: UInt64 = 0x0901_0000_u64           # PL031 RTC (4 KiB)
pub const ARM64_VIRTIO_MMIO_BASE: UInt64 = 0x0A00_0000_u64   # 32 * 512 B slots
pub const ARM64_VIRTIO_MMIO_STRIDE: UInt64 = 0x0200_u64
pub const ARM64_VIRTIO_MMIO_SLOTS: UInt32 = 32_u32

pub const ARM64_PCIE_MMIO32_BASE: UInt64 = 0x1000_0000_u64
pub const ARM64_PCIE_MMIO32_SIZE: UInt64 = 0x2EFF_0000_u64
pub const ARM64_RAM_BASE: UInt64 = 0x4000_0000_u64           # 1 GiB guest RAM base
pub const ARM64_PCIE_ECAM_BASE: UInt64 = 0x40_1000_0000_u64  # High ECAM (256 MiB)
pub const ARM64_PCIE_ECAM_SIZE: UInt64 = 0x1000_0000_u64

pub const FDT_MAGIC: UInt32 = 0xD00D_FEED_u32
pub const FDT_VERSION: UInt32 = 17_u32
pub const FDT_LAST_COMP_VERSION: UInt32 = 16_u32
pub const FDT_HEADER_SIZE: UInt32 = 40_u32
pub const FDT_BEGIN_NODE: UInt32 = 1_u32
pub const FDT_END_NODE: UInt32 = 2_u32
pub const FDT_PROP: UInt32 = 3_u32
pub const FDT_END: UInt32 = 9_u32

# ============================================================================
# Formally Verified ARM64 Address, GICv3, FDT & ACPI Contracts (`dm verify`)
# ============================================================================

pub verified total def arm64_aligned_4k?(addr: UInt64) -> res: Bool
  ensures res == ((addr % 4096) == 0)

  (addr & 4095_u64) == 0_u64
end

pub verified total def arm64_aligned_64k?(addr: UInt64) -> res: Bool
  ensures res == ((addr % 65536) == 0)

  (addr & 65535_u64) == 0_u64
end

pub verified total def arm64_gicr_base(vcpu_id: UInt32) -> res: UInt64
  requires vcpu_id < 512
  ensures  res == 0x080A_0000 + vcpu_id.to_u64 * 0x0002_0000
  ensures  (res % 65536) == 0

  0x080A_0000_u64 + (vcpu_id.to_u64 * 0x0002_0000_u64)
end

pub verified total def arm64_spi_to_intid(spi: UInt32) -> res: UInt32
  requires spi < 988
  ensures  res == spi + 32
  ensures  res >= 32 && res < 1020

  spi + 32_u32
end

pub verified total def arm64_virtio_mmio_base(slot: UInt32) -> res: UInt64
  requires slot < 32
  ensures  res == 0x0A00_0000 + slot.to_u64 * 512
  ensures  res >= 0x0A00_0000 && res < 0x0A00_4000

  0x0A00_0000_u64 + (slot.to_u64 * 512_u64)
end

pub verified total def arm64_ram_end(ram_bytes: UInt64) -> res: UInt64
  requires ram_bytes > 0
  requires (ram_bytes % 4096) == 0
  requires ram_bytes <= 0x3F_C000_0000
  ensures  res == 0x4000_0000 + ram_bytes
  ensures  res <= 0x40_0000_0000
  ensures  (res % 4096) == 0

  0x4000_0000_u64 + ram_bytes
end

pub verified total def arm64_ecam_addr(bus: UInt8, dev: UInt8, func: UInt8, reg: UInt16) -> res: UInt64
  requires dev < 32 && func < 8 && reg < 4096
  ensures  res >= 0x40_1000_0000
  ensures  res < 0x40_2000_0000

  offset = (bus.to_u64 << 20_u64) | (dev.to_u64 << 15_u64) | (func.to_u64 << 12_u64) | reg.to_u64
  0x40_1000_0000_u64 + offset
end

pub verified total def fdt_align4(n: UInt32) -> res: UInt32
  requires n <= UInt32::MAX - 3
  ensures  res >= n
  ensures  (res % 4) == 0
  ensures  res - n < 4

  ((n + 3_u32) / 4_u32) * 4_u32
end

pub verified total def fdt_header_valid?(
  magic: UInt32,
  totalsize: UInt32,
  off_dt_struct: UInt32,
  size_dt_struct: UInt32,
  off_dt_strings: UInt32,
  size_dt_strings: UInt32
) -> res: Bool
  ensures res == (magic == 0xD00D_FEED && totalsize >= 40 && off_dt_struct >= 40 && (off_dt_struct % 4) == 0 && off_dt_struct <= UInt32::MAX - size_dt_struct && off_dt_struct + size_dt_struct <= totalsize && off_dt_strings >= 40 && off_dt_strings <= UInt32::MAX - size_dt_strings && off_dt_strings + size_dt_strings <= totalsize)

  magic == 0xD00D_FEED_u32 &&
    totalsize >= 40_u32 &&
    off_dt_struct >= 40_u32 &&
    (off_dt_struct & 3_u32) == 0_u32 &&
    off_dt_struct <= UInt32::MAX - size_dt_struct &&
    (off_dt_struct + size_dt_struct) <= totalsize &&
    off_dt_strings >= 40_u32 &&
    off_dt_strings <= UInt32::MAX - size_dt_strings &&
    (off_dt_strings + size_dt_strings) <= totalsize
end

# ============================================================================
# Endian Helpers (Big-Endian for FDT/DTB, Little-Endian for ACPI)
# ============================================================================

def push_u32_be!(mut buf: Array[UInt8], val: UInt32)
  buf.push!(((val >> 24_u32) & 0xFF_u32).to_u8)
  buf.push!(((val >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((val >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!((val & 0xFF_u32).to_u8)
end

def push_u64_be!(mut buf: Array[UInt8], val: UInt64)
  push_u32_be!(mut buf, ((val >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
  push_u32_be!(mut buf, (val & 0xFFFF_FFFF_u64).to_u32)
end

def read_u32_be(buf: Array[UInt8], off: UInt64) -> Result[UInt32, String]
  return Err("Truncated BE u32 at offset #{off}") if off + 4_u64 > buf.size
  b0 = buf[off].to_u32 << 24_u32
  b1 = buf[off + 1_u64].to_u32 << 16_u32
  b2 = buf[off + 2_u64].to_u32 << 8_u32
  b3 = buf[off + 3_u64].to_u32
  Ok(b0 | b1 | b2 | b3)
end

def push_u16_le!(mut buf: Array[UInt8], val: UInt16)
  buf.push!((val & 0xFF_u16).to_u8)
  buf.push!(((val >> 8_u16) & 0xFF_u16).to_u8)
end

def push_u32_le!(mut buf: Array[UInt8], val: UInt32)
  buf.push!((val & 0xFF_u32).to_u8)
  buf.push!(((val >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!(((val >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((val >> 24_u32) & 0xFF_u32).to_u8)
end

def push_u64_le!(mut buf: Array[UInt8], val: UInt64)
  push_u32_le!(mut buf, (val & 0xFFFF_FFFF_u64).to_u32)
  push_u32_le!(mut buf, ((val >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
end

def push_ascii!(mut buf: Array[UInt8], s: StrView)
  i = 0
  while i < s.size
    buf.push!(s[i])
    i += 1
  end
end

pub def acpi_table_checksum(buf: Array[UInt8]) -> UInt8
  sum = 0_u32
  i = 0_u64
  while i < buf.size
    sum = (sum + buf[i].to_u32) & 0xFF_u32
    i += 1_u64
  end
  sum.to_u8
end

def patch_acpi_checksum!(mut buf: Array[UInt8])
  return if buf.size < 10_u64
  buf[9_u64] = 0_u8
  s = acpi_table_checksum(buf)
  buf[9_u64] = ((256_u32 - s.to_u32) & 0xFF_u32).to_u8
end

# ============================================================================
# GICv3 Distributor / Redistributor Controller
# ============================================================================

pub struct GicV3Controller
  vcpu_count: UInt32
  gicd_ctlr: UInt32
  enabled_spis: Array[Bool]
  pending_spis: Array[Bool]
  irq_route_vcpu: Array[UInt32]
end

impl GicV3Controller
  pub def create(vcpu_count: UInt32, max_spis: UInt32 = 128_u32) -> Result[GicV3Controller, String]
    return Err("GICv3 requires 1..512 vCPUs") if vcpu_count == 0_u32 || vcpu_count > 512_u32
    return Err("GICv3 max_spis must be 1..987") if max_spis == 0_u32 || max_spis >= 988_u32
    mut en = Array[Bool].new
    mut pend = Array[Bool].new
    mut route = Array[UInt32].new
    i = 0_u32
    while i < max_spis
      en.push!(false)
      pend.push!(false)
      route.push!(0_u32)
      i += 1_u32
    end
    Ok(GicV3Controller.new(
      vcpu_count: vcpu_count,
      gicd_ctlr: 0x37_u32,  # ARE_NS | EnableGrp1NS | EnableGrp1S | EnableGrp0
      enabled_spis: en,
      pending_spis: pend,
      irq_route_vcpu: route
    ))
  end

  pub def gicr_region_size -> UInt64
    @vcpu_count.to_u64 * ARM64_GICR_STRIDE
  end

  pub def enable_spi!(spi: UInt32, target_vcpu: UInt32) -> Result[UInt32, String]
    return Err("SPI #{spi} out of range") if spi.to_u64 >= @enabled_spis.size || spi >= 988_u32
    return Err("Target vCPU #{target_vcpu} out of range") if target_vcpu >= @vcpu_count
    @enabled_spis[spi.to_u64] = true
    @irq_route_vcpu[spi.to_u64] = target_vcpu
    Ok(arm64_spi_to_intid(spi))
  end

  pub def raise_spi!(spi: UInt32) -> Result[Option[UInt32], String]
    return Err("SPI #{spi} out of range") if spi.to_u64 >= @pending_spis.size || spi >= 988_u32
    @pending_spis[spi.to_u64] = true
    if (@gicd_ctlr & 0x2_u32) != 0_u32 && @enabled_spis[spi.to_u64]
      Ok(Some(@irq_route_vcpu[spi.to_u64]))
    else
      Ok(None)
    end
  end

  pub def acknowledge_highest_for_vcpu!(vcpu_id: UInt32) -> Option[UInt32]
    i = 0_u64
    while i < @pending_spis.size
      if @pending_spis[i] && @enabled_spis[i] && @irq_route_vcpu[i] == vcpu_id && i < 988_u64
        @pending_spis[i] = false
        return Some(arm64_spi_to_intid(i.to_u32))
      end
      i += 1_u64
    end
    None
  end

  pub def mmio_read_gicd(offset: UInt64) -> UInt32
    if offset == 0x0000_u64
      @gicd_ctlr
    elsif offset == 0x0004_u64
      # GICD_TYPER: ITLinesNumber = (spis / 32)
      (@enabled_spis.size / 32_u64).to_u32 | (1_u32 << 24_u32)
    elsif offset == 0xFFE8_u64
      # GICD_PIDR2: GICv3 arch rev = 3 << 4
      0x30_u32
    else
      0_u32
    end
  end
end

# ============================================================================
# ARM PrimeCell PL011 UART Emulation (`0x0900_0000`)
# ============================================================================

pub struct Pl011Uart
  tx_log: Array[UInt8]
  rx_fifo: Array[UInt8]
  cr: UInt32
  imsc: UInt32
  ris: UInt32
end

impl Pl011Uart
  pub def new_enabled -> Pl011Uart
    Pl011Uart.new(
      tx_log: Array[UInt8].new,
      rx_fifo: Array[UInt8].new,
      cr: 0x0301_u32,  # RXE | TXE | UARTEN
      imsc: 0_u32,
      ris: 0_u32
    )
  end

  pub def push_rx_byte!(b: UInt8)
    @rx_fifo.push!(b)
    @ris = @ris | 0x10_u32  # RXRIS
  end

  pub def irq_asserted? -> Bool
    (@ris & @imsc) != 0_u32
  end

  pub def mmio_write!(offset: UInt64, val: UInt32)
    if offset == 0x000_u64
      @tx_log.push!((val & 0xFF_u32).to_u8)
      @ris = @ris | 0x20_u32  # TXRIS
    elsif offset == 0x030_u64
      @cr = val
    elsif offset == 0x038_u64
      @imsc = val & 0x7FF_u32
    elsif offset == 0x044_u64
      # UARTICR: write-1-to-clear
      @ris = @ris & (val ^ 0xFFFF_FFFF_u32)
    end
  end

  pub def mmio_read!(offset: UInt64) -> UInt32
    if offset == 0x000_u64
      if @rx_fifo.size == 0_u64
        0_u32
      else
        b = @rx_fifo[0_u64]
        mut rest = Array[UInt8].new
        i = 1_u64
        while i < @rx_fifo.size
          rest.push!(@rx_fifo[i])
          i += 1_u64
        end
        @rx_fifo = rest
        if @rx_fifo.size == 0_u64
          @ris = @ris & (0x10_u32 ^ 0xFFFF_FFFF_u32)
        end
        b.to_u32
      end
    elsif offset == 0x018_u64
      # UARTFR: bit 4 = RXFE (1 if rx_fifo empty), bit 7 = TXFE (1)
      rxfe = if @rx_fifo.size == 0_u64 then 0x10_u32 else 0_u32 end
      0x80_u32 | rxfe
    elsif offset == 0x030_u64
      @cr
    elsif offset == 0x038_u64
      @imsc
    elsif offset == 0x03C_u64
      @ris
    elsif offset == 0x040_u64
      @ris & @imsc
    elsif offset == 0xFF0_u64
      0x0D_u32
    elsif offset == 0xFF4_u64
      0xF0_u32
    elsif offset == 0xFF8_u64
      0x05_u32
    elsif offset == 0xFFC_u64
      0xB1_u32
    else
      0_u32
    end
  end
end

# ============================================================================
# ARM64 Machine Layout + Binary FDT/DTB v17 Builder & Verifier
# ============================================================================

pub struct Arm64MachineLayout
  vcpu_count: UInt32
  ram_base: UInt64
  ram_size: UInt64
  flash0_base: UInt64
  flash1_base: UInt64
  gicd_base: UInt64
  gicr_base: UInt64
  pl011_base: UInt64
  ecam_base: UInt64
  dtb_gpa: UInt64
end

impl Arm64MachineLayout
  pub def create(vcpu_count: UInt32, ram_bytes: UInt64) -> Result[Arm64MachineLayout, String]
    return Err("ARM64 requires 1..512 vCPUs") if vcpu_count == 0_u32 || vcpu_count > 512_u32
    return Err("ARM64 RAM must be >= 64 MiB and 4 KiB aligned") if ram_bytes < 0x0400_0000_u64 || !arm64_aligned_4k?(ram_bytes)
    return Err("ARM64 RAM exceeds low-ECAM ceiling") if ram_bytes > 0x3F_C000_0000_u64
    ram_end = arm64_ram_end(ram_bytes)
    dtb_gpa = ram_end - 0x0020_0000_u64  # Place DTB 2 MiB below top of RAM
    Ok(Arm64MachineLayout.new(
      vcpu_count: vcpu_count,
      ram_base: ARM64_RAM_BASE,
      ram_size: ram_bytes,
      flash0_base: ARM64_FLASH0_BASE,
      flash1_base: ARM64_FLASH1_BASE,
      gicd_base: ARM64_GICD_BASE,
      gicr_base: ARM64_GICR_BASE,
      pl011_base: ARM64_PL011_BASE,
      ecam_base: ARM64_PCIE_ECAM_BASE,
      dtb_gpa: dtb_gpa
    ))
  end
end

pub struct FdtBuilder
  struct_buf: Array[UInt8]
  strings_buf: Array[UInt8]
end

impl FdtBuilder
  pub def new_empty -> FdtBuilder
    FdtBuilder.new(struct_buf: Array[UInt8].new, strings_buf: Array[UInt8].new)
  end

  def pad_struct_4!
    while (@struct_buf.size & 3_u64) != 0_u64
      @struct_buf.push!(0_u8)
    end
  end

  def intern_string!(name: StrView) -> UInt32
    off = @strings_buf.size.to_u32
    push_ascii!(mut @strings_buf, name)
    @strings_buf.push!(0_u8)
    off
  end

  pub def begin_node!(name: StrView)
    push_u32_be!(mut @struct_buf, FDT_BEGIN_NODE)
    push_ascii!(mut @struct_buf, name)
    @struct_buf.push!(0_u8)
    pad_struct_4!
  end

  pub def end_node!
    push_u32_be!(mut @struct_buf, FDT_END_NODE)
  end

  pub def prop_u32!(name: StrView, val: UInt32)
    nameoff = intern_string!(name)
    push_u32_be!(mut @struct_buf, FDT_PROP)
    push_u32_be!(mut @struct_buf, 4_u32)
    push_u32_be!(mut @struct_buf, nameoff)
    push_u32_be!(mut @struct_buf, val)
  end

  pub def prop_str!(name: StrView, val: StrView)
    nameoff = intern_string!(name)
    len = val.size.to_u32 + 1_u32
    push_u32_be!(mut @struct_buf, FDT_PROP)
    push_u32_be!(mut @struct_buf, len)
    push_u32_be!(mut @struct_buf, nameoff)
    push_ascii!(mut @struct_buf, val)
    @struct_buf.push!(0_u8)
    pad_struct_4!
  end

  pub def prop_reg2!(name: StrView, base: UInt64, size: UInt64)
    nameoff = intern_string!(name)
    push_u32_be!(mut @struct_buf, FDT_PROP)
    push_u32_be!(mut @struct_buf, 16_u32)
    push_u32_be!(mut @struct_buf, nameoff)
    push_u64_be!(mut @struct_buf, base)
    push_u64_be!(mut @struct_buf, size)
  end

  pub def finish -> Array[UInt8]
    push_u32_be!(mut @struct_buf, FDT_END)
    # Mem reserve block: 16 bytes of zeroes (single terminating entry)
    off_mem_rsvmap = FDT_HEADER_SIZE
    off_dt_struct = FDT_HEADER_SIZE + 16_u32
    size_dt_struct = @struct_buf.size.to_u32
    off_dt_strings = off_dt_struct + size_dt_struct
    size_dt_strings = @strings_buf.size.to_u32
    totalsize = off_dt_strings + size_dt_strings

    mut out = Array[UInt8].new
    push_u32_be!(mut out, FDT_MAGIC)
    push_u32_be!(mut out, totalsize)
    push_u32_be!(mut out, off_dt_struct)
    push_u32_be!(mut out, off_dt_strings)
    push_u32_be!(mut out, off_mem_rsvmap)
    push_u32_be!(mut out, FDT_VERSION)
    push_u32_be!(mut out, FDT_LAST_COMP_VERSION)
    push_u32_be!(mut out, 0_u32)  # boot_cpuid_phys
    push_u32_be!(mut out, size_dt_strings)
    push_u32_be!(mut out, size_dt_struct)

    # Terminating mem_rsvmap entry (16 zero bytes)
    z = 0
    while z < 16
      out.push!(0_u8)
      z += 1
    end

    i = 0_u64
    while i < @struct_buf.size
      out.push!(@struct_buf[i])
      i += 1_u64
    end
    j = 0_u64
    while j < @strings_buf.size
      out.push!(@strings_buf[j])
      j += 1_u64
    end
    out
  end
end

pub def build_arm64_dtb(layout: Arm64MachineLayout) -> Array[UInt8]
  mut fdt = FdtBuilder.new_empty
  fdt.begin_node!("")
  fdt.prop_str!("compatible", "hyperion,arm64-virt")
  fdt.prop_u32!("#address-cells", 2_u32)
  fdt.prop_u32!("#size-cells", 2_u32)

  fdt.begin_node!("cpus")
  fdt.prop_u32!("#address-cells", 1_u32)
  fdt.prop_u32!("#size-cells", 0_u32)
  c = 0_u32
  while c < layout.vcpu_count
    fdt.begin_node!("cpu@#{c}")
    fdt.prop_str!("device_type", "cpu")
    fdt.prop_str!("compatible", "arm,armv8")
    fdt.prop_u32!("reg", c)
    fdt.end_node!
    c += 1_u32
  end
  fdt.end_node!

  fdt.begin_node!("memory@40000000")
  fdt.prop_str!("device_type", "memory")
  fdt.prop_reg2!("reg", layout.ram_base, layout.ram_size)
  fdt.end_node!

  fdt.begin_node!("intc@8000000")
  fdt.prop_str!("compatible", "arm,gic-v3")
  fdt.prop_reg2!("reg", layout.gicd_base, ARM64_GICD_SIZE)
  fdt.end_node!

  fdt.begin_node!("pl011@9000000")
  fdt.prop_str!("compatible", "arm,pl011")
  fdt.prop_reg2!("reg", layout.pl011_base, ARM64_PL011_SIZE)
  fdt.end_node!

  fdt.end_node!
  fdt.finish
end

pub struct ParsedFdtHeader
  magic: UInt32
  totalsize: UInt32
  off_dt_struct: UInt32
  size_dt_struct: UInt32
  off_dt_strings: UInt32
  size_dt_strings: UInt32
  version: UInt32
end

pub def verify_fdt_binary(raw: Array[UInt8]) -> Result[ParsedFdtHeader, String]
  return Err("FDT shorter than 40-byte header") if raw.size < 40_u64
  magic = try read_u32_be(raw, 0_u64)
  totalsize = try read_u32_be(raw, 4_u64)
  off_dt_struct = try read_u32_be(raw, 8_u64)
  off_dt_strings = try read_u32_be(raw, 12_u64)
  version = try read_u32_be(raw, 20_u64)
  size_dt_strings = try read_u32_be(raw, 32_u64)
  size_dt_struct = try read_u32_be(raw, 36_u64)

  if !fdt_header_valid?(magic, totalsize, off_dt_struct, size_dt_struct, off_dt_strings, size_dt_strings)
    return Err("Invalid FDT header (magic=#{magic}, totalsize=#{totalsize})")
  end
  return Err("FDT totalsize #{totalsize} != buffer length #{raw.size}") if totalsize.to_u64 != raw.size
  Ok(ParsedFdtHeader.new(
    magic: magic,
    totalsize: totalsize,
    off_dt_struct: off_dt_struct,
    size_dt_struct: size_dt_struct,
    off_dt_strings: off_dt_strings,
    size_dt_strings: size_dt_strings,
    version: version
  ))
end

# ============================================================================
# ACPI 6.4 ARM64 Tables: GTDT & MADT (GICC + GICD + GICR)
# ============================================================================

def push_acpi_header!(mut buf: Array[UInt8], sig: StrView, length: UInt32, rev: UInt8)
  push_ascii!(mut buf, sig)
  push_u32_le!(mut buf, length)
  buf.push!(rev)
  buf.push!(0_u8)              # checksum placeholder (byte 9)
  push_ascii!(mut buf, "HYPRN ")
  push_ascii!(mut buf, "ARM64VRT")
  push_u32_le!(mut buf, 1_u32) # OEM revision
  push_ascii!(mut buf, "HYP0")
  push_u32_le!(mut buf, 1_u32) # Creator revision
end

# Builds ACPI 6.4 Generic Timer Description Table (GTDT, 96 bytes).
pub def build_acpi_gtdt -> Array[UInt8]
  mut buf = Array[UInt8].new
  push_acpi_header!(mut buf, "GTDT", 96_u32, 3_u8)
  push_u64_le!(mut buf, 0xFFFF_FFFF_FFFF_FFFF_u64) # CntControlBase (not present)
  push_u32_le!(mut buf, 0_u32)                     # Reserved
  push_u32_le!(mut buf, 29_u32)                    # Secure EL1 Timer GSIV (PPI 13)
  push_u32_le!(mut buf, 0x2_u32)                   # Flags (active-low level)
  push_u32_le!(mut buf, 30_u32)                    # Non-Secure EL1 Timer GSIV (PPI 14)
  push_u32_le!(mut buf, 0x2_u32)
  push_u32_le!(mut buf, 27_u32)                    # Virtual Timer GSIV (PPI 11)
  push_u32_le!(mut buf, 0x2_u32)
  push_u32_le!(mut buf, 26_u32)                    # EL2 Timer GSIV (PPI 10)
  push_u32_le!(mut buf, 0x2_u32)
  push_u64_le!(mut buf, 0xFFFF_FFFF_FFFF_FFFF_u64) # CntReadBase
  push_u32_le!(mut buf, 0_u32)                     # Platform Timer Count
  push_u32_le!(mut buf, 96_u32)                    # Platform Timer Offset
  patch_acpi_checksum!(mut buf)
  buf
end

# Builds ACPI 6.4 MADT with GICD (24B), GICR (16B), and N * GICC (80B each).
pub def build_acpi_madt_gicv3(layout: Arm64MachineLayout) -> Array[UInt8]
  total_len = 44_u32 + 24_u32 + 16_u32 + (layout.vcpu_count * 80_u32)
  mut buf = Array[UInt8].new
  push_acpi_header!(mut buf, "APIC", total_len, 5_u8)
  push_u32_le!(mut buf, 0_u32) # Local Interrupt Controller Address (unused on ARM64)
  push_u32_le!(mut buf, 0_u32) # Flags

  # GICD structure (type 0x0C, length 24)
  buf.push!(0x0C_u8)
  buf.push!(24_u8)
  push_u16_le!(mut buf, 0_u16)
  push_u32_le!(mut buf, 0_u32) # GIC ID
  push_u64_le!(mut buf, layout.gicd_base)
  push_u32_le!(mut buf, 0_u32) # System Vector Base
  buf.push!(3_u8)              # GIC Version = 3
  buf.push!(0_u8)
  buf.push!(0_u8)
  buf.push!(0_u8)

  # GICR structure (type 0x0E, length 16)
  buf.push!(0x0E_u8)
  buf.push!(16_u8)
  push_u16_le!(mut buf, 0_u16)
  push_u64_le!(mut buf, layout.gicr_base)
  push_u32_le!(mut buf, (layout.vcpu_count.to_u64 * ARM64_GICR_STRIDE).to_u32)

  # GICC entries (type 0x0B, length 80 each)
  c = 0_u32
  while c < layout.vcpu_count
    buf.push!(0x0B_u8)
    buf.push!(80_u8)
    push_u16_le!(mut buf, 0_u16)
    push_u32_le!(mut buf, c)     # CPU Interface Number
    push_u32_le!(mut buf, c)     # ACPI Processor UID
    push_u32_le!(mut buf, 1_u32) # Flags: Enabled
    push_u32_le!(mut buf, 0_u32) # Parking Protocol Version
    push_u32_le!(mut buf, 23_u32) # Performance Interrupt GSIV (PMU PPI)
    push_u64_le!(mut buf, 0_u64) # Parked Address
    push_u64_le!(mut buf, 0_u64) # Physical Base Address (unused in GICv3 sysreg mode)
    push_u64_le!(mut buf, 0_u64) # GICV
    push_u64_le!(mut buf, 0_u64) # GICH
    push_u32_le!(mut buf, 25_u32) # VGIC Maintenance Interrupt
    gicr_addr = if c < 512_u32 then arm64_gicr_base(c) else layout.gicr_base end
    push_u64_le!(mut buf, gicr_addr)
    push_u64_le!(mut buf, c.to_u64) # MPIDR
    buf.push!(0_u8)              # Processor Power Efficiency Class
    buf.push!(0_u8)
    push_u16_le!(mut buf, 0_u16)
    c += 1_u32
  end

  patch_acpi_checksum!(mut buf)
  buf
end
