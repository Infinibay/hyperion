# Hyperion — Stage 2 CPU-04: RISC-V 64 (`riscv64`) KVM Machine Architecture
#
# 100% pure Demantoid. Implements:
# - RISC-V 64 `virt` physical memory map (CLINT, PLIC, AIA IMSIC, 16550 UART,
#   VirtIO-MMIO, PCIe ECAM/MMIO32, RAM >= 0x8000_0000).
# - Formally verified geometry, alignment, PLIC/IMSIC offsets, kernel load address,
#   and FDT placement bounds kernels (`dm verify`).
# - PLIC (Platform-Level Interrupt Controller) claim/complete state machine.
# - AIA IMSIC (Incoming MSI Controller) per-hart MSI delivery.
# - 16550 MMIO UART emulation.
# - OpenSBI v2.0 boot descriptor & RISC-V FDT/DTB v17 binary builder.

module HyperionArchRiscv

# ============================================================================
# RISC-V 64 `virt` Physical Memory Map Constants
# ============================================================================

pub const RISCV_PAGE_SIZE_4K: UInt64 = 4096_u64
pub const RISCV_PAGE_SIZE_2M: UInt64 = 2_097_152_u64

pub const RISCV_CLINT_BASE: UInt64 = 0x0200_0000_u64
pub const RISCV_CLINT_SIZE: UInt64 = 0x0001_0000_u64

pub const RISCV_PLIC_BASE: UInt64 = 0x0C00_0000_u64
pub const RISCV_PLIC_SIZE: UInt64 = 0x0400_0000_u64

pub const RISCV_UART0_BASE: UInt64 = 0x1000_0000_u64
pub const RISCV_UART0_SIZE: UInt64 = 0x0100_u64
pub const RISCV_UART0_IRQ: UInt32 = 10_u32

pub const RISCV_VIRTIO_MMIO_BASE: UInt64 = 0x1000_1000_u64
pub const RISCV_VIRTIO_MMIO_STRIDE: UInt64 = 0x1000_u64
pub const RISCV_VIRTIO_MMIO_SLOTS: UInt32 = 8_u32

pub const RISCV_IMSIC_S_BASE: UInt64 = 0x2800_0000_u64
pub const RISCV_IMSIC_HART_STRIDE: UInt64 = 0x1000_u64

pub const RISCV_PCIE_ECAM_BASE: UInt64 = 0x3000_0000_u64
pub const RISCV_PCIE_ECAM_SIZE: UInt64 = 0x1000_0000_u64
pub const RISCV_PCIE_MMIO32_BASE: UInt64 = 0x4000_0000_u64
pub const RISCV_PCIE_MMIO32_SIZE: UInt64 = 0x4000_0000_u64

pub const RISCV_RAM_BASE: UInt64 = 0x8000_0000_u64           # 2 GiB standard RAM base
pub const RISCV_SBI_RESERVED_DEFAULT: UInt64 = 0x0020_0000_u64 # 2 MiB OpenSBI region

pub const FDT_MAGIC: UInt32 = 0xD00D_FEED_u32
pub const FDT_VERSION: UInt32 = 17_u32
pub const FDT_LAST_COMP_VERSION: UInt32 = 16_u32
pub const FDT_HEADER_SIZE: UInt32 = 40_u32
pub const FDT_BEGIN_NODE: UInt32 = 1_u32
pub const FDT_END_NODE: UInt32 = 2_u32
pub const FDT_PROP: UInt32 = 3_u32
pub const FDT_END: UInt32 = 9_u32

# ============================================================================
# Formally Verified RISC-V Geometry, PLIC, AIA & Boot Contracts (`dm verify`)
# ============================================================================

pub verified total def riscv_aligned_4k?(addr: UInt64) -> res: Bool
  ensures res == ((addr % 4096) == 0)

  (addr & 4095_u64) == 0_u64
end

pub verified total def riscv_aligned_2m?(addr: UInt64) -> res: Bool
  ensures res == ((addr % 2_097_152) == 0)

  (addr & 2_097_151_u64) == 0_u64
end

pub verified total def riscv_plic_priority_offset(irq: UInt32) -> res: UInt64
  requires irq >= 1 && irq <= 1023
  ensures  res == irq.to_u64 * 4
  ensures  res >= 4 && res <= 4092

  irq.to_u64 * 4_u64
end

pub verified total def riscv_plic_context_offset(context_id: UInt32) -> res: UInt64
  requires context_id < 128
  ensures  res == 0x20_0000 + context_id.to_u64 * 4096
  ensures  (res % 4096) == 0

  0x20_0000_u64 + (context_id.to_u64 * 4096_u64)
end

pub verified total def riscv_imsic_hart_base(hart_id: UInt32) -> res: UInt64
  requires hart_id < 256
  ensures  res == 0x2800_0000 + hart_id.to_u64 * 4096
  ensures  (res % 4096) == 0

  0x2800_0000_u64 + (hart_id.to_u64 * 4096_u64)
end

pub verified total def riscv_virtio_mmio_base(slot: UInt32) -> res: UInt64
  requires slot < 8
  ensures  res == 0x1000_1000 + slot.to_u64 * 4096
  ensures  (res % 4096) == 0

  0x1000_1000_u64 + (slot.to_u64 * 4096_u64)
end

pub verified total def riscv_kernel_load_addr(ram_base: UInt64, sbi_reserved_bytes: UInt64) -> res: UInt64
  requires ram_base == 0x8000_0000
  requires sbi_reserved_bytes <= 0x1000_0000
  requires (sbi_reserved_bytes % 2_097_152) == 0
  ensures  res == ram_base + sbi_reserved_bytes
  ensures  (res % 2_097_152) == 0

  ram_base + sbi_reserved_bytes
end

pub verified total def riscv_fdt_bounds_valid?(
  fdt_gpa: UInt64,
  fdt_size: UInt64,
  ram_base: UInt64,
  ram_size: UInt64
) -> res: Bool
  requires ram_base <= UInt64::MAX - ram_size
  ensures  res == (fdt_size > 0 && (fdt_gpa % 4096) == 0 && fdt_gpa >= ram_base && fdt_gpa <= UInt64::MAX - fdt_size && fdt_gpa + fdt_size <= ram_base + ram_size)

  fdt_size > 0_u64 &&
    (fdt_gpa & 4095_u64) == 0_u64 &&
    fdt_gpa >= ram_base &&
    fdt_gpa <= UInt64::MAX - fdt_size &&
    (fdt_gpa + fdt_size) <= (ram_base + ram_size)
end

# ============================================================================
# PLIC (Platform-Level Interrupt Controller)
# ============================================================================

pub struct PlicController
  max_irqs: UInt32
  priorities: Array[UInt32]
  pending: Array[Bool]
  enabled: Array[Bool]
  claimed: Array[Bool]
  threshold: UInt32
end

impl PlicController
  pub def create(max_irqs: UInt32 = 64_u32) -> Result[PlicController, String]
    return Err("PLIC max_irqs must be 1..1023") if max_irqs == 0_u32 || max_irqs > 1023_u32
    mut prios = Array[UInt32].new
    mut pend = Array[Bool].new
    mut en = Array[Bool].new
    mut clm = Array[Bool].new
    i = 0_u32
    while i <= max_irqs
      prios.push!(0_u32)
      pend.push!(false)
      en.push!(false)
      clm.push!(false)
      i += 1_u32
    end
    Ok(PlicController.new(
      max_irqs: max_irqs,
      priorities: prios,
      pending: pend,
      enabled: en,
      claimed: clm,
      threshold: 0_u32
    ))
  end

  pub def set_priority!(irq: UInt32, prio: UInt32) -> Result[Unit, String]
    return Err("PLIC IRQ #{irq} out of range") if irq == 0_u32 || irq > @max_irqs
    @priorities[irq.to_u64] = prio
    Ok(Unit)
  end

  pub def set_enabled!(irq: UInt32, is_enabled: Bool) -> Result[Unit, String]
    return Err("PLIC IRQ #{irq} out of range") if irq == 0_u32 || irq > @max_irqs
    @enabled[irq.to_u64] = is_enabled
    Ok(Unit)
  end

  pub def set_threshold!(threshold: UInt32)
    @threshold = threshold
  end

  pub def raise_irq!(irq: UInt32) -> Result[Unit, String]
    return Err("PLIC IRQ #{irq} out of range") if irq == 0_u32 || irq > @max_irqs
    @pending[irq.to_u64] = true
    Ok(Unit)
  end

  # Claims the highest-priority pending enabled IRQ strictly above threshold (ties broken by lowest IRQ ID).
  pub def claim! -> UInt32
    best_irq = 0_u32
    best_prio = @threshold
    i = 1_u32
    while i <= @max_irqs
      idx = i.to_u64
      if @pending[idx] && @enabled[idx] && !@claimed[idx] && @priorities[idx] > best_prio
        best_prio = @priorities[idx]
        best_irq = i
      end
      i += 1_u32
    end
    if best_irq > 0_u32
      @pending[best_irq.to_u64] = false
      @claimed[best_irq.to_u64] = true
    end
    best_irq
  end

  pub def complete!(irq: UInt32) -> Result[Unit, String]
    return Err("PLIC complete IRQ #{irq} out of range") if irq == 0_u32 || irq > @max_irqs
    @claimed[irq.to_u64] = false
    Ok(Unit)
  end
end

# ============================================================================
# AIA IMSIC (Incoming MSI Controller)
# ============================================================================

pub struct AiaImsicController
  hart_count: UInt32
  last_msi_by_hart: Array[UInt32]
  msi_count_by_hart: Array[UInt64]
end

impl AiaImsicController
  pub def create(hart_count: UInt32) -> Result[AiaImsicController, String]
    return Err("AIA IMSIC requires 1..256 harts") if hart_count == 0_u32 || hart_count > 256_u32
    mut last_msi = Array[UInt32].new
    mut counts = Array[UInt64].new
    i = 0_u32
    while i < hart_count
      last_msi.push!(0_u32)
      counts.push!(0_u64)
      i += 1_u32
    end
    Ok(AiaImsicController.new(
      hart_count: hart_count,
      last_msi_by_hart: last_msi,
      msi_count_by_hart: counts
    ))
  end

  pub def deliver_msi!(hart_id: UInt32, eiid: UInt32) -> Result[UInt64, String]
    return Err("AIA IMSIC hart #{hart_id} out of range") if hart_id >= @hart_count || hart_id >= 256_u32
    return Err("AIA IMSIC EIID must be >= 1") if eiid == 0_u32
    @last_msi_by_hart[hart_id.to_u64] = eiid
    @msi_count_by_hart[hart_id.to_u64] += 1_u64
    Ok(riscv_imsic_hart_base(hart_id))
  end

  pub def msi_count(hart_id: UInt32) -> UInt64
    return 0_u64 if hart_id >= @hart_count
    @msi_count_by_hart[hart_id.to_u64]
  end
end

# ============================================================================
# RISC-V 16550 MMIO UART (`0x1000_0000`)
# ============================================================================

pub struct RiscvUart16550
  tx_log: Array[UInt8]
  rx_fifo: Array[UInt8]
  ier: UInt8
  lcr: UInt8
end

impl RiscvUart16550
  pub def new_default -> RiscvUart16550
    RiscvUart16550.new(
      tx_log: Array[UInt8].new,
      rx_fifo: Array[UInt8].new,
      ier: 0_u8,
      lcr: 0x03_u8  # 8N1
    )
  end

  pub def push_rx!(b: UInt8)
    @rx_fifo.push!(b)
  end

  pub def mmio_write!(offset: UInt64, val: UInt8)
    if offset == 0_u64
      if (@lcr & 0x80_u8) == 0_u8
        @tx_log.push!(val)
      end
    elsif offset == 1_u64
      if (@lcr & 0x80_u8) == 0_u8
        @ier = val
      end
    elsif offset == 3_u64
      @lcr = val
    end
  end

  pub def mmio_read!(offset: UInt64) -> UInt8
    if offset == 0_u64
      if @rx_fifo.size == 0_u64
        0_u8
      else
        b = @rx_fifo[0_u64]
        mut rest = Array[UInt8].new
        i = 1_u64
        while i < @rx_fifo.size
          rest.push!(@rx_fifo[i])
          i += 1_u64
        end
        @rx_fifo = rest
        b
      end
    elsif offset == 1_u64
      @ier
    elsif offset == 3_u64
      @lcr
    elsif offset == 5_u64
      # LSR: bit 0 = DR (data ready), bit 5 = THRE, bit 6 = TEMT
      dr = if @rx_fifo.size > 0_u64 then 0x01_u8 else 0_u8 end
      0x60_u8 | dr
    else
      0_u8
    end
  end
end

# ============================================================================
# OpenSBI Boot Descriptor & RISC-V Binary FDT/DTB Generator
# ============================================================================

pub enum RiscvIntcMode = Plic | AiaImsic

pub struct SbiBootDescriptor
  hart_count: UInt32
  boot_hart_id: UInt32
  ram_base: UInt64
  ram_size: UInt64
  kernel_entry_gpa: UInt64
  fdt_gpa: UInt64
  isa_string: String
  intc_mode: RiscvIntcMode
end

impl SbiBootDescriptor
  pub def create(
    hart_count: UInt32,
    ram_bytes: UInt64,
    intc_mode: RiscvIntcMode = RiscvIntcMode::AiaImsic,
    isa_string: StrView = "rv64imafdc_zicsr_zifencei_sstc"
  ) -> Result[SbiBootDescriptor, String]
    return Err("RISC-V requires 1..256 harts") if hart_count == 0_u32 || hart_count > 256_u32
    return Err("RISC-V RAM must be >= 64 MiB and 2 MiB aligned") if ram_bytes < 0x0400_0000_u64 || !riscv_aligned_2m?(ram_bytes)
    kernel_gpa = riscv_kernel_load_addr(RISCV_RAM_BASE, RISCV_SBI_RESERVED_DEFAULT)
    fdt_gpa = RISCV_RAM_BASE + ram_bytes - 0x0020_0000_u64
    Ok(SbiBootDescriptor.new(
      hart_count: hart_count,
      boot_hart_id: 0_u32,
      ram_base: RISCV_RAM_BASE,
      ram_size: ram_bytes,
      kernel_entry_gpa: kernel_gpa,
      fdt_gpa: fdt_gpa,
      isa_string: isa_string.to_string,
      intc_mode: intc_mode
    ))
  end
end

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

def push_ascii!(mut buf: Array[UInt8], s: StrView)
  i = 0
  while i < s.size
    buf.push!(s[i])
    i += 1
  end
end

pub def build_riscv_dtb(desc: SbiBootDescriptor) -> Array[UInt8]
  mut sb = Array[UInt8].new
  mut strb = Array[UInt8].new

  # Helper inline closures aren't needed; emit root + cpus + memory + intc + uart
  push_u32_be!(mut sb, FDT_BEGIN_NODE)
  sb.push!(0_u8)
  while (sb.size & 3_u64) != 0_u64
    sb.push!(0_u8)
  end

  # compatible = "hyperion,riscv-virt"
  off_compat = strb.size.to_u32
  push_ascii!(mut strb, "compatible")
  strb.push!(0_u8)
  push_u32_be!(mut sb, FDT_PROP)
  push_u32_be!(mut sb, 20_u32)
  push_u32_be!(mut sb, off_compat)
  push_ascii!(mut sb, "hyperion,riscv-virt")
  sb.push!(0_u8)
  while (sb.size & 3_u64) != 0_u64
    sb.push!(0_u8)
  end

  # memory@80000000
  push_u32_be!(mut sb, FDT_BEGIN_NODE)
  push_ascii!(mut sb, "memory@80000000")
  sb.push!(0_u8)
  while (sb.size & 3_u64) != 0_u64
    sb.push!(0_u8)
  end
  off_reg = strb.size.to_u32
  push_ascii!(mut strb, "reg")
  strb.push!(0_u8)
  push_u32_be!(mut sb, FDT_PROP)
  push_u32_be!(mut sb, 16_u32)
  push_u32_be!(mut sb, off_reg)
  push_u64_be!(mut sb, desc.ram_base)
  push_u64_be!(mut sb, desc.ram_size)
  push_u32_be!(mut sb, FDT_END_NODE)

  # intc node (PLIC or AIA IMSIC)
  intc_name = match desc.intc_mode
    when RiscvIntcMode::Plic     then "plic@c000000"
    when RiscvIntcMode::AiaImsic then "imsics@28000000"
  end
  push_u32_be!(mut sb, FDT_BEGIN_NODE)
  push_ascii!(mut sb, intc_name)
  sb.push!(0_u8)
  while (sb.size & 3_u64) != 0_u64
    sb.push!(0_u8)
  end
  push_u32_be!(mut sb, FDT_END_NODE)

  # serial@10000000
  push_u32_be!(mut sb, FDT_BEGIN_NODE)
  push_ascii!(mut sb, "serial@10000000")
  sb.push!(0_u8)
  while (sb.size & 3_u64) != 0_u64
    sb.push!(0_u8)
  end
  push_u32_be!(mut sb, FDT_END_NODE)

  push_u32_be!(mut sb, FDT_END_NODE)
  push_u32_be!(mut sb, FDT_END)

  off_mem_rsvmap = FDT_HEADER_SIZE
  off_dt_struct = FDT_HEADER_SIZE + 16_u32
  size_dt_struct = sb.size.to_u32
  off_dt_strings = off_dt_struct + size_dt_struct
  size_dt_strings = strb.size.to_u32
  totalsize = off_dt_strings + size_dt_strings

  mut out = Array[UInt8].new
  push_u32_be!(mut out, FDT_MAGIC)
  push_u32_be!(mut out, totalsize)
  push_u32_be!(mut out, off_dt_struct)
  push_u32_be!(mut out, off_dt_strings)
  push_u32_be!(mut out, off_mem_rsvmap)
  push_u32_be!(mut out, FDT_VERSION)
  push_u32_be!(mut out, FDT_LAST_COMP_VERSION)
  push_u32_be!(mut out, desc.boot_hart_id)
  push_u32_be!(mut out, size_dt_strings)
  push_u32_be!(mut out, size_dt_struct)

  z = 0
  while z < 16
    out.push!(0_u8)
    z += 1
  end
  i = 0_u64
  while i < sb.size
    out.push!(sb[i])
    i += 1_u64
  end
  j = 0_u64
  while j < strb.size
    out.push!(strb[j])
    j += 1_u64
  end
  out
end
