# Hyperion — Stage 2 CPU-04 Multi-Architecture (ARM64 + RISC-V) RSpec BDD Suite
#
# Covers:
# - ARM64 (`aarch64`): verified address/alignment/GICR/SPI/ECAM/FDT kernels, GICv3 controller,
#   PL011 UART MMIO, FDT/DTB v17 binary builder & verifier, ACPI 6.4 GTDT + MADT-GICC checksums=0,
#   UEFI AA64 flash/RAM layout.
# - RISC-V 64 (`riscv64`): verified geometry/PLIC/IMSIC/kernel-load/FDT bounds kernels,
#   PLIC claim/complete priority routing, AIA IMSIC MSI delivery, 16550 MMIO UART,
#   OpenSBI boot descriptor & RISC-V FDT/DTB binary generator.

module HyperionMultiArchSpec

import std.test
import src.arch_arm64 as arm64
import src.arch_riscv as riscv

# ============================================================================
# Compile-Time Trait Double for Multi-Arch Boot Loader
# ============================================================================

trait ArchBootLoader
  def load_firmware(gpa: UInt64, size_bytes: UInt64) -> Result[Bool, String]
  def write_dtb(gpa: UInt64, dtb_len: UInt64) -> Result[Unit, String]
end

def stage_arm64_boot[L: ArchBootLoader](
  loader: L,
  layout: arm64.Arm64MachineLayout,
  dtb: Array[UInt8]
) -> Result[UInt64, String]
  ok = try loader.load_firmware(layout.flash0_base, arm64.ARM64_FLASH0_SIZE)
  return Err("UEFI AA64 flash load failed") unless ok
  _ = try loader.write_dtb(layout.dtb_gpa, dtb.size)
  Ok(layout.dtb_gpa)
end

# ============================================================================
# Typed Factory for Multi-Arch VM Topology Fixtures
# ============================================================================

struct MultiArchVmFixture
  name: String
  vcpus: UInt32
  ram_bytes: UInt64
end

#[cfg(test)]
factory MultiArchVmFixture do
  sequence(:name) { |n| "multiarch-vm-#{n}" }
  vcpus 4_u32
  ram_bytes 1_073_741_824_u64

  trait :large_smp do
    vcpus 16_u32
    ram_bytes 4_294_967_296_u64
  end
end

# ============================================================================
# ARM64 (`aarch64`) Specs
# ============================================================================

#[cfg(test)]
describe "CPU-04 ARM64 (aarch64) KVM Machine Architecture" do
  context "verified address, alignment, GICv3, and ECAM kernels" do
    it "proves 4K/64K alignment, GICR stride, SPI->INTID mapping, and ECAM BDF bounds" do
      expect(arm64.arm64_aligned_4k?(arm64.ARM64_RAM_BASE)).to_be_true
      expect(arm64.arm64_aligned_64k?(arm64.ARM64_GICD_BASE)).to_be_true
      expect(arm64.arm64_aligned_64k?(0x0800_1000_u64)).to_be_false
      expect(arm64.arm64_gicr_base(0_u32)).to_eq(0x080A_0000_u64)
      expect(arm64.arm64_gicr_base(4_u32)).to_eq(0x0812_0000_u64)
      expect(arm64.arm64_spi_to_intid(arm64.ARM64_PL011_SPI)).to_eq(33_u32)
      expect(arm64.arm64_virtio_mmio_base(0_u32)).to_eq(0x0A00_0000_u64)
      expect(arm64.arm64_virtio_mmio_base(3_u32)).to_eq(0x0A00_0600_u64)
      expect(arm64.arm64_ram_end(1_073_741_824_u64)).to_eq(0x8000_0000_u64)
      expect(arm64.arm64_ecam_addr(0_u8, 1_u8, 0_u8, 0_u16)).to_eq(0x40_1000_8000_u64)
      expect(arm64.fdt_align4(5_u32)).to_eq(8_u32)
    end
  end

  context "GICv3 controller and PL011 UART MMIO" do
    it "routes SPIs to target vCPUs and delivers PL011 TX/RX with PrimeCell IDs" do
      gic_res = arm64.GicV3Controller.create(4_u32, max_spis: 64_u32)
      expect(gic_res.ok?).to_be_true
      mut gic = gic_res.unwrap
      expect(gic.gicr_region_size).to_eq(4_u64 * arm64.ARM64_GICR_STRIDE)
      expect(gic.mmio_read_gicd(0xFFE8_u64)).to_eq(0x30_u32)

      expect(gic.enable_spi!(1_u32, 2_u32)).to_be_ok_eq(33_u32)
      raised = gic.raise_spi!(1_u32)
      expect(raised.ok?).to_be_true
      expect(raised.unwrap).to_be_some_eq(2_u32)
      expect(gic.acknowledge_highest_for_vcpu!(0_u32).none?).to_be_true
      expect(gic.acknowledge_highest_for_vcpu!(2_u32)).to_be_some_eq(33_u32)
      expect(gic.acknowledge_highest_for_vcpu!(2_u32).none?).to_be_true

      mut uart = arm64.Pl011Uart.new_enabled
      expect(uart.mmio_read!(0xFF0_u64)).to_eq(0x0D_u32)
      expect(uart.mmio_read!(0xFFC_u64)).to_eq(0xB1_u32)
      uart.mmio_write!(0x038_u64, 0x10_u32)  # Unmask RX interrupt
      expect(uart.irq_asserted?).to_be_false
      uart.push_rx_byte!(0x41_u8)
      expect(uart.irq_asserted?).to_be_true
      expect(uart.mmio_read!(0x000_u64)).to_eq(0x41_u32)
      expect(uart.irq_asserted?).to_be_false
      uart.mmio_write!(0x000_u64, 0x48_u32)  # 'H'
      expect(uart.tx_log.size).to_eq(1_u64)
    end
  end

  context "FDT/DTB v17, ACPI GTDT/MADT, and UEFI AA64 boot staging" do
    it "builds valid FDT binary, 0-checksum ACPI GTDT & MADT-GICC tables, and stages boot via mock" do
      Factory.reset_sequences!
      fx = Factory.build(MultiArchVmFixture)
      layout_res = arm64.Arm64MachineLayout.create(fx.vcpus, fx.ram_bytes)
      expect(layout_res.ok?).to_be_true
      layout = layout_res.unwrap

      dtb = arm64.build_arm64_dtb(layout)
      parsed_res = arm64.verify_fdt_binary(dtb)
      expect(parsed_res.ok?).to_be_true
      parsed = parsed_res.unwrap
      expect(parsed.magic).to_eq(arm64.FDT_MAGIC)
      expect(parsed.version).to_eq(17_u32)
      expect(parsed.totalsize.to_u64).to_eq(dtb.size)

      gtdt = arm64.build_acpi_gtdt
      expect(gtdt.size).to_eq(96_u64)
      expect(arm64.acpi_table_checksum(gtdt)).to_eq(0_u8)

      madt = arm64.build_acpi_madt_gicv3(layout)
      expect(madt.size).to_eq(44_u64 + 24_u64 + 16_u64 + (4_u64 * 80_u64))
      expect(arm64.acpi_table_checksum(madt)).to_eq(0_u8)

      loader = mock(ArchBootLoader) do |m|
        m.expect(:load_firmware).with(arm64.ARM64_FLASH0_BASE, arm64.ARM64_FLASH0_SIZE).once.and_return(Ok(true))
        m.expect(:write_dtb).with(layout.dtb_gpa, dtb.size).once.and_return(Ok(Unit))
      end
      expect(stage_arm64_boot(loader, layout, dtb)).to_be_ok_eq(layout.dtb_gpa)
    end
  end
end

# ============================================================================
# RISC-V 64 (`riscv64`) Specs
# ============================================================================

#[cfg(test)]
describe "CPU-04 RISC-V 64 (riscv64) KVM Machine Architecture" do
  context "verified geometry, PLIC/IMSIC offsets, and kernel load alignment" do
    it "proves 4K/2M alignment, PLIC/AIA addresses, VirtIO-MMIO slots, and FDT bounds" do
      expect(riscv.riscv_aligned_4k?(riscv.RISCV_UART0_BASE)).to_be_true
      expect(riscv.riscv_aligned_2m?(riscv.RISCV_RAM_BASE)).to_be_true
      expect(riscv.riscv_plic_priority_offset(10_u32)).to_eq(40_u64)
      expect(riscv.riscv_plic_context_offset(1_u32)).to_eq(0x20_1000_u64)
      expect(riscv.riscv_imsic_hart_base(3_u32)).to_eq(0x2800_3000_u64)
      expect(riscv.riscv_virtio_mmio_base(2_u32)).to_eq(0x1000_3000_u64)
      expect(riscv.riscv_kernel_load_addr(riscv.RISCV_RAM_BASE, riscv.RISCV_SBI_RESERVED_DEFAULT)).to_eq(0x8020_0000_u64)
      expect(riscv.riscv_fdt_bounds_valid?(0x8FE0_0000_u64, 4096_u64, riscv.RISCV_RAM_BASE, 0x1000_0000_u64)).to_be_true
      expect(riscv.riscv_fdt_bounds_valid?(0x9000_0000_u64, 4096_u64, riscv.RISCV_RAM_BASE, 0x1000_0000_u64)).to_be_false
    end
  end

  context "PLIC claim/complete, AIA IMSIC MSI delivery, and 16550 UART" do
    it "arbitrates PLIC priorities, delivers AIA MSIs, and emulates 16550 UART TX/RX" do
      plic_res = riscv.PlicController.create(32_u32)
      expect(plic_res.ok?).to_be_true
      mut plic = plic_res.unwrap

      expect(plic.set_priority!(10_u32, 3_u32).ok?).to_be_true
      expect(plic.set_priority!(12_u32, 7_u32).ok?).to_be_true
      expect(plic.set_enabled!(10_u32, true).ok?).to_be_true
      expect(plic.set_enabled!(12_u32, true).ok?).to_be_true
      expect(plic.raise_irq!(10_u32).ok?).to_be_true
      expect(plic.raise_irq!(12_u32).ok?).to_be_true

      # Higher priority IRQ 12 must be claimed first, then IRQ 10
      expect(plic.claim!).to_eq(12_u32)
      expect(plic.claim!).to_eq(10_u32)
      expect(plic.claim!).to_eq(0_u32)
      expect(plic.complete!(12_u32).ok?).to_be_true

      aia_res = riscv.AiaImsicController.create(4_u32)
      expect(aia_res.ok?).to_be_true
      mut aia = aia_res.unwrap
      expect(aia.deliver_msi!(2_u32, 42_u32)).to_be_ok_eq(0x2800_2000_u64)
      expect(aia.msi_count(2_u32)).to_eq(1_u64)
      expect(aia.deliver_msi!(2_u32, 0_u32).err?).to_be_true

      mut uart = riscv.RiscvUart16550.new_default
      uart.mmio_write!(0_u64, 0x52_u8)  # 'R'
      expect(uart.tx_log.size).to_eq(1_u64)
      uart.push_rx!(0x56_u8)            # 'V'
      expect(uart.mmio_read!(5_u64)).to_eq(0x61_u8)  # THRE|TEMT|DR
      expect(uart.mmio_read!(0_u64)).to_eq(0x56_u8)
      expect(uart.mmio_read!(5_u64)).to_eq(0x60_u8)  # THRE|TEMT
    end
  end

  context "OpenSBI boot descriptor and RISC-V FDT binary" do
    it "builds a valid FDT binary for large SMP RISC-V guests" do
      fx = MultiArchVmFixture.factory(:large_smp)
      desc_res = riscv.SbiBootDescriptor.create(fx.vcpus, fx.ram_bytes, intc_mode: riscv.RiscvIntcMode::AiaImsic)
      expect(desc_res.ok?).to_be_true
      desc = desc_res.unwrap
      expect(desc.kernel_entry_gpa).to_eq(0x8020_0000_u64)

      dtb = riscv.build_riscv_dtb(desc)
      parsed_res = arm64.verify_fdt_binary(dtb)
      expect(parsed_res.ok?).to_be_true
      expect(parsed_res.unwrap.magic).to_eq(riscv.FDT_MAGIC)
      expect(riscv.riscv_fdt_bounds_valid?(desc.fdt_gpa, dtb.size, desc.ram_base, desc.ram_size)).to_be_true
    end
  end
end
