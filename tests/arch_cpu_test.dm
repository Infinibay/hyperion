# Hyperion — Advanced CPU, ARM64 & RISC-V Architecture Comprehensive Test Suite
#
# Covers:
#   - src/cpu_advanced.dm : Verified CPUID/NUMA/SLIT/hotplug/steal-time kernels, CpuFeatureProfile
#                           (v2/v3/v4/EPYC/SapphireRapids/HostPassthrough), SRAT & SLIT ACPI
#                           builders + checksums, mbind planner, CpuHotplugController + GED AML,
#                           NestedVirtState (VMX/eVMCS & SVM), VpmuEventFilter, PvClockStealState
#   - src/arch_arm64.dm   : Verified GICR/SPI/MMIO/RAM/ECAM/FDT kernels, GicV3Controller,
#                           Pl011Uart TX/RX/IRQ, Arm64MachineLayout, FdtBuilder + build_arm64_dtb
#                           + verify_fdt_binary, ACPI GTDT & MADT GICv3 builders
#   - src/arch_riscv.dm   : Verified PLIC/IMSIC/MMIO/SBI/FDT kernels, PlicController priority/
#                           claim/complete, AiaImsicController MSI delivery, RiscvUart16550 TX/RX,
#                           SbiBootDescriptor & build_riscv_dtb (PLIC & AIA/IMSIC modes)

module HyperionArchCpuTest

import std.test as test
import src.cpu_advanced as cpu_adv
import src.arch_arm64 as arm64
import src.arch_riscv as riscv

# ============================================================================
# 1. cpu_advanced.dm
# ============================================================================

def test_cpu_advanced!
  # Verified kernels
  test.eq!(cpu_adv.cpuid_mask_features(0xFFFF_u32, 0x0F0F_u32), 0x0F0F_u32)
  assert(cpu_adv.numa_distance_valid?(0_u32, 0_u32, 10_u8))
  assert(!cpu_adv.numa_distance_valid?(0_u32, 0_u32, 20_u8))
  assert(cpu_adv.numa_distance_valid?(0_u32, 1_u32, 20_u8))
  test.eq!(cpu_adv.slit_table_size(2_u64), 48_u64)
  assert(cpu_adv.vcpu_hotplug_bounds_valid?(2_u32, 8_u32))
  assert(!cpu_adv.vcpu_hotplug_bounds_valid?(8_u32, 4_u32))
  test.eq!(cpu_adv.steal_time_delta(100_u64, 250_u64), 150_u64)

  # CpuFeatureProfile masking across levels
  p_v2 = cpu_adv.CpuFeatureProfile.for_kind(cpu_adv.CpuProfileKind::X86_64_V2)
  p_v3 = cpu_adv.CpuFeatureProfile.for_kind(cpu_adv.CpuProfileKind::X86_64_V3)
  p_v4 = cpu_adv.CpuFeatureProfile.for_kind(cpu_adv.CpuProfileKind::X86_64_V4)
  p_host = cpu_adv.CpuFeatureProfile.for_kind(cpu_adv.CpuProfileKind::HostPassthrough)
  assert(p_v2.migratable)
  assert(p_v3.migratable)
  assert(!p_host.migratable)
  # v2 masks off AVX2, v3 keeps AVX2, v4 keeps AVX512F
  all_ebx7 = cpu_adv.CPUID_7_EBX_AVX2 | cpu_adv.CPUID_7_EBX_AVX512F
  test.eq!(p_v2.apply_leaf7_ebx(all_ebx7), 0_u32)
  test.eq!(p_v3.apply_leaf7_ebx(all_ebx7), cpu_adv.CPUID_7_EBX_AVX2)
  test.eq!(p_v4.apply_leaf7_ebx(all_ebx7), all_ebx7)

  # Virtual NUMA: SRAT + SLIT ACPI tables & checksums + mbind planner
  mut apics0 = Array[UInt32].new
  apics0.push!(0_u32)
  apics0.push!(1_u32)
  mut apics1 = Array[UInt32].new
  apics1.push!(2_u32)
  apics1.push!(3_u32)
  mut nodes = Array[cpu_adv.NumaNodeSpec].new
  nodes.push!(cpu_adv.NumaNodeSpec.new(
    node_id: 0_u32, host_numa_node: 0_u32,
    mem_base: 0_u64, mem_size: 2_147_483_648_u64,
    apic_ids: apics0, mbind_policy: cpu_adv.MPOL_BIND
  ))
  nodes.push!(cpu_adv.NumaNodeSpec.new(
    node_id: 1_u32, host_numa_node: 1_u32,
    mem_base: 0x1_0000_0000_u64, mem_size: 2_147_483_648_u64,
    apic_ids: apics1, mbind_policy: cpu_adv.MPOL_BIND
  ))
  srat = cpu_adv.build_srat_table(nodes)
  assert(srat.size >= 48_u64)
  assert(cpu_adv.verify_acpi_table_checksum?(srat))
  slit = match cpu_adv.build_slit_table(2_u64, 21_u8)
    when Ok(t) then t
    when Err(_) then assert(false); return
  end
  assert(cpu_adv.verify_acpi_table_checksum?(slit))
  plan = cpu_adv.plan_numa_mbind(nodes)
  test.eq!(plan.size, 2_u64)
  test.eq!(plan[1].host_node, 1_u32)

  # CpuHotplugController + GED AML
  mut hp = match cpu_adv.CpuHotplugController.create(2_u32, 4_u32, 9_u32)
    when Ok(c) then c
    when Err(_) then assert(false); return
  end
  test.eq!(hp.online_count, 2_u32)
  assert(hp.hot_add!(2_u32).ok?)
  test.eq!(hp.online_count, 3_u32)
  assert(hp.request_hot_remove!(2_u32).ok?)
  assert(hp.complete_eject!(2_u32).ok?)
  test.eq!(hp.online_count, 2_u32)
  # BSP (vCPU 0) cannot be hot-removed
  assert(hp.request_hot_remove!(0_u32).err?)
  ged = hp.build_ged_aml
  assert(ged.size > 0_u64)

  # Nested virtualization (Intel VMX + eVMCS, AMD SVM)
  vmx = cpu_adv.NestedVirtState.intel_vmx(true)
  assert((vmx.patch_cpuid1_ecx(0_u32) & cpu_adv.CPUID_1_ECX_VMX) != 0_u32)
  assert(vmx.hv_nested_cpuid_eax != 0_u32)
  svm = cpu_adv.NestedVirtState.amd_svm
  assert((svm.patch_ext1_ecx(0_u32) & cpu_adv.CPUID_EXT1_ECX_SVM) != 0_u32)

  # vPMU event filter & PV clock / steal time
  pmu = cpu_adv.VpmuEventFilter.default_safe
  assert(pmu.event_permitted?(0x003C_u64)) # unhalted core cycles
  assert(!pmu.event_permitted?(0xFFFF_u64)) # unknown/denied event
  mut pv = cpu_adv.PvClockStealState.create(0x10000_u64)
  assert((pv.kvm_cpuid_features_eax & cpu_adv.KVM_FEATURE_STEAL_TIME) != 0_u32)
  match pv.record_steal_sample!(5000_u64)
    when Ok(d) then test.eq!(d, 5000_u64)
    when Err(_) then assert(false)
  end
  # Non-monotonic steal sample fails closed
  assert(pv.record_steal_sample!(4000_u64).err?)
  pv.pv_spinlock_kick!
  puts("  [ok] cpu_advanced (CPUID profiles, SRAT/SLIT/mbind, vCPU hotplug+GED, VMX/SVM, vPMU, PV steal)")
end

# ============================================================================
# 2. arch_arm64.dm
# ============================================================================

def test_arch_arm64!
  # Verified kernels
  test.eq!(arm64.arm64_gicr_base(2_u32), 0x080A_0000_u64 + 2_u64 * 0x0002_0000_u64)
  test.eq!(arm64.arm64_spi_to_intid(1_u32), 33_u32)
  test.eq!(arm64.arm64_virtio_mmio_base(3_u32), 0x0A00_0000_u64 + 3_u64 * 512_u64)
  test.eq!(arm64.arm64_ram_end(0x1000_0000_u64), 0x5000_0000_u64)
  test.eq!(arm64.arm64_ecam_addr(0_u8, 1_u8, 0_u8, 0_u16), 0x40_1000_8000_u64)
  test.eq!(arm64.fdt_align4(5_u32), 8_u32)

  # GicV3Controller: SPI enable, route, raise, acknowledge
  mut gic = match arm64.GicV3Controller.create(4_u32, 128_u32)
    when Ok(g) then g
    when Err(_) then assert(false); return
  end
  test.eq!(gic.gicr_region_size, 4_u64 * 0x0002_0000_u64)
  match gic.enable_spi!(16_u32, 2_u32)
    when Ok(intid) then test.eq!(intid, 48_u32)
    when Err(_) then assert(false)
  end
  match gic.raise_spi!(16_u32)
    when Ok(Some(target)) then test.eq!(target, 2_u32)
    when _ then assert(false)
  end
  assert(gic.acknowledge_highest_for_vcpu!(0_u32).none?)
  match gic.acknowledge_highest_for_vcpu!(2_u32)
    when Some(intid) then test.eq!(intid, 48_u32)
    when None then assert(false)
  end
  assert(gic.mmio_read_gicd(0_u64) != 0_u32)

  # PL011 UART TX/RX + IRQ
  mut uart = arm64.Pl011Uart.new_enabled
  uart.mmio_write!(0x038_u64, 0x10_u32) # IMSC: enable RXIM
  uart.mmio_write!(0_u64, 65_u32) # 'A' -> TX
  uart.push_rx_byte!(66_u8)       # 'B' -> RX
  assert(uart.irq_asserted?)
  rx = uart.mmio_read!(0_u64)
  test.eq!(rx & 0xFF_u32, 66_u32)

  # Arm64MachineLayout + FDT DTB generation & verification + ACPI GTDT/MADT
  layout = match arm64.Arm64MachineLayout.create(4_u32, 512_u64 * 1024_u64 * 1024_u64)
    when Ok(l) then l
    when Err(_) then assert(false); return
  end
  dtb = arm64.build_arm64_dtb(layout)
  assert(dtb.size >= 40_u64)
  match arm64.verify_fdt_binary(dtb)
    when Ok(hdr)
      test.eq!(hdr.totalsize.to_u64, dtb.size)
    when Err(e)
      eputs("ARM64 FDT verify failed: #{e}")
      assert(false)
  end

  gtdt = arm64.build_acpi_gtdt
  assert(gtdt.size >= 96_u64)
  madt = arm64.build_acpi_madt_gicv3(layout)
  assert(madt.size >= 44_u64)
  puts("  [ok] arch_arm64 (GICv3, PL011 UART, MachineLayout, FDT/DTB verify, ACPI GTDT & MADT)")
end

# ============================================================================
# 3. arch_riscv.dm
# ============================================================================

def test_arch_riscv!
  assert(riscv.riscv_aligned_4k?(0x8000_0000_u64))
  assert(riscv.riscv_aligned_2m?(0x8020_0000_u64))
  test.eq!(riscv.riscv_plic_priority_offset(10_u32), 40_u64)
  test.eq!(riscv.riscv_plic_context_offset(1_u32), 0x0020_1000_u64)
  test.eq!(riscv.riscv_imsic_hart_base(2_u32), riscv.RISCV_IMSIC_S_BASE + 2_u64 * riscv.RISCV_IMSIC_HART_STRIDE)
  test.eq!(riscv.riscv_virtio_mmio_base(2_u32), riscv.RISCV_VIRTIO_MMIO_BASE + 2_u64 * riscv.RISCV_VIRTIO_MMIO_STRIDE)
  test.eq!(riscv.riscv_kernel_load_addr(riscv.RISCV_RAM_BASE, riscv.RISCV_SBI_RESERVED_DEFAULT), 0x8020_0000_u64)

  # PLIC priority arbitration + claim + complete
  mut plic = match riscv.PlicController.create(64_u32)
    when Ok(p) then p
    when Err(_) then assert(false); return
  end
  assert(plic.set_priority!(10_u32, 3_u32).ok?)
  assert(plic.set_priority!(11_u32, 7_u32).ok?)
  assert(plic.set_enabled!(10_u32, true).ok?)
  assert(plic.set_enabled!(11_u32, true).ok?)
  plic.set_threshold!(2_u32)
  assert(plic.raise_irq!(10_u32).ok?)
  assert(plic.raise_irq!(11_u32).ok?)
  # Higher priority IRQ 11 must be claimed before IRQ 10
  test.eq!(plic.claim!, 11_u32)
  assert(plic.complete!(11_u32).ok?)
  test.eq!(plic.claim!, 10_u32)
  assert(plic.complete!(10_u32).ok?)
  test.eq!(plic.claim!, 0_u32)

  # AIA / IMSIC MSI delivery
  mut aia = match riscv.AiaImsicController.create(4_u32)
    when Ok(a) then a
    when Err(_) then assert(false); return
  end
  assert(aia.deliver_msi!(2_u32, 1_u32).ok?)
  assert(aia.deliver_msi!(2_u32, 2_u32).ok?)
  test.eq!(aia.msi_count(2_u32), 2_u64)
  assert(aia.deliver_msi!(9_u32, 1_u32).err?)

  # RISC-V 16550 UART
  mut ruart = riscv.RiscvUart16550.new_default
  ruart.mmio_write!(0_u64, 82_u8) # 'R'
  ruart.push_rx!(86_u8)           # 'V'
  test.eq!(ruart.mmio_read!(0_u64), 86_u8)

  # SBI Boot Descriptor + RISC-V DTB (both PLIC and AIA/IMSIC modes)
  desc_aia = match riscv.SbiBootDescriptor.create(4_u32, 256_u64 * 1024_u64 * 1024_u64, riscv.RiscvIntcMode::AiaImsic)
    when Ok(d) then d
    when Err(_) then assert(false); return
  end
  dtb_aia = riscv.build_riscv_dtb(desc_aia)
  assert(arm64.verify_fdt_binary(dtb_aia).ok?)

  desc_plic = match riscv.SbiBootDescriptor.create(2_u32, 128_u64 * 1024_u64 * 1024_u64, riscv.RiscvIntcMode::Plic)
    when Ok(d) then d
    when Err(_) then assert(false); return
  end
  dtb_plic = riscv.build_riscv_dtb(desc_plic)
  assert(arm64.verify_fdt_binary(dtb_plic).ok?)
  puts("  [ok] arch_riscv (PLIC priority/claim/complete, AIA/IMSIC MSI, 16550 UART, SBI+DTB verified)")
end

def main
  puts("=== Hyperion Architecture & Advanced CPU Test Suite ===")
  test_cpu_advanced!
  test_arch_arm64!
  test_arch_riscv!
  puts("OK all 3 arch & cpu test groups passed")
end
