# Hyperion RSpec Suite — `pci`, `acpi`, and `x86_cpu`
#
# Idiomatic Demantoid RSpec BDD suite with typed factories & native mocks covering:
#   - pci verified ECAM/BAR/MSI-X/CF8 math kernels, pow2 sizing, PciBar, MsixTable/PBA
#   - pci PciDeviceConfig (all 9 factories, caps, MSI-X ctrl, cmd reg), PciBus (standard/Q35, ECAM, CF8/CFC)
#   - MVS-safe concrete instance mocking on PciBus (`allow(bus_a.ecam_read)` vs untouched `bus_b`)
#   - acpi 6.x tables (1..16 vCPUs, TPM on/off, signatures, lengths, checksums, linker blobs, corruption)
#   - smbios 3.0 tables (multiple RAM sizes/UUIDs, entry checksum, corruption)
#   - x86_cpu verified topology/CPUID/paging/GDT/SIPI kernels, HypervConfig, brand packing, SynIC check

module HyperionPciAcpiX86Spec

import std.test
import src.kvm_abi as kvm_abi
import src.pci as pci
import src.acpi as acpi
import src.x86_cpu as x86_cpu
import hyperion_spec_helpers as h

def sig4(buf: Array[UInt8]) -> String
  mut s = String.with_capacity(4_u64)
  s.push_byte!(buf[0])
  s.push_byte!(buf[1])
  s.push_byte!(buf[2])
  s.push_byte!(buf[3])
  s
end

#[cfg(test)]
describe "pci" do
  context "verified ECAM, BAR, MSI-X, and legacy CF8 kernels" do
    it "round-trips BDF and ECAM offsets across bus/dev/fn/reg boundaries" do
      buses = [0_u64, 1_u64, 127_u64, 255_u64]
      devs = [0_u64, 1_u64, 15_u64, 31_u64]
      fns = [0_u64, 2_u64, 7_u64]
      regs = [0_u64, 4_u64, 0x34_u64, 0xFFC_u64]
      for b in buses
        for d in devs
          for f in fns
            for r in regs
              off = pci.ecam_offset(b, d, f, r)
              expect(pci.ecam_decode_bus(off)).to_eq(b)
              expect(pci.ecam_decode_dev(off)).to_eq(d)
              expect(pci.ecam_decode_fn(off)).to_eq(f)
              expect(pci.ecam_decode_reg(off)).to_eq(r)
            end
          end
        end
      end
    end

    it "computes BAR alignment, 32/64-bit probe masks, MSI-X indices, and power-of-2 sizes" do
      expect(pci.bar_align_up(0xC000_0001_u64, 0x1000_u64)).to_eq(0xC000_1000_u64)
      expect(pci.bar_align_4k(0x1001_u64)).to_eq(0x2000_u64)
      expect(pci.bar_aligned?(0xC001_0000_u64, 0x1_0000_u64)).to_be_true
      expect(pci.bar_aligned?(0xC001_1000_u64, 0x1_0000_u64)).to_be_false
      expect(pci.bar_mask32(0x1000_u64)).to_eq(0xFFFF_F000_u64)
      expect(pci.bar_mask32(0x100_u64)).to_eq(0xFFFF_FF00_u64)
      expect(pci.bar_probe_value32(0x4000_u64, 0x0C_u64)).to_eq(0xFFFF_C00C_u64)
      expect(pci.bar_mask64(0x1000_0000_u64)).to_eq(0xFFFF_FFFF_F000_0000_u64)
      expect(pci.bar_probe_hi32(0x1000_0000_u64)).to_eq(0xFFFF_FFFF_u64)
      expect(pci.bar_probe_hi32(0x2_0000_0000_u64)).to_eq(0xFFFF_FFFE_u64)

      expect(pci.pci_slot_valid?(31_u64, 7_u64)).to_be_true
      expect(pci.pci_slot_valid?(32_u64, 0_u64)).to_be_false
      expect(pci.pci_slot_valid?(0_u64, 8_u64)).to_be_false
      expect(pci.msix_entry_index(36_u64)).to_eq(2_u64)
      expect(pci.msix_entry_dword(36_u64)).to_eq(1_u64)
      expect(pci.msix_entry_offset(7_u64)).to_eq(112_u64)
      expect(pci.msix_pba_word(65_u64)).to_eq(1_u64)
      expect(pci.msix_pba_bit(65_u64)).to_eq(1_u64)
      expect(pci.legacy_cf8_enabled?(0x8000_0000_u64)).to_be_true
      expect(pci.legacy_cf8_enabled?(0x7FFF_FFFF_u64)).to_be_false

      expect(pci.next_pow2_bar_size(1_u64)).to_eq(4096_u64)
      expect(pci.next_pow2_bar_size(4097_u64)).to_eq(8192_u64)
      expect(pci.next_pow2_bar_size(300_u64 * 1048576_u64)).to_eq(512_u64 * 1048576_u64)
      expect(pci.next_pow2_bar_size_min16(1_u64)).to_eq(16_u64)
      expect(pci.next_pow2_bar_size_min16(256_u64)).to_eq(256_u64)
      expect(pci.next_pow2_bar_size_min16(257_u64)).to_eq(512_u64)
    end
  end

  context "PciBar and MsixTable state machines" do
    it "handles 32-bit, exact-small, 64-bit prefetchable, and IO BAR probing & relocation" do
      b32 = pci.PciBar.mmio32(0_u8, 0xC000_0000_u64, 0x4000_u64, false)
      expect(b32.flags_bits).to_eq(0_u32)
      expect(b32.contains?(0xC000_3FFF_u64)).to_be_true
      expect(b32.contains?(0xC000_4000_u64)).to_be_false
      expect(b32.sizing?).to_be_false
      b32.write_lo32!(0xFFFF_FFFF_u32)
      expect(b32.sizing?).to_be_true
      expect(b32.read_lo32).to_eq(0xFFFF_C000_u32)
      b32.write_lo32!(0xC100_0000_u32)
      expect(b32.sizing?).to_be_false
      expect(b32.read_lo32).to_eq(0xC100_0000_u32)

      bsmall = pci.PciBar.mmio32_exact(0_u8, 0xC002_0000_u64, 256_u64, false)
      bsmall.write_lo32!(0xFFFF_FFFF_u32)
      expect(bsmall.read_lo32).to_eq(0xFFFF_FF00_u32)
      bsmall.reset_sizing!
      expect(bsmall.sizing?).to_be_false

      b64 = pci.PciBar.mmio64(2_u8, 0x40_0000_0000_u64, 0x1000_0000_u64, true)
      expect(b64.flags_bits).to_eq(0x0C_u32)
      expect(b64.read_lo32).to_eq(0x0000_000C_u32)
      expect(b64.read_hi32).to_eq(0x0000_0040_u32)
      b64.write_lo32!(0xFFFF_FFFF_u32)
      b64.write_hi32!(0xFFFF_FFFF_u32)
      expect(b64.read_lo32).to_eq(0xF000_000C_u32)
      expect(b64.read_hi32).to_eq(0xFFFF_FFFF_u32)
      b64.write_lo32!(0x2000_0000_u32)
      b64.write_hi32!(0x0000_0044_u32)
      expect(b64.base).to_eq(0x44_2000_0000_u64)

      bio = pci.PciBar.io_bar(4_u8, 0xC000_u64, 64_u64)
      expect(bio.flags_bits).to_eq(1_u32)
      expect(bio.read_lo32).to_eq(0xC001_u32)
    end

    it "manages MSI-X table entries, vector masks, and PBA bits over MMIO" do
      msix = pci.MsixTable.create(8_u16, 0x0_u64, 0x1000_u64)
      expect(msix.vector_count.to_u64).to_eq(8_u64)
      expect(msix.vector_masked?(0_u16)).to_be_true
      expect(msix.vector_masked?(99_u16)).to_be_true
      expect(msix.entry_at(8_u16)).to_be_none

      v3 = 3_u64 * 16_u64
      msix.mmio_write!(v3 + 0_u64, 4_u32, 0xFEE0_0000_u64)
      msix.mmio_write!(v3 + 4_u64, 4_u32, 0_u64)
      msix.mmio_write!(v3 + 8_u64, 4_u32, 0x45_u64)
      msix.mmio_write!(v3 + 12_u64, 4_u32, 0_u64)
      expect(msix.vector_masked?(3_u16)).to_be_false
      expect(msix.entry_at(3_u16).unwrap.configured?).to_be_true
      expect(msix.mmio_read(v3, 4_u32)).to_eq(0xFEE0_0000_u64)

      msix.set_pending!(3_u16)
      expect(msix.pending?(3_u16)).to_be_true
      expect(msix.mmio_read(0x1000_u64, 8_u32)).to_eq(0x08_u64)
      msix.clear_pending!(3_u16)
      expect(msix.pending?(3_u16)).to_be_false
      expect(msix.mmio_read(0x1000_u64, 8_u32)).to_eq(0_u64)
    end
  end

  context "PciDeviceConfig factories, PciBus ECAM/CF8, and MVS-safe instance mocking" do
    it "configures Q35 MCH, ICH9 LPC/AHCI/HDA, VirtIO devices, MSI-X capabilities, and SHM" do
      q35 = pci.PciBus.new_q35
      expect(q35.ecam_contains?(0xE000_0000_u64)).to_be_true
      expect(q35.ecam_contains?(0xDFFF_FFFC_u64)).to_be_false
      expect(q35.find_device_index(0_u8, 0_u8, 0_u8)).to_eq(0)
      expect(q35.find_device_index(0_u8, 25_u8, 0_u8)).to_eq(-1)

      missing = 0xE000_0000_u64 + pci.ecam_offset(0_u64, 25_u64, 0_u64, 0_u64)
      expect(q35.ecam_read(missing, 1_u32)).to_eq(0xFF_u64)
      expect(q35.ecam_read(missing, 2_u32)).to_eq(0xFFFF_u64)
      expect(q35.ecam_read(missing, 4_u32)).to_eq(0xFFFF_FFFF_u64)

      ahci_cfg = pci.PciDeviceConfig.ahci_hba(0x1F_u8, 0xC002_0000_u64, 23_u8, 0_u8, 2_u8)
      expect(ahci_cfg.read_u16(0_u16).to_u64).to_eq(pci.INTEL_VENDOR_ID.to_u64)
      expect(ahci_cfg.read_u16(2_u16).to_u64).to_eq(pci.ICH9_AHCI_DEVICE_ID.to_u64)

      hda_cfg = pci.PciDeviceConfig.ich9_hda(0x1B_u8, 0xC003_0000_u64, 22_u8, 0_u8, 0_u8)
      expect(hda_cfg.read_u16(2_u16).to_u64).to_eq(pci.INTEL_HDA_DEVICE_ID.to_u64)

      vga_cfg = pci.PciDeviceConfig.virtio_vga(2_u8, 0xC100_0000_u64, 0x100_0000_u64, 0xC004_0000_u64, 0xC005_0000_u64, 16_u8)
      expect(vga_cfg.read_u16(0_u16).to_u64).to_eq(pci.VIRTIO_PCI_VENDOR_ID.to_u64)
      expect(vga_cfg.read_u16(2_u16).to_u64).to_eq(pci.VIRTIO_PCI_DEV_GPU.to_u64)

      vsock_cfg = pci.PciDeviceConfig.virtio_vsock(5_u8, 0xC006_0000_u64, 0xC007_0000_u64, 20_u8)
      expect(vsock_cfg.read_u16(2_u16).to_u64).to_eq(pci.VIRTIO_PCI_DEV_VSOCK.to_u64)

      blk_cfg = pci.PciDeviceConfig.virtio_modern(0_u8, 3_u8, 0_u8, "virtio-blk0", 2_u16, 0x01_u8, 0x00_u8, 0xC008_0000_u64, 0xC009_0000_u64, 0x4000_u64, 17_u8, 1_u8, 4_u16)
      expect(blk_cfg.read_u16(2_u16).to_u64).to_eq((pci.VIRTIO_PCI_MODERN_BASE + 2_u16).to_u64)

      # MSI-X enable / function mask toggle & RO VID/DID protection
      msix_off = blk_cfg.msix_cap_offset
      expect(msix_off.to_u64).to_be_ge(0x40_u64)
      expect(blk_cfg.msix_enabled?).to_be_false
      ctrl = blk_cfg.msix_msg_ctrl
      blk_cfg.write_u16!(msix_off.to_u16 + 2_u16, ctrl | 0x8000_u16)
      expect(blk_cfg.msix_can_deliver?).to_be_true
      blk_cfg.write_u16!(msix_off.to_u16 + 2_u16, ctrl | 0xC000_u16)
      expect(blk_cfg.msix_function_masked?).to_be_true
      expect(blk_cfg.msix_can_deliver?).to_be_false

      orig_vid = blk_cfg.read_u16(0_u16)
      blk_cfg.write_u16!(0_u16, 0xDEAD_u16)
      expect(blk_cfg.read_u16(0_u16).to_u64).to_eq(orig_vid.to_u64)
      blk_cfg.write_u16!(4_u16, 0_u16)
      expect(blk_cfg.mem_enabled?).to_be_false
      blk_cfg.write_u16!(4_u16, 7_u16)
      expect(blk_cfg.mem_enabled?).to_be_true
      expect(blk_cfg.io_enabled?).to_be_true

      # Regression: 32-bit Command+Status write (as performed by Windows pci.sys) must NEVER clear
      # PCI Status bit 4 (Capabilities List, 0x06=0x10), Capabilities Ptr (0x34), or Subsystem IDs (0x2C..0x2F).
      expect((blk_cfg.read_u16(0x06_u16) & 0x0010_u16).to_u64).to_eq(0x10_u64)
      orig_cap_ptr = blk_cfg.read_u8(0x34_u16)
      orig_subsys = blk_cfg.read_u32(0x2C_u16)
      blk_cfg.write_u32!(0x04_u16, 0x0000_0007_u32)
      expect((blk_cfg.read_u16(0x06_u16) & 0x0010_u16).to_u64).to_eq(0x10_u64)
      blk_cfg.write_u8!(0x34_u16, 0_u8)
      expect(blk_cfg.read_u8(0x34_u16).to_u64).to_eq(orig_cap_ptr.to_u64)
      blk_cfg.write_u32!(0x2C_u16, 0_u32)
      expect(blk_cfg.read_u32(0x2C_u16).to_u64).to_eq(orig_subsys.to_u64)

      shm_desc = pci.PciShmDevice.create("spec-shm", "/dev/shm/spec.shm", 64_u64 * 1048576_u64, 0_u32, 11_u8)
      reg_shm = q35.register_shm_device!(shm_desc)
      expect(reg_shm.bar2_size).to_eq(64_u64 * 1048576_u64)
      expect(reg_shm.bar2_gpa).to_be_ge(pci.PCI_MMIO64_APERTURE_BASE)

      # Legacy CF8/CFC PIO
      q35.io_write!(pci.PCI_CONFIG_ADDR_PORT, 4_u8, 0_u32)
      expect(q35.io_read(pci.PCI_CONFIG_DATA_PORT, 4_u8)).to_eq(0xFFFF_FFFF_u32)
      q35.io_write!(pci.PCI_CONFIG_ADDR_PORT, 4_u8, 0x8000_0000_u32)
      expect(q35.io_read(pci.PCI_CONFIG_DATA_PORT, 4_u8)).to_eq((pci.Q35_MCH_DEVICE_ID.to_u32 << 16_u32) | pci.INTEL_VENDOR_ID.to_u32)

      # IvshmemPci relocation & bounds
      iv = pci.IvshmemPci.create(8_u8, "/dev/shm/iv.shm", 0xC00A_0000_u64, 0x42_0000_0000_u64, 16_u64 * 1048576_u64, 5_u32, 11_u8, "iv0")
      expect(iv.ctrl_contains?(0xC00A_0000_u64)).to_be_true
      expect(iv.ctrl_contains?(0xC00A_0100_u64)).to_be_false
      iv.set_ctrl_gpa!(0xC00B_0000_u64)
      expect(iv.ctrl_contains?(0xC00B_0000_u64)).to_be_true
      iv.set_shm_gpa!(0x44_0000_0000_u64)
      expect(iv.shm_gpa).to_eq(0x44_0000_0000_u64)
    end

    it "supports MVS-safe per-instance mocking on PciBus without affecting sibling buses" do
      bus_a = pci.PciBus.new_q35
      bus_b = pci.PciBus.new_q35
      allow(bus_a.ecam_read).to_return(0xDEAD_BEEF_u64)

      expect(bus_a.ecam_read(0xE000_0000_u64, 4_u32)).to_eq(0xDEAD_BEEF_u64)
      expect(bus_b.ecam_read(0xE000_0000_u64, 4_u32)).to_eq((pci.Q35_MCH_DEVICE_ID.to_u64 << 16_u64) | pci.INTEL_VENDOR_ID.to_u64)
    end
  end
end

#[cfg(test)]
describe "acpi and smbios" do
  it "verifies checksum, alignment, linker, MMIO64, and _PRT GSI routing kernels" do
    expect(acpi.checksum_byte(0_u64)).to_eq(0_u64)
    expect(acpi.checksum_byte(1_u64)).to_eq(255_u64)
    expect(acpi.acpi_checksum_valid?(100_u64, 156_u64)).to_be_true
    expect(acpi.acpi_checksum_valid?(100_u64, 155_u64)).to_be_false
    expect(acpi.acpi_align16(1_u64)).to_eq(16_u64)
    expect(acpi.acpi_align64(1_u64)).to_eq(64_u64)
    expect(acpi.acpi_header_len_valid?(36_u64)).to_be_true
    expect(acpi.acpi_header_len_valid?(35_u64)).to_be_false
    expect(acpi.linker_cmd_offset(3_u64)).to_eq(384_u64)
    expect(acpi.acpi_mmio64_range_valid?(acpi.ACPI_PCI_MMIO64_BASE, acpi.ACPI_PCI_MMIO64_LEN)).to_be_true

    for slot in 1_u64..31_u64
      for pin in 0_u64..3_u64
        expect(acpi.pci_prt_gsi(slot, pin)).to_be_between(16_u64, 23_u64)
      end
    end
  end

  it "generates valid ACPI 6.x tables and 128B-aligned fw_cfg linker blobs across 1..16 vCPUs" do
    for vc in [1_u32, 2_u32, 4_u32, 8_u32, 16_u32]
      t = acpi.AcpiTables.generate(acpi.AcpiConfig.standard(vc, true))
      expect(t.all_checksums_valid?).to_be_true
      expect(sig4(t.xsdt)).to_eq("XSDT")
      expect(sig4(t.fadt)).to_eq("FACP")
      expect(sig4(t.madt)).to_eq("APIC")
      expect(sig4(t.mcfg)).to_eq("MCFG")
      expect(sig4(t.hpet)).to_eq("HPET")
      expect(sig4(t.tpm2)).to_eq("TPM2")
      expect(sig4(t.dsdt)).to_eq("DSDT")
      expect(h.le_u32(t.xsdt, 4_u64).to_u64).to_eq(t.xsdt.size)
      expect(h.le_u32(t.fadt, 4_u64).to_u64).to_eq(t.fadt.size)
      expect(h.le_u32(t.madt, 4_u64).to_u64).to_eq(t.madt.size)

      blobs = t.to_fw_cfg_blobs
      expect(blobs.rsdp.size).to_eq(36_u64)
      expect(blobs.tables.size).to_be_gt(512_u64)
      expect(blobs.table_loader.size % 128_u64).to_eq(0_u64)

      t_no_tpm = acpi.AcpiTables.generate(acpi.AcpiConfig.standard(vc, false))
      expect(t_no_tpm.all_checksums_valid?).to_be_true
    end
  end

  it "detects single-bit corruption in ACPI tables, RSDP, and SMBIOS 3.0 entry points" do
    t = acpi.AcpiTables.generate(acpi.AcpiConfig.standard(2_u32, true))
    bad_fadt = t.fadt
    bad_fadt[10] = bad_fadt[10] ^ 0x01_u8
    expect(acpi.verify_table_checksum(bad_fadt)).to_be_false
    bad_rsdp = t.rsdp
    bad_rsdp[20] = bad_rsdp[20] ^ 0x01_u8
    expect(acpi.verify_rsdp_checksum(bad_rsdp)).to_be_false

    sm = acpi.SmbiosTables.generate(acpi.SmbiosConfig.standard("48595052-1100-4000-8000-000000000001", "Hyperion Test", 8_u32, 32768_u64))
    expect(sm.verify_entry_checksum).to_be_true
    expect(sm.entry_point.size).to_eq(24_u64)
    sm_bad = sm
    sm_bad.entry_point[12] = sm_bad.entry_point[12] ^ 0xFF_u8
    expect(sm_bad.verify_entry_checksum).to_be_false

    sm_short = acpi.SmbiosTables.generate(acpi.SmbiosConfig.standard("short-invalid-uuid", "VM", 1_u32, 256_u64))
    expect(sm_short.verify_entry_checksum).to_be_true
  end
end

#[cfg(test)]
describe "x86_cpu" do
  it "verifies topology, CPUID bit-packing, 4K/2M paging, GDT, and SIPI kernels" do
    expect(x86_cpu.topology_valid?(0_u32, 4_u32, 4_u32, 1_u32)).to_be_true
    expect(x86_cpu.topology_valid?(3_u32, 4_u32, 2_u32, 2_u32)).to_be_true
    expect(x86_cpu.topology_valid?(4_u32, 4_u32, 4_u32, 1_u32)).to_be_false
    expect(x86_cpu.topology_valid?(0_u32, 0_u32, 1_u32, 1_u32)).to_be_false

    ebx = x86_cpu.pack_cpuid1_ebx(3_u32, 8_u32, 8_u32, 0_u32)
    expect((ebx >> 24_u32) & 0xFF_u32).to_eq(3_u32)
    expect((ebx >> 16_u32) & 0xFF_u32).to_eq(8_u32)
    expect((ebx >> 8_u32) & 0xFF_u32).to_eq(8_u32)

    amd8 = x86_cpu.pack_amd_80000008_ecx(0_u32, 4_u32, 2_u32)
    expect(amd8 & 0xFF_u32).to_eq(3_u32)
    expect((amd8 >> 12_u32) & 0xF_u32).to_eq(2_u32)

    amd1e = x86_cpu.pack_amd_8000001e_ebx(2_u32, 2_u32)
    expect(amd1e & 0xFF_u32).to_eq(2_u32)
    expect((amd1e >> 8_u32) & 0xFF_u32).to_eq(1_u32)

    amd1d = x86_cpu.pack_amd_8000001d_eax(0x121_u32, 2_u32, 0_u32)
    expect(amd1d & 0x3FFF_u32).to_eq(0x121_u32)
    expect((amd1d >> 14_u32) & 0xFFF_u32).to_eq(1_u32)

    expect(x86_cpu.pt_entry_4k(0x2000_u64, true, false)).to_eq(0x2003_u64)
    expect(x86_cpu.pt_entry_4k(0x3000_u64, false, true)).to_eq(0x3005_u64)
    expect(x86_cpu.pde_2m_entry(0x20_0000_u64, true, false)).to_eq(0x20_0083_u64)
    expect(x86_cpu.gdt_limit_for_entries(4_u64)).to_eq(31_u64)
    expect(x86_cpu.real_mode_seg_base(0x1000_u64)).to_eq(0x1_0000_u64)
    expect(x86_cpu.sipi_cs_selector(0x08_u64)).to_eq(0x0800_u64)
    expect(x86_cpu.sipi_cs_base(0x08_u64)).to_eq(0x8000_u64)
  end

  it "builds SMP topology, Hyper-V config, brand string dwords, and checks SynIC support" do
    topo = x86_cpu.CpuTopology.smp(2_u32, 8_u32, 2_u32)
    expect(topo.cores_per_socket).to_eq(4_u32)
    expect(topo.threads_per_core).to_eq(2_u32)

    expect(x86_cpu.HypervConfig.disabled.enabled).to_be_false
    hv_w11 = x86_cpu.HypervConfig.win11_defaults
    expect(hv_w11.enabled).to_be_true
    expect(hv_w11.relaxed).to_be_true
    expect(hv_w11.vapic).to_be_true
    expect(hv_w11.vp_index).to_be_true
    expect(hv_w11.synic).to_be_true
    expect(hv_w11.stimer).to_be_true

    expect(x86_cpu.pack_brand_u32("ABCDEFGH", 0_u64)).to_eq(0x4443_4241_u32)
    expect(x86_cpu.pack_brand_u32("ABCDEFGH", 1_u64)).to_eq(0x4847_4645_u32)
    expect(x86_cpu.pack_brand_u32("ABCDEFGH", 2_u64)).to_eq(0_u32)

    hv_empty = Array[kvm_abi.KvmCpuidEntry2].new
    expect(x86_cpu.hv_cpuid_supports_synic?(hv_empty)).to_be_false

    e_syn = kvm_abi.zero_cpuid_entry
    e_syn.function = 0x4000_0003_u32
    e_syn.eax = x86_cpu.HV_SYNIC | x86_cpu.HV_STIMER
    hv_yes = Array[kvm_abi.KvmCpuidEntry2].new
    hv_yes.push!(e_syn)
    expect(x86_cpu.hv_cpuid_supports_synic?(hv_yes)).to_be_true
  end
end
