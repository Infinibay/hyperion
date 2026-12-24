# Hyperion Stage 1 RSpec Suite — Hardware Subsystem (`vfio`, `iommu`, `xhci`, `gpu3d`)
#
# Covers HW-01 (VFIO/iommufd), HW-02 (vIOMMU + DMAR), HW-03 (PCIe Hotplug Root Port),
# HW-04 (xHCI + USB Passthrough + USB/IP), HW-05 (VirtioGpu3d + Helios Bridge),
# and HW-06 (Dynamic Multi-Monitor HDR10/VRR + VirtioVideo).

module HyperionHardwareSpec

import std.test
import src.vfio as vfio
import src.iommu as iommu
import src.xhci as xhci
import src.gpu3d as gpu3d

def build_test_option_rom(vendor_id: UInt16, device_id: UInt16, code_type: UInt8) -> Array[UInt8]
  rom = Array[UInt8].new
  rom.resize!(512_u64)
  # 0xAA55 signature
  rom[0] = 0x55_u8
  rom[1] = 0xAA_u8
  rom[2] = 1_u8 # 1 * 512 bytes
  # PCIR offset at 0x18..0x19 = 0x40
  rom[0x18] = 0x40_u8
  rom[0x19] = 0x00_u8
  # PCIR header at 0x40
  rom[0x40] = 0x50_u8 # 'P'
  rom[0x41] = 0x43_u8 # 'C'
  rom[0x42] = 0x49_u8 # 'I'
  rom[0x43] = 0x52_u8 # 'R'
  rom[0x44] = (vendor_id & 0xFF_u16).to_u8
  rom[0x45] = ((vendor_id >> 8_u16) & 0xFF_u16).to_u8
  rom[0x46] = (device_id & 0xFF_u16).to_u8
  rom[0x47] = ((device_id >> 8_u16) & 0xFF_u16).to_u8
  rom[0x54] = code_type
  # Patch last byte for 8-bit modular checksum == 0
  sum = 0_u64
  i = 0_u64
  while i < 511_u64
    sum += rom[i].to_u64
    i += 1_u64
  end
  rom[511] = ((256_u64 - (sum % 256_u64)) % 256_u64).to_u8
  rom
end

def sig4_str(buf: Array[UInt8]) -> String
  mut s = String.with_capacity(4_u64)
  s.push_byte!(buf[0])
  s.push_byte!(buf[1])
  s.push_byte!(buf[2])
  s.push_byte!(buf[3])
  s
end

#[cfg(test)]
describe "HW-01: VFIO & iommufd PCIe Passthrough" do
  context "verified DMA, BAR, MSI-X, and Option ROM kernels" do
    it "validates 4KiB alignment, disjoint ranges, BAR memslots, MSI-X bounds, and ROM sizes" do
      expect(vfio.vfio_dma_range_valid?(0x1000_u64, 0x2000_u64)).to_be_true
      expect(vfio.vfio_dma_range_valid?(0x1001_u64, 0x2000_u64)).to_be_false
      expect(vfio.vfio_dma_range_valid?(0x1000_u64, 0_u64)).to_be_false

      expect(vfio.vfio_ranges_disjoint?(0x1000_u64, 0x1000_u64, 0x2000_u64, 0x1000_u64)).to_be_true
      expect(vfio.vfio_ranges_disjoint?(0x1000_u64, 0x2000_u64, 0x2000_u64, 0x1000_u64)).to_be_false

      expect(vfio.vfio_bar_memslot_valid?(0xC000_0000_u64, 0x10000_u64, 0_u32)).to_be_true
      expect(vfio.vfio_bar_memslot_valid?(0xC000_0000_u64, 0x10000_u64, 6_u32)).to_be_false
      expect(vfio.vfio_msix_vector_valid?(15_u32, 16_u32)).to_be_true
      expect(vfio.vfio_msix_vector_valid?(16_u32, 16_u32)).to_be_false
      expect(vfio.option_rom_size_valid?(512_u64)).to_be_true
      expect(vfio.option_rom_size_valid?(513_u64)).to_be_false
    end
  end

  context "VfioContainer & VfioPciDevice lifecycle" do
    it "maps/translates/unmaps DMA ranges and rejects overlapping mappings" do
      mut c = vfio.VfioContainer.create_virtual(vfio.IommuBackend::ModernIommufd)
      expect(c.attach_group!(7_i32).ok?).to_be_true
      expect(c.map_dma!(0x1000_0000_u64, 0x7F00_0000_u64, 0x20_0000_u64).ok?).to_be_true
      expect(c.dma_mapping_count).to_eq(1_u64)

      # Overlapping IOVA rejected
      expect(c.map_dma!(0x1010_0000_u64, 0x7F10_0000_u64, 0x1_0000_u64).err?).to_be_true

      # Translation inside mapping
      t = c.translate_iova(0x1000_1234_u64)
      expect(t.some?).to_be_true
      expect(t.unwrap).to_eq(0x7F00_1234_u64)
      expect(c.translate_iova(0x2000_0000_u64).none?).to_be_true

      # Unmap
      unmapped = c.unmap_dma!(0x1000_0000_u64, 0x20_0000_u64)
      expect(unmapped.ok?).to_be_true
      expect(unmapped.unwrap).to_eq(0x20_0000_u64)
      expect(c.dma_mapping_count).to_eq(0_u64)
    end

    it "binds iommufd, maps BAR memslots, routes MSI-X irqfd, performs FLR, and loads Option ROM" do
      c = vfio.VfioContainer.create_virtual(vfio.IommuBackend::ModernIommufd)
      mut dev = vfio.VfioPciDevice.create_virtual("0000:01:00.0", 0x10DE_u16, 0x2684_u16, 32_u32)
      expect(dev.bind_iommufd!(c).ok?).to_be_true
      expect(dev.iommufd_attached).to_be_true

      expect(dev.map_bar_memslot!(0_u32, 0xC100_0000_u64, 0x100_0000_u64, 10_u32).ok?).to_be_true
      expect(dev.map_bar_memslot!(0_u32, 0xC200_0000_u64, 0x100_0000_u64, 11_u32).err?).to_be_true
      expect(dev.bar_count).to_eq(1_u64)

      expect(dev.route_msix_irqfd!(0_u32, 40_u32, 100_i32).ok?).to_be_true
      expect(dev.route_msix_irqfd!(32_u32, 41_u32, 101_i32).err?).to_be_true
      expect(dev.irq_route_count).to_eq(1_u64)
      expect(dev.set_msix_mask!(0_u32, true).ok?).to_be_true

      expect(dev.reset_flr!.ok?).to_be_true
      expect(dev.flr_count).to_eq(1_u64)

      rom_bytes = build_test_option_rom(0x10DE_u16, 0x2684_u16, 3_u8)
      expect(dev.load_option_rom!(rom_bytes).ok?).to_be_true
      rom = dev.option_rom.unwrap
      expect(rom.vendor_id).to_eq(0x10DE_u16)
      expect(rom.device_id).to_eq(0x2684_u16)
      expect(rom.code_type).to_eq(3_u8)
      expect(rom.verified_checksum).to_be_true
      expect(rom.read_u32(0_u64) & 0xFFFF_u32).to_eq(0xAA55_u32)

      bad_rom = Array[UInt8].new
      bad_rom.resize!(512_u64)
      expect(dev.load_option_rom!(bad_rom).err?).to_be_true
    end

    it "verifies Linux kernel #[repr(C)] VFIO/iommufd ioctl ABI struct sizes" do
      expect(Mem.size_of[vfio.VfioFdArg]()).to_eq(4_u64)
      expect(Mem.size_of[vfio.VfioIommuType1DmaMap]()).to_eq(32_u64)
      expect(Mem.size_of[vfio.VfioIommuType1DmaUnmap]()).to_eq(24_u64)
      expect(Mem.size_of[vfio.VfioDeviceBindIommufd]()).to_eq(16_u64)
      expect(Mem.size_of[vfio.VfioDeviceAttachIommufdPt]()).to_eq(12_u64)
      expect(Mem.size_of[vfio.IommuIoasAlloc]()).to_eq(12_u64)
      expect(Mem.size_of[vfio.IommuIoasMap]()).to_eq(40_u64)
      expect(Mem.size_of[vfio.IommuIoasUnmap]()).to_eq(32_u64)
    end
  end
end

#[cfg(test)]
describe "HW-03: Native PCIe Hotplug Root Port Controller" do
  it "drives hot-plug, power-on, attention button, hot-unplug, RW1C status, and ACPI AML" do
    mut rp = vfio.PcieHotplugRootPort.create(3_u16, 0_u8, 4_u8)
    expect(rp.sltcap >> 19_u32).to_eq(3_u32)
    expect(rp.acpi_sta).to_eq(0_u32)

    # Enable HPIE + PDCE + ABPE, power off initially
    rp.write_sltctl!(vfio.PCIE_SLTCTL_HPIE | vfio.PCIE_SLTCTL_PDCE | vfio.PCIE_SLTCTL_ABPE | vfio.PCIE_SLTCTL_PCC)
    rp.write_sltsta!(vfio.PCIE_SLTSTA_CC)
    expect(rp.irq_pending).to_be_false

    # Hot-plug device into slot 3
    expect(rp.hot_plug!("nvme-hot-0").ok?).to_be_true
    expect(rp.hot_plug!("duplicate").err?).to_be_true
    expect(rp.state == vfio.HotplugSlotState::InsertedPowerOff).to_be_true
    expect(rp.acpi_sta).to_eq(13_u32)
    expect(rp.irq_pending).to_be_true

    # OS powers slot on (clear PCC) and sets power indicator ON
    rp.write_sltctl!(vfio.PCIE_SLTCTL_HPIE | vfio.PCIE_SLTCTL_PDCE | vfio.PCIE_SLTCTL_ABPE | (vfio.PCIE_IND_ON.to_u16 << 8_u16))
    expect(rp.state == vfio.HotplugSlotState::Active).to_be_true
    expect(rp.acpi_sta).to_eq(15_u32)
    expect(rp.power_indicator).to_eq(vfio.PCIE_IND_ON)

    # Clear PDC/CC/DLLSC via RW1C
    rp.write_sltsta!(vfio.PCIE_SLTSTA_PDC | vfio.PCIE_SLTSTA_CC | vfio.PCIE_SLTSTA_DLLSC)
    expect(rp.irq_pending).to_be_false

    # Press Attention Button -> EjectPending
    rp.press_attention_button!
    expect(rp.state == vfio.HotplugSlotState::EjectPending).to_be_true
    expect(rp.irq_pending).to_be_true

    # Complete hot-unplug (_EJ0)
    unplugged = rp.complete_hot_unplug!
    expect(unplugged.ok?).to_be_true
    expect(unplugged.unwrap).to_eq("nvme-hot-0")
    expect(rp.state == vfio.HotplugSlotState::Empty).to_be_true
    expect(rp.ej0_invocations).to_eq(1_u64)
    expect(rp.acpi_sta).to_eq(0_u32)

    # ACPI AML descriptor contains DeviceOp + "RP03" + _ADR/_STA/_EJ0
    aml = rp.build_acpi_hotplug_aml
    expect(aml.size).to_eq(36_u64)
    expect(aml[0]).to_eq(0x5B_u8)
    expect(aml[3]).to_eq(0x52_u8) # 'R'
    expect(aml[6]).to_eq(0x33_u8) # '3'
  end
end

#[cfg(test)]
describe "HW-02: Formally Verified vIOMMU & Intel VT-d DMAR" do
  it "enforces domain isolation, permissions, IOVA->GPA translation, and probe reserved regions" do
    mut viommu = iommu.VirtioIommu.create
    expect(viommu.attach!(1_u32, 10_u32)).to_eq(iommu.VIRTIO_IOMMU_S_OK)
    expect(viommu.attach!(2_u32, 20_u32)).to_eq(iommu.VIRTIO_IOMMU_S_OK)

    # Map 64 KiB read-only in domain 1
    rc_map = viommu.map!(1_u32, 0x0010_0000_u64, 0x0011_0000_u64, 0x8000_0000_u64, iommu.VIRTIO_IOMMU_MAP_F_READ)
    expect(rc_map).to_eq(iommu.VIRTIO_IOMMU_S_OK)

    # Overlapping mapping in same domain rejected
    rc_ov = viommu.map!(1_u32, 0x0010_4000_u64, 0x0010_8000_u64, 0x9000_0000_u64, iommu.VIRTIO_IOMMU_MAP_F_READ)
    expect(rc_ov).to_eq(iommu.VIRTIO_IOMMU_S_INVAL)

    # Endpoint 10 (domain 1) read succeeds
    tr_ok = viommu.translate!(10_u32, 0x0010_2345_u64, true, false)
    expect(tr_ok.ok?).to_be_true
    expect(tr_ok.unwrap).to_eq(0x8000_2345_u64)

    # Endpoint 10 (domain 1) write to RO mapping faults
    tr_ro = viommu.translate!(10_u32, 0x0010_2345_u64, false, true)
    expect(tr_ro.err?).to_be_true

    # Endpoint 20 (domain 2) cannot access domain 1's IOVA (strict domain isolation)
    tr_iso = viommu.translate!(20_u32, 0x0010_2345_u64, true, false)
    expect(tr_iso.err?).to_be_true
    expect(viommu.fault_count).to_eq(2_u64)

    # Probe returns MSI reserved window
    resv = viommu.probe(10_u32)
    expect(resv.size).to_eq(1_u64)
    expect(resv[0].kind).to_eq(iommu.VIRTIO_IOMMU_RESV_MEM_T_MSI)
    expect(resv[0].start_addr).to_eq(0xFEE0_0000_u64)

    # Unmap and detach
    expect(viommu.unmap!(1_u32, 0x0010_0000_u64, 0x0011_0000_u64)).to_eq(iommu.VIRTIO_IOMMU_S_OK)
    expect(viommu.mapping_count).to_eq(0_u64)
    expect(viommu.detach!(1_u32, 10_u32)).to_eq(iommu.VIRTIO_IOMMU_S_OK)
    expect(viommu.binding_count).to_eq(1_u64)
  end

  it "builds a checksum-valid Intel VT-d DMAR ACPI table with DRHD and RMRR entries" do
    drhds = [iommu.DmarDrhdEntry.new(flags: iommu.DMAR_DRHD_INCLUDE_PCI_ALL, segment: 0_u16, register_base: 0xFED9_0000_u64)]
    rmrrs = [iommu.DmarRmrrEntry.new(
      segment: 0_u16, base_addr: 0x7E00_0000_u64, limit_addr: 0x7EFF_FFFF_u64,
      pci_bus: 0_u8, pci_dev: 2_u8, pci_fn: 0_u8
    )]
    tbl = iommu.build_dmar_table(39_u8, true, drhds, rmrrs)
    expect(sig4_str(tbl)).to_eq("DMAR")
    expect(tbl.size).to_eq(96_u64) # 48 hdr + 16 DRHD + 32 RMRR
    expect(iommu.verify_dmar_checksum?(tbl)).to_be_true

    # Corrupting a byte invalidates checksum
    mut bad = tbl
    bad[40] = bad[40] ^ 0xFF_u8
    expect(iommu.verify_dmar_checksum?(bad)).to_be_false
  end
end

#[cfg(test)]
describe "HW-04: USB 3.x xHCI Controller, Passthrough & USB/IP" do
  it "executes xHCI MMIO, Slot/Endpoint state machine, transfers, and USB passthrough" do
    mut hc = xhci.XhciController.create(8_u8, 4_u8)
    expect(hc.running?).to_be_false
    expect(hc.mmio_read32(0x00_u64) & 0xFF_u32).to_eq(xhci.XHCI_CAPLENGTH.to_u32)

    # Start controller with interrupts enabled
    hc.mmio_write32!(xhci.XHCI_OP_BASE + xhci.XHCI_OP_USBCMD, xhci.USBCMD_RUN | xhci.USBCMD_INTE)
    expect(hc.running?).to_be_true

    # Attach USB 3.0 passthrough device
    p_res = hc.attach_passthrough_device!(2_u8, 5_u8, 0x046D_u16, 0xC52B_u16, 4_u8)
    expect(p_res.ok?).to_be_true
    expect(p_res.unwrap).to_eq(1_u8)
    psc_ev = hc.pop_event!.unwrap
    expect(psc_ev.trb_type).to_eq(xhci.TRB_TYPE_PORT_STATUS_CHG)

    # Enable Slot -> Address Device -> Configure Endpoint 3 -> Ring Doorbell -> Disable Slot
    expect(hc.submit_command!(xhci.XhciTrb.make(xhci.TRB_TYPE_ENABLE_SLOT))).to_be_true
    hc.mmio_write32!(xhci.XHCI_DB_BASE, 0_u32) # Host controller doorbell 0
    ev1 = hc.pop_event!.unwrap
    expect(ev1.completion_code).to_eq(xhci.TRB_CC_SUCCESS)
    sid = ev1.slot_id
    expect(sid).to_eq(1_u8)
    expect(hc.slot_state(sid) == xhci.SlotState::Enabled).to_be_true

    expect(hc.submit_command!(xhci.XhciTrb.make(xhci.TRB_TYPE_ADDRESS_DEV, slot_id: sid))).to_be_true
    hc.mmio_write32!(xhci.XHCI_DB_BASE, 0_u32)
    expect(hc.pop_event!.unwrap.completion_code).to_eq(xhci.TRB_CC_SUCCESS)
    expect(hc.slot_state(sid) == xhci.SlotState::Addressed).to_be_true

    # Configure EP 3 (bit 3 = 0x08)
    expect(hc.submit_command!(xhci.XhciTrb.make(xhci.TRB_TYPE_CONFIG_EP, param: 0x08_u64, slot_id: sid))).to_be_true
    hc.mmio_write32!(xhci.XHCI_DB_BASE, 0_u32)
    expect(hc.pop_event!.unwrap.completion_code).to_eq(xhci.TRB_CC_SUCCESS)
    expect(hc.slot_state(sid) == xhci.SlotState::Configured).to_be_true

    # Ring doorbell for Slot 1, Endpoint 3
    hc.mmio_write32!(xhci.XHCI_DB_BASE + 4_u64, 3_u32)
    tev = hc.pop_event!.unwrap
    expect(tev.trb_type).to_eq(xhci.TRB_TYPE_TRANSFER_EVENT)
    expect(tev.completion_code).to_eq(xhci.TRB_CC_SUCCESS)
    expect(hc.irq_count > 0_u64).to_be_true
  end

  it "round-trips 48-byte big-endian USB/IP CMD_SUBMIT and RET_SUBMIT frames" do
    cmd = xhci.UsbIpHeader.cmd_submit(42_u32, 0x0001_0002_u32, 1_u32, 2_u32, 512_u32)
    wire = cmd.encode
    expect(wire.size).to_eq(48_u64)
    dec = xhci.UsbIpHeader.decode(wire).unwrap
    expect(dec.command).to_eq(xhci.USBIP_CMD_SUBMIT)
    expect(dec.seqnum).to_eq(42_u32)
    expect(dec.devid).to_eq(0x0001_0002_u32)
    expect(dec.transfer_buffer_length).to_eq(512_u32)

    ret = xhci.UsbIpHeader.ret_submit(42_u32, 0_i32, 512_u32)
    dec_ret = xhci.UsbIpHeader.decode(ret.encode).unwrap
    expect(dec_ret.command).to_eq(xhci.USBIP_RET_SUBMIT)
    expect(dec_ret.actual_length).to_eq(512_u32)

    short_buf = Array[UInt8].new
    short_buf.resize!(16_u64)
    expect(xhci.UsbIpHeader.decode(short_buf).err?).to_be_true
  end
end

#[cfg(test)]
describe "HW-05 & HW-06: VirtioGpu3d, Helios Bridge, Multi-Monitor HDR/VRR & VirtioVideo" do
  it "manages 3D contexts, DMA-BUF blobs, Helios Vulkan/CUDA command rings, and fences" do
    mut gpu = gpu3d.VirtioGpu3dDevice.create
    expect(gpu.create_context!(1_u32, gpu3d.VIRTIO_GPU_CAPSET_HELIOS_NATIVE, "helios-vk").ok?).to_be_true
    expect(gpu.create_context!(1_u32, gpu3d.VIRTIO_GPU_CAPSET_VENUS, "dup").err?).to_be_true

    expect(gpu.create_blob_dmabuf!(
      100_u32, 1_u32, gpu3d.VIRTIO_GPU_BLOB_MEM_HOST3D,
      gpu3d.VIRTIO_GPU_BLOB_FLAG_USE_SHAREABLE | gpu3d.VIRTIO_GPU_BLOB_FLAG_USE_CROSS_DEVICE,
      16777216_u64, 9_i32
    ).ok?).to_be_true

    f1 = gpu.submit_3d_command!(1_u32, gpu3d.HELIOS_OP_VK_SUBMIT, 0_u64, 256_u32).unwrap
    f2 = gpu.submit_3d_command!(1_u32, gpu3d.HELIOS_OP_CUDA_LAUNCH, 256_u64, 128_u32).unwrap
    expect(f1).to_eq(1_u64)
    expect(f2).to_eq(2_u64)
    expect(gpu.helios_ring.fence_reached?(f2)).to_be_false

    done = gpu.helios_ring.process_all!
    expect(done).to_eq(2_u64)
    expect(gpu.helios_ring.fence_reached?(f2)).to_be_true
    expect(gpu.helios_ring.vk_submissions).to_eq(1_u64)
    expect(gpu.helios_ring.cuda_launches).to_eq(1_u64)
  end

  it "configures up to 4 independent scanouts with DPI, HDR10, and VRR metadata" do
    mut gpu = gpu3d.VirtioGpu3dDevice.create
    expect(gpu.active_scanout_count).to_eq(1_u32)

    expect(gpu.configure_scanout!(0_u32, true, 3840_u32, 2160_u32, 0_i32, 0_i32, 192_u32, 100_u32).ok?).to_be_true
    expect(gpu.configure_scanout!(1_u32, true, 2560_u32, 1440_u32, 3840_i32, 0_i32, 120_u32, 101_u32).ok?).to_be_true
    expect(gpu.configure_scanout!(4_u32, true, 1920_u32, 1080_u32, 0_i32, 0_i32, 96_u32, 102_u32).err?).to_be_true
    expect(gpu.active_scanout_count).to_eq(2_u32)

    expect(gpu.set_scanout_hdr10!(0_u32, gpu3d.Hdr10Metadata.hdr10_1000nit).ok?).to_be_true
    vrr = gpu3d.VrrMetadata.adaptive(48_u32, 144_u32, 120_u32).unwrap
    expect(gpu.set_scanout_vrr!(0_u32, vrr).ok?).to_be_true
    expect(gpu3d.VrrMetadata.adaptive(144_u32, 60_u32, 100_u32).err?).to_be_true
    expect(gpu.scanouts[0].hdr.enabled).to_be_true
    expect(gpu.scanouts[0].vrr.current_hz).to_eq(120_u32)
  end

  it "runs VirtioVideo paravirtual codec stream lifecycle" do
    mut vid = gpu3d.VirtioVideoDevice.create
    sid = vid.create_stream!(gpu3d.VideoStreamRole::Decoder, gpu3d.VideoCodecFormat::Av1, 1920_u32, 1080_u32).unwrap
    expect(vid.queue_input!(sid, gpu3d.VideoFrameBuffer.new(resource_id: 1_u32, timestamp_ns: 16_666_666_u64, data_size: 4096_u32, is_keyframe: true)).ok?).to_be_true
    expect(vid.queue_input!(sid, gpu3d.VideoFrameBuffer.new(resource_id: 2_u32, timestamp_ns: 33_333_333_u64, data_size: 2048_u32, is_keyframe: false)).ok?).to_be_true
    expect(vid.drain_stream!(sid).unwrap).to_eq(2_u64)
    expect(vid.stream_frames_processed(sid)).to_eq(2_u64)
    expect(vid.destroy_stream!(sid).ok?).to_be_true
    expect(vid.queue_input!(sid, gpu3d.VideoFrameBuffer.new(resource_id: 3_u32, timestamp_ns: 50_000_000_u64, data_size: 1024_u32, is_keyframe: false)).err?).to_be_true
  end
end
