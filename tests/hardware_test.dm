# Hyperion — Hardware Passthrough, IOMMU, USB xHCI, GPU3D & Legacy PC HW Test Suite
#
# Covers:
#   - src/vfio.dm      : Verified DMA/BAR/MSIX/ROM/hotplug/ACPI kernels, PciOptionRom,
#                        VfioContainer (map/unmap/translate/overlap), VfioPciDevice (BAR memslot,
#                        MSIX irqfd/mask, FLR, option ROM), PcieHotplugRootPort + ACPI AML
#   - src/iommu.dm     : Verified IOVA translation/perm/domain/disjoint/checksum kernels,
#                        VirtioIommu (attach/detach/map/unmap/probe/translate/fault/isolation),
#                        Intel VT-d DMAR ACPI table builder & checksum verification
#   - src/xhci.dm      : Verified ring/doorbell/ep/TRB/PORTSC kernels, XhciController MMIO,
#                        EnableSlot/AddressDev/ConfigEp/Noop/DisableSlot commands, passthrough
#                        attach + PortStatusChange event, UsbIpHeader encode/decode
#   - src/gpu3d.dm     : Verified scanout/VRR/HDR10/ring/fence kernels, VirtioGpu3dDevice
#                        (3D contexts, DMA-BUF blobs, HeliosCommandPacket ring & fence, multi-
#                        monitor scanouts, HDR10, VRR), VirtioVideoDevice (decode/encode streams)
#   - src/legacy_hw.dm : Verified SeaBIOS/FDC/ATA/E1000/AC97/UHCI kernels, I440fxChipset PAM,
#                        SeaBiosImage, FloppyController, IdeAtaController (IDENTIFY/WRITE/READ),
#                        E1000Nic MMIO/RX/IRQ, Ac97Controller BDL playback, UhciController cycle guard

module HyperionHardwareTest

import std.test as test
import src.vfio as vfio
import src.iommu as iommu
import src.xhci as xhci
import src.gpu3d as gpu3d
import src.legacy_hw as legacy

# ============================================================================
# 1. vfio.dm
# ============================================================================

def test_vfio!
  # Verified kernels
  assert(vfio.vfio_dma_range_valid?(0x1000_u64, 0x2000_u64))
  assert(!vfio.vfio_dma_range_valid?(0x1001_u64, 0x2000_u64))
  assert(!vfio.vfio_dma_range_valid?(0x1000_u64, 0_u64))
  assert(vfio.vfio_ranges_disjoint?(0x1000_u64, 0x1000_u64, 0x2000_u64, 0x1000_u64))
  assert(!vfio.vfio_ranges_disjoint?(0x1000_u64, 0x2000_u64, 0x2000_u64, 0x1000_u64))
  assert(!vfio.vfio_ranges_disjoint?(0x1000_u64, 0x2000_u64, 0x1800_u64, 0x1000_u64))
  assert(vfio.vfio_bar_memslot_valid?(0xC000_0000_u64, 0x10_0000_u64, 0_u32))
  assert(!vfio.vfio_bar_memslot_valid?(0xC000_0000_u64, 0x10_0000_u64, 6_u32))
  assert(vfio.vfio_msix_vector_valid?(0_u32, 16_u32))
  assert(!vfio.vfio_msix_vector_valid?(16_u32, 16_u32))
  assert(vfio.option_rom_size_valid?(512_u64))
  assert(!vfio.option_rom_size_valid?(0_u64))
  test.eq!(vfio.acpi_sta_value(true, true), 0x0F_u32)
  test.eq!(vfio.acpi_sta_value(false, false), 0_u32)
  assert(vfio.pcie_hotplug_irq_asserted?(vfio.PCIE_SLTCTL_HPIE | vfio.PCIE_SLTCTL_PDCE, vfio.PCIE_SLTSTA_PDC))

  # VfioContainer DMA map / overlap reject / translate / unmap
  mut cont = vfio.VfioContainer.create_virtual(vfio.IommuBackend::ModernIommufd)
  assert(cont.attach_group!(5_i32).ok?)
  assert(cont.map_dma!(0x0010_0000_u64, 0x7F00_0010_0000_u64, 0x0020_0000_u64, true, true).ok?)
  # Overlapping IOVA rejected
  assert(cont.map_dma!(0x0020_0000_u64, 0x7F00_0020_0000_u64, 0x0010_0000_u64, true, true).err?)
  test.eq!(cont.dma_mapping_count, 1_u64)
  match cont.translate_iova(0x0010_1234_u64)
    when Some(v) then test.eq!(v, 0x7F00_0010_1234_u64)
    when None then assert(false)
  end
  assert(cont.translate_iova(0x0050_0000_u64).none?)
  match cont.unmap_dma!(0x0010_0000_u64, 0x0020_0000_u64)
    when Ok(unmapped) then test.eq!(unmapped, 0x0020_0000_u64)
    when Err(_) then assert(false)
  end
  test.eq!(cont.dma_mapping_count, 0_u64)

  # VfioPciDevice: bind, BAR memslot, MSI-X route/mask, FLR, Option ROM
  mut dev = vfio.VfioPciDevice.create_virtual("0000:01:00.0", 0x10DE_u16, 0x2684_u16, 16_u32)
  assert(dev.bind_iommufd!(cont).ok?)
  assert(dev.map_bar_memslot!(0_u32, 0xC000_0000_u64, 0x0100_0000_u64, 10_u32, 0_u64).ok?)
  assert(dev.map_bar_memslot!(6_u32, 0xC100_0000_u64, 0x1000_u64, 11_u32, 0_u64).err?) # bar > 5
  test.eq!(dev.bar_count, 1_u64)
  assert(dev.route_msix_irqfd!(0_u32, 24_u32, 42_i32).ok?)
  assert(dev.route_msix_irqfd!(16_u32, 25_u32, 43_i32).err?) # vector >= max_msix
  assert(dev.set_msix_mask!(0_u32, true).ok?)
  test.eq!(dev.irq_route_count, 1_u64)
  assert(dev.reset_flr!.ok?)

  # Option ROM (0x55 0xAA + size_blocks=1 => 512 bytes)
  mut rom_raw = Array[UInt8].new
  rom_raw.resize!(512_u64)
  rom_raw[0] = 0x55_u8
  rom_raw[1] = 0xAA_u8
  rom_raw[2] = 1_u8
  rom_raw[4] = 0x78_u8
  rom_raw[5] = 0x56_u8
  rom_raw[6] = 0x34_u8
  rom_raw[7] = 0x12_u8
  assert(dev.load_option_rom!(rom_raw).ok?)
  match vfio.PciOptionRom.load_from_bytes(rom_raw)
    when Ok(rom) then test.eq!(rom.read_u32(4_u64), 0x1234_5678_u32)
    when Err(_) then assert(false)
  end
  rom_raw[0] = 0_u8
  assert(vfio.PciOptionRom.load_from_bytes(rom_raw).err?)

  # PcieHotplugRootPort lifecycle + ACPI AML
  mut rp = vfio.PcieHotplugRootPort.create(1_u16, 0_u8, 2_u8)
  test.eq!(rp.acpi_sta, 0_u32)
  rp.write_sltctl!(vfio.PCIE_SLTCTL_HPIE | vfio.PCIE_SLTCTL_PDCE | vfio.PCIE_SLTCTL_ABPE)
  assert(rp.hot_plug!("gpu-0").ok?)
  test.eq!(rp.acpi_sta, 0x0F_u32)
  rp.press_attention_button!
  match rp.complete_hot_unplug!
    when Ok(id) then test.eq!(id, "gpu-0".to_string)
    when Err(_) then assert(false)
  end
  rp.write_sltsta!(vfio.PCIE_SLTSTA_PDC | vfio.PCIE_SLTSTA_ABP)
  aml = rp.build_acpi_hotplug_aml
  assert(aml.size > 0_u64)
  puts("  [ok] vfio (verified kernels, Container DMA/overlap, PciDevice BAR/MSIX/FLR/ROM, Hotplug+AML)")
end

# ============================================================================
# 2. iommu.dm
# ============================================================================

def test_iommu!
  assert(iommu.iova_range_valid?(0x1000_u64, 0x4000_u64, 4096_u64))
  assert(!iommu.iova_range_valid?(0x4000_u64, 0x1000_u64, 4096_u64))
  assert(iommu.iommu_perm_allowed?(iommu.VIRTIO_IOMMU_MAP_F_READ | iommu.VIRTIO_IOMMU_MAP_F_WRITE, true, true))
  assert(!iommu.iommu_perm_allowed?(iommu.VIRTIO_IOMMU_MAP_F_READ, false, true))
  assert(iommu.iommu_domain_isolated?(1_u32, 1_u32))
  assert(!iommu.iommu_domain_isolated?(1_u32, 2_u32))

  mut viommu = iommu.VirtioIommu.create
  test.eq!(viommu.attach!(1_u32, 0x0010_u32), iommu.VIRTIO_IOMMU_S_OK)
  test.eq!(viommu.attach!(2_u32, 0x0020_u32), iommu.VIRTIO_IOMMU_S_OK)
  test.eq!(viommu.binding_count, 2_u64)
  match viommu.endpoint_domain(0x0010_u32)
    when Some(d) then test.eq!(d, 1_u32)
    when None then assert(false)
  end

  # Map RO range in domain 1: [0x10000..0x20000) -> GPA 0x200000
  test.eq!(viommu.map!(1_u32, 0x10000_u64, 0x20000_u64, 0x200000_u64, iommu.VIRTIO_IOMMU_MAP_F_READ), iommu.VIRTIO_IOMMU_S_OK)
  # Overlapping map in same domain rejected
  assert(viommu.map!(1_u32, 0x18000_u64, 0x28000_u64, 0x300000_u64, iommu.VIRTIO_IOMMU_MAP_F_READ) != iommu.VIRTIO_IOMMU_S_OK)
  # Read translation on domain 1 endpoint succeeds
  match viommu.translate!(0x0010_u32, 0x10234_u64, true, false)
    when Ok(gpa) then test.eq!(gpa, 0x200234_u64)
    when Err(_) then assert(false)
  end
  # Write to RO mapping fails & records fault
  assert(viommu.translate!(0x0010_u32, 0x10234_u64, false, true).err?)
  # Cross-domain isolation: endpoint in domain 2 CANNOT translate domain 1 IOVA!
  assert(viommu.translate!(0x0020_u32, 0x10234_u64, true, false).err?)
  assert(viommu.fault_count >= 2_u64)

  resv = viommu.probe(0x0010_u32)
  assert(resv.size >= 1_u64)
  test.eq!(viommu.unmap!(1_u32, 0x10000_u64, 0x20000_u64), iommu.VIRTIO_IOMMU_S_OK)
  test.eq!(viommu.mapping_count, 0_u64)
  test.eq!(viommu.detach!(1_u32, 0x0010_u32), iommu.VIRTIO_IOMMU_S_OK)

  # Intel VT-d DMAR ACPI table generation & checksum verification
  drhds = Array[iommu.DmarDrhdEntry].new
  drhds.push!(iommu.DmarDrhdEntry.new(flags: iommu.DMAR_DRHD_INCLUDE_PCI_ALL, segment: 0_u16, register_base: 0xFED9_0000_u64))
  rmrrs = Array[iommu.DmarRmrrEntry].new
  rmrrs.push!(iommu.DmarRmrrEntry.new(segment: 0_u16, base_addr: 0x000E_0000_u64, limit_addr: 0x000F_FFFF_u64, pci_bus: 0_u8, pci_dev: 2_u8, pci_fn: 0_u8))
  dmar = iommu.build_dmar_table(39_u8, true, drhds, rmrrs)
  assert(dmar.size >= 48_u64)
  assert(iommu.verify_dmar_checksum?(dmar))
  puts("  [ok] iommu (VirtIO-IOMMU attach/map/translate/RO-fault/domain-isolation + Intel VT-d DMAR checksum)")
end

# ============================================================================
# 3. xhci.dm
# ============================================================================

def test_xhci!
  test.eq!(xhci.xhci_ring_next(63_u64, 64_u64), 0_u64)
  test.eq!(xhci.xhci_doorbell_slot(4_u64, 16_u64), 1_u64)
  assert(xhci.xhci_endpoint_id_valid?(1_u8))
  assert(!xhci.xhci_endpoint_id_valid?(0_u8))
  assert(!xhci.xhci_endpoint_id_valid?(32_u8))
  test.eq!(xhci.xhci_portsc_index(16_u64, 4_u64), 1_u64)

  mut hc = xhci.XhciController.create(8_u8, 4_u8)
  assert(!hc.running?)
  cap0 = hc.mmio_read32(0_u64)
  test.eq!(cap0 & 0xFF_u32, xhci.XHCI_CAPLENGTH.to_u32)
  # Start controller (RUN | INTE)
  hc.mmio_write32!(xhci.XHCI_OP_BASE + xhci.XHCI_OP_USBCMD, xhci.USBCMD_RUN | xhci.USBCMD_INTE)
  assert(hc.running?)

  # Attach USB passthrough device -> Port Status Change event on port 1
  port = match hc.attach_passthrough_device!(1_u8, 3_u8, 0x046D_u16, 0xC52B_u16, 4_u8)
    when Ok(p) then p
    when Err(_) then assert(false); return
  end
  test.eq!(port, 1_u8)
  match hc.pop_event!
    when Some(ev) then test.eq!(ev.trb_type, xhci.TRB_TYPE_PORT_STATUS_CHG)
    when None then assert(false)
  end

  # Command ring: EnableSlot -> AddressDev -> ConfigEp -> Endpoint Doorbell -> DisableSlot
  assert(hc.submit_command!(xhci.XhciTrb.make(xhci.TRB_TYPE_ENABLE_SLOT)))
  hc.process_command_ring!
  slot_id = match hc.pop_event!
    when Some(ev)
      test.eq!(ev.trb_type, xhci.TRB_TYPE_CMD_COMPLETE)
      test.eq!(ev.completion_code, xhci.TRB_CC_SUCCESS)
      ev.slot_id
    when None
      assert(false)
      0_u8
  end
  assert(slot_id >= 1_u8)
  match hc.slot_state(slot_id)
    when xhci.SlotState::Enabled then nil
    when _ then assert(false)
  end

  assert(hc.submit_command!(xhci.XhciTrb.make(xhci.TRB_TYPE_ADDRESS_DEV, 0x10000_u64, 0_u32, slot_id)))
  assert(hc.submit_command!(xhci.XhciTrb.make(xhci.TRB_TYPE_CONFIG_EP, 0x20000_u64, 0_u32, slot_id)))
  hc.process_command_ring!
  _ = hc.pop_event!
  _ = hc.pop_event!
  match hc.slot_state(slot_id)
    when xhci.SlotState::Configured then nil
    when _ then assert(false)
  end

  hc.ring_endpoint_doorbell!(slot_id, 1_u8)
  match hc.pop_event!
    when Some(ev) then test.eq!(ev.trb_type, xhci.TRB_TYPE_TRANSFER_EVENT)
    when None then assert(false)
  end

  assert(hc.submit_command!(xhci.XhciTrb.make(xhci.TRB_TYPE_DISABLE_SLOT, 0_u64, 0_u32, slot_id)))
  hc.process_command_ring!
  _ = hc.pop_event!
  match hc.slot_state(slot_id)
    when xhci.SlotState::Disabled then nil
    when _ then assert(false)
  end

  # USB/IP wire header roundtrip
  uh = xhci.UsbIpHeader.cmd_submit(42_u32, 0x0001_0003_u32, 1_u32, 2_u32, 512_u32)
  ub = uh.encode
  test.eq!(ub.size, xhci.USBIP_HEADER_LEN)
  match xhci.UsbIpHeader.decode(ub)
    when Ok(dh)
      test.eq!(dh.command, xhci.USBIP_CMD_SUBMIT)
      test.eq!(dh.seqnum, 42_u32)
      test.eq!(dh.transfer_buffer_length, 512_u32)
    when Err(_) then assert(false)
  end
  puts("  [ok] xhci (MMIO, passthrough attach, Enable/Address/ConfigEp/Doorbell/DisableSlot, USB/IP codec)")
end

# ============================================================================
# 4. gpu3d.dm
# ============================================================================

def test_gpu3d!
  assert(gpu3d.scanout_id_valid?(3_u32))
  assert(!gpu3d.scanout_id_valid?(4_u32))
  assert(gpu3d.scanout_mode_valid?(3840_u32, 2160_u32, 144_u32))
  assert(gpu3d.vrr_range_valid?(48_u32, 144_u32, 120_u32))
  assert(gpu3d.hdr10_luminance_valid?(50_u32, 1000_u32, 1000_u32, 400_u32))
  test.eq!(gpu3d.helios_ring_advance(127_u64, 128_u64), 0_u64)
  assert(gpu3d.fence_signaled?(5_u64, 5_u64))
  assert(!gpu3d.fence_signaled?(4_u64, 5_u64))

  mut gpu = gpu3d.VirtioGpu3dDevice.create
  assert(gpu.create_context!(1_u32, gpu3d.VIRTIO_GPU_CAPSET_HELIOS_NATIVE, "vk-app").ok?)
  assert(gpu.create_context!(1_u32, gpu3d.VIRTIO_GPU_CAPSET_VENUS, "dup").err?)
  assert(gpu.create_blob_dmabuf!(10_u32, 1_u32, gpu3d.VIRTIO_GPU_BLOB_MEM_HOST3D, gpu3d.VIRTIO_GPU_BLOB_FLAG_USE_SHAREABLE, 8_294_400_u64, 15_i32).ok?)
  fence = match gpu.submit_3d_command!(1_u32, gpu3d.HELIOS_OP_VK_SUBMIT, 0x1000_u64, 256_u32)
    when Ok(f) then f
    when Err(_) then assert(false); return
  end
  assert(!gpu.helios_ring.fence_reached?(fence))
  processed = gpu.helios_ring.process_all!
  test.eq!(processed, 1_u64)
  assert(gpu.helios_ring.fence_reached?(fence))

  # Multi-monitor scanout + HDR10 + VRR
  assert(gpu.configure_scanout!(0_u32, true, 2560_u32, 1440_u32, 0_i32, 0_i32, 110_u32, 10_u32).ok?)
  assert(gpu.configure_scanout!(1_u32, true, 1920_u32, 1080_u32, 2560_i32, 0_i32, 96_u32, 10_u32).ok?)
  test.eq!(gpu.active_scanout_count, 2_u32)
  assert(gpu.set_scanout_hdr10!(0_u32, gpu3d.Hdr10Metadata.hdr10_1000nit).ok?)
  vrr = match gpu3d.VrrMetadata.adaptive(48_u32, 165_u32, 120_u32)
    when Ok(v) then v
    when Err(_) then assert(false); return
  end
  assert(gpu.set_scanout_vrr!(0_u32, vrr).ok?)

  # VirtioVideoDevice decoder & encoder streams
  mut vid = gpu3d.VirtioVideoDevice.create
  sid = match vid.create_stream!(gpu3d.VideoStreamRole::Decoder, gpu3d.VideoCodecFormat::Av1, 1920_u32, 1080_u32, 12000_u32)
    when Ok(id) then id
    when Err(_) then assert(false); return
  end
  fb = gpu3d.VideoFrameBuffer.new(resource_id: 10_u32, timestamp_ns: 16_666_666_u64, data_size: 4096_u32, is_keyframe: true)
  assert(vid.queue_input!(sid, fb).ok?)
  match vid.process_stream!(sid)
    when Ok(n) then test.eq!(n, 1_u64)
    when Err(_) then assert(false)
  end
  test.eq!(vid.stream_frames_processed(sid), 1_u64)
  assert(vid.drain_stream!(sid).ok?)
  assert(vid.destroy_stream!(sid).ok?)
  puts("  [ok] gpu3d (contexts, DMA-BUF blobs, Helios ring/fences, multi-monitor HDR10+VRR, VirtioVideo)")
end

# ============================================================================
# 5. legacy_hw.dm
# ============================================================================

def test_legacy_hw!
  # Verified kernels
  test.eq!(legacy.seabios_rom_base(131072_u64), 0x000E_0000_u64)
  assert(legacy.fdc_fifo_can_push?(0_u64))
  test.eq!(legacy.fdc_chs_to_lba(1_u64, 0_u64, 1_u64, 2_u64, 18_u64), 36_u64)
  test.eq!(legacy.ata_lba28_pack(5_u64, 0_u64, 0_u64, 0_u64), 5_u64)
  assert(legacy.ata_lba_range_valid?(0_u64, 4_u64, 64_u64))
  test.eq!(legacy.e1000_desc_count(1024_u64), 64_u64)
  test.eq!(legacy.e1000_ring_next(63_u64, 64_u64), 0_u64)
  test.eq!(legacy.ac97_bdl_next(31_u64), 0_u64)
  test.eq!(legacy.uhci_frame_next(1023_u64), 0_u64)

  # i440FX PAM + SeaBIOS ROM
  mut i440 = legacy.I440fxChipset.create
  assert(i440.write_pam!(0_u64, 0x33_u8).ok?)
  assert(i440.shadow_readable?(0_u64, false))
  assert(i440.shadow_writable?(0_u64, true))
  mut rom_bytes = Array[UInt8].new
  rom_bytes.resize!(65536_u64)
  rom_bytes[0] = 0xEA_u8
  match legacy.SeaBiosImage.load(rom_bytes)
    when Ok(sb)
      match sb.read_byte(0x000F_0000_u64)
        when Some(b) then test.eq!(b, 0xEA_u8)
        when None then assert(false)
      end
    when Err(_) then assert(false)
  end

  # FloppyController (VERSION + SENSE_INT + CHS->LBA)
  mut fdc = legacy.FloppyController.create_144m
  assert(fdc.pio_write!(legacy.FDC_PORT_FIFO, legacy.FDC_CMD_VERSION).ok?)
  ver = fdc.pio_read(legacy.FDC_PORT_FIFO)
  test.eq!(ver, 0x90_u8)
  match fdc.chs_to_lba(0_u64, 1_u64, 1_u64)
    when Ok(lba) then test.eq!(lba, 18_u64)
    when Err(_) then assert(false)
  end

  # IdeAtaController: IDENTIFY + WRITE_SECTORS + READ_SECTORS
  mut ide = legacy.IdeAtaController.create(64_u64, true)
  ide.write_reg!(7_u16, legacy.ATA_CMD_IDENTIFY)
  w0 = ide.read_data_u16!
  test.eq!(w0, 0x0040_u16)

  # Write sector 2 (256 u16 words), then read back
  ide.write_reg!(2_u16, 1_u8) # sector count = 1
  ide.write_reg!(3_u16, 2_u8) # LBA lo = 2
  ide.write_reg!(4_u16, 0_u8)
  ide.write_reg!(5_u16, 0_u8)
  ide.write_reg!(6_u16, 0xE0_u8) # LBA mode, drive 0
  ide.write_reg!(7_u16, legacy.ATA_CMD_WRITE_SECTORS)
  wi = 0_u64
  while wi < 256_u64
    ide.write_data_u16!((0xA000_u64 + wi).to_u16)
    wi += 1_u64
  end
  ide.write_reg!(2_u16, 1_u8)
  ide.write_reg!(3_u16, 2_u8)
  ide.write_reg!(7_u16, legacy.ATA_CMD_READ_SECTORS)
  test.eq!(ide.read_data_u16!, 0xA000_u16)
  test.eq!(ide.read_data_u16!, 0xA001_u16)

  # E1000Nic MMIO + RX delivery + TX drain + IRQ
  mut e1k = legacy.E1000Nic.create
  e1k.mmio_write32!(legacy.E1000_REG_IMS, legacy.E1000_ICR_RXT0 | legacy.E1000_ICR_TXDW)
  e1k.mmio_write32!(legacy.E1000_REG_RCTL, 0x02_u32)
  e1k.mmio_write32!(legacy.E1000_REG_RDLEN, 1024_u32)
  e1k.mmio_write32!(legacy.E1000_REG_RDT, 4_u32)
  assert(e1k.deliver_rx_packet!)
  e1k.mmio_write32!(legacy.E1000_REG_TCTL, 0x02_u32)
  e1k.mmio_write32!(legacy.E1000_REG_TDLEN, 1024_u32)
  e1k.mmio_write32!(legacy.E1000_REG_TDT, 2_u32)
  assert(e1k.irq_asserted?)
  icr = e1k.mmio_read32!(legacy.E1000_REG_ICR)
  assert((icr & legacy.E1000_ICR_RXT0) != 0_u32)
  assert((icr & legacy.E1000_ICR_TXDW) != 0_u32)

  # AC97 BDL playback
  mut ac97 = legacy.Ac97Controller.create
  assert(ac97.set_bdl_entry!(0_u8, 0x10000_u32, 256_u16, true).ok?)
  assert(ac97.set_bdl_entry!(1_u8, 0x10400_u32, 256_u16, true).ok?)
  ac97.start_playback!(1_u8)
  assert(ac97.step_playback!)

  # UHCI frame chain + cyclic TD abort protection
  mut uhci = legacy.UhciController.create
  uhci.run!
  mut ok_tds = Array[legacy.UhciTd].new
  ok_tds.push!(legacy.UhciTd.new(link_idx: 1_i32, active: true, pid: 0x69_u8, max_len: 8_u16))
  ok_tds.push!(legacy.UhciTd.new(link_idx: -1_i32, active: true, pid: 0xE1_u8, max_len: 8_u16))
  match uhci.execute_frame_chain!(ok_tds, 0_i32, 16_u64)
    when Ok(steps) then test.eq!(steps, 2_u64)
    when Err(_) then assert(false)
  end
  mut cyc_tds = Array[legacy.UhciTd].new
  cyc_tds.push!(legacy.UhciTd.new(link_idx: 1_i32, active: true, pid: 0x69_u8, max_len: 8_u16))
  cyc_tds.push!(legacy.UhciTd.new(link_idx: 0_i32, active: true, pid: 0x69_u8, max_len: 8_u16))
  assert(uhci.execute_frame_chain!(cyc_tds, 0_i32, 8_u64).err?)
  test.eq!(uhci.cycle_aborts, 1_u64)
  puts("  [ok] legacy_hw (i440FX PAM, SeaBIOS, FDC, IDE ATA, E1000 NIC, AC97 BDL, UHCI cycle guard)")
end

def main
  puts("=== Hyperion Hardware, Passthrough, IOMMU, USB & GPU3D Test Suite ===")
  test_vfio!
  test_iommu!
  test_xhci!
  test_gpu3d!
  test_legacy_hw!
  puts("OK all 5 hardware test groups passed")
end
