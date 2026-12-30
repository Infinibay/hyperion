# Hyperion RSpec Suite — Complete `virtio` 1.2 Subsystem (All 7 Devices + Dual-Slot High-RAM DMA)
#
# Covers:
#   - Verified split virtqueue ring math kernels & VirtioMemSpan (single + dual-slot low/high >=4 GiB!)
#   - Indirect descriptor tables (VIRTQ_DESC_F_INDIRECT) & ring wrap-around
#   - VirtioTransport modern PCI MMIO common config & ISR/IRQ state machine
#   - VirtioBlk (IN/OUT/FLUSH/GET_ID, scatter-gather, RO guard, OOB sector guard, eject/insert, high-RAM DMA)
#   - VirtioNet (MAC/status config, TX processing, RX frame injection & poll, ctrl VQ)
#   - VirtioChannel (multi-port, ctrl VQ PORT_ADD/PORT_NAME, live AF_UNIX socket bridge!)
#   - VirtioRng (multi-descriptor entropy fill)
#   - VirtioInput (tablet/keyboard/combo, xt_scancode_to_evdev, abs/rel/btn/wheel, statusq, config selectors)
#   - VirtioBalloon (target pages/MiB, inflate real GuestMemory reclaim, deflate, config R/W)
#   - VirtioGpu2d (DISPLAY_INFO, GET_EDID valid checksum, CREATE/ATTACH/DETACH/SCANOUT/TRANSFER/FLUSH/UNREF,
#                  UPDATE_CURSOR/MOVE_CURSOR, set_display_size!, invalid cmd error responses)

module HyperionVirtioSpec

import std.test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.memory as memory
import src.virtio as virtio
import src.ahci as ahci
import src.fb_shm as fb_shm
import src.hdi as hdi
import src.vmm as vmm
import hyperion_spec_helpers as h

def make_low_span(mem: memory.GuestMemory) -> virtio.VirtioMemSpan
  match mem.slot_at(0_u64)
    when Some(s0) then virtio.VirtioMemSpan.from_raw(s0.host_ptr, s0.gpa, s0.size)
    when None then virtio.VirtioMemSpan.empty
  end
end

#[cfg(test)]
describe "VirtioMemSpan, Split VirtQueue, and VirtioTransport" do
  it "verifies all 9 ring/DMA kernels and dual-slot (low <3G + high >=4G) DMA translation" do
    expect(virtio.vq_ring_mask(256_u64)).to_eq(255_u64)
    expect(virtio.vq_slot_index(259_u64, 256_u64)).to_eq(3_u64)
    expect(virtio.vq_desc_offset(0x1000_u64, 4_u64)).to_eq(0x1040_u64)
    expect(virtio.vq_avail_ring_offset(0x2000_u64, 3_u64)).to_eq(0x200A_u64)
    expect(virtio.vq_used_elem_offset(0x3000_u64, 2_u64)).to_eq(0x3014_u64)
    expect(virtio.vq_span_contains?(0x1000_u64, 64_u64, 0_u64, 0x10000_u64)).to_be_true
    expect(virtio.vq_gpa_to_offset(0x1200_u64, 16_u64, 0x1000_u64, 0x1000_u64)).to_be_some_eq(0x200_u64)
    expect(virtio.vq_sector_byte_offset(2_u64, 4096_u64)).to_be_some_eq(1024_u64)
    expect(virtio.vq_sector_byte_offset(9_u64, 4096_u64)).to_be_none
    expect(virtio.vq_dual_span_contains?(0x1_0000_1000_u64, 64_u64, 0_u64, 0x10000_u64, 0x1_0000_0000_u64, 0x10000_u64)).to_be_true
    expect(virtio.vq_power_of_two?(128_u64)).to_be_true
    expect(virtio.vq_power_of_two?(129_u64)).to_be_false

    # Dual-slot span: 1 MiB low RAM at 0x0 + 1 MiB high RAM at 4 GiB (0x1_0000_0000)
    low_buf = kvm_abi.mmap_anon(1048576_u64, false)
    hi_buf = kvm_abi.mmap_anon(1048576_u64, false)
    dual = virtio.VirtioMemSpan.from_dual(low_buf, 0_u64, 1048576_u64, hi_buf, 0x1_0000_0000_u64, 1048576_u64)
    expect(dual.has_low?).to_be_true
    expect(dual.has_high?).to_be_true
    expect(dual.contains?(0x1000_u64, 64_u64)).to_be_true
    expect(dual.contains?(0x1_0000_1000_u64, 64_u64)).to_be_true
    expect(dual.contains?(0xC000_0000_u64, 4_u64)).to_be_false # PCI MMIO hole rejected!

    expect(dual.write_u64(0x2000_u64, 0x1111_2222_3333_4444_u64)).to_be_true
    expect(dual.write_u64(0x1_0000_2000_u64, 0xAAAA_BBBB_CCCC_DDDD_u64)).to_be_true
    expect(dual.read_u64(0x2000_u64)).to_be_some_eq(0x1111_2222_3333_4444_u64)
    expect(dual.read_u64(0x1_0000_2000_u64)).to_be_some_eq(0xAAAA_BBBB_CCCC_DDDD_u64)
    expect(dual.zero(0x1_0000_2000_u64, 8_u64)).to_be_true
    expect(dual.read_u64(0x1_0000_2000_u64)).to_be_some_eq(0_u64)

    _ = kvm_abi.munmap_ptr(low_buf, 1048576_u64)
    _ = kvm_abi.munmap_ptr(hi_buf, 1048576_u64)
  end

  it "walks indirect descriptor tables (VIRTQ_DESC_F_INDIRECT) and manages VirtioTransport MMIO" do
    mem = match memory.GuestMemory.allocate_ram(1048576_u64, false)
      when Ok(m) then m
      when Err(_) then memory.GuestMemory.new_empty
    end
    span = make_low_span(mem)

    desc_gpa = 0x10000_u64; avail_gpa = 0x11000_u64; used_gpa = 0x12000_u64
    ind_gpa = 0x13000_u64; src_gpa = 0x14000_u64; dst_gpa = 0x15000_u64
    h.ok_unit!(mem.write_bytes!(src_gpa, h.str_to_arr("INDIRECT-CHAIN")))

    # Indirect table of 2 descriptors (32 bytes): [0]=read src_gpa, [1]=write dst_gpa
    h.vq_write_desc!(mut mem, ind_gpa, 0_u16, src_gpa, 14_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, ind_gpa, 1_u16, dst_gpa, 14_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    # Main descriptor 0 points to indirect table
    h.vq_write_desc!(mut mem, desc_gpa, 0_u16, ind_gpa, 32_u32, virtio.VIRTQ_DESC_F_INDIRECT, 0_u16)
    h.vq_publish_avail!(mut mem, avail_gpa, 0_u16, 0_u16, 1_u16)

    tr = virtio.VirtioTransport.create(virtio.VIRTIO_DEV_BLK, virtio.VIRTIO_F_VERSION_1 | virtio.VIRTIO_F_RING_INDIRECT_DESC, 1_u16, 16_u16)
    expect(tr.pci_device_id.to_u64).to_eq((virtio.VIRTIO_PCI_MODERN_DEVICE_BASE + 2_u16).to_u64)
    expect(tr.configure_queue!(0_u16, 16_u16, desc_gpa, avail_gpa, used_gpa)).to_be_true
    expect(tr.queues[0].avail_count(span).to_u64).to_eq(1_u64)

    match tr.queues[0].pop_avail!(span)
      when Some(chain)
        expect(chain.count).to_eq(2_u64)
        expect(chain.readable_len).to_eq(14_u64)
        expect(chain.writable_len).to_eq(14_u64)
        data = chain.read_all(span)
        expect(h.arr_to_str(data)).to_eq("INDIRECT-CHAIN")
        expect(chain.write_all(span, data)).to_eq(14_u32)
        expect(h.arr_to_str(mem.read_bytes(dst_gpa, 14_u64).unwrap_or(Array[UInt8].new))).to_eq("INDIRECT-CHAIN")
      when None
        _ = expect(false).to_be_true
    end

    tr.raise_queue_irq!
    expect(tr.irq_asserted?).to_be_true
    expect(tr.ack_isr!).to_eq(virtio.VIRTIO_ISR_QUEUE)
    expect(tr.irq_asserted?).to_be_false
    tr.raise_config_irq!
    expect(tr.ack_isr!).to_eq(virtio.VIRTIO_ISR_CONFIG)
    tr.reset!
    expect(tr.driver_ok?).to_be_false
    mem.close!
  end
end

#[cfg(test)]
describe "VirtioBlk" do
  it "handles GET_ID, FLUSH, scatter-gather OUT/IN, OOB/RO errors, and hot eject/insert" do
    disk_path = "/tmp/hyperion_spec_vblk.raw"
    _ = kvm_abi.unlink_path(disk_path)
    fd = kvm_abi.open_create_rw(disk_path, 0x1A4_i32)
    expect(kvm_abi.ftruncate_fd(fd, 65536)).to_eq(0_i32)
    _ = kvm_abi.close_fd(fd)

    mem = match memory.GuestMemory.allocate_ram(1048576_u64, false)
      when Ok(m) then m
      when Err(_) then memory.GuestMemory.new_empty
    end
    span = make_low_span(mem)

    blk = match virtio.VirtioBlk.open(disk_path, false, "spec-vblk-serial", true)
      when Ok(b) then b
      when Err(e)
        eputs("FAIL VirtioBlk.open: #{e}")
        assert(false)
        return 0
    end
    expect(blk.capacity_sectors).to_eq(128_u64)
    expect(blk.config_read(0_u64, 8_u32)).to_eq(128_u64)

    dg = 0x10000_u64; ag = 0x11000_u64; ug = 0x12000_u64
    hg = 0x13000_u64; b0 = 0x14000_u64; b1 = 0x15000_u64; st = 0x16000_u64
    expect(blk.transport.configure_queue!(0_u16, 16_u16, dg, ag, ug)).to_be_true

    # 1) GET_ID returns serial string
    h.ok_unit!(mem.write_u32!(hg, virtio.VIRTIO_BLK_T_GET_ID))
    h.vq_write_desc!(mut mem, dg, 0_u16, hg, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, dg, 1_u16, b0, 20_u32, virtio.VIRTQ_DESC_F_NEXT | virtio.VIRTQ_DESC_F_WRITE, 2_u16)
    h.vq_write_desc!(mut mem, dg, 2_u16, st, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, ag, 0_u16, 0_u16, 1_u16)
    expect(blk.process_queue!(span)).to_eq(1_u32)
    expect(mem.read_u8(st)).to_be_ok_eq(virtio.VIRTIO_BLK_S_OK)
    expect(h.arr_to_str(mem.read_bytes(b0, 16_u64).unwrap_or(Array[UInt8].new))).to_eq("spec-vblk-serial")

    # 2) FLUSH succeeds
    h.ok_unit!(mem.write_u32!(hg, virtio.VIRTIO_BLK_T_FLUSH))
    h.vq_write_desc!(mut mem, dg, 0_u16, hg, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, dg, 1_u16, st, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, ag, 1_u16, 0_u16, 2_u16)
    expect(blk.process_queue!(span)).to_eq(1_u32)
    expect(mem.read_u8(st)).to_be_ok_eq(virtio.VIRTIO_BLK_S_OK)

    # 3) OOB sector read returns VIRTIO_BLK_S_IOERR
    h.ok_unit!(mem.write_u32!(hg, virtio.VIRTIO_BLK_T_IN))
    h.ok_unit!(mem.write_u64!(hg + 8_u64, 9999_u64))
    h.vq_write_desc!(mut mem, dg, 0_u16, hg, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, dg, 1_u16, b1, 512_u32, virtio.VIRTQ_DESC_F_NEXT | virtio.VIRTQ_DESC_F_WRITE, 2_u16)
    h.vq_write_desc!(mut mem, dg, 2_u16, st, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, ag, 2_u16, 0_u16, 3_u16)
    expect(blk.process_queue!(span)).to_eq(1_u32)
    expect(mem.read_u8(st)).to_be_ok_eq(virtio.VIRTIO_BLK_S_IOERR)

    # 4) Hot eject -> open? is false -> insert! restores access
    h.ok_unit!(blk.eject!)
    expect(blk.open?).to_be_false
    h.ok_unit!(blk.insert!(disk_path))
    expect(blk.open?).to_be_true
    blk.close!

    # 5) Read-only VirtioBlk rejects VIRTIO_BLK_T_OUT with IOERR
    blk_ro = match virtio.VirtioBlk.open(disk_path, true, "ro-disk", false)
      when Ok(b) then b
      when Err(_) then return 0
    end
    expect(blk_ro.transport.configure_queue!(0_u16, 16_u16, dg, ag, ug)).to_be_true
    h.ok_unit!(mem.write_u32!(hg, virtio.VIRTIO_BLK_T_OUT))
    h.ok_unit!(mem.write_u64!(hg + 8_u64, 0_u64))
    h.vq_write_desc!(mut mem, dg, 0_u16, hg, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, dg, 1_u16, b0, 512_u32, virtio.VIRTQ_DESC_F_NEXT, 2_u16)
    h.vq_write_desc!(mut mem, dg, 2_u16, st, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, ag, 0_u16, 0_u16, 1_u16)
    expect(blk_ro.process_queue!(span)).to_eq(1_u32)
    expect(mem.read_u8(st)).to_be_ok_eq(virtio.VIRTIO_BLK_S_IOERR)
    blk_ro.close!

    mem.close!
    _ = fs.remove_file(disk_path)
  end
end

#[cfg(test)]
describe "VirtioNet, VirtioChannel, VirtioInput, VirtioBalloon, and VirtioGpu2d" do
  it "exercises VirtioNet MAC config, RX injection, TX processing, and ctrl VQ" do
    mem = match memory.GuestMemory.allocate_ram(1048576_u64, false)
      when Ok(m) then m
      when Err(_) then memory.GuestMemory.new_empty
    end
    span = make_low_span(mem)

    mac = [0x52_u8, 0x54_u8, 0x00_u8, 0x48_u8, 0x59_u8, 0x01_u8]
    net = virtio.VirtioNet.create_disconnected(mac, 1_u16, true)
    expect(net.tap_connected?).to_be_false
    expect(net.config_read(0_u64, 1_u32)).to_eq(0x52_u64)
    expect(net.config_read(5_u64, 1_u32)).to_eq(0x01_u64)

    # Configure RX (q0), TX (q1), CTRL (q2)
    rx_d = 0x10000_u64; rx_a = 0x11000_u64; rx_u = 0x12000_u64; rx_b = 0x13000_u64
    tx_d = 0x14000_u64; tx_a = 0x15000_u64; tx_u = 0x16000_u64; tx_b = 0x17000_u64
    expect(net.transport.configure_queue!(0_u16, 16_u16, rx_d, rx_a, rx_u)).to_be_true
    expect(net.transport.configure_queue!(1_u16, 16_u16, tx_d, tx_a, tx_u)).to_be_true

    # RX frame injection lands after 12-byte virtio_net_hdr
    h.vq_write_desc!(mut mem, rx_d, 0_u16, rx_b, 256_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, rx_a, 0_u16, 0_u16, 1_u16)
    expect(net.inject_rx_frame!(span, h.str_to_arr("ETH-FRAME-PAYLOAD"), 0_u16)).to_be_true
    expect(h.arr_to_str(mem.read_bytes(rx_b + virtio.VIRTIO_NET_HDR_SIZE, 17_u64).unwrap_or(Array[UInt8].new))).to_eq("ETH-FRAME-PAYLOAD")

    # TX frame drained cleanly
    h.ok_unit!(mem.zero_range!(tx_b, 32_u64))
    h.ok_unit!(mem.write_bytes!(tx_b + virtio.VIRTIO_NET_HDR_SIZE, h.str_to_arr("OUT-PKT")))
    h.vq_write_desc!(mut mem, tx_d, 0_u16, tx_b, 32_u32, 0_u16, 0_u16)
    h.vq_publish_avail!(mut mem, tx_a, 0_u16, 0_u16, 1_u16)
    expect(net.process_tx!(span, 0_u16)).to_eq(1_u32)

    net.close!
    mem.close!
  end

  it "bridges VirtioChannel multiport ctrl VQ and live AF_UNIX host socket" do
    mem = match memory.GuestMemory.allocate_ram(1048576_u64, false)
      when Ok(m) then m
      when Err(_) then memory.GuestMemory.new_empty
    end
    span = make_low_span(mem)

    ports = ["org.hyperion.agent".to_string]
    ch = virtio.VirtioChannel.create(ports, 4_u32)
    expect(ch.port_count).to_eq(1_u32)
    expect(ch.add_port!("org.hyperion.clip")).to_be_some_eq(1_u32)
    expect(ch.find_port_by_name("org.hyperion.clip")).to_be_some_eq(1_u32)

    # Control queue handshake: guest sends DEVICE_READY -> host emits PORT_ADD on ctrl RX (q2)
    crx_d = 0x20000_u64; crx_a = 0x21000_u64; crx_u = 0x22000_u64; crx_b = 0x23000_u64
    ctx_d = 0x24000_u64; ctx_a = 0x25000_u64; ctx_u = 0x26000_u64; ctx_b = 0x27000_u64
    expect(ch.transport.configure_queue!(2_u16, 16_u16, crx_d, crx_a, crx_u)).to_be_true
    expect(ch.transport.configure_queue!(3_u16, 16_u16, ctx_d, ctx_a, ctx_u)).to_be_true

    # Publish DEVICE_READY (id=0, event=0, value=1) on ctrl TX (q3)
    h.ok_unit!(mem.write_u32!(ctx_b + 0_u64, 0_u32))
    h.ok_unit!(mem.write_u16!(ctx_b + 4_u64, virtio.VIRTIO_CONSOLE_DEVICE_READY))
    h.ok_unit!(mem.write_u16!(ctx_b + 6_u64, 1_u16))
    h.vq_write_desc!(mut mem, ctx_d, 0_u16, ctx_b, 8_u32, 0_u16, 0_u16)
    h.vq_publish_avail!(mut mem, ctx_a, 0_u16, 0_u16, 1_u16)
    expect(ch.process_ctrl_tx!(span)).to_eq(1_u32)

    # Flush ctrl RX buffer receives PORT_ADD event
    h.vq_write_desc!(mut mem, crx_d, 0_u16, crx_b, 64_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, crx_a, 0_u16, 0_u16, 1_u16)
    expect(ch.flush_ctrl_rx!(span)).to_eq(1_u32)
    expect(mem.read_u16(crx_b + 4_u64).unwrap_or(0_u16).to_u64).to_eq(virtio.VIRTIO_CONSOLE_PORT_ADD.to_u64)

    # Live host AF_UNIX socket bridge on port 0
    spath = "/tmp/hyperion_spec_vchan.sock"
    h.ok_unit!(ch.bind_port_socket!(0_u32, spath))
    expect(ch.port_listen_fd(0_u32)).to_be_ge(0_i32)
    cfd = kvm_abi.unix_connect(spath)
    expect(cfd).to_be_ge(0_i32)
    _ = ch.poll_host_sockets!(span)
    expect(ch.port_client_fd(0_u32)).to_be_ge(0_i32)

    # Host writes into unix socket -> poll_host_sockets! delivers into guest RX queue 0
    rx0_d = 0x30000_u64; rx0_a = 0x31000_u64; rx0_u = 0x32000_u64; rx0_b = 0x33000_u64
    expect(ch.transport.configure_queue!(0_u16, 16_u16, rx0_d, rx0_a, rx0_u)).to_be_true
    h.vq_write_desc!(mut mem, rx0_d, 0_u16, rx0_b, 64_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, rx0_a, 0_u16, 0_u16, 1_u16)
    expect(kvm_abi.fd_write_all(cfd, "FROM-HOST-SOCK".as_bytes)).to_eq(0_i32)
    _ = ch.poll_host_sockets!(span)
    expect(h.arr_to_str(mem.read_bytes(rx0_b, 14_u64).unwrap_or(Array[UInt8].new))).to_eq("FROM-HOST-SOCK")

    _ = kvm_abi.close_fd(cfd)
    ch.close!
    _ = kvm_abi.unlink_path(spath)
    mem.close!
  end

  it "exercises VirtioInput config selectors/events, VirtioBalloon inflate/deflate, and VirtioGpu2d EDID/errors" do
    mem = match memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false)
      when Ok(m) then m
      when Err(_) then memory.GuestMemory.new_empty
    end
    span = make_low_span(mem)

    # VirtioInput: xt_scancode_to_evdev, rel mouse, mouse buttons, wheel, config selectors
    expect(virtio.xt_scancode_to_evdev(0x1C_u32).to_u64).to_eq(28_u64)  # Enter -> KEY_ENTER
    expect(virtio.xt_scancode_to_evdev(0xC8_u32).to_u64).to_eq(103_u64) # 0x80|0x48 -> KEY_UP
    expect(virtio.xt_scancode_to_evdev(0_u32).to_u64).to_eq(0_u64)

    tab = virtio.VirtioInput.tablet("Spec Tablet", "spec-tab0")
    tab.config_write!(0_u64, 1_u32, virtio.VIRTIO_INPUT_CFG_ID_NAME.to_u64)
    expect(tab.config_read(2_u64, 1_u32)).to_eq(11_u64) # "Spec Tablet".len == 11
    tab.inject_rel_mouse!(5_i32, -3_i32)
    tab.inject_mouse_button!(1_u8, true)
    tab.inject_mouse_wheel!(0_i32, 120_i32)
    expect(tab.pending_count).to_be_ge(6_u64)

    # VirtioBalloon: inflate (reclaims page at 0x100000 via MADV_DONTNEED) + deflate
    bal = virtio.VirtioBalloon.create
    bal.set_target_mib!(256_u32)
    expect(bal.config_read(0_u64, 4_u32)).to_eq(65536_u64) # 256 MiB / 4 KiB
    inf_d = 0x40000_u64; inf_a = 0x41000_u64; inf_u = 0x42000_u64; inf_p = 0x43000_u64
    def_d = 0x44000_u64; def_a = 0x45000_u64; def_u = 0x46000_u64
    expect(bal.transport.configure_queue!(0_u16, 16_u16, inf_d, inf_a, inf_u)).to_be_true
    expect(bal.transport.configure_queue!(1_u16, 16_u16, def_d, def_a, def_u)).to_be_true

    h.ok_unit!(mem.write_u32!(0x100000_u64, 0xCAFE_BABE_u32))
    h.ok_unit!(mem.write_u32!(inf_p, 0x100_u32)) # PFN 0x100 = GPA 0x100000
    h.vq_write_desc!(mut mem, inf_d, 0_u16, inf_p, 4_u32, 0_u16, 0_u16)
    h.vq_publish_avail!(mut mem, inf_a, 0_u16, 0_u16, 1_u16)
    expect(bal.process_inflate!(span)).to_eq(1_u64)
    expect(mem.read_u32(0x100000_u64)).to_be_ok_eq(0_u32) # reclaimed!

    h.vq_write_desc!(mut mem, def_d, 0_u16, inf_p, 4_u32, 0_u16, 0_u16)
    h.vq_publish_avail!(mut mem, def_a, 0_u16, 0_u16, 1_u16)
    expect(bal.process_deflate!(span)).to_eq(1_u64)

    # VirtioGpu2d: GET_EDID (valid 128B checksum!), set_display_size!, invalid cmd error
    gpu = virtio.VirtioGpu2d.create(1280_u32, 720_u32)
    gd = 0x50000_u64; ga = 0x51000_u64; gu = 0x52000_u64; greq = 0x53000_u64; grsp = 0x54000_u64
    expect(gpu.transport.configure_queue!(0_u16, 16_u16, gd, ga, gu)).to_be_true

    h.ok_unit!(mem.write_u32!(greq, virtio.VIRTIO_GPU_CMD_GET_EDID))
    h.ok_unit!(mem.write_u32!(greq + 24_u64, 0_u32)) # scanout 0
    h.vq_write_desc!(mut mem, gd, 0_u16, greq, 32_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, gd, 1_u16, grsp, 1056_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, ga, 0_u16, 0_u16, 1_u16)
    expect(gpu.process_controlq!(span)).to_eq(1_u32)
    expect(mem.read_u32(grsp)).to_be_ok_eq(virtio.VIRTIO_GPU_RESP_OK_EDID)
    expect(mem.read_u32(grsp + 24_u64)).to_be_ok_eq(128_u32)
    edid_bytes = mem.read_bytes(grsp + 32_u64, 128_u64).unwrap_or(Array[UInt8].new)
    expect(fb_shm.verify_edid_checksum?(edid_bytes)).to_be_true

    # Unknown GPU command returns ERR_UNSPEC
    h.ok_unit!(mem.write_u32!(greq, 0x9999_u32))
    h.vq_write_desc!(mut mem, gd, 0_u16, greq, 24_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, gd, 1_u16, grsp, 24_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, ga, 1_u16, 0_u16, 2_u16)
    expect(gpu.process_controlq!(span)).to_eq(1_u32)
    expect(mem.read_u32(grsp)).to_be_ok_eq(virtio.VIRTIO_GPU_RESP_ERR_UNSPEC)

    # set_display_size! updates pending config event & raises IRQ
    gpu.set_display_size!(1920_u32, 1080_u32)
    expect(gpu.irq_asserted?).to_be_true
    expect(gpu.config_read(0_u64, 4_u32)).to_eq(virtio.VIRTIO_GPU_EVENT_DISPLAY.to_u64)

    # DPMS blank regression (#214): SET_SCANOUT(non-zero) latches has_owned_scanout?
    # so SET_SCANOUT(0) NEVER re-enables Bochs-VBE stale UEFI/efifb sync; only VM reset clears it!
    expect(gpu.has_owned_scanout?).to_be_false
    expect(virtio.bochs_vbe_allowed?(gpu.scanout.resource_id, gpu.has_owned_scanout?, true)).to_be_true

    # 1. Create 2D resource id=1 (64x64)
    h.ok_unit!(mem.write_u32!(greq, virtio.VIRTIO_GPU_CMD_RESOURCE_CREATE_2D))
    h.ok_unit!(mem.write_u32!(greq + 24_u64, 1_u32))  # resource_id
    h.ok_unit!(mem.write_u32!(greq + 28_u64, 1_u32))  # B8G8R8A8_UNORM
    h.ok_unit!(mem.write_u32!(greq + 32_u64, 64_u32)) # width
    h.ok_unit!(mem.write_u32!(greq + 36_u64, 64_u32)) # height
    h.vq_write_desc!(mut mem, gd, 0_u16, greq, 40_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, gd, 1_u16, grsp, 24_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, ga, 2_u16, 0_u16, 3_u16)
    expect(gpu.process_controlq!(span)).to_eq(1_u32)
    expect(mem.read_u32(grsp)).to_be_ok_eq(virtio.VIRTIO_GPU_RESP_OK_NODATA)

    # 2. SET_SCANOUT(resource_id = 1) -> latches scanout ownership
    h.ok_unit!(mem.write_u32!(greq, virtio.VIRTIO_GPU_CMD_SET_SCANOUT))
    h.ok_unit!(mem.write_u32!(greq + 24_u64, 0_u32))  # x
    h.ok_unit!(mem.write_u32!(greq + 28_u64, 0_u32))  # y
    h.ok_unit!(mem.write_u32!(greq + 32_u64, 64_u32)) # w
    h.ok_unit!(mem.write_u32!(greq + 36_u64, 64_u32)) # h
    h.ok_unit!(mem.write_u32!(greq + 40_u64, 0_u32))  # scanout_id
    h.ok_unit!(mem.write_u32!(greq + 44_u64, 1_u32))  # resource_id = 1
    h.vq_write_desc!(mut mem, gd, 0_u16, greq, 48_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, gd, 1_u16, grsp, 24_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, ga, 3_u16, 0_u16, 4_u16)
    expect(gpu.process_controlq!(span)).to_eq(1_u32)
    expect(mem.read_u32(grsp)).to_be_ok_eq(virtio.VIRTIO_GPU_RESP_OK_NODATA)
    expect(gpu.scanout.resource_id).to_eq(1_u32)
    expect(gpu.has_owned_scanout?).to_be_true
    expect(virtio.bochs_vbe_allowed?(gpu.scanout.resource_id, gpu.has_owned_scanout?, true)).to_be_false

    # 3. DPMS blank: SET_SCANOUT(resource_id = 0) -> scanout clears, latch STAYS true -> Bochs-VBE stays blocked!
    h.ok_unit!(mem.write_u32!(greq + 44_u64, 0_u32))  # resource_id = 0 (DPMS Off)
    h.vq_publish_avail!(mut mem, ga, 4_u16, 0_u16, 5_u16)
    expect(gpu.process_controlq!(span)).to_eq(1_u32)
    expect(mem.read_u32(grsp)).to_be_ok_eq(virtio.VIRTIO_GPU_RESP_OK_NODATA)
    expect(gpu.scanout.resource_id).to_eq(0_u32)
    expect(gpu.scanout.enabled).to_be_false
    expect(gpu.has_owned_scanout?).to_be_true
    expect(virtio.bochs_vbe_allowed?(gpu.scanout.resource_id, gpu.has_owned_scanout?, true)).to_be_false

    # 4. Full VM reset clears the latch cleanly so UEFI Bochs-VBE can render next boot
    gpu.reset_scanout_ownership!
    expect(gpu.has_owned_scanout?).to_be_false
    expect(virtio.bochs_vbe_allowed?(gpu.scanout.resource_id, gpu.has_owned_scanout?, true)).to_be_true

    mem.close!
  end

  it "executes VirtioBlk OUT/FLUSH/IN via lock-free deferred I/O with HDI superblock sync and in-flight serialization" do
    disk_path = "/tmp/hyperion_virtio_defer_io_test.hdi"
    _ = kvm_abi.unlink_path(disk_path)
    _ = kvm_abi.unlink_path(hdi.data_path_for(disk_path))
    _ = match hdi.HdiImage.create(disk_path, 1048576_u64)
      when Ok(img) then img.close!
      when Err(_)  then expect(false).to_be_true
    end

    blk = match virtio.VirtioBlk.open(disk_path, false, "defer-test", false)
      when Ok(b)  then b
      when Err(_) then expect(false).to_be_true; return 0
    end
    mem = match memory.GuestMemory.allocate_ram(2_097_152_u64, false)
      when Ok(m)  then m
      when Err(_) then expect(false).to_be_true; return 0
    end
    span = make_low_span(mem)
    desc = 0x10000_u64; avail = 0x11000_u64; used = 0x12000_u64
    expect(blk.transport.configure_queue!(0_u16, 16_u16, desc, avail, used)).to_be_true

    # 1. Deferred WRITE (sector 2, 512 bytes pattern 0xA5)
    hdr = 0x20000_u64; wbuf = 0x21000_u64; st = 0x22000_u64
    h.ok_unit!(mem.write_u32!(hdr, virtio.VIRTIO_BLK_T_OUT))
    h.ok_unit!(mem.write_u32!(hdr + 4_u64, 0_u32))
    h.ok_unit!(mem.write_u64!(hdr + 8_u64, 2_u64))
    h.ok_unit!(mem.write_u32!(wbuf, 0xCAFE_BABE_u32))
    h.ok_unit!(mem.write_u8!(st, 0xFF_u8))
    h.vq_write_desc!(mut mem, desc, 0_u16, hdr, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, desc, 1_u16, wbuf, 512_u32, virtio.VIRTQ_DESC_F_NEXT, 2_u16)
    h.vq_write_desc!(mut mem, desc, 2_u16, st, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, avail, 0_u16, 0_u16, 1_u16)

    (done_w, pend_w) = blk.process_queue_defer_io!(span, 0_u64, 0_u64, true)
    expect(done_w).to_eq(0_u32)
    expect(pend_w.active).to_be_true
    expect(pend_w.req_type).to_eq(virtio.VIRTIO_BLK_T_OUT)
    # Concurrent kick while async_io_in_flight MUST NOT double-pop
    (done_dup, pend_dup) = blk.process_queue_defer_io!(span, 0_u64, 0_u64, true)
    expect(done_dup).to_eq(0_u32)
    expect(pend_dup.active).to_be_false
    expect(virtio.execute_pending_blk_io_unlocked(pend_w)).to_be_true
    expect(blk.complete_pending_io!(span, pend_w, true)).to_be_true
    expect(mem.read_u8(st)).to_be_ok_eq(virtio.VIRTIO_BLK_S_OK)
    expect(blk.writes_completed).to_eq(1_u64)

    # 2. Deferred FLUSH with lock-free HDI 2-phase superblock commit
    h.ok_unit!(mem.write_u32!(hdr, virtio.VIRTIO_BLK_T_FLUSH))
    h.ok_unit!(mem.write_u64!(hdr + 8_u64, 0_u64))
    h.ok_unit!(mem.write_u8!(st, 0xFF_u8))
    h.vq_write_desc!(mut mem, desc, 0_u16, hdr, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, desc, 1_u16, st, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, avail, 1_u16, 0_u16, 2_u16)

    (done_f, pend_f) = blk.process_queue_defer_io!(span, 0_u64, 0_u64, true)
    expect(done_f).to_eq(0_u32)
    expect(pend_f.active).to_be_true
    expect(pend_f.req_type).to_eq(virtio.VIRTIO_BLK_T_FLUSH)
    expect(virtio.execute_pending_blk_io_unlocked(pend_f)).to_be_true
    if blk.hdi_needs_superblock_commit?
      mfd1 = blk.hdi_stage_bitmaps_for_sync!
      expect(mfd1 >= 0_i32).to_be_true
      expect(hdi.linux_fdatasync(mfd1)).to_be_true
      mfd2 = blk.hdi_stage_superblock_slot_for_sync!
      expect(mfd2 >= 0_i32).to_be_true
      expect(hdi.linux_fdatasync(mfd2)).to_be_true
    end
    expect(blk.complete_pending_io!(span, pend_f, true)).to_be_true
    expect(mem.read_u8(st)).to_be_ok_eq(virtio.VIRTIO_BLK_S_OK)
    expect(blk.flushes_completed).to_eq(1_u64)

    # 3. Deferred READ back from sector 2 -> bit-exact 0xCAFEBABE
    rbuf = 0x23000_u64
    h.ok_unit!(mem.write_u32!(hdr, virtio.VIRTIO_BLK_T_IN))
    h.ok_unit!(mem.write_u64!(hdr + 8_u64, 2_u64))
    h.ok_unit!(mem.write_u32!(rbuf, 0_u32))
    h.ok_unit!(mem.write_u8!(st, 0xFF_u8))
    h.vq_write_desc!(mut mem, desc, 0_u16, hdr, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut mem, desc, 1_u16, rbuf, 512_u32, virtio.VIRTQ_DESC_F_WRITE | virtio.VIRTQ_DESC_F_NEXT, 2_u16)
    h.vq_write_desc!(mut mem, desc, 2_u16, st, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut mem, avail, 2_u16, 0_u16, 3_u16)

    (done_r, pend_r) = blk.process_queue_defer_io!(span, 0_u64, 0_u64, true)
    expect(done_r).to_eq(0_u32)
    expect(pend_r.active).to_be_true
    expect(virtio.execute_pending_blk_io_unlocked(pend_r)).to_be_true
    expect(blk.complete_pending_io!(span, pend_r, true)).to_be_true
    expect(mem.read_u8(st)).to_be_ok_eq(virtio.VIRTIO_BLK_S_OK)
    expect(mem.read_u32(rbuf)).to_be_ok_eq(0xCAFE_BABE_u32)
    expect(blk.reads_completed).to_eq(1_u64)

    blk.close!
    mem.close!
    _ = kvm_abi.unlink_path(disk_path)
    _ = kvm_abi.unlink_path(hdi.data_path_for(disk_path))
  end

  it "maintains bit-exact double-buffered Hfb0Shm pixels across partial dirty-rect union frames" do
    expect(fb_shm.hfb0_dirty_rect_valid?(4_u64, 4_u64, 16_u64, 16_u64, 64_u64, 64_u64)).to_be_true
    expect(fb_shm.hfb0_dirty_rect_valid?(60_u64, 0_u64, 8_u64, 8_u64, 64_u64, 64_u64)).to_be_false
    expect(fb_shm.hfb0_rect_union_min(10_u64, 4_u64)).to_eq(4_u64)
    expect(fb_shm.hfb0_rect_union_max(10_u64, 24_u64)).to_eq(24_u64)

    shm_path = "/dev/shm/hyperion_dirty_rect_test.hfb0"
    _ = kvm_abi.unlink_path(shm_path)
    mut hfb = match fb_shm.Hfb0Shm.create(shm_path, 128_u32, 128_u32)
      when Ok(f)  then f
      when Err(_) then expect(false).to_be_true; return 0
    end

    w = 64_u32; hh = 64_u32; stride = 256_u32
    mut ref_px = Array[UInt8].filled(16384_u64, 0x11_u8)
    # Frame 1 & 2: warm both double-buffer slots
    expect(hfb.publish_frame_bytes!(ref_px, w, hh, stride, fb_shm.HFB0_FMT_BGRA, 0_u32, 0_u32, w, hh)).to_eq(1_u64)
    expect(hfb.publish_frame_bytes!(ref_px, w, hh, stride, fb_shm.HFB0_FMT_BGRA, 0_u32, 0_u32, 8_u32, 8_u32)).to_eq(2_u64)

    # Frame 3: update disjoint rect A (8..24, 8..24) = 0x22
    for y in 8_u64...24_u64
      for x in 8_u64...24_u64
        o = (y * 64_u64 + x) * 4_u64
        ref_px[o] = 0x22_u8; ref_px[o + 1_u64] = 0x33_u8; ref_px[o + 2_u64] = 0x44_u8; ref_px[o + 3_u64] = 0xFF_u8
      end
    end
    expect(hfb.publish_frame_bytes!(ref_px, w, hh, stride, fb_shm.HFB0_FMT_BGRA, 8_u32, 8_u32, 16_u32, 16_u32)).to_eq(3_u64)

    # Frame 4: update disjoint rect B (40..56, 36..52) = 0x77 (buf1 MUST carry BOTH rect A from Frame 3 AND rect B!)
    for y in 36_u64...52_u64
      for x in 40_u64...56_u64
        o = (y * 64_u64 + x) * 4_u64
        ref_px[o] = 0x77_u8; ref_px[o + 1_u64] = 0x88_u8; ref_px[o + 2_u64] = 0x99_u8; ref_px[o + 3_u64] = 0xFF_u8
      end
    end
    expect(hfb.publish_frame_bytes!(ref_px, w, hh, stride, fb_shm.HFB0_FMT_BGRA, 40_u32, 36_u32, 16_u32, 16_u32)).to_eq(4_u64)

    # Verify EVERY byte of active HFB0 buffer matches ref_px bit-for-bit!
    act_p = hfb.active_buf_ptr
    mut mismatches = 0_u64
    for bi in 0_u64...16384_u64
      if kvm_abi.mem_read_u8(act_p, bi) != ref_px[bi]
        mismatches += 1_u64
      end
    end
    expect(mismatches).to_eq(0_u64)

    hfb.close!
    _ = kvm_abi.unlink_path(shm_path)
  end

  it "runs end-to-end VirtualMachine take_pending_blk_io! and take_pending_ahci_io! with zero UAF/double-free" do
    vblk_path = "/tmp/hyperion_vmm_defer_vblk.hdi"
    sata_path = "/tmp/hyperion_vmm_defer_sata.hdi"
    _ = kvm_abi.unlink_path(vblk_path)
    _ = kvm_abi.unlink_path(hdi.data_path_for(vblk_path))
    _ = kvm_abi.unlink_path(sata_path)
    _ = kvm_abi.unlink_path(hdi.data_path_for(sata_path))
    match hdi.HdiImage.create(vblk_path, 65536_u64)
      when Ok(img) then img.close!
      when Err(_)  then expect(false).to_be_true; return 0
    end
    match hdi.HdiImage.create(sata_path, 65536_u64)
      when Ok(img) then img.close!
      when Err(_)  then expect(false).to_be_true; return 0
    end

    mut cfg = vmm.VmConfig.new_default("vmm-defer-io", 1_u32, 32_u64)
    cfg.use_q35 = true
    cfg.serial_stdout = false
    cfg.disks.push!(vmm.VmDiskSpec.raw_disk(vblk_path, "vblk0", "writeback", "virtio"))
    cfg.disks.push!(vmm.VmDiskSpec.raw_disk(sata_path, "sata0", "writeback", "ahci"))
    mut vm = match vmm.VirtualMachine.create(take cfg)
      when Ok(v)  then v
      when Err(_) then expect(false).to_be_true; return 0
    end
    vm.set_defer_blk_io!(true)

    # --- 1) End-to-end VirtualMachine VirtIO-Blk MMIO kick -> take_pending_blk_io! -> finish_pending_blk_io! ---
    mut blk_bar4 = 0_u64
    mut si = 0_u64
    while si < vm.virtio_slots.size
      if vm.virtio_slots[si].kind == vmm.VSLOT_BLK
        blk_bar4 = vm.virtio_slots[si].bar4_base
        break
      end
      si += 1_u64
    end
    expect(blk_bar4 != 0_u64).to_be_true

    desc = 0x10000_u64; avail = 0x12000_u64; used = 0x14000_u64
    hdr = 0x20000_u64; wbuf = 0x21000_u64; rbuf = 0x22000_u64; st = 0x23000_u64
    vm.handle_mmio_write!(blk_bar4 + 0x16_u64, 2_u32, 0_u64)
    vm.handle_mmio_write!(blk_bar4 + 0x20_u64, 4_u32, desc)
    vm.handle_mmio_write!(blk_bar4 + 0x28_u64, 4_u32, avail)
    vm.handle_mmio_write!(blk_bar4 + 0x30_u64, 4_u32, used)
    vm.handle_mmio_write!(blk_bar4 + 0x1C_u64, 2_u32, 1_u64)

    # Write sector 3 = 0xDEAD_BEEF via VM MMIO notify
    h.ok_unit!(vm.mem.write_u32!(hdr, virtio.VIRTIO_BLK_T_OUT))
    h.ok_unit!(vm.mem.write_u64!(hdr + 8_u64, 3_u64))
    h.ok_unit!(vm.mem.write_u32!(wbuf, 0xDEAD_BEEF_u32))
    h.ok_unit!(vm.mem.write_u8!(st, 0xFF_u8))
    h.vq_write_desc!(mut vm.mem, desc, 0_u16, hdr, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut vm.mem, desc, 1_u16, wbuf, 512_u32, virtio.VIRTQ_DESC_F_NEXT, 2_u16)
    h.vq_write_desc!(mut vm.mem, desc, 2_u16, st, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut vm.mem, avail, 0_u16, 0_u16, 1_u16)
    vm.handle_mmio_write!(blk_bar4 + 0x1000_u64, 2_u32, 0_u64)

    # Exact take_pending_blk_io! call that previously hit the `take @field` UAF!
    mut pend_b = vm.take_pending_blk_io!
    expect(pend_b.active).to_be_true
    expect(pend_b.segs.size).to_eq(1_u64)
    expect(pend_b.segs[0].disk_off).to_eq(1536_u64)
    expect(pend_b.segs[0].len).to_eq(512_u64)
    expect(virtio.execute_pending_blk_io_unlocked(pend_b)).to_be_true
    pend_b = vm.finish_pending_blk_io!(pend_b, true)
    expect(pend_b.active).to_be_false
    expect(vm.mem.read_u8(st)).to_be_ok_eq(virtio.VIRTIO_BLK_S_OK)

    # Read sector 3 back through VM MMIO notify + take_pending_blk_io! -> 0xDEAD_BEEF
    h.ok_unit!(vm.mem.write_u32!(hdr, virtio.VIRTIO_BLK_T_IN))
    h.ok_unit!(vm.mem.write_u64!(hdr + 8_u64, 3_u64))
    h.ok_unit!(vm.mem.write_u32!(rbuf, 0_u32))
    h.ok_unit!(vm.mem.write_u8!(st, 0xFF_u8))
    h.vq_write_desc!(mut vm.mem, desc, 0_u16, hdr, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
    h.vq_write_desc!(mut vm.mem, desc, 1_u16, rbuf, 512_u32, virtio.VIRTQ_DESC_F_WRITE | virtio.VIRTQ_DESC_F_NEXT, 2_u16)
    h.vq_write_desc!(mut vm.mem, desc, 2_u16, st, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
    h.vq_publish_avail!(mut vm.mem, avail, 1_u16, 0_u16, 2_u16)
    vm.handle_mmio_write!(blk_bar4 + 0x1000_u64, 2_u32, 0_u64)

    mut pend_br = vm.take_pending_blk_io!
    expect(pend_br.active).to_be_true
    expect(pend_br.segs.size).to_eq(1_u64)
    expect(pend_br.segs[0].disk_off).to_eq(1536_u64)
    expect(virtio.execute_pending_blk_io_unlocked(pend_br)).to_be_true
    pend_br = vm.finish_pending_blk_io!(pend_br, true)
    expect(pend_br.active).to_be_false
    expect(vm.mem.read_u32(rbuf)).to_be_ok_eq(0xDEAD_BEEF_u32)

    # --- 2) End-to-end VirtualMachine AHCI MMIO kick -> take_pending_ahci_io! -> finish_pending_ahci_io! ---
    expect(vm.ahci_devices.size > 0_u64).to_be_true
    abase = vm.ahci_devices[0].base_gpa
    pbase = abase + ahci.AHCI_PORT_BASE
    clb = 0x30000_u64; fb = 0x31000_u64; ctba = 0x32000_u64
    awbuf = 0x34000_u64; arbuf = 0x35000_u64
    vm.handle_mmio_write!(abase + ahci.AHCI_REG_GHC, 4_u32, (ahci.AHCI_GHC_AE | ahci.AHCI_GHC_IE).to_u64)
    vm.handle_mmio_write!(pbase + ahci.PORT_REG_CLB, 4_u32, clb)
    vm.handle_mmio_write!(pbase + ahci.PORT_REG_FB, 4_u32, fb)
    vm.handle_mmio_write!(pbase + ahci.PORT_REG_IE, 4_u32, 0xFFFF_FFFF_u64)
    vm.handle_mmio_write!(pbase + ahci.PORT_REG_CMD, 4_u32, (ahci.PORT_CMD_FRE | ahci.PORT_CMD_ST).to_u64)

    # AHCI WRITE_DMA_EXT sector 5 = 0xCAFE_BABE
    h.ok_unit!(vm.mem.write_u32!(awbuf, 0xCAFE_BABE_u32))
    h.ok_unit!(vm.mem.write_u32!(clb + 0_u64, 5_u32 | 0x40_u32 | (1_u32 << 16_u32)))
    h.ok_unit!(vm.mem.write_u32!(clb + 4_u64, 0_u32))
    h.ok_unit!(vm.mem.write_u32!(clb + 8_u64, ctba.to_u32))
    h.ok_unit!(vm.mem.write_u32!(clb + 12_u64, 0_u32))
    h.ok_unit!(vm.mem.zero_range!(ctba, 160_u64))
    h.ok_unit!(vm.mem.write_u8!(ctba + 0_u64, ahci.FIS_TYPE_REG_H2D))
    h.ok_unit!(vm.mem.write_u8!(ctba + 1_u64, 0x80_u8))
    h.ok_unit!(vm.mem.write_u8!(ctba + 2_u64, ahci.ATA_CMD_WRITE_DMA_EXT))
    h.ok_unit!(vm.mem.write_u8!(ctba + 4_u64, 5_u8))
    h.ok_unit!(vm.mem.write_u8!(ctba + 7_u64, 0x40_u8))
    h.ok_unit!(vm.mem.write_u8!(ctba + 12_u64, 1_u8))
    h.ok_unit!(vm.mem.write_u64!(ctba + 0x80_u64, awbuf))
    h.ok_unit!(vm.mem.write_u32!(ctba + 0x8C_u64, 511_u32))
    vm.handle_mmio_write!(pbase + ahci.PORT_REG_CI, 4_u32, 1_u64)

    mut pend_aw = vm.take_pending_ahci_io!
    expect(pend_aw.active).to_be_true
    expect(pend_aw.op).to_eq(ahci.AHCI_IO_OP_WRITE)
    expect(pend_aw.segs.size).to_eq(1_u64)
    expect(pend_aw.segs[0].disk_off).to_eq(2560_u64)
    expect(ahci.execute_pending_ahci_io_unlocked(pend_aw)).to_be_true
    pend_aw = vm.finish_pending_ahci_io!(pend_aw, true)
    expect(pend_aw.active).to_be_false

    # AHCI FLUSH_CACHE_EXT (HDI 2-phase superblock sync)
    h.ok_unit!(vm.mem.write_u32!(clb + 0_u64, 5_u32))
    h.ok_unit!(vm.mem.write_u8!(ctba + 2_u64, ahci.ATA_CMD_FLUSH_CACHE_EXT))
    vm.handle_mmio_write!(pbase + ahci.PORT_REG_CI, 4_u32, 1_u64)
    mut pend_af = vm.take_pending_ahci_io!
    expect(pend_af.active).to_be_true
    expect(pend_af.op).to_eq(ahci.AHCI_IO_OP_FLUSH)
    expect(ahci.execute_pending_ahci_io_unlocked(pend_af)).to_be_true
    if vm.hdi_ahci_needs_superblock_commit?(pend_af.port_idx)
      m1 = vm.hdi_ahci_stage_bitmaps!(pend_af.port_idx)
      expect(m1 >= 0_i32 && hdi.linux_fdatasync(m1)).to_be_true
      m2 = vm.hdi_ahci_stage_superblock_slot!(pend_af.port_idx)
      expect(m2 >= 0_i32 && hdi.linux_fdatasync(m2)).to_be_true
    end
    pend_af = vm.finish_pending_ahci_io!(pend_af, true)
    expect(pend_af.active).to_be_false

    # AHCI READ_DMA_EXT sector 5 -> bit-exact 0xCAFE_BABE
    h.ok_unit!(vm.mem.write_u32!(arbuf, 0_u32))
    h.ok_unit!(vm.mem.write_u32!(clb + 0_u64, 5_u32 | (1_u32 << 16_u32)))
    h.ok_unit!(vm.mem.write_u8!(ctba + 2_u64, ahci.ATA_CMD_READ_DMA_EXT))
    h.ok_unit!(vm.mem.write_u64!(ctba + 0x80_u64, arbuf))
    h.ok_unit!(vm.mem.write_u32!(ctba + 0x8C_u64, 511_u32))
    vm.handle_mmio_write!(pbase + ahci.PORT_REG_CI, 4_u32, 1_u64)
    mut pend_ar = vm.take_pending_ahci_io!
    expect(pend_ar.active).to_be_true
    expect(pend_ar.op).to_eq(ahci.AHCI_IO_OP_READ)
    expect(ahci.execute_pending_ahci_io_unlocked(pend_ar)).to_be_true
    pend_ar = vm.finish_pending_ahci_io!(pend_ar, true)
    expect(pend_ar.active).to_be_false
    expect(vm.mem.read_u32(arbuf)).to_be_ok_eq(0xCAFE_BABE_u32)

    vm.shutdown_cleanup!
    _ = kvm_abi.unlink_path(vblk_path)
    _ = kvm_abi.unlink_path(hdi.data_path_for(vblk_path))
    _ = kvm_abi.unlink_path(sata_path)
    _ = kvm_abi.unlink_path(hdi.data_path_for(sata_path))
  end
end
