# Hyperion — Real xHCI 1.2 Guest-RAM-DMA + `usbredir` 0.7 AF_UNIX Integration Test Suite
#
# Verifies end-to-end:
#   1. Formally verified `usbredir` & `xhci` framing, slot, DCI/EP, speed, status, and context kernels
#   2. Real `AF_UNIX` `usbredir` 0.7 binary handshake (`usb_redir_hello` 12B -> 16B 64-bit IDs),
#      `interface_info`, `ep_info`, `device_connect`, `reset`, `set_configuration` -> `configuration_status`,
#      `control_packet`, `interrupt_packet` (Xbox GIP report), `bulk_packet` (32-bit len),
#      `device_disconnect` -> `device_disconnect_ack` (type 24)
#   3. Real guest-RAM-DMA xHCI 1.2 lifecycle: `HCRST` -> `DCBAAP`/`CRCR`/`ERSTBA`/`ERDP` -> `USBCMD_RUN`
#      -> hotplug `PORTSC` (`CCS|CSC`) + `PORT_STATUS_CHG` in guest RAM -> `PORTSC_PR` Port Reset
#      -> `ENABLE_SLOT` -> `ADDRESS_DEVICE` (writes Output Device Context in guest RAM) -> `EVALUATE_CONTEXT`
#      -> EP0 `GET_DESCRIPTOR` Setup/Data/Status -> `SET_CONFIGURATION` -> `CONFIGURE_ENDPOINT`
#      -> Interrupt IN Xbox report + Bulk IN roundtrip -> clean `device_disconnect`
#   4. PCIe `1B36:000D` config, `VmSpec` `usbRedirSockets` JSON roundtrip, `vm.usb_info` HyperionCtl,
#      and warm-reboot live `usbredir` socket preservation

module HyperionXhciUsbRedirSpec

import std.test as test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.memory as memory
import src.pci as pci
import src.usbredir as usbredir
import src.xhci as xhci
import src.vmm as vmm
import src.control as control

# ============================================================================
# Local Test Helpers for Reading/Writing Guest RAM TRBs & Raw `usbredir` Frames
# ============================================================================

def write_trb!(mut mem: memory.GuestMemory, gpa: UInt64, param: UInt64, status: UInt32, ctrl: UInt32)
  _ = mem.write_u64!(gpa, param)
  _ = mem.write_u32!(gpa + 8_u64, status)
  _ = mem.write_u32!(gpa + 12_u64, ctrl)
end

def read_event_trb(mem: memory.GuestMemory, gpa: UInt64) -> xhci.XhciTrb
  p = match mem.read_u64(gpa)
    when Ok(v) then v
    when Err(_) then 0_u64
  end
  s = match mem.read_u32(gpa + 8_u64)
    when Ok(v) then v
    when Err(_) then 0_u32
  end
  c = match mem.read_u32(gpa + 12_u64)
    when Ok(v) then v
    when Err(_) then 0_u32
  end
  xhci.XhciTrb.new(param: p, status: s, control: c)
end

def read_u16_le_arr(buf: Array[UInt8], off: UInt64) -> UInt16
  buf[off].to_u16 | (buf[off + 1_u64].to_u16 << 8_u16)
end

def read_u32_le_arr(buf: Array[UInt8], off: UInt64) -> UInt32
  buf[off].to_u32 |
  (buf[off + 1_u64].to_u32 << 8_u32) |
  (buf[off + 2_u64].to_u32 << 16_u32) |
  (buf[off + 3_u64].to_u32 << 24_u32)
end

def read_u64_le_arr(buf: Array[UInt8], off: UInt64) -> UInt64
  lo = read_u32_le_arr(buf, off).to_u64
  hi = read_u32_le_arr(buf, off + 4_u64).to_u64
  lo | (hi << 32_u64)
end

def peer_read_exact!(fd: Int32, need: UInt64) -> Array[UInt8]
  mut out = Array[UInt8].with_capacity(need)
  tries = 0_u64
  while out.size < need && tries < 500_u64
    rem = need - out.size
    match kvm_abi.fd_read_nonblock(fd, rem)
      when Ok(chunk)
        ci = 0_u64
        while ci < chunk.size
          out.push!(chunk[ci])
          ci += 1_u64
        end
        if chunk.size == 0_u64
          Clock.sleep_ms(1)
        end
      when Err(_)
        break
    end
    tries += 1_u64
  end
  out
end

def peer_read_frame!(fd: Int32, use_64bit_ids: Bool) -> (UInt32, UInt64, Array[UInt8])
  hdr_len = usbredir.usbredir_header_size(use_64bit_ids)
  hdr = peer_read_exact!(fd, hdr_len)
  assert(hdr.size == hdr_len)
  ptype = read_u32_le_arr(hdr, 0_u64)
  plen = read_u32_le_arr(hdr, 4_u64).to_u64
  pid = if use_64bit_ids
    read_u64_le_arr(hdr, 8_u64)
  else
    read_u32_le_arr(hdr, 8_u64).to_u64
  end
  body = if plen > 0_u64 then peer_read_exact!(fd, plen) else Array[UInt8].new end
  assert(body.size == plen)
  (ptype, pid, body)
end

def poll_until_event!(mut hc: xhci.XhciController, mut mem: memory.GuestMemory, max_tries: UInt64 = 100_u64) -> Bool
  i = 0_u64
  while i < max_tries
    if hc.poll_usbredir!(mut mem)
      return true
    end
    Clock.sleep_ms(1)
    i += 1_u64
  end
  false
end

# ============================================================================
# Test 1: Verified Kernels & PCIe `1B36:000D` Config Space
# ============================================================================

def test_verified_kernels_and_pci_config!
  test.eq!(usbredir.usbredir_header_size(false), 12_u64)
  test.eq!(usbredir.usbredir_header_size(true), 16_u64)
  test.eq!(usbredir.usbredir_frame_total_len(16_u64, 100_u64), 116_u64)
  assert(usbredir.usbredir_frame_complete?(116_u64, 16_u64, 100_u64))
  assert(!usbredir.usbredir_frame_complete?(115_u64, 16_u64, 100_u64))
  assert(usbredir.usbredir_slot_valid?(0_u64, 4_u64))
  assert(!usbredir.usbredir_slot_valid?(4_u64, 4_u64))
  test.eq!(usbredir.usbredir_ep_table_index(0x01_u8), 1_u64)
  test.eq!(usbredir.usbredir_ep_table_index(0x81_u8), 17_u64)
  test.eq!(usbredir.usbredir_speed_to_xhci(usbredir.USB_REDIR_SPEED_LOW), 2_u8)
  test.eq!(usbredir.usbredir_speed_to_xhci(usbredir.USB_REDIR_SPEED_FULL), 1_u8)
  test.eq!(usbredir.usbredir_speed_to_xhci(usbredir.USB_REDIR_SPEED_HIGH), 3_u8)
  test.eq!(usbredir.usbredir_speed_to_xhci(usbredir.USB_REDIR_SPEED_SUPER), 4_u8)
  test.eq!(usbredir.usbredir_xhci_dci_to_usb_ep(1_u8), 0x00_u8)
  test.eq!(usbredir.usbredir_xhci_dci_to_usb_ep(2_u8), 0x01_u8)
  test.eq!(usbredir.usbredir_xhci_dci_to_usb_ep(3_u8), 0x81_u8)
  test.eq!(usbredir.usbredir_xhci_dci_to_usb_ep(5_u8), 0x82_u8)
  test.eq!(usbredir.usbredir_usb_ep_to_xhci_dci(0x81_u8), 3_u8)
  test.eq!(usbredir.usbredir_usb_ep_to_xhci_dci(0x01_u8), 2_u8)
  test.eq!(usbredir.usbredir_usb_ep_to_xhci_dci(0x80_u8), 1_u8)
  test.eq!(usbredir.usbredir_status_to_xhci_cc(usbredir.USB_REDIR_SUCCESS), xhci.TRB_CC_SUCCESS)
  test.eq!(usbredir.usbredir_status_to_xhci_cc(usbredir.USB_REDIR_STALL), xhci.TRB_CC_STALL)
  test.eq!(usbredir.usbredir_status_to_xhci_cc(usbredir.USB_REDIR_BABBLE), xhci.TRB_CC_BABBLE)
  test.eq!(usbredir.usbredir_status_to_xhci_cc(usbredir.USB_REDIR_CANCELLED), xhci.TRB_CC_STOPPED)
  test.eq!(xhci.xhci_out_ctx_offset(3_u64), 96_u64)
  test.eq!(xhci.xhci_in_ctx_offset(3_u64), 128_u64)
  test.eq!(xhci.xhci_port_for_usbredir_slot(0_u64, 1_u8, 8_u64), 1_u64)
  test.eq!(xhci.xhci_port_for_usbredir_slot(0_u64, 4_u8, 8_u64), 5_u64)

  # PCIe `1B36:000D` xHCI config space (Class 0x0C0330, SBRN=0x30, 64-bit BAR0, MSI-X cap)
  dev = pci.PciDeviceConfig.xhci(7_u8, 0xC004_0000_u64, 11_u8, 0_u8, 0_u8, 4_u16)
  test.eq!(dev.read_u16(0x00_u16), pci.XHCI_PCI_VENDOR_ID)
  test.eq!(dev.read_u16(0x02_u16), pci.XHCI_PCI_DEVICE_ID)
  test.eq!(dev.read_u8(0x09_u16), 0x30_u8) # Prog IF = xHCI
  test.eq!(dev.read_u8(0x0A_u16), 0x03_u8) # Subclass = USB
  test.eq!(dev.read_u8(0x0B_u16), 0x0C_u8) # Class = Serial Bus
  test.eq!(dev.read_u8(0x60_u16), 0x30_u8) # SBRN = USB 3.0
  assert(dev.msix_cap_offset != 0_u8)
  test.eq!(dev.bar_base(0_u8), 0xC004_0000_u64)
  test.eq!(dev.bar_size(0_u8), 16384_u64)
  puts("  [ok] verified kernels & PCIe 1B36:000D xHCI config space")
end

# ============================================================================
# Test 2: Full Guest-RAM-DMA xHCI 1.2 + Live `AF_UNIX` `usbredir` 0.7 Xbox Lifecycle
# ============================================================================

def test_xhci_guest_ram_dma_and_usbredir_lifecycle!
  sock_path = "/tmp/hyperion_xhci_test_#{kvm_abi.getpid}_usb0.sock"
  _ = kvm_abi.unlink_path(sock_path)

  mut mem = match memory.GuestMemory.allocate_ram(4_u64 * 1048576_u64, false)
    when Ok(m) then m
    when Err(_) then assert(false); return
  end

  mut socks = Array[String].new
  socks.push!(sock_path.to_string)
  bar0 = 0xC004_0000_u64
  mut hc = xhci.XhciController.create_with_usbredir(bar0, 16_u8, 8_u8, socks)
  assert(hc.usbredir_srv.slot_count == 1_u64)
  assert(hc.usbredir_srv.slots[0].listening?)

  # 1. Verify Capability + Extended Capability Registers (USB 2.0 + USB 3.0)
  cap0 = hc.mmio_read(bar0 + 0x00_u64, 4_u32).to_u32
  test.eq!(cap0 & 0xFF_u32, xhci.XHCI_CAPLENGTH.to_u32)
  test.eq!((cap0 >> 16_u32) & 0xFFFF_u32, xhci.XHCI_HCIVERSION.to_u32)
  test.eq!(hc.mmio_read(bar0 + 0x00_u64, 1_u32).to_u8, xhci.XHCI_CAPLENGTH)
  test.eq!(hc.mmio_read(bar0 + 0x02_u64, 2_u32).to_u16, xhci.XHCI_HCIVERSION)
  test.eq!(hc.mmio_read(bar0 + 0x14_u64, 4_u32), xhci.XHCI_DB_BASE)
  test.eq!(hc.mmio_read(bar0 + 0x18_u64, 4_u32), xhci.XHCI_RT_BASE)
  hcc1 = hc.mmio_read(bar0 + 0x10_u64, 4_u32).to_u32
  assert((hcc1 & 1_u32) == 1_u32) # AC64 = 1
  xecp_bytes = ((hcc1 >> 16_u32) & 0xFFFF_u32).to_u64 * 4_u64
  test.eq!(xecp_bytes, xhci.XHCI_EXTCAP_BASE)
  # USB 2.0 Supported Protocol at 0x400: Rev 0x0200, "USB ", offset 1 count 4
  test.eq!(hc.mmio_read(bar0 + 0x400_u64, 4_u32).to_u32, 0x0200_0402_u32)
  test.eq!(hc.mmio_read(bar0 + 0x404_u64, 4_u32).to_u32, 0x2042_5355_u32)
  test.eq!(hc.mmio_read(bar0 + 0x408_u64, 4_u32).to_u32, 0x0000_0401_u32)
  # USB 3.0 Supported Protocol at 0x410: Rev 0x0300, "USB ", offset 5 count 4
  test.eq!(hc.mmio_read(bar0 + 0x410_u64, 4_u32).to_u32, 0x0300_0002_u32)
  test.eq!(hc.mmio_read(bar0 + 0x414_u64, 4_u32).to_u32, 0x2042_5355_u32)
  test.eq!(hc.mmio_read(bar0 + 0x418_u64, 4_u32).to_u32, 0x0000_0405_u32)

  # 2. HCRST -> configure DCBAAP, CRCR, ERST, ERDP, IMAN, USBCMD = RUN | INTE
  hc.mmio_write!(bar0 + xhci.XHCI_OP_BASE + xhci.XHCI_OP_USBCMD, 4_u32, xhci.USBCMD_HCRST.to_u64, mut mem)
  assert(!hc.running?)

  dcbaap_gpa = 0x0010_0000_u64
  cmd_ring_gpa = 0x0011_0000_u64
  erst_gpa = 0x0012_0000_u64
  ev_ring_gpa = 0x0013_0000_u64
  in_ctx_gpa = 0x0014_0000_u64
  out_ctx_gpa = 0x0015_0000_u64
  ep0_ring_gpa = 0x0016_0000_u64
  intr_ring_gpa = 0x0017_0000_u64
  bulk_ring_gpa = 0x0018_0000_u64
  desc_buf_gpa = 0x0019_0000_u64
  intr_buf_gpa = 0x001A_0000_u64
  bulk_buf_gpa = 0x001B_0000_u64

  # ERST[0]: base = ev_ring_gpa, size = 64 TRBs
  _ = mem.write_u64!(erst_gpa, ev_ring_gpa)
  _ = mem.write_u32!(erst_gpa + 8_u64, 64_u32)
  # DCBAAP[1] = out_ctx_gpa
  _ = mem.write_u64!(dcbaap_gpa + 8_u64, out_ctx_gpa)

  hc.mmio_write!(bar0 + xhci.XHCI_OP_BASE + xhci.XHCI_OP_CONFIG, 4_u32, 16_u64, mut mem)
  hc.mmio_write!(bar0 + xhci.XHCI_OP_BASE + xhci.XHCI_OP_DCBAAP_LO, 8_u32, dcbaap_gpa, mut mem)
  hc.mmio_write!(bar0 + xhci.XHCI_OP_BASE + xhci.XHCI_OP_CRCR_LO, 8_u32, cmd_ring_gpa | 1_u64, mut mem)
  hc.mmio_write!(bar0 + xhci.XHCI_RT_BASE + xhci.XHCI_RT_IR0_ERSTSZ, 4_u32, 1_u64, mut mem)
  hc.mmio_write!(bar0 + xhci.XHCI_RT_BASE + xhci.XHCI_RT_IR0_ERDP_LO, 8_u32, ev_ring_gpa, mut mem)
  hc.mmio_write!(bar0 + xhci.XHCI_RT_BASE + xhci.XHCI_RT_IR0_ERSTBA_LO, 8_u32, erst_gpa, mut mem)
  hc.mmio_write!(bar0 + xhci.XHCI_RT_BASE + xhci.XHCI_RT_IR0_IMAN, 4_u32, xhci.IMAN_IE.to_u64, mut mem)
  hc.mmio_write!(bar0 + xhci.XHCI_OP_BASE + xhci.XHCI_OP_USBCMD, 4_u32, (xhci.USBCMD_RUN | xhci.USBCMD_INTE).to_u64, mut mem)
  assert(hc.running?)

  # 3. Connect simulated `libusbredirhost` peer over REAL AF_UNIX socket
  peer_fd = kvm_abi.unix_connect(sock_path)
  assert(peer_fd >= 0_i32)

  # Poll accept -> Hyperion immediately writes 80-byte `usb_redir_hello` (12B hdr + 64B ver + 4B caps)
  _ = hc.poll_usbredir!(mut mem)
  (h_type, h_id, h_body) = peer_read_frame!(peer_fd, false)
  test.eq!(h_type, usbredir.USB_REDIR_HELLO)
  test.eq!(h_id, 0_u64)
  test.eq!(h_body.size, 68_u64)
  server_caps = read_u32_le_arr(h_body, 64_u64)
  assert((server_caps & usbredir.USB_REDIR_CAP_64BITS_IDS) != 0_u32)
  assert((server_caps & usbredir.USB_REDIR_CAP_32BITS_BULK_LENGTH) != 0_u32)
  assert((server_caps & usbredir.USB_REDIR_CAP_DEVICE_DISCONNECT_ACK) != 0_u32)

  # Peer replies with `usb_redir_hello` + `ep_info` + `device_connect` (Xbox One Controller 045e:02ea, Full Speed)
  peer_hello = usbredir.encode_hello_packet("libusbredirhost 0.14.0", usbredir.HYPERION_USBREDIR_CAPS)
  test.eq!(kvm_abi.fd_write_bytes(peer_fd, peer_hello), 0_i32)

  mut ep_info_body = Array[UInt8].new
  ep_info_body.resize!(160_u64)
  ei = 0_u64
  while ei < 32_u64
    ep_info_body[ei] = usbredir.USB_REDIR_TYPE_INVALID
    ei += 1_u64
  end
  # EP 0x81 (index 17) = Interrupt IN, interval=4, max_packet_size=64
  ep_info_body[17] = usbredir.USB_REDIR_TYPE_INTERRUPT
  ep_info_body[32 + 17] = 4_u8
  ep_info_body[96 + 17 * 2] = 64_u8
  ep_info_body[96 + 17 * 2 + 1] = 0_u8
  # EP 0x82 (index 18) = Bulk IN, max_packet_size=512
  ep_info_body[18] = usbredir.USB_REDIR_TYPE_BULK
  ep_info_body[96 + 18 * 2] = 0x00_u8
  ep_info_body[96 + 18 * 2 + 1] = 0x02_u8
  ep_info_frame = usbredir.encode_packet_frame(usbredir.USB_REDIR_EP_INFO, 0_u64, ep_info_body, true)
  test.eq!(kvm_abi.fd_write_bytes(peer_fd, ep_info_frame), 0_i32)

  conn_frame = usbredir.encode_device_connect_packet(
    usbredir.USB_REDIR_SPEED_FULL, 0xFF_u8, 0x47_u8, 0xD0_u8,
    0x045E_u16, 0x02EA_u16, 0x0301_u16, true
  )
  test.eq!(kvm_abi.fd_write_bytes(peer_fd, conn_frame), 0_i32)

  # Poll Hyperion -> hotplug attach on Port 1 + PORT_STATUS_CHG event in guest RAM Event Ring[0]!
  assert(poll_until_event!(mut hc, mut mem))
  assert(hc.usb_device_connected?)
  test.eq!(hc.usbredir_srv.slots[0].vendor_id, 0x045E_u16)
  test.eq!(hc.usbredir_srv.slots[0].product_id, 0x02EA_u16)
  test.eq!(hc.usbredir_srv.slots[0].ep_max_packet_size(0x81_u8), 64_u16)
  test.eq!(hc.usbredir_srv.slots[0].ep_max_packet_size(0x82_u8), 512_u16)
  assert(hc.irq_asserted?)

  psc0 = hc.mmio_read(bar0 + xhci.XHCI_PORTSC_BASE, 4_u32).to_u32
  assert((psc0 & xhci.PORTSC_CCS) != 0_u32)
  assert((psc0 & xhci.PORTSC_CSC) != 0_u32)
  test.eq!((psc0 >> xhci.PORTSC_SPEED_SHIFT) & 0x0F_u32, 1_u32) # Full Speed

  mut ev_idx = 0_u64
  ev0 = read_event_trb(mem, ev_ring_gpa + ev_idx * 16_u64)
  ev_idx += 1_u64
  test.eq!(ev0.trb_type, xhci.TRB_TYPE_PORT_STATUS_CHG)
  test.eq!((ev0.param >> 24_u64) & 0xFF_u64, 1_u64) # Port 1
  test.eq!(ev0.completion_code, xhci.TRB_CC_SUCCESS)

  # 4. Guest clears CSC and triggers Port Reset (`PORTSC_PR`) -> peer receives `usb_redir_reset`
  hc.mmio_write!(bar0 + xhci.XHCI_PORTSC_BASE, 4_u32, (xhci.PORTSC_PP | xhci.PORTSC_CSC | xhci.PORTSC_PR).to_u64, mut mem)
  psc_rst = hc.mmio_read(bar0 + xhci.XHCI_PORTSC_BASE, 4_u32).to_u32
  assert((psc_rst & xhci.PORTSC_PED) != 0_u32)
  assert((psc_rst & xhci.PORTSC_PRC) != 0_u32)
  assert((psc_rst & xhci.PORTSC_CSC) == 0_u32)
  test.eq!((psc_rst >> xhci.PORTSC_PLS_SHIFT) & 0x0F_u32, 0_u32) # U0
  ev_rst = read_event_trb(mem, ev_ring_gpa + ev_idx * 16_u64)
  ev_idx += 1_u64
  test.eq!(ev_rst.trb_type, xhci.TRB_TYPE_PORT_STATUS_CHG)

  (rst_type, _, _) = peer_read_frame!(peer_fd, true)
  test.eq!(rst_type, usbredir.USB_REDIR_RESET)

  # 5. Guest Command Ring: ENABLE_SLOT -> ADDRESS_DEVICE -> EVALUATE_CONTEXT
  mut cmd_idx = 0_u64
  write_trb!(mut mem, cmd_ring_gpa + cmd_idx * 16_u64, 0_u64, 0_u32, xhci.xhci_trb_pack_control(xhci.TRB_TYPE_ENABLE_SLOT, 0_u8, true))
  cmd_idx += 1_u64
  hc.mmio_write!(bar0 + xhci.XHCI_DB_BASE, 4_u32, 0_u64, mut mem)

  ev_en = read_event_trb(mem, ev_ring_gpa + ev_idx * 16_u64)
  ev_idx += 1_u64
  test.eq!(ev_en.trb_type, xhci.TRB_TYPE_CMD_COMPLETE)
  test.eq!(ev_en.completion_code, xhci.TRB_CC_SUCCESS)
  slot_id = ev_en.slot_id
  test.eq!(slot_id, 1_u8)

  # Populate Input Context for ADDRESS_DEVICE: add_flags = Slot(0) | EP0(1) = 3, port = 1, EP0 TR Deq = ep0_ring_gpa | 1
  _ = mem.zero_range!(in_ctx_gpa, 1056_u64)
  _ = mem.write_u32!(in_ctx_gpa + 4_u64, 0x0000_0003_u32) # add_flags
  # Input Slot Context (offset 32): DW0 ContextEntries=1, Speed=1; DW1 RootHubPort=1
  _ = mem.write_u32!(in_ctx_gpa + 32_u64, (1_u32 << 27_u32) | (1_u32 << 20_u32))
  _ = mem.write_u32!(in_ctx_gpa + 36_u64, 1_u32 << 16_u32)
  # Input EP0 Context (offset 64): DW1 EPType=4(Control), MPS=64; DW2..3 TR Deq = ep0_ring_gpa | 1
  _ = mem.write_u32!(in_ctx_gpa + 68_u64, (64_u32 << 16_u32) | (xhci.EP_TYPE_CONTROL.to_u32 << 3_u32))
  _ = mem.write_u64!(in_ctx_gpa + 72_u64, ep0_ring_gpa | 1_u64)

  write_trb!(mut mem, cmd_ring_gpa + cmd_idx * 16_u64, in_ctx_gpa, 0_u32, xhci.xhci_trb_pack_control(xhci.TRB_TYPE_ADDRESS_DEV, slot_id, true))
  cmd_idx += 1_u64
  hc.mmio_write!(bar0 + xhci.XHCI_DB_BASE, 4_u32, 0_u64, mut mem)

  ev_addr = read_event_trb(mem, ev_ring_gpa + ev_idx * 16_u64)
  ev_idx += 1_u64
  test.eq!(ev_addr.trb_type, xhci.TRB_TYPE_CMD_COMPLETE)
  test.eq!(ev_addr.completion_code, xhci.TRB_CC_SUCCESS)
  # Verify Output Device Context in guest RAM: Slot State = Addressed (2), EP0 State = Running (1)
  out_slot_dw3 = mem.read_u32(out_ctx_gpa + 12_u64).unwrap_or(0_u32)
  test.eq!((out_slot_dw3 >> 27_u32) & 0x1F_u32, 2_u32)
  assert((out_slot_dw3 & 0xFF_u32) >= 1_u32)
  out_ep0_dw0 = mem.read_u32(out_ctx_gpa + 32_u64).unwrap_or(0_u32)
  test.eq!(out_ep0_dw0 & 7_u32, 1_u32)

  # 6. EP0 GET_DESCRIPTOR (Device, 18 bytes) Setup/Data/Status TRBs -> real `AF_UNIX` `usb_redir_control_packet` roundtrip!
  mut ep0_idx = 0_u64
  # Setup packet LE: bmRequestType=0x80, bRequest=0x06, wValue=0x0100, wIndex=0x0000, wLength=18(0x0012)
  setup_q: UInt64 = 0x0012_0000_0100_0680_u64
  # Setup TRB (TRT=3 IN Data, IDT=1, Cycle=1)
  write_trb!(mut mem, ep0_ring_gpa + ep0_idx * 16_u64, setup_q, 8_u32, (3_u32 << 16_u32) | xhci.xhci_trb_pack_control(xhci.TRB_TYPE_SETUP, 0_u8, true) | xhci.TRB_FLAG_IDT)
  ep0_idx += 1_u64
  # Data TRB (DIR=IN, len=18, Cycle=1)
  write_trb!(mut mem, ep0_ring_gpa + ep0_idx * 16_u64, desc_buf_gpa, 18_u32, xhci.TRB_FLAG_DIR_IN | xhci.xhci_trb_pack_control(xhci.TRB_TYPE_DATA, 0_u8, true) | xhci.TRB_FLAG_ISP)
  ep0_idx += 1_u64
  # Status TRB (DIR=OUT, IOC=1, Cycle=1)
  status_trb_gpa = ep0_ring_gpa + ep0_idx * 16_u64
  write_trb!(mut mem, status_trb_gpa, 0_u64, 0_u32, xhci.xhci_trb_pack_control(xhci.TRB_TYPE_STATUS, 0_u8, true) | xhci.TRB_FLAG_IOC)
  ep0_idx += 1_u64

  # Ring DB[slot_id=1] target = DCI 1 (EP0)
  hc.mmio_write!(bar0 + xhci.XHCI_DB_BASE + slot_id.to_u64 * 4_u64, 4_u32, 1_u64, mut mem)

  # Peer receives `usb_redir_control_packet` with 16B 64-bit-id header!
  (c_type, c_id, c_body) = peer_read_frame!(peer_fd, true)
  test.eq!(c_type, usbredir.USB_REDIR_CONTROL_PACKET)
  test.eq!(c_body.size, 10_u64) # IN control request has 0 wire payload bytes
  test.eq!(c_body[0], 0x80_u8) # ep
  test.eq!(c_body[1], 0x06_u8) # GET_DESCRIPTOR
  test.eq!(c_body[2], 0x80_u8) # bmRequestType
  test.eq!(read_u16_le_arr(c_body, 4_u64), 0x0100_u16) # Device Descriptor
  test.eq!(read_u16_le_arr(c_body, 8_u64), 18_u16)     # wLength

  # Peer replies with 18-byte Xbox One Device Descriptor
  xbox_desc = [
    0x12_u8, 0x01_u8, 0x00_u8, 0x02_u8, 0xFF_u8, 0x47_u8, 0xD0_u8, 0x40_u8,
    0x5E_u8, 0x04_u8, 0xEA_u8, 0x02_u8, 0x01_u8, 0x03_u8, 0x01_u8, 0x02_u8,
    0x03_u8, 0x01_u8
  ]
  ctrl_reply = usbredir.encode_control_packet(
    c_id, 0x80_u8, 0x06_u8, 0x80_u8, usbredir.USB_REDIR_SUCCESS,
    0x0100_u16, 0x0000_u16, 18_u16, xbox_desc, true
  )
  test.eq!(kvm_abi.fd_write_bytes(peer_fd, ctrl_reply), 0_i32)

  assert(poll_until_event!(mut hc, mut mem))
  ev_ctrl = read_event_trb(mem, ev_ring_gpa + ev_idx * 16_u64)
  ev_idx += 1_u64
  test.eq!(ev_ctrl.trb_type, xhci.TRB_TYPE_TRANSFER_EVENT)
  test.eq!(ev_ctrl.completion_code, xhci.TRB_CC_SUCCESS)
  test.eq!(ev_ctrl.slot_id, slot_id)
  test.eq!(ev_ctrl.ep_id, 1_u8)
  test.eq!(ev_ctrl.param, status_trb_gpa)

  got_desc = match mem.read_bytes(desc_buf_gpa, 18_u64)
    when Ok(b) then b
    when Err(_) then assert(false); return
  end
  test.eq!(got_desc[0], 0x12_u8)
  test.eq!(got_desc[8], 0x5E_u8)  # VID 0x045E lo
  test.eq!(got_desc[9], 0x04_u8)  # VID 0x045E hi
  test.eq!(got_desc[10], 0xEA_u8) # PID 0x02EA lo
  test.eq!(got_desc[11], 0x02_u8) # PID 0x02EA hi

  # 7. EP0 SET_CONFIGURATION(1) -> intercepted as `usb_redir_set_configuration` (type 6) -> `configuration_status` (type 8)
  set_cfg_q: UInt64 = 0x0000_0000_0001_0900_u64 # bmReqType=0x00, bReq=0x09, wVal=1, wIdx=0, wLen=0
  write_trb!(mut mem, ep0_ring_gpa + ep0_idx * 16_u64, set_cfg_q, 8_u32, xhci.xhci_trb_pack_control(xhci.TRB_TYPE_SETUP, 0_u8, true) | xhci.TRB_FLAG_IDT)
  ep0_idx += 1_u64
  set_cfg_st_gpa = ep0_ring_gpa + ep0_idx * 16_u64
  write_trb!(mut mem, set_cfg_st_gpa, 0_u64, 0_u32, xhci.TRB_FLAG_DIR_IN | xhci.xhci_trb_pack_control(xhci.TRB_TYPE_STATUS, 0_u8, true) | xhci.TRB_FLAG_IOC)
  ep0_idx += 1_u64
  hc.mmio_write!(bar0 + xhci.XHCI_DB_BASE + slot_id.to_u64 * 4_u64, 4_u32, 1_u64, mut mem)

  (sc_type, sc_id, sc_body) = peer_read_frame!(peer_fd, true)
  test.eq!(sc_type, usbredir.USB_REDIR_SET_CONFIGURATION)
  test.eq!(sc_body.size, 1_u64)
  test.eq!(sc_body[0], 1_u8)
  mut cfg_st_body = [usbredir.USB_REDIR_SUCCESS, 1_u8]
  test.eq!(kvm_abi.fd_write_bytes(peer_fd, usbredir.encode_packet_frame(usbredir.USB_REDIR_CONFIGURATION_STATUS, sc_id, cfg_st_body, true)), 0_i32)
  assert(poll_until_event!(mut hc, mut mem))
  ev_sc = read_event_trb(mem, ev_ring_gpa + ev_idx * 16_u64)
  ev_idx += 1_u64
  test.eq!(ev_sc.trb_type, xhci.TRB_TYPE_TRANSFER_EVENT)
  test.eq!(ev_sc.completion_code, xhci.TRB_CC_SUCCESS)

  # 8. CONFIGURE_ENDPOINT adding DCI 3 (EP 0x81 Interrupt IN) & DCI 5 (EP 0x82 Bulk IN)
  _ = mem.zero_range!(in_ctx_gpa, 1056_u64)
  # add_flags: Slot(0) | DCI 3 (bit 3) | DCI 5 (bit 5) = 0x29
  _ = mem.write_u32!(in_ctx_gpa + 4_u64, 0x0000_0029_u32)
  _ = mem.write_u32!(in_ctx_gpa + 32_u64, (5_u32 << 27_u32) | (1_u32 << 20_u32))
  _ = mem.write_u32!(in_ctx_gpa + 36_u64, 1_u32 << 16_u32)
  # DCI 3 (EP 0x81 Interrupt IN): offset (3+1)*32 = 128
  _ = mem.write_u32!(in_ctx_gpa + 128_u64 + 4_u64, (64_u32 << 16_u32) | (xhci.EP_TYPE_INTR_IN.to_u32 << 3_u32))
  _ = mem.write_u64!(in_ctx_gpa + 128_u64 + 8_u64, intr_ring_gpa | 1_u64)
  # DCI 5 (EP 0x82 Bulk IN): offset (5+1)*32 = 192
  _ = mem.write_u32!(in_ctx_gpa + 192_u64 + 4_u64, (512_u32 << 16_u32) | (xhci.EP_TYPE_BULK_IN.to_u32 << 3_u32))
  _ = mem.write_u64!(in_ctx_gpa + 192_u64 + 8_u64, bulk_ring_gpa | 1_u64)

  write_trb!(mut mem, cmd_ring_gpa + cmd_idx * 16_u64, in_ctx_gpa, 0_u32, xhci.xhci_trb_pack_control(xhci.TRB_TYPE_CONFIG_EP, slot_id, true))
  cmd_idx += 1_u64
  hc.mmio_write!(bar0 + xhci.XHCI_DB_BASE, 4_u32, 0_u64, mut mem)
  ev_cfg = read_event_trb(mem, ev_ring_gpa + ev_idx * 16_u64)
  ev_idx += 1_u64
  test.eq!(ev_cfg.trb_type, xhci.TRB_TYPE_CMD_COMPLETE)
  test.eq!(ev_cfg.completion_code, xhci.TRB_CC_SUCCESS)
  # Output Slot Context DW3 Slot State = Configured (3)
  test.eq!((mem.read_u32(out_ctx_gpa + 12_u64).unwrap_or(0_u32) >> 27_u32) & 0x1F_u32, 3_u32)

  # 9. Interrupt IN Xbox-style 20-byte GIP report roundtrip on DCI 3 (EP 0x81)!
  write_trb!(
    mut mem, intr_ring_gpa, intr_buf_gpa, 64_u32,
    xhci.xhci_trb_pack_control(xhci.TRB_TYPE_NORMAL, 0_u8, true) | xhci.TRB_FLAG_IOC | xhci.TRB_FLAG_ISP
  )
  hc.mmio_write!(bar0 + xhci.XHCI_DB_BASE + slot_id.to_u64 * 4_u64, 4_u32, 3_u64, mut mem)

  (i_type, i_id, i_body) = peer_read_frame!(peer_fd, true)
  test.eq!(i_type, usbredir.USB_REDIR_INTERRUPT_PACKET)
  test.eq!(i_body.size, 4_u64)
  test.eq!(i_body[0], 0x81_u8)
  test.eq!(read_u16_le_arr(i_body, 2_u64), 64_u16)

  xbox_report = [
    0x20_u8, 0x00_u8, 0x01_u8, 0x0E_u8, 0x10_u8, 0x00_u8, 0x00_u8, 0x00_u8,
    0xFF_u8, 0x03_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x40_u8, 0x00_u8, 0x80_u8,
    0x00_u8, 0x00_u8, 0xAA_u8, 0x55_u8
  ]
  intr_reply = usbredir.encode_interrupt_packet(i_id, 0x81_u8, usbredir.USB_REDIR_SUCCESS, 20_u16, xbox_report, true)
  test.eq!(kvm_abi.fd_write_bytes(peer_fd, intr_reply), 0_i32)

  assert(poll_until_event!(mut hc, mut mem))
  ev_intr = read_event_trb(mem, ev_ring_gpa + ev_idx * 16_u64)
  ev_idx += 1_u64
  test.eq!(ev_intr.trb_type, xhci.TRB_TYPE_TRANSFER_EVENT)
  test.eq!(ev_intr.completion_code, xhci.TRB_CC_SHORT_PACKET) # 20 < 64 => SHORT_PACKET
  test.eq!(ev_intr.residual_length, 44_u32)                   # 64 - 20 = 44
  test.eq!(ev_intr.slot_id, slot_id)
  test.eq!(ev_intr.ep_id, 3_u8)
  got_rep = mem.read_bytes(intr_buf_gpa, 20_u64).unwrap_or(Array[UInt8].new)
  test.eq!(got_rep[0], 0x20_u8)
  test.eq!(got_rep[4], 0x10_u8)
  test.eq!(got_rep[18], 0xAA_u8)
  test.eq!(got_rep[19], 0x55_u8)

  # 10. Bulk IN roundtrip on DCI 5 (EP 0x82) using 32-bit bulk length header!
  write_trb!(
    mut mem, bulk_ring_gpa, bulk_buf_gpa, 512_u32,
    xhci.xhci_trb_pack_control(xhci.TRB_TYPE_NORMAL, 0_u8, true) | xhci.TRB_FLAG_IOC | xhci.TRB_FLAG_ISP
  )
  hc.mmio_write!(bar0 + xhci.XHCI_DB_BASE + slot_id.to_u64 * 4_u64, 4_u32, 5_u64, mut mem)

  (b_type, b_id, b_body) = peer_read_frame!(peer_fd, true)
  test.eq!(b_type, usbredir.USB_REDIR_BULK_PACKET)
  test.eq!(b_body.size, 10_u64) # 32-bit bulk length header (ep, status, len_lo, stream_id, len_hi)
  test.eq!(b_body[0], 0x82_u8)
  test.eq!(read_u16_le_arr(b_body, 2_u64), 512_u16)

  bulk_data = [0x48_u8, 0x59_u8, 0x55_u8, 0x53_u8, 0x42_u8, 0x33_u8, 0x21_u8, 0x00_u8]
  bulk_reply = usbredir.encode_bulk_packet(b_id, 0x82_u8, usbredir.USB_REDIR_SUCCESS, 8_u32, 0_u32, bulk_data, true, true)
  test.eq!(kvm_abi.fd_write_bytes(peer_fd, bulk_reply), 0_i32)

  assert(poll_until_event!(mut hc, mut mem))
  ev_bulk = read_event_trb(mem, ev_ring_gpa + ev_idx * 16_u64)
  ev_idx += 1_u64
  test.eq!(ev_bulk.trb_type, xhci.TRB_TYPE_TRANSFER_EVENT)
  test.eq!(ev_bulk.completion_code, xhci.TRB_CC_SHORT_PACKET)
  test.eq!(ev_bulk.residual_length, 504_u32) # 512 - 8
  test.eq!(ev_bulk.ep_id, 5_u8)
  got_bulk = mem.read_bytes(bulk_buf_gpa, 8_u64).unwrap_or(Array[UInt8].new)
  test.eq!(got_bulk[0], 0x48_u8) # 'H'
  test.eq!(got_bulk[4], 0x42_u8) # 'B'

  # 11. Clean `usb_redir_device_disconnect` -> `PORTSC` unplug + `PORT_STATUS_CHG` + `device_disconnect_ack` (type 24)
  disc_frame = usbredir.encode_packet_frame(usbredir.USB_REDIR_DEVICE_DISCONNECT, 0_u64, Array[UInt8].new, true)
  test.eq!(kvm_abi.fd_write_bytes(peer_fd, disc_frame), 0_i32)
  assert(poll_until_event!(mut hc, mut mem))
  assert(!hc.usb_device_connected?)

  psc_disc = hc.mmio_read(bar0 + xhci.XHCI_PORTSC_BASE, 4_u32).to_u32
  assert((psc_disc & xhci.PORTSC_CCS) == 0_u32)
  assert((psc_disc & xhci.PORTSC_PED) == 0_u32)
  assert((psc_disc & xhci.PORTSC_CSC) != 0_u32)

  ev_disc = read_event_trb(mem, ev_ring_gpa + ev_idx * 16_u64)
  test.eq!(ev_disc.trb_type, xhci.TRB_TYPE_PORT_STATUS_CHG)

  (ack_type, _, ack_body) = peer_read_frame!(peer_fd, true)
  test.eq!(ack_type, usbredir.USB_REDIR_DEVICE_DISCONNECT_ACK)
  test.eq!(ack_body.size, 0_u64)

  _ = kvm_abi.close_fd(peer_fd)
  hc.close!
  assert(!fs.exists?(sock_path))
  puts("  [ok] full xHCI 1.2 guest-RAM-DMA + live AF_UNIX usbredir 0.7 Xbox lifecycle")
end

# ============================================================================
# Test 3: `VmSpec` `usbRedirSockets`, `VirtualMachine` PCI Wiring, `vm.usb_info` & Reboot Carry
# ============================================================================

def test_vmm_control_usb_info_and_reboot_carry!
  sock0 = "/tmp/hyperion_vmm_usb_#{kvm_abi.getpid}_0.sock"
  sock1 = "/tmp/hyperion_vmm_usb_#{kvm_abi.getpid}_1.sock"
  _ = kvm_abi.unlink_path(sock0)
  _ = kvm_abi.unlink_path(sock1)

  raw_spec = "{\"schemaVersion\":1,\"vmId\":\"usb-vm\",\"name\":\"usb-vm\",\"cpuCores\":1,\"ramMB\":64,\"useQ35\":true,\"usbRedirSockets\":[\"#{sock0}\",\"#{sock1}\"]}"
  spec = match control.VmSpec.from_json(raw_spec)
    when Ok(s) then s
    when Err(_) then assert(false); return
  end
  test.eq!(spec.usb_redir_sockets.size, 2_u64)
  assert("\"usbRedirSockets\":[" in spec.to_json)

  cfg = spec.to_vm_config
  assert(cfg.enable_xhci)
  test.eq!(cfg.usb_redir_sockets.size, 2_u64)

  mut vm = match vmm.VirtualMachine.create(take cfg)
    when Ok(v) then v
    when Err(_) then assert(false); return
  end
  test.eq!(vm.xhci_devices.size, 1_u64)
  assert(fs.exists?(sock0))
  assert(fs.exists?(sock1))

  # Verify PCIe ECAM exposes 1B36:000D at xhci_pci_slot
  ecam_id = pci.PCIE_ECAM_BASE + pci.ecam_offset(0_u64, vm.xhci_pci_slot.to_u64, 0_u64, 0_u64)
  vid_did = vm.handle_mmio_read!(ecam_id, 4_u32).to_u32
  test.eq!(vid_did & 0xFFFF_u32, pci.XHCI_PCI_VENDOR_ID.to_u32)
  test.eq!((vid_did >> 16_u32) & 0xFFFF_u32, pci.XHCI_PCI_DEVICE_ID.to_u32)

  # Connect a peer on slot 0 and query `vm.usb_info` via HyperionCtl
  pfd = kvm_abi.unix_connect(sock0)
  assert(pfd >= 0_i32)
  _ = vm.poll_background_io!
  (_, _, _) = peer_read_frame!(pfd, false) # drain Hyperion hello

  resp = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"u1\",\"op\":\"vm.usb_info\"}")
  assert("\"ok\":true" in resp)
  assert("\"controller\":\"qemu-xhci\"" in resp)
  assert("\"listening\":true" in resp)
  assert("\"client_connected\":true" in resp)

  # Simulate warm guest reboot carrying live `UsbRedirServer` without unlinking sockets
  mut carry = Array[usbredir.UsbRedirServer].new
  mut reboot_cfg = vm.clone_config_for_reboot(true, true, true)
  test.eq!(reboot_cfg.usb_redir_sockets.size, 0_u64)
  assert(reboot_cfg.enable_xhci)
  vm.detach_usbredir_for_reboot!(carry)
  test.eq!(carry.size, 1_u64)
  vm.shutdown_cleanup!
  # Sockets MUST still exist after old VM shutdown because they were detached for reboot!
  assert(fs.exists?(sock0))

  mut vm2 = match vmm.VirtualMachine.create(take reboot_cfg)
    when Ok(v) then v
    when Err(_) then assert(false); return
  end
  orig_socks = [sock0.to_string, sock1.to_string]
  vm2.attach_usbredir_from_reboot!(carry, orig_socks)
  assert(vm2.xhci_devices[0].usbredir_srv.slots[0].client_connected?)

  _ = kvm_abi.close_fd(pfd)
  vm2.shutdown_cleanup!
  assert(!fs.exists?(sock0))
  assert(!fs.exists?(sock1))
  puts("  [ok] VmSpec usbRedirSockets, PCIe ECAM 1B36:000D, vm.usb_info, and warm-reboot carry")
end

def main
  puts("=== Hyperion xHCI 1.2 + usbredir 0.7 Integration Spec ===")
  test_verified_kernels_and_pci_config!
  test_xhci_guest_ram_dma_and_usbredir_lifecycle!
  test_vmm_control_usb_info_and_reboot_carry!
  puts("ALL xHCI + usbredir INTEGRATION TESTS PASSED!")
end
