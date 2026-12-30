# Hyperion — Real Guest-RAM-DMA PCIe xHCI 1.2 Controller & `usbredir` 0.7 Bridge (HW-04)
#
# 100% pure Demantoid. ZERO QEMU, zero custom C files.
# Implements:
# - PCIe xHCI 1.2 MMIO Register Space (BAR0 = 16 KiB, compatible with Windows 11
#   `USBXHCI.SYS` / `XUSB22.SYS` and Linux `xhci_hcd`):
#   * Capability Registers (0x0000): CAPLENGTH=0x40, HCIVERSION=0x0100, HCSPARAMS1/2/3,
#     HCCPARAMS1 (AC64=1, xECP -> 0x0400), DBOFF=0x2000, RTSOFF=0x1000.
#   * Operational Registers (0x0040): USBCMD, USBSTS, PAGESIZE=1, DNCTRL, CRCR (64-bit),
#     DCBAAP (64-bit), CONFIG.
#   * xHCI Extended Capabilities (0x0400): USB 2.0 (ports 1..4) + USB 3.0 (ports 5..8)
#     Supported Protocol Capabilities.
#   * Root Hub Port Registers (0x0440): PORTSC[0..7] with full CCS/PED/PR/PLS/Speed/PP/
#     CSC/PRC/WRC W1C semantics and Port Reset -> `usb_redir_reset`.
#   * Runtime Registers (0x1000): MFINDEX + Interrupter 0 (IMAN, IMOD, ERSTSZ, ERSTBA, ERDP)
#     writing real 16-byte Event TRBs into guest RAM ERST segments.
#   * Doorbell Array (0x2000): DB[0] drains guest RAM Command Ring (`CRCR`), DB[1..N]
#     drains guest RAM Transfer Rings (Control Setup/Data/Status + Bulk/Interrupt/Isoch)
#     bridged asynchronously over `usbredir` 0.7 AF_UNIX sockets.
# - Formally verified ring wrap, doorbell/slot/endpoint/PORTSC/context-offset bounds
#   proofs (`dm verify`, 0 sorry).
# - Retains backwards-compatible in-memory ring helpers & USB/IP framing codec.

module HyperionXhci

import memory
import usbredir

# ============================================================================
# xHCI 1.2 Architectural Constants
# ============================================================================

pub const XHCI_CAPLENGTH: UInt8 = 0x40_u8
pub const XHCI_HCIVERSION: UInt16 = 0x0100_u16 # xHCI 1.0 (stock Win11 USBXHCI.SYS & Linux xhci_hcd)
pub const XHCI_OP_BASE: UInt64 = 0x0040_u64
pub const XHCI_EXTCAP_BASE: UInt64 = 0x0400_u64
pub const XHCI_PORTSC_BASE: UInt64 = 0x0440_u64
pub const XHCI_RT_BASE: UInt64 = 0x1000_u64
pub const XHCI_DB_BASE: UInt64 = 0x2000_u64
pub const XHCI_MSIX_BASE: UInt64 = 0x3000_u64
pub const XHCI_MMIO_SIZE: UInt64 = 0x4000_u64

# Operational Register Offsets (relative to XHCI_OP_BASE)
pub const XHCI_OP_USBCMD: UInt64 = 0x00_u64
pub const XHCI_OP_USBSTS: UInt64 = 0x04_u64
pub const XHCI_OP_PAGESIZE: UInt64 = 0x08_u64
pub const XHCI_OP_DNCTRL: UInt64 = 0x14_u64
pub const XHCI_OP_CRCR_LO: UInt64 = 0x18_u64
pub const XHCI_OP_CRCR_HI: UInt64 = 0x1C_u64
pub const XHCI_OP_DCBAAP_LO: UInt64 = 0x30_u64
pub const XHCI_OP_DCBAAP_HI: UInt64 = 0x34_u64
pub const XHCI_OP_CONFIG: UInt64 = 0x38_u64

# Runtime Interrupter 0 Offsets (relative to XHCI_RT_BASE)
pub const XHCI_RT_MFINDEX: UInt64 = 0x00_u64
pub const XHCI_RT_IR0_IMAN: UInt64 = 0x20_u64
pub const XHCI_RT_IR0_IMOD: UInt64 = 0x24_u64
pub const XHCI_RT_IR0_ERSTSZ: UInt64 = 0x28_u64
pub const XHCI_RT_IR0_ERSTBA_LO: UInt64 = 0x30_u64
pub const XHCI_RT_IR0_ERSTBA_HI: UInt64 = 0x34_u64
pub const XHCI_RT_IR0_ERDP_LO: UInt64 = 0x38_u64
pub const XHCI_RT_IR0_ERDP_HI: UInt64 = 0x3C_u64

# USBCMD / USBSTS / IMAN / ERDP bits
pub const USBCMD_RUN: UInt32 = 0x0000_0001_u32
pub const USBCMD_HCRST: UInt32 = 0x0000_0002_u32
pub const USBCMD_INTE: UInt32 = 0x0000_0004_u32
pub const USBCMD_HSEE: UInt32 = 0x0000_0008_u32

pub const USBSTS_HCH: UInt32 = 0x0000_0001_u32
pub const USBSTS_HSE: UInt32 = 0x0000_0004_u32
pub const USBSTS_EINT: UInt32 = 0x0000_0008_u32
pub const USBSTS_PCD: UInt32 = 0x0000_0010_u32
pub const USBSTS_CNR: UInt32 = 0x0000_0800_u32

pub const IMAN_IP: UInt32 = 0x0000_0001_u32
pub const IMAN_IE: UInt32 = 0x0000_0002_u32
pub const ERDP_EHB: UInt64 = 0x0000_0008_u64

# PORTSC bits
pub const PORTSC_CCS: UInt32 = 0x0000_0001_u32
pub const PORTSC_PED: UInt32 = 0x0000_0002_u32
pub const PORTSC_PR: UInt32 = 0x0000_0010_u32
pub const PORTSC_PLS_MASK: UInt32 = 0x0000_01E0_u32
pub const PORTSC_PLS_SHIFT: UInt32 = 5_u32
pub const PORTSC_PP: UInt32 = 0x0000_0200_u32
pub const PORTSC_SPEED_MASK: UInt32 = 0x0000_3C00_u32
pub const PORTSC_SPEED_SHIFT: UInt32 = 10_u32
pub const PORTSC_LWS: UInt32 = 0x0001_0000_u32
pub const PORTSC_CSC: UInt32 = 0x0002_0000_u32
pub const PORTSC_PEC: UInt32 = 0x0004_0000_u32
pub const PORTSC_WRC: UInt32 = 0x0008_0000_u32
pub const PORTSC_OCC: UInt32 = 0x0010_0000_u32
pub const PORTSC_PRC: UInt32 = 0x0020_0000_u32
pub const PORTSC_PLC: UInt32 = 0x0040_0000_u32
pub const PORTSC_CEC: UInt32 = 0x0080_0000_u32
pub const PORTSC_WPR: UInt32 = 0x8000_0000_u32
pub const PORTSC_W1C_MASK: UInt32 = 0x00FE_0000_u32

# TRB Types (bits 15:10 of control dword)
pub const TRB_TYPE_NORMAL: UInt8 = 1_u8
pub const TRB_TYPE_SETUP: UInt8 = 2_u8
pub const TRB_TYPE_DATA: UInt8 = 3_u8
pub const TRB_TYPE_STATUS: UInt8 = 4_u8
pub const TRB_TYPE_ISOCH: UInt8 = 5_u8
pub const TRB_TYPE_LINK: UInt8 = 6_u8
pub const TRB_TYPE_EVENT_DATA: UInt8 = 7_u8
pub const TRB_TYPE_NOOP: UInt8 = 8_u8
pub const TRB_TYPE_ENABLE_SLOT: UInt8 = 9_u8
pub const TRB_TYPE_DISABLE_SLOT: UInt8 = 10_u8
pub const TRB_TYPE_ADDRESS_DEV: UInt8 = 11_u8
pub const TRB_TYPE_CONFIG_EP: UInt8 = 12_u8
pub const TRB_TYPE_EVALUATE_CTX: UInt8 = 13_u8
pub const TRB_TYPE_RESET_EP: UInt8 = 14_u8
pub const TRB_TYPE_STOP_EP: UInt8 = 15_u8
pub const TRB_TYPE_SET_TR_DEQ: UInt8 = 16_u8
pub const TRB_TYPE_RESET_DEV: UInt8 = 17_u8
pub const TRB_TYPE_NOOP_CMD: UInt8 = 23_u8
pub const TRB_TYPE_TRANSFER_EVENT: UInt8 = 32_u8
pub const TRB_TYPE_CMD_COMPLETE: UInt8 = 33_u8
pub const TRB_TYPE_PORT_STATUS_CHG: UInt8 = 34_u8

# TRB Control Flags
pub const TRB_FLAG_CYCLE: UInt32 = 0x0000_0001_u32
pub const TRB_FLAG_TC: UInt32 = 0x0000_0002_u32     # Link TRB Toggle Cycle
pub const TRB_FLAG_ISP: UInt32 = 0x0000_0004_u32    # Interrupt on Short Packet
pub const TRB_FLAG_ED: UInt32 = 0x0000_0004_u32     # Event Data bit in Transfer Event
pub const TRB_FLAG_CH: UInt32 = 0x0000_0010_u32     # Chain bit
pub const TRB_FLAG_IOC: UInt32 = 0x0000_0020_u32    # Interrupt on Completion
pub const TRB_FLAG_IDT: UInt32 = 0x0000_0040_u32    # Immediate Data
pub const TRB_FLAG_BSR: UInt32 = 0x0000_0200_u32    # Block Set Address Request / Deconfigure
pub const TRB_FLAG_DIR_IN: UInt32 = 0x0001_0000_u32 # Data/Status stage direction IN

# TRB Completion Codes
pub const TRB_CC_SUCCESS: UInt8 = 1_u8
pub const TRB_CC_BABBLE: UInt8 = 3_u8
pub const TRB_CC_USB_TX_ERR: UInt8 = 4_u8
pub const TRB_CC_TRB_ERROR: UInt8 = 5_u8
pub const TRB_CC_STALL: UInt8 = 6_u8
pub const TRB_CC_NO_SLOTS: UInt8 = 9_u8
pub const TRB_CC_SLOT_NOT_ENABLED: UInt8 = 11_u8
pub const TRB_CC_EP_NOT_ENABLED: UInt8 = 12_u8
pub const TRB_CC_SHORT_PACKET: UInt8 = 13_u8
pub const TRB_CC_CONTEXT_STATE_ERR: UInt8 = 19_u8
pub const TRB_CC_CMD_RING_STOPPED: UInt8 = 24_u8
pub const TRB_CC_STOPPED: UInt8 = 26_u8

# Endpoint Type codes (xHCI Table 6-9 EP Context DW1 bits 5:3)
pub const EP_TYPE_INVALID: UInt8 = 0_u8
pub const EP_TYPE_ISOCH_OUT: UInt8 = 1_u8
pub const EP_TYPE_BULK_OUT: UInt8 = 2_u8
pub const EP_TYPE_INTR_OUT: UInt8 = 3_u8
pub const EP_TYPE_CONTROL: UInt8 = 4_u8
pub const EP_TYPE_ISOCH_IN: UInt8 = 5_u8
pub const EP_TYPE_BULK_IN: UInt8 = 6_u8
pub const EP_TYPE_INTR_IN: UInt8 = 7_u8

# USB/IP Wire Protocol Command Codes (48-byte big-endian header)
pub const USBIP_CMD_SUBMIT: UInt32 = 0x0000_0001_u32
pub const USBIP_CMD_UNLINK: UInt32 = 0x0000_0002_u32
pub const USBIP_RET_SUBMIT: UInt32 = 0x0000_0003_u32
pub const USBIP_RET_UNLINK: UInt32 = 0x0000_0004_u32
pub const USBIP_HEADER_LEN: UInt64 = 48_u64

# ============================================================================
# Formally Verified xHCI Ring, Doorbell, Slot, Context & TRB Kernels (`dm verify`)
# ============================================================================

pub verified total def xhci_ring_next(idx: UInt64, capacity: UInt64) -> res: UInt64
  requires capacity >= 2 && capacity <= 65536
  requires idx < capacity
  ensures  res < capacity
  ensures  (idx + 1 < capacity ==> res == idx + 1)
  ensures  (idx + 1 == capacity ==> res == 0)

  if idx + 1 == capacity
    0
  else
    idx + 1
  end
end

pub verified total def xhci_doorbell_slot(offset: UInt64, max_slots: UInt64) -> res: UInt64
  requires max_slots >= 1 && max_slots <= 255
  requires offset < (max_slots + 1) * 4
  ensures  res <= max_slots && res == offset / 4

  offset / 4
end

pub verified total def xhci_endpoint_id_valid?(ep_id: UInt8) -> res: Bool
  ensures res == (ep_id >= 1 && ep_id <= 31)

  ep_id >= 1 && ep_id <= 31
end

pub verified total def xhci_trb_pack_control(trb_type: UInt8, slot_id: UInt8, cycle: Bool) -> res: UInt32
  requires trb_type <= 63
  ensures  ((res >> 10) & 63) == trb_type.to_u32
  ensures  ((res >> 24) & 255) == slot_id.to_u32
  ensures  (cycle ==> (res & 1) == 1)
  ensures  (!cycle ==> (res & 1) == 0)

  c = if cycle then 1_u32 else 0_u32 end
  slot_id.to_u32 * 16777216_u32 + trb_type.to_u32 * 1024_u32 + c
end

pub verified total def xhci_transfer_event_control(slot_id: UInt8, ep_id: UInt8, ed: Bool, cycle: Bool) -> res: UInt32
  requires ep_id <= 31
  ensures  ((res >> 10) & 63) == 32
  ensures  ((res >> 16) & 31) == ep_id.to_u32
  ensures  ((res >> 24) & 255) == slot_id.to_u32

  c = if cycle then 1_u32 else 0_u32 end
  ed_bit = if ed then 4_u32 else 0_u32 end
  slot_id.to_u32 * 16777216_u32 + ep_id.to_u32 * 65536_u32 + 32_u32 * 1024_u32 + ed_bit + c
end

pub verified total def xhci_portsc_index(offset: UInt64, max_ports: UInt64) -> res: UInt64
  requires max_ports >= 1 && max_ports <= 127
  requires offset < max_ports * 16
  ensures  res < max_ports && res == offset / 16

  offset / 16
end

# 32-byte Output Device Context byte offset for Device Context Index (0=Slot, 1..31=EPs)
pub verified total def xhci_out_ctx_offset(dci: UInt64) -> res: UInt64
  requires dci <= 31
  ensures  res + 32 <= 1024 && (res % 32) == 0 && res == dci * 32

  dci * 32
end

# 32-byte Input Context byte offset (0=InputCtrl, 1=Slot, 2..32=EP1..EP31)
pub verified total def xhci_in_ctx_offset(dci: UInt64) -> res: UInt64
  requires dci <= 31
  ensures  res + 32 <= 1056 && (res % 32) == 0 && res == (dci + 1) * 32

  (dci + 1) * 32
end

# Maps usbredir slot index (0..3) and xHCI speed (1..4) to 1-based root hub port
pub verified total def xhci_port_for_usbredir_slot(slot_idx: UInt64, xhci_speed: UInt8, max_ports: UInt64) -> res: UInt64
  requires slot_idx < 4 && max_ports >= 4 && max_ports <= 127
  ensures  res >= 1 && res <= max_ports

  if xhci_speed == 4
    if max_ports >= 8
      slot_idx + 5
    else
      slot_idx + 1
    end
  else
    slot_idx + 1
  end
end

# ============================================================================
# TRB & Ring Structures
# ============================================================================

pub struct XhciTrb
  param: UInt64
  status: UInt32
  control: UInt32
end

impl XhciTrb
  pub def make(trb_type: UInt8, param: UInt64 = 0_u64, status: UInt32 = 0_u32, slot_id: UInt8 = 0_u8, cycle: Bool = true) -> XhciTrb
    tt = if trb_type > 63_u8 then 63_u8 else trb_type end
    XhciTrb.new(
      param: param,
      status: status,
      control: xhci_trb_pack_control(tt, slot_id, cycle)
    )
  end

  pub def trb_type -> UInt8 = ((@control >> 10_u32) & 0x3F_u32).to_u8
  pub def slot_id -> UInt8 = ((@control >> 24_u32) & 0xFF_u32).to_u8
  pub def ep_id -> UInt8 = ((@control >> 16_u32) & 0x1F_u32).to_u8
  pub def cycle_bit -> Bool = (@control & 1_u32) != 0_u32
  pub def completion_code -> UInt8 = ((@status >> 24_u32) & 0xFF_u32).to_u8
  pub def residual_length -> UInt32 = @status & 0x00FF_FFFF_u32
end

pub struct XhciTrbRing
  entries: Array[XhciTrb]
  capacity: UInt64
  enq_idx: UInt64
  deq_idx: UInt64
  count: UInt64
  cycle: Bool
end

impl XhciTrbRing
  pub def create(capacity: UInt64 = 64_u64) -> XhciTrbRing
    cap = if capacity < 2_u64 then 2_u64 elsif capacity > 4096_u64 then 4096_u64 else capacity end
    arr = Array[XhciTrb].new
    i = 0_u64
    while i < cap
      arr.push!(XhciTrb.new(param: 0_u64, status: 0_u32, control: 0_u32))
      i += 1_u64
    end
    XhciTrbRing.new(entries: arr, capacity: cap, enq_idx: 0_u64, deq_idx: 0_u64, count: 0_u64, cycle: true)
  end

  pub def push!(trb: XhciTrb) -> Bool
    return false if @count >= @capacity
    @entries[@enq_idx] = trb
    next_i = xhci_ring_next(@enq_idx, @capacity)
    if next_i == 0_u64
      @cycle = !@cycle
    end
    @enq_idx = next_i
    @count += 1_u64
    true
  end

  pub def pop! -> Option[XhciTrb]
    return None if @count == 0_u64
    t = @entries[@deq_idx]
    @deq_idx = xhci_ring_next(@deq_idx, @capacity)
    @count -= 1_u64
    Some(t)
  end

  pub def pending -> UInt64 = @count
end

# ============================================================================
# Device Slot, Endpoint Context, DMA Scatter-Gather & Pending Async Transfers
# ============================================================================

pub enum SlotState = Disabled | Enabled | Default | Addressed | Configured
pub enum EndpointState = EpDisabled | EpRunning | EpHalted | EpStopped

pub struct XhciEndpoint
  ep_id: UInt8
  ep_type: UInt8
  state: EndpointState
  max_packet_size: UInt16
  tr_deq_gpa: UInt64
  tr_cycle: Bool
  transfers_completed: UInt64
end

pub struct XhciSlot
  slot_id: UInt8
  state: SlotState
  usb_address: UInt8
  port_num: UInt8
  out_ctx_gpa: UInt64
  endpoints: Array[XhciEndpoint]
end

impl XhciSlot
  pub def empty(slot_id: UInt8) -> XhciSlot
    eps = Array[XhciEndpoint].new
    i = 1_u8
    while i <= 31_u8
      eps.push!(XhciEndpoint.new(
        ep_id: i,
        ep_type: if i == 1_u8 then EP_TYPE_CONTROL else EP_TYPE_INVALID end,
        state: EndpointState::EpDisabled,
        max_packet_size: 64_u16,
        tr_deq_gpa: 0_u64,
        tr_cycle: true,
        transfers_completed: 0_u64
      ))
      i += 1_u8
    end
    XhciSlot.new(
      slot_id: slot_id,
      state: SlotState::Disabled,
      usb_address: 0_u8,
      port_num: 0_u8,
      out_ctx_gpa: 0_u64,
      endpoints: eps
    )
  end
end

pub struct UsbPassthroughDevice
  host_bus: UInt8
  host_addr: UInt8
  vendor_id: UInt16
  product_id: UInt16
  speed: UInt8 # 1=FS, 2=LS, 3=HS, 4=SS (USB 3.0)
  port_num: UInt8
  attached: Bool
end

pub struct XhciDmaSegment
  gpa: UInt64
  len: UInt32
end

pub struct PendingUsbTransfer
  req_id: UInt64
  usbredir_slot: UInt8
  xhci_slot_id: UInt8
  dci: UInt8
  is_control: Bool
  is_in: Bool
  is_get_cfg: Bool
  is_get_alt: Bool
  requested_len: UInt32
  data_trb_gpa: UInt64
  data_ioc: Bool
  data_isp: Bool
  status_trb_gpa: UInt64
  status_ioc: Bool
  has_event_data: Bool
  event_data_param: UInt64
  event_data_ioc: Bool
  segments: Array[XhciDmaSegment]
end

# ============================================================================
# XhciController — Full Guest-RAM-DMA xHCI 1.2 PCI Controller + `usbredir`
# ============================================================================

pub struct XhciController
  base_gpa: UInt64
  start_ns: Int64
  max_slots: UInt8
  max_ports: UInt8
  usbcmd: UInt32
  usbsts: UInt32
  dnctrl: UInt32
  crcr: UInt64
  cmd_deq_gpa: UInt64
  cmd_cycle: Bool
  cmd_ring_running: Bool
  dcbaap: UInt64
  config_reg: UInt32
  iman: UInt32
  imod: UInt32
  erstsz: UInt32
  erstba: UInt64
  erdp: UInt64
  ev_seg_idx: UInt32
  ev_trb_idx: UInt32
  ev_cycle: Bool
  msix_pending: Bool
  portsc: Array[UInt32]
  portpmsc: Array[UInt32]
  port_redir_slot: Array[Int32]
  slots: Array[XhciSlot]
  cmd_ring: XhciTrbRing
  event_ring: XhciTrbRing
  passthrough_devs: Array[UsbPassthroughDevice]
  usbredir_srv: usbredir.UsbRedirServer
  pending_xfers: Array[PendingUsbTransfer]
  next_req_id: UInt64
  irq_count: UInt64
  next_usb_addr: UInt8
end

impl Drop for XhciController
  def drop!
    @usbredir_srv.close_all!
  end
end

def default_port_redir_slots(count: UInt8) -> Array[Int32]
  arr = Array[Int32].new
  i = 0_u8
  while i < count
    arr.push!(-1_i32)
    i += 1_u8
  end
  arr
end

def default_port_pmsc(count: UInt8) -> Array[UInt32]
  arr = Array[UInt32].new
  i = 0_u8
  while i < count
    arr.push!(0_u32)
    i += 1_u8
  end
  arr
end

def copy_guest_ctx_32!(mut mem: memory.GuestMemory, dst_gpa: UInt64, src_gpa: UInt64)
  i = 0_u64
  while i < 32_u64
    v = match mem.read_u32(src_gpa + i)
      when Ok(x) then x
      when Err(_) then 0_u32
    end
    _ = mem.write_u32!(dst_gpa + i, v)
    i += 4_u64
  end
end

def zero_guest_ctx_32!(mut mem: memory.GuestMemory, dst_gpa: UInt64)
  _ = mem.zero_range!(dst_gpa, 32_u64)
end

def read_guest_segments(mem: memory.GuestMemory, segs: Array[XhciDmaSegment], max_bytes: UInt32) -> Array[UInt8]
  mut out = Array[UInt8].with_capacity(max_bytes.to_u64)
  rem = max_bytes.to_u64
  si = 0_u64
  while si < segs.size && rem > 0_u64
    seg = segs[si]
    take_n = if seg.len.to_u64 < rem then seg.len.to_u64 else rem end
    if take_n > 0_u64 && seg.gpa != 0_u64
      match mem.read_bytes(seg.gpa, take_n)
        when Ok(chunk)
          ci = 0_u64
          while ci < chunk.size
            out.push!(chunk[ci])
            ci += 1_u64
          end
        when Err(_) then nil
      end
      rem -= take_n
    end
    si += 1_u64
  end
  out
end

def write_guest_segments!(mut mem: memory.GuestMemory, segs: Array[XhciDmaSegment], data: Array[UInt8]) -> UInt32
  written = 0_u64
  si = 0_u64
  while si < segs.size && written < data.size
    seg = segs[si]
    avail = data.size - written
    put_n = if seg.len.to_u64 < avail then seg.len.to_u64 else avail end
    if put_n > 0_u64 && seg.gpa != 0_u64
      mut chunk = Array[UInt8].with_capacity(put_n)
      ci = 0_u64
      while ci < put_n
        chunk.push!(data[written + ci])
        ci += 1_u64
      end
      _ = mem.write_bytes!(seg.gpa, chunk)
      written += put_n
    end
    si += 1_u64
  end
  written.to_u32
end

impl XhciController
  pub def create(max_slots: UInt8 = 16_u8, max_ports: UInt8 = 4_u8) -> XhciController
    create_with_usbredir(0_u64, max_slots, max_ports, Array[String].new)
  end

  pub def create_with_usbredir(
    base_gpa: UInt64,
    max_slots: UInt8,
    max_ports: UInt8,
    usb_redir_sockets: Array[String]
  ) -> XhciController
    ms = if max_slots == 0_u8 then 1_u8 else max_slots end
    mp = if max_ports == 0_u8 then 1_u8 elsif max_ports > 127_u8 then 127_u8 else max_ports end
    ports = Array[UInt32].new
    p = 0_u8
    while p < mp
      # xHCI 1.0/1.2 §4.19.1.1-2: empty powered ports MUST report PLS=5 (RxDetect),
      # never PLS=0 (U0); Windows 11 USBHUB3.SYS fails ROOT_HUB30 with Code 43 if PLS=0 while CCS=0.
      ports.push!(PORTSC_PP | (5_u32 << PORTSC_PLS_SHIFT))
      p += 1_u8
    end
    slots = Array[XhciSlot].new
    s = 1_u8
    while s <= ms
      slots.push!(XhciSlot.empty(s))
      s += 1_u8
    end
    srv = if usb_redir_sockets.size > 0_u64
      usbredir.UsbRedirServer.bind_sockets(usb_redir_sockets)
    else
      usbredir.UsbRedirServer.empty
    end
    XhciController.new(
      base_gpa: base_gpa,
      start_ns: Clock.monotonic_ns,
      max_slots: ms,
      max_ports: mp,
      usbcmd: 0_u32,
      usbsts: USBSTS_HCH,
      dnctrl: 0_u32,
      crcr: 0_u64,
      cmd_deq_gpa: 0_u64,
      cmd_cycle: true,
      cmd_ring_running: false,
      dcbaap: 0_u64,
      config_reg: 0_u32,
      iman: 0_u32,
      imod: 0_u32,
      erstsz: 0_u32,
      erstba: 0_u64,
      erdp: 0_u64,
      ev_seg_idx: 0_u32,
      ev_trb_idx: 0_u32,
      ev_cycle: true,
      msix_pending: false,
      portsc: ports,
      portpmsc: default_port_pmsc(mp),
      port_redir_slot: default_port_redir_slots(mp),
      slots: slots,
      cmd_ring: XhciTrbRing.create(64_u64),
      event_ring: XhciTrbRing.create(64_u64),
      passthrough_devs: Array[UsbPassthroughDevice].new,
      usbredir_srv: take srv,
      pending_xfers: Array[PendingUsbTransfer].new,
      next_req_id: 1_u64,
      irq_count: 0_u64,
      next_usb_addr: 1_u8
    )
  end

  pub def set_base_gpa!(new_base: UInt64)
    @base_gpa = new_base
  end

  pub def contains?(addr: UInt64) -> Bool
    addr >= @base_gpa && (addr - @base_gpa) < XHCI_MMIO_SIZE
  end

  pub def running? -> Bool = (@usbcmd & USBCMD_RUN) != 0_u32 && (@usbsts & USBSTS_HCH) == 0_u32

  pub def irq_asserted? -> Bool
    (@usbcmd & USBCMD_INTE) != 0_u32 && (@iman & IMAN_IE) != 0_u32 && (@iman & IMAN_IP) != 0_u32
  end

  pub def take_msix_pending! -> Bool
    p = @msix_pending
    @msix_pending = false
    p
  end

  pub def usb_device_connected? -> Bool
    @usbredir_srv.any_device_connected?
  end

  pub def detach_usbredir_for_reboot! -> usbredir.UsbRedirServer
    @pending_xfers.clear!
    @usbredir_srv.detach_for_reboot!
  end

  pub def attach_usbredir_from_reboot!(take srv: usbredir.UsbRedirServer)
    @usbredir_srv.close_all!
    @usbredir_srv = take srv
    # Re-present any already-connected remote USB devices on their root hub ports
    i = 0_u64
    while i < @usbredir_srv.slots.size
      if @usbredir_srv.slots[i].device_connected
        s_spd = @usbredir_srv.slots[i].speed
        xhci_spd = usbredir.usbredir_speed_to_xhci(s_spd)
        port_num = xhci_port_for_usbredir_slot(i, xhci_spd, @max_ports.to_u64).to_u8
        pidx = (port_num - 1_u8).to_u64
        if pidx < @portsc.size
          spd_bits = (xhci_spd.to_u32 & 0x0F_u32) << PORTSC_SPEED_SHIFT
          if xhci_spd == 4_u8
            @portsc[pidx] = PORTSC_PP | PORTSC_CCS | PORTSC_PED | PORTSC_CSC | spd_bits
          else
            @portsc[pidx] = PORTSC_PP | PORTSC_CCS | PORTSC_CSC | (7_u32 << PORTSC_PLS_SHIFT) | spd_bits
          end
          @port_redir_slot[pidx] = i.to_i32
          @usbredir_srv.slots[i].attached_port = port_num
          @usbredir_srv.slots[i].send_reset!
        end
      end
      i += 1_u64
    end
  end

  pub def close!
    @pending_xfers.clear!
    @usbredir_srv.close_all!
  end

  # ==========================================================================
  # Capability & Extended Capability Registers
  # ==========================================================================

  pub def hcsparams1 -> UInt32
    (@max_ports.to_u32 << 24_u32) | (1_u32 << 8_u32) | @max_slots.to_u32
  end

  pub def hcsparams2 -> UInt32
    # IST=0x0F (bits 3:0), ERSTMax=4 (bits 7:4 => up to 16 ERST segments), Scratchpad=0
    0x0000_004F_u32
  end

  pub def hccparams1 -> UInt32
    # AC64=1 (bit 0), CSZ=0 (32B contexts), xECP = (XHCI_EXTCAP_BASE / 4) << 16
    xecp = (XHCI_EXTCAP_BASE / 4_u64).to_u32
    (xecp << 16_u32) | 0x0000_0001_u32
  end

  def read_extcap_dword(rel: UInt64) -> UInt32
    usb2_cnt: UInt32 = if @max_ports <= 4_u8 then @max_ports.to_u32 else 4_u32 end
    has_usb3 = @max_ports > 4_u8
    usb3_cnt: UInt32 = if has_usb3 then (@max_ports - 4_u8).to_u32 else 0_u32 end
    # USB 2.0 Supported Protocol Capability at XHCI_EXTCAP_BASE + 0x00..0x0F
    if rel == 0x00_u64
      next_dw: UInt32 = if has_usb3 then 4_u32 else 0_u32 end
      (0x0200_u32 << 16_u32) | (next_dw << 8_u32) | 0x02_u32
    elsif rel == 0x04_u64
      0x2042_5355_u32 # "USB "
    elsif rel == 0x08_u64
      (usb2_cnt << 8_u32) | 1_u32 # Port Offset=1, Count=usb2_cnt
    elsif rel == 0x0C_u64
      0_u32
    # USB 3.0 Supported Protocol Capability at XHCI_EXTCAP_BASE + 0x10..0x1F
    elsif has_usb3 && rel == 0x10_u64
      (0x0300_u32 << 16_u32) | 0x02_u32 # Next=0, CapID=2
    elsif has_usb3 && rel == 0x14_u64
      0x2042_5355_u32 # "USB "
    elsif has_usb3 && rel == 0x18_u64
      (usb3_cnt << 8_u32) | 5_u32 # Port Offset=5, Count=usb3_cnt
    elsif has_usb3 && rel == 0x1C_u64
      0_u32
    else
      0_u32
    end
  end

  def mfind_now -> UInt32
    now = Clock.monotonic_ns
    elapsed_ns = if now >= @start_ns then (now - @start_ns).to_u64 else 0_u64 end
    ((elapsed_ns / 125_000_u64) & 0x3FFF_u64).to_u32
  end

  # ==========================================================================
  # MMIO Register Read / Write (Supports 1, 2, 4, and 8-byte accesses)
  # ==========================================================================

  pub def mmio_read32(offset: UInt64) -> UInt32
    if offset == 0x00_u64
      return (XHCI_HCIVERSION.to_u32 << 16_u32) | XHCI_CAPLENGTH.to_u32
    elsif offset == 0x04_u64
      return hcsparams1
    elsif offset == 0x08_u64
      return hcsparams2
    elsif offset == 0x0C_u64
      return 0_u32 # HCSPARAMS3
    elsif offset == 0x10_u64
      return hccparams1
    elsif offset == 0x14_u64
      return XHCI_DB_BASE.to_u32
    elsif offset == 0x18_u64
      return XHCI_RT_BASE.to_u32
    elsif offset == 0x1C_u64
      return 0_u32 # HCCPARAMS2
    elsif offset >= XHCI_EXTCAP_BASE && offset < XHCI_PORTSC_BASE
      return read_extcap_dword(offset - XHCI_EXTCAP_BASE)
    elsif offset >= XHCI_OP_BASE && offset < XHCI_EXTCAP_BASE
      rel = offset - XHCI_OP_BASE
      if rel == XHCI_OP_USBCMD then return @usbcmd
      elsif rel == XHCI_OP_USBSTS then return @usbsts
      elsif rel == XHCI_OP_PAGESIZE then return 1_u32 # 4 KiB
      elsif rel == XHCI_OP_DNCTRL then return @dnctrl
      elsif rel == XHCI_OP_CRCR_LO
        crr = if @cmd_ring_running then 0x0000_0008_u32 else 0_u32 end
        return crr
      elsif rel == XHCI_OP_CRCR_HI then return 0_u32
      elsif rel == XHCI_OP_DCBAAP_LO then return (@dcbaap & 0xFFFF_FFFF_u64).to_u32
      elsif rel == XHCI_OP_DCBAAP_HI then return ((@dcbaap >> 32_u64) & 0xFFFF_FFFF_u64).to_u32
      elsif rel == XHCI_OP_CONFIG then return @config_reg
      end
    elsif offset >= XHCI_PORTSC_BASE && offset < XHCI_PORTSC_BASE + @max_ports.to_u64 * 16_u64
      rel = offset - XHCI_PORTSC_BASE
      pidx = xhci_portsc_index(rel, @max_ports.to_u64)
      sub = rel % 16_u64
      if sub == 0_u64
        return @portsc[pidx]
      elsif sub == 4_u64
        return @portpmsc[pidx]
      end
      return 0_u32
    elsif offset >= XHCI_RT_BASE && offset < XHCI_DB_BASE
      rel = offset - XHCI_RT_BASE
      if rel == XHCI_RT_MFINDEX then return mfind_now
      elsif rel == XHCI_RT_IR0_IMAN then return @iman
      elsif rel == XHCI_RT_IR0_IMOD then return @imod
      elsif rel == XHCI_RT_IR0_ERSTSZ then return @erstsz
      elsif rel == XHCI_RT_IR0_ERSTBA_LO then return (@erstba & 0xFFFF_FFFF_u64).to_u32
      elsif rel == XHCI_RT_IR0_ERSTBA_HI then return ((@erstba >> 32_u64) & 0xFFFF_FFFF_u64).to_u32
      elsif rel == XHCI_RT_IR0_ERDP_LO then return (@erdp & 0xFFFF_FFFF_u64).to_u32
      elsif rel == XHCI_RT_IR0_ERDP_HI then return ((@erdp >> 32_u64) & 0xFFFF_FFFF_u64).to_u32
      end
    end
    0_u32
  end

  pub def mmio_read(addr: UInt64, len: UInt32) -> UInt64
    off = if addr >= @base_gpa then addr - @base_gpa else addr end
    if len == 8_u32
      lo = mmio_read32(off).to_u64
      hi = mmio_read32(off + 4_u64).to_u64
      return lo | (hi << 32_u64)
    elsif len == 4_u32
      return mmio_read32(off).to_u64
    elsif len == 2_u32
      aligned = off & 0xFFFF_FFFF_FFFF_FFFC_u64
      shift = ((off & 3_u64) * 8_u64).to_u32
      return ((mmio_read32(aligned) >> shift) & 0xFFFF_u32).to_u64
    else
      aligned = off & 0xFFFF_FFFF_FFFF_FFFC_u64
      shift = ((off & 3_u64) * 8_u64).to_u32
      return ((mmio_read32(aligned) >> shift) & 0xFF_u32).to_u64
    end
  end

  def write_portsc!(pidx: UInt64, val: UInt32, has_mem: Bool, mut mem: memory.GuestMemory)
    return if pidx >= @portsc.size
    cur = @portsc[pidx]
    # Preserve RO fields (CCS, Speed) and toggleable bits; clear W1C change bits written as 1
    mut next_v = cur & ((val & PORTSC_W1C_MASK) ^ 0xFFFF_FFFF_u32)
    # Writing PED=1 disables the port
    if (val & PORTSC_PED) != 0_u32
      next_v = next_v & (PORTSC_PED ^ 0xFFFF_FFFF_u32)
    end
    # HCCPARAMS1.PPC=0 -> Port Power (PP) is hardwired 1 (RO per xHCI §5.4.8)
    next_v = next_v | PORTSC_PP
    # Link Write Strobe (LWS) updates PLS
    if (val & PORTSC_LWS) != 0_u32
      next_v = (next_v & (PORTSC_PLS_MASK ^ 0xFFFF_FFFF_u32)) | (val & PORTSC_PLS_MASK)
    end

    # Port Reset (PR) or Warm Port Reset (WPR)
    do_reset = (val & PORTSC_PR) != 0_u32 || (val & PORTSC_WPR) != 0_u32
    if do_reset && (next_v & PORTSC_CCS) != 0_u32
      # Reset completes immediately: PED=1, PR=0, PLS=0 (U0), PRC=1 (+ WRC if WPR)
      next_v = (next_v & ((PORTSC_PR | PORTSC_PLS_MASK | PORTSC_WPR) ^ 0xFFFF_FFFF_u32)) | PORTSC_PED | PORTSC_PRC
      if (val & PORTSC_WPR) != 0_u32
        next_v = next_v | PORTSC_WRC
      end
      @portsc[pidx] = next_v
      # Forward USB reset to attached usbredir peer
      rslot = @port_redir_slot[pidx]
      if rslot >= 0_i32 && rslot.to_u64 < @usbredir_srv.slots.size
        @usbredir_srv.slots[rslot.to_u64].send_reset!
      end
      @usbsts = @usbsts | USBSTS_PCD
      port_num = (pidx + 1_u64).to_u8
      if has_mem
        emit_event_mem!(mut mem, TRB_TYPE_PORT_STATUS_CHG, (port_num.to_u64 << 24_u64), TRB_CC_SUCCESS, 0_u8, 0_u8, false)
      else
        emit_event!(TRB_TYPE_PORT_STATUS_CHG, (port_num.to_u64 << 24_u64), TRB_CC_SUCCESS, 0_u8)
      end
      return
    end

    @portsc[pidx] = next_v
  end

  def mmio_write32_internal!(offset: UInt64, val: UInt32, has_mem: Bool, mut mem: memory.GuestMemory)
    if offset >= XHCI_OP_BASE && offset < XHCI_EXTCAP_BASE
      rel = offset - XHCI_OP_BASE
      if rel == XHCI_OP_USBCMD
        if (val & USBCMD_HCRST) != 0_u32
          reset_controller!
        else
          @usbcmd = val
          if (val & USBCMD_RUN) != 0_u32
            @usbsts = @usbsts & (USBSTS_HCH ^ 0xFFFF_FFFF_u32)
            @cmd_ring_running = @cmd_deq_gpa != 0_u64
          else
            @usbsts = @usbsts | USBSTS_HCH
            @cmd_ring_running = false
          end
        end
      elsif rel == XHCI_OP_USBSTS
        @usbsts = @usbsts & ((val & (USBSTS_HSE | USBSTS_EINT | USBSTS_PCD)) ^ 0xFFFF_FFFF_u32)
      elsif rel == XHCI_OP_DNCTRL
        @dnctrl = val
      elsif rel == XHCI_OP_CRCR_LO
        if (val & 0x06_u32) != 0_u32
          # CS (Command Stop) or CA (Command Abort)
          @cmd_ring_running = false
          if has_mem
            emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, @cmd_deq_gpa, TRB_CC_CMD_RING_STOPPED, 0_u8, 0_u8, false)
          end
        else
          @crcr = (@crcr & 0xFFFF_FFFF_0000_0000_u64) | val.to_u64
          @cmd_deq_gpa = @crcr & 0xFFFF_FFFF_FFFF_FFC0_u64
          @cmd_cycle = (val & 1_u32) != 0_u32
        end
      elsif rel == XHCI_OP_CRCR_HI
        @crcr = (@crcr & 0x0000_0000_FFFF_FFFF_u64) | (val.to_u64 << 32_u64)
        @cmd_deq_gpa = @crcr & 0xFFFF_FFFF_FFFF_FFC0_u64
      elsif rel == XHCI_OP_DCBAAP_LO
        @dcbaap = (@dcbaap & 0xFFFF_FFFF_0000_0000_u64) | (val.to_u64 & 0xFFFF_FFC0_u64)
      elsif rel == XHCI_OP_DCBAAP_HI
        @dcbaap = (@dcbaap & 0x0000_0000_FFFF_FFFF_u64) | (val.to_u64 << 32_u64)
      elsif rel == XHCI_OP_CONFIG
        @config_reg = val & 0xFF_u32
      end
    elsif offset >= XHCI_PORTSC_BASE && offset < XHCI_PORTSC_BASE + @max_ports.to_u64 * 16_u64
      rel = offset - XHCI_PORTSC_BASE
      pidx = xhci_portsc_index(rel, @max_ports.to_u64)
      sub = rel % 16_u64
      if sub == 0_u64
        write_portsc!(pidx, val, has_mem, mut mem)
      elsif sub == 4_u64
        @portpmsc[pidx] = val
      end
    elsif offset >= XHCI_RT_BASE && offset < XHCI_DB_BASE
      rel = offset - XHCI_RT_BASE
      if rel == XHCI_RT_IR0_IMAN
        # Bit 0 (IP) is RW1C, Bit 1 (IE) is RW
        old_ip = @iman & IMAN_IP
        new_ip = if (val & IMAN_IP) != 0_u32 then 0_u32 else old_ip end
        @iman = new_ip | (val & IMAN_IE)
      elsif rel == XHCI_RT_IR0_IMOD
        @imod = val
      elsif rel == XHCI_RT_IR0_ERSTSZ
        @erstsz = val & 0xFFFF_u32
      elsif rel == XHCI_RT_IR0_ERSTBA_LO
        @erstba = (@erstba & 0xFFFF_FFFF_0000_0000_u64) | (val.to_u64 & 0xFFFF_FFC0_u64)
        @ev_seg_idx = 0_u32
        @ev_trb_idx = 0_u32
        @ev_cycle = true
      elsif rel == XHCI_RT_IR0_ERSTBA_HI
        @erstba = (@erstba & 0x0000_0000_FFFF_FFFF_u64) | (val.to_u64 << 32_u64)
        @ev_seg_idx = 0_u32
        @ev_trb_idx = 0_u32
        @ev_cycle = true
      elsif rel == XHCI_RT_IR0_ERDP_LO
        old_ehb = @erdp & ERDP_EHB
        new_ehb = if (val.to_u64 & ERDP_EHB) != 0_u64 then 0_u64 else old_ehb end
        @erdp = (@erdp & 0xFFFF_FFFF_0000_0000_u64) | (val.to_u64 & 0xFFFF_FFF7_u64) | new_ehb
      elsif rel == XHCI_RT_IR0_ERDP_HI
        @erdp = (@erdp & 0x0000_0000_FFFF_FFFF_u64) | (val.to_u64 << 32_u64)
      end
    elsif offset >= XHCI_DB_BASE && offset < XHCI_DB_BASE + (@max_slots.to_u64 + 1_u64) * 4_u64
      slot = xhci_doorbell_slot(offset - XHCI_DB_BASE, @max_slots.to_u64)
      if slot == 0_u64
        if has_mem && @cmd_deq_gpa != 0_u64
          process_guest_command_ring!(mut mem)
        else
          process_command_ring!
        end
      else
        dci = (val & 0xFF_u32).to_u8
        stream_id = ((val >> 16_u32) & 0xFFFF_u32)
        if has_mem && @dcbaap != 0_u64
          process_guest_transfer_ring!(mut mem, slot.to_u8, dci, stream_id)
        else
          ring_endpoint_doorbell!(slot.to_u8, dci)
        end
      end
    end
  end

  # Full guest-RAM-DMA MMIO write entry point (called by Hyperion VMM)
  pub def mmio_write!(addr: UInt64, len: UInt32, val: UInt64, mut mem: memory.GuestMemory)
    off = if addr >= @base_gpa then addr - @base_gpa else addr end
    if len == 8_u32
      mmio_write32_internal!(off, (val & 0xFFFF_FFFF_u64).to_u32, true, mut mem)
      mmio_write32_internal!(off + 4_u64, ((val >> 32_u64) & 0xFFFF_FFFF_u64).to_u32, true, mut mem)
    else
      mmio_write32_internal!(off, (val & 0xFFFF_FFFF_u64).to_u32, true, mut mem)
    end
  end

  # Legacy 32-bit standalone MMIO write (backwards-compatible with in-memory unit tests)
  pub def mmio_write32!(offset: UInt64, val: UInt32)
    mut dummy_mem = memory.GuestMemory.new_empty
    mmio_write32_internal!(offset, val, false, mut dummy_mem)
  end

  def reset_controller!
    @usbcmd = 0_u32
    @usbsts = USBSTS_HCH
    @dnctrl = 0_u32
    @crcr = 0_u64
    @cmd_deq_gpa = 0_u64
    @cmd_cycle = true
    @cmd_ring_running = false
    @dcbaap = 0_u64
    @config_reg = 0_u32
    @iman = 0_u32
    @imod = 0_u32
    @erstsz = 0_u32
    @erstba = 0_u64
    @erdp = 0_u64
    @ev_seg_idx = 0_u32
    @ev_trb_idx = 0_u32
    @ev_cycle = true
    @msix_pending = false
    @pending_xfers.clear!
    @cmd_ring = XhciTrbRing.create(64_u64)
    @event_ring = XhciTrbRing.create(64_u64)
    i = 0_u64
    while i < @slots.size
      @slots[i] = XhciSlot.empty((i + 1_u64).to_u8)
      i += 1_u64
    end
    # Preserve attached usbredir device presence across HCRST so freshly booted drivers
    # immediately see already-connected remote devices on their root hub ports!
    pi = 0_u64
    while pi < @portsc.size
      rslot = @port_redir_slot[pi]
      if rslot >= 0_i32 && rslot.to_u64 < @usbredir_srv.slots.size && @usbredir_srv.slots[rslot.to_u64].device_connected
        xhci_spd = usbredir.usbredir_speed_to_xhci(@usbredir_srv.slots[rslot.to_u64].speed)
        spd_bits = (xhci_spd.to_u32 & 0x0F_u32) << PORTSC_SPEED_SHIFT
        if xhci_spd == 4_u8
          @portsc[pi] = PORTSC_PP | PORTSC_CCS | PORTSC_PED | PORTSC_CSC | spd_bits
        else
          @portsc[pi] = PORTSC_PP | PORTSC_CCS | PORTSC_CSC | (7_u32 << PORTSC_PLS_SHIFT) | spd_bits
        end
      else
        @portsc[pi] = PORTSC_PP | (5_u32 << PORTSC_PLS_SHIFT) # RxDetect
      end
      @portpmsc[pi] = 0_u32
      pi += 1_u64
    end
  end

  # ==========================================================================
  # Guest RAM Event Ring Writer (`ERST` + `ERSTBA` + `ERDP` + IRQ)
  # ==========================================================================

  def emit_event_mem!(
    mut mem: memory.GuestMemory,
    trb_type: UInt8,
    param: UInt64,
    cc: UInt8,
    slot_id: UInt8,
    ep_id: UInt8,
    ed: Bool,
    residual: UInt32 = 0_u32
  )
    status = (cc.to_u32 << 24_u32) | (residual & 0x00FF_FFFF_u32)
    if @erstba != 0_u64 && @erstsz >= 1_u32
      if @ev_seg_idx >= @erstsz
        @ev_seg_idx = 0_u32
      end
      erst_entry_gpa = @erstba + @ev_seg_idx.to_u64 * 16_u64
      seg_base = match mem.read_u64(erst_entry_gpa)
        when Ok(v) then v & 0xFFFF_FFFF_FFFF_FFC0_u64
        when Err(_) then 0_u64
      end
      seg_size = match mem.read_u32(erst_entry_gpa + 8_u64)
        when Ok(v) then v & 0xFFFF_u32
        when Err(_) then 0_u32
      end
      if seg_base != 0_u64 && seg_size >= 1_u32
        if @ev_trb_idx >= seg_size
          @ev_trb_idx = 0_u32
        end
        ctrl = if trb_type == TRB_TYPE_TRANSFER_EVENT
          ep_c = if ep_id > 31_u8 then 31_u8 else ep_id end
          xhci_transfer_event_control(slot_id, ep_c, ed, @ev_cycle)
        else
          tt = if trb_type > 63_u8 then 63_u8 else trb_type end
          xhci_trb_pack_control(tt, slot_id, @ev_cycle)
        end
        trb_gpa = seg_base + @ev_trb_idx.to_u64 * 16_u64
        _ = mem.write_u64!(trb_gpa, param)
        _ = mem.write_u32!(trb_gpa + 8_u64, status)
        _ = mem.write_u32!(trb_gpa + 12_u64, ctrl)

        @ev_trb_idx += 1_u32
        if @ev_trb_idx >= seg_size
          @ev_trb_idx = 0_u32
          @ev_seg_idx += 1_u32
          if @ev_seg_idx >= @erstsz
            @ev_seg_idx = 0_u32
            @ev_cycle = !@ev_cycle
          end
        end

        @usbsts = @usbsts | USBSTS_EINT
        @iman = @iman | IMAN_IP
        @erdp = @erdp | ERDP_EHB
        if (@usbcmd & USBCMD_INTE) != 0_u32 && (@iman & IMAN_IE) != 0_u32
          @irq_count += 1_u64
          @msix_pending = true
        end
        return
      end
    end

    # Fallback: in-memory event ring when guest hasn't configured ERSTBA
    ctrl_fb = if trb_type == TRB_TYPE_TRANSFER_EVENT
      ep_c = if ep_id > 31_u8 then 31_u8 else ep_id end
      xhci_transfer_event_control(slot_id, ep_c, ed, @event_ring.cycle)
    else
      tt = if trb_type > 63_u8 then 63_u8 else trb_type end
      xhci_trb_pack_control(tt, slot_id, @event_ring.cycle)
    end
    _ = @event_ring.push!(XhciTrb.new(param: param, status: status, control: ctrl_fb))
    @usbsts = @usbsts | USBSTS_EINT
    @iman = @iman | IMAN_IP
    if (@usbcmd & USBCMD_INTE) != 0_u32
      @irq_count += 1_u64
      @msix_pending = true
    end
  end

  def emit_event!(trb_type: UInt8, param: UInt64, cc: UInt8, slot_id: UInt8)
    status = (cc.to_u32 << 24_u32)
    _ = @event_ring.push!(XhciTrb.make(trb_type, param: param, status: status, slot_id: slot_id, cycle: @event_ring.cycle))
    @usbsts = @usbsts | USBSTS_EINT
    @iman = @iman | IMAN_IP
    if (@usbcmd & USBCMD_INTE) != 0_u32
      @irq_count += 1_u64
      @msix_pending = true
    end
  end

  # ==========================================================================
  # Guest RAM Command Ring Processor (`DB[0]` -> `CRCR`)
  # ==========================================================================

  def slot_state_code(st: SlotState) -> UInt32
    match st
      when SlotState::Disabled then 0_u32
      when SlotState::Enabled then 0_u32
      when SlotState::Default then 1_u32
      when SlotState::Addressed then 2_u32
      when SlotState::Configured then 3_u32
    end
  end

  def find_usbredir_slot_for_xhci_slot(slot_id: UInt8) -> Int32
    return -1_i32 if slot_id == 0_u8 || slot_id.to_u64 > @slots.size
    pnum = @slots[slot_id.to_u64 - 1_u64].port_num
    return -1_i32 if pnum == 0_u8 || pnum.to_u64 > @port_redir_slot.size
    @port_redir_slot[pnum.to_u64 - 1_u64]
  end

  def cancel_pending_for_slot_ep!(slot_id: UInt8, dci: UInt8, send_wire_cancel: Bool)
    mut kept = Array[PendingUsbTransfer].new
    i = 0_u64
    while i < @pending_xfers.size
      x = @pending_xfers[i]
      match_ep = x.xhci_slot_id == slot_id && (dci == 0_u8 || x.dci == dci)
      if match_ep
        if send_wire_cancel && x.usbredir_slot.to_u64 < @usbredir_srv.slots.size
          @usbredir_srv.slots[x.usbredir_slot.to_u64].send_cancel_data_packet!(x.req_id)
        end
      else
        kept.push!(take x)
      end
      i += 1_u64
    end
    @pending_xfers = take kept
  end

  def handle_guest_address_device!(mut mem: memory.GuestMemory, trb_gpa: UInt64, input_ctx_gpa: UInt64, slot_id: UInt8, bsr: Bool)
    if slot_id == 0_u8 || slot_id.to_u64 > @slots.size
      emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SLOT_NOT_ENABLED, slot_id, 0_u8, false)
      return
    end
    sidx = slot_id.to_u64 - 1_u64
    st = @slots[sidx].state
    if st != SlotState::Enabled && st != SlotState::Default
      emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_CONTEXT_STATE_ERR, slot_id, 0_u8, false)
      return
    end
    out_ctx_gpa = match mem.read_u64(@dcbaap + slot_id.to_u64 * 8_u64)
      when Ok(v) then v & 0xFFFF_FFFF_FFFF_FFC0_u64
      when Err(_) then 0_u64
    end
    if out_ctx_gpa == 0_u64 || input_ctx_gpa == 0_u64
      emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_TRB_ERROR, slot_id, 0_u8, false)
      return
    end

    in_slot_gpa = input_ctx_gpa + xhci_in_ctx_offset(0_u64)
    in_ep0_gpa = input_ctx_gpa + xhci_in_ctx_offset(1_u64)

    slot_dw1 = match mem.read_u32(in_slot_gpa + 4_u64)
      when Ok(v) then v
      when Err(_) then 0_u32
    end
    port_num = ((slot_dw1 >> 16_u32) & 0xFF_u32).to_u8

    ep0_dw1 = match mem.read_u32(in_ep0_gpa + 4_u64)
      when Ok(v) then v
      when Err(_) then 0_u32
    end
    ep0_mps = ((ep0_dw1 >> 16_u32) & 0xFFFF_u32).to_u16
    ep0_tr = match mem.read_u64(in_ep0_gpa + 8_u64)
      when Ok(v) then v
      when Err(_) then 0_u64
    end

    usb_addr: UInt8 = if bsr
      0_u8
    else
      a = @next_usb_addr
      @next_usb_addr = if @next_usb_addr < 127_u8 then @next_usb_addr + 1_u8 else 1_u8 end
      a
    end
    new_st = if bsr then SlotState::Default else SlotState::Addressed end

    @slots[sidx].state = new_st
    @slots[sidx].usb_address = usb_addr
    @slots[sidx].port_num = port_num
    @slots[sidx].out_ctx_gpa = out_ctx_gpa
    @slots[sidx].endpoints[0].ep_type = EP_TYPE_CONTROL
    @slots[sidx].endpoints[0].state = EndpointState::EpRunning
    @slots[sidx].endpoints[0].max_packet_size = if ep0_mps > 0_u16 then ep0_mps else 64_u16 end
    @slots[sidx].endpoints[0].tr_deq_gpa = ep0_tr & 0xFFFF_FFFF_FFFF_FFF0_u64
    @slots[sidx].endpoints[0].tr_cycle = (ep0_tr & 1_u64) != 0_u64

    # Write Output Slot Context (offset 0) & Output EP0 Context (offset 32) into guest RAM
    copy_guest_ctx_32!(mut mem, out_ctx_gpa + xhci_out_ctx_offset(0_u64), in_slot_gpa)
    out_slot_dw3 = (slot_state_code(new_st) << 27_u32) | usb_addr.to_u32
    _ = mem.write_u32!(out_ctx_gpa + 12_u64, out_slot_dw3)

    out_ep0_gpa = out_ctx_gpa + xhci_out_ctx_offset(1_u64)
    copy_guest_ctx_32!(mut mem, out_ep0_gpa, in_ep0_gpa)
    ep0_dw0 = match mem.read_u32(out_ep0_gpa)
      when Ok(v) then v
      when Err(_) then 0_u32
    end
    _ = mem.write_u32!(out_ep0_gpa, (ep0_dw0 & 0xFFFF_FFF8_u32) | 1_u32) # EP State = Running (1)

    emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, slot_id, 0_u8, false)
  end

  def handle_guest_config_ep!(mut mem: memory.GuestMemory, trb_gpa: UInt64, input_ctx_gpa: UInt64, slot_id: UInt8, deconfig: Bool)
    if slot_id == 0_u8 || slot_id.to_u64 > @slots.size
      emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SLOT_NOT_ENABLED, slot_id, 0_u8, false)
      return
    end
    sidx = slot_id.to_u64 - 1_u64
    st = @slots[sidx].state
    if st != SlotState::Addressed && st != SlotState::Configured
      emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_CONTEXT_STATE_ERR, slot_id, 0_u8, false)
      return
    end
    out_ctx_gpa = @slots[sidx].out_ctx_gpa
    if out_ctx_gpa == 0_u64
      out_ctx_gpa = match mem.read_u64(@dcbaap + slot_id.to_u64 * 8_u64)
        when Ok(v) then v & 0xFFFF_FFFF_FFFF_FFC0_u64
        when Err(_) then 0_u64
      end
      @slots[sidx].out_ctx_gpa = out_ctx_gpa
    end

    if deconfig
      dci = 2_u64
      while dci <= 31_u64
        @slots[sidx].endpoints[dci - 1_u64].state = EndpointState::EpDisabled
        if out_ctx_gpa != 0_u64
          zero_guest_ctx_32!(mut mem, out_ctx_gpa + xhci_out_ctx_offset(dci))
        end
        dci += 1_u64
      end
      @slots[sidx].state = SlotState::Addressed
      if out_ctx_gpa != 0_u64
        _ = mem.write_u32!(out_ctx_gpa + 12_u64, (2_u32 << 27_u32) | @slots[sidx].usb_address.to_u32)
      end
      emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, slot_id, 0_u8, false)
      return
    end

    if input_ctx_gpa == 0_u64 || out_ctx_gpa == 0_u64
      emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_TRB_ERROR, slot_id, 0_u8, false)
      return
    end

    drop_flags = match mem.read_u32(input_ctx_gpa)
      when Ok(v) then v
      when Err(_) then 0_u32
    end
    add_flags = match mem.read_u32(input_ctx_gpa + 4_u64)
      when Ok(v) then v
      when Err(_) then 0_u32
    end

    # Update Output Slot Context DW0..DW2 and set Slot State = Configured (3)
    in_slot_gpa = input_ctx_gpa + xhci_in_ctx_offset(0_u64)
    sdw0 = match mem.read_u32(in_slot_gpa)
      when Ok(v) then v
      when Err(_) then 0_u32
    end
    sdw1 = match mem.read_u32(in_slot_gpa + 4_u64)
      when Ok(v) then v
      when Err(_) then 0_u32
    end
    sdw2 = match mem.read_u32(in_slot_gpa + 8_u64)
      when Ok(v) then v
      when Err(_) then 0_u32
    end
    _ = mem.write_u32!(out_ctx_gpa + 0_u64, sdw0)
    _ = mem.write_u32!(out_ctx_gpa + 4_u64, sdw1)
    _ = mem.write_u32!(out_ctx_gpa + 8_u64, sdw2)
    @slots[sidx].state = SlotState::Configured
    _ = mem.write_u32!(out_ctx_gpa + 12_u64, (3_u32 << 27_u32) | @slots[sidx].usb_address.to_u32)

    dci = 2_u64
    while dci <= 31_u64
      bit = 1_u32 << dci.to_u32
      out_ep_gpa = out_ctx_gpa + xhci_out_ctx_offset(dci)
      if (add_flags & bit) != 0_u32
        in_ep_gpa = input_ctx_gpa + xhci_in_ctx_offset(dci)
        copy_guest_ctx_32!(mut mem, out_ep_gpa, in_ep_gpa)
        edw0 = match mem.read_u32(out_ep_gpa)
          when Ok(v) then v
          when Err(_) then 0_u32
        end
        edw1 = match mem.read_u32(in_ep_gpa + 4_u64)
          when Ok(v) then v
          when Err(_) then 0_u32
        end
        etr = match mem.read_u64(in_ep_gpa + 8_u64)
          when Ok(v) then v
          when Err(_) then 0_u64
        end
        _ = mem.write_u32!(out_ep_gpa, (edw0 & 0xFFFF_FFF8_u32) | 1_u32) # Running
        @slots[sidx].endpoints[dci - 1_u64].ep_type = ((edw1 >> 3_u32) & 0x07_u32).to_u8
        @slots[sidx].endpoints[dci - 1_u64].max_packet_size = ((edw1 >> 16_u32) & 0xFFFF_u32).to_u16
        @slots[sidx].endpoints[dci - 1_u64].tr_deq_gpa = etr & 0xFFFF_FFFF_FFFF_FFF0_u64
        @slots[sidx].endpoints[dci - 1_u64].tr_cycle = (etr & 1_u64) != 0_u64
        @slots[sidx].endpoints[dci - 1_u64].state = EndpointState::EpRunning
      elsif (drop_flags & bit) != 0_u32
        cancel_pending_for_slot_ep!(slot_id, dci.to_u8, true)
        @slots[sidx].endpoints[dci - 1_u64].state = EndpointState::EpDisabled
        zero_guest_ctx_32!(mut mem, out_ep_gpa)
      end
      dci += 1_u64
    end

    emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, slot_id, 0_u8, false)
  end

  def handle_guest_evaluate_ctx!(mut mem: memory.GuestMemory, trb_gpa: UInt64, input_ctx_gpa: UInt64, slot_id: UInt8)
    if slot_id == 0_u8 || slot_id.to_u64 > @slots.size || @slots[slot_id.to_u64 - 1_u64].state == SlotState::Disabled
      emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SLOT_NOT_ENABLED, slot_id, 0_u8, false)
      return
    end
    sidx = slot_id.to_u64 - 1_u64
    out_ctx_gpa = @slots[sidx].out_ctx_gpa
    if input_ctx_gpa != 0_u64 && out_ctx_gpa != 0_u64
      add_flags = match mem.read_u32(input_ctx_gpa + 4_u64)
        when Ok(v) then v
        when Err(_) then 0_u32
      end
      # Slot Context (bit 0): update Max Exit Latency (DW1[15:0]) & Interrupter Target (DW2[31:22])
      if (add_flags & 1_u32) != 0_u32
        in_slot = input_ctx_gpa + xhci_in_ctx_offset(0_u64)
        in_dw1 = match mem.read_u32(in_slot + 4_u64)
          when Ok(v) then v
          when Err(_) then 0_u32
        end
        cur_dw1 = match mem.read_u32(out_ctx_gpa + 4_u64)
          when Ok(v) then v
          when Err(_) then 0_u32
        end
        _ = mem.write_u32!(out_ctx_gpa + 4_u64, (cur_dw1 & 0xFFFF_0000_u32) | (in_dw1 & 0x0000_FFFF_u32))
      end
      # EP0 Context (bit 1): update Max Packet Size (DW1[31:16])
      if (add_flags & 2_u32) != 0_u32
        in_ep0 = input_ctx_gpa + xhci_in_ctx_offset(1_u64)
        out_ep0 = out_ctx_gpa + xhci_out_ctx_offset(1_u64)
        in_dw1 = match mem.read_u32(in_ep0 + 4_u64)
          when Ok(v) then v
          when Err(_) then 0_u32
        end
        cur_dw1 = match mem.read_u32(out_ep0 + 4_u64)
          when Ok(v) then v
          when Err(_) then 0_u32
        end
        new_mps = ((in_dw1 >> 16_u32) & 0xFFFF_u32).to_u16
        if new_mps > 0_u16
          @slots[sidx].endpoints[0].max_packet_size = new_mps
          _ = mem.write_u32!(out_ep0 + 4_u64, (cur_dw1 & 0x0000_FFFF_u32) | (in_dw1 & 0xFFFF_0000_u32))
        end
      end
    end
    emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, slot_id, 0_u8, false)
  end

  pub def process_guest_command_ring!(mut mem: memory.GuestMemory)
    return if @cmd_deq_gpa == 0_u64
    @cmd_ring_running = true
    steps = 0_u64
    while steps < 256_u64
      trb_gpa = @cmd_deq_gpa
      param = match mem.read_u64(trb_gpa)
        when Ok(v) then v
        when Err(_) then break
      end
      status = match mem.read_u32(trb_gpa + 8_u64)
        when Ok(v) then v
        when Err(_) then break
      end
      ctrl = match mem.read_u32(trb_gpa + 12_u64)
        when Ok(v) then v
        when Err(_) then break
      end
      _ = status
      cyc = (ctrl & TRB_FLAG_CYCLE) != 0_u32
      break if cyc != @cmd_cycle

      tt = ((ctrl >> 10_u32) & 0x3F_u32).to_u8
      sid = ((ctrl >> 24_u32) & 0xFF_u32).to_u8

      if tt == TRB_TYPE_LINK
        @cmd_deq_gpa = param & 0xFFFF_FFFF_FFFF_FFF0_u64
        if (ctrl & TRB_FLAG_TC) != 0_u32
          @cmd_cycle = !@cmd_cycle
        end
        steps += 1_u64
        next
      end

      @cmd_deq_gpa += 16_u64

      if tt == TRB_TYPE_ENABLE_SLOT
        alloc_id = 0_u8
        i = 0_u64
        while i < @slots.size
          if @slots[i].state == SlotState::Disabled
            @slots[i].state = SlotState::Enabled
            alloc_id = @slots[i].slot_id
            break
          end
          i += 1_u64
        end
        if alloc_id > 0_u8
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, alloc_id, 0_u8, false)
        else
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_NO_SLOTS, 0_u8, 0_u8, false)
        end
      elsif tt == TRB_TYPE_DISABLE_SLOT
        if sid >= 1_u8 && sid.to_u64 <= @slots.size && @slots[sid.to_u64 - 1_u64].state != SlotState::Disabled
          cancel_pending_for_slot_ep!(sid, 0_u8, true)
          @slots[sid.to_u64 - 1_u64] = XhciSlot.empty(sid)
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, sid, 0_u8, false)
        else
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SLOT_NOT_ENABLED, sid, 0_u8, false)
        end
      elsif tt == TRB_TYPE_ADDRESS_DEV
        bsr = (ctrl & TRB_FLAG_BSR) != 0_u32
        handle_guest_address_device!(mut mem, trb_gpa, param & 0xFFFF_FFFF_FFFF_FFF0_u64, sid, bsr)
      elsif tt == TRB_TYPE_CONFIG_EP
        decfg = (ctrl & TRB_FLAG_BSR) != 0_u32
        handle_guest_config_ep!(mut mem, trb_gpa, param & 0xFFFF_FFFF_FFFF_FFF0_u64, sid, decfg)
      elsif tt == TRB_TYPE_EVALUATE_CTX
        handle_guest_evaluate_ctx!(mut mem, trb_gpa, param & 0xFFFF_FFFF_FFFF_FFF0_u64, sid)
      elsif tt == TRB_TYPE_RESET_EP
        dci = ((ctrl >> 16_u32) & 0x1F_u32).to_u8
        if sid >= 1_u8 && sid.to_u64 <= @slots.size && xhci_endpoint_id_valid?(dci)
          sidx = sid.to_u64 - 1_u64
          @slots[sidx].endpoints[dci.to_u64 - 1_u64].state = EndpointState::EpStopped
          out_ctx = @slots[sidx].out_ctx_gpa
          if out_ctx != 0_u64
            ep_gpa = out_ctx + xhci_out_ctx_offset(dci.to_u64)
            edw0 = match mem.read_u32(ep_gpa)
              when Ok(v) then v
              when Err(_) then 0_u32
            end
            _ = mem.write_u32!(ep_gpa, (edw0 & 0xFFFF_FFF8_u32) | 3_u32) # Stopped
          end
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, sid, 0_u8, false)
        else
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SLOT_NOT_ENABLED, sid, 0_u8, false)
        end
      elsif tt == TRB_TYPE_STOP_EP
        dci = ((ctrl >> 16_u32) & 0x1F_u32).to_u8
        if sid >= 1_u8 && sid.to_u64 <= @slots.size && xhci_endpoint_id_valid?(dci)
          sidx = sid.to_u64 - 1_u64
          cancel_pending_for_slot_ep!(sid, dci, true)
          @slots[sidx].endpoints[dci.to_u64 - 1_u64].state = EndpointState::EpStopped
          out_ctx = @slots[sidx].out_ctx_gpa
          if out_ctx != 0_u64
            ep_gpa = out_ctx + xhci_out_ctx_offset(dci.to_u64)
            edw0 = match mem.read_u32(ep_gpa)
              when Ok(v) then v
              when Err(_) then 0_u32
            end
            _ = mem.write_u32!(ep_gpa, (edw0 & 0xFFFF_FFF8_u32) | 3_u32)
            deq_val = @slots[sidx].endpoints[dci.to_u64 - 1_u64].tr_deq_gpa |
              (if @slots[sidx].endpoints[dci.to_u64 - 1_u64].tr_cycle then 1_u64 else 0_u64 end)
            _ = mem.write_u64!(ep_gpa + 8_u64, deq_val)
          end
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, sid, 0_u8, false)
        else
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SLOT_NOT_ENABLED, sid, 0_u8, false)
        end
      elsif tt == TRB_TYPE_SET_TR_DEQ
        dci = ((ctrl >> 16_u32) & 0x1F_u32).to_u8
        if sid >= 1_u8 && sid.to_u64 <= @slots.size && xhci_endpoint_id_valid?(dci)
          sidx = sid.to_u64 - 1_u64
          eidx = dci.to_u64 - 1_u64
          @slots[sidx].endpoints[eidx].tr_deq_gpa = param & 0xFFFF_FFFF_FFFF_FFF0_u64
          @slots[sidx].endpoints[eidx].tr_cycle = (param & 1_u64) != 0_u64
          @slots[sidx].endpoints[eidx].state = EndpointState::EpRunning
          out_ctx = @slots[sidx].out_ctx_gpa
          if out_ctx != 0_u64
            ep_gpa = out_ctx + xhci_out_ctx_offset(dci.to_u64)
            edw0 = match mem.read_u32(ep_gpa)
              when Ok(v) then v
              when Err(_) then 0_u32
            end
            _ = mem.write_u32!(ep_gpa, (edw0 & 0xFFFF_FFF8_u32) | 1_u32) # Running
            _ = mem.write_u64!(ep_gpa + 8_u64, param & 0xFFFF_FFFF_FFFF_FFF1_u64)
          end
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, sid, 0_u8, false)
        else
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SLOT_NOT_ENABLED, sid, 0_u8, false)
        end
      elsif tt == TRB_TYPE_RESET_DEV
        if sid >= 1_u8 && sid.to_u64 <= @slots.size && @slots[sid.to_u64 - 1_u64].state != SlotState::Disabled
          sidx = sid.to_u64 - 1_u64
          cancel_pending_for_slot_ep!(sid, 0_u8, true)
          @slots[sidx].state = SlotState::Default
          @slots[sidx].usb_address = 0_u8
          dci = 2_u64
          while dci <= 31_u64
            @slots[sidx].endpoints[dci - 1_u64].state = EndpointState::EpDisabled
            dci += 1_u64
          end
          out_ctx = @slots[sidx].out_ctx_gpa
          if out_ctx != 0_u64
            _ = mem.write_u32!(out_ctx + 12_u64, 1_u32 << 27_u32) # Default
          end
          rslot = find_usbredir_slot_for_xhci_slot(sid)
          if rslot >= 0_i32 && rslot.to_u64 < @usbredir_srv.slots.size
            @usbredir_srv.slots[rslot.to_u64].send_reset!
          end
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, sid, 0_u8, false)
        else
          emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SLOT_NOT_ENABLED, sid, 0_u8, false)
        end
      elsif tt == TRB_TYPE_NOOP_CMD
        emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, 0_u8, 0_u8, false)
      else
        emit_event_mem!(mut mem, TRB_TYPE_CMD_COMPLETE, trb_gpa, TRB_CC_SUCCESS, sid, 0_u8, false)
      end

      steps += 1_u64
    end
  end

  # ==========================================================================
  # Guest RAM Transfer Ring Processor (`DB[slot_id]` -> EP0 & Bulk/Intr/Iso)
  # ==========================================================================

  def alloc_req_id! -> UInt64
    id = @next_req_id
    @next_req_id += 1_u64
    id
  end

  def process_guest_ep0_ring!(mut mem: memory.GuestMemory, slot_id: UInt8)
    sidx = slot_id.to_u64 - 1_u64
    rslot = find_usbredir_slot_for_xhci_slot(slot_id)
    tds = 0_u64
    while tds < 64_u64
      deq = @slots[sidx].endpoints[0].tr_deq_gpa
      cyc = @slots[sidx].endpoints[0].tr_cycle
      break if deq == 0_u64

      p0 = match mem.read_u64(deq)
        when Ok(v) then v
        when Err(_) then break
      end
      s0 = match mem.read_u32(deq + 8_u64)
        when Ok(v) then v
        when Err(_) then break
      end
      c0 = match mem.read_u32(deq + 12_u64)
        when Ok(v) then v
        when Err(_) then break
      end
      break if ((c0 & TRB_FLAG_CYCLE) != 0_u32) != cyc

      tt0 = ((c0 >> 10_u32) & 0x3F_u32).to_u8
      if tt0 == TRB_TYPE_LINK
        @slots[sidx].endpoints[0].tr_deq_gpa = p0 & 0xFFFF_FFFF_FFFF_FFF0_u64
        if (c0 & TRB_FLAG_TC) != 0_u32
          @slots[sidx].endpoints[0].tr_cycle = !cyc
        end
        tds += 1_u64
        next
      elsif tt0 == TRB_TYPE_NOOP
        @slots[sidx].endpoints[0].tr_deq_gpa = deq + 16_u64
        if (c0 & TRB_FLAG_IOC) != 0_u32
          emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, deq, TRB_CC_SUCCESS, slot_id, 1_u8, false, 0_u32)
        end
        tds += 1_u64
        next
      elsif tt0 != TRB_TYPE_SETUP
        @slots[sidx].endpoints[0].tr_deq_gpa = deq + 16_u64
        emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, deq, TRB_CC_TRB_ERROR, slot_id, 1_u8, false, 0_u32)
        tds += 1_u64
        next
      end

      # Parse 8-byte USB Setup Packet from Setup TRB `param`
      bm_req_type = (p0 & 0xFF_u64).to_u8
      b_request = ((p0 >> 8_u64) & 0xFF_u64).to_u8
      w_value = ((p0 >> 16_u64) & 0xFFFF_u64).to_u16
      w_index = ((p0 >> 32_u64) & 0xFFFF_u64).to_u16
      w_length = ((p0 >> 48_u64) & 0xFFFF_u64).to_u16
      _ = s0

      mut cur_gpa = deq + 16_u64
      mut cur_cyc = cyc
      mut segs = Array[XhciDmaSegment].new
      mut out_imm = Array[UInt8].new
      mut data_trb_gpa = 0_u64
      mut data_ioc = false
      mut data_isp = false
      mut data_total: UInt32 = 0_u32
      mut status_trb_gpa = deq
      mut status_ioc = (c0 & TRB_FLAG_IOC) != 0_u32
      mut found_status = false
      mut has_ed = false
      mut ed_param = 0_u64
      mut ed_ioc = false

      # Scan Data (optional) + Normal (optional) + Status + EventData TRBs in this Control TD
      scan = 0_u64
      while scan < 32_u64
        tp = match mem.read_u64(cur_gpa)
          when Ok(v) then v
          when Err(_) then break
        end
        ts = match mem.read_u32(cur_gpa + 8_u64)
          when Ok(v) then v
          when Err(_) then break
        end
        tc = match mem.read_u32(cur_gpa + 12_u64)
          when Ok(v) then v
          when Err(_) then break
        end
        break if ((tc & TRB_FLAG_CYCLE) != 0_u32) != cur_cyc
        ttt = ((tc >> 10_u32) & 0x3F_u32).to_u8
        if ttt == TRB_TYPE_LINK
          cur_gpa = tp & 0xFFFF_FFFF_FFFF_FFF0_u64
          if (tc & TRB_FLAG_TC) != 0_u32
            cur_cyc = !cur_cyc
          end
          scan += 1_u64
          next
        end

        if ttt == TRB_TYPE_DATA || ttt == TRB_TYPE_NORMAL
          tlen = ts & 0x1FFFF_u32
          data_trb_gpa = cur_gpa
          if (tc & TRB_FLAG_IOC) != 0_u32
            data_ioc = true
          end
          if (tc & TRB_FLAG_ISP) != 0_u32
            data_isp = true
          end
          if (tc & TRB_FLAG_IDT) != 0_u32
            ib = 0_u32
            while ib < tlen && ib < 8_u32
              out_imm.push!(((tp >> (ib.to_u64 * 8_u64)) & 0xFF_u64).to_u8)
              ib += 1_u32
            end
          else
            segs.push!(XhciDmaSegment.new(gpa: tp, len: tlen))
          end
          data_total += tlen
          cur_gpa += 16_u64
        elsif ttt == TRB_TYPE_STATUS
          status_trb_gpa = cur_gpa
          status_ioc = (tc & TRB_FLAG_IOC) != 0_u32
          found_status = true
          cur_gpa += 16_u64
          # Check if chained to an Event Data TRB
          if (tc & TRB_FLAG_CH) != 0_u32
            ep = match mem.read_u64(cur_gpa)
              when Ok(v) then v
              when Err(_) then 0_u64
            end
            ec = match mem.read_u32(cur_gpa + 12_u64)
              when Ok(v) then v
              when Err(_) then 0_u32
            end
            if (((ec & TRB_FLAG_CYCLE) != 0_u32) == cur_cyc) && (((ec >> 10_u32) & 0x3F_u32).to_u8 == TRB_TYPE_EVENT_DATA)
              has_ed = true
              ed_param = ep
              ed_ioc = (ec & TRB_FLAG_IOC) != 0_u32
              cur_gpa += 16_u64
            end
          end
          break
        else
          break
        end
        scan += 1_u64
      end

      # Wait until full Control TD (including Status TRB) is visible in guest RAM
      break unless found_status

      @slots[sidx].endpoints[0].tr_deq_gpa = cur_gpa
      @slots[sidx].endpoints[0].tr_cycle = cur_cyc

      if rslot < 0_i32 || rslot.to_u64 >= @usbredir_srv.slots.size || !@usbredir_srv.slots[rslot.to_u64].device_connected
        emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, status_trb_gpa, TRB_CC_USB_TX_ERR, slot_id, 1_u8, false, 0_u32)
        tds += 1_u64
        next
      end

      is_in = (bm_req_type & 0x80_u8) != 0_u8
      req_id = alloc_req_id!
      req_len: UInt32 = if data_total > 0_u32 then data_total else w_length.to_u32 end

      is_set_cfg = bm_req_type == 0x00_u8 && b_request == 0x09_u8
      is_get_cfg = bm_req_type == 0x80_u8 && b_request == 0x08_u8
      is_set_alt = bm_req_type == 0x01_u8 && b_request == 0x0B_u8
      is_get_alt = bm_req_type == 0x81_u8 && b_request == 0x0A_u8

      if is_set_cfg
        @usbredir_srv.slots[rslot.to_u64].send_set_configuration!(req_id, (w_value & 0xFF_u16).to_u8)
      elsif is_get_cfg
        @usbredir_srv.slots[rslot.to_u64].send_get_configuration!(req_id)
      elsif is_set_alt
        @usbredir_srv.slots[rslot.to_u64].send_set_alt_setting!(req_id, (w_index & 0xFF_u16).to_u8, (w_value & 0xFF_u16).to_u8)
      elsif is_get_alt
        @usbredir_srv.slots[rslot.to_u64].send_get_alt_setting!(req_id, (w_index & 0xFF_u16).to_u8)
      else
        out_bytes = if is_in
          Array[UInt8].new
        elsif out_imm.size > 0_u64
          out_imm
        else
          read_guest_segments(mem, segs, req_len)
        end
        ep_byte: UInt8 = if is_in then 0x80_u8 else 0x00_u8 end
        @usbredir_srv.slots[rslot.to_u64].send_control_packet!(
          req_id, ep_byte, b_request, bm_req_type, w_value, w_index, w_length, out_bytes
        )
      end

      @pending_xfers.push!(PendingUsbTransfer.new(
        req_id: req_id,
        usbredir_slot: rslot.to_u8,
        xhci_slot_id: slot_id,
        dci: 1_u8,
        is_control: true,
        is_in: is_in,
        is_get_cfg: is_get_cfg,
        is_get_alt: is_get_alt,
        requested_len: req_len,
        data_trb_gpa: data_trb_gpa,
        data_ioc: data_ioc,
        data_isp: data_isp,
        status_trb_gpa: status_trb_gpa,
        status_ioc: status_ioc,
        has_event_data: has_ed,
        event_data_param: ed_param,
        event_data_ioc: ed_ioc,
        segments: take segs
      ))

      tds += 1_u64
    end
  end

  def process_guest_data_ep_ring!(mut mem: memory.GuestMemory, slot_id: UInt8, dci: UInt8, stream_id: UInt32)
    sidx = slot_id.to_u64 - 1_u64
    eidx = dci.to_u64 - 1_u64
    rslot = find_usbredir_slot_for_xhci_slot(slot_id)
    usb_ep = usbredir.usbredir_xhci_dci_to_usb_ep(dci)
    is_in = (usb_ep & 0x80_u8) != 0_u8
    ep_type = @slots[sidx].endpoints[eidx].ep_type

    tds = 0_u64
    while tds < 64_u64
      mut cur_gpa = @slots[sidx].endpoints[eidx].tr_deq_gpa
      mut cur_cyc = @slots[sidx].endpoints[eidx].tr_cycle
      break if cur_gpa == 0_u64

      mut segs = Array[XhciDmaSegment].new
      mut out_imm = Array[UInt8].new
      mut total_len: UInt32 = 0_u32
      mut last_trb_gpa = cur_gpa
      mut ioc = false
      mut isp = false
      mut has_ed = false
      mut ed_param = 0_u64
      mut ed_ioc = false
      mut got_td = false
      mut handled_meta = false

      scan = 0_u64
      while scan < 64_u64
        tp = match mem.read_u64(cur_gpa)
          when Ok(v) then v
          when Err(_) then break
        end
        ts = match mem.read_u32(cur_gpa + 8_u64)
          when Ok(v) then v
          when Err(_) then break
        end
        tc = match mem.read_u32(cur_gpa + 12_u64)
          when Ok(v) then v
          when Err(_) then break
        end
        break if ((tc & TRB_FLAG_CYCLE) != 0_u32) != cur_cyc

        ttt = ((tc >> 10_u32) & 0x3F_u32).to_u8
        if ttt == TRB_TYPE_LINK
          cur_gpa = tp & 0xFFFF_FFFF_FFFF_FFF0_u64
          if (tc & TRB_FLAG_TC) != 0_u32
            cur_cyc = !cur_cyc
          end
          if segs.size == 0_u64 && out_imm.size == 0_u64
            @slots[sidx].endpoints[eidx].tr_deq_gpa = cur_gpa
            @slots[sidx].endpoints[eidx].tr_cycle = cur_cyc
            handled_meta = true
            break
          end
          scan += 1_u64
          next
        elsif ttt == TRB_TYPE_NOOP
          if segs.size == 0_u64 && out_imm.size == 0_u64
            @slots[sidx].endpoints[eidx].tr_deq_gpa = cur_gpa + 16_u64
            @slots[sidx].endpoints[eidx].tr_cycle = cur_cyc
            if (tc & TRB_FLAG_IOC) != 0_u32
              emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, cur_gpa, TRB_CC_SUCCESS, slot_id, dci, false, 0_u32)
            end
            handled_meta = true
            break
          end
          cur_gpa += 16_u64
          scan += 1_u64
          next
        elsif ttt == TRB_TYPE_EVENT_DATA
          has_ed = true
          ed_param = tp
          ed_ioc = (tc & TRB_FLAG_IOC) != 0_u32
          cur_gpa += 16_u64
          if (tc & TRB_FLAG_CH) == 0_u32
            got_td = true
            break
          end
          scan += 1_u64
          next
        elsif ttt == TRB_TYPE_NORMAL || ttt == TRB_TYPE_ISOCH
          tlen = ts & 0x1FFFF_u32
          last_trb_gpa = cur_gpa
          if (tc & TRB_FLAG_IOC) != 0_u32
            ioc = true
          end
          if (tc & TRB_FLAG_ISP) != 0_u32
            isp = true
          end
          if (tc & TRB_FLAG_IDT) != 0_u32
            ib = 0_u32
            while ib < tlen && ib < 8_u32
              out_imm.push!(((tp >> (ib.to_u64 * 8_u64)) & 0xFF_u64).to_u8)
              ib += 1_u32
            end
          else
            segs.push!(XhciDmaSegment.new(gpa: tp, len: tlen))
          end
          total_len += tlen
          cur_gpa += 16_u64
          if (tc & TRB_FLAG_CH) == 0_u32
            got_td = true
            break
          end
          scan += 1_u64
          next
        else
          # Unknown TRB type
          cur_gpa += 16_u64
          @slots[sidx].endpoints[eidx].tr_deq_gpa = cur_gpa
          @slots[sidx].endpoints[eidx].tr_cycle = cur_cyc
          emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, last_trb_gpa, TRB_CC_TRB_ERROR, slot_id, dci, false, 0_u32)
          handled_meta = true
          break
        end
      end

      if handled_meta
        tds += 1_u64
        next
      end
      break unless got_td

      @slots[sidx].endpoints[eidx].tr_deq_gpa = cur_gpa
      @slots[sidx].endpoints[eidx].tr_cycle = cur_cyc

      if rslot < 0_i32 || rslot.to_u64 >= @usbredir_srv.slots.size || !@usbredir_srv.slots[rslot.to_u64].device_connected
        emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, last_trb_gpa, TRB_CC_USB_TX_ERR, slot_id, dci, false, total_len)
        tds += 1_u64
        next
      end

      req_id = alloc_req_id!
      out_bytes = if is_in
        Array[UInt8].new
      elsif out_imm.size > 0_u64
        out_imm
      else
        read_guest_segments(mem, segs, total_len)
      end

      if ep_type == EP_TYPE_INTR_OUT || ep_type == EP_TYPE_INTR_IN
        @usbredir_srv.slots[rslot.to_u64].send_interrupt_packet!(req_id, usb_ep, total_len.to_u16, out_bytes)
      elsif ep_type == EP_TYPE_ISOCH_OUT || ep_type == EP_TYPE_ISOCH_IN
        @usbredir_srv.slots[rslot.to_u64].send_iso_packet!(req_id, usb_ep, total_len.to_u16, out_bytes)
      else
        @usbredir_srv.slots[rslot.to_u64].send_bulk_packet!(req_id, usb_ep, total_len, stream_id, out_bytes)
      end

      @pending_xfers.push!(PendingUsbTransfer.new(
        req_id: req_id,
        usbredir_slot: rslot.to_u8,
        xhci_slot_id: slot_id,
        dci: dci,
        is_control: false,
        is_in: is_in,
        is_get_cfg: false,
        is_get_alt: false,
        requested_len: total_len,
        data_trb_gpa: last_trb_gpa,
        data_ioc: ioc,
        data_isp: isp,
        status_trb_gpa: last_trb_gpa,
        status_ioc: ioc,
        has_event_data: has_ed,
        event_data_param: ed_param,
        event_data_ioc: ed_ioc,
        segments: take segs
      ))

      tds += 1_u64
    end
  end

  pub def process_guest_transfer_ring!(mut mem: memory.GuestMemory, slot_id: UInt8, dci: UInt8, stream_id: UInt32 = 0_u32)
    return if slot_id == 0_u8 || slot_id.to_u64 > @slots.size || !xhci_endpoint_id_valid?(dci)
    sidx = slot_id.to_u64 - 1_u64
    eidx = dci.to_u64 - 1_u64
    if @slots[sidx].endpoints[eidx].state != EndpointState::EpRunning
      emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, 0_u64, TRB_CC_EP_NOT_ENABLED, slot_id, dci, false, 0_u32)
      return
    end
    if dci == 1_u8
      process_guest_ep0_ring!(mut mem, slot_id)
    else
      process_guest_data_ep_ring!(mut mem, slot_id, dci, stream_id)
    end
  end

  # ==========================================================================
  # Async `usbredir` Polling & Guest RAM Completion Delivery
  # ==========================================================================

  def pop_pending_xfer!(req_id: UInt64) -> Option[PendingUsbTransfer]
    i = 0_u64
    while i < @pending_xfers.size
      if @pending_xfers[i].req_id == req_id
        found = @pending_xfers[i]
        mut rest = Array[PendingUsbTransfer].with_capacity(@pending_xfers.size - 1_u64)
        j = 0_u64
        while j < @pending_xfers.size
          if j != i
            rest.push!(@pending_xfers[j])
          end
          j += 1_u64
        end
        @pending_xfers = take rest
        return Some(found)
      end
      i += 1_u64
    end
    None
  end

  def complete_transfer!(mut mem: memory.GuestMemory, x: PendingUsbTransfer, redir_status: UInt8, xfer_len: UInt32, data: Array[UInt8])
    mut cc = usbredir.usbredir_status_to_xhci_cc(redir_status)
    mut actual_len: UInt32 = if x.is_in
      if data.size > 0_u64
        write_guest_segments!(mut mem, x.segments, data)
      else
        0_u32
      end
    else
      if xfer_len <= x.requested_len then xfer_len else x.requested_len end
    end

    residual: UInt32 = if x.requested_len > actual_len then x.requested_len - actual_len else 0_u32 end
    if cc == TRB_CC_SUCCESS && x.is_in && residual > 0_u32
      cc = TRB_CC_SHORT_PACKET
    end

    if x.xhci_slot_id >= 1_u8 && x.xhci_slot_id.to_u64 <= @slots.size && xhci_endpoint_id_valid?(x.dci)
      @slots[x.xhci_slot_id.to_u64 - 1_u64].endpoints[x.dci.to_u64 - 1_u64].transfers_completed += 1_u64
    end

    if x.is_control
      # Emit Data Stage event if Data TRB requested IOC or Short Packet with ISP
      if x.data_trb_gpa != 0_u64 && (x.data_ioc || (cc == TRB_CC_SHORT_PACKET && x.data_isp))
        emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, x.data_trb_gpa, cc, x.xhci_slot_id, 1_u8, false, residual)
      end
      # Emit Status Stage / Event Data completion event
      status_cc = if cc == TRB_CC_SHORT_PACKET then TRB_CC_SUCCESS else cc end
      if x.has_event_data && x.event_data_ioc
        emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, x.event_data_param, status_cc, x.xhci_slot_id, 1_u8, true, actual_len)
      elsif x.status_ioc || (status_cc != TRB_CC_SUCCESS)
        emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, x.status_trb_gpa, status_cc, x.xhci_slot_id, 1_u8, false, 0_u32)
      end
    else
      if x.has_event_data && x.event_data_ioc
        emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, x.event_data_param, cc, x.xhci_slot_id, x.dci, true, actual_len)
      elsif x.data_ioc || (cc == TRB_CC_SHORT_PACKET && x.data_isp) || (cc != TRB_CC_SUCCESS && cc != TRB_CC_SHORT_PACKET)
        emit_event_mem!(mut mem, TRB_TYPE_TRANSFER_EVENT, x.data_trb_gpa, cc, x.xhci_slot_id, x.dci, false, residual)
      end
    end
  end

  # Polls all `usbredir` AF_UNIX sockets, applies hotplug connect/disconnect to root hub ports,
  # and completes any in-flight Control/Bulk/Interrupt/Iso transfers in guest RAM.
  # Returns `true` if any xHCI event was generated (caller should assert IRQ/MSI-X).
  pub def poll_usbredir!(mut mem: memory.GuestMemory) -> Bool
    return false if @usbredir_srv.slot_count == 0_u64
    events = @usbredir_srv.poll_all!
    return false if events.size == 0_u64

    mut posted = false
    i = 0_u64
    while i < events.size
      ev = events[i]
      sidx = ev.slot_idx.to_u64
      if ev.kind == usbredir.UREVENT_DEVICE_CONNECT
        if sidx < @usbredir_srv.slots.size
          xhci_spd = usbredir.usbredir_speed_to_xhci(ev.speed)
          port_num = xhci_port_for_usbredir_slot(sidx, xhci_spd, @max_ports.to_u64).to_u8
          pidx = (port_num - 1_u8).to_u64
          if pidx < @portsc.size
            spd_bits = (xhci_spd.to_u32 & 0x0F_u32) << PORTSC_SPEED_SHIFT
            if xhci_spd == 4_u8
              # USB 3.0 SuperSpeed transitions straight to U0 with PED=1
              @portsc[pidx] = PORTSC_PP | PORTSC_CCS | PORTSC_PED | PORTSC_CSC | spd_bits
            else
              # USB 2.0 LS/FS/HS enters Polling (PLS=7, PED=0) until guest Port Reset
              @portsc[pidx] = PORTSC_PP | PORTSC_CCS | PORTSC_CSC | (7_u32 << PORTSC_PLS_SHIFT) | spd_bits
            end
            @port_redir_slot[pidx] = sidx.to_i32
            @usbredir_srv.slots[sidx].attached_port = port_num
            @usbsts = @usbsts | USBSTS_PCD
            emit_event_mem!(mut mem, TRB_TYPE_PORT_STATUS_CHG, (port_num.to_u64 << 24_u64), TRB_CC_SUCCESS, 0_u8, 0_u8, false)
            posted = true
          end
        end
      elsif ev.kind == usbredir.UREVENT_DEVICE_DISCONNECT
        # Cancel any pending transfers for this usbredir slot
        mut kept = Array[PendingUsbTransfer].new
        xi = 0_u64
        while xi < @pending_xfers.size
          px = @pending_xfers[xi]
          if px.usbredir_slot == ev.slot_idx
            complete_transfer!(mut mem, px, usbredir.USB_REDIR_IOERROR, 0_u32, Array[UInt8].new)
            posted = true
          else
            kept.push!(take px)
          end
          xi += 1_u64
        end
        @pending_xfers = take kept

        # Clear CCS & PED and raise CSC + PORT_STATUS_CHG on the port owning this usbredir slot
        pi = 0_u64
        while pi < @port_redir_slot.size
          if @port_redir_slot[pi] == sidx.to_i32
            @port_redir_slot[pi] = -1_i32
            @portsc[pi] = PORTSC_PP | PORTSC_CSC | (5_u32 << PORTSC_PLS_SHIFT) # RxDetect
            port_num = (pi + 1_u64).to_u8
            @usbsts = @usbsts | USBSTS_PCD
            emit_event_mem!(mut mem, TRB_TYPE_PORT_STATUS_CHG, (port_num.to_u64 << 24_u64), TRB_CC_SUCCESS, 0_u8, 0_u8, false)
            posted = true
          end
          pi += 1_u64
        end
        if sidx < @usbredir_srv.slots.size
          @usbredir_srv.slots[sidx].attached_port = 0_u8
        end
      elsif ev.kind == usbredir.UREVENT_CONFIG_STATUS
        match pop_pending_xfer!(ev.pkt_id)
          when Some(px)
            mut payload = Array[UInt8].new
            if px.is_get_cfg
              payload.push!(ev.config_val)
            end
            complete_transfer!(mut mem, px, ev.status, payload.size.to_u32, payload)
            posted = true
          when None then nil
        end
      elsif ev.kind == usbredir.UREVENT_ALT_SETTING_STATUS
        match pop_pending_xfer!(ev.pkt_id)
          when Some(px)
            mut payload = Array[UInt8].new
            if px.is_get_alt
              payload.push!(ev.alt_val)
            end
            complete_transfer!(mut mem, px, ev.status, payload.size.to_u32, payload)
            posted = true
          when None then nil
        end
      elsif ev.kind == usbredir.UREVENT_CONTROL_REPLY ||
            ev.kind == usbredir.UREVENT_BULK_REPLY ||
            ev.kind == usbredir.UREVENT_ISO_REPLY ||
            ev.kind == usbredir.UREVENT_INTERRUPT_REPLY
        match pop_pending_xfer!(ev.pkt_id)
          when Some(px)
            complete_transfer!(mut mem, px, ev.status, ev.xfer_length, ev.data)
            posted = true
          when None then nil
        end
      end
      i += 1_u64
    end

    posted
  end

  # ==========================================================================
  # Backwards-Compatible In-Memory Command / Event Ring API
  # ==========================================================================

  pub def submit_command!(trb: XhciTrb) -> Bool
    @cmd_ring.push!(trb)
  end

  pub def process_command_ring!
    while @cmd_ring.pending > 0_u64
      trb_opt = @cmd_ring.pop!
      break if trb_opt.none?
      trb = trb_opt
      tt = trb.trb_type
      sid = trb.slot_id
      if tt == TRB_TYPE_ENABLE_SLOT
        alloc_id = 0_u8
        i = 0_u64
        while i < @slots.size
          if @slots[i].state == SlotState::Disabled
            @slots[i].state = SlotState::Enabled
            alloc_id = @slots[i].slot_id
            break
          end
          i += 1_u64
        end
        if alloc_id > 0_u8
          emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_SUCCESS, alloc_id)
        else
          emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_NO_SLOTS, 0_u8)
        end
      elsif tt == TRB_TYPE_DISABLE_SLOT
        if sid >= 1_u8 && sid.to_u64 <= @slots.size && @slots[sid.to_u64 - 1_u64].state != SlotState::Disabled
          @slots[sid.to_u64 - 1_u64] = XhciSlot.empty(sid)
          emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_SUCCESS, sid)
        else
          emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_SLOT_NOT_ENABLED, sid)
        end
      elsif tt == TRB_TYPE_ADDRESS_DEV
        if sid >= 1_u8 && sid.to_u64 <= @slots.size && @slots[sid.to_u64 - 1_u64].state == SlotState::Enabled
          @slots[sid.to_u64 - 1_u64].state = SlotState::Addressed
          @slots[sid.to_u64 - 1_u64].usb_address = @next_usb_addr
          @slots[sid.to_u64 - 1_u64].endpoints[0].state = EndpointState::EpRunning
          @next_usb_addr = if @next_usb_addr < 127_u8 then @next_usb_addr + 1_u8 else 1_u8 end
          emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_SUCCESS, sid)
        else
          emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_CONTEXT_STATE_ERR, sid)
        end
      elsif tt == TRB_TYPE_CONFIG_EP
        if sid >= 1_u8 && sid.to_u64 <= @slots.size && (@slots[sid.to_u64 - 1_u64].state == SlotState::Addressed || @slots[sid.to_u64 - 1_u64].state == SlotState::Configured)
          @slots[sid.to_u64 - 1_u64].state = SlotState::Configured
          ep_mask = (trb.param & 0xFFFF_FFFF_u64).to_u32
          ep = 1_u8
          while ep <= 31_u8
            if ((ep_mask >> ep.to_u32) & 1_u32) != 0_u32
              @slots[sid.to_u64 - 1_u64].endpoints[ep.to_u64 - 1_u64].state = EndpointState::EpRunning
            end
            ep += 1_u8
          end
          emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_SUCCESS, sid)
        else
          emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_CONTEXT_STATE_ERR, sid)
        end
      elsif tt == TRB_TYPE_RESET_DEV
        if sid >= 1_u8 && sid.to_u64 <= @slots.size && @slots[sid.to_u64 - 1_u64].state != SlotState::Disabled
          @slots[sid.to_u64 - 1_u64].state = SlotState::Default
          emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_SUCCESS, sid)
        else
          emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_SLOT_NOT_ENABLED, sid)
        end
      else
        emit_event!(TRB_TYPE_CMD_COMPLETE, trb.param, TRB_CC_SUCCESS, sid)
      end
    end
  end

  pub def ring_endpoint_doorbell!(slot_id: UInt8, ep_id: UInt8)
    return if slot_id == 0_u8 || slot_id.to_u64 > @slots.size || !xhci_endpoint_id_valid?(ep_id)
    ep_idx = ep_id.to_u64 - 1_u64
    if @slots[slot_id.to_u64 - 1_u64].endpoints[ep_idx].state == EndpointState::EpRunning
      @slots[slot_id.to_u64 - 1_u64].endpoints[ep_idx].transfers_completed += 1_u64
      emit_event!(TRB_TYPE_TRANSFER_EVENT, ep_id.to_u64, TRB_CC_SUCCESS, slot_id)
    else
      emit_event!(TRB_TYPE_TRANSFER_EVENT, ep_id.to_u64, TRB_CC_EP_NOT_ENABLED, slot_id)
    end
  end

  pub def attach_passthrough_device!(host_bus: UInt8, host_addr: UInt8, vendor_id: UInt16, product_id: UInt16, speed: UInt8 = 4_u8) -> Result[UInt8, String]
    port_idx = 0_u64
    found = false
    while port_idx < @portsc.size
      if (@portsc[port_idx] & PORTSC_CCS) == 0_u32
        found = true
        break
      end
      port_idx += 1_u64
    end
    return Err("no free xHCI root hub ports") unless found
    spd_bits = (speed.to_u32 & 0x0F_u32) << 10_u32
    @portsc[port_idx] = PORTSC_PP | PORTSC_CCS | PORTSC_PED | PORTSC_CSC | spd_bits
    port_num = (port_idx + 1_u64).to_u8
    @passthrough_devs.push!(UsbPassthroughDevice.new(
      host_bus: host_bus, host_addr: host_addr, vendor_id: vendor_id, product_id: product_id,
      speed: speed, port_num: port_num, attached: true
    ))
    emit_event!(TRB_TYPE_PORT_STATUS_CHG, (port_num.to_u64 << 24_u64), TRB_CC_SUCCESS, 0_u8)
    Ok(port_num)
  end

  pub def pop_event! -> Option[XhciTrb]
    @event_ring.pop!
  end

  pub def slot_state(slot_id: UInt8) -> SlotState
    return SlotState::Disabled if slot_id == 0_u8 || slot_id.to_u64 > @slots.size
    @slots[slot_id.to_u64 - 1_u64].state
  end
end

# ============================================================================
# USB/IP Wire Protocol Framing (RFC / Linux usbip 48-byte Big-Endian Headers)
# ============================================================================

pub struct UsbIpHeader
  command: UInt32
  seqnum: UInt32
  devid: UInt32
  direction: UInt32 # 0=OUT, 1=IN
  ep: UInt32
  transfer_flags: UInt32
  transfer_buffer_length: UInt32
  status: Int32
  actual_length: UInt32
end

def push_u32_be!(mut buf: Array[UInt8], v: UInt32)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!((v & 0xFF_u32).to_u8)
end

def read_u32_be(buf: Array[UInt8], off: UInt64) -> UInt32
  (buf[off].to_u32 << 24_u32) |
  (buf[off + 1_u64].to_u32 << 16_u32) |
  (buf[off + 2_u64].to_u32 << 8_u32) |
  buf[off + 3_u64].to_u32
end

impl UsbIpHeader
  pub def cmd_submit(seqnum: UInt32, devid: UInt32, direction: UInt32, ep: UInt32, len: UInt32) -> UsbIpHeader
    UsbIpHeader.new(
      command: USBIP_CMD_SUBMIT, seqnum: seqnum, devid: devid, direction: direction,
      ep: ep, transfer_flags: 0_u32, transfer_buffer_length: len, status: 0_i32, actual_length: 0_u32
    )
  end

  pub def ret_submit(seqnum: UInt32, status: Int32, actual_length: UInt32) -> UsbIpHeader
    UsbIpHeader.new(
      command: USBIP_RET_SUBMIT, seqnum: seqnum, devid: 0_u32, direction: 0_u32,
      ep: 0_u32, transfer_flags: 0_u32, transfer_buffer_length: 0_u32, status: status, actual_length: actual_length
    )
  end

  pub def encode -> Array[UInt8]
    buf = Array[UInt8].new
    # Common 20-byte basic header
    push_u32_be!(mut buf, @command)
    push_u32_be!(mut buf, @seqnum)
    push_u32_be!(mut buf, @devid)
    push_u32_be!(mut buf, @direction)
    push_u32_be!(mut buf, @ep)
    # 28-byte command-specific payload
    if @command == USBIP_CMD_SUBMIT
      push_u32_be!(mut buf, @transfer_flags)
      push_u32_be!(mut buf, @transfer_buffer_length)
      push_u32_be!(mut buf, 0_u32) # start_frame
      push_u32_be!(mut buf, 0_u32) # number_of_packets
      push_u32_be!(mut buf, 0_u32) # interval
      push_u32_be!(mut buf, 0_u32) # setup[0..3]
      push_u32_be!(mut buf, 0_u32) # setup[4..7]
    else
      push_u32_be!(mut buf, @status.to_u32)
      push_u32_be!(mut buf, @actual_length)
      push_u32_be!(mut buf, 0_u32)
      push_u32_be!(mut buf, 0_u32)
      push_u32_be!(mut buf, 0_u32)
      push_u32_be!(mut buf, 0_u32)
      push_u32_be!(mut buf, 0_u32)
    end
    buf
  end

  pub def decode(buf: Array[UInt8]) -> Result[UsbIpHeader, String]
    if buf.size < USBIP_HEADER_LEN
      return Err("USB/IP header truncated (got #{buf.size}, need 48 bytes)")
    end
    cmd = read_u32_be(buf, 0_u64)
    if cmd != USBIP_CMD_SUBMIT && cmd != USBIP_CMD_UNLINK && cmd != USBIP_RET_SUBMIT && cmd != USBIP_RET_UNLINK
      return Err("unknown USB/IP command 0x#{cmd}")
    end
    seq = read_u32_be(buf, 4_u64)
    devid = read_u32_be(buf, 8_u64)
    dir = read_u32_be(buf, 12_u64)
    ep = read_u32_be(buf, 16_u64)
    if cmd == USBIP_CMD_SUBMIT
      tf = read_u32_be(buf, 20_u64)
      tbl = read_u32_be(buf, 24_u64)
      Ok(UsbIpHeader.new(
        command: cmd, seqnum: seq, devid: devid, direction: dir, ep: ep,
        transfer_flags: tf, transfer_buffer_length: tbl, status: 0_i32, actual_length: 0_u32
      ))
    else
      st = read_u32_be(buf, 20_u64).to_i32
      al = read_u32_be(buf, 24_u64)
      Ok(UsbIpHeader.new(
        command: cmd, seqnum: seq, devid: devid, direction: dir, ep: ep,
        transfer_flags: 0_u32, transfer_buffer_length: 0_u32, status: st, actual_length: al
      ))
    end
  end
end
