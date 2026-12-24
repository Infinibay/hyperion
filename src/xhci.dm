# Hyperion — USB 3.x xHCI Controller, USB Passthrough & USB/IP Wire Framing (HW-04)
#
# 100% pure Demantoid. Zero QEMU, zero custom C files.
# Implements:
# - xHCI 1.2 MMIO Register Spaces: Capability (0x00), Operational (0x40),
#   Runtime / Interrupter 0 (0x2000), Doorbell Array (0x3000), and Root Hub PortSC.
# - Command, Event, and Transfer TRB (16-byte) Ring buffers with formally verified
#   ring-index wrap and doorbell/slot/endpoint bounds proofs (`dm verify`).
# - Device Slot & Endpoint Context state machines (Enable/Disable Slot, Address Device,
#   Configure Endpoint, Reset Device, Transfer execution).
# - USB Passthrough host-device attachment table & USB/IP protocol wire framing
#   (CMD_SUBMIT / RET_SUBMIT / CMD_UNLINK / RET_UNLINK big-endian 48-byte headers).

module HyperionXhci

# ============================================================================
# xHCI 1.2 Architectural Constants
# ============================================================================

pub const XHCI_CAPLENGTH: UInt8 = 0x40_u8
pub const XHCI_HCIVERSION: UInt16 = 0x0120_u16 # xHCI 1.2
pub const XHCI_OP_BASE: UInt64 = 0x0040_u64
pub const XHCI_PORTSC_BASE: UInt64 = 0x0440_u64
pub const XHCI_RT_BASE: UInt64 = 0x2000_u64
pub const XHCI_DB_BASE: UInt64 = 0x3000_u64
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

# USBCMD / USBSTS bits
pub const USBCMD_RUN: UInt32 = 0x0000_0001_u32
pub const USBCMD_HCRST: UInt32 = 0x0000_0002_u32
pub const USBCMD_INTE: UInt32 = 0x0000_0004_u32
pub const USBSTS_HCH: UInt32 = 0x0000_0001_u32
pub const USBSTS_EINT: UInt32 = 0x0000_0008_u32

# PORTSC bits
pub const PORTSC_CCS: UInt32 = 0x0000_0001_u32
pub const PORTSC_PED: UInt32 = 0x0000_0002_u32
pub const PORTSC_PR: UInt32 = 0x0000_0010_u32
pub const PORTSC_PP: UInt32 = 0x0000_0200_u32
pub const PORTSC_CSC: UInt32 = 0x0002_0000_u32
pub const PORTSC_PRC: UInt32 = 0x0020_0000_u32

# TRB Types (bits 15:10 of control dword)
pub const TRB_TYPE_NORMAL: UInt8 = 1_u8
pub const TRB_TYPE_SETUP: UInt8 = 2_u8
pub const TRB_TYPE_DATA: UInt8 = 3_u8
pub const TRB_TYPE_STATUS: UInt8 = 4_u8
pub const TRB_TYPE_LINK: UInt8 = 6_u8
pub const TRB_TYPE_ENABLE_SLOT: UInt8 = 9_u8
pub const TRB_TYPE_DISABLE_SLOT: UInt8 = 10_u8
pub const TRB_TYPE_ADDRESS_DEV: UInt8 = 11_u8
pub const TRB_TYPE_CONFIG_EP: UInt8 = 12_u8
pub const TRB_TYPE_RESET_DEV: UInt8 = 17_u8
pub const TRB_TYPE_NOOP_CMD: UInt8 = 23_u8
pub const TRB_TYPE_TRANSFER_EVENT: UInt8 = 32_u8
pub const TRB_TYPE_CMD_COMPLETE: UInt8 = 33_u8
pub const TRB_TYPE_PORT_STATUS_CHG: UInt8 = 34_u8

# TRB Completion Codes
pub const TRB_CC_SUCCESS: UInt8 = 1_u8
pub const TRB_CC_TRB_ERROR: UInt8 = 5_u8
pub const TRB_CC_NO_SLOTS: UInt8 = 9_u8
pub const TRB_CC_SLOT_NOT_ENABLED: UInt8 = 11_u8
pub const TRB_CC_EP_NOT_ENABLED: UInt8 = 12_u8
pub const TRB_CC_CONTEXT_STATE_ERR: UInt8 = 19_u8

# USB/IP Wire Protocol Command Codes (48-byte big-endian header)
pub const USBIP_CMD_SUBMIT: UInt32 = 0x0000_0001_u32
pub const USBIP_CMD_UNLINK: UInt32 = 0x0000_0002_u32
pub const USBIP_RET_SUBMIT: UInt32 = 0x0000_0003_u32
pub const USBIP_RET_UNLINK: UInt32 = 0x0000_0004_u32
pub const USBIP_HEADER_LEN: UInt64 = 48_u64

# ============================================================================
# Formally Verified xHCI Ring, Doorbell, Slot & TRB Kernels (`dm verify`)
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

pub verified total def xhci_portsc_index(offset: UInt64, max_ports: UInt64) -> res: UInt64
  requires max_ports >= 1 && max_ports <= 127
  requires offset < max_ports * 16
  ensures  res < max_ports && res == offset / 16

  offset / 16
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
  pub def cycle_bit -> Bool = (@control & 1_u32) != 0_u32
  pub def completion_code -> UInt8 = ((@status >> 24_u32) & 0xFF_u32).to_u8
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
# Device Slot, Endpoint Context & USB Passthrough State
# ============================================================================

pub enum SlotState = Disabled | Enabled | Default | Addressed | Configured
pub enum EndpointState = EpDisabled | EpRunning | EpHalted | EpStopped

pub struct XhciEndpoint
  ep_id: UInt8
  state: EndpointState
  max_packet_size: UInt16
  transfers_completed: UInt64
end

pub struct XhciSlot
  slot_id: UInt8
  state: SlotState
  usb_address: UInt8
  port_num: UInt8
  endpoints: Array[XhciEndpoint]
end

impl XhciSlot
  pub def empty(slot_id: UInt8) -> XhciSlot
    eps = Array[XhciEndpoint].new
    i = 1_u8
    while i <= 31_u8
      eps.push!(XhciEndpoint.new(ep_id: i, state: EndpointState::EpDisabled, max_packet_size: 64_u16, transfers_completed: 0_u64))
      i += 1_u8
    end
    XhciSlot.new(slot_id: slot_id, state: SlotState::Disabled, usb_address: 0_u8, port_num: 0_u8, endpoints: eps)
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

pub struct XhciController
  max_slots: UInt8
  max_ports: UInt8
  usbcmd: UInt32
  usbsts: UInt32
  crcr: UInt64
  dcbaap: UInt64
  config_reg: UInt32
  iman: UInt32
  erdp: UInt64
  portsc: Array[UInt32]
  slots: Array[XhciSlot]
  cmd_ring: XhciTrbRing
  event_ring: XhciTrbRing
  passthrough_devs: Array[UsbPassthroughDevice]
  irq_count: UInt64
  next_usb_addr: UInt8
end

impl XhciController
  pub def create(max_slots: UInt8 = 16_u8, max_ports: UInt8 = 4_u8) -> XhciController
    ms = if max_slots == 0_u8 then 1_u8 else max_slots end
    mp = if max_ports == 0_u8 then 1_u8 elsif max_ports > 127_u8 then 127_u8 else max_ports end
    ports = Array[UInt32].new
    p = 0_u8
    while p < mp
      ports.push!(PORTSC_PP) # Port Power on, disconnected
      p += 1_u8
    end
    slots = Array[XhciSlot].new
    s = 1_u8
    while s <= ms
      slots.push!(XhciSlot.empty(s))
      s += 1_u8
    end
    XhciController.new(
      max_slots: ms,
      max_ports: mp,
      usbcmd: 0_u32,
      usbsts: USBSTS_HCH,
      crcr: 0_u64,
      dcbaap: 0_u64,
      config_reg: 0_u32,
      iman: 0_u32,
      erdp: 0_u64,
      portsc: ports,
      slots: slots,
      cmd_ring: XhciTrbRing.create(64_u64),
      event_ring: XhciTrbRing.create(64_u64),
      passthrough_devs: Array[UsbPassthroughDevice].new,
      irq_count: 0_u64,
      next_usb_addr: 1_u8
    )
  end

  pub def running? -> Bool = (@usbcmd & USBCMD_RUN) != 0_u32 && (@usbsts & USBSTS_HCH) == 0_u32

  pub def hcsparams1 -> UInt32
    (@max_ports.to_u32 << 24_u32) | (1_u32 << 8_u32) | @max_slots.to_u32
  end

  pub def mmio_read32(offset: UInt64) -> UInt32
    if offset == 0x00_u64
      return (XHCI_HCIVERSION.to_u32 << 16_u32) | XHCI_CAPLENGTH.to_u32
    elsif offset == 0x04_u64
      return hcsparams1
    elsif offset == 0x14_u64
      return XHCI_DB_BASE.to_u32
    elsif offset == 0x18_u64
      return XHCI_RT_BASE.to_u32
    elsif offset >= XHCI_OP_BASE && offset < XHCI_PORTSC_BASE
      rel = offset - XHCI_OP_BASE
      if rel == XHCI_OP_USBCMD then return @usbcmd
      elsif rel == XHCI_OP_USBSTS then return @usbsts
      elsif rel == XHCI_OP_PAGESIZE then return 1_u32 # 4 KiB
      elsif rel == XHCI_OP_CRCR_LO then return (@crcr & 0xFFFFFFFF_u64).to_u32
      elsif rel == XHCI_OP_CRCR_HI then return ((@crcr >> 32_u64) & 0xFFFFFFFF_u64).to_u32
      elsif rel == XHCI_OP_DCBAAP_LO then return (@dcbaap & 0xFFFFFFFF_u64).to_u32
      elsif rel == XHCI_OP_DCBAAP_HI then return ((@dcbaap >> 32_u64) & 0xFFFFFFFF_u64).to_u32
      elsif rel == XHCI_OP_CONFIG then return @config_reg
      end
    elsif offset >= XHCI_PORTSC_BASE && offset < XHCI_PORTSC_BASE + @max_ports.to_u64 * 16_u64
      rel = offset - XHCI_PORTSC_BASE
      pidx = xhci_portsc_index(rel, @max_ports.to_u64)
      if (rel % 16_u64) == 0_u64
        return @portsc[pidx]
      end
    elsif offset == XHCI_RT_BASE + 0x20_u64
      return @iman
    elsif offset == XHCI_RT_BASE + 0x38_u64
      return (@erdp & 0xFFFFFFFF_u64).to_u32
    end
    0_u32
  end

  pub def mmio_write32!(offset: UInt64, val: UInt32)
    if offset >= XHCI_OP_BASE && offset < XHCI_PORTSC_BASE
      rel = offset - XHCI_OP_BASE
      if rel == XHCI_OP_USBCMD
        if (val & USBCMD_HCRST) != 0_u32
          reset_controller!
        else
          @usbcmd = val
          if (val & USBCMD_RUN) != 0_u32
            @usbsts = @usbsts & (USBSTS_HCH ^ 0xFFFFFFFF_u32)
          else
            @usbsts = @usbsts | USBSTS_HCH
          end
        end
      elsif rel == XHCI_OP_USBSTS
        @usbsts = @usbsts & ((val & USBSTS_EINT) ^ 0xFFFFFFFF_u32)
      elsif rel == XHCI_OP_CRCR_LO
        @crcr = (@crcr & 0xFFFFFFFF00000000_u64) | val.to_u64
      elsif rel == XHCI_OP_CRCR_HI
        @crcr = (@crcr & 0xFFFFFFFF_u64) | (val.to_u64 << 32_u64)
      elsif rel == XHCI_OP_DCBAAP_LO
        @dcbaap = (@dcbaap & 0xFFFFFFFF00000000_u64) | val.to_u64
      elsif rel == XHCI_OP_DCBAAP_HI
        @dcbaap = (@dcbaap & 0xFFFFFFFF_u64) | (val.to_u64 << 32_u64)
      elsif rel == XHCI_OP_CONFIG
        @config_reg = val & 0xFF_u32
      end
    elsif offset >= XHCI_RT_BASE && offset < XHCI_DB_BASE
      rel = offset - XHCI_RT_BASE
      if rel == 0x20_u64
        @iman = val
      elsif rel == 0x38_u64
        @erdp = (@erdp & 0xFFFFFFFF00000000_u64) | val.to_u64
      end
    elsif offset >= XHCI_DB_BASE && offset < XHCI_DB_BASE + (@max_slots.to_u64 + 1_u64) * 4_u64
      slot = xhci_doorbell_slot(offset - XHCI_DB_BASE, @max_slots.to_u64)
      if slot == 0_u64
        process_command_ring!
      else
        ring_endpoint_doorbell!(slot.to_u8, (val & 0xFF_u32).to_u8)
      end
    end
  end

  def reset_controller!
    @usbcmd = 0_u32
    @usbsts = USBSTS_HCH
    @config_reg = 0_u32
    @cmd_ring = XhciTrbRing.create(64_u64)
    @event_ring = XhciTrbRing.create(64_u64)
    i = 0_u64
    while i < @slots.size
      @slots[i] = XhciSlot.empty((i + 1_u64).to_u8)
      i += 1_u64
    end
  end

  def emit_event!(trb_type: UInt8, param: UInt64, cc: UInt8, slot_id: UInt8)
    status = (cc.to_u32 << 24_u32)
    _ = @event_ring.push!(XhciTrb.make(trb_type, param: param, status: status, slot_id: slot_id, cycle: @event_ring.cycle))
    @usbsts = @usbsts | USBSTS_EINT
    if (@usbcmd & USBCMD_INTE) != 0_u32
      @irq_count += 1_u64
    end
  end

  pub def submit_command!(trb: XhciTrb) -> Bool
    @cmd_ring.push!(trb)
  end

  pub def process_command_ring!
    while @cmd_ring.pending > 0_u64
      trb_opt = @cmd_ring.pop!
      break if trb_opt.none?
      trb = trb_opt.unwrap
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
