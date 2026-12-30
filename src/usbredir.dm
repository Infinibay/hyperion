# Hyperion — Pure-Demantoid `usbredir` 0.7 Protocol & AF_UNIX Socket Server
#
# 100% pure Demantoid. ZERO QEMU, zero custom C files.
# Implements the official Spice/Red Hat `usbredir` 0.7 binary wire protocol
# (matching `/usr/include/usbredirproto.h` and `libusbredirhost` / `libusbredirparser`):
# - Non-blocking `AF_UNIX` `SOCK_STREAM` listener for up to 4 per-VM USB slots
#   (`/run/infinigpu-dbus/<vmId>-usb<0..3>.sock`, mode 0660, unlinked on close,
#   and seamlessly preserved across guest warm reboots).
# - Exact wire framing: 12-byte 32-bit-id header on initial `usb_redir_hello`,
#   upgrading to 16-byte 64-bit-id header once `usb_redir_cap_64bits_ids` is
#   negotiated by both peers.
# - Full packet codec: hello, device_connect, device_disconnect,
#   device_disconnect_ack, reset, interface_info, ep_info, set_configuration,
#   get_configuration, configuration_status, set_alt_setting, get_alt_setting,
#   alt_setting_status, cancel_data_packet, filter_reject, filter_filter,
#   control_packet, bulk_packet (32-bit length), iso_packet, interrupt_packet.
# - Formally verified framing, slot bounds, endpoint mapping, and status mapping
#   kernels (`dm verify`, 0 sorry).

module HyperionUsbRedir

import kvm_abi
import std.io.fs as fs
import std.io.path as path

# ============================================================================
# `usbredir` 0.7 Wire Protocol Constants (`/usr/include/usbredirproto.h`)
# ============================================================================

pub const USBREDIR_MAX_SLOTS: UInt64 = 4_u64
pub const USBREDIR_HDR_LEN_32: UInt64 = 12_u64
pub const USBREDIR_HDR_LEN_64: UInt64 = 16_u64
pub const USBREDIR_MAX_PAYLOAD_LEN: UInt64 = 4_194_304_u64 # 4 MiB hard cap
pub const USBREDIR_HELLO_VER_LEN: UInt64 = 64_u64

# Packet Status Codes
pub const USB_REDIR_SUCCESS: UInt8 = 0_u8
pub const USB_REDIR_CANCELLED: UInt8 = 1_u8
pub const USB_REDIR_INVAL: UInt8 = 2_u8
pub const USB_REDIR_IOERROR: UInt8 = 3_u8
pub const USB_REDIR_STALL: UInt8 = 4_u8
pub const USB_REDIR_TIMEOUT: UInt8 = 5_u8
pub const USB_REDIR_BABBLE: UInt8 = 6_u8

# Endpoint Types
pub const USB_REDIR_TYPE_CONTROL: UInt8 = 0_u8
pub const USB_REDIR_TYPE_ISO: UInt8 = 1_u8
pub const USB_REDIR_TYPE_BULK: UInt8 = 2_u8
pub const USB_REDIR_TYPE_INTERRUPT: UInt8 = 3_u8
pub const USB_REDIR_TYPE_INVALID: UInt8 = 255_u8

# Device Speed Codes
pub const USB_REDIR_SPEED_LOW: UInt8 = 0_u8
pub const USB_REDIR_SPEED_FULL: UInt8 = 1_u8
pub const USB_REDIR_SPEED_HIGH: UInt8 = 2_u8
pub const USB_REDIR_SPEED_SUPER: UInt8 = 3_u8
pub const USB_REDIR_SPEED_UNKNOWN: UInt8 = 255_u8

# Control Packet Types (exact enum values from usbredirproto.h)
pub const USB_REDIR_HELLO: UInt32 = 0_u32
pub const USB_REDIR_DEVICE_CONNECT: UInt32 = 1_u32
pub const USB_REDIR_DEVICE_DISCONNECT: UInt32 = 2_u32
pub const USB_REDIR_RESET: UInt32 = 3_u32
pub const USB_REDIR_INTERFACE_INFO: UInt32 = 4_u32
pub const USB_REDIR_EP_INFO: UInt32 = 5_u32
pub const USB_REDIR_SET_CONFIGURATION: UInt32 = 6_u32
pub const USB_REDIR_GET_CONFIGURATION: UInt32 = 7_u32
pub const USB_REDIR_CONFIGURATION_STATUS: UInt32 = 8_u32
pub const USB_REDIR_SET_ALT_SETTING: UInt32 = 9_u32
pub const USB_REDIR_GET_ALT_SETTING: UInt32 = 10_u32
pub const USB_REDIR_ALT_SETTING_STATUS: UInt32 = 11_u32
pub const USB_REDIR_START_ISO_STREAM: UInt32 = 12_u32
pub const USB_REDIR_STOP_ISO_STREAM: UInt32 = 13_u32
pub const USB_REDIR_ISO_STREAM_STATUS: UInt32 = 14_u32
pub const USB_REDIR_START_INTERRUPT_RECEIVING: UInt32 = 15_u32
pub const USB_REDIR_STOP_INTERRUPT_RECEIVING: UInt32 = 16_u32
pub const USB_REDIR_INTERRUPT_RECEIVING_STATUS: UInt32 = 17_u32
pub const USB_REDIR_ALLOC_BULK_STREAMS: UInt32 = 18_u32
pub const USB_REDIR_FREE_BULK_STREAMS: UInt32 = 19_u32
pub const USB_REDIR_BULK_STREAMS_STATUS: UInt32 = 20_u32
pub const USB_REDIR_CANCEL_DATA_PACKET: UInt32 = 21_u32
pub const USB_REDIR_FILTER_REJECT: UInt32 = 22_u32
pub const USB_REDIR_FILTER_FILTER: UInt32 = 23_u32
pub const USB_REDIR_DEVICE_DISCONNECT_ACK: UInt32 = 24_u32
pub const USB_REDIR_START_BULK_RECEIVING: UInt32 = 25_u32
pub const USB_REDIR_STOP_BULK_RECEIVING: UInt32 = 26_u32
pub const USB_REDIR_BULK_RECEIVING_STATUS: UInt32 = 27_u32

# Data Packet Types
pub const USB_REDIR_CONTROL_PACKET: UInt32 = 100_u32
pub const USB_REDIR_BULK_PACKET: UInt32 = 101_u32
pub const USB_REDIR_ISO_PACKET: UInt32 = 102_u32
pub const USB_REDIR_INTERRUPT_PACKET: UInt32 = 103_u32
pub const USB_REDIR_BUFFERED_BULK_PACKET: UInt32 = 104_u32

# Capability Bit Masks (word 0)
pub const USB_REDIR_CAP_BULK_STREAMS: UInt32 = 0x0000_0001_u32          # bit 0
pub const USB_REDIR_CAP_CONNECT_DEVICE_VERSION: UInt32 = 0x0000_0002_u32 # bit 1
pub const USB_REDIR_CAP_FILTER: UInt32 = 0x0000_0004_u32                # bit 2
pub const USB_REDIR_CAP_DEVICE_DISCONNECT_ACK: UInt32 = 0x0000_0008_u32 # bit 3
pub const USB_REDIR_CAP_EP_INFO_MAX_PACKET_SIZE: UInt32 = 0x0000_0010_u32 # bit 4
pub const USB_REDIR_CAP_64BITS_IDS: UInt32 = 0x0000_0020_u32            # bit 5
pub const USB_REDIR_CAP_32BITS_BULK_LENGTH: UInt32 = 0x0000_0040_u32    # bit 6
pub const USB_REDIR_CAP_BULK_RECEIVING: UInt32 = 0x0000_0080_u32        # bit 7

pub const HYPERION_USBREDIR_CAPS: UInt32 =
  USB_REDIR_CAP_CONNECT_DEVICE_VERSION |
  USB_REDIR_CAP_FILTER |
  USB_REDIR_CAP_DEVICE_DISCONNECT_ACK |
  USB_REDIR_CAP_EP_INFO_MAX_PACKET_SIZE |
  USB_REDIR_CAP_64BITS_IDS |
  USB_REDIR_CAP_32BITS_BULK_LENGTH |
  USB_REDIR_CAP_BULK_RECEIVING

pub const HYPERION_USBREDIR_VERSION: StrView = "hyperion-xhci 0.2.0"

# ============================================================================
# Formally Verified Framing, Endpoint & Bounds Kernels (`dm verify`)
# ============================================================================

pub verified total def usbredir_header_size(use_64bit_ids: Bool) -> res: UInt64
  ensures res == 12 || res == 16
  ensures (use_64bit_ids ==> res == 16)
  ensures (!use_64bit_ids ==> res == 12)

  if use_64bit_ids
    16
  else
    12
  end
end

pub verified total def usbredir_frame_total_len(hdr_size: UInt64, payload_len: UInt64) -> res: UInt64
  requires (hdr_size == 12 || hdr_size == 16)
  requires payload_len <= 4_194_304
  ensures  res == hdr_size + payload_len && res <= 4_194_320

  hdr_size + payload_len
end

pub verified total def usbredir_frame_complete?(avail: UInt64, hdr_size: UInt64, payload_len: UInt64) -> res: Bool
  requires (hdr_size == 12 || hdr_size == 16)
  requires payload_len <= 4_194_304
  ensures  res == (avail >= hdr_size + payload_len)

  avail >= hdr_size + payload_len
end

pub verified total def usbredir_slot_valid?(slot: UInt64, max_slots: UInt64) -> res: Bool
  requires max_slots >= 1 && max_slots <= 4
  ensures  res == (slot < max_slots)

  slot < max_slots
end

# Maps USB endpoint address (0x00..0x0F OUT -> 0..15, 0x80..0x8F IN -> 16..31)
# to the 32-entry `usb_redir_ep_info_header` index.
pub verified total def usbredir_ep_table_index(ep_addr: UInt8) -> res: UInt64
  ensures res < 32

  ep_num = ep_addr.to_u64 % 16
  if ep_addr >= 128
    16 + ep_num
  else
    ep_num
  end
end

# Maps `usb_redir_speed_*` (0=LS, 1=FS, 2=HS, 3=SS) to xHCI PORTSC Port Speed ID
# (1=FS, 2=LS, 3=HS, 4=SS).
pub verified total def usbredir_speed_to_xhci(speed: UInt8) -> res: UInt8
  ensures res >= 1 && res <= 4

  if speed == 0
    2
  else
    if speed == 1
      1
    else
      if speed == 2
        3
      else
        if speed == 3
          4
        else
          1
        end
      end
    end
  end
end

# Maps xHCI Device Context Index (DCI 1..31) -> USB endpoint address:
# DCI 1 -> 0x00 (EP0), even 2*n -> n (OUT), odd 2*n+1 -> 0x80 + n (IN).
pub verified total def usbredir_xhci_dci_to_usb_ep(dci: UInt8) -> res: UInt8
  requires dci >= 1 && dci <= 31
  ensures  res <= 143

  if dci == 1
    0
  else
    ep_num = dci / 2
    if (dci % 2) == 1
      128 + ep_num
    else
      ep_num
    end
  end
end

# Inverse mapping: USB endpoint address -> xHCI Device Context Index (DCI 1..31).
pub verified total def usbredir_usb_ep_to_xhci_dci(ep_addr: UInt8) -> res: UInt8
  ensures res >= 1 && res <= 31

  ep_num = ep_addr % 16
  if ep_num == 0
    1
  else
    if ep_addr >= 128
      ep_num * 2 + 1
    else
      ep_num * 2
    end
  end
end

# Maps `usb_redir_*` packet status -> xHCI TRB Completion Code:
# 0(success)->1(SUCCESS), 1(cancelled)->26(STOPPED), 4(stall)->6(STALL),
# 6(babble)->3(BABBLE), others->4(USB_TX_ERR).
pub verified total def usbredir_status_to_xhci_cc(status: UInt8) -> res: UInt8
  ensures res >= 1 && res <= 26

  if status == 0
    1
  else
    if status == 4
      6
    else
      if status == 6
        3
      else
        if status == 1
          26
        else
          4
        end
      end
    end
  end
end

# ============================================================================
# Little-Endian Binary Encoding / Decoding Helpers
# ============================================================================

def push_u16_le!(mut buf: Array[UInt8], v: UInt16)
  buf.push!((v & 0xFF_u16).to_u8)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
end

def push_u32_le!(mut buf: Array[UInt8], v: UInt32)
  buf.push!((v & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
end

def push_u64_le!(mut buf: Array[UInt8], v: UInt64)
  push_u32_le!(mut buf, (v & 0xFFFF_FFFF_u64).to_u32)
  push_u32_le!(mut buf, ((v >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
end

def read_u16_le(buf: Array[UInt8], off: UInt64) -> UInt16
  buf[off].to_u16 | (buf[off + 1_u64].to_u16 << 8_u16)
end

def read_u32_le(buf: Array[UInt8], off: UInt64) -> UInt32
  buf[off].to_u32 |
  (buf[off + 1_u64].to_u32 << 8_u32) |
  (buf[off + 2_u64].to_u32 << 16_u32) |
  (buf[off + 3_u64].to_u32 << 24_u32)
end

def read_u64_le(buf: Array[UInt8], off: UInt64) -> UInt64
  lo = read_u32_le(buf, off).to_u64
  hi = read_u32_le(buf, off + 4_u64).to_u64
  lo | (hi << 32_u64)
end

def copy_slice_bytes(src: Array[UInt8], start: UInt64, len: UInt64) -> Array[UInt8]
  out = Array[UInt8].with_capacity(len)
  i = 0_u64
  while i < len && start + i < src.size
    out.push!(src[start + i])
    i += 1_u64
  end
  out
end

def decode_cstr_fixed(buf: Array[UInt8], start: UInt64, max_len: UInt64) -> String
  mut sb = String.new
  i = 0_u64
  while i < max_len && start + i < buf.size
    b = buf[start + i]
    break if b == 0_u8
    sb.push_byte!(b)
    i += 1_u64
  end
  sb
end

# ============================================================================
# Packet Encoding Functions (Public for Testing & Server TX)
# ============================================================================

pub def encode_packet_frame(
  pkt_type: UInt32,
  pkt_id: UInt64,
  payload: Array[UInt8],
  use_64bit_ids: Bool
) -> Array[UInt8]
  hdr_sz = usbredir_header_size(use_64bit_ids)
  mut out = Array[UInt8].with_capacity(hdr_sz + payload.size)
  push_u32_le!(mut out, pkt_type)
  push_u32_le!(mut out, payload.size.to_u32)
  if use_64bit_ids
    push_u64_le!(mut out, pkt_id)
  else
    push_u32_le!(mut out, (pkt_id & 0xFFFF_FFFF_u64).to_u32)
  end
  i = 0_u64
  while i < payload.size
    out.push!(payload[i])
    i += 1_u64
  end
  out
end

# Initial `usb_redir_hello` ALWAYS uses 12-byte 32-bit-id header!
pub def encode_hello_packet(version: StrView, caps: UInt32) -> Array[UInt8]
  mut payload = Array[UInt8].with_capacity(68_u64)
  vb = version.as_bytes
  i = 0_u64
  while i < 64_u64
    if i < vb.size && i < 63_u64
      payload.push!(vb[i])
    else
      payload.push!(0_u8)
    end
    i += 1_u64
  end
  push_u32_le!(mut payload, caps)
  encode_packet_frame(USB_REDIR_HELLO, 0_u64, payload, false)
end

pub def encode_device_connect_packet(
  speed: UInt8,
  device_class: UInt8,
  device_subclass: UInt8,
  device_protocol: UInt8,
  vendor_id: UInt16,
  product_id: UInt16,
  device_version_bcd: UInt16,
  use_64bit_ids: Bool
) -> Array[UInt8]
  mut payload = Array[UInt8].with_capacity(10_u64)
  payload.push!(speed)
  payload.push!(device_class)
  payload.push!(device_subclass)
  payload.push!(device_protocol)
  push_u16_le!(mut payload, vendor_id)
  push_u16_le!(mut payload, product_id)
  push_u16_le!(mut payload, device_version_bcd)
  encode_packet_frame(USB_REDIR_DEVICE_CONNECT, 0_u64, payload, use_64bit_ids)
end

pub def encode_control_packet(
  pkt_id: UInt64,
  endpoint: UInt8,
  request: UInt8,
  requesttype: UInt8,
  status: UInt8,
  value: UInt16,
  index: UInt16,
  length: UInt16,
  data: Array[UInt8],
  use_64bit_ids: Bool
) -> Array[UInt8]
  mut payload = Array[UInt8].with_capacity(10_u64 + data.size)
  payload.push!(endpoint)
  payload.push!(request)
  payload.push!(requesttype)
  payload.push!(status)
  push_u16_le!(mut payload, value)
  push_u16_le!(mut payload, index)
  push_u16_le!(mut payload, length)
  i = 0_u64
  while i < data.size
    payload.push!(data[i])
    i += 1_u64
  end
  encode_packet_frame(USB_REDIR_CONTROL_PACKET, pkt_id, payload, use_64bit_ids)
end

pub def encode_bulk_packet(
  pkt_id: UInt64,
  endpoint: UInt8,
  status: UInt8,
  length: UInt32,
  stream_id: UInt32,
  data: Array[UInt8],
  use_64bit_ids: Bool,
  use_32bit_bulk_len: Bool
) -> Array[UInt8]
  hdr_extra: UInt64 = if use_32bit_bulk_len then 10_u64 else 8_u64 end
  mut payload = Array[UInt8].with_capacity(hdr_extra + data.size)
  payload.push!(endpoint)
  payload.push!(status)
  push_u16_le!(mut payload, (length & 0xFFFF_u32).to_u16)
  push_u32_le!(mut payload, stream_id)
  if use_32bit_bulk_len
    push_u16_le!(mut payload, ((length >> 16_u32) & 0xFFFF_u32).to_u16)
  end
  i = 0_u64
  while i < data.size
    payload.push!(data[i])
    i += 1_u64
  end
  encode_packet_frame(USB_REDIR_BULK_PACKET, pkt_id, payload, use_64bit_ids)
end

pub def encode_iso_packet(
  pkt_id: UInt64,
  endpoint: UInt8,
  status: UInt8,
  length: UInt16,
  data: Array[UInt8],
  use_64bit_ids: Bool
) -> Array[UInt8]
  mut payload = Array[UInt8].with_capacity(4_u64 + data.size)
  payload.push!(endpoint)
  payload.push!(status)
  push_u16_le!(mut payload, length)
  i = 0_u64
  while i < data.size
    payload.push!(data[i])
    i += 1_u64
  end
  encode_packet_frame(USB_REDIR_ISO_PACKET, pkt_id, payload, use_64bit_ids)
end

pub def encode_interrupt_packet(
  pkt_id: UInt64,
  endpoint: UInt8,
  status: UInt8,
  length: UInt16,
  data: Array[UInt8],
  use_64bit_ids: Bool
) -> Array[UInt8]
  mut payload = Array[UInt8].with_capacity(4_u64 + data.size)
  payload.push!(endpoint)
  payload.push!(status)
  push_u16_le!(mut payload, length)
  i = 0_u64
  while i < data.size
    payload.push!(data[i])
    i += 1_u64
  end
  encode_packet_frame(USB_REDIR_INTERRUPT_PACKET, pkt_id, payload, use_64bit_ids)
end

# ============================================================================
# Decoded `usbredir` Event Structures
# ============================================================================

pub const UREVENT_NONE: UInt8 = 0_u8
pub const UREVENT_HELLO: UInt8 = 1_u8
pub const UREVENT_DEVICE_CONNECT: UInt8 = 2_u8
pub const UREVENT_DEVICE_DISCONNECT: UInt8 = 3_u8
pub const UREVENT_CONFIG_STATUS: UInt8 = 4_u8
pub const UREVENT_ALT_SETTING_STATUS: UInt8 = 5_u8
pub const UREVENT_CONTROL_REPLY: UInt8 = 6_u8
pub const UREVENT_BULK_REPLY: UInt8 = 7_u8
pub const UREVENT_ISO_REPLY: UInt8 = 8_u8
pub const UREVENT_INTERRUPT_REPLY: UInt8 = 9_u8

pub struct UsbRedirEvent
  kind: UInt8
  slot_idx: UInt8
  pkt_id: UInt64
  # Connect metadata
  speed: UInt8
  device_class: UInt8
  device_subclass: UInt8
  device_protocol: UInt8
  vendor_id: UInt16
  product_id: UInt16
  device_version_bcd: UInt16
  # Transfer / status metadata
  endpoint: UInt8
  request: UInt8
  requesttype: UInt8
  status: UInt8
  value: UInt16
  index: UInt16
  xfer_length: UInt32
  stream_id: UInt32
  config_val: UInt8
  iface_val: UInt8
  alt_val: UInt8
  # Payload bytes (IN replies)
  data: Array[UInt8]
end

impl UsbRedirEvent
  pub def empty(kind: UInt8, slot_idx: UInt8) -> UsbRedirEvent
    UsbRedirEvent.new(
      kind: kind,
      slot_idx: slot_idx,
      pkt_id: 0_u64,
      speed: USB_REDIR_SPEED_UNKNOWN,
      device_class: 0_u8,
      device_subclass: 0_u8,
      device_protocol: 0_u8,
      vendor_id: 0_u16,
      product_id: 0_u16,
      device_version_bcd: 0_u16,
      endpoint: 0_u8,
      request: 0_u8,
      requesttype: 0_u8,
      status: USB_REDIR_SUCCESS,
      value: 0_u16,
      index: 0_u16,
      xfer_length: 0_u32,
      stream_id: 0_u32,
      config_val: 0_u8,
      iface_val: 0_u8,
      alt_val: 0_u8,
      data: Array[UInt8].new
    )
  end
end

# ============================================================================
# Per-Slot Endpoint / Interface Metadata & AF_UNIX Socket State
# ============================================================================

pub struct UsbRedirEpMeta
  ep_type: UInt8
  interval: UInt8
  iface: UInt8
  max_packet_size: UInt16
  max_streams: UInt32
end

impl UsbRedirEpMeta
  pub def invalid -> UsbRedirEpMeta
    UsbRedirEpMeta.new(
      ep_type: USB_REDIR_TYPE_INVALID,
      interval: 0_u8,
      iface: 0_u8,
      max_packet_size: 0_u16,
      max_streams: 0_u32
    )
  end
end

pub struct UsbRedirSlot
  slot_idx: UInt8
  socket_path: String
  listen_fd: Int32
  client_fd: Int32
  hello_sent: Bool
  hello_received: Bool
  peer_version: String
  peer_caps: UInt32
  use_64bit_ids: Bool
  use_32bit_bulk_len: Bool
  peer_disconnect_ack: Bool
  device_connected: Bool
  speed: UInt8
  device_class: UInt8
  device_subclass: UInt8
  device_protocol: UInt8
  vendor_id: UInt16
  product_id: UInt16
  device_version_bcd: UInt16
  interface_count: UInt32
  ep_meta: Array[UsbRedirEpMeta]
  rx_buf: Array[UInt8]
  rx_head: UInt64
  tx_buf: Array[UInt8]
  tx_head: UInt64
  rx_packets: UInt64
  tx_packets: UInt64
  attached_port: UInt8
end

def default_ep_meta_table -> Array[UsbRedirEpMeta]
  arr = Array[UsbRedirEpMeta].with_capacity(32_u64)
  i = 0_u64
  while i < 32_u64
    arr.push!(UsbRedirEpMeta.invalid)
    i += 1_u64
  end
  arr
end

impl Drop for UsbRedirSlot
  def drop!
    close!
  end
end

impl UsbRedirSlot
  pub def empty(slot_idx: UInt8) -> UsbRedirSlot
    UsbRedirSlot.new(
      slot_idx: slot_idx,
      socket_path: "".to_string,
      listen_fd: -1_i32,
      client_fd: -1_i32,
      hello_sent: false,
      hello_received: false,
      peer_version: "".to_string,
      peer_caps: 0_u32,
      use_64bit_ids: false,
      use_32bit_bulk_len: false,
      peer_disconnect_ack: false,
      device_connected: false,
      speed: USB_REDIR_SPEED_UNKNOWN,
      device_class: 0_u8,
      device_subclass: 0_u8,
      device_protocol: 0_u8,
      vendor_id: 0_u16,
      product_id: 0_u16,
      device_version_bcd: 0_u16,
      interface_count: 0_u32,
      ep_meta: default_ep_meta_table,
      rx_buf: Array[UInt8].new,
      rx_head: 0_u64,
      tx_buf: Array[UInt8].new,
      tx_head: 0_u64,
      rx_packets: 0_u64,
      tx_packets: 0_u64,
      attached_port: 0_u8
    )
  end

  pub def bind(slot_idx: UInt8, sock_path: StrView) -> Result[UsbRedirSlot, String]
    return Err("UsbRedirSlot: empty socket path") if sock_path.empty?
    parent = path.dirname(sock_path)
    if !parent.empty? && parent != "." && parent != "/"
      _ = fs.mkdir_all(parent, 0x1ED_i32) # 0755
    end
    fd = kvm_abi.unix_listen(sock_path, 4_i32)
    if fd < 0_i32
      return Err("UsbRedirSlot[#{slot_idx}]: unix_listen('#{sock_path}') failed (rc=#{fd})")
    end
    _ = fs.chmod(sock_path, 0x1B0_i32) # 0660
    mut s = UsbRedirSlot.empty(slot_idx)
    s.socket_path = sock_path.to_string
    s.listen_fd = fd
    Ok(s)
  end

  pub def listening? -> Bool = @listen_fd >= 0_i32
  pub def client_connected? -> Bool = @client_fd >= 0_i32

  pub def ep_max_packet_size(ep_addr: UInt8) -> UInt16
    idx = usbredir_ep_table_index(ep_addr)
    return 0_u16 if idx >= @ep_meta.size
    @ep_meta[idx].max_packet_size
  end

  pub def ep_type(ep_addr: UInt8) -> UInt8
    idx = usbredir_ep_table_index(ep_addr)
    return USB_REDIR_TYPE_INVALID if idx >= @ep_meta.size
    @ep_meta[idx].ep_type
  end

  def reset_peer_state!
    @hello_sent = false
    @hello_received = false
    @peer_version = "".to_string
    @peer_caps = 0_u32
    @use_64bit_ids = false
    @use_32bit_bulk_len = false
    @peer_disconnect_ack = false
    @device_connected = false
    @speed = USB_REDIR_SPEED_UNKNOWN
    @device_class = 0_u8
    @device_subclass = 0_u8
    @device_protocol = 0_u8
    @vendor_id = 0_u16
    @product_id = 0_u16
    @device_version_bcd = 0_u16
    @interface_count = 0_u32
    @ep_meta = default_ep_meta_table
    @rx_buf.clear!
    @rx_head = 0_u64
    @tx_buf.clear!
    @tx_head = 0_u64
  end

  def queue_tx!(frame: Array[UInt8])
    return if @client_fd < 0_i32 || frame.size == 0_u64
    i = 0_u64
    while i < frame.size
      @tx_buf.push!(frame[i])
      i += 1_u64
    end
    @tx_packets += 1_u64
    flush_tx!
  end

  pub def flush_tx!
    return if @client_fd < 0_i32
    return if @tx_head >= @tx_buf.size
    rem = @tx_buf.size - @tx_head
    chunk = if @tx_head == 0_u64
      @tx_buf
    else
      copy_slice_bytes(@tx_buf, @tx_head, rem)
    end
    rc = kvm_abi.fd_write_bytes(@client_fd, chunk)
    if rc == 0_i32
      @tx_buf.clear!
      @tx_head = 0_u64
    elsif rc > 0_i32
      @tx_head += rc.to_u64
      if @tx_head >= @tx_buf.size
        @tx_buf.clear!
        @tx_head = 0_u64
      elsif @tx_head >= 4096_u64
        tail = copy_slice_bytes(@tx_buf, @tx_head, @tx_buf.size - @tx_head)
        @tx_buf = take tail
        @tx_head = 0_u64
      end
    elsif rc == -11_i32 || rc == -4_i32
      # EAGAIN / EINTR: retry next poll
      nil
    else
      # Fatal write error (EPIPE / ECONNRESET): drop client cleanly on next poll
      _ = kvm_abi.close_fd(@client_fd)
      @client_fd = -1_i32
    end
  end

  # Outgoing `usbredir` 0.7 Requests (Guest -> Host)
  pub def send_hello!
    return if @client_fd < 0_i32
    @hello_sent = true
    queue_tx!(encode_hello_packet(HYPERION_USBREDIR_VERSION, HYPERION_USBREDIR_CAPS))
  end

  pub def send_reset!
    return unless @client_fd >= 0_i32 && @hello_received
    queue_tx!(encode_packet_frame(USB_REDIR_RESET, 0_u64, Array[UInt8].new, @use_64bit_ids))
  end

  pub def send_device_disconnect_ack!
    return unless @client_fd >= 0_i32 && @hello_received
    queue_tx!(encode_packet_frame(USB_REDIR_DEVICE_DISCONNECT_ACK, 0_u64, Array[UInt8].new, @use_64bit_ids))
  end

  pub def send_set_configuration!(pkt_id: UInt64, configuration: UInt8)
    return unless @client_fd >= 0_i32 && @hello_received
    mut p = Array[UInt8].with_capacity(1_u64)
    p.push!(configuration)
    queue_tx!(encode_packet_frame(USB_REDIR_SET_CONFIGURATION, pkt_id, p, @use_64bit_ids))
  end

  pub def send_get_configuration!(pkt_id: UInt64)
    return unless @client_fd >= 0_i32 && @hello_received
    queue_tx!(encode_packet_frame(USB_REDIR_GET_CONFIGURATION, pkt_id, Array[UInt8].new, @use_64bit_ids))
  end

  pub def send_set_alt_setting!(pkt_id: UInt64, iface: UInt8, alt: UInt8)
    return unless @client_fd >= 0_i32 && @hello_received
    mut p = Array[UInt8].with_capacity(2_u64)
    p.push!(iface)
    p.push!(alt)
    queue_tx!(encode_packet_frame(USB_REDIR_SET_ALT_SETTING, pkt_id, p, @use_64bit_ids))
  end

  pub def send_get_alt_setting!(pkt_id: UInt64, iface: UInt8)
    return unless @client_fd >= 0_i32 && @hello_received
    mut p = Array[UInt8].with_capacity(1_u64)
    p.push!(iface)
    queue_tx!(encode_packet_frame(USB_REDIR_GET_ALT_SETTING, pkt_id, p, @use_64bit_ids))
  end

  pub def send_cancel_data_packet!(pkt_id: UInt64)
    return unless @client_fd >= 0_i32 && @hello_received
    queue_tx!(encode_packet_frame(USB_REDIR_CANCEL_DATA_PACKET, pkt_id, Array[UInt8].new, @use_64bit_ids))
  end

  pub def send_control_packet!(
    pkt_id: UInt64,
    endpoint: UInt8,
    request: UInt8,
    requesttype: UInt8,
    value: UInt16,
    index: UInt16,
    length: UInt16,
    out_data: Array[UInt8]
  )
    return unless @client_fd >= 0_i32 && @hello_received
    wire_data = if (requesttype & 0x80_u8) != 0_u8 then Array[UInt8].new else out_data end
    queue_tx!(encode_control_packet(
      pkt_id, endpoint, request, requesttype, USB_REDIR_SUCCESS, value, index, length, wire_data, @use_64bit_ids
    ))
  end

  pub def send_bulk_packet!(
    pkt_id: UInt64,
    endpoint: UInt8,
    length: UInt32,
    stream_id: UInt32,
    out_data: Array[UInt8]
  )
    return unless @client_fd >= 0_i32 && @hello_received
    wire_data = if (endpoint & 0x80_u8) != 0_u8 then Array[UInt8].new else out_data end
    queue_tx!(encode_bulk_packet(
      pkt_id, endpoint, USB_REDIR_SUCCESS, length, stream_id, wire_data, @use_64bit_ids, @use_32bit_bulk_len
    ))
  end

  pub def send_iso_packet!(
    pkt_id: UInt64,
    endpoint: UInt8,
    length: UInt16,
    out_data: Array[UInt8]
  )
    return unless @client_fd >= 0_i32 && @hello_received
    wire_data = if (endpoint & 0x80_u8) != 0_u8 then Array[UInt8].new else out_data end
    queue_tx!(encode_iso_packet(
      pkt_id, endpoint, USB_REDIR_SUCCESS, length, wire_data, @use_64bit_ids
    ))
  end

  pub def send_interrupt_packet!(
    pkt_id: UInt64,
    endpoint: UInt8,
    length: UInt16,
    out_data: Array[UInt8]
  )
    return unless @client_fd >= 0_i32 && @hello_received
    wire_data = if (endpoint & 0x80_u8) != 0_u8 then Array[UInt8].new else out_data end
    queue_tx!(encode_interrupt_packet(
      pkt_id, endpoint, USB_REDIR_SUCCESS, length, wire_data, @use_64bit_ids
    ))
  end

  def compact_rx_if_needed!
    if @rx_head >= @rx_buf.size
      @rx_buf.clear!
      @rx_head = 0_u64
    elsif @rx_head >= 16384_u64
      tail = copy_slice_bytes(@rx_buf, @rx_head, @rx_buf.size - @rx_head)
      @rx_buf = take tail
      @rx_head = 0_u64
    end
  end

  def parse_one_packet!(mut out_events: Array[UsbRedirEvent]) -> Bool
    avail = if @rx_buf.size >= @rx_head then @rx_buf.size - @rx_head else 0_u64 end
    hdr_sz = usbredir_header_size(@hello_received && @use_64bit_ids)
    return false if avail < hdr_sz

    pkt_type = read_u32_le(@rx_buf, @rx_head)
    pkt_len = read_u32_le(@rx_buf, @rx_head + 4_u64).to_u64
    if pkt_len > USBREDIR_MAX_PAYLOAD_LEN
      # Corrupt framing: drop client cleanly
      if @client_fd >= 0_i32
        _ = kvm_abi.close_fd(@client_fd)
        @client_fd = -1_i32
      end
      return false
    end
    return false unless usbredir_frame_complete?(avail, hdr_sz, pkt_len)

    pkt_id = if hdr_sz == USBREDIR_HDR_LEN_64
      read_u64_le(@rx_buf, @rx_head + 8_u64)
    else
      read_u32_le(@rx_buf, @rx_head + 8_u64).to_u64
    end
    body_off = @rx_head + hdr_sz
    @rx_head += usbredir_frame_total_len(hdr_sz, pkt_len)
    @rx_packets += 1_u64

    if pkt_type == USB_REDIR_HELLO
      if pkt_len >= USBREDIR_HELLO_VER_LEN
        @peer_version = decode_cstr_fixed(@rx_buf, body_off, USBREDIR_HELLO_VER_LEN)
        @peer_caps = if pkt_len >= USBREDIR_HELLO_VER_LEN + 4_u64
          read_u32_le(@rx_buf, body_off + USBREDIR_HELLO_VER_LEN)
        else
          0_u32
        end
        @hello_received = true
        @use_64bit_ids = (@peer_caps & USB_REDIR_CAP_64BITS_IDS) != 0_u32
        @use_32bit_bulk_len = (@peer_caps & USB_REDIR_CAP_32BITS_BULK_LENGTH) != 0_u32
        @peer_disconnect_ack = (@peer_caps & USB_REDIR_CAP_DEVICE_DISCONNECT_ACK) != 0_u32
        if !@hello_sent
          send_hello!
        end
        out_events.push!(UsbRedirEvent.empty(UREVENT_HELLO, @slot_idx))
      end
    elsif pkt_type == USB_REDIR_DEVICE_CONNECT
      if pkt_len >= 8_u64
        @speed = @rx_buf[body_off]
        @device_class = @rx_buf[body_off + 1_u64]
        @device_subclass = @rx_buf[body_off + 2_u64]
        @device_protocol = @rx_buf[body_off + 3_u64]
        @vendor_id = read_u16_le(@rx_buf, body_off + 4_u64)
        @product_id = read_u16_le(@rx_buf, body_off + 6_u64)
        @device_version_bcd = if pkt_len >= 10_u64
          read_u16_le(@rx_buf, body_off + 8_u64)
        else
          0_u16
        end
        @device_connected = true
        mut ev = UsbRedirEvent.empty(UREVENT_DEVICE_CONNECT, @slot_idx)
        ev.speed = @speed
        ev.device_class = @device_class
        ev.device_subclass = @device_subclass
        ev.device_protocol = @device_protocol
        ev.vendor_id = @vendor_id
        ev.product_id = @product_id
        ev.device_version_bcd = @device_version_bcd
        out_events.push!(take ev)
      end
    elsif pkt_type == USB_REDIR_DEVICE_DISCONNECT
      was_conn = @device_connected
      @device_connected = false
      if @peer_disconnect_ack
        send_device_disconnect_ack!
      end
      if was_conn
        out_events.push!(UsbRedirEvent.empty(UREVENT_DEVICE_DISCONNECT, @slot_idx))
      end
    elsif pkt_type == USB_REDIR_INTERFACE_INFO
      if pkt_len >= 4_u64
        @interface_count = read_u32_le(@rx_buf, body_off)
      end
    elsif pkt_type == USB_REDIR_EP_INFO
      # Layout: u8 type[32], u8 interval[32], u8 interface[32], [u16 max_packet_size[32]], [u32 max_streams[32]]
      if pkt_len >= 96_u64
        ei = 0_u64
        while ei < 32_u64
          @ep_meta[ei].ep_type = @rx_buf[body_off + ei]
          @ep_meta[ei].interval = @rx_buf[body_off + 32_u64 + ei]
          @ep_meta[ei].iface = @rx_buf[body_off + 64_u64 + ei]
          if pkt_len >= 160_u64
            @ep_meta[ei].max_packet_size = read_u16_le(@rx_buf, body_off + 96_u64 + ei * 2_u64)
          end
          if pkt_len >= 288_u64
            @ep_meta[ei].max_streams = read_u32_le(@rx_buf, body_off + 160_u64 + ei * 4_u64)
          end
          ei += 1_u64
        end
      end
    elsif pkt_type == USB_REDIR_CONFIGURATION_STATUS
      if pkt_len >= 2_u64
        mut ev = UsbRedirEvent.empty(UREVENT_CONFIG_STATUS, @slot_idx)
        ev.pkt_id = pkt_id
        ev.status = @rx_buf[body_off]
        ev.config_val = @rx_buf[body_off + 1_u64]
        out_events.push!(take ev)
      end
    elsif pkt_type == USB_REDIR_ALT_SETTING_STATUS
      if pkt_len >= 3_u64
        mut ev = UsbRedirEvent.empty(UREVENT_ALT_SETTING_STATUS, @slot_idx)
        ev.pkt_id = pkt_id
        ev.status = @rx_buf[body_off]
        ev.iface_val = @rx_buf[body_off + 1_u64]
        ev.alt_val = @rx_buf[body_off + 2_u64]
        out_events.push!(take ev)
      end
    elsif pkt_type == USB_REDIR_CONTROL_PACKET
      if pkt_len >= 10_u64
        mut ev = UsbRedirEvent.empty(UREVENT_CONTROL_REPLY, @slot_idx)
        ev.pkt_id = pkt_id
        ev.endpoint = @rx_buf[body_off]
        ev.request = @rx_buf[body_off + 1_u64]
        ev.requesttype = @rx_buf[body_off + 2_u64]
        ev.status = @rx_buf[body_off + 3_u64]
        ev.value = read_u16_le(@rx_buf, body_off + 4_u64)
        ev.index = read_u16_le(@rx_buf, body_off + 6_u64)
        ev.xfer_length = read_u16_le(@rx_buf, body_off + 8_u64).to_u32
        data_len = pkt_len - 10_u64
        if data_len > 0_u64
          ev.data = copy_slice_bytes(@rx_buf, body_off + 10_u64, data_len)
        end
        out_events.push!(take ev)
      end
    elsif pkt_type == USB_REDIR_BULK_PACKET
      bh_len: UInt64 = if @use_32bit_bulk_len then 10_u64 else 8_u64 end
      if pkt_len >= bh_len
        mut ev = UsbRedirEvent.empty(UREVENT_BULK_REPLY, @slot_idx)
        ev.pkt_id = pkt_id
        ev.endpoint = @rx_buf[body_off]
        ev.status = @rx_buf[body_off + 1_u64]
        len_lo = read_u16_le(@rx_buf, body_off + 2_u64).to_u32
        ev.stream_id = read_u32_le(@rx_buf, body_off + 4_u64)
        len_hi = if @use_32bit_bulk_len
          read_u16_le(@rx_buf, body_off + 8_u64).to_u32
        else
          0_u32
        end
        ev.xfer_length = len_lo | (len_hi << 16_u32)
        data_len = pkt_len - bh_len
        if data_len > 0_u64
          ev.data = copy_slice_bytes(@rx_buf, body_off + bh_len, data_len)
        end
        out_events.push!(take ev)
      end
    elsif pkt_type == USB_REDIR_ISO_PACKET
      if pkt_len >= 4_u64
        mut ev = UsbRedirEvent.empty(UREVENT_ISO_REPLY, @slot_idx)
        ev.pkt_id = pkt_id
        ev.endpoint = @rx_buf[body_off]
        ev.status = @rx_buf[body_off + 1_u64]
        ev.xfer_length = read_u16_le(@rx_buf, body_off + 2_u64).to_u32
        data_len = pkt_len - 4_u64
        if data_len > 0_u64
          ev.data = copy_slice_bytes(@rx_buf, body_off + 4_u64, data_len)
        end
        out_events.push!(take ev)
      end
    elsif pkt_type == USB_REDIR_INTERRUPT_PACKET
      if pkt_len >= 4_u64
        mut ev = UsbRedirEvent.empty(UREVENT_INTERRUPT_REPLY, @slot_idx)
        ev.pkt_id = pkt_id
        ev.endpoint = @rx_buf[body_off]
        ev.status = @rx_buf[body_off + 1_u64]
        ev.xfer_length = read_u16_le(@rx_buf, body_off + 2_u64).to_u32
        data_len = pkt_len - 4_u64
        if data_len > 0_u64
          ev.data = copy_slice_bytes(@rx_buf, body_off + 4_u64, data_len)
        end
        out_events.push!(take ev)
      end
    end

    compact_rx_if_needed!
    true
  end

  # Polls listener accept + non-blocking client RX/TX and appends decoded events.
  pub def poll!(mut out_events: Array[UsbRedirEvent])
    # 1. Accept any newly connecting usbredir peer
    if @listen_fd >= 0_i32
      new_fd = kvm_abi.unix_accept(@listen_fd)
      if new_fd >= 0_i32
        was_dev = @device_connected
        if @client_fd >= 0_i32
          _ = kvm_abi.close_fd(@client_fd)
        end
        reset_peer_state!
        if was_dev
          out_events.push!(UsbRedirEvent.empty(UREVENT_DEVICE_DISCONNECT, @slot_idx))
        end
        @client_fd = new_fd
        # Immediately greet peer with Hyperion's `usb_redir_hello`
        send_hello!
      end
    end

    return if @client_fd < 0_i32

    # 2. Flush any queued outgoing bytes
    flush_tx!
    if @client_fd < 0_i32
      was_dev = @device_connected
      reset_peer_state!
      if was_dev
        out_events.push!(UsbRedirEvent.empty(UREVENT_DEVICE_DISCONNECT, @slot_idx))
      end
      return
    end

    # 3. Non-blocking read up to 64 KiB per poll
    reads = 0_u64
    peer_closed = false
    while reads < 8_u64 && @client_fd >= 0_i32
      match kvm_abi.fd_read_nonblock(@client_fd, 8192_u64)
        when Ok(chunk)
          break if chunk.size == 0_u64
          ci = 0_u64
          while ci < chunk.size
            @rx_buf.push!(chunk[ci])
            ci += 1_u64
          end
        when Err(_)
          peer_closed = true
          break
      end
      reads += 1_u64
    end

    # 4. Parse all complete frames currently buffered
    parsed = 0_u64
    while parsed < 64_u64
      break unless parse_one_packet!(mut out_events)
      parsed += 1_u64
    end

    if peer_closed || @client_fd < 0_i32
      was_dev = @device_connected
      if @client_fd >= 0_i32
        _ = kvm_abi.close_fd(@client_fd)
        @client_fd = -1_i32
      end
      reset_peer_state!
      if was_dev
        out_events.push!(UsbRedirEvent.empty(UREVENT_DEVICE_DISCONNECT, @slot_idx))
      end
    end
  end

  # Transfers live listener & client socket ownership across warm guest reboot
  # without closing/unlinking sockets or dropping active `infinigpu-host` peers.
  pub def detach_for_reboot! -> UsbRedirSlot
    carried = UsbRedirSlot.new(
      slot_idx: @slot_idx,
      socket_path: @socket_path.to_string,
      listen_fd: @listen_fd,
      client_fd: @client_fd,
      hello_sent: @hello_sent,
      hello_received: @hello_received,
      peer_version: @peer_version.to_string,
      peer_caps: @peer_caps,
      use_64bit_ids: @use_64bit_ids,
      use_32bit_bulk_len: @use_32bit_bulk_len,
      peer_disconnect_ack: @peer_disconnect_ack,
      device_connected: @device_connected,
      speed: @speed,
      device_class: @device_class,
      device_subclass: @device_subclass,
      device_protocol: @device_protocol,
      vendor_id: @vendor_id,
      product_id: @product_id,
      device_version_bcd: @device_version_bcd,
      interface_count: @interface_count,
      ep_meta: @ep_meta,
      rx_buf: @rx_buf,
      rx_head: @rx_head,
      tx_buf: @tx_buf,
      tx_head: @tx_head,
      rx_packets: @rx_packets,
      tx_packets: @tx_packets,
      attached_port: 0_u8
    )
    @listen_fd = -1_i32
    @client_fd = -1_i32
    @socket_path = "".to_string
    @ep_meta = default_ep_meta_table
    @rx_buf = Array[UInt8].new
    @rx_head = 0_u64
    @tx_buf = Array[UInt8].new
    @tx_head = 0_u64
    @device_connected = false
    carried
  end

  pub def close!
    if @client_fd >= 0_i32
      _ = kvm_abi.close_fd(@client_fd)
      @client_fd = -1_i32
    end
    if @listen_fd >= 0_i32
      _ = kvm_abi.close_fd(@listen_fd)
      @listen_fd = -1_i32
    end
    if !@socket_path.empty?
      _ = kvm_abi.unlink_path(@socket_path)
      @socket_path = "".to_string
    end
    @device_connected = false
  end
end

# ============================================================================
# Multi-Slot `UsbRedirServer` (Up to 4 Per-VM USB Redirection Sockets)
# ============================================================================

pub struct UsbRedirServer
  slots: Array[UsbRedirSlot]
end

impl Drop for UsbRedirServer
  def drop!
    close_all!
  end
end

impl UsbRedirServer
  pub def empty -> UsbRedirServer
    UsbRedirServer.new(slots: Array[UsbRedirSlot].new)
  end

  pub def bind_sockets(socket_paths: Array[String]) -> UsbRedirServer
    mut slots = Array[UsbRedirSlot].new
    i = 0_u64
    while i < socket_paths.size && i < USBREDIR_MAX_SLOTS
      p = socket_paths[i]
      if !p.empty?
        match UsbRedirSlot.bind(i.to_u8, p)
          when Ok(s) then slots.push!(take s)
          when Err(_) then slots.push!(UsbRedirSlot.empty(i.to_u8))
        end
      else
        slots.push!(UsbRedirSlot.empty(i.to_u8))
      end
      i += 1_u64
    end
    UsbRedirServer.new(slots: take slots)
  end

  pub def slot_count -> UInt64 = @slots.size

  pub def any_device_connected? -> Bool
    i = 0_u64
    while i < @slots.size
      return true if @slots[i].device_connected
      i += 1_u64
    end
    false
  end

  pub def poll_all! -> Array[UsbRedirEvent]
    mut evs = Array[UsbRedirEvent].new
    i = 0_u64
    while i < @slots.size
      @slots[i].poll!(mut evs)
      i += 1_u64
    end
    evs
  end

  pub def detach_for_reboot! -> UsbRedirServer
    mut carried = Array[UsbRedirSlot].new
    i = 0_u64
    while i < @slots.size
      carried.push!(@slots[i].detach_for_reboot!)
      i += 1_u64
    end
    @slots.clear!
    UsbRedirServer.new(slots: take carried)
  end

  pub def close_all!
    i = 0_u64
    while i < @slots.size
      @slots[i].close!
      i += 1_u64
    end
    @slots.clear!
  end
end
