# Hyperion — TRAP-02: Optional Embedded User-Mode SLiRP Stack
#
# Zero-setup, zero-privilege user-mode TCP/IP/ARP/ICMP/DHCP/DNS/NAT stack:
#   - Default virtual network: 10.0.2.0/24
#     * Guest IP   : 10.0.2.15
#     * Gateway IP : 10.0.2.2  (MAC 52:55:0A:00:02:02)
#     * DNS IP     : 10.0.2.3
#   - Formally verified RFC 1071 checksum fold & IPv4 IHL/bounds kernels (`dm verify`)
#   - ARP responder & guest MAC learning
#   - ICMP Echo responder with verified IPv4 + ICMP checksums
#   - Embedded DHCP server (DISCOVER -> OFFER, REQUEST -> ACK for 10.0.2.15/24)
#   - Embedded DNS stub/forwarder (RFC 1035 QNAME parser, A-record & NXDOMAIN replies)
#   - NAT session table (ephemeral port allocation, TCP/UDP state tracking & expiry GC)

module HyperionSlirp

import net_advanced

# ============================================================================
# SLiRP Network Constants
# ============================================================================

pub const SLIRP_NET_IP: UInt32 = 0x0A00_0200_u32       # 10.0.2.0
pub const SLIRP_NET_MASK: UInt32 = 0xFFFF_FF00_u32     # 255.255.255.0
pub const SLIRP_GATEWAY_IP: UInt32 = 0x0A00_0202_u32   # 10.0.2.2
pub const SLIRP_DNS_IP: UInt32 = 0x0A00_0203_u32       # 10.0.2.3
pub const SLIRP_GUEST_IP: UInt32 = 0x0A00_020F_u32     # 10.0.2.15

pub const ETH_TYPE_IPV4: UInt16 = 0x0800_u16
pub const ETH_TYPE_ARP: UInt16 = 0x0806_u16

pub const IP_PROTO_ICMP: UInt8 = 1_u8
pub const IP_PROTO_TCP: UInt8 = 6_u8
pub const IP_PROTO_UDP: UInt8 = 17_u8

pub const ARP_OP_REQUEST: UInt16 = 1_u16
pub const ARP_OP_REPLY: UInt16 = 2_u16

pub const ICMP_ECHO_REPLY: UInt8 = 0_u8
pub const ICMP_ECHO_REQUEST: UInt8 = 8_u8

pub const DHCP_SERVER_PORT: UInt16 = 67_u16
pub const DHCP_CLIENT_PORT: UInt16 = 68_u16
pub const DNS_PORT: UInt16 = 53_u16

pub const DHCP_MSG_DISCOVER: UInt8 = 1_u8
pub const DHCP_MSG_OFFER: UInt8 = 2_u8
pub const DHCP_MSG_REQUEST: UInt8 = 3_u8
pub const DHCP_MSG_ACK: UInt8 = 5_u8

pub const NAT_PORT_MIN: UInt16 = 40000_u16
pub const NAT_PORT_MAX: UInt16 = 60000_u16

# ============================================================================
# 1. Formally Verified SLiRP Header, Subnet & RFC 1071 Checksum Kernels
# ============================================================================

# Folds a 32-bit one's-complement accumulator into a 16-bit RFC 1071 checksum (0..=65535).
pub verified total def checksum_fold_u32(sum: UInt32) -> res: UInt32
  ensures res <= 65535

  s1 = (sum & 0xFFFF_u32) + (sum >> 16_u32)
  s2 = (s1 & 0xFFFF_u32) + (s1 >> 16_u32)
  low16 = s2 & 0xFFFF_u32
  0xFFFF_u32 - low16
end

# Computes IPv4 header length in bytes from the version/IHL byte (`5..=15 -> 20..=60`).
pub verified total def ipv4_ihl_bytes(ver_ihl: UInt8) -> res: UInt64
  requires (ver_ihl & 0x0F) >= 5
  ensures  res >= 20 && res <= 60 && res == (ver_ihl & 0x0F).to_u64 * 4

  (ver_ihl & 0x0F_u8).to_u64 * 4_u64
end

# Overflow-safe frame slice check `[off, off + len) ⊆ [0, frame_len)`.
pub verified total def slirp_slice_valid?(off: UInt64, len: UInt64, frame_len: UInt64) -> res: Bool
  ensures res == (off <= frame_len && len <= frame_len - off)

  off <= frame_len && len <= frame_len - off
end

# Checks whether `ip` belongs to `net` under `mask`.
pub verified total def slirp_ip_in_subnet?(ip: UInt32, net: UInt32, mask: UInt32) -> res: Bool
  ensures res == ((ip & mask) == (net & mask))

  (ip & mask) == (net & mask)
end

# Validates NAT ephemeral port range `[40000, 60000]`.
pub verified total def nat_port_valid?(port: UInt16) -> res: Bool
  ensures res == (port >= 40000 && port <= 60000)

  port >= 40000_u16 && port <= 60000_u16
end

# ============================================================================
# 2. Big-Endian Byte Helpers & RFC 1071 Checksum Computation
# ============================================================================

def be_u16(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if !slirp_slice_valid?(off, 2_u64, buf.size)
  (buf[off].to_u16 << 8_u16) | buf[off + 1_u64].to_u16
end

def be_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if !slirp_slice_valid?(off, 4_u64, buf.size)
  (buf[off].to_u32 << 24_u32) |
    (buf[off + 1_u64].to_u32 << 16_u32) |
    (buf[off + 2_u64].to_u32 << 8_u32) |
    buf[off + 3_u64].to_u32
end

def push_be_u16!(mut buf: Array[UInt8], v: UInt16)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
  buf.push!((v & 0xFF_u16).to_u8)
end

def push_be_u32!(mut buf: Array[UInt8], v: UInt32)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!((v & 0xFF_u32).to_u8)
end

def write_be_u16!(mut buf: Array[UInt8], off: UInt64, v: UInt16)
  return if !slirp_slice_valid?(off, 2_u64, buf.size)
  buf[off] = ((v >> 8_u16) & 0xFF_u16).to_u8
  buf[off + 1_u64] = (v & 0xFF_u16).to_u8
end

def push_bytes!(mut dst: Array[UInt8], src: Array[UInt8])
  i = 0_u64
  while i < src.size
    dst.push!(src[i])
    i += 1_u64
  end
end

pub def gateway_mac -> Array[UInt8]
  [0x52_u8, 0x55_u8, 0x0A_u8, 0x00_u8, 0x02_u8, 0x02_u8]
end

pub def broadcast_mac -> Array[UInt8]
  [0xFF_u8, 0xFF_u8, 0xFF_u8, 0xFF_u8, 0xFF_u8, 0xFF_u8]
end

# Computes RFC 1071 Internet Checksum over `data[off .. off + len)`.
pub def internet_checksum(data: Array[UInt8], off: UInt64, len: UInt64) -> UInt16
  return 0_u16 if !slirp_slice_valid?(off, len, data.size)
  mut sum = 0_u32
  mut i = 0_u64
  while i + 1_u64 < len
    w = (data[off + i].to_u32 << 8_u32) | data[off + i + 1_u64].to_u32
    sum += w
    i += 2_u64
  end
  if i < len
    sum += data[off + i].to_u32 << 8_u32
  end
  checksum_fold_u32(sum).to_u16
end

# Verifies an IPv4 header checksum (RFC 1071 checksum over header including checksum field == 0).
pub def verify_ipv4_checksum?(frame: Array[UInt8], ip_off: UInt64, ihl: UInt64) -> Bool
  return false if ihl < 20_u64 || !slirp_slice_valid?(ip_off, ihl, frame.size)
  internet_checksum(frame, ip_off, ihl) == 0_u16
end

# Computes UDP/TCP checksum including IPv4 pseudo-header.
pub def ipv4_l4_checksum(src_ip: UInt32, dst_ip: UInt32, proto: UInt8, seg: Array[UInt8], seg_off: UInt64, seg_len: UInt64) -> UInt16
  return 0_u16 if !slirp_slice_valid?(seg_off, seg_len, seg.size)
  mut sum = 0_u32
  sum += (src_ip >> 16_u32) & 0xFFFF_u32
  sum += src_ip & 0xFFFF_u32
  sum += (dst_ip >> 16_u32) & 0xFFFF_u32
  sum += dst_ip & 0xFFFF_u32
  sum += proto.to_u32
  sum += seg_len.to_u32

  mut i = 0_u64
  while i + 1_u64 < seg_len
    w = (seg[seg_off + i].to_u32 << 8_u32) | seg[seg_off + i + 1_u64].to_u32
    sum += w
    i += 2_u64
  end
  if i < seg_len
    sum += seg[seg_off + i].to_u32 << 8_u32
  end
  checksum_fold_u32(sum).to_u16
end

# ============================================================================
# 3. Protocol Header Parsers (Ethernet, ARP, IPv4, UDP, TCP, ICMP)
# ============================================================================

pub struct Ipv4Header
  ihl: UInt64
  total_len: UInt16
  ident: UInt16
  ttl: UInt8
  proto: UInt8
  checksum: UInt16
  src_ip: UInt32
  dst_ip: UInt32
end

pub def parse_ipv4_header(frame: Array[UInt8], off: UInt64) -> Ipv4Header?
  return nil if !slirp_slice_valid?(off, 20_u64, frame.size)
  ver_ihl = frame[off]
  return nil if (ver_ihl >> 4_u8) != 4_u8
  return nil if (ver_ihl & 0x0F_u8) < 5_u8
  ihl = ipv4_ihl_bytes(ver_ihl)
  return nil if !slirp_slice_valid?(off, ihl, frame.size)
  Some(Ipv4Header.new(
    ihl: ihl,
    total_len: be_u16(frame, off + 2_u64),
    ident: be_u16(frame, off + 4_u64),
    ttl: frame[off + 8_u64],
    proto: frame[off + 9_u64],
    checksum: be_u16(frame, off + 10_u64),
    src_ip: be_u32(frame, off + 12_u64),
    dst_ip: be_u32(frame, off + 16_u64)
  ))
end

pub struct UdpHeader
  src_port: UInt16
  dst_port: UInt16
  length: UInt16
  checksum: UInt16
end

pub def parse_udp_header(frame: Array[UInt8], off: UInt64) -> UdpHeader?
  return nil if !slirp_slice_valid?(off, 8_u64, frame.size)
  Some(UdpHeader.new(
    src_port: be_u16(frame, off),
    dst_port: be_u16(frame, off + 2_u64),
    length: be_u16(frame, off + 4_u64),
    checksum: be_u16(frame, off + 6_u64)
  ))
end

pub struct TcpHeader
  src_port: UInt16
  dst_port: UInt16
  seq: UInt32
  ack: UInt32
  data_offset: UInt64
  flags: UInt8
  window: UInt16
  checksum: UInt16
end

pub def parse_tcp_header(frame: Array[UInt8], off: UInt64) -> TcpHeader?
  return nil if !slirp_slice_valid?(off, 20_u64, frame.size)
  doff = ((frame[off + 12_u64] >> 4_u8) & 0x0F_u8).to_u64 * 4_u64
  return nil if doff < 20_u64 || !slirp_slice_valid?(off, doff, frame.size)
  Some(TcpHeader.new(
    src_port: be_u16(frame, off),
    dst_port: be_u16(frame, off + 2_u64),
    seq: be_u32(frame, off + 4_u64),
    ack: be_u32(frame, off + 8_u64),
    data_offset: doff,
    flags: frame[off + 13_u64],
    window: be_u16(frame, off + 14_u64),
    checksum: be_u16(frame, off + 16_u64)
  ))
end

# Builds a complete Ethernet + IPv4 + UDP frame with valid IPv4 & UDP checksums.
pub def build_eth_ipv4_udp_frame(
  dst_mac: Array[UInt8],
  src_mac: Array[UInt8],
  src_ip: UInt32,
  dst_ip: UInt32,
  src_port: UInt16,
  dst_port: UInt16,
  payload: Array[UInt8]
) -> Array[UInt8]
  udp_len = (8_u64 + payload.size).to_u16
  ip_total_len = (20_u64 + udp_len.to_u64).to_u16

  mut frame = Array[UInt8].new
  # Ethernet header (14B)
  push_bytes!(mut frame, dst_mac)
  push_bytes!(mut frame, src_mac)
  push_be_u16!(mut frame, ETH_TYPE_IPV4)

  # IPv4 header (20B)
  ip_off = frame.size
  frame.push!(0x45_u8)          # version=4, IHL=5
  frame.push!(0x00_u8)          # DSCP/ECN
  push_be_u16!(mut frame, ip_total_len)
  push_be_u16!(mut frame, 0x1234_u16)  # ID
  push_be_u16!(mut frame, 0x4000_u16)  # DF
  frame.push!(64_u8)            # TTL
  frame.push!(IP_PROTO_UDP)
  push_be_u16!(mut frame, 0_u16)       # checksum placeholder
  push_be_u32!(mut frame, src_ip)
  push_be_u32!(mut frame, dst_ip)
  ip_ck = internet_checksum(frame, ip_off, 20_u64)
  write_be_u16!(mut frame, ip_off + 10_u64, ip_ck)

  # UDP header (8B) + payload
  udp_off = frame.size
  push_be_u16!(mut frame, src_port)
  push_be_u16!(mut frame, dst_port)
  push_be_u16!(mut frame, udp_len)
  push_be_u16!(mut frame, 0_u16)       # UDP checksum placeholder
  push_bytes!(mut frame, payload)
  udp_ck = ipv4_l4_checksum(src_ip, dst_ip, IP_PROTO_UDP, frame, udp_off, udp_len.to_u64)
  write_be_u16!(mut frame, udp_off + 6_u64, if udp_ck == 0_u16 then 0xFFFF_u16 else udp_ck end)

  frame
end

# ============================================================================
# 4. NAT Session Table
# ============================================================================

pub enum NatProto = Tcp | Udp

pub enum NatSessionState = Active | SynSent | Established | Closed

pub struct NatSession
  proto: NatProto
  guest_ip: UInt32
  guest_port: UInt16
  remote_ip: UInt32
  remote_port: UInt16
  external_port: UInt16
  state: NatSessionState
  last_seen_ns: UInt64
  tx_packets: UInt64
  rx_packets: UInt64
end

pub struct NatTable
  sessions: Array[NatSession]
  next_port: UInt16
  timeout_ns: UInt64
end

impl NatTable
  pub def create(timeout_ns: UInt64 = 60_000_000_000_u64) -> NatTable
    NatTable.new(sessions: Array[NatSession].new, next_port: NAT_PORT_MIN, timeout_ns: timeout_ns)
  end

  pub def active_count -> UInt64 = @sessions.size

  def alloc_port! -> UInt16
    p = @next_port
    @next_port = if @next_port >= NAT_PORT_MAX then NAT_PORT_MIN else @next_port + 1_u16 end
    p
  end

  def proto_eq?(a: NatProto, b: NatProto) -> Bool
    match a
      when NatProto::Tcp
        match b
          when NatProto::Tcp then true
          when _             then false
        end
      when NatProto::Udp
        match b
          when NatProto::Udp then true
          when _             then false
        end
    end
  end

  # Translates or creates an outbound NAT session, returning the assigned external port.
  pub def translate_outbound!(
    proto: NatProto,
    guest_ip: UInt32,
    guest_port: UInt16,
    remote_ip: UInt32,
    remote_port: UInt16,
    now_ns: UInt64
  ) -> UInt16
    i = 0_u64
    while i < @sessions.size
      s = @sessions[i]
      if proto_eq?(s.proto, proto) &&
          s.guest_ip == guest_ip &&
          s.guest_port == guest_port &&
          s.remote_ip == remote_ip &&
          s.remote_port == remote_port
        @sessions[i] = s with { last_seen_ns: now_ns, tx_packets: s.tx_packets + 1_u64 }
        return s.external_port
      end
      i += 1_u64
    end

    ext_port = alloc_port!
    init_state = match proto
      when NatProto::Tcp then NatSessionState::SynSent
      when NatProto::Udp then NatSessionState::Active
    end
    @sessions.push!(NatSession.new(
      proto: proto,
      guest_ip: guest_ip,
      guest_port: guest_port,
      remote_ip: remote_ip,
      remote_port: remote_port,
      external_port: ext_port,
      state: init_state,
      last_seen_ns: now_ns,
      tx_packets: 1_u64,
      rx_packets: 0_u64
    ))
    ext_port
  end

  # Looks up an inbound packet by external port and updates RX stats.
  pub def lookup_inbound!(proto: NatProto, external_port: UInt16, now_ns: UInt64) -> NatSession?
    i = 0_u64
    while i < @sessions.size
      s = @sessions[i]
      if proto_eq?(s.proto, proto) && s.external_port == external_port
        next_st = match s.state
          when NatSessionState::SynSent then NatSessionState::Established
          when _                        then s.state
        end
        updated = s with { state: next_st, last_seen_ns: now_ns, rx_packets: s.rx_packets + 1_u64 }
        @sessions[i] = updated
        return Some(updated)
      end
      i += 1_u64
    end
    nil
  end

  # Expires idle sessions older than `timeout_ns`.
  pub def gc_expired!(now_ns: UInt64) -> UInt64
    mut kept = Array[NatSession].new
    mut evicted = 0_u64
    i = 0_u64
    while i < @sessions.size
      s = @sessions[i]
      if now_ns >= s.last_seen_ns && (now_ns - s.last_seen_ns) > @timeout_ns
        evicted += 1_u64
      else
        kept.push!(s)
      end
      i += 1_u64
    end
    @sessions = kept
    evicted
  end
end

# ============================================================================
# 5. Embedded DNS Stub & DHCP Server + Main SLiRP Stack
# ============================================================================

pub struct DnsRecord
  name: String
  ipv4: UInt32
end

pub enum SlirpAction =
  ReplyFrame(Array[UInt8]) |
  NatOutbound(NatProto, UInt16, UInt32, UInt16) |
  Ignored

pub struct SlirpStack
  gateway_ip: UInt32
  dns_ip: UInt32
  guest_ip: UInt32
  subnet_mask: UInt32
  gw_mac: Array[UInt8]
  guest_mac: Array[UInt8]
  dns_records: Array[DnsRecord]
  nat: NatTable
  arp_replies: UInt64
  icmp_replies: UInt64
  dhcp_offers: UInt64
  dhcp_acks: UInt64
  dns_queries: UInt64
end

impl SlirpStack
  pub def create -> SlirpStack
    mut recs = Array[DnsRecord].new
    recs.push!(DnsRecord.new(name: "gateway.local".to_string, ipv4: SLIRP_GATEWAY_IP))
    recs.push!(DnsRecord.new(name: "dns.local".to_string, ipv4: SLIRP_DNS_IP))
    recs.push!(DnsRecord.new(name: "guest.local".to_string, ipv4: SLIRP_GUEST_IP))
    SlirpStack.new(
      gateway_ip: SLIRP_GATEWAY_IP,
      dns_ip: SLIRP_DNS_IP,
      guest_ip: SLIRP_GUEST_IP,
      subnet_mask: SLIRP_NET_MASK,
      gw_mac: gateway_mac,
      guest_mac: broadcast_mac,
      dns_records: recs,
      nat: NatTable.create,
      arp_replies: 0_u64,
      icmp_replies: 0_u64,
      dhcp_offers: 0_u64,
      dhcp_acks: 0_u64,
      dns_queries: 0_u64
    )
  end

  # Creates a per-VM embedded DHCP responder bound to deterministic IPAM parameters.
  pub def create_for_vm(guest_ip: UInt32, subnet_mask: UInt32, gateway_ip: UInt32, dns_ip: UInt32) -> SlirpStack
    SlirpStack.new(
      gateway_ip: gateway_ip,
      dns_ip: dns_ip,
      guest_ip: guest_ip,
      subnet_mask: subnet_mask,
      gw_mac: gateway_mac,
      guest_mac: broadcast_mac,
      dns_records: Array[DnsRecord].new,
      nat: NatTable.create,
      arp_replies: 0_u64,
      icmp_replies: 0_u64,
      dhcp_offers: 0_u64,
      dhcp_acks: 0_u64,
      dns_queries: 0_u64
    )
  end

  # Intercepts ONLY guest DHCP DISCOVER/REQUEST frames and returns a valid RFC 2131 OFFER/ACK Ethernet frame.
  # Returns nil for all non-DHCP traffic so normal frames flow to the bridge/firewall untouched.
  pub def try_handle_dhcp!(frame: Array[UInt8]) -> Array[UInt8]?
    return nil if !slirp_slice_valid?(0_u64, 14_u64, frame.size)
    eth_type = be_u16(frame, 12_u64)
    return nil if eth_type != ETH_TYPE_IPV4
    ip = parse_ipv4_header(frame, 14_u64) or return nil
    return nil if ip.proto != IP_PROTO_UDP
    l4_off = 14_u64 + ip.ihl
    udp = parse_udp_header(frame, l4_off) or return nil
    return nil if udp.dst_port != 67_u16
    match handle_dhcp!(frame, l4_off + 8_u64)
      when SlirpAction::ReplyFrame(reply) then Some(reply)
      when _                              then nil
    end
  end

  pub def add_dns_record!(name: StrView, ipv4: UInt32)
    @dns_records.push!(DnsRecord.new(name: name.to_string, ipv4: ipv4))
  end

  def lookup_dns(qname: StrView) -> UInt32?
    i = 0_u64
    while i < @dns_records.size
      return Some(@dns_records[i].ipv4) if @dns_records[i].name == qname
      i += 1_u64
    end
    nil
  end

  # Extracts RFC 1035 QNAME starting at `off`, returning `(domain_name, next_offset)`.
  def parse_dns_qname(buf: Array[UInt8], start_off: UInt64) -> (String, UInt64)?
    mut cur = start_off
    mut out = String.new
    mut labels = 0_u64
    while cur < buf.size && labels < 64_u64
      llen = buf[cur].to_u64
      cur += 1_u64
      if llen == 0_u64
        return Some((out, cur))
      end
      return nil if llen > 63_u64 || !slirp_slice_valid?(cur, llen, buf.size)
      if out.len > 0
        out.push_byte!(46_u8) # '.'
      end
      j = 0_u64
      while j < llen
        b = buf[cur + j]
        # lowercase ASCII
        lb = if b >= 65_u8 && b <= 90_u8 then b + 32_u8 else b end
        out.push_byte!(lb)
        j += 1_u64
      end
      cur += llen
      labels += 1_u64
    end
    nil
  end

  # Handles ARP requests for gateway (10.0.2.2) or DNS (10.0.2.3).
  def handle_arp!(frame: Array[UInt8]) -> SlirpAction
    # Eth (14) + ARP (28) = 42 bytes
    return SlirpAction::Ignored if !slirp_slice_valid?(14_u64, 28_u64, frame.size)
    op = be_u16(frame, 20_u64)
    return SlirpAction::Ignored if op != ARP_OP_REQUEST

    mut sender_mac = Array[UInt8].new
    i = 0_u64
    while i < 6_u64
      sender_mac.push!(frame[22_u64 + i])
      i += 1_u64
    end
    sender_ip = be_u32(frame, 28_u64)
    target_ip = be_u32(frame, 38_u64)
    @guest_mac = sender_mac

    if target_ip != @gateway_ip && target_ip != @dns_ip
      return SlirpAction::Ignored
    end

    mut reply = Array[UInt8].new
    # Ethernet header
    push_bytes!(mut reply, sender_mac)
    push_bytes!(mut reply, @gw_mac)
    push_be_u16!(mut reply, ETH_TYPE_ARP)
    # ARP payload
    push_be_u16!(mut reply, 1_u16)            # HTYPE = Ethernet
    push_be_u16!(mut reply, ETH_TYPE_IPV4)    # PTYPE = IPv4
    reply.push!(6_u8)                         # HLEN
    reply.push!(4_u8)                         # PLEN
    push_be_u16!(mut reply, ARP_OP_REPLY)
    push_bytes!(mut reply, @gw_mac)           # SHA
    push_be_u32!(mut reply, target_ip)        # SPA
    push_bytes!(mut reply, sender_mac)        # THA
    push_be_u32!(mut reply, sender_ip)        # TPA

    @arp_replies += 1_u64
    SlirpAction::ReplyFrame(reply)
  end

  # Handles ICMP Echo Request to gateway/DNS and builds valid ICMP Echo Reply.
  def handle_icmp!(frame: Array[UInt8], src_mac: Array[UInt8], ip: Ipv4Header, l4_off: UInt64) -> SlirpAction
    return SlirpAction::Ignored if ip.dst_ip != @gateway_ip && ip.dst_ip != @dns_ip
    return SlirpAction::Ignored if !slirp_slice_valid?(l4_off, 8_u64, frame.size)
    icmp_type = frame[l4_off]
    icmp_code = frame[l4_off + 1_u64]
    return SlirpAction::Ignored if icmp_type != ICMP_ECHO_REQUEST || icmp_code != 0_u8

    icmp_len = frame.size - l4_off
    ip_total = (20_u64 + icmp_len).to_u16

    mut reply = Array[UInt8].new
    push_bytes!(mut reply, src_mac)
    push_bytes!(mut reply, @gw_mac)
    push_be_u16!(mut reply, ETH_TYPE_IPV4)

    ip_off = reply.size
    reply.push!(0x45_u8)
    reply.push!(0x00_u8)
    push_be_u16!(mut reply, ip_total)
    push_be_u16!(mut reply, ip.ident)
    push_be_u16!(mut reply, 0x4000_u16)
    reply.push!(64_u8)
    reply.push!(IP_PROTO_ICMP)
    push_be_u16!(mut reply, 0_u16)
    push_be_u32!(mut reply, ip.dst_ip)
    push_be_u32!(mut reply, ip.src_ip)
    ip_ck = internet_checksum(reply, ip_off, 20_u64)
    write_be_u16!(mut reply, ip_off + 10_u64, ip_ck)

    icmp_off = reply.size
    reply.push!(ICMP_ECHO_REPLY)
    reply.push!(0_u8)
    push_be_u16!(mut reply, 0_u16) # checksum placeholder
    # Copy identifier, sequence, and echo payload
    i = 4_u64
    while i < icmp_len
      reply.push!(frame[l4_off + i])
      i += 1_u64
    end
    icmp_ck = internet_checksum(reply, icmp_off, icmp_len)
    write_be_u16!(mut reply, icmp_off + 2_u64, icmp_ck)

    @icmp_replies += 1_u64
    SlirpAction::ReplyFrame(reply)
  end

  # Handles DHCP DISCOVER -> OFFER and DHCP REQUEST -> ACK for 10.0.2.15/24.
  def handle_dhcp!(frame: Array[UInt8], payload_off: UInt64) -> SlirpAction
    # Minimum BOOTP/DHCP header + magic cookie = 240 bytes
    return SlirpAction::Ignored if !slirp_slice_valid?(payload_off, 240_u64, frame.size)
    return SlirpAction::Ignored if frame[payload_off] != 1_u8 # BOOTREQUEST
    # Verify DHCP magic cookie 99.130.83.99
    if frame[payload_off + 236_u64] != 99_u8 ||
        frame[payload_off + 237_u64] != 130_u8 ||
        frame[payload_off + 238_u64] != 83_u8 ||
        frame[payload_off + 239_u64] != 99_u8
      return SlirpAction::Ignored
    end

    xid = be_u32(frame, payload_off + 4_u64)
    mut chaddr = Array[UInt8].new
    ci = 0_u64
    while ci < 6_u64
      chaddr.push!(frame[payload_off + 28_u64 + ci])
      ci += 1_u64
    end
    @guest_mac = chaddr

    # Scan DHCP options for Option 53 (DHCP Message Type)
    mut msg_type = 0_u8
    mut opt_cur = payload_off + 240_u64
    while opt_cur < frame.size
      code = frame[opt_cur]
      break if code == 255_u8
      if code == 0_u8
        opt_cur += 1_u64
        next
      end
      break if opt_cur + 1_u64 >= frame.size
      olen = frame[opt_cur + 1_u64].to_u64
      break if !slirp_slice_valid?(opt_cur + 2_u64, olen, frame.size)
      if code == 53_u8 && olen >= 1_u64
        msg_type = frame[opt_cur + 2_u64]
      end
      opt_cur += 2_u64 + olen
    end

    reply_type = if msg_type == DHCP_MSG_DISCOVER
      @dhcp_offers += 1_u64
      DHCP_MSG_OFFER
    elsif msg_type == DHCP_MSG_REQUEST
      @dhcp_acks += 1_u64
      DHCP_MSG_ACK
    else
      return SlirpAction::Ignored
    end

    # Build BOOTP/DHCP reply payload (240B fixed + options)
    mut dhcp = Array[UInt8].new
    dhcp.push!(2_u8)              # BOOTREPLY
    dhcp.push!(1_u8)              # HTYPE Ethernet
    dhcp.push!(6_u8)              # HLEN
    dhcp.push!(0_u8)              # HOPS
    push_be_u32!(mut dhcp, xid)
    push_be_u16!(mut dhcp, 0_u16) # SECS
    push_be_u16!(mut dhcp, 0_u16) # FLAGS
    push_be_u32!(mut dhcp, 0_u32) # CIADDR
    push_be_u32!(mut dhcp, @guest_ip)    # YIADDR = 10.0.2.15
    push_be_u32!(mut dhcp, @gateway_ip)  # SIADDR = 10.0.2.2
    push_be_u32!(mut dhcp, 0_u32)        # GIADDR
    push_bytes!(mut dhcp, chaddr)        # CHADDR (6B) + 10B pad
    pad1 = 0_u64
    while pad1 < 10_u64 + 64_u64 + 128_u64
      dhcp.push!(0_u8)
      pad1 += 1_u64
    end
    # Magic cookie
    dhcp.push!(99_u8)
    dhcp.push!(130_u8)
    dhcp.push!(83_u8)
    dhcp.push!(99_u8)
    # Option 53: DHCP Message Type
    dhcp.push!(53_u8)
    dhcp.push!(1_u8)
    dhcp.push!(reply_type)
    # Option 54: Server Identifier (10.0.2.2)
    dhcp.push!(54_u8)
    dhcp.push!(4_u8)
    push_be_u32!(mut dhcp, @gateway_ip)
    # Option 51: Lease Time (86400s)
    dhcp.push!(51_u8)
    dhcp.push!(4_u8)
    push_be_u32!(mut dhcp, 86400_u32)
    # Option 1: Subnet Mask (255.255.255.0)
    dhcp.push!(1_u8)
    dhcp.push!(4_u8)
    push_be_u32!(mut dhcp, @subnet_mask)
    # Option 3: Router (10.0.2.2)
    dhcp.push!(3_u8)
    dhcp.push!(4_u8)
    push_be_u32!(mut dhcp, @gateway_ip)
    # Option 6: DNS Server (10.0.2.3)
    dhcp.push!(6_u8)
    dhcp.push!(4_u8)
    push_be_u32!(mut dhcp, @dns_ip)
    # Option 255: End
    dhcp.push!(255_u8)

    out_frame = build_eth_ipv4_udp_frame(
      chaddr,
      @gw_mac,
      @gateway_ip,
      @guest_ip,
      DHCP_SERVER_PORT,
      DHCP_CLIENT_PORT,
      dhcp
    )
    SlirpAction::ReplyFrame(out_frame)
  end

  # Handles embedded DNS query to 10.0.2.3:53 (A-record answer or NXDOMAIN).
  def handle_dns!(frame: Array[UInt8], src_mac: Array[UInt8], ip: Ipv4Header, udp: UdpHeader, payload_off: UInt64) -> SlirpAction
    # DNS header = 12 bytes
    return SlirpAction::Ignored if !slirp_slice_valid?(payload_off, 12_u64, frame.size)
    tx_id = be_u16(frame, payload_off)
    qdcount = be_u16(frame, payload_off + 4_u64)
    return SlirpAction::Ignored if qdcount == 0_u16

    (qname, qend) = parse_dns_qname(frame, payload_off + 12_u64) or return SlirpAction::Ignored
    return SlirpAction::Ignored if !slirp_slice_valid?(qend, 4_u64, frame.size)
    qtype = be_u16(frame, qend)
    qclass = be_u16(frame, qend + 2_u64)

    @dns_queries += 1_u64
    mut dns = Array[UInt8].new
    push_be_u16!(mut dns, tx_id)

    match lookup_dns(qname)
      when Some(resolved_ip)
        # QR=1, RD=1, RA=1, RCODE=0 (0x8180)
        push_be_u16!(mut dns, 0x8180_u16)
        push_be_u16!(mut dns, 1_u16) # QDCOUNT
        push_be_u16!(mut dns, 1_u16) # ANCOUNT
        push_be_u16!(mut dns, 0_u16) # NSCOUNT
        push_be_u16!(mut dns, 0_u16) # ARCOUNT
        # Echo original question section
        qi = payload_off + 12_u64
        while qi < qend + 4_u64
          dns.push!(frame[qi])
          qi += 1_u64
        end
        # Answer RR: pointer 0xC00C to QNAME, TYPE=A (1), CLASS=IN (1), TTL=300, RDLENGTH=4, RDATA=IPv4
        push_be_u16!(mut dns, 0xC00C_u16)
        push_be_u16!(mut dns, qtype)
        push_be_u16!(mut dns, qclass)
        push_be_u32!(mut dns, 300_u32)
        push_be_u16!(mut dns, 4_u16)
        push_be_u32!(mut dns, resolved_ip)
      when None
        # QR=1, RD=1, RA=1, RCODE=3 NXDOMAIN (0x8183)
        push_be_u16!(mut dns, 0x8183_u16)
        push_be_u16!(mut dns, 1_u16)
        push_be_u16!(mut dns, 0_u16)
        push_be_u16!(mut dns, 0_u16)
        push_be_u16!(mut dns, 0_u16)
        qi = payload_off + 12_u64
        while qi < qend + 4_u64
          dns.push!(frame[qi])
          qi += 1_u64
        end
    end

    out_frame = build_eth_ipv4_udp_frame(
      src_mac,
      @gw_mac,
      @dns_ip,
      ip.src_ip,
      DNS_PORT,
      udp.src_port,
      dns
    )
    SlirpAction::ReplyFrame(out_frame)
  end

  # Main entry point: processes a guest TX Ethernet frame through ARP/ICMP/DHCP/DNS/NAT.
  pub def process_guest_frame!(frame: Array[UInt8], now_ns: UInt64) -> SlirpAction
    return SlirpAction::Ignored if !slirp_slice_valid?(0_u64, 14_u64, frame.size)
    eth_type = be_u16(frame, 12_u64)

    if eth_type == ETH_TYPE_ARP
      return handle_arp!(frame)
    end
    return SlirpAction::Ignored if eth_type != ETH_TYPE_IPV4

    mut src_mac = Array[UInt8].new
    mi = 0_u64
    while mi < 6_u64
      src_mac.push!(frame[6_u64 + mi])
      mi += 1_u64
    end

    ip = parse_ipv4_header(frame, 14_u64) or return SlirpAction::Ignored
    l4_off = 14_u64 + ip.ihl

    if ip.proto == IP_PROTO_ICMP
      return handle_icmp!(frame, src_mac, ip, l4_off)
    elsif ip.proto == IP_PROTO_UDP
      udp = parse_udp_header(frame, l4_off) or return SlirpAction::Ignored
      payload_off = l4_off + 8_u64
      if udp.dst_port == DHCP_SERVER_PORT
        return handle_dhcp!(frame, payload_off)
      end
      if ip.dst_ip == @dns_ip && udp.dst_port == DNS_PORT
        return handle_dns!(frame, src_mac, ip, udp, payload_off)
      end
      # Outbound UDP NAT
      ext_port = @nat.translate_outbound!(NatProto::Udp, ip.src_ip, udp.src_port, ip.dst_ip, udp.dst_port, now_ns)
      return SlirpAction::NatOutbound(NatProto::Udp, ext_port, ip.dst_ip, udp.dst_port)
    elsif ip.proto == IP_PROTO_TCP
      tcp = parse_tcp_header(frame, l4_off) or return SlirpAction::Ignored
      ext_port = @nat.translate_outbound!(NatProto::Tcp, ip.src_ip, tcp.src_port, ip.dst_ip, tcp.dst_port, now_ns)
      return SlirpAction::NatOutbound(NatProto::Tcp, ext_port, ip.dst_ip, tcp.dst_port)
    end

    SlirpAction::Ignored
  end

  # Live AF_UNIX SLiRP packet pump: reads one Ethernet frame from `guest_sock`,
  # processes ARP/ICMP/DHCP/DNS/NAT, and writes any reply frame back over the real Unix socket.
  pub def pump_once!(mut guest_sock: net_advanced.LiveRootlessSocket, now_ns: UInt64) -> Result[SlirpPumpOutcome, String]
    frame_opt = try guest_sock.recv_frame!
    match frame_opt
      when None
        Ok(SlirpPumpOutcome::Idle)
      when Some(frame)
        match process_guest_frame!(frame, now_ns)
          when SlirpAction::ReplyFrame(reply)
            _ = try guest_sock.send_frame!(reply)
            Ok(SlirpPumpOutcome::Replied(reply.size))
          when SlirpAction::NatOutbound(proto, ext_port, rip, rport)
            Ok(SlirpPumpOutcome::NatForwarded(proto, ext_port, rip, rport))
          when SlirpAction::Ignored
            Ok(SlirpPumpOutcome::Ignored)
        end
    end
  end
end

pub enum SlirpPumpOutcome =
  Idle |
  Replied(UInt64) |
  NatForwarded(NatProto, UInt16, UInt32, UInt16) |
  Ignored
