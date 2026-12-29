# Hyperion Stage 1 Networking RSpec Suite
#
# Covers all 7 Stage 1 networking features:
#   - NET-01 (net_firewall.dm) : L7 Firewall Sidecar (CIDR, RFC1918/IMDS, TLS SNI, HTTP mock, audit log)
#   - NET-02 (net_advanced.dm) : VhostUserNet multi-queue (up to 64 pairs), Toeplitz RSS, TSO/GSO/USO/CSUM
#   - NET-03 (net_advanced.dm) : Rootless passt/gvproxy 4-byte BE framing & MTU bounds
#   - NET-04 (net_advanced.dm) : AF_XDP UMEM allocator & Fill/Completion/RX/TX rings
#   - NET-05 (net_advanced.dm) : NIC hotplug, IEEE 802.1Q VLAN, Token-Bucket QoS, SPAN mirroring
#   - NET-06 (net_advanced.dm) : SR-IOV + VirtioNet Failover (VIRTIO_NET_F_STANDBY)
#   - TRAP-02 (slirp.dm)       : Embedded SLiRP stack (ARP, ICMP, DHCP, DNS, NAT, verified checksums)

module HyperionNetworkSpec

import std.test
import src.net_firewall as fw
import src.net_advanced as net_adv
import src.slirp as slirp

# ============================================================================
# Helpers & Binary Packet Builders for Deterministic Testing
# ============================================================================

def push_u16_be!(mut buf: Array[UInt8], v: UInt16)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
  buf.push!((v & 0xFF_u16).to_u8)
end

def push_u32_be!(mut buf: Array[UInt8], v: UInt32)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!((v & 0xFF_u32).to_u8)
end

def read_u16_be(buf: Array[UInt8], off: UInt64) -> UInt16
  (buf[off].to_u16 << 8_u16) | buf[off + 1_u64].to_u16
end

def read_u32_be(buf: Array[UInt8], off: UInt64) -> UInt32
  (buf[off].to_u32 << 24_u32) |
    (buf[off + 1_u64].to_u32 << 16_u32) |
    (buf[off + 2_u64].to_u32 << 8_u32) |
    buf[off + 3_u64].to_u32
end

def str_bytes(s: StrView) -> Array[UInt8]
  b = s.as_bytes
  mut out = Array[UInt8].new
  i = 0_u64
  while i < b.size
    out.push!(b[i])
    i += 1_u64
  end
  out
end

def append_bytes!(mut dst: Array[UInt8], src: Array[UInt8])
  i = 0_u64
  while i < src.size
    dst.push!(src[i])
    i += 1_u64
  end
end

# Builds a valid RFC 6066 TLS 1.2/1.3 ClientHello containing an SNI extension.
def build_tls_client_hello(sni: StrView) -> Array[UInt8]
  sni_b = str_bytes(sni)
  sni_len = sni_b.size.to_u16
  list_len = sni_len + 3_u16
  ext_len = list_len + 2_u16
  exts_len = ext_len + 4_u16

  # Handshake body: ver(2) + random(32) + sid_len(1) + cs(4) + cm(2) + exts_len(2) + exts
  hs_body_len = (2_u64 + 32_u64 + 1_u64 + 4_u64 + 2_u64 + 2_u64 + exts_len.to_u64).to_u32
  rec_len = (4_u32 + hs_body_len).to_u16

  mut buf = Array[UInt8].new
  # TLS record header
  buf.push!(22_u8)            # Handshake
  push_u16_be!(mut buf, 0x0301_u16)
  push_u16_be!(mut buf, rec_len)
  # Handshake header
  buf.push!(1_u8)             # ClientHello
  buf.push!(((hs_body_len >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((hs_body_len >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!((hs_body_len & 0xFF_u32).to_u8)
  # Client version + 32B random
  push_u16_be!(mut buf, 0x0303_u16)
  i = 0_u64
  while i < 32_u64
    buf.push!(0xAA_u8)
    i += 1_u64
  end
  # Session ID len = 0
  buf.push!(0_u8)
  # Cipher suites: 1 suite (2 bytes)
  push_u16_be!(mut buf, 2_u16)
  push_u16_be!(mut buf, 0x1301_u16)
  # Compression methods: 1 method (null)
  buf.push!(1_u8)
  buf.push!(0_u8)
  # Extensions
  push_u16_be!(mut buf, exts_len)
  push_u16_be!(mut buf, 0x0000_u16) # server_name
  push_u16_be!(mut buf, ext_len)
  push_u16_be!(mut buf, list_len)
  buf.push!(0_u8)                   # host_name
  push_u16_be!(mut buf, sni_len)
  append_bytes!(mut buf, sni_b)
  buf
end

# Builds a raw Ethernet + IPv4 + TCP frame carrying `payload`.
def build_eth_ipv4_tcp_frame(
  src_ip: UInt32,
  dst_ip: UInt32,
  src_port: UInt16,
  dst_port: UInt16,
  payload: Array[UInt8]
) -> Array[UInt8]
  total_len = (20_u64 + 20_u64 + payload.size).to_u16
  mut f = Array[UInt8].new
  # Ethernet (14B)
  append_bytes!(mut f, [0x52_u8, 0x55_u8, 0x0A_u8, 0x00_u8, 0x02_u8, 0x02_u8])
  append_bytes!(mut f, [0x52_u8, 0x54_u8, 0x00_u8, 0x12_u8, 0x34_u8, 0x56_u8])
  push_u16_be!(mut f, 0x0800_u16)
  # IPv4 (20B)
  f.push!(0x45_u8)
  f.push!(0x00_u8)
  push_u16_be!(mut f, total_len)
  push_u16_be!(mut f, 0x0001_u16)
  push_u16_be!(mut f, 0x4000_u16)
  f.push!(64_u8)
  f.push!(6_u8) # TCP
  push_u16_be!(mut f, 0_u16)
  push_u32_be!(mut f, src_ip)
  push_u32_be!(mut f, dst_ip)
  # TCP (20B)
  push_u16_be!(mut f, src_port)
  push_u16_be!(mut f, dst_port)
  push_u32_be!(mut f, 1000_u32)
  push_u32_be!(mut f, 0_u32)
  f.push!(0x50_u8) # data offset = 5 words (20B)
  f.push!(0x18_u8) # PSH | ACK
  push_u16_be!(mut f, 65535_u16)
  push_u16_be!(mut f, 0_u16)
  push_u16_be!(mut f, 0_u16)
  append_bytes!(mut f, payload)
  f
end

# Builds an Ethernet ARP Request frame.
def build_arp_request(sender_mac: Array[UInt8], sender_ip: UInt32, target_ip: UInt32) -> Array[UInt8]
  mut f = Array[UInt8].new
  append_bytes!(mut f, slirp.broadcast_mac)
  append_bytes!(mut f, sender_mac)
  push_u16_be!(mut f, slirp.ETH_TYPE_ARP)
  push_u16_be!(mut f, 1_u16)
  push_u16_be!(mut f, slirp.ETH_TYPE_IPV4)
  f.push!(6_u8)
  f.push!(4_u8)
  push_u16_be!(mut f, slirp.ARP_OP_REQUEST)
  append_bytes!(mut f, sender_mac)
  push_u32_be!(mut f, sender_ip)
  append_bytes!(mut f, [0_u8, 0_u8, 0_u8, 0_u8, 0_u8, 0_u8])
  push_u32_be!(mut f, target_ip)
  f
end

# Builds an Ethernet + IPv4 + ICMP Echo Request frame.
def build_icmp_echo_request(src_mac: Array[UInt8], src_ip: UInt32, dst_ip: UInt32, seq: UInt16) -> Array[UInt8]
  mut f = Array[UInt8].new
  append_bytes!(mut f, slirp.gateway_mac)
  append_bytes!(mut f, src_mac)
  push_u16_be!(mut f, slirp.ETH_TYPE_IPV4)

  ip_off = f.size
  f.push!(0x45_u8)
  f.push!(0_u8)
  push_u16_be!(mut f, 32_u16) # 20B IP + 12B ICMP
  push_u16_be!(mut f, 0x4242_u16)
  push_u16_be!(mut f, 0x4000_u16)
  f.push!(64_u8)
  f.push!(slirp.IP_PROTO_ICMP)
  push_u16_be!(mut f, 0_u16)
  push_u32_be!(mut f, src_ip)
  push_u32_be!(mut f, dst_ip)
  ip_ck = slirp.internet_checksum(f, ip_off, 20_u64)
  f[ip_off + 10_u64] = ((ip_ck >> 8_u16) & 0xFF_u16).to_u8
  f[ip_off + 11_u64] = (ip_ck & 0xFF_u16).to_u8

  icmp_off = f.size
  f.push!(slirp.ICMP_ECHO_REQUEST)
  f.push!(0_u8)
  push_u16_be!(mut f, 0_u16)
  push_u16_be!(mut f, 0x0007_u16) # ID
  push_u16_be!(mut f, seq)
  append_bytes!(mut f, [0xDE_u8, 0xAD_u8, 0xBE_u8, 0xEF_u8])
  icmp_ck = slirp.internet_checksum(f, icmp_off, 12_u64)
  f[icmp_off + 2_u64] = ((icmp_ck >> 8_u16) & 0xFF_u16).to_u8
  f[icmp_off + 3_u64] = (icmp_ck & 0xFF_u16).to_u8
  f
end

# Builds a DHCP DISCOVER or REQUEST Ethernet/IPv4/UDP frame.
def build_dhcp_frame(client_mac: Array[UInt8], xid: UInt32, msg_type: UInt8) -> Array[UInt8]
  mut dhcp = Array[UInt8].new
  dhcp.push!(1_u8) # BOOTREQUEST
  dhcp.push!(1_u8) # Ethernet
  dhcp.push!(6_u8)
  dhcp.push!(0_u8)
  push_u32_be!(mut dhcp, xid)
  push_u16_be!(mut dhcp, 0_u16)
  push_u16_be!(mut dhcp, 0_u16)
  push_u32_be!(mut dhcp, 0_u32)
  push_u32_be!(mut dhcp, 0_u32)
  push_u32_be!(mut dhcp, 0_u32)
  push_u32_be!(mut dhcp, 0_u32)
  append_bytes!(mut dhcp, client_mac)
  i = 0_u64
  while i < 10_u64 + 64_u64 + 128_u64
    dhcp.push!(0_u8)
    i += 1_u64
  end
  # Magic cookie
  append_bytes!(mut dhcp, [99_u8, 130_u8, 83_u8, 99_u8])
  # Option 53: DHCP Message Type
  dhcp.push!(53_u8)
  dhcp.push!(1_u8)
  dhcp.push!(msg_type)
  dhcp.push!(255_u8)

  slirp.build_eth_ipv4_udp_frame(
    slirp.broadcast_mac,
    client_mac,
    0_u32,
    0xFFFF_FFFF_u32,
    slirp.DHCP_CLIENT_PORT,
    slirp.DHCP_SERVER_PORT,
    dhcp
  )
end

# Builds a DNS A-record query Ethernet/IPv4/UDP frame to 10.0.2.3:53.
def build_dns_query_frame(client_mac: Array[UInt8], tx_id: UInt16, labels: Array[String]) -> Array[UInt8]
  mut dns = Array[UInt8].new
  push_u16_be!(mut dns, tx_id)
  push_u16_be!(mut dns, 0x0100_u16) # RD=1
  push_u16_be!(mut dns, 1_u16)      # QDCOUNT=1
  push_u16_be!(mut dns, 0_u16)
  push_u16_be!(mut dns, 0_u16)
  push_u16_be!(mut dns, 0_u16)

  li = 0_u64
  while li < labels.size
    lb = str_bytes(labels[li])
    dns.push!(lb.size.to_u8)
    append_bytes!(mut dns, lb)
    li += 1_u64
  end
  dns.push!(0_u8)             # root label
  push_u16_be!(mut dns, 1_u16) # QTYPE = A
  push_u16_be!(mut dns, 1_u16) # QCLASS = IN

  slirp.build_eth_ipv4_udp_frame(
    slirp.gateway_mac,
    client_mac,
    slirp.SLIRP_GUEST_IP,
    slirp.SLIRP_DNS_IP,
    53000_u16,
    slirp.DNS_PORT,
    dns
  )
end

# ============================================================================
# Typed Factory & Native Trait Mock for Sidecar Transport Verification
# ============================================================================

struct NicFixture
  id: String
  pci_slot: UInt8
  mac: String
  queue_pairs: UInt16
  mtu: UInt32
  vlan_id: UInt16
end

#[cfg(test)]
factory NicFixture do
  sequence(:id) { |n| "nic-#{n}" }
  sequence(:pci_slot) { |n| (10 + n).to_u8 }
  sequence(:mac) { |n| "52:54:00:00:01:0#{n}" }
  queue_pairs 16_u16
  mtu 1500_u32
  vlan_id 100_u16
end

trait SidecarTransport
  def forward_frame!(frame_len: UInt64) -> Bool
  def inject_mock_reply!(status_code: UInt16) -> Bool
end

def sidecar_dispatch[T: SidecarTransport](
  mut engine: fw.L7FirewallEngine,
  mut transport: T,
  frame: Array[UInt8],
  now_ns: UInt64
) -> String
  match engine.evaluate_ethernet_frame!(frame, now_ns)
    when fw.FirewallDecision::Allow(rule_id)
      transport.forward_frame!(frame.size)
      "allow:#{rule_id}"
    when fw.FirewallDecision::MockResponse(rule_id, status, _, _)
      transport.inject_mock_reply!(status)
      "mock:#{rule_id}:#{status}"
    when fw.FirewallDecision::Deny(rule_id, _)
      "deny:#{rule_id}"
  end
end

# ============================================================================
# RSpec Test Suites (NET-01 .. NET-06 + TRAP-02)
# ============================================================================

#[cfg(test)]
describe "NET-01: Programmable L7 Firewall Sidecar (net_firewall.dm)" do
  context "verified CIDR, RFC1918 & metadata-endpoint guards" do
    it "classifies private, loopback, CGNAT, IMDS metadata, and public IPs accurately" do
      expect(fw.cidr_prefix_mask(0_u32)).to_eq(0_u32)
      expect(fw.cidr_prefix_mask(24_u32)).to_eq(0xFFFF_FF00_u32)
      expect(fw.cidr_prefix_mask(32_u32)).to_eq(0xFFFF_FFFF_u32)

      imds = fw.ipv4_pack(169_u8, 254_u8, 169_u8, 254_u8)
      rfc10 = fw.ipv4_pack(10_u8, 0_u8, 2_u8, 15_u8)
      rfc172 = fw.ipv4_pack(172_u8, 20_u8, 1_u8, 5_u8)
      rfc192 = fw.ipv4_pack(192_u8, 168_u8, 1_u8, 1_u8)
      lo = fw.ipv4_pack(127_u8, 0_u8, 0_u8, 1_u8)
      cgnat = fw.ipv4_pack(100_u8, 64_u8, 0_u8, 1_u8)
      pub_ip = fw.ipv4_pack(1_u8, 1_u8, 1_u8, 1_u8)

      expect(fw.ip_is_metadata_or_link_local?(imds)).to_be_true
      expect(fw.ip_is_rfc1918?(rfc10)).to_be_true
      expect(fw.ip_is_rfc1918?(rfc172)).to_be_true
      expect(fw.ip_is_rfc1918?(rfc192)).to_be_true
      expect(fw.ip_is_loopback?(lo)).to_be_true
      expect(fw.ip_is_cgnat?(cgnat)).to_be_true
      expect(fw.ip_is_private_or_metadata?(pub_ip)).to_be_false
      expect(fw.cidr_contains?(rfc10, fw.ipv4_pack(10_u8, 0_u8, 0_u8, 0_u8), 8_u32)).to_be_true
      expect(fw.cidr_contains?(pub_ip, fw.ipv4_pack(10_u8, 0_u8, 0_u8, 0_u8), 8_u32)).to_be_false
    end
  end

  context "TLS ClientHello SNI extraction & wildcard domain matching" do
    it "extracts SNI from valid ClientHello and safely rejects truncated payloads" do
      hello = build_tls_client_hello("api.github.com")
      sni = fw.extract_tls_sni(hello)
      expect(sni.some?).to_be_true
      expect(some!(sni)).to_eq("api.github.com")

      # Truncated payload must return None without OOB
      mut trunc = Array[UInt8].new
      i = 0_u64
      while i < 20_u64
        trunc.push!(hello[i])
        i += 1_u64
      end
      expect(fw.extract_tls_sni(trunc).none?).to_be_true

      expect(fw.domain_matches?("*.github.com", "API.GITHUB.COM")).to_be_true
      expect(fw.domain_matches?("*.github.com", "github.com")).to_be_false
      expect(fw.domain_matches?("api.openai.com", "api.openai.com")).to_be_true
    end
  end

  context "egress allowlist/denylist, IMDS blocking, HTTP mocking & audit log" do
    it "enforces declarative rules, intercepts HTTP mocks, blocks IMDS/RFC1918, and logs JSON audit entries" do
      mut engine = fw.L7FirewallEngine.create(
        default_policy: fw.DefaultPolicy::DefaultDeny,
        block_rfc1918: true,
        block_metadata: true,
        block_loopback: true,
        max_audit_entries: 16_u64
      )
      engine.add_rule!(fw.FirewallRule.allow_domain("allow-gh", "*.github.com", 443_u16))
      engine.add_mock_rule!(fw.HttpMockRule.json_mock(
        "mock-llm",
        "POST",
        "api.openai.com",
        "/v1/chat/completions",
        200_u16,
        "{\"id\":\"mock-1\",\"ok\":true}"
      ))

      guest_ip = fw.ipv4_pack(10_u8, 0_u8, 2_u8, 15_u8)
      gh_ip = fw.ipv4_pack(140_u8, 82_u8, 114_u8, 4_u8)
      imds_ip = fw.ipv4_pack(169_u8, 254_u8, 169_u8, 254_u8)
      evil_ip = fw.ipv4_pack(93_u8, 184_u8, 216_u8, 34_u8)

      # 1. Allowed TLS SNI -> forwarded via mock SidecarTransport
      gh_frame = build_eth_ipv4_tcp_frame(guest_ip, gh_ip, 50000_u16, 443_u16, build_tls_client_hello("api.github.com"))
      # 2. HTTP mock rule -> intercepted with 200 JSON without forwarding
      http_payload = str_bytes("POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 2\r\n\r\n{}")
      mock_frame = build_eth_ipv4_tcp_frame(guest_ip, evil_ip, 50001_u16, 80_u16, http_payload)
      # 3. IMDS blocked
      imds_frame = build_eth_ipv4_tcp_frame(guest_ip, imds_ip, 50002_u16, 80_u16, str_bytes("GET /latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"))
      # 4. Non-allowlisted SNI denied by default policy
      evil_frame = build_eth_ipv4_tcp_frame(guest_ip, evil_ip, 50003_u16, 443_u16, build_tls_client_hello("exfil.bad.example"))

      mut tr = mock(SidecarTransport) do |m|
        m.expect(:forward_frame!).with(gh_frame.size).once.and_return(true)
        m.expect(:inject_mock_reply!).with(200_u16).once.and_return(true)
      end

      expect(sidecar_dispatch(mut engine, mut tr, gh_frame, 1000_u64)).to_eq("allow:allow-gh")
      expect(sidecar_dispatch(mut engine, mut tr, mock_frame, 2000_u64)).to_eq("mock:mock-llm:200")
      expect(sidecar_dispatch(mut engine, mut tr, imds_frame, 3000_u64)).to_eq("deny:builtin:block_metadata")
      expect(sidecar_dispatch(mut engine, mut tr, evil_frame, 4000_u64)).to_eq("deny:default:deny")

      expect(engine.allowed_count).to_eq(1_u64)
      expect(engine.mocked_count).to_eq(1_u64)
      expect(engine.denied_count).to_eq(2_u64)
      expect(engine.audit_count).to_eq(4_u64)
      json_line = engine.audit_log[0_u64].to_json
      expect(json_line).to_include("\"action\":\"allow\"")
      expect(json_line).to_include("\"host\":\"api.github.com\"")
    end
  end
end

#[cfg(test)]
describe "NET-02: VhostUserNet Multi-Queue, Toeplitz RSS & Offloads (net_advanced.dm)" do
  it "validates up to 64 queue pairs, negotiates TSO/GSO/USO/CSUM dependencies, and routes via Toeplitz RSS" do
    expect(net_adv.vhost_net_queue_pairs_valid?(0_u16)).to_be_false
    expect(net_adv.vhost_net_queue_pairs_valid?(64_u16)).to_be_true
    expect(net_adv.vhost_net_queue_pairs_valid?(65_u16)).to_be_false
    expect(net_adv.vhost_net_total_queues(64_u16, true)).to_eq(129_u16)
    expect(net_adv.vhost_net_rx_queue_index(15_u16)).to_eq(30_u16)
    expect(net_adv.vhost_net_tx_queue_index(15_u16)).to_eq(31_u16)
    expect(net_adv.vhost_net_ctrl_queue_index(16_u16)).to_eq(32_u16)

    mut vnet = ok!(net_adv.VhostUserNet.create("/run/hyperion/vhost-net.sock", 16_u16, true))
    expect(vnet.total_queues).to_eq(33_u16)
    expect(vnet.offloads.host_tso4).to_be_true
    expect(vnet.offloads.host_uso).to_be_true
    expect(vnet.offloads.rss).to_be_true

    # Without CSUM, VirtIO 1.2 requires HOST_TSO4/HOST_USO to be cleared
    no_csum_driver = net_adv.VIRTIO_NET_F_HOST_TSO4 | net_adv.VIRTIO_NET_F_HOST_USO | net_adv.VIRTIO_NET_F_CTRL_VQ | net_adv.VIRTIO_NET_F_RSS
    off = vnet.negotiate!(no_csum_driver)
    expect(off.csum).to_be_false
    expect(off.host_tso4).to_be_false
    expect(off.host_uso).to_be_false
    expect(off.rss).to_be_true

    # Toeplitz RSS deterministic flow steering
    q1 = vnet.route_rx_flow!(0x0A00_020F_u32, 0x0101_0101_u32, 44123_u16, 443_u16, 1500_u64)
    q2 = vnet.route_rx_flow!(0x0A00_020F_u32, 0x0101_0101_u32, 44123_u16, 443_u16, 1500_u64)
    expect(q1).to_eq(q2)
    expect(q1 < 32_u16).to_be_true
    expect((q1 & 1_u16)).to_eq(0_u16) # RX queues are even indices
  end
end

#[cfg(test)]
describe "NET-03: Rootless passt/gvproxy Framing (net_advanced.dm)" do
  it "frames 4-byte BE headers with zero CAP_NET_ADMIN and handles split & coalesced stream reads" do
    mut backend = ok!(net_adv.RootlessNetBackend.create("/tmp/passt.sock", net_adv.RootlessBackendMode::PasstStream, 1500_u32))
    expect(backend.requires_cap_net_admin?).to_be_false

    # Build two valid 64-byte Ethernet frames
    mut f1 = Array[UInt8].new
    mut f2 = Array[UInt8].new
    i = 0_u64
    while i < 64_u64
      f1.push!(0x11_u8)
      f2.push!(0x22_u8)
      i += 1_u64
    end

    w1 = ok!(backend.encode_tx_frame!(f1))
    w2 = ok!(backend.encode_tx_frame!(f2))
    expect(w1.size).to_eq(68_u64)
    expect(read_u32_be(w1, 0_u64)).to_eq(64_u32)

    # Coalesce w1 + w2 and feed in two uneven chunks
    mut stream = Array[UInt8].new
    append_bytes!(mut stream, w1)
    append_bytes!(mut stream, w2)

    mut part1 = Array[UInt8].new
    mut part2 = Array[UInt8].new
    j = 0_u64
    while j < stream.size
      if j < 50_u64 then part1.push!(stream[j]) else part2.push!(stream[j]) end
      j += 1_u64
    end

    expect(ok!(backend.feed_rx_stream!(part1))).to_eq(0_u64)
    expect(ok!(backend.feed_rx_stream!(part2))).to_eq(2_u64)

    rx1 = some!(backend.pop_rx_frame!)
    rx2 = some!(backend.pop_rx_frame!)
    expect(rx1.size).to_eq(64_u64)
    expect(rx1[0_u64]).to_eq(0x11_u8)
    expect(rx2[0_u64]).to_eq(0x22_u8)

    # Undersized frame (<14B) is rejected
    expect(backend.encode_tx_frame!([1_u8, 2_u8, 3_u8]).err?).to_be_true
  end
end

#[cfg(test)]
describe "NET-04: AF_XDP UMEM Allocator & 4-Ring State Machine (net_advanced.dm)" do
  it "allocates/frees UMEM frames safely and drives Fill/RX/TX/Completion rings across wrap-around" do
    xsk_res = net_adv.AfXdpSocket.create("eth0", 0_u32, 16_u32, 4_u32, 4096_u32, true)
    expect(xsk_res.ok?).to_be_true
    mut xsk = ok!(xsk_res)
    expect(xsk.umem.free_frames).to_eq(16_u64)

    # Refill Fill ring (capacity 4)
    expect(xsk.refill_rx!(8_u32)).to_eq(4_u32)
    expect(xsk.umem.free_frames).to_eq(12_u64)

    # Kernel delivers 3 RX frames -> poll & forward to TX -> complete & reclaim
    expect(xsk.kernel_deliver_rx!(128_u32)).to_be_true
    expect(xsk.kernel_deliver_rx!(256_u32)).to_be_true
    expect(xsk.kernel_deliver_rx!(512_u32)).to_be_true

    o1 = xsk.poll_rx!
    o2 = xsk.poll_rx!
    o3 = xsk.poll_rx!
    expect(o1.some?).to_be_true
    expect(o2.some?).to_be_true
    expect(o3.some?).to_be_true
    if o1.some? && o2.some? && o3.some?
      z = net_adv.XdpDesc.new(addr: 0_u64, len: 0_u32, options: 0_u32)
      d1 = o1.unwrap_or(z)
      d2 = o2.unwrap_or(z)
      d3 = o3.unwrap_or(z)
      expect(d1.addr).to_eq(0_u64)
      expect(d2.addr).to_eq(4096_u64)
      expect(d3.addr).to_eq(8192_u64)
      expect(d1.len).to_eq(128_u32)
      expect(d2.len).to_eq(256_u32)
      expect(d3.len).to_eq(512_u32)

      expect(xsk.submit_tx!(d1.addr, d1.len)).to_be_true
      expect(xsk.submit_tx!(d2.addr, d2.len)).to_be_true
      expect(xsk.submit_tx!(d3.addr, d3.len)).to_be_true
      expect(xsk.kernel_complete_tx!).to_eq(3_u32)
      expect(xsk.reclaim_tx!).to_eq(3_u32)
      expect(xsk.umem.free_frames).to_eq(15_u64)

      # Double-free and misaligned address are rejected
      expect(xsk.umem.free_frame!(d1.addr)).to_be_false
      expect(xsk.umem.free_frame!(123_u64)).to_be_false
    end
  end
end

#[cfg(test)]
describe "NET-05: NIC Hotplug, 802.1Q VLAN, Token-Bucket QoS & SPAN (net_advanced.dm)" do
  it "manages dynamic NIC hotplug, VLAN tag/strip/filter, QoS shaping, and SPAN mirroring" do
    Factory.reset_sequences!
    f1 = Factory.build(NicFixture)
    f2 = Factory.build(NicFixture)

    mut reg = net_adv.NicHotplugRegistry.create
    n1 = net_adv.NicDevice.new(id: f1.id, pci_slot: f1.pci_slot, mac: f1.mac, queue_pairs: f1.queue_pairs, mtu: f1.mtu, vlan_id: f1.vlan_id, plugged: false)
    n2 = net_adv.NicDevice.new(id: f2.id, pci_slot: f2.pci_slot, mac: f2.mac, queue_pairs: f2.queue_pairs, mtu: f2.mtu, vlan_id: f2.vlan_id, plugged: false)

    expect(reg.attach!(n1).ok?).to_be_true
    expect(reg.attach!(n2).ok?).to_be_true
    expect(reg.attach!(n1).err?).to_be_true # duplicate rejected
    expect(reg.active_count).to_eq(2_u64)
    expect(reg.detach!(f1.id).ok?).to_be_true
    expect(reg.active_count).to_eq(1_u64)

    # IEEE 802.1Q VLAN tag & strip round-trip + filter
    base_eth = [0xAA_u8, 0xBB_u8, 0xCC_u8, 0xDD_u8, 0xEE_u8, 0xFF_u8, 0x11_u8, 0x22_u8, 0x33_u8, 0x44_u8, 0x55_u8, 0x66_u8, 0x08_u8, 0x00_u8, 0x45_u8, 0x00_u8]
    tagged = ok!(net_adv.vlan_tag_frame(base_eth, 5_u8, true, 402_u16))
    expect(tagged.size).to_eq(base_eth.size + 4_u64)
    expect(read_u16_be(tagged, 12_u64)).to_eq(0x8100_u16)

    stripped = some!(net_adv.vlan_strip_frame(tagged))
    expect(stripped.vid).to_eq(402_u16)
    expect(stripped.pcp).to_eq(5_u8)
    expect(stripped.dei).to_be_true
    expect(stripped.frame.size).to_eq(base_eth.size)

    mut vfilter = net_adv.VlanFilter.create
    vfilter.allow_vid!(402_u16)
    expect(vfilter.accepts?(402_u16)).to_be_true
    expect(vfilter.accepts?(999_u16)).to_be_false

    # Token-bucket QoS: 1000 B/s, burst 1500 B
    mut shaper = net_adv.TokenBucketShaper.create(1000_u64, 1500_u64, 0_u64)
    expect(shaper.consume!(1000_u64, 0_u64)).to_be_true
    expect(shaper.consume!(600_u64, 0_u64)).to_be_false # only 500 B left
    expect(shaper.consume!(1000_u64, 500_000_000_u64)).to_be_true # +500 B refilled -> 1000 B

    # SPAN port mirroring
    mut span = net_adv.SpanMirror.create(true, false, 16_u64)
    expect(span.mirror!(f2.id, net_adv.SpanDirection::Tx, base_eth, 100_u64)).to_be_true
    expect(span.mirror!(f2.id, net_adv.SpanDirection::Rx, base_eth, 200_u64)).to_be_false
    captured = span.drain!
    expect(captured.size).to_eq(1_u64)
    expect(captured[0_u64].nic_id).to_eq(f2.id)
  end
end

#[cfg(test)]
describe "NET-06: SR-IOV + VirtioNet Failover (net_advanced.dm)" do
  it "transitions Primary VF <-> Standby VirtIO cleanly across live migration and link loss" do
    mut no_standby = net_adv.SriovFailoverController.create("52:54:00:aa:bb:cc", net_adv.VIRTIO_NET_F_MAC)
    expect(no_standby.attach_primary_vf!("0000:04:00.1").err?).to_be_true

    mut ctrl = net_adv.SriovFailoverController.create("52:54:00:aa:bb:cc", net_adv.VIRTIO_NET_F_MAC | net_adv.VIRTIO_NET_F_STANDBY)
    expect(ctrl.attach_primary_vf!("0000:04:00.1").ok?).to_be_true
    expect(ctrl.primary_vf_bdf).to_eq("0000:04:00.1")

    # Begin live migration -> fails over to standby VirtIO-Net
    expect(ctrl.begin_live_migration!.ok?).to_be_true
    expect(ctrl.primary_vf_bdf).to_eq("")
    is_standby = match ctrl.active_dataplane
      when net_adv.FailoverDataplane::StandbyVirtio then true
      when _                                        then false
    end
    expect(is_standby).to_be_true

    # Complete migration on destination host -> reattaches new VF with identical MAC
    expect(ctrl.complete_migration_reattach!("0000:09:00.3").ok?).to_be_true
    expect(ctrl.primary_vf_bdf).to_eq("0000:09:00.3")
    is_primary = match ctrl.active_dataplane
      when net_adv.FailoverDataplane::PrimaryVf then true
      when _                                    then false
    end
    expect(is_primary).to_be_true

    # Unexpected VF link loss triggers automatic failover
    expect(ctrl.handle_vf_link_loss!).to_be_true
    expect(ctrl.transitions).to_eq(6_u64)
  end
end

#[cfg(test)]
describe "TRAP-02: Optional Embedded User-Mode SLiRP Stack (slirp.dm)" do
  it "handles ARP, ICMP Echo, DHCP 10.0.2.15/24, DNS stub, and NAT session lifecycle with valid checksums" do
    mut stack = slirp.SlirpStack.create
    stack.add_dns_record!("api.infinibay.internal", 0xC633_640A_u32) # 198.51.100.10
    guest_mac = [0x52_u8, 0x54_u8, 0x00_u8, 0xDE_u8, 0xAD_u8, 0x01_u8]

    # 1. ARP Who-Has 10.0.2.2 -> ARP Reply with gateway MAC
    arp_req = build_arp_request(guest_mac, slirp.SLIRP_GUEST_IP, slirp.SLIRP_GATEWAY_IP)
    match stack.process_guest_frame!(arp_req, 1000_u64)
      when slirp.SlirpAction::ReplyFrame(rep)
        expect(read_u16_be(rep, 20_u64)).to_eq(slirp.ARP_OP_REPLY)
        expect(read_u32_be(rep, 28_u64)).to_eq(slirp.SLIRP_GATEWAY_IP)
      when _ then assert(false)
    end
    expect(stack.arp_replies).to_eq(1_u64)

    # 2. ICMP Echo Request -> ICMP Echo Reply with verified IPv4 + ICMP checksums
    ping = build_icmp_echo_request(guest_mac, slirp.SLIRP_GUEST_IP, slirp.SLIRP_GATEWAY_IP, 42_u16)
    match stack.process_guest_frame!(ping, 2000_u64)
      when slirp.SlirpAction::ReplyFrame(rep)
        expect(slirp.verify_ipv4_checksum?(rep, 14_u64, 20_u64)).to_be_true
        expect(rep[34_u64]).to_eq(slirp.ICMP_ECHO_REPLY)
        expect(slirp.internet_checksum(rep, 34_u64, rep.size - 34_u64)).to_eq(0_u16)
      when _ then assert(false)
    end
    expect(stack.icmp_replies).to_eq(1_u64)

    # 3. DHCP DISCOVER -> OFFER, DHCP REQUEST -> ACK assigning 10.0.2.15/24
    disc = build_dhcp_frame(guest_mac, 0x1122_3344_u32, slirp.DHCP_MSG_DISCOVER)
    match stack.process_guest_frame!(disc, 3000_u64)
      when slirp.SlirpAction::ReplyFrame(rep)
        expect(slirp.verify_ipv4_checksum?(rep, 14_u64, 20_u64)).to_be_true
        # YIADDR at eth(14) + ip(20) + udp(8) + 16 = 58
        expect(read_u32_be(rep, 58_u64)).to_eq(slirp.SLIRP_GUEST_IP)
      when _ then assert(false)
    end
    req = build_dhcp_frame(guest_mac, 0x1122_3344_u32, slirp.DHCP_MSG_REQUEST)
    match stack.process_guest_frame!(req, 4000_u64)
      when slirp.SlirpAction::ReplyFrame(rep)
        expect(read_u32_be(rep, 58_u64)).to_eq(slirp.SLIRP_GUEST_IP)
      when _ then assert(false)
    end
    expect(stack.dhcp_offers).to_eq(1_u64)
    expect(stack.dhcp_acks).to_eq(1_u64)

    # 4. Embedded DNS stub: known A-record & unknown NXDOMAIN
    q_ok = build_dns_query_frame(guest_mac, 0xABCD_u16, ["api".to_string, "infinibay".to_string, "internal".to_string])
    match stack.process_guest_frame!(q_ok, 5000_u64)
      when slirp.SlirpAction::ReplyFrame(rep)
        expect(slirp.verify_ipv4_checksum?(rep, 14_u64, 20_u64)).to_be_true
        dns_off = 42_u64
        expect(read_u16_be(rep, dns_off)).to_eq(0xABCD_u16)
        expect(read_u16_be(rep, dns_off + 2_u64)).to_eq(0x8180_u16) # NOERROR
        expect(read_u16_be(rep, dns_off + 6_u64)).to_eq(1_u16)      # ANCOUNT=1
        expect(read_u32_be(rep, rep.size - 4_u64)).to_eq(0xC633_640A_u32)
      when _ then assert(false)
    end

    q_nx = build_dns_query_frame(guest_mac, 0xBEEF_u16, ["unknown".to_string, "local".to_string])
    match stack.process_guest_frame!(q_nx, 6000_u64)
      when slirp.SlirpAction::ReplyFrame(rep)
        expect(read_u16_be(rep, 44_u64)).to_eq(0x8183_u16) # NXDOMAIN
      when _ then assert(false)
    end

    # 5. NAT Session Table (outbound TCP/UDP translation, inbound lookup, expiry GC)
    tcp_out = build_eth_ipv4_tcp_frame(slirp.SLIRP_GUEST_IP, 0x0808_0808_u32, 51234_u16, 443_u16, Array[UInt8].new)
    mut ext_port = 0_u16
    match stack.process_guest_frame!(tcp_out, 10_000_000_000_u64)
      when slirp.SlirpAction::NatOutbound(_, ep, rip, rport)
        ext_port = ep
        expect(slirp.nat_port_valid?(ep)).to_be_true
        expect(rip).to_eq(0x0808_0808_u32)
        expect(rport).to_eq(443_u16)
      when _ then assert(false)
    end

    inbound = some!(stack.nat.lookup_inbound!(slirp.NatProto::Tcp, ext_port, 20_000_000_000_u64))
    expect(inbound.guest_port).to_eq(51234_u16)
    expect(inbound.rx_packets).to_eq(1_u64)

    # GC after timeout (60s) evicts idle session
    expect(stack.nat.gc_expired!(100_000_000_000_u64)).to_eq(1_u64)
    expect(stack.nat.active_count).to_eq(0_u64)
  end
end

#[cfg(test)]
describe "WAVE-A LIVE: Real Linux AF_UNIX socketpair Packet Pumps (NET-01, NET-03, TRAP-02)" do
  it "transports 4-byte BE length-prefixed Ethernet frames over real kernel AF_UNIX socketpair" do
    (peer_a, peer_b) = ok!(net_adv.LiveRootlessSocket.socketpair(1500_u32))
    expect(peer_a.valid?).to_be_true
    expect(peer_b.valid?).to_be_true

    # Empty non-blocking read returns None (EAGAIN)
    expect(ok!(peer_b.recv_frame!).none?).to_be_true

    # Send 2 back-to-back Ethernet frames over real kernel socketpair
    mut f1 = Array[UInt8].new
    mut f2 = Array[UInt8].new
    i = 0_u64
    while i < 60_u64
      f1.push!(0xA5_u8)
      f2.push!(0x5A_u8)
      i += 1_u64
    end
    expect(ok!(peer_a.send_frame!(f1))).to_eq(60_u64)
    expect(ok!(peer_a.send_frame!(f2))).to_eq(60_u64)

    r1 = some!(ok!(peer_b.recv_frame!))
    r2 = some!(ok!(peer_b.recv_frame!))
    expect(r1.size).to_eq(60_u64)
    expect(r1[0_u64]).to_eq(0xA5_u8)
    expect(r2.size).to_eq(60_u64)
    expect(r2[0_u64]).to_eq(0x5A_u8)

    peer_a.close!
    peer_b.close!
  end

  it "pumps real TLS, IMDS, RFC1918, and HTTP mock Ethernet frames through L7FirewallEngine over AF_UNIX socketpairs" do
    (guest_end, fw_guest_end) = ok!(net_adv.LiveRootlessSocket.socketpair(1500_u32))
    (fw_up_end, upstream_end) = ok!(net_adv.LiveRootlessSocket.socketpair(1500_u32))

    mut engine = fw.L7FirewallEngine.create(
      default_policy: fw.DefaultPolicy::DefaultDeny,
      block_rfc1918: true,
      block_metadata: true,
      block_loopback: true
    )
    engine.add_rule!(fw.FirewallRule.allow_domain("allow-gh", "*.github.com", 443_u16))
    engine.add_mock_rule!(fw.HttpMockRule.json_mock(
      "mock-llm",
      "POST",
      "api.openai.com",
      "/v1/chat/completions",
      200_u16,
      "{\"live_socket\":true}"
    ))

    guest_ip = fw.ipv4_pack(10_u8, 0_u8, 2_u8, 15_u8)
    gh_ip = fw.ipv4_pack(140_u8, 82_u8, 114_u8, 4_u8)
    imds_ip = fw.ipv4_pack(169_u8, 254_u8, 169_u8, 254_u8)
    rfc1918_ip = fw.ipv4_pack(10_u8, 0_u8, 0_u8, 5_u8)
    pub_ip = fw.ipv4_pack(93_u8, 184_u8, 216_u8, 34_u8)

    # 1. Allowed TLS SNI -> forwarded to real upstream AF_UNIX peer
    gh_frame = build_eth_ipv4_tcp_frame(guest_ip, gh_ip, 40001_u16, 443_u16, build_tls_client_hello("api.github.com"))
    _ = ok!(guest_end.send_frame!(gh_frame))
    match ok!(engine.pump_once!(mut fw_guest_end, mut fw_up_end, 1000_u64))
      when fw.FirewallPumpOutcome::Forwarded(rule_id, nbytes)
        expect(rule_id).to_eq("allow-gh")
        expect(nbytes).to_eq(gh_frame.size)
      when _ then assert(false)
    end
    up_rx = some!(ok!(upstream_end.recv_frame!))
    expect(up_rx.size).to_eq(gh_frame.size)

    # 2. IMDS blocked -> zero bytes arrive at upstream peer
    imds_frame = build_eth_ipv4_tcp_frame(guest_ip, imds_ip, 40002_u16, 80_u16, str_bytes("GET /latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"))
    _ = ok!(guest_end.send_frame!(imds_frame))
    match ok!(engine.pump_once!(mut fw_guest_end, mut fw_up_end, 2000_u64))
      when fw.FirewallPumpOutcome::Blocked(rule_id, _)
        expect(rule_id).to_eq("builtin:block_metadata")
      when _ then assert(false)
    end
    expect(ok!(upstream_end.recv_frame!).none?).to_be_true

    # 3. RFC1918 blocked -> zero bytes arrive at upstream peer
    priv_frame = build_eth_ipv4_tcp_frame(guest_ip, rfc1918_ip, 40003_u16, 443_u16, build_tls_client_hello("internal.corp"))
    _ = ok!(guest_end.send_frame!(priv_frame))
    match ok!(engine.pump_once!(mut fw_guest_end, mut fw_up_end, 3000_u64))
      when fw.FirewallPumpOutcome::Blocked(rule_id, _)
        expect(rule_id).to_eq("builtin:block_rfc1918")
      when _ then assert(false)
    end
    expect(ok!(upstream_end.recv_frame!).none?).to_be_true

    # 4. Deterministic HTTP mock -> reply Ethernet/IPv4/TCP frame written back to guest over real AF_UNIX socket
    mock_req = build_eth_ipv4_tcp_frame(guest_ip, pub_ip, 40004_u16, 80_u16, str_bytes("POST /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\nContent-Length: 2\r\n\r\n{}"))
    _ = ok!(guest_end.send_frame!(mock_req))
    match ok!(engine.pump_once!(mut fw_guest_end, mut fw_up_end, 4000_u64))
      when fw.FirewallPumpOutcome::MockReplied(rule_id, status, _)
        expect(rule_id).to_eq("mock-llm")
        expect(status).to_eq(200_u16)
      when _ then assert(false)
    end
    # Guest reads the synthetic HTTP/1.1 200 JSON reply frame directly from its kernel socket!
    guest_reply = some!(ok!(guest_end.recv_frame!))
    expect(guest_reply.size > 54_u64).to_be_true
    mut reply_text = String.new
    ri = 54_u64
    while ri < guest_reply.size
      reply_text.push_byte!(guest_reply[ri])
      ri += 1_u64
    end
    expect(reply_text).to_include("HTTP/1.1 200 OK")
    expect(reply_text).to_include("{\"live_socket\":true}")
    expect(ok!(upstream_end.recv_frame!).none?).to_be_true
  end

  it "pumps real ARP, ICMP Echo, DHCP DISCOVER->OFFER, and DNS A-query frames through SlirpStack over AF_UNIX socketpair" do
    (guest_end, slirp_end) = ok!(net_adv.LiveRootlessSocket.socketpair(1500_u32))
    mut stack = slirp.SlirpStack.create
    stack.add_dns_record!("api.infinibay.internal", 0xC633_640A_u32)
    guest_mac = [0x52_u8, 0x54_u8, 0x00_u8, 0xCA_u8, 0xFE_u8, 0x01_u8]

    # 1. Live ARP over AF_UNIX
    _ = ok!(guest_end.send_frame!(build_arp_request(guest_mac, slirp.SLIRP_GUEST_IP, slirp.SLIRP_GATEWAY_IP)))
    match ok!(stack.pump_once!(mut slirp_end, 1000_u64))
      when slirp.SlirpPumpOutcome::Replied(n) then expect(n >= 42_u64).to_be_true
      when _ then assert(false)
    end
    arp_rep = some!(ok!(guest_end.recv_frame!))
    expect(read_u16_be(arp_rep, 20_u64)).to_eq(slirp.ARP_OP_REPLY)
    expect(read_u32_be(arp_rep, 28_u64)).to_eq(slirp.SLIRP_GATEWAY_IP)

    # 2. Live ICMP Echo over AF_UNIX
    _ = ok!(guest_end.send_frame!(build_icmp_echo_request(guest_mac, slirp.SLIRP_GUEST_IP, slirp.SLIRP_GATEWAY_IP, 99_u16)))
    match ok!(stack.pump_once!(mut slirp_end, 2000_u64))
      when slirp.SlirpPumpOutcome::Replied(_) then nil
      when _ then assert(false)
    end
    icmp_rep = some!(ok!(guest_end.recv_frame!))
    expect(slirp.verify_ipv4_checksum?(icmp_rep, 14_u64, 20_u64)).to_be_true
    expect(icmp_rep[34_u64]).to_eq(slirp.ICMP_ECHO_REPLY)
    expect(slirp.internet_checksum(icmp_rep, 34_u64, icmp_rep.size - 34_u64)).to_eq(0_u16)

    # 3. Live DHCP DISCOVER -> OFFER over AF_UNIX
    _ = ok!(guest_end.send_frame!(build_dhcp_frame(guest_mac, 0x5566_7788_u32, slirp.DHCP_MSG_DISCOVER)))
    match ok!(stack.pump_once!(mut slirp_end, 3000_u64))
      when slirp.SlirpPumpOutcome::Replied(_) then nil
      when _ then assert(false)
    end
    dhcp_offer = some!(ok!(guest_end.recv_frame!))
    expect(slirp.verify_ipv4_checksum?(dhcp_offer, 14_u64, 20_u64)).to_be_true
    expect(read_u32_be(dhcp_offer, 58_u64)).to_eq(slirp.SLIRP_GUEST_IP)

    # 4. Live DNS A-query over AF_UNIX
    _ = ok!(guest_end.send_frame!(build_dns_query_frame(guest_mac, 0x4321_u16, ["api".to_string, "infinibay".to_string, "internal".to_string])))
    match ok!(stack.pump_once!(mut slirp_end, 4000_u64))
      when slirp.SlirpPumpOutcome::Replied(_) then nil
      when _ then assert(false)
    end
    dns_rep = some!(ok!(guest_end.recv_frame!))
    expect(slirp.verify_ipv4_checksum?(dns_rep, 14_u64, 20_u64)).to_be_true
    expect(read_u16_be(dns_rep, 42_u64)).to_eq(0x4321_u16)
    expect(read_u32_be(dns_rep, dns_rep.size - 4_u64)).to_eq(0xC633_640A_u32)
  end
end

# ============================================================================
# Phase 1 Hardened NetPipeline Security, Anti-Spoofing, Conntrack, IPv6 & Quotas
# ============================================================================

def build_ipv6_tcp_frame(
  src_mac: Array[UInt8],
  dst_hi: UInt64,
  dst_lo: UInt64,
  dst_port: UInt16,
  next_hdr: UInt8 = 6_u8
) -> Array[UInt8]
  mut f = Array[UInt8].new
  # dst MAC (6) + src MAC (6) + EtherType IPv6 (0x86DD)
  i = 0_u64
  while i < 6_u64
    f.push!(0x02_u8)
    i += 1_u64
  end
  j = 0_u64
  while j < 6_u64
    f.push!(src_mac[j])
    j += 1_u64
  end
  push_u16_be!(mut f, 0x86DD_u16)
  # IPv6 header (40B): version(4)|tc|flow, payload_len(20), next_hdr, hop_limit
  f.push!(0x60_u8)
  f.push!(0_u8)
  f.push!(0_u8)
  f.push!(0_u8)
  push_u16_be!(mut f, 20_u16)
  f.push!(next_hdr)
  f.push!(64_u8)
  # src IPv6 (16B): 2001:db8::1
  push_u32_be!(mut f, 0x2001_0DB8_u32)
  push_u32_be!(mut f, 0_u32)
  push_u32_be!(mut f, 0_u32)
  push_u32_be!(mut f, 1_u32)
  # dst IPv6 (16B)
  push_u32_be!(mut f, ((dst_hi >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
  push_u32_be!(mut f, (dst_hi & 0xFFFF_FFFF_u64).to_u32)
  push_u32_be!(mut f, ((dst_lo >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
  push_u32_be!(mut f, (dst_lo & 0xFFFF_FFFF_u64).to_u32)
  # TCP header (20B)
  push_u16_be!(mut f, 50000_u16)
  push_u16_be!(mut f, dst_port)
  push_u32_be!(mut f, 1_u32)
  push_u32_be!(mut f, 0_u32)
  f.push!(0x50_u8)
  f.push!(0x02_u8) # SYN
  push_u16_be!(mut f, 65535_u16)
  push_u16_be!(mut f, 0_u16)
  push_u16_be!(mut f, 0_u16)
  f
end

describe "Hardened NetPipeline: Anti-Spoofing, IPv6, Conntrack, Anti-DoS, DNS/QUIC & Quotas" do
  it "enforces L2/L3 anti-spoofing (MAC, IP, ARP, rogue DHCP) and blocks non-allowlisted EtherTypes & QinQ" do
    vm_mac = [0x52_u8, 0x54_u8, 0x00_u8, 0x11_u8, 0x22_u8, 0x33_u8]
    bad_mac = [0x52_u8, 0x54_u8, 0x00_u8, 0xDE_u8, 0xAD_u8, 0x99_u8]
    vm_ip = fw.ipv4_pack(10_u8, 10_u8, 100_u8, 15_u8)
    other_ip = fw.ipv4_pack(10_u8, 10_u8, 100_u8, 99_u8)
    pub_ip = fw.ipv4_pack(93_u8, 184_u8, 216_u8, 34_u8)

    mut engine = fw.L7FirewallEngine.create(default_policy: fw.DefaultPolicy::DefaultAllow, block_rfc1918: false)
    engine.set_anti_spoof!(fw.AntiSpoofConfig.strict(vm_mac, vm_ip))

    # 1. Spoofed source MAC -> denied
    mut f_mac = build_eth_ipv4_tcp_frame(vm_ip, pub_ip, 50000_u16, 443_u16, Array[UInt8].new)
    i = 0_u64
    while i < 6_u64
      f_mac[6_u64 + i] = bad_mac[i]
      i += 1_u64
    end
    match engine.evaluate_ethernet_frame!(f_mac, 100_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:mac_spoof")
      when _ then assert(false)
    end

    # 2. Spoofed source IP -> denied
    mut f_ip = build_eth_ipv4_tcp_frame(other_ip, pub_ip, 50000_u16, 443_u16, Array[UInt8].new)
    i = 0_u64
    while i < 6_u64
      f_ip[6_u64 + i] = vm_mac[i]
      i += 1_u64
    end
    match engine.evaluate_ethernet_frame!(f_ip, 200_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:ip_spoof")
      when _ then assert(false)
    end

    # 3. Spoofed ARP sender IP -> denied; valid ARP -> allowed
    bad_arp = build_arp_request(vm_mac, other_ip, fw.ipv4_pack(10_u8, 10_u8, 100_u8, 1_u8))
    match engine.evaluate_ethernet_frame!(bad_arp, 300_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:arp_spoof")
      when _ then assert(false)
    end
    good_arp = build_arp_request(vm_mac, vm_ip, fw.ipv4_pack(10_u8, 10_u8, 100_u8, 1_u8))
    match engine.evaluate_ethernet_frame!(good_arp, 400_u64)
      when fw.FirewallDecision::Allow(rid) then expect(rid).to_eq("l2:arp_valid")
      when _ then assert(false)
    end

    # 4. Rogue DHCP Offer from guest -> denied; legitimate DHCP Discover -> allowed
    rogue_dhcp = build_dhcp_frame(vm_mac, 0x1234_u32, slirp.DHCP_MSG_OFFER)
    match engine.evaluate_ethernet_frame!(rogue_dhcp, 500_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:rogue_dhcp")
      when _ then assert(false)
    end
    good_dhcp = build_dhcp_frame(vm_mac, 0x1234_u32, slirp.DHCP_MSG_DISCOVER)
    match engine.evaluate_ethernet_frame!(good_dhcp, 600_u64)
      when fw.FirewallDecision::Allow(_) then nil
      when _ then assert(false)
    end

    # 5. Unknown EtherType (0x88CC LLDP) & QinQ (0x88A8) -> denied
    mut f_lldp = build_eth_ipv4_tcp_frame(vm_ip, pub_ip, 50000_u16, 443_u16, Array[UInt8].new)
    i = 0_u64
    while i < 6_u64
      f_lldp[6_u64 + i] = vm_mac[i]
      i += 1_u64
    end
    f_lldp[12_u64] = 0x88_u8
    f_lldp[13_u64] = 0xCC_u8
    match engine.evaluate_ethernet_frame!(f_lldp, 700_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:ethertype_denied")
      when _ then assert(false)
    end
    f_lldp[12_u64] = 0x88_u8
    f_lldp[13_u64] = 0xA8_u8
    match engine.evaluate_ethernet_frame!(f_lldp, 800_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:vlan_qinq_blocked")
      when _ then assert(false)
    end

    # 6. IPv4 fragment (MF=1) -> denied
    mut f_frag = build_eth_ipv4_tcp_frame(vm_ip, pub_ip, 50000_u16, 443_u16, Array[UInt8].new)
    i = 0_u64
    while i < 6_u64
      f_frag[6_u64 + i] = vm_mac[i]
      i += 1_u64
    end
    f_frag[20_u64] = 0x20_u8 # MF bit set
    match engine.evaluate_ethernet_frame!(f_frag, 900_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:ipv4_fragment_blocked")
      when _ then assert(false)
    end
  end

  it "filters IPv6 private/metadata/v4-mapped/fragment bypasses and evaluates IPv6 CIDR rules" do
    vm_mac = [0x52_u8, 0x54_u8, 0x00_u8, 0xAA_u8, 0xBB_u8, 0xCC_u8]
    mut engine = fw.L7FirewallEngine.create(default_policy: fw.DefaultPolicy::DefaultDeny)
    engine.add_ipv6_rule!(fw.Ipv6FirewallRule.allow_cidr("allow-v6-pub", 0x2606_4700_0000_0000_u64, 0_u64, 32_u32, fw.PROTO_TCP, 443_u16, 443_u16))

    # IPv6 loopback ::1 -> blocked
    match engine.evaluate_ethernet_frame!(build_ipv6_tcp_frame(vm_mac, 0_u64, 1_u64, 443_u16), 100_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:block_ipv6_loopback")
      when _ then assert(false)
    end
    # IPv6 metadata fd00:ec2::254 -> blocked
    match engine.evaluate_ethernet_frame!(build_ipv6_tcp_frame(vm_mac, 0xFD00_0EC2_0000_0000_u64, 0x254_u64, 80_u16), 200_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:block_ipv6_metadata")
      when _ then assert(false)
    end
    # IPv4-mapped ::ffff:169.254.169.254 -> blocked
    match engine.evaluate_ethernet_frame!(build_ipv6_tcp_frame(vm_mac, 0_u64, 0x0000_FFFF_A9FE_A9FE_u64, 80_u16), 300_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:block_ipv6_v4mapped")
      when _ then assert(false)
    end
    # IPv6 fragment extension header (next_hdr = 44) -> blocked
    match engine.evaluate_ethernet_frame!(build_ipv6_tcp_frame(vm_mac, 0x2606_4700_0000_0000_u64, 1_u64, 443_u16, 44_u8), 400_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:ipv6_fragment_blocked")
      when _ then assert(false)
    end
    # Allowed public IPv6 CIDR 2606:4700::/32 port 443 -> allowed
    match engine.evaluate_ethernet_frame!(build_ipv6_tcp_frame(vm_mac, 0x2606_4700_0000_0000_u64, 0x1111_u64, 443_u16), 500_u64)
      when fw.FirewallDecision::Allow(rid) then expect(rid).to_eq("allow-v6-pub")
      when _ then assert(false)
    end
  end

  it "tracks stateful Conntrack flows, blocks unsolicited RX, enforces QUIC/DNS, Quotas, RateLimits & JSON escaping" do
    vm_ip = fw.ipv4_pack(198_u8, 51_u8, 100_u8, 10_u8)
    pub_ip = fw.ipv4_pack(93_u8, 184_u8, 216_u8, 34_u8)
    mut engine = fw.L7FirewallEngine.create(default_policy: fw.DefaultPolicy::DefaultDeny, max_audit_entries: 4_u64)
    engine.set_strict_l7_guards!(true, true, true)
    engine.add_rule!(fw.FirewallRule.allow_cidr("allow-pub-443", pub_ip, 32_u32, fw.PROTO_TCP, 443_u16, 443_u16))
    engine.add_rule!(fw.FirewallRule.allow_domain("allow-dns", "api.example.com", 53_u16))

    # 1. Outbound TCP allowed -> tracked in Conntrack -> inbound reply allowed; unsolicited RX denied
    tx_f = build_eth_ipv4_tcp_frame(vm_ip, pub_ip, 51000_u16, 443_u16, Array[UInt8].new)
    match engine.evaluate_ethernet_frame!(tx_f, 1_000_000_u64)
      when fw.FirewallDecision::Allow(rid) then expect(rid).to_eq("allow-pub-443")
      when _ then assert(false)
    end
    rx_reply = build_eth_ipv4_tcp_frame(pub_ip, vm_ip, 443_u16, 51000_u16, Array[UInt8].new)
    match engine.evaluate_rx_frame!(rx_reply, 2_000_000_u64)
      when fw.FirewallDecision::Allow(rid) then expect(rid).to_eq("conntrack:established")
      when _ then assert(false)
    end
    rx_unsolicited = build_eth_ipv4_tcp_frame(pub_ip, vm_ip, 9999_u16, 22_u16, Array[UInt8].new)
    match engine.evaluate_rx_frame!(rx_unsolicited, 3_000_000_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("rx:default_deny")
      when _ then assert(false)
    end

    # 2. QUIC UDP/443 blocked when strict L7 enabled
    quic_pkt = fw.PacketInspection.new(
      src_ip: vm_ip, dst_ip: pub_ip, src_port: 52000_u16, dst_port: 443_u16,
      proto: fw.PROTO_UDP, payload: [0xC0_u8, 0_u8, 0_u8, 0_u8, 1_u8, 0_u8, 0_u8], total_bytes: 1200_u64
    )
    match engine.evaluate_packet!(quic_pkt, 4_000_000_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("builtin:block_quic")
      when _ then assert(false)
    end

    # 3. Cumulative Transfer Quotas (TX + RX + reset)
    engine.set_quota!(fw.NetworkQuotaGuard.configure(tx_limit_bytes: 120_u64, rx_limit_bytes: 120_u64, total_limit_bytes: 200_u64))
    match engine.evaluate_ethernet_frame!(tx_f, 5_000_000_u64) # 54 bytes used
      when fw.FirewallDecision::Allow(_) then nil
      when _ then assert(false)
    end
    match engine.evaluate_ethernet_frame!(tx_f, 6_000_000_u64) # 108 bytes used
      when fw.FirewallDecision::Allow(_) then nil
      when _ then assert(false)
    end
    match engine.evaluate_ethernet_frame!(tx_f, 7_000_000_u64) # 162 > 120 -> quota drop!
      when fw.FirewallDecision::Deny(rid, reason)
        expect(rid).to_eq("builtin:quota")
        expect(reason).to_eq("quota_tx_exceeded")
      when _ then assert(false)
    end
    engine.reset_quota_usage!
    match engine.evaluate_ethernet_frame!(tx_f, 8_000_000_u64)
      when fw.FirewallDecision::Allow(_) then nil
      when _ then assert(false)
    end

    # 4. O(1) Ring-Buffer Audit Log cap + JSON escaping
    expect(engine.audit_count).to_eq(4_u64)
    expect(fw.json_escape("a\"b\\c\nd")).to_eq("a\\\"b\\\\c\\nd")
    tail = engine.audit_tail_json(2_u64)
    expect(tail.size).to_eq(2_u64)

    # 5. Atomic hot-reload via replace_rules!
    engine.replace_rules!(Array[fw.FirewallRule].new, fw.DefaultPolicy::DefaultDeny)
    match engine.evaluate_ethernet_frame!(tx_f, 9_000_000_u64)
      when fw.FirewallDecision::Deny(rid, _) then expect(rid).to_eq("default:deny")
      when _ then assert(false)
    end
  end
end
