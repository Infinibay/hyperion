# Hyperion — Networking, Firewall, SLIRP, HyperNet & vhost-user Comprehensive Test Suite
#
# Covers:
#   - src/net_firewall.dm : Verified CIDR/IPv6/quota/ring math, TLS SNI / HTTP / DNS / QUIC / DHCP
#                           parsers, AntiSpoof, Conntrack, RateLimitGuard, NetworkQuotaGuard,
#                           L7FirewallEngine (domain/CIDR/IPv6/RFC1918/metadata/HTTP mock + audit)
#   - src/net_advanced.dm : Verified vhost-net/RSS/passt/XDP/VLAN kernels, ToeplitzRss, VhostUserNet,
#                           RootlessNetBackend + LiveRootlessSocket socketpair, AfXdpSocket+UMEM,
#                           NicHotplugRegistry, VLAN tag/strip/filter, TokenBucketShaper,
#                           SpanMirror, SriovFailoverController
#   - src/slirp.dm        : Verified checksum/IHL/subnet/NAT kernels, IPv4/UDP/TCP parsing & framing,
#                           NatTable outbound/inbound/GC, SlirpStack (ARP, ICMP, DHCP, DNS, UDP NAT,
#                           pump_once! over LiveRootlessSocket)
#   - src/net_pipeline.dm : parse_ipv4_str, VmNetPipeline passthrough & create_for_vm (embedded DHCP,
#                           anti-spoof drop, firewall rules, hot_reload_rules!, update_quota!,
#                           update_rate_limits!, process_rx_frame!, stats_json)
#   - src/hypernet.dm     : Verified queue/ring/slab/BAR0 math, HnetSpscRing, HyperNetDevice BAR0
#                           MMIO, slab write, TX submit & drain with VmNetPipeline, RX deliver/pop
#   - src/vhost_user.dm   : Verified header/frame/mem/fd/vring/config math, VhostUserHeader,
#                           ScmRightsFdTable, VhostUserFrame, VhostUserBlkConfig, full
#                           VhostUserBlkClient <-> VhostUserBlkServerStub handshake, generic
#                           transport helpers, LiveVhostUserSocket SCM_RIGHTS memfd passing

module HyperionNetworkingTest

import std.test as test
import src.net_firewall as fw
import src.net_advanced as net_adv
import src.slirp as slirp
import src.net_pipeline as pipe
import src.hypernet as hnet
import src.vhost_user as vu

def make_mac(b0: UInt8, b1: UInt8, b2: UInt8, b3: UInt8, b4: UInt8, b5: UInt8) -> Array[UInt8]
  m = Array[UInt8].new
  m.push!(b0)
  m.push!(b1)
  m.push!(b2)
  m.push!(b3)
  m.push!(b4)
  m.push!(b5)
  m
end

def push_be16!(mut b: Array[UInt8], v: UInt16)
  b.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
  b.push!((v & 0xFF_u16).to_u8)
end

def push_be32!(mut b: Array[UInt8], v: UInt32)
  b.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
  b.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  b.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  b.push!((v & 0xFF_u32).to_u8)
end

def make_bytes_from_str(s: StrView) -> Array[UInt8]
  out = Array[UInt8].new
  b = s.as_bytes
  i = 0_u64
  while i < b.size
    out.push!(b[i])
    i += 1_u64
  end
  out
end

def build_tls_client_hello_sni(hostname: StrView) -> Array[UInt8]
  host_b = hostname.as_bytes
  hlen = host_b.size.to_u16
  # SNI extension: type(2)=0x0000, ext_len(2)=hlen+5, list_len(2)=hlen+3, name_type(1)=0, name_len(2)=hlen, name
  mut ext = Array[UInt8].new
  push_be16!(mut ext, 0x0000_u16)
  push_be16!(mut ext, hlen + 5_u16)
  push_be16!(mut ext, hlen + 3_u16)
  ext.push!(0_u8)
  push_be16!(mut ext, hlen)
  i = 0_u64
  while i < host_b.size
    ext.push!(host_b[i])
    i += 1_u64
  end

  # ClientHello body: version(2) + random(32) + sid_len(1)=0 + cs_len(2)=2 + cs(2) + comp_len(1)=1 + comp(1)=0 + exts_len(2) + ext
  mut ch = Array[UInt8].new
  ch.push!(0x03_u8)
  ch.push!(0x03_u8)
  r = 0_u64
  while r < 32_u64
    ch.push!(0x11_u8)
    r += 1_u64
  end
  ch.push!(0_u8) # session id len
  push_be16!(mut ch, 2_u16)
  push_be16!(mut ch, 0x1301_u16) # TLS_AES_128_GCM_SHA256
  ch.push!(1_u8) # compression len
  ch.push!(0_u8)
  push_be16!(mut ch, ext.size.to_u16)
  j = 0_u64
  while j < ext.size
    ch.push!(ext[j])
    j += 1_u64
  end

  # Handshake header: type=1 (ClientHello) + 3-byte len
  mut hs = Array[UInt8].new
  hs.push!(0x01_u8)
  ch_len = ch.size.to_u32
  hs.push!(((ch_len >> 16_u32) & 0xFF_u32).to_u8)
  hs.push!(((ch_len >> 8_u32) & 0xFF_u32).to_u8)
  hs.push!((ch_len & 0xFF_u32).to_u8)
  k = 0_u64
  while k < ch.size
    hs.push!(ch[k])
    k += 1_u64
  end

  # TLS record header: type=0x16 (Handshake), ver=0x0301, len=hs.size
  mut rec = Array[UInt8].new
  rec.push!(0x16_u8)
  rec.push!(0x03_u8)
  rec.push!(0x01_u8)
  push_be16!(mut rec, hs.size.to_u16)
  m = 0_u64
  while m < hs.size
    rec.push!(hs[m])
    m += 1_u64
  end
  rec
end

def build_dhcp_discover_payload(client_mac: Array[UInt8]) -> Array[UInt8]
  mut p = Array[UInt8].new
  p.resize!(244_u64)
  p[0] = 1_u8 # BOOTREQUEST
  p[1] = 1_u8 # Ethernet
  p[2] = 6_u8 # hlen
  # xid
  p[4] = 0x12_u8
  p[5] = 0x34_u8
  p[6] = 0x56_u8
  p[7] = 0x78_u8
  # chaddr at offset 28
  i = 0_u64
  while i < 6_u64
    p[28_u64 + i] = client_mac[i]
    i += 1_u64
  end
  # Magic cookie 99.130.83.99 at offset 236
  p[236] = 99_u8
  p[237] = 130_u8
  p[238] = 83_u8
  p[239] = 99_u8
  # Option 53: DHCP Discover (1)
  p[240] = 53_u8
  p[241] = 1_u8
  p[242] = 1_u8
  p[243] = 255_u8 # End
  p
end

def build_dns_query_payload(tx_id: UInt16, labels: Array[String]) -> Array[UInt8]
  mut p = Array[UInt8].new
  push_be16!(mut p, tx_id)
  push_be16!(mut p, 0x0100_u16) # standard query RD=1
  push_be16!(mut p, 1_u16)      # qdcount=1
  push_be16!(mut p, 0_u16)
  push_be16!(mut p, 0_u16)
  push_be16!(mut p, 0_u16)
  i = 0_u64
  while i < labels.size
    lb = labels[i].as_bytes
    p.push!(lb.size.to_u8)
    j = 0_u64
    while j < lb.size
      p.push!(lb[j])
      j += 1_u64
    end
    i += 1_u64
  end
  p.push!(0_u8) # root
  push_be16!(mut p, 1_u16) # QTYPE=A
  push_be16!(mut p, 1_u16) # QCLASS=IN
  p
end

def build_arp_request_frame(src_mac: Array[UInt8], src_ip: UInt32, target_ip: UInt32) -> Array[UInt8]
  mut f = Array[UInt8].new
  # Ethernet header: dst=broadcast, src=src_mac, ethertype=0x0806
  i = 0_u64
  while i < 6_u64
    f.push!(0xFF_u8)
    i += 1_u64
  end
  j = 0_u64
  while j < 6_u64
    f.push!(src_mac[j])
    j += 1_u64
  end
  push_be16!(mut f, slirp.ETH_TYPE_ARP)
  # ARP payload (28 bytes)
  push_be16!(mut f, 1_u16)       # HTYPE Ethernet
  push_be16!(mut f, 0x0800_u16)  # PTYPE IPv4
  f.push!(6_u8)
  f.push!(4_u8)
  push_be16!(mut f, 1_u16)       # OPER Request
  k = 0_u64
  while k < 6_u64
    f.push!(src_mac[k])
    k += 1_u64
  end
  push_be32!(mut f, src_ip)
  z = 0_u64
  while z < 6_u64
    f.push!(0_u8)
    z += 1_u64
  end
  push_be32!(mut f, target_ip)
  f
end

# ============================================================================
# 1. net_firewall.dm
# ============================================================================

def test_net_firewall!
  # Verified CIDR, IPv6, quota, ring math
  ip_10 = fw.ipv4_pack(10_u8, 0_u8, 2_u8, 15_u8)
  test.eq!(fw.ipv4_to_string(ip_10), "10.0.2.15".to_string)
  assert(fw.cidr_contains?(ip_10, fw.ipv4_pack(10_u8, 0_u8, 0_u8, 0_u8), 8_u32))
  assert(!fw.cidr_contains?(fw.ipv4_pack(8_u8, 8_u8, 8_u8, 8_u8), fw.ipv4_pack(10_u8, 0_u8, 0_u8, 0_u8), 8_u32))
  assert(fw.ipv6_cidr_contains?(0x2001_0DB8_0000_0000_u64, 1_u64, 0x2001_0DB8_0000_0000_u64, 0_u64, 32_u32))
  assert(!fw.ipv6_cidr_contains?(0x2606_4700_0000_0000_u64, 1_u64, 0x2001_0DB8_0000_0000_u64, 0_u64, 32_u32))
  assert(fw.quota_exceeded?(900_u64, 200_u64, 1000_u64))
  assert(!fw.quota_exceeded?(500_u64, 200_u64, 1000_u64))
  test.eq!(fw.quota_remaining(400_u64, 1000_u64), 600_u64)
  test.eq!(fw.audit_ring_next(63_u64, 64_u64), 0_u64)

  # Domain wildcard matching
  assert(fw.domain_matches?("*.github.com", "api.github.com"))
  assert(fw.domain_matches?("example.com", "example.com"))
  assert(!fw.domain_matches?("*.github.com", "evilgithub.com"))

  # TLS SNI extraction
  sni_buf = build_tls_client_hello_sni("api.github.com")
  match fw.extract_tls_sni(sni_buf)
    when Some(h) then test.eq!(h, "api.github.com".to_string)
    when None then assert(false)
  end

  # HTTP parsing + mock matching + wire response
  http_req_bytes = make_bytes_from_str("GET /v1/models HTTP/1.1\r\nHost: api.openai.com\r\n\r\n")
  match fw.parse_http_request(http_req_bytes)
    when Some(meta)
      test.eq!(meta.method, "GET".to_string)
      test.eq!(meta.path, "/v1/models".to_string)
      test.eq!(meta.host, "api.openai.com".to_string)
      mock = fw.HttpMockRule.json_mock("mock-models", "GET", "api.openai.com", "/v1/models", 200_u16, "{\"ok\":true}")
      assert(mock.matches?(meta))
      wire = mock.build_wire_response
      assert(wire.contains?("200 OK"))
      assert(wire.contains?("{\"ok\":true}"))
    when None then assert(false)
  end

  # DNS qname extraction & QUIC initial detection & DHCP msg type
  mut labels = Array[String].new
  labels.push!("api".to_string)
  labels.push!("infinibay".to_string)
  labels.push!("net".to_string)
  dns_q = build_dns_query_payload(0x1234_u16, labels)
  match fw.extract_dns_qname(dns_q)
    when Some(q) then test.eq!(q, "api.infinibay.net".to_string)
    when None then assert(false)
  end
  mut quic_init = Array[UInt8].new
  quic_init.resize!(16_u64)
  quic_init[0] = 0xC0_u8 # Long header + Initial
  quic_init[4] = 0x01_u8 # QUIC v1
  assert(fw.is_quic_initial?(quic_init))

  vm_mac = make_mac(0x52_u8, 0x54_u8, 0x00_u8, 0x12_u8, 0x34_u8, 0x56_u8)
  dhcp_p = build_dhcp_discover_payload(vm_mac)
  match fw.extract_dhcp_msg_type(dhcp_p)
    when Some(t) then test.eq!(t, 1_u8)
    when None then assert(false)
  end

  # L7FirewallEngine: DefaultDeny + allow_domain + mock + metadata SSRF block + RFC1918 block + IPv6 + quota + rate limit + conntrack
  mut eng = fw.L7FirewallEngine.create(
    default_policy: fw.DefaultPolicy::DefaultDeny,
    block_rfc1918: true,
    block_metadata: true,
    block_loopback: true
  )
  eng.add_rule!(fw.FirewallRule.allow_domain("allow-gh", "*.github.com", 443_u16))
  eng.add_rule!(fw.FirewallRule.deny_domain("deny-evil", "*.evil.example"))
  eng.add_mock_rule!(fw.HttpMockRule.json_mock("mock-api", "GET", "api.openai.com", "/v1/models", 200_u16, "{\"models\":[]}"))
  eng.add_ipv6_rule!(fw.Ipv6FirewallRule.allow_cidr("allow-v6", 0x2001_0DB8_0000_0000_u64, 0_u64, 32_u32, 443_u16, 6_u8))

  # 1. Allowed TLS SNI to api.github.com:443
  pkt_gh = fw.PacketInspection.new(
    src_ip: ip_10, dst_ip: fw.ipv4_pack(140_u8, 82_u8, 121_u8, 6_u8),
    src_port: 50000_u16, dst_port: 443_u16, proto: 6_u8,
    payload: sni_buf, total_bytes: 120_u64
  )
  d_gh = eng.evaluate_packet!(pkt_gh, 1_000_000_000_u64)
  match d_gh
    when fw.FirewallDecision::Allow(_) then nil
    when _ then assert(false)
  end

  # 2. Metadata SSRF 169.254.169.254 MUST be denied
  pkt_meta = fw.PacketInspection.new(
    src_ip: ip_10, dst_ip: fw.ipv4_pack(169_u8, 254_u8, 169_u8, 254_u8),
    src_port: 50001_u16, dst_port: 80_u16, proto: 6_u8,
    payload: Array[UInt8].new, total_bytes: 64_u64
  )
  d_meta = eng.evaluate_packet!(pkt_meta, 1_000_000_000_u64)
  match d_meta
    when fw.FirewallDecision::Deny(_, _) then nil
    when _ then assert(false)
  end

  # 3. HTTP Mock interception
  pkt_mock = fw.PacketInspection.new(
    src_ip: ip_10, dst_ip: fw.ipv4_pack(104_u8, 18_u8, 7_u8, 192_u8),
    src_port: 50002_u16, dst_port: 80_u16, proto: 6_u8,
    payload: http_req_bytes, total_bytes: 100_u64
  )
  d_mock = eng.evaluate_packet!(pkt_mock, 1_000_000_000_u64)
  match d_mock
    when fw.FirewallDecision::MockResponse(_, status, _, body)
      test.eq!(status, 200_u16)
      assert(body.contains?("models"))
    when _ then assert(false)
  end

  # 4. Audit log populated & JSON serializable
  assert(eng.audit_count >= 3_u64)
  tail = eng.audit_tail_json(10_u64)
  assert(tail.size >= 3_u64)

  # 5. ConntrackTable outbound + inbound reply matching
  mut ct = fw.ConntrackTable.create(64_u64, true)
  ext_ip = fw.ipv4_pack(93_u8, 184_u8, 216_u8, 34_u8)
  _ = ct.track_outbound!(ip_10, ext_ip, 45000_u16, 443_u16, 6_u8, 0x02_u8, 1_000_000_000_u64)
  assert(ct.active_count == 1_u64)
  assert(ct.match_inbound_reply!(ext_ip, ip_10, 443_u16, 45000_u16, 6_u8, 0x12_u8, 1_000_100_000_u64))
  assert(!ct.match_inbound_reply!(ext_ip, ip_10, 80_u16, 45000_u16, 6_u8, 0x12_u8, 1_000_100_000_u64))

  # 6. RateLimitGuard & NetworkQuotaGuard
  mut rl = fw.RateLimitGuard.configure(1000_u64, 1000_u64, 10_u64, 2_u64, 5_u64, 1_000_000_000_u64)
  assert(rl.check_tx!(500_u64, false, true, 1_000_000_000_u64).none?)
  assert(rl.check_tx!(600_u64, false, false, 1_000_000_000_u64).some?) # exceeds 1000B/s window
  mut qg = fw.NetworkQuotaGuard.configure(1000_u64, 1000_u64, 1500_u64, fw.QuotaAction::Drop)
  assert(qg.charge_tx!(800_u64).none?)
  assert(qg.charge_tx!(300_u64).some?)
  qg.reset_usage!
  test.eq!(qg.total_used_bytes, 0_u64)
  puts("  [ok] net_firewall (CIDR/IPv6, SNI/HTTP/DNS/QUIC/DHCP, L7 engine, SSRF/mock, conntrack, QoS/quota)")
end

# ============================================================================
# 2. net_advanced.dm
# ============================================================================

def test_net_advanced!
  # Verified kernels
  assert(net_adv.vhost_net_queue_pairs_valid?(4_u16))
  test.eq!(net_adv.vhost_net_total_queues(4_u16, true), 9_u16)
  test.eq!(net_adv.vhost_net_rx_queue_index(2_u16), 4_u16)
  test.eq!(net_adv.vhost_net_tx_queue_index(2_u16), 5_u16)
  test.eq!(net_adv.vhost_net_ctrl_queue_index(4_u16), 8_u16)
  test.eq!(net_adv.rss_indir_slot(130_u32, 128_u32), 2_u32)
  assert(net_adv.passt_frame_len_valid?(1500_u32, 1500_u32))
  test.eq!(net_adv.passt_wire_len(64_u32), 68_u32)
  test.eq!(net_adv.xdp_ring_mask(64_u32), 63_u32)
  test.eq!(net_adv.xdp_umem_frame_addr(3_u32, 4096_u32), 12288_u64)
  tci = net_adv.vlan_tci_pack(5_u8, true, 100_u16)
  test.eq!(net_adv.vlan_tci_vid(tci), 100_u16)
  test.eq!(net_adv.vlan_tci_pcp(tci), 5_u16)

  # ToeplitzRss + VhostUserNet
  mut vnet = match net_adv.VhostUserNet.create("/tmp/vhost-net.sock", 8_u16, true)
    when Ok(v) then v
    when Err(_) then assert(false); return
  end
  test.eq!(vnet.total_queues, 17_u16)
  _ = vnet.negotiate!(0xFFFF_FFFF_u64)
  assert(vnet.set_active_queue_pairs!(4_u16))
  qp1 = vnet.route_rx_flow!(0x0A00020F_u32, 0x08080808_u32, 50000_u16, 443_u16, 128_u64)
  qp2 = vnet.route_rx_flow!(0x0A00020F_u32, 0x08080808_u32, 50000_u16, 443_u16, 128_u64)
  test.eq!(qp1, qp2) # deterministic RSS flow affinity
  assert(qp1 < 8_u16 && (qp1 % 2_u16) == 0_u16)

  # RootlessNetBackend framing & LiveRootlessSocket socketpair roundtrip
  mut rnb = match net_adv.RootlessNetBackend.create("/tmp/passt.sock", net_adv.RootlessBackendMode::PasstStream, 1500_u32)
    when Ok(b) then b
    when Err(_) then assert(false); return
  end
  assert(!rnb.requires_cap_net_admin?)
  mut sample_frame = Array[UInt8].new
  sample_frame.resize!(64_u64)
  sample_frame[0] = 0xAA_u8
  sample_frame[12] = 0x08_u8
  sample_frame[13] = 0x00_u8
  sample_frame[63] = 0x55_u8
  wire = match rnb.encode_tx_frame!(sample_frame)
    when Ok(w) then w
    when Err(_) then assert(false); return
  end
  test.eq!(wire.size, 68_u64)
  parsed_cnt = match rnb.feed_rx_stream!(wire)
    when Ok(n) then n
    when Err(_) then assert(false); return
  end
  test.eq!(parsed_cnt, 1_u64)
  match rnb.pop_rx_frame!
    when Some(f)
      test.eq!(f.size, 64_u64)
      test.eq!(f[0], 0xAA_u8)
      test.eq!(f[63], 0x55_u8)
    when None then assert(false)
  end

  match net_adv.LiveRootlessSocket.socketpair(1500_u32)
    when Ok(pair)
      (a_s, b_s) = pair
      mut sa = a_s
      mut sb = b_s
      assert(sa.valid?)
      assert(sb.valid?)
      s_res = sa.send_frame!(sample_frame)
      assert(s_res.ok?)
      match sb.recv_frame!
        when Ok(Some(rf))
          test.eq!(rf.size, 64_u64)
          test.eq!(rf[0], 0xAA_u8)
        when _ then assert(false)
      end
      sa.close!
      sb.close!
    when Err(_) then assert(false)
  end

  # AF_XDP socket & UMEM lifecycle
  mut xdp = match net_adv.AfXdpSocket.create("eth0", 0_u32, 16_u32, 16_u32, 4096_u32)
    when Ok(x) then x
    when Err(_) then assert(false); return
  end
  refilled = xdp.refill_rx!(4_u32)
  test.eq!(refilled, 4_u32)
  assert(xdp.kernel_deliver_rx!(128_u32))
  match xdp.poll_rx!
    when Some(desc)
      test.eq!(desc.len, 128_u32)
      assert(xdp.submit_tx!(desc.addr, desc.len))
      test.eq!(xdp.kernel_complete_tx!, 1_u32)
      test.eq!(xdp.reclaim_tx!, 1_u32)
    when None then assert(false)
  end

  # NIC hotplug, VLAN tag/strip/filter, TokenBucketShaper, SpanMirror, SR-IOV failover
  mut reg = net_adv.NicHotplugRegistry.create
  nic1 = net_adv.NicDevice.new(
    id: "nic0".to_string, pci_slot: 3_u8, mac: "52:54:00:00:00:01".to_string,
    queue_pairs: 2_u16, mtu: 1500_u32, vlan_id: 100_u16, plugged: true
  )
  assert(reg.attach!(take nic1).ok?)
  test.eq!(reg.active_count, 1_u64)
  assert(reg.find_active("nic0").some?)
  assert(reg.detach!("nic0").ok?)
  test.eq!(reg.active_count, 0_u64)

  tagged = match net_adv.vlan_tag_frame(sample_frame, 3_u8, false, 100_u16)
    when Ok(tf) then tf
    when Err(_) then assert(false); return
  end
  test.eq!(tagged.size, 68_u64)
  match net_adv.vlan_strip_frame(tagged)
    when Some(sr)
      test.eq!(sr.vid, 100_u16)
      test.eq!(sr.pcp, 3_u8)
      test.eq!(sr.frame.size, 64_u64)
    when None then assert(false)
  end
  mut vf = net_adv.VlanFilter.create
  assert(vf.allow_vid!(100_u16))
  assert(vf.accepts?(100_u16))
  assert(!vf.accepts?(200_u16))

  mut shaper = net_adv.TokenBucketShaper.create(1000_u64, 1000_u64, 0_u64)
  assert(shaper.consume!(600_u64, 0_u64))
  assert(!shaper.consume!(600_u64, 0_u64))
  assert(shaper.consume!(600_u64, 1_000_000_000_u64))

  mut span = net_adv.SpanMirror.create(true, true, 16_u64)
  assert(span.mirror!("nic0", net_adv.SpanDirection::Tx, sample_frame, 100_u64))
  drained = span.drain!
  test.eq!(drained.size, 1_u64)

  mut sriov = net_adv.SriovFailoverController.create("52:54:00:00:00:02", net_adv.VIRTIO_NET_F_STANDBY)
  assert(sriov.attach_primary_vf!("0000:04:00.1").ok?)
  match sriov.active_dataplane
    when net_adv.FailoverDataplane::PrimaryVf then nil
    when _ then assert(false)
  end
  assert(sriov.begin_live_migration!.ok?)
  match sriov.active_dataplane
    when net_adv.FailoverDataplane::StandbyVirtio then nil
    when _ then assert(false)
  end
  assert(sriov.complete_migration_reattach!("0000:05:00.2").ok?)
  assert(sriov.handle_vf_link_loss!)
  puts("  [ok] net_advanced (RSS, VhostUserNet, Rootless+socketpair, AF_XDP, hotplug, VLAN, shaper, SPAN, SR-IOV)")
end

# ============================================================================
# 3. slirp.dm
# ============================================================================

def test_slirp!
  assert(slirp.slirp_ip_in_subnet?(slirp.SLIRP_GUEST_IP, slirp.SLIRP_NET_IP, slirp.SLIRP_NET_MASK))
  test.eq!(slirp.ipv4_ihl_bytes(0x45_u8), 20_u64)
  assert(slirp.nat_port_valid?(49152_u16))

  guest_mac = make_mac(0x52_u8, 0x54_u8, 0x00_u8, 0xAA_u8, 0xBB_u8, 0xCC_u8)
  mut stack = slirp.SlirpStack.create
  stack.add_dns_record!("vm.local", fw.ipv4_pack(10_u8, 0_u8, 2_u8, 50_u8))

  # 1. ARP request for gateway 10.0.2.2 -> ARP reply frame
  arp_req = build_arp_request_frame(guest_mac, slirp.SLIRP_GUEST_IP, slirp.SLIRP_GATEWAY_IP)
  match stack.process_guest_frame!(arp_req, 1_000_000_000_u64)
    when slirp.SlirpAction::ReplyFrame(rf)
      assert(rf.size >= 42_u64)
      test.eq!(rf[21], 2_u8) # ARP Reply opcode
    when _ then assert(false)
  end

  # 2. DHCP Discover -> DHCP Offer
  dhcp_frame = slirp.build_eth_ipv4_udp_frame(
    slirp.broadcast_mac, guest_mac,
    0_u32, 0xFFFF_FFFF_u32,
    68_u16, 67_u16,
    build_dhcp_discover_payload(guest_mac)
  )
  match stack.process_guest_frame!(dhcp_frame, 1_000_000_000_u64)
    when slirp.SlirpAction::ReplyFrame(rf)
      assert(rf.size > 280_u64)
    when _ then assert(false)
  end

  # 3. Embedded DNS query for vm.local -> ReplyFrame
  mut dns_labels = Array[String].new
  dns_labels.push!("vm".to_string)
  dns_labels.push!("local".to_string)
  dns_frame = slirp.build_eth_ipv4_udp_frame(
    slirp.gateway_mac, guest_mac,
    slirp.SLIRP_GUEST_IP, slirp.SLIRP_DNS_IP,
    53000_u16, 53_u16,
    build_dns_query_payload(0xABCD_u16, dns_labels)
  )
  match stack.process_guest_frame!(dns_frame, 1_000_000_000_u64)
    when slirp.SlirpAction::ReplyFrame(rf)
      match slirp.parse_ipv4_header(rf, 14_u64)
        when Some(ip)
          assert(slirp.verify_ipv4_checksum?(rf, 14_u64, ip.ihl))
          test.eq!(ip.src_ip, slirp.SLIRP_DNS_IP)
        when None then assert(false)
      end
    when _ then assert(false)
  end

  # 4. Outbound UDP to external IP -> NatForward + NatTable session & GC
  mut ext_payload = Array[UInt8].new
  ext_payload.push!(0x01_u8)
  ext_payload.push!(0x02_u8)
  ext_frame = slirp.build_eth_ipv4_udp_frame(
    slirp.gateway_mac, guest_mac,
    slirp.SLIRP_GUEST_IP, fw.ipv4_pack(8_u8, 8_u8, 8_u8, 8_u8),
    40000_u16, 5353_u16,
    ext_payload
  )
  match stack.process_guest_frame!(ext_frame, 1_000_000_000_u64)
    when slirp.SlirpAction::NatOutbound(proto, ext_port, _, dst_port)
      test.eq!(dst_port, 5353_u16)
      assert(stack.nat.lookup_inbound!(proto, ext_port, 2_000_000_000_u64).some?)
      expired = stack.nat.gc_expired!(200_000_000_000_u64)
      test.eq!(expired, 1_u64)
    when _ then assert(false)
  end

  # 5. pump_once! over LiveRootlessSocket
  match net_adv.LiveRootlessSocket.socketpair(1500_u32)
    when Ok(pair)
      (g_s, h_s) = pair
      mut gs = g_s
      mut hs = h_s
      assert(gs.send_frame!(arp_req).ok?)
      match stack.pump_once!(mut hs, 5_000_000_000_u64)
        when Ok(slirp.SlirpPumpOutcome::Replied(_))
          match gs.recv_frame!
            when Ok(Some(rf)) then test.eq!(rf[21], 2_u8)
            when _ then assert(false)
          end
        when _ then assert(false)
      end
      gs.close!
      hs.close!
    when Err(_) then assert(false)
  end
  puts("  [ok] slirp (ARP, DHCP, DNS, UDP NAT+GC, IPv4 checksum, pump_once! live socketpair)")
end

# ============================================================================
# 4. net_pipeline.dm & 5. hypernet.dm
# ============================================================================

def test_net_pipeline_and_hypernet!
  match pipe.parse_ipv4_str("10.10.100.15")
    when Some(ip) then test.eq!(ip, fw.ipv4_pack(10_u8, 10_u8, 100_u8, 15_u8))
    when None then assert(false)
  end
  assert(pipe.parse_ipv4_str("999.0.0.1").none?)
  assert(pipe.parse_ipv4_str("bad").none?)

  vm_mac = make_mac(0x52_u8, 0x54_u8, 0x00_u8, 0x22_u8, 0x33_u8, 0x44_u8)
  spoof_mac = make_mac(0x52_u8, 0x54_u8, 0x00_u8, 0x99_u8, 0x99_u8, 0x99_u8)
  vm_ip = fw.ipv4_pack(10_u8, 10_u8, 100_u8, 15_u8)
  gw_ip = fw.ipv4_pack(10_u8, 10_u8, 100_u8, 1_u8)

  # Passthrough pipeline forwards everything
  mut pt = pipe.VmNetPipeline.passthrough
  dummy_f = Array[UInt8].new
  match pt.process_tx_frame!(dummy_f, 0_u64)
    when pipe.TxPipelineAction::Forward then nil
    when _ then assert(false)
  end
  assert(pt.process_rx_frame!(dummy_f, 0_u64))

  # Active VmNetPipeline: embedded DHCP reply, anti-spoof drop, hot-reload, quota, rate limit
  mut p = pipe.VmNetPipeline.create_for_vm(
    vm_mac, vm_ip, 24_u32, gw_ip, gw_ip, true, true,
    fw.DefaultPolicy::DefaultAllow, false, true, true
  )
  dhcp_ok = slirp.build_eth_ipv4_udp_frame(
    slirp.broadcast_mac, vm_mac, 0_u32, 0xFFFF_FFFF_u32, 68_u16, 67_u16,
    build_dhcp_discover_payload(vm_mac)
  )
  match p.process_tx_frame!(dhcp_ok, 1_000_000_000_u64)
    when pipe.TxPipelineAction::InjectReply(rf) then assert(rf.size > 200_u64)
    when _ then assert(false)
  end

  dhcp_spoof = slirp.build_eth_ipv4_udp_frame(
    slirp.broadcast_mac, spoof_mac, 0_u32, 0xFFFF_FFFF_u32, 68_u16, 67_u16,
    build_dhcp_discover_payload(spoof_mac)
  )
  match p.process_tx_frame!(dhcp_spoof, 1_000_000_000_u64)
    when pipe.TxPipelineAction::Drop(reason) then test.eq!(reason, "source_mac_spoofed".to_string)
    when _ then assert(false)
  end

  # Hot reload to DefaultDeny & update quota/rate limits
  p.hot_reload_rules!(Array[fw.FirewallRule].new, fw.DefaultPolicy::DefaultDeny)
  p.update_quota!(100_000_u64, 100_000_u64, 200_000_u64, false, true)
  p.update_rate_limits!(10_000_000_u64, 10_000_000_u64, 10_000_u64, 1000_u64, 1000_u64, 1_000_000_000_u64)
  sjson = p.stats_json
  assert(sjson.contains?("\"assigned_ip\":\"10.10.100.15\""))
  assert(sjson.contains?("\"tx_dhcp_replied\":1"))
  puts("  [ok] net_pipeline (IPv4 parse, passthrough, embedded DHCP, anti-spoof, hot-reload, quota/rate, JSON)")

  # HyperNet native PCIe NIC
  assert(hnet.hnet_queue_pairs_valid?(4_u16))
  test.eq!(hnet.hnet_ring_slot(257_u32, 256_u32), 1_u32)
  assert(hnet.hnet_slab_slice_valid?(0_u32, 128_u32, 64_u32, 4096_u32))
  test.eq!(hnet.hnet_slab_byte_offset(2_u32, 4096_u32), 8192_u64)
  assert(hnet.hnet_bar0_access_valid?(0_u64, 4_u32))
  assert(hnet.hnet_desc_flags_valid?(hnet.HNET_DESC_F_CSUM_OFFLOAD))

  mut nic = match hnet.HyperNetDevice.create(vm_mac, 2_u16, 16_u32, 32_u32, 4096_u32, vm_ip, 24_u8, gw_ip, gw_ip, 1500_u16, true)
    when Ok(d) then d
    when Err(_) then assert(false); return
  end
  # BAR0 magic & identity config reads
  test.eq!(nic.bar0_read(0_u64, 4_u32), hnet.HNET_MAGIC.to_u64)
  test.eq!(nic.bar0_read(4_u64, 4_u32), hnet.HNET_VERSION.to_u64)
  assert(nic.bar0_read(hnet.HNET_BAR0_IDCFG_OFF, 4_u32) != 0_u64)

  nic.attach_pipeline!(take p)
  assert(nic.write_slab!(0_u32, dhcp_ok))
  desc = hnet.HnetDesc.new(slab_idx: 0_u32, len: dhcp_ok.size.to_u32, flags: 0_u32, gso_size: 0_u16, csum_start: 0_u16)
  assert(nic.guest_submit_tx!(0_u16, desc))
  # Ring BAR0 TX doorbell -> drains TX, embedded DHCP injects reply into RX ring!
  assert(nic.bar0_write!(hnet.HNET_BAR0_DOORBELL_OFF, 4_u32, 1_u64, 2_000_000_000_u64))
  match nic.guest_pop_rx!(0_u16)
    when Some(rx_f) then assert(rx_f.size > 200_u64)
    when None then assert(false)
  end
  puts("  [ok] hypernet (verified kernels, BAR0 MMIO, SPSC rings, TX doorbell + VmNetPipeline DHCP -> RX ring)")
end

# ============================================================================
# 6. vhost_user.dm
# ============================================================================

def test_vhost_user!
  # Verified kernels
  assert(vu.vhost_user_header_valid?(vu.VHOST_USER_VERSION, 8_u32))
  test.eq!(vu.vhost_user_frame_total_bytes(16_u32), 28_u64)
  test.eq!(vu.vhost_user_mem_table_bytes(2_u32), 72_u64)
  assert(vu.vhost_user_fd_count_valid?(8_u32))
  assert(!vu.vhost_user_fd_count_valid?(9_u32))
  assert(vu.vhost_user_vring_valid?(0_u32, 256_u32, 4_u32))
  assert(vu.vhost_user_config_range_valid?(0_u32, 60_u32, 60_u32))

  # Header & Frame & BlkConfig encode/decode roundtrips
  hdr = vu.VhostUserHeader.request_hdr(vu.VHOST_USER_GET_FEATURES, 0_u32, true)
  assert(hdr.need_reply?)
  assert(!hdr.reply?)
  test.eq!(hdr.version, vu.VHOST_USER_VERSION)
  hbytes = hdr.encode
  match vu.VhostUserHeader.decode(hbytes)
    when Ok(dh)
      test.eq!(dh.request, vu.VHOST_USER_GET_FEATURES)
      assert(dh.need_reply?)
    when Err(_) then assert(false)
  end

  mut fds = vu.ScmRightsFdTable.empty
  assert(fds.push_fd!(7_i32).ok?)
  test.eq!(fds.count, 1_u32)
  match fds.get_fd(0_u32)
    when Some(fd) then test.eq!(fd, 7_i32)
    when None then assert(false)
  end
  fds.clear!
  test.eq!(fds.count, 0_u32)

  # Full VhostUserBlkClient <-> VhostUserBlkServerStub protocol state machine
  mut srv = vu.VhostUserBlkServerStub.create(2048_u64, 4_u16, 512_u32)
  probed = match vu.vhost_user_probe_features(mut srv)
    when Ok(f) then f
    when Err(_) then assert(false); return
  end
  assert(probed != 0_u64)

  mut cli = vu.VhostUserBlkClient.create("/tmp/vhost-blk.sock")
  assert(vu.vhost_user_client_connect!(mut cli, mut srv).ok?)
  assert(cli.set_owner!(mut srv).ok?)
  assert(cli.set_features!(mut srv, probed).ok?)
  cfg = match cli.fetch_blk_config!(mut srv)
    when Ok(c) then c
    when Err(_) then assert(false); return
  end
  test.eq!(cfg.capacity_sectors, 2048_u64)
  test.eq!(cfg.blk_size, 512_u32)

  mut regs = Array[vu.VhostUserMemRegion].new
  regs.push!(vu.VhostUserMemRegion.new(
    guest_phys_addr: 0_u64, memory_size: 16_777_216_u64,
    userspace_addr: 0x7F00_0000_u64, mmap_offset: 0_u64, fd: 10_i32
  ))
  assert(cli.set_mem_table!(mut srv, regs).ok?)

  vcfg = vu.VhostUserVringConfig.new(
    index: 0_u32, num: 128_u32, base: 0_u32,
    addr: vu.VhostUserVringAddr.new(
      index: 0_u32, flags: 0_u32,
      desc_user_addr: 0x1000_u64, used_user_addr: 0x2000_u64,
      avail_user_addr: 0x3000_u64, log_guest_addr: 0_u64
    ),
    kick_fd: 11_i32, call_fd: 12_i32, enabled: true
  )
  assert(cli.configure_vring!(mut srv, vcfg).ok?)
  assert(cli.activate!(mut srv).ok?)
  assert(cli.reset_owner!(mut srv).ok?)

  # Live AF_UNIX SCM_RIGHTS memfd passing via LiveVhostUserSocket.create_pair
  init_data = make_bytes_from_str("HYPERION-SCM-RIGHTS")
  mfd = match vu.live_create_memfd("hyp-vu-test", init_data)
    when Ok(f) then f
    when Err(_) then assert(false); return
  end
  match vu.LiveVhostUserSocket.create_pair
    when Ok(pair)
      mut tx_sock = pair.client
      mut rx_sock = pair.server
      frame = match vu.VhostUserFrame.new_request(vu.VHOST_USER_SET_MEM_TABLE, init_data, vu.ScmRightsFdTable.single(mfd), false)
        when Ok(fr) then fr
        when Err(_) then assert(false); return
      end
      assert(tx_sock.send_frame!(frame).ok?)
      match rx_sock.recv_frame!
        when Ok(rfr)
          test.eq!(rfr.header.request, vu.VHOST_USER_SET_MEM_TABLE)
          test.eq!(rfr.fds.count, 1_u32)
          match rfr.fds.get_fd(0_u32)
            when Some(recv_fd)
              match vu.live_pread_fd(recv_fd, init_data.size, 0)
                when Ok(rb)
                  test.eq!(rb.size, init_data.size)
                  test.eq!(rb[0], 72_u8) # 'H'
                when Err(_) then assert(false)
              end
              vu.live_close_fd(recv_fd)
            when None then assert(false)
          end
        when Err(_) then assert(false)
      end
      tx_sock.close!
      rx_sock.close!
    when Err(_) then assert(false)
  end
  vu.live_close_fd(mfd)
  puts("  [ok] vhost_user (verified kernels, BlkClient<->ServerStub full FSM, live SCM_RIGHTS memfd)")
end

def main
  puts("=== Hyperion Networking & vhost-user Test Suite ===")
  test_net_firewall!
  test_net_advanced!
  test_slirp!
  test_net_pipeline_and_hypernet!
  test_vhost_user!
  puts("OK all 6 networking modules passed")
end
