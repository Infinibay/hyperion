# Hyperion — NET-01: Programmable L7 Firewall Sidecar Policy Engine
#
# Pure Demantoid L7 egress/ingress firewall policy engine for `vhost-user-net`
# sidecars and Agent-Sandbox profiles:
#   - Formally verified IPv4 CIDR prefix masking & containment (`dm verify`)
#   - Formally verified RFC1918, loopback, CGNAT & cloud metadata (IMDS) guards
#   - Formally verified bounds-checked TLS ClientHello SNI extraction
#   - Declarative allowlist/denylist rules (CIDR, port range, protocol, domain/wildcard)
#   - Cleartext HTTP/1.1 request parser & deterministic HTTP/API mock responder
#   - Bounded structured audit log with JSON export & counters

module HyperionNetFirewall

import net_advanced

# ============================================================================
# Protocol & Firewall Constants
# ============================================================================

pub const PROTO_ANY: UInt8 = 0_u8
pub const PROTO_ICMP: UInt8 = 1_u8
pub const PROTO_TCP: UInt8 = 6_u8
pub const PROTO_UDP: UInt8 = 17_u8
pub const PROTO_IPV6_FRAG: UInt8 = 44_u8
pub const PROTO_ICMPV6: UInt8 = 58_u8

pub const ETH_HDR_LEN: UInt64 = 14_u64
pub const ETH_TYPE_IPV4: UInt16 = 0x0800_u16
pub const ETH_TYPE_ARP: UInt16 = 0x0806_u16
pub const ETH_TYPE_8021Q: UInt16 = 0x8100_u16
pub const ETH_TYPE_IPV6: UInt16 = 0x86DD_u16
pub const ETH_TYPE_QINQ: UInt16 = 0x88A8_u16

pub const TCP_FLAG_FIN: UInt8 = 0x01_u8
pub const TCP_FLAG_SYN: UInt8 = 0x02_u8
pub const TCP_FLAG_RST: UInt8 = 0x04_u8
pub const TCP_FLAG_ACK: UInt8 = 0x10_u8

pub const DHCP_SERVER_PORT: UInt16 = 67_u16
pub const DHCP_CLIENT_PORT: UInt16 = 68_u16
pub const DNS_PORT: UInt16 = 53_u16
pub const HTTPS_PORT: UInt16 = 443_u16
pub const DOT_PORT: UInt16 = 853_u16

pub const TLS_CONTENT_HANDSHAKE: UInt8 = 22_u8
pub const TLS_HANDSHAKE_CLIENT_HELLO: UInt8 = 1_u8
pub const TLS_EXT_SERVER_NAME: UInt16 = 0_u16
pub const TLS_SNI_HOST_NAME: UInt8 = 0_u8

pub const DEFAULT_MAX_AUDIT_ENTRIES: UInt64 = 4096_u64
pub const DEFAULT_CONNTRACK_CAPACITY: UInt64 = 4096_u64
pub const CONNTRACK_TCP_SYN_TTL_NS: UInt64 = 30_000_000_000_u64
pub const CONNTRACK_TCP_EST_TTL_NS: UInt64 = 300_000_000_000_u64
pub const CONNTRACK_UDP_TTL_NS: UInt64 = 60_000_000_000_u64
pub const CONNTRACK_ICMP_TTL_NS: UInt64 = 30_000_000_000_u64

# ============================================================================
# 1. Formally Verified IPv4, CIDR, RFC1918/Metadata & TLS SNI Bounds Kernels
# ============================================================================

# Packs 4 IPv4 octets (a.b.c.d) into a host-order UInt32.
pub verified total def ipv4_pack(a: UInt8, b: UInt8, c: UInt8, d: UInt8) -> res: UInt32
  ensures res == ((a.to_u32 << 24) | (b.to_u32 << 16) | (c.to_u32 << 8) | d.to_u32)

  (a.to_u32 << 24_u32) | (b.to_u32 << 16_u32) | (c.to_u32 << 8_u32) | d.to_u32
end

# Computes the IPv4 subnet bitmask for prefix length `0..=32`.
pub verified total def cidr_prefix_mask(prefix_len: UInt32) -> res: UInt32
  requires prefix_len <= 32
  ensures  prefix_len == 0 ==> res == 0
  ensures  prefix_len == 32 ==> res == 0xFFFFFFFF

  return 0_u32 if prefix_len == 0_u32
  return 0xFFFFFFFF_u32 if prefix_len == 32_u32
  shift = 32_u32 - prefix_len
  ((0xFFFFFFFF_u64 << shift.to_u64) & 0xFFFFFFFF_u64).to_u32
end

# Returns true iff `ip` falls inside `network/prefix_len`.
pub verified total def cidr_contains?(ip: UInt32, network: UInt32, prefix_len: UInt32) -> res: Bool
  requires prefix_len <= 32
  ensures  prefix_len == 0 ==> res == true
  ensures  prefix_len == 32 ==> res == (ip == network)

  mask = cidr_prefix_mask(prefix_len)
  (ip & mask) == (network & mask)
end

# RFC 1918 private address ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
pub verified total def ip_is_rfc1918?(ip: UInt32) -> res: Bool
  ensures res == (((ip & 0xFF000000) == 0x0A000000) || ((ip & 0xFFF00000) == 0xAC100000) || ((ip & 0xFFFF0000) == 0xC0A80000))

  ((ip & 0xFF000000_u32) == 0x0A000000_u32) || ((ip & 0xFFF00000_u32) == 0xAC100000_u32) || ((ip & 0xFFFF0000_u32) == 0xC0A80000_u32)
end

# Link-local 169.254.0.0/16 (includes AWS/GCP/Azure IMDS 169.254.169.254 & ECS 169.254.170.2).
pub verified total def ip_is_metadata_or_link_local?(ip: UInt32) -> res: Bool
  ensures res == ((ip & 0xFFFF0000) == 0xA9FE0000)

  (ip & 0xFFFF0000_u32) == 0xA9FE0000_u32
end

# Loopback 127.0.0.0/8.
pub verified total def ip_is_loopback?(ip: UInt32) -> res: Bool
  ensures res == ((ip & 0xFF000000) == 0x7F000000)

  (ip & 0xFF000000_u32) == 0x7F000000_u32
end

# Carrier-grade NAT 100.64.0.0/10 (RFC 6598).
pub verified total def ip_is_cgnat?(ip: UInt32) -> res: Bool
  ensures res == ((ip & 0xFFC00000) == 0x64400000)

  (ip & 0xFFC00000_u32) == 0x64400000_u32
end

# Combined guard for RFC1918 + metadata/link-local + loopback.
pub verified total def ip_is_private_or_metadata?(ip: UInt32) -> res: Bool
  ensures res == (ip_is_rfc1918?(ip) || ip_is_metadata_or_link_local?(ip) || ip_is_loopback?(ip))

  ip_is_rfc1918?(ip) || ip_is_metadata_or_link_local?(ip) || ip_is_loopback?(ip)
end

# Inclusive port range containment check (`min_port == 0 && max_port == 0` matches any port).
pub verified total def port_in_range?(port: UInt16, min_port: UInt16, max_port: UInt16) -> res: Bool
  ensures res == ((min_port == 0 && max_port == 0) || (port >= min_port && port <= max_port))

  return true if min_port == 0_u16 && max_port == 0_u16
  port >= min_port && port <= max_port
end

# Overflow-safe slice bounds check for TLS ClientHello parsing: `[offset, offset + len) ⊆ [0, total_len)`.
pub verified total def tls_slice_in_bounds?(offset: UInt64, len: UInt64, total_len: UInt64) -> res: Bool
  ensures res == (offset <= total_len && len <= total_len - offset)

  offset <= total_len && len <= total_len - offset
end

# Overflow-safe cursor advance inside a TLS ClientHello buffer.
pub verified total def tls_advance_offset(offset: UInt64, delta: UInt64, limit: UInt64) -> res: UInt64?
  ensures match res
    when Some(next_off) then offset <= limit && delta <= limit - offset && next_off == offset + delta && next_off <= limit
    when None           then offset > limit || delta > limit - offset
  end

  return nil if offset > limit || delta > limit - offset
  Some(offset + delta)
end

# Verified SNI hostname span check: name must fit inside extension, record, and RFC 1035 max 253 bytes.
pub verified total def tls_sni_bounds_valid?(name_off: UInt64, name_len: UInt64, ext_end: UInt64, record_end: UInt64) -> res: Bool
  ensures res == (name_len >= 1 && name_len <= 253 && ext_end <= record_end && name_off <= ext_end && name_len <= ext_end - name_off)

  name_len >= 1_u64 && name_len <= 253_u64 && ext_end <= record_end && name_off <= ext_end && name_len <= ext_end - name_off
end

# Verified EtherType allowlist: only IPv4 (0x0800), ARP (0x0806), IPv6 (0x86DD), and 802.1Q (0x8100 iff allow_vlan).
# Explicitly rejects QinQ (0x88A8) and arbitrary L2 protocols.
pub verified total def ethertype_allowed?(eth_type: UInt16, allow_vlan: Bool) -> res: Bool
  ensures eth_type == 0x88A8 ==> res == false
  ensures eth_type == 0x0800 ==> res == true
  ensures eth_type == 0x0806 ==> res == true
  ensures eth_type == 0x86DD ==> res == true
  ensures eth_type == 0x8100 ==> res == allow_vlan

  if eth_type == 0x0800_u16 || eth_type == 0x0806_u16 || eth_type == 0x86DD_u16
    true
  else
    if eth_type == 0x8100_u16
      allow_vlan
    else
      false
    end
  end
end

# Verified IPv4 fragmentation detector: true iff MF bit (0x2000) or fragment offset (0x1FFF) is non-zero.
pub verified total def ipv4_is_fragment?(flags_frag_off: UInt16) -> res: Bool
  ensures res == ((flags_frag_off & 0x3FFF) != 0)

  (flags_frag_off & 0x3FFF_u16) != 0_u16
end

# Verified DHCP message type guard for guest TX: blocks rogue DHCP server messages (OFFER=2, ACK=5, NAK=6).
pub verified total def dhcp_msg_type_allowed_from_guest?(msg_type: UInt8) -> res: Bool
  ensures msg_type == 2 ==> res == false
  ensures msg_type == 5 ==> res == false
  ensures msg_type == 6 ==> res == false
  ensures msg_type == 1 ==> res == true
  ensures msg_type == 3 ==> res == true

  msg_type == 1_u8 || msg_type == 3_u8 || msg_type == 4_u8 || msg_type == 7_u8 || msg_type == 8_u8
end

# Verified IPv6 loopback ::1 check.
pub verified total def ipv6_is_loopback?(hi: UInt64, lo: UInt64) -> res: Bool
  ensures res == (hi == 0 && lo == 1)

  hi == 0_u64 && lo == 1_u64
end

# Verified IPv6 Unique Local Address (ULA) fc00::/7 check.
pub verified total def ipv6_is_ula?(hi: UInt64) -> res: Bool
  ensures res == ((hi & 0xFE00_0000_0000_0000) == 0xFC00_0000_0000_0000)

  (hi & 0xFE00_0000_0000_0000_u64) == 0xFC00_0000_0000_0000_u64
end

# Verified IPv6 Link-Local fe80::/10 check.
pub verified total def ipv6_is_link_local?(hi: UInt64) -> res: Bool
  ensures res == ((hi & 0xFFC0_0000_0000_0000) == 0xFE80_0000_0000_0000)

  (hi & 0xFFC0_0000_0000_0000_u64) == 0xFE80_0000_0000_0000_u64
end

# Verified IPv6 IPv4-mapped ::ffff:0:0/96 check (prevents IPv4 guardrail bypass via IPv6 tunneling).
pub verified total def ipv6_is_v4_mapped?(hi: UInt64, lo: UInt64) -> res: Bool
  ensures res == (hi == 0 && (lo & 0xFFFF_FFFF_0000_0000) == 0x0000_FFFF_0000_0000)

  hi == 0_u64 && (lo & 0xFFFF_FFFF_0000_0000_u64) == 0x0000_FFFF_0000_0000_u64
end

# Verified IPv6 cloud metadata fd00:ec2::254 check.
pub verified total def ipv6_is_metadata?(hi: UInt64, lo: UInt64) -> res: Bool
  ensures res == (hi == 0xFD00_0EC2_0000_0000 && lo == 0x0000_0000_0000_0254)

  hi == 0xFD00_0EC2_0000_0000_u64 && lo == 0x0000_0000_0000_0254_u64
end

# Verified 64-bit prefix mask helper for IPv6 CIDR matching (`0..=64`).
pub verified total def u64_prefix_mask(bits: UInt32) -> res: UInt64
  requires bits <= 64
  ensures  bits == 0 ==> res == 0
  ensures  bits == 64 ==> res == 0xFFFF_FFFF_FFFF_FFFF

  if bits == 0_u32
    0_u64
  else
    if bits == 64_u32
      0xFFFF_FFFF_FFFF_FFFF_u64
    else
      shift = (64_u32 - bits).to_u64
      0xFFFF_FFFF_FFFF_FFFF_u64 << shift
    end
  end
end

# Verified IPv6 128-bit CIDR containment check (`prefix_len` in `0..=128`).
pub verified total def ipv6_cidr_contains?(
  ip_hi: UInt64,
  ip_lo: UInt64,
  net_hi: UInt64,
  net_lo: UInt64,
  prefix_len: UInt32
) -> res: Bool
  requires prefix_len <= 128
  ensures  prefix_len == 0 ==> res == true
  ensures  prefix_len == 128 ==> res == (ip_hi == net_hi && ip_lo == net_lo)

  if prefix_len == 0_u32
    true
  else
    if prefix_len == 128_u32
      ip_hi == net_hi && ip_lo == net_lo
    else
      if prefix_len <= 64_u32
        m_hi = u64_prefix_mask(prefix_len)
        (ip_hi & m_hi) == (net_hi & m_hi)
      else
        m_lo = u64_prefix_mask(prefix_len - 64_u32)
        ip_hi == net_hi && (ip_lo & m_lo) == (net_lo & m_lo)
      end
    end
  end
end

# Verified overflow-safe cumulative network transfer quota check (bytes_used + pkt_bytes > limit_bytes).
# `limit_bytes == 0` means unlimited.
pub verified total def quota_exceeded?(used_bytes: UInt64, pkt_bytes: UInt64, limit_bytes: UInt64) -> res: Bool
  ensures limit_bytes == 0 ==> res == false
  ensures limit_bytes > 0 && used_bytes > limit_bytes ==> res == true

  if limit_bytes == 0_u64
    false
  else
    if used_bytes > limit_bytes
      true
    else
      pkt_bytes > limit_bytes - used_bytes
    end
  end
end

# Verified remaining quota bytes (saturating at 0).
pub verified total def quota_remaining(used_bytes: UInt64, limit_bytes: UInt64) -> res: UInt64
  ensures limit_bytes == 0 ==> res == 0
  ensures used_bytes >= limit_bytes ==> res == 0
  ensures used_bytes < limit_bytes ==> res == limit_bytes - used_bytes

  if used_bytes >= limit_bytes
    0_u64
  else
    limit_bytes - used_bytes
  end
end

# Verified O(1) circular ring index advance for bounded audit log & conntrack eviction.
pub verified total def audit_ring_next(idx: UInt64, cap: UInt64) -> res: UInt64
  requires cap >= 1 && idx < cap
  ensures  res < cap

  if idx + 1_u64 >= cap
    0_u64
  else
    idx + 1_u64
  end
end

# ============================================================================
# Byte / IPv4 / Domain String Helpers
# ============================================================================

def be_u16(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if !tls_slice_in_bounds?(off, 2_u64, buf.size)
  (buf[off].to_u16 << 8_u16) | buf[off + 1_u64].to_u16
end

def be_u24(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if !tls_slice_in_bounds?(off, 3_u64, buf.size)
  (buf[off].to_u32 << 16_u32) | (buf[off + 1_u64].to_u32 << 8_u32) | buf[off + 2_u64].to_u32
end

def be_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if !tls_slice_in_bounds?(off, 4_u64, buf.size)
  (buf[off].to_u32 << 24_u32) |
    (buf[off + 1_u64].to_u32 << 16_u32) |
    (buf[off + 2_u64].to_u32 << 8_u32) |
    buf[off + 3_u64].to_u32
end

def be_u64(buf: Array[UInt8], off: UInt64) -> UInt64
  return 0_u64 if !tls_slice_in_bounds?(off, 8_u64, buf.size)
  (be_u32(buf, off).to_u64 << 32_u64) | be_u32(buf, off + 4_u64).to_u64
end

# Sanitizes arbitrary untrusted packet strings (Host, SNI, HTTP path, DNS qname) for JSON logs.
pub def json_escape(s: StrView) -> String
  bytes = s.as_bytes
  mut out = String.with_capacity(bytes.size)
  i = 0_u64
  while i < bytes.size
    b = bytes[i]
    if b == 34_u8        # '"'
      out.push_byte!(92_u8)
      out.push_byte!(34_u8)
    elsif b == 92_u8     # '\\'
      out.push_byte!(92_u8)
      out.push_byte!(92_u8)
    elsif b == 10_u8     # '\n'
      out.push_byte!(92_u8)
      out.push_byte!(110_u8)
    elsif b == 13_u8     # '\r'
      out.push_byte!(92_u8)
      out.push_byte!(114_u8)
    elsif b == 9_u8      # '\t'
      out.push_byte!(92_u8)
      out.push_byte!(116_u8)
    elsif b < 32_u8 || b == 127_u8
      # Replace other control bytes with '?' to prevent log injection
      out.push_byte!(63_u8)
    else
      out.push_byte!(b)
    end
    i += 1_u64
  end
  out
end

# Bounds-checked RFC 1035 DNS QNAME extractor from a UDP/53 query payload.
# Rejects compression pointers in the question section and enforces 253-byte max domain length.
pub def extract_dns_qname(payload: Array[UInt8]) -> String?
  # DNS header = 12 bytes: [id:2][flags:2][qdcount:2][ancount:2][nscount:2][arcount:2]
  return nil if !tls_slice_in_bounds?(0_u64, 12_u64, payload.size)
  qdcount = be_u16(payload, 4_u64)
  return nil if qdcount == 0_u16

  mut cur = 12_u64
  mut out = String.with_capacity(64_u64)
  mut labels = 0_u64
  while cur < payload.size
    llen = payload[cur].to_u64
    if llen == 0_u64
      return nil if out.len == 0
      return Some(out)
    end
    # Reject compression pointers (top 2 bits set) and invalid label lengths > 63
    return nil if (llen & 0xC0_u64) != 0_u64 || llen > 63_u64
    lstart = tls_advance_offset(cur, 1_u64, payload.size) or return nil
    lend = tls_advance_offset(lstart, llen, payload.size) or return nil
    if labels > 0_u64
      return nil if out.len + 1 + llen.to_int > 253
      out.push_byte!(46_u8) # '.'
    else
      return nil if llen > 253_u64
    end
    j = 0_u64
    while j < llen
      out.push_byte!(ascii_lower_byte(payload[lstart + j]))
      j += 1_u64
    end
    labels += 1_u64
    cur = lend
  end
  nil
end

# Detects QUIC Long Header Initial packet (RFC 9000 Section 17.2.2):
# byte[0] bit 7 (Form=1), bit 6 (Fixed=1), bits 5..4 (Type=00 Initial).
pub def is_quic_initial?(payload: Array[UInt8]) -> Bool
  return false if payload.size < 1200_u64 && payload.size < 16_u64
  return false if payload.size < 7_u64
  (payload[0_u64] & 0xF0_u8) == 0xC0_u8
end

# Extracts DHCP Message Type (Option 53) from a BOOTP/DHCP UDP payload if present.
pub def extract_dhcp_msg_type(payload: Array[UInt8]) -> UInt8?
  # Minimum BOOTP header (236B) + magic cookie (4B: 99.130.83.99) = 240B
  return nil if !tls_slice_in_bounds?(0_u64, 240_u64, payload.size)
  return nil if payload[236_u64] != 99_u8 || payload[237_u64] != 130_u8 || payload[238_u64] != 83_u8 || payload[239_u64] != 99_u8
  mut cur = 240_u64
  while cur < payload.size
    opt = payload[cur]
    return nil if opt == 255_u8 # End option
    if opt == 0_u8              # Pad option
      cur += 1_u64
    else
      len_end = tls_advance_offset(cur, 2_u64, payload.size) or return nil
      olen = payload[cur + 1_u64].to_u64
      val_end = tls_advance_offset(len_end, olen, payload.size) or return nil
      if opt == 53_u8 && olen == 1_u64
        return Some(payload[len_end])
      end
      cur = val_end
    end
  end
  nil
end

pub def ipv4_to_string(ip: UInt32) -> String
  a = (ip >> 24_u32) & 0xFF_u32
  b = (ip >> 16_u32) & 0xFF_u32
  c = (ip >> 8_u32) & 0xFF_u32
  d = ip & 0xFF_u32
  "#{a}.#{b}.#{c}.#{d}"
end

def ascii_lower_byte(b: UInt8) -> UInt8
  if b >= 65_u8 && b <= 90_u8
    b + 32_u8
  else
    b
  end
end

def to_lower_ascii(s: StrView) -> String
  bytes = s.as_bytes
  mut out = String.with_capacity(bytes.size)
  i = 0_u64
  while i < bytes.size
    out.push_byte!(ascii_lower_byte(bytes[i]))
    i += 1_u64
  end
  out
end

def slice_to_string(buf: Array[UInt8], off: UInt64, len: UInt64) -> String
  return "".to_string if !tls_slice_in_bounds?(off, len, buf.size)
  mut out = String.with_capacity(len)
  i = 0_u64
  while i < len
    out.push_byte!(buf[off + i])
    i += 1_u64
  end
  out
end

# Matches a domain name against a pattern (`*`, exact `api.example.com`, or wildcard `*.example.com`).
pub def domain_matches?(pattern: StrView, host: StrView) -> Bool
  return false if host.len == 0
  p = to_lower_ascii(pattern)
  h = to_lower_ascii(host)
  return true if p == "*" || p == h

  pb = p.as_bytes
  hb = h.as_bytes
  # Wildcard suffix: `*.example.com` matches `sub.example.com` and `a.b.example.com`
  if pb.size >= 3_u64 && pb[0_u64] == 42_u8 && pb[1_u64] == 46_u8
    # suffix includes leading dot `.example.com`
    suffix_len = pb.size - 1_u64
    return false if hb.size <= suffix_len
    start = hb.size - suffix_len
    i = 0_u64
    while i < suffix_len
      return false if hb[start + i] != pb[1_u64 + i]
      i += 1_u64
    end
    return true
  end
  false
end

# ============================================================================
# 2. TLS ClientHello SNI Extractor (RFC 6066)
# ============================================================================

# Extracts the TLS Server Name Indication (SNI) hostname from a TLS record payload.
# Uses `verified total def` offset/bounds kernels at every step to prevent OOB reads.
pub def extract_tls_sni(payload: Array[UInt8]) -> String?
  total = payload.size
  # TLS Record header = 5 bytes: [type:1][ver:2][len:2]
  return nil if !tls_slice_in_bounds?(0_u64, 5_u64, total)
  return nil if payload[0_u64] != TLS_CONTENT_HANDSHAKE

  rec_len = be_u16(payload, 3_u64).to_u64
  rec_end = tls_advance_offset(5_u64, rec_len, total) or return nil

  # Handshake header = 4 bytes: [msg_type:1][msg_len:3]
  hs_body_start = tls_advance_offset(5_u64, 4_u64, rec_end) or return nil
  return nil if payload[5_u64] != TLS_HANDSHAKE_CLIENT_HELLO

  hs_len = be_u24(payload, 6_u64).to_u64
  hs_end = tls_advance_offset(hs_body_start, hs_len, rec_end) or return nil

  # ClientHello fixed fields: client_version (2) + random (32) = 34 bytes
  mut cur = tls_advance_offset(hs_body_start, 34_u64, hs_end) or return nil

  # Session ID: [len:1][bytes:len]
  sid_len_end = tls_advance_offset(cur, 1_u64, hs_end) or return nil
  sid_len = payload[cur].to_u64
  cur = tls_advance_offset(sid_len_end, sid_len, hs_end) or return nil

  # Cipher Suites: [len:2][bytes:len]
  cs_len_end = tls_advance_offset(cur, 2_u64, hs_end) or return nil
  cs_len = be_u16(payload, cur).to_u64
  cur = tls_advance_offset(cs_len_end, cs_len, hs_end) or return nil

  # Compression Methods: [len:1][bytes:len]
  cm_len_end = tls_advance_offset(cur, 1_u64, hs_end) or return nil
  cm_len = payload[cur].to_u64
  cur = tls_advance_offset(cm_len_end, cm_len, hs_end) or return nil

  # Extensions block: [exts_len:2][extensions...]
  exts_len_end = tls_advance_offset(cur, 2_u64, hs_end) or return nil
  exts_len = be_u16(payload, cur).to_u64
  exts_end = tls_advance_offset(exts_len_end, exts_len, hs_end) or return nil
  cur = exts_len_end

  while cur < exts_end
    ext_hdr_end = tls_advance_offset(cur, 4_u64, exts_end) or return nil
    ext_type = be_u16(payload, cur)
    ext_len = be_u16(payload, cur + 2_u64).to_u64
    ext_end = tls_advance_offset(ext_hdr_end, ext_len, exts_end) or return nil

    if ext_type == TLS_EXT_SERVER_NAME
      # ServerNameList: [list_len:2] then entries [name_type:1][name_len:2][name:name_len]
      list_hdr_end = tls_advance_offset(ext_hdr_end, 2_u64, ext_end) or return nil
      list_len = be_u16(payload, ext_hdr_end).to_u64
      list_end = tls_advance_offset(list_hdr_end, list_len, ext_end) or return nil

      mut ecur = list_hdr_end
      while ecur < list_end
        entry_hdr_end = tls_advance_offset(ecur, 3_u64, list_end) or return nil
        name_type = payload[ecur]
        name_len = be_u16(payload, ecur + 1_u64).to_u64
        if name_type == TLS_SNI_HOST_NAME && tls_sni_bounds_valid?(entry_hdr_end, name_len, list_end, rec_end)
          return Some(slice_to_string(payload, entry_hdr_end, name_len))
        end
        ecur = tls_advance_offset(entry_hdr_end, name_len, list_end) or return nil
      end
    end

    cur = ext_end
  end

  nil
end

# ============================================================================
# 3. Cleartext HTTP/1.1 Request Parser & Deterministic Mock Responder
# ============================================================================

pub struct HttpRequestMeta
  method: String
  path: String
  host: String
end

# Parses `METHOD /path HTTP/1.x\r\nHost: ...\r\n` from a TCP payload.
pub def parse_http_request(payload: Array[UInt8]) -> HttpRequestMeta?
  return nil if payload.size < 14_u64
  # Find first line ending `\r\n` or `\n`
  mut line_end = 0_u64
  while line_end < payload.size && payload[line_end] != 10_u8
    line_end += 1_u64
  end
  return nil if line_end < 10_u64

  mut eff_end = line_end
  if eff_end > 0_u64 && payload[eff_end - 1_u64] == 13_u8
    eff_end -= 1_u64
  end

  # Find first space (method) and second space (path)
  mut sp1 = 0_u64
  while sp1 < eff_end && payload[sp1] != 32_u8
    sp1 += 1_u64
  end
  return nil if sp1 == 0_u64 || sp1 >= eff_end

  mut sp2 = sp1 + 1_u64
  while sp2 < eff_end && payload[sp2] != 32_u8
    sp2 += 1_u64
  end
  return nil if sp2 <= sp1 + 1_u64 || sp2 >= eff_end

  method = slice_to_string(payload, 0_u64, sp1)
  path = slice_to_string(payload, sp1 + 1_u64, sp2 - sp1 - 1_u64)
  ver = slice_to_string(payload, sp2 + 1_u64, eff_end - sp2 - 1_u64)
  return nil if ver != "HTTP/1.1" && ver != "HTTP/1.0"

  # Scan headers for `Host:`
  mut host = "".to_string
  mut cur = line_end + 1_u64
  while cur < payload.size
    mut hend = cur
    while hend < payload.size && payload[hend] != 10_u8
      hend += 1_u64
    end
    mut heff = hend
    if heff > cur && payload[heff - 1_u64] == 13_u8
      heff -= 1_u64
    end
    break if heff == cur

    # Check `host:` case-insensitively (5 bytes)
    if heff >= cur + 5_u64 &&
        ascii_lower_byte(payload[cur]) == 104_u8 &&
        ascii_lower_byte(payload[cur + 1_u64]) == 111_u8 &&
        ascii_lower_byte(payload[cur + 2_u64]) == 115_u8 &&
        ascii_lower_byte(payload[cur + 3_u64]) == 116_u8 &&
        payload[cur + 4_u64] == 58_u8
      mut vstart = cur + 5_u64
      while vstart < heff && (payload[vstart] == 32_u8 || payload[vstart] == 9_u8)
        vstart += 1_u64
      end
      # Strip optional `:port` from Host header
      mut vend = vstart
      while vend < heff && payload[vend] != 58_u8
        vend += 1_u64
      end
      host = slice_to_string(payload, vstart, vend - vstart)
      break
    end

    break if hend >= payload.size
    cur = hend + 1_u64
  end

  Some(HttpRequestMeta.new(method: method, path: path, host: host))
end

pub struct HttpMockRule
  id: String
  method: String
  host_pattern: String
  path_prefix: String
  status_code: UInt16
  status_text: String
  content_type: String
  body: String
end

impl HttpMockRule
  pub def json_mock(
    id: StrView,
    method: StrView,
    host_pattern: StrView,
    path_prefix: StrView,
    status_code: UInt16,
    body: StrView
  ) -> HttpMockRule
    st = if status_code == 200_u16
      "OK".to_string
    elsif status_code == 201_u16
      "Created".to_string
    elsif status_code == 403_u16
      "Forbidden".to_string
    elsif status_code == 404_u16
      "Not Found".to_string
    else
      "Mock".to_string
    end
    HttpMockRule.new(
      id: id.to_string,
      method: method.to_string,
      host_pattern: host_pattern.to_string,
      path_prefix: path_prefix.to_string,
      status_code: status_code,
      status_text: st,
      content_type: "application/json".to_string,
      body: body.to_string
    )
  end

  pub def matches?(req: HttpRequestMeta) -> Bool
    return false if @method != "*" && @method != req.method
    return false if @host_pattern != "*" && !domain_matches?(@host_pattern, req.host)
    pb = @path_prefix.as_bytes
    rb = req.path.as_bytes
    return false if rb.size < pb.size
    i = 0_u64
    while i < pb.size
      return false if rb[i] != pb[i]
      i += 1_u64
    end
    true
  end

  pub def build_wire_response -> String
    "HTTP/1.1 #{@status_code} #{@status_text}\r\nContent-Type: #{@content_type}\r\nContent-Length: #{@body.len}\r\nX-Hyperion-Mock: #{@id}\r\nConnection: close\r\n\r\n#{@body}"
  end
end

# ============================================================================
# 4. Declarative Firewall Policy Rules, Decisions & Structured Audit Log
# ============================================================================

pub enum RuleAction = Allow | Deny

pub enum DefaultPolicy = DefaultDeny | DefaultAllow

pub enum AuditAction = Allowed | Denied | Mocked

pub enum FirewallDecision =
  Allow(String) |
  Deny(String, String) |
  MockResponse(String, UInt16, String, String)

pub struct FirewallRule
  id: String
  action: RuleAction
  proto: UInt8
  cidr_network: UInt32
  cidr_prefix: UInt32
  port_min: UInt16
  port_max: UInt16
  domain_pattern: String
end

impl FirewallRule
  pub def allow_domain(id: StrView, domain_pattern: StrView, port: UInt16 = 443_u16) -> FirewallRule
    FirewallRule.new(
      id: id.to_string,
      action: RuleAction::Allow,
      proto: PROTO_TCP,
      cidr_network: 0_u32,
      cidr_prefix: 0_u32,
      port_min: port,
      port_max: port,
      domain_pattern: domain_pattern.to_string
    )
  end

  pub def deny_domain(id: StrView, domain_pattern: StrView) -> FirewallRule
    FirewallRule.new(
      id: id.to_string,
      action: RuleAction::Deny,
      proto: PROTO_ANY,
      cidr_network: 0_u32,
      cidr_prefix: 0_u32,
      port_min: 0_u16,
      port_max: 0_u16,
      domain_pattern: domain_pattern.to_string
    )
  end

  pub def allow_cidr(
    id: StrView,
    network: UInt32,
    prefix: UInt32,
    proto: UInt8 = PROTO_ANY,
    port_min: UInt16 = 0_u16,
    port_max: UInt16 = 0_u16
  ) -> FirewallRule
    p = if prefix <= 32_u32 then prefix else 32_u32 end
    FirewallRule.new(
      id: id.to_string,
      action: RuleAction::Allow,
      proto: proto,
      cidr_network: network,
      cidr_prefix: p,
      port_min: port_min,
      port_max: port_max,
      domain_pattern: "".to_string
    )
  end

  pub def deny_cidr(
    id: StrView,
    network: UInt32,
    prefix: UInt32,
    proto: UInt8 = PROTO_ANY,
    port_min: UInt16 = 0_u16,
    port_max: UInt16 = 0_u16
  ) -> FirewallRule
    p = if prefix <= 32_u32 then prefix else 32_u32 end
    FirewallRule.new(
      id: id.to_string,
      action: RuleAction::Deny,
      proto: proto,
      cidr_network: network,
      cidr_prefix: p,
      port_min: port_min,
      port_max: port_max,
      domain_pattern: "".to_string
    )
  end

  pub def matches?(dst_ip: UInt32, dst_port: UInt16, proto: UInt8, host_or_sni: StrView) -> Bool
    return false if @proto != PROTO_ANY && @proto != proto
    return false if !port_in_range?(dst_port, @port_min, @port_max)
    p = if @cidr_prefix <= 32_u32 then @cidr_prefix else 32_u32 end
    return false if !cidr_contains?(dst_ip, @cidr_network, p)
    if @domain_pattern.len > 0
      return domain_matches?(@domain_pattern, host_or_sni)
    end
    true
  end
end

pub struct AuditEntry
  timestamp_ns: UInt64
  action: AuditAction
  rule_id: String
  reason: String
  src_ip: UInt32
  dst_ip: UInt32
  dst_port: UInt16
  proto: UInt8
  host_or_sni: String
  http_method: String
  http_path: String
  bytes: UInt64
end

impl AuditEntry
  pub def action_name -> String
    match @action
      when AuditAction::Allowed then "allow".to_string
      when AuditAction::Denied  then "deny".to_string
      when AuditAction::Mocked  then "mock".to_string
    end
  end

  pub def to_json -> String
    "{\"ts_ns\":#{@timestamp_ns},\"action\":\"#{action_name}\",\"rule\":\"#{json_escape(@rule_id)}\",\"reason\":\"#{json_escape(@reason)}\",\"src\":\"#{ipv4_to_string(@src_ip)}\",\"dst\":\"#{ipv4_to_string(@dst_ip)}\",\"port\":#{@dst_port},\"proto\":#{@proto},\"host\":\"#{json_escape(@host_or_sni)}\",\"method\":\"#{json_escape(@http_method)}\",\"path\":\"#{json_escape(@http_path)}\",\"bytes\":#{@bytes}}"
  end
end

# ============================================================================
# 4b. Anti-Spoofing, IPv6 Rules, Stateful Conntrack & Anti-DoS Rate Limiter
# ============================================================================

pub struct AntiSpoofConfig
  enabled: Bool
  vm_mac: Array[UInt8]
  assigned_ip: UInt32
  enforce_mac: Bool
  enforce_ip: Bool
  enforce_arp: Bool
  block_rogue_dhcp: Bool
end

impl AntiSpoofConfig
  pub def disabled -> AntiSpoofConfig
    AntiSpoofConfig.new(
      enabled: false,
      vm_mac: Array[UInt8].new,
      assigned_ip: 0_u32,
      enforce_mac: false,
      enforce_ip: false,
      enforce_arp: false,
      block_rogue_dhcp: true
    )
  end

  pub def strict(vm_mac: Array[UInt8], assigned_ip: UInt32) -> AntiSpoofConfig
    AntiSpoofConfig.new(
      enabled: true,
      vm_mac: vm_mac,
      assigned_ip: assigned_ip,
      enforce_mac: true,
      enforce_ip: assigned_ip != 0_u32,
      enforce_arp: true,
      block_rogue_dhcp: true
    )
  end

  pub def mac_matches?(frame: Array[UInt8], offset: UInt64) -> Bool
    return true if !@enforce_mac || @vm_mac.size < 6_u64
    return false if !tls_slice_in_bounds?(offset, 6_u64, frame.size)
    i = 0_u64
    while i < 6_u64
      return false if frame[offset + i] != @vm_mac[i]
      i += 1_u64
    end
    true
  end
end

pub struct Ipv6FirewallRule
  id: String
  action: RuleAction
  proto: UInt8
  net_hi: UInt64
  net_lo: UInt64
  prefix_len: UInt32
  port_min: UInt16
  port_max: UInt16
  domain_pattern: String
end

impl Ipv6FirewallRule
  pub def allow_cidr(
    id: StrView,
    net_hi: UInt64,
    net_lo: UInt64,
    prefix_len: UInt32,
    proto: UInt8 = PROTO_ANY,
    port_min: UInt16 = 0_u16,
    port_max: UInt16 = 0_u16
  ) -> Ipv6FirewallRule
    p = if prefix_len <= 128_u32 then prefix_len else 128_u32 end
    Ipv6FirewallRule.new(
      id: id.to_string,
      action: RuleAction::Allow,
      proto: proto,
      net_hi: net_hi,
      net_lo: net_lo,
      prefix_len: p,
      port_min: port_min,
      port_max: port_max,
      domain_pattern: "".to_string
    )
  end

  pub def deny_cidr(
    id: StrView,
    net_hi: UInt64,
    net_lo: UInt64,
    prefix_len: UInt32,
    proto: UInt8 = PROTO_ANY,
    port_min: UInt16 = 0_u16,
    port_max: UInt16 = 0_u16
  ) -> Ipv6FirewallRule
    p = if prefix_len <= 128_u32 then prefix_len else 128_u32 end
    Ipv6FirewallRule.new(
      id: id.to_string,
      action: RuleAction::Deny,
      proto: proto,
      net_hi: net_hi,
      net_lo: net_lo,
      prefix_len: p,
      port_min: port_min,
      port_max: port_max,
      domain_pattern: "".to_string
    )
  end

  pub def matches?(dst_hi: UInt64, dst_lo: UInt64, dst_port: UInt16, proto: UInt8, host_or_sni: StrView) -> Bool
    return false if @proto != PROTO_ANY && @proto != proto
    return false if !port_in_range?(dst_port, @port_min, @port_max)
    p = if @prefix_len <= 128_u32 then @prefix_len else 128_u32 end
    return false if !ipv6_cidr_contains?(dst_hi, dst_lo, @net_hi, @net_lo, p)
    if @domain_pattern.len > 0
      return domain_matches?(@domain_pattern, host_or_sni)
    end
    true
  end
end

pub enum ConntrackState = SynSent | Established | Closing | UdpActive | IcmpActive

pub struct ConntrackEntry
  src_ip: UInt32
  dst_ip: UInt32
  src_port: UInt16
  dst_port: UInt16
  proto: UInt8
  state: ConntrackState
  expires_ns: UInt64
end

# Bounded O(1)-eviction stateful connection tracker for TCP/UDP/ICMP flows.
pub struct ConntrackTable
  enabled: Bool
  capacity: UInt64
  entries: Array[ConntrackEntry]
  evict_cursor: UInt64
  inserts: UInt64
  hits: UInt64
  evictions: UInt64
end

impl ConntrackTable
  pub def create(capacity: UInt64 = DEFAULT_CONNTRACK_CAPACITY, enabled: Bool = true) -> ConntrackTable
    cap = if capacity >= 1_u64 then capacity else 1_u64 end
    ConntrackTable.new(
      enabled: enabled,
      capacity: cap,
      entries: Array[ConntrackEntry].new,
      evict_cursor: 0_u64,
      inserts: 0_u64,
      hits: 0_u64,
      evictions: 0_u64
    )
  end

  pub def active_count -> UInt64 = @entries.size

  def ttl_for(proto: UInt8, state: ConntrackState) -> UInt64
    if proto == PROTO_TCP
      match state
        when ConntrackState::Established then CONNTRACK_TCP_EST_TTL_NS
        when _                           then CONNTRACK_TCP_SYN_TTL_NS
      end
    elsif proto == PROTO_UDP
      CONNTRACK_UDP_TTL_NS
    else
      CONNTRACK_ICMP_TTL_NS
    end
  end

  # Records or refreshes an allowed outbound flow (guest -> remote).
  pub def track_outbound!(
    src_ip: UInt32,
    dst_ip: UInt32,
    src_port: UInt16,
    dst_port: UInt16,
    proto: UInt8,
    tcp_flags: UInt8,
    now_ns: UInt64
  )
    return if !@enabled
    st = if proto == PROTO_TCP
      if (tcp_flags & (TCP_FLAG_FIN | TCP_FLAG_RST)) != 0_u8
        ConntrackState::Closing
      elsif (tcp_flags & TCP_FLAG_ACK) != 0_u8
        ConntrackState::Established
      else
        ConntrackState::SynSent
      end
    elsif proto == PROTO_UDP
      ConntrackState::UdpActive
    else
      ConntrackState::IcmpActive
    end
    exp = now_ns + ttl_for(proto, st)

    # Update existing flow if present
    i = 0_u64
    while i < @entries.size
      e = @entries[i]
      if e.proto == proto && e.src_ip == src_ip && e.dst_ip == dst_ip && e.src_port == src_port && e.dst_port == dst_port
        @entries[i] = e with { state: st, expires_ns: exp }
        @hits += 1_u64
        return
      end
      i += 1_u64
    end

    entry = ConntrackEntry.new(
      src_ip: src_ip,
      dst_ip: dst_ip,
      src_port: src_port,
      dst_port: dst_port,
      proto: proto,
      state: st,
      expires_ns: exp
    )
    if @entries.size < @capacity
      @entries.push!(entry)
    else
      @entries[@evict_cursor] = entry
      @evict_cursor = audit_ring_next(@evict_cursor, @capacity)
      @evictions += 1_u64
    end
    @inserts += 1_u64
  end

  # Matches an inbound reply packet (remote -> guest) against a live tracked outbound flow.
  pub def match_inbound_reply!(
    remote_ip: UInt32,
    guest_ip: UInt32,
    remote_port: UInt16,
    guest_port: UInt16,
    proto: UInt8,
    tcp_flags: UInt8,
    now_ns: UInt64
  ) -> Bool
    return false if !@enabled
    i = 0_u64
    while i < @entries.size
      e = @entries[i]
      if e.proto == proto && e.src_ip == guest_ip && e.dst_ip == remote_ip && e.src_port == guest_port && e.dst_port == remote_port
        return false if now_ns > e.expires_ns
        next_st = if proto == PROTO_TCP
          if (tcp_flags & (TCP_FLAG_FIN | TCP_FLAG_RST)) != 0_u8
            ConntrackState::Closing
          elsif (tcp_flags & TCP_FLAG_ACK) != 0_u8
            ConntrackState::Established
          else
            e.state
          end
        else
          e.state
        end
        @entries[i] = e with { state: next_st, expires_ns: now_ns + ttl_for(proto, next_st) }
        @hits += 1_u64
        return true
      end
      i += 1_u64
    end
    false
  end
end

# Per-VM Anti-DoS & QoS Rate Limiter (TX/RX bandwidth, PPS, SYN/s, BUM flood).
pub struct RateLimitGuard
  enabled: Bool
  tx_bw: net_advanced.TokenBucketShaper
  rx_bw: net_advanced.TokenBucketShaper
  tx_pps: net_advanced.TokenBucketShaper
  syn_pps: net_advanced.TokenBucketShaper
  bum_pps: net_advanced.TokenBucketShaper
  tx_bw_enabled: Bool
  rx_bw_enabled: Bool
  tx_pps_enabled: Bool
  syn_pps_enabled: Bool
  bum_pps_enabled: Bool
end

impl RateLimitGuard
  pub def unlimited -> RateLimitGuard
    z = net_advanced.TokenBucketShaper.create(1_u64, 1_u64, 0_u64)
    RateLimitGuard.new(
      enabled: false,
      tx_bw: z,
      rx_bw: z,
      tx_pps: z,
      syn_pps: z,
      bum_pps: z,
      tx_bw_enabled: false,
      rx_bw_enabled: false,
      tx_pps_enabled: false,
      syn_pps_enabled: false,
      bum_pps_enabled: false
    )
  end

  pub def configure(
    tx_bytes_per_sec: UInt64 = 0_u64,
    rx_bytes_per_sec: UInt64 = 0_u64,
    max_tx_pps: UInt64 = 0_u64,
    max_syn_pps: UInt64 = 0_u64,
    max_bum_pps: UInt64 = 0_u64,
    start_ts_ns: UInt64 = 0_u64
  ) -> RateLimitGuard
    any = tx_bytes_per_sec > 0_u64 || rx_bytes_per_sec > 0_u64 || max_tx_pps > 0_u64 || max_syn_pps > 0_u64 || max_bum_pps > 0_u64
    tx_b = if tx_bytes_per_sec > 0_u64 then tx_bytes_per_sec else 1_u64 end
    rx_b = if rx_bytes_per_sec > 0_u64 then rx_bytes_per_sec else 1_u64 end
    pps_b = if max_tx_pps > 0_u64 then max_tx_pps else 1_u64 end
    syn_b = if max_syn_pps > 0_u64 then max_syn_pps else 1_u64 end
    bum_b = if max_bum_pps > 0_u64 then max_bum_pps else 1_u64 end
    RateLimitGuard.new(
      enabled: any,
      tx_bw: net_advanced.TokenBucketShaper.create(tx_b, tx_b, start_ts_ns),
      rx_bw: net_advanced.TokenBucketShaper.create(rx_b, rx_b, start_ts_ns),
      tx_pps: net_advanced.TokenBucketShaper.create(pps_b, pps_b, start_ts_ns),
      syn_pps: net_advanced.TokenBucketShaper.create(syn_b, syn_b, start_ts_ns),
      bum_pps: net_advanced.TokenBucketShaper.create(bum_b, bum_b, start_ts_ns),
      tx_bw_enabled: tx_bytes_per_sec > 0_u64,
      rx_bw_enabled: rx_bytes_per_sec > 0_u64,
      tx_pps_enabled: max_tx_pps > 0_u64,
      syn_pps_enabled: max_syn_pps > 0_u64,
      bum_pps_enabled: max_bum_pps > 0_u64
    )
  end

  # Returns nil if allowed, or Some(reason) if a rate limit bucket was exceeded.
  pub def check_tx!(frame_bytes: UInt64, is_bum: Bool, is_syn: Bool, now_ns: UInt64) -> String?
    return nil if !@enabled
    if @tx_pps_enabled && !@tx_pps.consume!(1_u64, now_ns)
      return Some("ratelimit_tx_pps".to_string)
    end
    if @tx_bw_enabled && !@tx_bw.consume!(frame_bytes, now_ns)
      return Some("ratelimit_tx_bw".to_string)
    end
    if is_bum && @bum_pps_enabled && !@bum_pps.consume!(1_u64, now_ns)
      return Some("ratelimit_bum_flood".to_string)
    end
    if is_syn && @syn_pps_enabled && !@syn_pps.consume!(1_u64, now_ns)
      return Some("ratelimit_syn_flood".to_string)
    end
    nil
  end

  pub def check_rx!(frame_bytes: UInt64, now_ns: UInt64) -> Bool
    return true if !@enabled || !@rx_bw_enabled
    @rx_bw.consume!(frame_bytes, now_ns)
  end
end

# Per-VM Cumulative Transfer Quota Guard (TX / RX / Total bytes per billing or session window).
pub enum QuotaAction = Drop | AlertOnly

pub struct NetworkQuotaGuard
  enabled: Bool
  tx_limit_bytes: UInt64
  rx_limit_bytes: UInt64
  total_limit_bytes: UInt64
  tx_used_bytes: UInt64
  rx_used_bytes: UInt64
  action: QuotaAction
  exceeded_drops: UInt64
  exceeded_alerts: UInt64
end

impl NetworkQuotaGuard
  pub def unlimited -> NetworkQuotaGuard
    NetworkQuotaGuard.new(
      enabled: false,
      tx_limit_bytes: 0_u64,
      rx_limit_bytes: 0_u64,
      total_limit_bytes: 0_u64,
      tx_used_bytes: 0_u64,
      rx_used_bytes: 0_u64,
      action: QuotaAction::Drop,
      exceeded_drops: 0_u64,
      exceeded_alerts: 0_u64
    )
  end

  pub def configure(
    tx_limit_bytes: UInt64 = 0_u64,
    rx_limit_bytes: UInt64 = 0_u64,
    total_limit_bytes: UInt64 = 0_u64,
    action: QuotaAction = QuotaAction::Drop
  ) -> NetworkQuotaGuard
    any = tx_limit_bytes > 0_u64 || rx_limit_bytes > 0_u64 || total_limit_bytes > 0_u64
    NetworkQuotaGuard.new(
      enabled: any,
      tx_limit_bytes: tx_limit_bytes,
      rx_limit_bytes: rx_limit_bytes,
      total_limit_bytes: total_limit_bytes,
      tx_used_bytes: 0_u64,
      rx_used_bytes: 0_u64,
      action: action,
      exceeded_drops: 0_u64,
      exceeded_alerts: 0_u64
    )
  end

  pub def total_used_bytes -> UInt64 = @tx_used_bytes + @rx_used_bytes

  pub def reset_usage!
    @tx_used_bytes = 0_u64
    @rx_used_bytes = 0_u64
    @exceeded_drops = 0_u64
    @exceeded_alerts = 0_u64
  end

  # Checks and charges TX bytes against TX and Total quotas. Returns Some(reason) if blocked.
  pub def charge_tx!(pkt_bytes: UInt64) -> String?
    return nil if !@enabled
    tx_over = quota_exceeded?(@tx_used_bytes, pkt_bytes, @tx_limit_bytes)
    tot_over = quota_exceeded?(@tx_used_bytes + @rx_used_bytes, pkt_bytes, @total_limit_bytes)
    if tx_over || tot_over
      match @action
        when QuotaAction::Drop
          @exceeded_drops += 1_u64
          reason = if tx_over then "quota_tx_exceeded".to_string else "quota_total_exceeded".to_string end
          return Some(reason)
        when QuotaAction::AlertOnly
          @exceeded_alerts += 1_u64
      end
    end
    @tx_used_bytes += pkt_bytes
    nil
  end

  # Checks and charges RX bytes against RX and Total quotas. Returns Some(reason) if blocked.
  pub def charge_rx!(pkt_bytes: UInt64) -> String?
    return nil if !@enabled
    rx_over = quota_exceeded?(@rx_used_bytes, pkt_bytes, @rx_limit_bytes)
    tot_over = quota_exceeded?(@tx_used_bytes + @rx_used_bytes, pkt_bytes, @total_limit_bytes)
    if rx_over || tot_over
      match @action
        when QuotaAction::Drop
          @exceeded_drops += 1_u64
          reason = if rx_over then "quota_rx_exceeded".to_string else "quota_total_exceeded".to_string end
          return Some(reason)
        when QuotaAction::AlertOnly
          @exceeded_alerts += 1_u64
      end
    end
    @rx_used_bytes += pkt_bytes
    nil
  end
end

pub struct PacketInspection
  src_ip: UInt32
  dst_ip: UInt32
  src_port: UInt16
  dst_port: UInt16
  proto: UInt8
  payload: Array[UInt8]
  total_bytes: UInt64
end

pub struct L7FirewallEngine
  default_policy: DefaultPolicy
  block_rfc1918: Bool
  block_metadata: Bool
  block_loopback: Bool
  block_cgnat: Bool
  allow_vlan: Bool
  allowed_vlan_id: UInt16
  block_fragments: Bool
  block_ipv6: Bool
  block_quic_443: Bool
  block_external_dot: Bool
  anti_spoof: AntiSpoofConfig
  conntrack: ConntrackTable
  rate_limiter: RateLimitGuard
  quota: NetworkQuotaGuard
  rules: Array[FirewallRule]
  ipv6_rules: Array[Ipv6FirewallRule]
  mock_rules: Array[HttpMockRule]
  audit_log: Array[AuditEntry]
  audit_head: UInt64
  max_audit_entries: UInt64
  allowed_count: UInt64
  denied_count: UInt64
  mocked_count: UInt64
end

impl L7FirewallEngine
  pub def create(
    default_policy: DefaultPolicy = DefaultPolicy::DefaultDeny,
    block_rfc1918: Bool = true,
    block_metadata: Bool = true,
    block_loopback: Bool = true,
    block_cgnat: Bool = false,
    max_audit_entries: UInt64 = DEFAULT_MAX_AUDIT_ENTRIES
  ) -> L7FirewallEngine
    L7FirewallEngine.new(
      default_policy: default_policy,
      block_rfc1918: block_rfc1918,
      block_metadata: block_metadata,
      block_loopback: block_loopback,
      block_cgnat: block_cgnat,
      allow_vlan: false,
      allowed_vlan_id: 0_u16,
      block_fragments: true,
      block_ipv6: false,
      block_quic_443: false,
      block_external_dot: false,
      anti_spoof: AntiSpoofConfig.disabled,
      conntrack: ConntrackTable.create(DEFAULT_CONNTRACK_CAPACITY, true),
      rate_limiter: RateLimitGuard.unlimited,
      quota: NetworkQuotaGuard.unlimited,
      rules: Array[FirewallRule].new,
      ipv6_rules: Array[Ipv6FirewallRule].new,
      mock_rules: Array[HttpMockRule].new,
      audit_log: Array[AuditEntry].new,
      audit_head: 0_u64,
      max_audit_entries: max_audit_entries,
      allowed_count: 0_u64,
      denied_count: 0_u64,
      mocked_count: 0_u64
    )
  end

  pub def set_anti_spoof!(cfg: AntiSpoofConfig)
    @anti_spoof = cfg
  end

  pub def set_rate_limiter!(rl: RateLimitGuard)
    @rate_limiter = rl
  end

  pub def set_quota!(q: NetworkQuotaGuard)
    @quota = q
  end

  pub def reset_quota_usage!
    @quota.reset_usage!
  end

  pub def set_vlan_policy!(allow_vlan: Bool, allowed_vlan_id: UInt16 = 0_u16)
    @allow_vlan = allow_vlan
    @allowed_vlan_id = allowed_vlan_id
  end

  pub def set_strict_l7_guards!(block_quic_443: Bool, block_external_dot: Bool, block_fragments: Bool = true)
    @block_quic_443 = block_quic_443
    @block_external_dot = block_external_dot
    @block_fragments = block_fragments
  end

  pub def add_rule!(rule: FirewallRule)
    @rules.push!(rule)
  end

  pub def add_ipv6_rule!(rule: Ipv6FirewallRule)
    @ipv6_rules.push!(rule)
  end

  # Atomic rule swap for zero-downtime HyperionCtl hot-reload.
  pub def replace_rules!(new_rules: Array[FirewallRule], new_default: DefaultPolicy)
    @rules = new_rules
    @default_policy = new_default
  end

  pub def add_mock_rule!(rule: HttpMockRule)
    @mock_rules.push!(rule)
  end

  pub def audit_count -> UInt64 = @audit_log.size

  # Returns the most recent `limit` audit entries in chronological order.
  pub def audit_tail_json(limit: UInt64 = 64_u64) -> Array[String]
    mut out = Array[String].new
    n = @audit_log.size
    return out if n == 0_u64 || limit == 0_u64
    take_n = if limit < n then limit else n end
    start_logical = n - take_n
    i = 0_u64
    while i < take_n
      phys = (@audit_head + start_logical + i) % n
      out.push!(@audit_log[phys].to_json)
      i += 1_u64
    end
    out
  end

  # O(1) bounded circular ring buffer audit recorder (no O(N) array copy on eviction).
  def record_audit!(entry: AuditEntry)
    match entry.action
      when AuditAction::Allowed then @allowed_count += 1_u64
      when AuditAction::Denied  then @denied_count += 1_u64
      when AuditAction::Mocked  then @mocked_count += 1_u64
    end
    return if @max_audit_entries == 0_u64
    if @audit_log.size < @max_audit_entries
      @audit_log.push!(entry)
    else
      @audit_log[@audit_head] = entry
      @audit_head = audit_ring_next(@audit_head, @max_audit_entries)
    end
  end

  def deny_with_audit!(
    rule_id: StrView,
    reason: StrView,
    src_ip: UInt32,
    dst_ip: UInt32,
    dst_port: UInt16,
    proto: UInt8,
    host_or_sni: StrView,
    total_bytes: UInt64,
    now_ns: UInt64
  ) -> FirewallDecision
    record_audit!(AuditEntry.new(
      timestamp_ns: now_ns,
      action: AuditAction::Denied,
      rule_id: rule_id.to_string,
      reason: reason.to_string,
      src_ip: src_ip,
      dst_ip: dst_ip,
      dst_port: dst_port,
      proto: proto,
      host_or_sni: host_or_sni.to_string,
      http_method: "".to_string,
      http_path: "".to_string,
      bytes: total_bytes
    ))
    FirewallDecision::Deny(rule_id.to_string, reason.to_string)
  end

  # Evaluates an egress packet (L3/L4 + optional TLS SNI or HTTP request payload).
  pub def evaluate_packet!(pkt: PacketInspection, now_ns: UInt64) -> FirewallDecision
    # Extract L7 metadata (TLS SNI or HTTP Host/Method/Path)
    mut host_or_sni = "".to_string
    mut http_method = "".to_string
    mut http_path = "".to_string

    if pkt.proto == PROTO_TCP && pkt.payload.size > 0_u64
      match extract_tls_sni(pkt.payload)
        when Some(sni)
          host_or_sni = sni
        when None
          match parse_http_request(pkt.payload)
            when Some(req)
              host_or_sni = req.host
              http_method = req.method
              http_path = req.path
              # 1. Deterministic HTTP/API Mock rules (intercepts before network egress)
              mi = 0_u64
              while mi < @mock_rules.size
                mr = @mock_rules[mi]
                if mr.matches?(req)
                  wire = mr.build_wire_response
                  record_audit!(AuditEntry.new(
                    timestamp_ns: now_ns,
                    action: AuditAction::Mocked,
                    rule_id: mr.id,
                    reason: "http_mock_match".to_string,
                    src_ip: pkt.src_ip,
                    dst_ip: pkt.dst_ip,
                    dst_port: pkt.dst_port,
                    proto: pkt.proto,
                    host_or_sni: host_or_sni,
                    http_method: http_method,
                    http_path: http_path,
                    bytes: pkt.total_bytes
                  ))
                  return FirewallDecision::MockResponse(mr.id, mr.status_code, mr.body, wire)
                end
                mi += 1_u64
              end
            when None then nil
          end
      end
    elsif pkt.proto == PROTO_UDP && pkt.payload.size > 0_u64
      if pkt.dst_port == DNS_PORT
        match extract_dns_qname(pkt.payload)
          when Some(qname) then host_or_sni = qname
          when None        then nil
        end
      end
    end

    # 1b. Optional QUIC (UDP/443) & External DoT (TCP/853) guardrails to prevent SNI/DNS evasion
    if @block_quic_443 && pkt.proto == PROTO_UDP && pkt.dst_port == HTTPS_PORT
      return deny_with_audit!(
        "builtin:block_quic",
        "quic_udp443_blocked",
        pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.proto, host_or_sni, pkt.total_bytes, now_ns
      )
    end
    if @block_external_dot && pkt.proto == PROTO_TCP && pkt.dst_port == DOT_PORT
      return deny_with_audit!(
        "builtin:block_dot",
        "external_dot_blocked",
        pkt.src_ip, pkt.dst_ip, pkt.dst_port, pkt.proto, host_or_sni, pkt.total_bytes, now_ns
      )
    end

    # 2. Hard-coded RFC1918 / IMDS / Loopback / CGNAT anti-SSRF guardrails
    if @block_metadata && ip_is_metadata_or_link_local?(pkt.dst_ip)
      record_audit!(AuditEntry.new(
        timestamp_ns: now_ns,
        action: AuditAction::Denied,
        rule_id: "builtin:block_metadata".to_string,
        reason: "metadata_endpoint_blocked".to_string,
        src_ip: pkt.src_ip,
        dst_ip: pkt.dst_ip,
        dst_port: pkt.dst_port,
        proto: pkt.proto,
        host_or_sni: host_or_sni,
        http_method: http_method,
        http_path: http_path,
        bytes: pkt.total_bytes
      ))
      return FirewallDecision::Deny("builtin:block_metadata".to_string, "metadata_endpoint_blocked".to_string)
    end

    if @block_rfc1918 && ip_is_rfc1918?(pkt.dst_ip)
      record_audit!(AuditEntry.new(
        timestamp_ns: now_ns,
        action: AuditAction::Denied,
        rule_id: "builtin:block_rfc1918".to_string,
        reason: "rfc1918_private_blocked".to_string,
        src_ip: pkt.src_ip,
        dst_ip: pkt.dst_ip,
        dst_port: pkt.dst_port,
        proto: pkt.proto,
        host_or_sni: host_or_sni,
        http_method: http_method,
        http_path: http_path,
        bytes: pkt.total_bytes
      ))
      return FirewallDecision::Deny("builtin:block_rfc1918".to_string, "rfc1918_private_blocked".to_string)
    end

    if @block_loopback && ip_is_loopback?(pkt.dst_ip)
      record_audit!(AuditEntry.new(
        timestamp_ns: now_ns,
        action: AuditAction::Denied,
        rule_id: "builtin:block_loopback".to_string,
        reason: "loopback_blocked".to_string,
        src_ip: pkt.src_ip,
        dst_ip: pkt.dst_ip,
        dst_port: pkt.dst_port,
        proto: pkt.proto,
        host_or_sni: host_or_sni,
        http_method: http_method,
        http_path: http_path,
        bytes: pkt.total_bytes
      ))
      return FirewallDecision::Deny("builtin:block_loopback".to_string, "loopback_blocked".to_string)
    end

    if @block_cgnat && ip_is_cgnat?(pkt.dst_ip)
      record_audit!(AuditEntry.new(
        timestamp_ns: now_ns,
        action: AuditAction::Denied,
        rule_id: "builtin:block_cgnat".to_string,
        reason: "cgnat_blocked".to_string,
        src_ip: pkt.src_ip,
        dst_ip: pkt.dst_ip,
        dst_port: pkt.dst_port,
        proto: pkt.proto,
        host_or_sni: host_or_sni,
        http_method: http_method,
        http_path: http_path,
        bytes: pkt.total_bytes
      ))
      return FirewallDecision::Deny("builtin:block_cgnat".to_string, "cgnat_blocked".to_string)
    end

    # 3. Declarative rules in priority order (first match wins)
    ri = 0_u64
    while ri < @rules.size
      r = @rules[ri]
      if r.matches?(pkt.dst_ip, pkt.dst_port, pkt.proto, host_or_sni)
        match r.action
          when RuleAction::Allow
            record_audit!(AuditEntry.new(
              timestamp_ns: now_ns,
              action: AuditAction::Allowed,
              rule_id: r.id,
              reason: "rule_allow".to_string,
              src_ip: pkt.src_ip,
              dst_ip: pkt.dst_ip,
              dst_port: pkt.dst_port,
              proto: pkt.proto,
              host_or_sni: host_or_sni,
              http_method: http_method,
              http_path: http_path,
              bytes: pkt.total_bytes
            ))
            return FirewallDecision::Allow(r.id)
          when RuleAction::Deny
            record_audit!(AuditEntry.new(
              timestamp_ns: now_ns,
              action: AuditAction::Denied,
              rule_id: r.id,
              reason: "rule_deny".to_string,
              src_ip: pkt.src_ip,
              dst_ip: pkt.dst_ip,
              dst_port: pkt.dst_port,
              proto: pkt.proto,
              host_or_sni: host_or_sni,
              http_method: http_method,
              http_path: http_path,
              bytes: pkt.total_bytes
            ))
            return FirewallDecision::Deny(r.id, "rule_deny".to_string)
        end
      end
      ri += 1_u64
    end

    # 4. Fallback default policy
    match @default_policy
      when DefaultPolicy::DefaultAllow
        record_audit!(AuditEntry.new(
          timestamp_ns: now_ns,
          action: AuditAction::Allowed,
          rule_id: "default:allow".to_string,
          reason: "default_allow".to_string,
          src_ip: pkt.src_ip,
          dst_ip: pkt.dst_ip,
          dst_port: pkt.dst_port,
          proto: pkt.proto,
          host_or_sni: host_or_sni,
          http_method: http_method,
          http_path: http_path,
          bytes: pkt.total_bytes
        ))
        FirewallDecision::Allow("default:allow".to_string)
      when DefaultPolicy::DefaultDeny
        record_audit!(AuditEntry.new(
          timestamp_ns: now_ns,
          action: AuditAction::Denied,
          rule_id: "default:deny".to_string,
          reason: "default_deny".to_string,
          src_ip: pkt.src_ip,
          dst_ip: pkt.dst_ip,
          dst_port: pkt.dst_port,
          proto: pkt.proto,
          host_or_sni: host_or_sni,
          http_method: http_method,
          http_path: http_path,
          bytes: pkt.total_bytes
        ))
        FirewallDecision::Deny("default:deny".to_string, "default_deny".to_string)
    end
  end

  # Evaluates an IPv6 packet against IPv6 guardrails, declarative IPv6/domain rules, and default policy.
  def evaluate_ipv6_packet!(
    dst_hi: UInt64,
    dst_lo: UInt64,
    dst_port: UInt16,
    proto: UInt8,
    payload: Array[UInt8],
    total_bytes: UInt64,
    now_ns: UInt64
  ) -> FirewallDecision
    if @block_ipv6
      return deny_with_audit!("builtin:block_ipv6", "ipv6_disabled", 0_u32, 0_u32, dst_port, proto, "", total_bytes, now_ns)
    end
    if @block_metadata && ipv6_is_metadata?(dst_hi, dst_lo)
      return deny_with_audit!("builtin:block_ipv6_metadata", "ipv6_metadata_blocked", 0_u32, 0_u32, dst_port, proto, "", total_bytes, now_ns)
    end
    if @block_loopback && ipv6_is_loopback?(dst_hi, dst_lo)
      return deny_with_audit!("builtin:block_ipv6_loopback", "ipv6_loopback_blocked", 0_u32, 0_u32, dst_port, proto, "", total_bytes, now_ns)
    end
    if @block_rfc1918 && ipv6_is_ula?(dst_hi)
      return deny_with_audit!("builtin:block_ipv6_ula", "ipv6_ula_blocked", 0_u32, 0_u32, dst_port, proto, "", total_bytes, now_ns)
    end
    if @block_metadata && ipv6_is_link_local?(dst_hi)
      return deny_with_audit!("builtin:block_ipv6_link_local", "ipv6_link_local_blocked", 0_u32, 0_u32, dst_port, proto, "", total_bytes, now_ns)
    end
    if ipv6_is_v4_mapped?(dst_hi, dst_lo)
      # Unwrap ::ffff:a.b.c.d and apply IPv4 anti-SSRF guardrails
      v4_dst = (dst_lo & 0xFFFF_FFFF_u64).to_u32
      if (@block_metadata && ip_is_metadata_or_link_local?(v4_dst)) ||
          (@block_rfc1918 && ip_is_rfc1918?(v4_dst)) ||
          (@block_loopback && ip_is_loopback?(v4_dst))
        return deny_with_audit!("builtin:block_ipv6_v4mapped", "ipv6_v4mapped_private_blocked", 0_u32, v4_dst, dst_port, proto, "", total_bytes, now_ns)
      end
    end

    mut host_or_sni = "".to_string
    if proto == PROTO_TCP && payload.size > 0_u64
      match extract_tls_sni(payload)
        when Some(sni) then host_or_sni = sni
        when None
          match parse_http_request(payload)
            when Some(req) then host_or_sni = req.host
            when None      then nil
          end
      end
    elsif proto == PROTO_UDP && dst_port == DNS_PORT && payload.size > 0_u64
      match extract_dns_qname(payload)
        when Some(qname) then host_or_sni = qname
        when None        then nil
      end
    end

    if @block_quic_443 && proto == PROTO_UDP && dst_port == HTTPS_PORT
      return deny_with_audit!("builtin:block_quic", "quic_udp443_blocked", 0_u32, 0_u32, dst_port, proto, host_or_sni, total_bytes, now_ns)
    end

    # Match IPv6 CIDR rules first
    ri = 0_u64
    while ri < @ipv6_rules.size
      r = @ipv6_rules[ri]
      if r.matches?(dst_hi, dst_lo, dst_port, proto, host_or_sni)
        match r.action
          when RuleAction::Allow
            record_audit!(AuditEntry.new(
              timestamp_ns: now_ns, action: AuditAction::Allowed, rule_id: r.id,
              reason: "ipv6_rule_allow".to_string, src_ip: 0_u32, dst_ip: 0_u32,
              dst_port: dst_port, proto: proto, host_or_sni: host_or_sni,
              http_method: "".to_string, http_path: "".to_string, bytes: total_bytes
            ))
            return FirewallDecision::Allow(r.id)
          when RuleAction::Deny
            return deny_with_audit!(r.id, "ipv6_rule_deny", 0_u32, 0_u32, dst_port, proto, host_or_sni, total_bytes, now_ns)
        end
      end
      ri += 1_u64
    end

    # Match domain-only rules on IPv6 if SNI/Host/DNS was extracted
    if host_or_sni.len > 0
      di = 0_u64
      while di < @rules.size
        dr = @rules[di]
        if dr.domain_pattern.len > 0 && dr.cidr_prefix == 0_u32 &&
            (dr.proto == PROTO_ANY || dr.proto == proto) &&
            port_in_range?(dst_port, dr.port_min, dr.port_max) &&
            domain_matches?(dr.domain_pattern, host_or_sni)
          match dr.action
            when RuleAction::Allow
              record_audit!(AuditEntry.new(
                timestamp_ns: now_ns, action: AuditAction::Allowed, rule_id: dr.id,
                reason: "ipv6_domain_allow".to_string, src_ip: 0_u32, dst_ip: 0_u32,
                dst_port: dst_port, proto: proto, host_or_sni: host_or_sni,
                http_method: "".to_string, http_path: "".to_string, bytes: total_bytes
              ))
              return FirewallDecision::Allow(dr.id)
            when RuleAction::Deny
              return deny_with_audit!(dr.id, "ipv6_domain_deny", 0_u32, 0_u32, dst_port, proto, host_or_sni, total_bytes, now_ns)
          end
        end
        di += 1_u64
      end
    end

    match @default_policy
      when DefaultPolicy::DefaultAllow
        record_audit!(AuditEntry.new(
          timestamp_ns: now_ns, action: AuditAction::Allowed, rule_id: "default:allow".to_string,
          reason: "default_allow".to_string, src_ip: 0_u32, dst_ip: 0_u32,
          dst_port: dst_port, proto: proto, host_or_sni: host_or_sni,
          http_method: "".to_string, http_path: "".to_string, bytes: total_bytes
        ))
        FirewallDecision::Allow("default:allow".to_string)
      when DefaultPolicy::DefaultDeny
        deny_with_audit!("default:deny", "ipv6_default_deny", 0_u32, 0_u32, dst_port, proto, host_or_sni, total_bytes, now_ns)
    end
  end

  # Parses a raw guest TX Ethernet frame and enforces L2/L3 Anti-Spoofing, VLAN/QinQ guard,
  # Fragmentation guard, Anti-DoS Rate-Limiting, Conntrack recording, and L4/L7 policy.
  pub def evaluate_ethernet_frame!(frame: Array[UInt8], now_ns: UInt64) -> FirewallDecision
    if !tls_slice_in_bounds?(0_u64, ETH_HDR_LEN, frame.size)
      return FirewallDecision::Deny("parse:short_eth".to_string, "ethernet_frame_too_short".to_string)
    end

    # 1. L2 Source MAC anti-spoofing
    if @anti_spoof.enabled && !@anti_spoof.mac_matches?(frame, 6_u64)
      return deny_with_audit!("builtin:mac_spoof", "source_mac_spoofed", 0_u32, 0_u32, 0_u16, 0_u8, "", frame.size, now_ns)
    end

    # 2. EtherType allowlist & IEEE 802.1Q / QinQ double-tagging guard
    mut eth_type = be_u16(frame, 12_u64)
    mut l3_off = ETH_HDR_LEN
    if eth_type == ETH_TYPE_QINQ
      return deny_with_audit!("builtin:vlan_qinq_blocked", "qinq_double_tag_blocked", 0_u32, 0_u32, 0_u16, 0_u8, "", frame.size, now_ns)
    end
    if eth_type == ETH_TYPE_8021Q
      if !@allow_vlan
        return deny_with_audit!("builtin:vlan_not_allowed", "vlan_tag_not_allowed", 0_u32, 0_u32, 0_u16, 0_u8, "", frame.size, now_ns)
      end
      if !tls_slice_in_bounds?(0_u64, 18_u64, frame.size)
        return FirewallDecision::Deny("parse:short_vlan".to_string, "vlan_frame_too_short".to_string)
      end
      tci = be_u16(frame, 14_u64)
      vid = net_advanced.vlan_tci_vid(tci)
      if @allowed_vlan_id != 0_u16 && vid != @allowed_vlan_id
        return deny_with_audit!("builtin:vlan_vid_denied", "vlan_vid_mismatch", 0_u32, 0_u32, vid, 0_u8, "", frame.size, now_ns)
      end
      eth_type = be_u16(frame, 16_u64)
      # Reject stacked/double 802.1Q VLAN hopping
      if eth_type == ETH_TYPE_8021Q || eth_type == ETH_TYPE_QINQ
        return deny_with_audit!("builtin:vlan_qinq_blocked", "vlan_double_tag_blocked", 0_u32, 0_u32, vid, 0_u8, "", frame.size, now_ns)
      end
      l3_off = 18_u64
    end

    if !ethertype_allowed?(eth_type, false)
      return deny_with_audit!("builtin:ethertype_denied", "ethertype_not_allowed", 0_u32, 0_u32, eth_type, 0_u8, "", frame.size, now_ns)
    end

    # Broadcast/Multicast detection (dst MAC bit 0 == 1)
    is_bum = (frame[0_u64] & 1_u8) != 0_u8

    # 3. ARP (0x0806) with Anti-Spoofing validation
    if eth_type == ETH_TYPE_ARP
      if !tls_slice_in_bounds?(l3_off, 28_u64, frame.size)
        return FirewallDecision::Deny("parse:short_arp".to_string, "arp_frame_too_short".to_string)
      end
      match @rate_limiter.check_tx!(frame.size, is_bum, false, now_ns)
        when Some(rl_reason)
          return deny_with_audit!("builtin:ratelimit", rl_reason, 0_u32, 0_u32, 0_u16, 0_u8, "", frame.size, now_ns)
        when None then nil
      end
      if @anti_spoof.enabled && @anti_spoof.enforce_arp
        # ARP sender MAC is at l3_off + 8, sender IPv4 at l3_off + 14
        if !@anti_spoof.mac_matches?(frame, l3_off + 8_u64)
          return deny_with_audit!("builtin:arp_spoof", "arp_sender_mac_spoofed", 0_u32, 0_u32, 0_u16, 0_u8, "", frame.size, now_ns)
        end
        arp_sip = be_u32(frame, l3_off + 14_u64)
        if @anti_spoof.enforce_ip && @anti_spoof.assigned_ip != 0_u32 && arp_sip != 0_u32 && arp_sip != @anti_spoof.assigned_ip
          return deny_with_audit!("builtin:arp_spoof", "arp_sender_ip_spoofed", arp_sip, 0_u32, 0_u16, 0_u8, "", frame.size, now_ns)
        end
      end
      return FirewallDecision::Allow("l2:arp_valid".to_string)
    end

    # 4. IPv6 (0x86DD)
    if eth_type == ETH_TYPE_IPV6
      if !tls_slice_in_bounds?(l3_off, 40_u64, frame.size)
        return FirewallDecision::Deny("parse:short_ipv6".to_string, "ipv6_header_too_short".to_string)
      end
      next_hdr = frame[l3_off + 6_u64]
      if @block_fragments && next_hdr == PROTO_IPV6_FRAG
        return deny_with_audit!("builtin:ipv6_fragment_blocked", "ipv6_fragment_blocked", 0_u32, 0_u32, 0_u16, next_hdr, "", frame.size, now_ns)
      end
      dst_hi = be_u64(frame, l3_off + 24_u64)
      dst_lo = be_u64(frame, l3_off + 32_u64)
      l4_off = l3_off + 40_u64
      mut dst_port = 0_u16
      mut tcp_flags = 0_u8
      mut payload = Array[UInt8].new
      if next_hdr == PROTO_TCP && tls_slice_in_bounds?(l4_off, 20_u64, frame.size)
        dst_port = be_u16(frame, l4_off + 2_u64)
        tcp_flags = frame[l4_off + 13_u64]
        data_off = ((frame[l4_off + 12_u64] >> 4_u8) & 0x0F_u8).to_u64 * 4_u64
        if data_off >= 20_u64 && tls_slice_in_bounds?(l4_off, data_off, frame.size)
          p_start = l4_off + data_off
          i = p_start
          while i < frame.size
            payload.push!(frame[i])
            i += 1_u64
          end
        end
      elsif next_hdr == PROTO_UDP && tls_slice_in_bounds?(l4_off, 8_u64, frame.size)
        dst_port = be_u16(frame, l4_off + 2_u64)
        p_start = l4_off + 8_u64
        i = p_start
        while i < frame.size
          payload.push!(frame[i])
          i += 1_u64
        end
      end
      is_syn = next_hdr == PROTO_TCP && ((tcp_flags & TCP_FLAG_SYN) != 0_u8) && ((tcp_flags & TCP_FLAG_ACK) == 0_u8)
      match @rate_limiter.check_tx!(frame.size, is_bum, is_syn, now_ns)
        when Some(rl_reason)
          return deny_with_audit!("builtin:ratelimit", rl_reason, 0_u32, 0_u32, dst_port, next_hdr, "", frame.size, now_ns)
        when None then nil
      end
      return evaluate_ipv6_packet!(dst_hi, dst_lo, dst_port, next_hdr, payload, frame.size, now_ns)
    end

    # 5. IPv4 (0x0800)
    ip_off = l3_off
    if !tls_slice_in_bounds?(ip_off, 20_u64, frame.size)
      return FirewallDecision::Deny("parse:short_ipv4".to_string, "ipv4_header_too_short".to_string)
    end
    ihl_words = (frame[ip_off] & 0x0F_u8).to_u64
    if ihl_words < 5_u64
      return FirewallDecision::Deny("parse:bad_ihl".to_string, "invalid_ipv4_ihl".to_string)
    end
    ihl = ihl_words * 4_u64
    if !tls_slice_in_bounds?(ip_off, ihl, frame.size)
      return FirewallDecision::Deny("parse:trunc_ipv4".to_string, "truncated_ipv4_header".to_string)
    end

    flags_frag = be_u16(frame, ip_off + 6_u64)
    proto = frame[ip_off + 9_u64]
    src_ip = be_u32(frame, ip_off + 12_u64)
    dst_ip = be_u32(frame, ip_off + 16_u64)

    if @block_fragments && ipv4_is_fragment?(flags_frag)
      return deny_with_audit!("builtin:ipv4_fragment_blocked", "ipv4_fragment_blocked", src_ip, dst_ip, 0_u16, proto, "", frame.size, now_ns)
    end

    l4_off = ip_off + ihl
    mut src_port = 0_u16
    mut dst_port = 0_u16
    mut tcp_flags = 0_u8
    mut payload = Array[UInt8].new

    if proto == PROTO_TCP && tls_slice_in_bounds?(l4_off, 20_u64, frame.size)
      src_port = be_u16(frame, l4_off)
      dst_port = be_u16(frame, l4_off + 2_u64)
      tcp_flags = frame[l4_off + 13_u64]
      data_off = ((frame[l4_off + 12_u64] >> 4_u8) & 0x0F_u8).to_u64 * 4_u64
      if data_off >= 20_u64 && tls_slice_in_bounds?(l4_off, data_off, frame.size)
        p_start = l4_off + data_off
        i = p_start
        while i < frame.size
          payload.push!(frame[i])
          i += 1_u64
        end
      end
    elsif proto == PROTO_UDP && tls_slice_in_bounds?(l4_off, 8_u64, frame.size)
      src_port = be_u16(frame, l4_off)
      dst_port = be_u16(frame, l4_off + 2_u64)
      p_start = l4_off + 8_u64
      i = p_start
      while i < frame.size
        payload.push!(frame[i])
        i += 1_u64
      end
    end

    # 6. Rogue DHCP server guard (blocks guest-originated UDP src_port=67 or DHCP Offer/Ack/Nak)
    if @anti_spoof.block_rogue_dhcp && proto == PROTO_UDP
      if src_port == DHCP_SERVER_PORT
        return deny_with_audit!("builtin:rogue_dhcp", "rogue_dhcp_server_blocked", src_ip, dst_ip, dst_port, proto, "", frame.size, now_ns)
      end
      if dst_port == DHCP_SERVER_PORT || dst_port == DHCP_CLIENT_PORT
        match extract_dhcp_msg_type(payload)
          when Some(mtype)
            if !dhcp_msg_type_allowed_from_guest?(mtype)
              return deny_with_audit!("builtin:rogue_dhcp", "rogue_dhcp_msg_type_blocked", src_ip, dst_ip, dst_port, proto, "", frame.size, now_ns)
            end
          when None then nil
        end
      end
    end

    # 7. L3 Source IP anti-spoofing (allows 0.0.0.0 -> 255.255.255.255:67 client DHCP bootstrap)
    if @anti_spoof.enabled && @anti_spoof.enforce_ip && @anti_spoof.assigned_ip != 0_u32
      is_dhcp_client = proto == PROTO_UDP && src_ip == 0_u32 && dst_ip == 0xFFFF_FFFF_u32 && src_port == DHCP_CLIENT_PORT && dst_port == DHCP_SERVER_PORT
      if !is_dhcp_client && src_ip != @anti_spoof.assigned_ip
        return deny_with_audit!("builtin:ip_spoof", "source_ip_spoofed", src_ip, dst_ip, dst_port, proto, "", frame.size, now_ns)
      end
    end

    # 8. Anti-DoS / Rate Limiting (BW, PPS, SYN/s, BUM) + Cumulative Transfer Quota
    is_syn = proto == PROTO_TCP && ((tcp_flags & TCP_FLAG_SYN) != 0_u8) && ((tcp_flags & TCP_FLAG_ACK) == 0_u8)
    match @rate_limiter.check_tx!(frame.size, is_bum, is_syn, now_ns)
      when Some(rl_reason)
        return deny_with_audit!("builtin:ratelimit", rl_reason, src_ip, dst_ip, dst_port, proto, "", frame.size, now_ns)
      when None then nil
    end
    match @quota.charge_tx!(frame.size)
      when Some(q_reason)
        return deny_with_audit!("builtin:quota", q_reason, src_ip, dst_ip, dst_port, proto, "", frame.size, now_ns)
      when None then nil
    end

    decision = evaluate_packet!(
      PacketInspection.new(
        src_ip: src_ip,
        dst_ip: dst_ip,
        src_port: src_port,
        dst_port: dst_port,
        proto: proto,
        payload: payload,
        total_bytes: frame.size
      ),
      now_ns
    )

    # 9. Record allowed outbound flows into Stateful Conntrack
    match decision
      when FirewallDecision::Allow(_)
        @conntrack.track_outbound!(src_ip, dst_ip, src_port, dst_port, proto, tcp_flags, now_ns)
      when _ then nil
    end
    decision
  end

  # Evaluates an inbound (RX) Ethernet frame destined for the guest:
  # enforces RX bandwidth shaping, EtherType/fragment guards, and Stateful Conntrack fast-allow.
  pub def evaluate_rx_frame!(frame: Array[UInt8], now_ns: UInt64) -> FirewallDecision
    if !tls_slice_in_bounds?(0_u64, ETH_HDR_LEN, frame.size)
      return FirewallDecision::Deny("parse:short_eth".to_string, "rx_ethernet_frame_too_short".to_string)
    end
    if !@rate_limiter.check_rx!(frame.size, now_ns)
      return deny_with_audit!("builtin:ratelimit_rx", "ratelimit_rx_bw", 0_u32, 0_u32, 0_u16, 0_u8, "", frame.size, now_ns)
    end
    match @quota.charge_rx!(frame.size)
      when Some(q_reason)
        return deny_with_audit!("builtin:quota_rx", q_reason, 0_u32, 0_u32, 0_u16, 0_u8, "", frame.size, now_ns)
      when None then nil
    end
    eth_type = be_u16(frame, 12_u64)
    if eth_type == ETH_TYPE_ARP
      return FirewallDecision::Allow("rx:arp".to_string)
    end
    if eth_type != ETH_TYPE_IPV4
      if eth_type == ETH_TYPE_IPV6 && !@block_ipv6
        match @default_policy
          when DefaultPolicy::DefaultAllow then return FirewallDecision::Allow("rx:ipv6_default_allow".to_string)
          when DefaultPolicy::DefaultDeny  then return deny_with_audit!("rx:ipv6_deny", "rx_ipv6_unsolicited", 0_u32, 0_u32, 0_u16, 0_u8, "", frame.size, now_ns)
        end
      end
      return deny_with_audit!("rx:ethertype_denied", "rx_ethertype_not_allowed", 0_u32, 0_u32, eth_type, 0_u8, "", frame.size, now_ns)
    end

    ip_off = ETH_HDR_LEN
    if !tls_slice_in_bounds?(ip_off, 20_u64, frame.size)
      return FirewallDecision::Deny("parse:short_ipv4".to_string, "rx_ipv4_too_short".to_string)
    end
    ihl = (frame[ip_off] & 0x0F_u8).to_u64 * 4_u64
    if ihl < 20_u64 || !tls_slice_in_bounds?(ip_off, ihl, frame.size)
      return FirewallDecision::Deny("parse:bad_ihl".to_string, "rx_invalid_ipv4_ihl".to_string)
    end
    if @block_fragments && ipv4_is_fragment?(be_u16(frame, ip_off + 6_u64))
      return deny_with_audit!("rx:fragment_blocked", "rx_ipv4_fragment_blocked", 0_u32, 0_u32, 0_u16, 0_u8, "", frame.size, now_ns)
    end

    proto = frame[ip_off + 9_u64]
    remote_ip = be_u32(frame, ip_off + 12_u64)
    guest_ip = be_u32(frame, ip_off + 16_u64)
    l4_off = ip_off + ihl
    mut remote_port = 0_u16
    mut guest_port = 0_u16
    mut tcp_flags = 0_u8
    if proto == PROTO_TCP && tls_slice_in_bounds?(l4_off, 20_u64, frame.size)
      remote_port = be_u16(frame, l4_off)
      guest_port = be_u16(frame, l4_off + 2_u64)
      tcp_flags = frame[l4_off + 13_u64]
    elsif proto == PROTO_UDP && tls_slice_in_bounds?(l4_off, 8_u64, frame.size)
      remote_port = be_u16(frame, l4_off)
      guest_port = be_u16(frame, l4_off + 2_u64)
    end

    # Allow replies to tracked outbound connections (ESTABLISHED / RELATED)
    if @conntrack.match_inbound_reply!(remote_ip, guest_ip, remote_port, guest_port, proto, tcp_flags, now_ns)
      return FirewallDecision::Allow("conntrack:established".to_string)
    end

    # Allow DHCP server responses if embedded DHCP is disabled
    if proto == PROTO_UDP && remote_port == DHCP_SERVER_PORT && guest_port == DHCP_CLIENT_PORT
      return FirewallDecision::Allow("rx:dhcp_reply".to_string)
    end

    match @default_policy
      when DefaultPolicy::DefaultAllow
        FirewallDecision::Allow("rx:default_allow".to_string)
      when DefaultPolicy::DefaultDeny
        deny_with_audit!("rx:default_deny", "rx_unsolicited_denied", remote_ip, guest_ip, guest_port, proto, "", frame.size, now_ns)
    end
  end

  # Builds a synthetic Ethernet/IPv4/TCP reply frame carrying an HTTP mock wire payload.
  pub def build_mock_tcp_reply_frame(req_frame: Array[UInt8], wire_http: StrView) -> Array[UInt8]
    http_bytes = wire_http.as_bytes
    total_len = (40_u64 + http_bytes.size).to_u16
    mut rep = Array[UInt8].new
    # Swap Ethernet dst/src MAC (12B) + EtherType IPv4 (2B)
    i = 0_u64
    while i < 6_u64
      rep.push!(req_frame[6_u64 + i])
      i += 1_u64
    end
    j = 0_u64
    while j < 6_u64
      rep.push!(req_frame[j])
      j += 1_u64
    end
    rep.push!(0x08_u8)
    rep.push!(0x00_u8)

    # IPv4 header (20B) with swapped src/dst IP
    ip_off = ETH_HDR_LEN
    ihl = (req_frame[ip_off] & 0x0F_u8).to_u64 * 4_u64
    src_ip = be_u32(req_frame, ip_off + 12_u64)
    dst_ip = be_u32(req_frame, ip_off + 16_u64)
    rep.push!(0x45_u8)
    rep.push!(0_u8)
    rep.push!(((total_len >> 8_u16) & 0xFF_u16).to_u8)
    rep.push!((total_len & 0xFF_u16).to_u8)
    rep.push!(0x00_u8)
    rep.push!(0x02_u8)
    rep.push!(0x40_u8)
    rep.push!(0x00_u8)
    rep.push!(64_u8)
    rep.push!(PROTO_TCP)
    rep.push!(0_u8)
    rep.push!(0_u8)
    # src_ip = original dst_ip, dst_ip = original src_ip
    rep.push!(((dst_ip >> 24_u32) & 0xFF_u32).to_u8)
    rep.push!(((dst_ip >> 16_u32) & 0xFF_u32).to_u8)
    rep.push!(((dst_ip >> 8_u32) & 0xFF_u32).to_u8)
    rep.push!((dst_ip & 0xFF_u32).to_u8)
    rep.push!(((src_ip >> 24_u32) & 0xFF_u32).to_u8)
    rep.push!(((src_ip >> 16_u32) & 0xFF_u32).to_u8)
    rep.push!(((src_ip >> 8_u32) & 0xFF_u32).to_u8)
    rep.push!((src_ip & 0xFF_u32).to_u8)

    # TCP header (20B) with swapped src/dst port
    l4_off = ip_off + ihl
    src_port = be_u16(req_frame, l4_off)
    dst_port = be_u16(req_frame, l4_off + 2_u64)
    rep.push!(((dst_port >> 8_u16) & 0xFF_u16).to_u8)
    rep.push!((dst_port & 0xFF_u16).to_u8)
    rep.push!(((src_port >> 8_u16) & 0xFF_u16).to_u8)
    rep.push!((src_port & 0xFF_u16).to_u8)
    # seq(4) + ack(4)
    k = 0_u64
    while k < 8_u64
      rep.push!(0_u8)
      k += 1_u64
    end
    rep.push!(0x50_u8) # data offset = 20B
    rep.push!(0x18_u8) # PSH | ACK
    rep.push!(0xFF_u8)
    rep.push!(0xFF_u8)
    rep.push!(0_u8)
    rep.push!(0_u8)
    rep.push!(0_u8)
    rep.push!(0_u8)

    # Append HTTP mock wire payload
    bi = 0_u64
    while bi < http_bytes.size
      rep.push!(http_bytes[bi])
      bi += 1_u64
    end
    rep
  end

  # Live AF_UNIX sidecar pump: reads one frame from `guest_sock`, evaluates L7 policy,
  # forwards allowed frames to `upstream_sock`, drops denied frames, or injects HTTP mock replies back to `guest_sock`.
  pub def pump_once!(
    mut guest_sock: net_advanced.LiveRootlessSocket,
    mut upstream_sock: net_advanced.LiveRootlessSocket,
    now_ns: UInt64
  ) -> Result[FirewallPumpOutcome, String]
    frame_opt = try guest_sock.recv_frame!
    match frame_opt
      when None
        Ok(FirewallPumpOutcome::Idle)
      when Some(frame)
        match evaluate_ethernet_frame!(frame, now_ns)
          when FirewallDecision::Allow(rule_id)
            _ = try upstream_sock.send_frame!(frame)
            Ok(FirewallPumpOutcome::Forwarded(rule_id, frame.size))
          when FirewallDecision::Deny(rule_id, reason)
            Ok(FirewallPumpOutcome::Blocked(rule_id, reason))
          when FirewallDecision::MockResponse(rule_id, status, _, wire_http)
            reply_eth = build_mock_tcp_reply_frame(frame, wire_http)
            _ = try guest_sock.send_frame!(reply_eth)
            Ok(FirewallPumpOutcome::MockReplied(rule_id, status, wire_http))
        end
    end
  end
end

pub enum FirewallPumpOutcome =
  Idle |
  Forwarded(String, UInt64) |
  Blocked(String, String) |
  MockReplied(String, UInt16, String)
