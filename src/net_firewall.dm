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

pub const ETH_HDR_LEN: UInt64 = 14_u64
pub const ETH_TYPE_IPV4: UInt16 = 0x0800_u16

pub const TLS_CONTENT_HANDSHAKE: UInt8 = 22_u8
pub const TLS_HANDSHAKE_CLIENT_HELLO: UInt8 = 1_u8
pub const TLS_EXT_SERVER_NAME: UInt16 = 0_u16
pub const TLS_SNI_HOST_NAME: UInt8 = 0_u8

pub const DEFAULT_MAX_AUDIT_ENTRIES: UInt64 = 4096_u64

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
    "{\"ts_ns\":#{@timestamp_ns},\"action\":\"#{action_name}\",\"rule\":\"#{@rule_id}\",\"reason\":\"#{@reason}\",\"src\":\"#{ipv4_to_string(@src_ip)}\",\"dst\":\"#{ipv4_to_string(@dst_ip)}\",\"port\":#{@dst_port},\"proto\":#{@proto},\"host\":\"#{@host_or_sni}\",\"method\":\"#{@http_method}\",\"path\":\"#{@http_path}\",\"bytes\":#{@bytes}}"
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
  rules: Array[FirewallRule]
  mock_rules: Array[HttpMockRule]
  audit_log: Array[AuditEntry]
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
      rules: Array[FirewallRule].new,
      mock_rules: Array[HttpMockRule].new,
      audit_log: Array[AuditEntry].new,
      max_audit_entries: max_audit_entries,
      allowed_count: 0_u64,
      denied_count: 0_u64,
      mocked_count: 0_u64
    )
  end

  pub def add_rule!(rule: FirewallRule)
    @rules.push!(rule)
  end

  pub def add_mock_rule!(rule: HttpMockRule)
    @mock_rules.push!(rule)
  end

  pub def audit_count -> UInt64 = @audit_log.size

  def record_audit!(entry: AuditEntry)
    match entry.action
      when AuditAction::Allowed then @allowed_count += 1_u64
      when AuditAction::Denied  then @denied_count += 1_u64
      when AuditAction::Mocked  then @mocked_count += 1_u64
    end
    return if @max_audit_entries == 0_u64
    if @audit_log.size >= @max_audit_entries
      # Evict oldest entry (FIFO ring shift)
      mut trimmed = Array[AuditEntry].new
      i = 1_u64
      while i < @audit_log.size
        trimmed.push!(@audit_log[i])
        i += 1_u64
      end
      @audit_log = trimmed
    end
    @audit_log.push!(entry)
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

  # Parses a raw Ethernet/IPv4/(TCP|UDP) frame from a vhost-user-net sidecar queue and evaluates it.
  pub def evaluate_ethernet_frame!(frame: Array[UInt8], now_ns: UInt64) -> FirewallDecision
    if !tls_slice_in_bounds?(0_u64, ETH_HDR_LEN, frame.size)
      return FirewallDecision::Deny("parse:short_eth".to_string, "ethernet_frame_too_short".to_string)
    end
    eth_type = be_u16(frame, 12_u64)
    if eth_type != ETH_TYPE_IPV4
      # Non-IPv4 (e.g. ARP) allowed through L2
      return FirewallDecision::Allow("l2:non_ipv4".to_string)
    end
    ip_off = ETH_HDR_LEN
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

    proto = frame[ip_off + 9_u64]
    src_ip = be_u32(frame, ip_off + 12_u64)
    dst_ip = be_u32(frame, ip_off + 16_u64)
    l4_off = ip_off + ihl

    mut src_port = 0_u16
    mut dst_port = 0_u16
    mut payload = Array[UInt8].new

    if proto == PROTO_TCP && tls_slice_in_bounds?(l4_off, 20_u64, frame.size)
      src_port = be_u16(frame, l4_off)
      dst_port = be_u16(frame, l4_off + 2_u64)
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

    evaluate_packet!(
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
  end

  # Builds a synthetic Ethernet/IPv4/TCP reply frame carrying an HTTP mock wire payload.
  def build_mock_tcp_reply_frame(req_frame: Array[UInt8], wire_http: StrView) -> Array[UInt8]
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
