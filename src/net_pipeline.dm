# Hyperion — Transport-Agnostic VM Network Security & DHCP Pipeline (`VmNetPipeline`)
#
# Shared by both `HyperNet` (0x4859:0x0400 native NIC) and `VirtioNet` (Day-0 fallback):
#   1. Embedded RFC 2131 DHCP responder per VM (deterministic IPAM IP without host dnsmasq)
#   2. L2/L3 Anti-Spoofing (MAC, IP, ARP, rogue DHCP blocker)
#   3. Anti-DoS Rate Limiting (BW, PPS, SYN/s, BUM) & Cumulative Transfer Quotas
#   4. Stateful Conntrack + IPv4/IPv6/L7 Firewall (TLS SNI, HTTP, DNS, QUIC)
#   5. Atomic hot-reload & telemetry JSON export for HyperionCtl

module HyperionNetPipeline

import net_firewall
import slirp

pub enum TxPipelineAction =
  Forward |
  Drop(String) |
  InjectReply(Array[UInt8])

# Parses dotted IPv4 string ("10.10.100.15") into host-order UInt32.
pub def parse_ipv4_str(s: StrView) -> UInt32?
  bytes = s.as_bytes
  return nil if bytes.size < 7_u64 || bytes.size > 15_u64
  mut octets = Array[UInt32].new
  mut cur = 0_u32
  mut digits = 0_u32
  i = 0_u64
  while i < bytes.size
    b = bytes[i]
    if b == 46_u8 # '.'
      return nil if digits == 0_u32 || cur > 255_u32
      octets.push!(cur)
      cur = 0_u32
      digits = 0_u32
    elsif b >= 48_u8 && b <= 57_u8
      cur = cur * 10_u32 + (b - 48_u8).to_u32
      return nil if cur > 255_u32
      digits += 1_u32
    else
      return nil
    end
    i += 1_u64
  end
  return nil if digits == 0_u32 || cur > 255_u32
  octets.push!(cur)
  return nil if octets.size != 4_u64
  Some(net_firewall.ipv4_pack(octets[0].to_u8, octets[1].to_u8, octets[2].to_u8, octets[3].to_u8))
end

pub struct VmNetPipeline
  enabled: Bool
  embedded_dhcp: Bool
  assigned_ip: UInt32
  prefix_len: UInt32
  gateway_ip: UInt32
  dns_ip: UInt32
  firewall: net_firewall.L7FirewallEngine
  dhcp_responder: slirp.SlirpStack
  tx_forwarded: UInt64
  tx_dropped: UInt64
  tx_dhcp_replied: UInt64
  tx_mock_replied: UInt64
  rx_forwarded: UInt64
  rx_dropped: UInt64
end

impl VmNetPipeline
  # Zero-overhead passthrough pipeline (default when no policy/DHCP is configured).
  pub def passthrough -> VmNetPipeline
    VmNetPipeline.new(
      enabled: false,
      embedded_dhcp: false,
      assigned_ip: 0_u32,
      prefix_len: 24_u32,
      gateway_ip: 0_u32,
      dns_ip: 0_u32,
      firewall: net_firewall.L7FirewallEngine.create(
        default_policy: net_firewall.DefaultPolicy::DefaultAllow,
        block_rfc1918: false,
        block_metadata: false,
        block_loopback: false,
        max_audit_entries: 0_u64
      ),
      dhcp_responder: slirp.SlirpStack.create,
      tx_forwarded: 0_u64,
      tx_dropped: 0_u64,
      tx_dhcp_replied: 0_u64,
      tx_mock_replied: 0_u64,
      rx_forwarded: 0_u64,
      rx_dropped: 0_u64
    )
  end

  # Creates an active transport-agnostic security & embedded DHCP pipeline for a VM.
  pub def create_for_vm(
    vm_mac: Array[UInt8],
    assigned_ip: UInt32,
    prefix_len: UInt32,
    gateway_ip: UInt32,
    dns_ip: UInt32,
    embedded_dhcp: Bool,
    anti_spoof: Bool,
    default_policy: net_firewall.DefaultPolicy = net_firewall.DefaultPolicy::DefaultAllow,
    block_rfc1918: Bool = false,
    block_metadata: Bool = true,
    block_loopback: Bool = true
  ) -> VmNetPipeline
    p = if prefix_len <= 32_u32 then prefix_len else 24_u32 end
    mask = net_firewall.cidr_prefix_mask(p)
    mut fw = net_firewall.L7FirewallEngine.create(
      default_policy: default_policy,
      block_rfc1918: block_rfc1918,
      block_metadata: block_metadata,
      block_loopback: block_loopback
    )
    if anti_spoof
      fw.set_anti_spoof!(net_firewall.AntiSpoofConfig.strict(vm_mac, assigned_ip))
    end
    eff_gw = if gateway_ip != 0_u32 then gateway_ip else slirp.SLIRP_GATEWAY_IP end
    eff_dns = if dns_ip != 0_u32 then dns_ip else eff_gw end
    eff_ip = if assigned_ip != 0_u32 then assigned_ip else slirp.SLIRP_GUEST_IP end
    dhcp = slirp.SlirpStack.create_for_vm(eff_ip, mask, eff_gw, eff_dns)
    VmNetPipeline.new(
      enabled: true,
      embedded_dhcp: embedded_dhcp && assigned_ip != 0_u32,
      assigned_ip: assigned_ip,
      prefix_len: p,
      gateway_ip: eff_gw,
      dns_ip: eff_dns,
      firewall: take fw,
      dhcp_responder: take dhcp,
      tx_forwarded: 0_u64,
      tx_dropped: 0_u64,
      tx_dhcp_replied: 0_u64,
      tx_mock_replied: 0_u64,
      rx_forwarded: 0_u64,
      rx_dropped: 0_u64
    )
  end

  # Evaluates a raw guest TX Ethernet frame.
  pub def process_tx_frame!(frame: Array[UInt8], now_ns: UInt64) -> TxPipelineAction
    if !@enabled
      @tx_forwarded += 1_u64
      return TxPipelineAction::Forward
    end

    # 1. Intercept DHCP Discover/Request locally if embedded DHCP is enabled (never hits bridge)
    if @embedded_dhcp
      # Still enforce source MAC anti-spoofing before answering DHCP
      if @firewall.anti_spoof.enabled && !@firewall.anti_spoof.mac_matches?(frame, 6_u64)
        @tx_dropped += 1_u64
        return TxPipelineAction::Drop("source_mac_spoofed".to_string)
      end
      match @dhcp_responder.try_handle_dhcp!(frame)
        when Some(reply_frame)
          @tx_dhcp_replied += 1_u64
          return TxPipelineAction::InjectReply(reply_frame)
        when None then nil
      end
    end

    # 2. Full Anti-Spoofing + Anti-DoS + Quotas + Conntrack + L7 Firewall evaluation
    match @firewall.evaluate_ethernet_frame!(frame, now_ns)
      when net_firewall.FirewallDecision::Allow(_)
        @tx_forwarded += 1_u64
        TxPipelineAction::Forward
      when net_firewall.FirewallDecision::Deny(_, reason)
        @tx_dropped += 1_u64
        TxPipelineAction::Drop(reason)
      when net_firewall.FirewallDecision::MockResponse(_, _, _, wire_http)
        @tx_mock_replied += 1_u64
        reply = @firewall.build_mock_tcp_reply_frame(frame, wire_http)
        TxPipelineAction::InjectReply(reply)
    end
  end

  # Evaluates an inbound (host -> guest) raw Ethernet frame.
  pub def process_rx_frame!(frame: Array[UInt8], now_ns: UInt64) -> Bool
    if !@enabled
      @rx_forwarded += 1_u64
      return true
    end
    match @firewall.evaluate_rx_frame!(frame, now_ns)
      when net_firewall.FirewallDecision::Allow(_)
        @rx_forwarded += 1_u64
        true
      when _
        @rx_dropped += 1_u64
        false
    end
  end

  # Atomic hot-reload of firewall rules & default policy (zero VM restart).
  pub def hot_reload_rules!(new_rules: Array[net_firewall.FirewallRule], new_default: net_firewall.DefaultPolicy)
    @firewall.replace_rules!(new_rules, new_default)
    @enabled = true
  end

  pub def update_quota!(
    tx_limit_bytes: UInt64,
    rx_limit_bytes: UInt64,
    total_limit_bytes: UInt64,
    alert_only: Bool = false,
    reset_usage: Bool = false
  )
    act = if alert_only then net_firewall.QuotaAction::AlertOnly else net_firewall.QuotaAction::Drop end
    @firewall.set_quota!(net_firewall.NetworkQuotaGuard.configure(
      tx_limit_bytes: tx_limit_bytes,
      rx_limit_bytes: rx_limit_bytes,
      total_limit_bytes: total_limit_bytes,
      action: act
    ))
    if reset_usage
      @firewall.reset_quota_usage!
    end
    @enabled = true
  end

  pub def update_rate_limits!(
    tx_bps: UInt64,
    rx_bps: UInt64,
    max_tx_pps: UInt64,
    max_syn_pps: UInt64,
    max_bum_pps: UInt64,
    now_ns: UInt64
  )
    @firewall.set_rate_limiter!(net_firewall.RateLimitGuard.configure(
      tx_bytes_per_sec: tx_bps,
      rx_bytes_per_sec: rx_bps,
      max_tx_pps: max_tx_pps,
      max_syn_pps: max_syn_pps,
      max_bum_pps: max_bum_pps,
      start_ts_ns: now_ns
    ))
    @enabled = true
  end

  pub def stats_json -> String
    "{\"enabled\":#{@enabled},\"embedded_dhcp\":#{@embedded_dhcp},\"assigned_ip\":\"#{net_firewall.ipv4_to_string(@assigned_ip)}\",\"tx_forwarded\":#{@tx_forwarded},\"tx_dropped\":#{@tx_dropped},\"tx_dhcp_replied\":#{@tx_dhcp_replied},\"rx_forwarded\":#{@rx_forwarded},\"rx_dropped\":#{@rx_dropped},\"fw_allowed\":#{@firewall.allowed_count},\"fw_denied\":#{@firewall.denied_count},\"conntrack_active\":#{@firewall.conntrack.active_count},\"quota_tx_used\":#{@firewall.quota.tx_used_bytes},\"quota_rx_used\":#{@firewall.quota.rx_used_bytes},\"quota_drops\":#{@firewall.quota.exceeded_drops}}"
  end
end
