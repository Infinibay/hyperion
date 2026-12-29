# Hyperion — Native HyperNet (`HNet`, 0x4859:0x0400) RSpec Suite
#
# Verifies:
#   - BAR0 control registers, read-only Identity/IP Config page (immutability), and Seqlock telemetry
#   - SPSC TX/RX descriptor rings & verified slab OOB/invalid-flag rejection
#   - Transport-agnostic VmNetPipeline integration: Embedded DHCP, Anti-Spoofing, Conntrack & Quotas

module HyperionHyperNetSpec

import std.test
import src.hypernet as hnet
import src.net_firewall as fw
import src.net_pipeline as pipe
import src.slirp as slirp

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

def build_simple_ipv4_tcp(src_mac: Array[UInt8], src_ip: UInt32, dst_ip: UInt32, sport: UInt16, dport: UInt16) -> Array[UInt8]
  mut f = Array[UInt8].new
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
  push_u16_be!(mut f, 0x0800_u16)
  # IPv4 20B
  f.push!(0x45_u8)
  f.push!(0_u8)
  push_u16_be!(mut f, 40_u16)
  push_u16_be!(mut f, 1_u16)
  push_u16_be!(mut f, 0x4000_u16)
  f.push!(64_u8)
  f.push!(6_u8)
  push_u16_be!(mut f, 0_u16)
  push_u32_be!(mut f, src_ip)
  push_u32_be!(mut f, dst_ip)
  # TCP 20B
  push_u16_be!(mut f, sport)
  push_u16_be!(mut f, dport)
  push_u32_be!(mut f, 1_u32)
  push_u32_be!(mut f, 0_u32)
  f.push!(0x50_u8)
  f.push!(0x02_u8)
  push_u16_be!(mut f, 65535_u16)
  push_u16_be!(mut f, 0_u16)
  push_u16_be!(mut f, 0_u16)
  f
end

describe "HyperNet (0x4859:0x0400) Native PCIe NIC" do
  it "exposes BAR0 magic, immutable MMIO IP/DNS identity config, and rejects guest overwrites" do
    vm_mac = [0x52_u8, 0x54_u8, 0x00_u8, 0x48_u8, 0x59_u8, 0x77_u8]
    vm_ip = fw.ipv4_pack(10_u8, 10_u8, 100_u8, 42_u8)
    gw_ip = fw.ipv4_pack(10_u8, 10_u8, 100_u8, 1_u8)
    dns_ip = fw.ipv4_pack(1_u8, 1_u8, 1_u8, 1_u8)

    mut dev = match hnet.HyperNetDevice.create(
      vm_mac,
      queue_pairs: 4_u16,
      ring_size: 64_u32,
      slab_count: 128_u32,
      assigned_ipv4: vm_ip,
      prefix_len: 24_u8,
      gateway_ipv4: gw_ip,
      dns1_ipv4: dns_ip,
      mtu: 1500_u16,
      anti_spoof_active: true
    )
      when Ok(d) then d
      when Err(_)
        assert(false)
        return 0
    end

    expect(dev.bar0_read(0x0000_u64, 4_u32)).to_eq(hnet.HNET_MAGIC.to_u64)
    expect(dev.bar0_read(0x0004_u64, 4_u32)).to_eq(hnet.HNET_VERSION.to_u64)
    expect(dev.bar0_read(hnet.HNET_BAR0_IDCFG_OFF + 0x08_u64, 4_u32)).to_eq(vm_ip.to_u64)
    expect(dev.bar0_read(hnet.HNET_BAR0_IDCFG_OFF + 0x0C_u64, 4_u32)).to_eq(gw_ip.to_u64)
    expect(dev.bar0_read(hnet.HNET_BAR0_IDCFG_OFF + 0x10_u64, 4_u32)).to_eq(dns_ip.to_u64)

    # Guest attempt to overwrite assigned IP in BAR0 Identity page must be ignored
    expect(dev.bar0_write!(hnet.HNET_BAR0_IDCFG_OFF + 0x08_u64, 4_u32, 0x01020304_u64, 100_u64)).to_be_false
    expect(dev.bar0_read(hnet.HNET_BAR0_IDCFG_OFF + 0x08_u64, 4_u32)).to_eq(vm_ip.to_u64)
  end

  it "enforces slab bounds, anti-spoofing, conntrack, quotas & seqlock telemetry over SPSC rings" do
    vm_mac = [0x52_u8, 0x54_u8, 0x00_u8, 0x48_u8, 0x59_u8, 0x88_u8]
    bad_mac = [0x52_u8, 0x54_u8, 0x00_u8, 0xBA_u8, 0xAD_u8, 0x00_u8]
    vm_ip = fw.ipv4_pack(10_u8, 10_u8, 100_u8, 50_u8)
    gw_ip = fw.ipv4_pack(10_u8, 10_u8, 100_u8, 1_u8)
    pub_ip = fw.ipv4_pack(93_u8, 184_u8, 216_u8, 34_u8)

    mut dev = match hnet.HyperNetDevice.create(
      vm_mac,
      queue_pairs: 2_u16,
      ring_size: 32_u32,
      slab_count: 64_u32,
      assigned_ipv4: vm_ip,
      prefix_len: 24_u8,
      gateway_ipv4: gw_ip,
      dns1_ipv4: gw_ip
    )
      when Ok(d) then d
      when Err(_)
        assert(false)
        return 0
    end

    mut pipeline = pipe.VmNetPipeline.create_for_vm(
      vm_mac, vm_ip, 24_u32, gw_ip, gw_ip, true, true,
      default_policy: fw.DefaultPolicy::DefaultDeny, block_rfc1918: false
    )
    pipeline.firewall.add_rule!(fw.FirewallRule.allow_cidr("allow-https", pub_ip, 32_u32, fw.PROTO_TCP, 443_u16, 443_u16))
    pipeline.update_quota!(100_u64, 0_u64, 0_u64, false, false)
    dev.attach_pipeline!(take pipeline)

    # 1. Invalid OOB slab descriptor rejected safely
    expect(dev.guest_submit_tx!(0_u16, hnet.HnetDesc.new(slab_idx: 999_u32, len: 64_u32, flags: 0_u32, gso_size: 0_u16, csum_start: 0_u16))).to_be_true
    expect(dev.bar0_write!(hnet.HNET_BAR0_DOORBELL_OFF, 4_u32, 1_u64, 1000_u64)).to_be_true
    expect(dev.telemetry.invalid_desc_drops).to_eq(1_u64)

    # 2. Spoofed MAC frame dropped by VmNetPipeline
    spoof_f = build_simple_ipv4_tcp(bad_mac, vm_ip, pub_ip, 50000_u16, 443_u16)
    expect(dev.write_slab!(0_u32, spoof_f)).to_be_true
    expect(dev.guest_submit_tx!(0_u16, hnet.HnetDesc.new(slab_idx: 0_u32, len: spoof_f.size.to_u32, flags: 0_u32, gso_size: 0_u16, csum_start: 0_u16))).to_be_true
    _ = dev.bar0_write!(hnet.HNET_BAR0_DOORBELL_OFF, 4_u32, 1_u64, 2000_u64)
    expect(dev.forwarded_tx_frames.size).to_eq(0_u64)
    expect(dev.bar0_read(hnet.HNET_BAR0_TELEMETRY_OFF + 0x28_u64, 8_u32)).to_eq(1_u64) # fw_drops

    # 3. Valid HTTPS frame forwarded (54B <= 100B TX quota), then second frame hits TX quota!
    good_f = build_simple_ipv4_tcp(vm_mac, vm_ip, pub_ip, 50000_u16, 443_u16)
    expect(dev.write_slab!(1_u32, good_f)).to_be_true
    expect(dev.guest_submit_tx!(0_u16, hnet.HnetDesc.new(slab_idx: 1_u32, len: good_f.size.to_u32, flags: hnet.HNET_DESC_F_CSUM_OFFLOAD, gso_size: 0_u16, csum_start: 0_u16))).to_be_true
    _ = dev.bar0_write!(hnet.HNET_BAR0_DOORBELL_OFF, 4_u32, 1_u64, 3000_u64)
    expect(dev.forwarded_tx_frames.size).to_eq(1_u64)
    expect(dev.bar0_read(hnet.HNET_BAR0_TELEMETRY_OFF + 0x08_u64, 8_u32)).to_eq(1_u64) # tx_packets

    # Conntrack allows inbound reply frame on RX ring
    rx_reply = build_simple_ipv4_tcp(bad_mac, pub_ip, vm_ip, 443_u16, 50000_u16)
    expect(dev.deliver_rx!(0_u16, 2_u32, rx_reply, 3500_u64)).to_be_true
    expect(dev.guest_pop_rx!(0_u16).some?).to_be_true

    # Second TX frame (108B > 100B quota) dropped!
    expect(dev.guest_submit_tx!(0_u16, hnet.HnetDesc.new(slab_idx: 1_u32, len: good_f.size.to_u32, flags: 0_u32, gso_size: 0_u16, csum_start: 0_u16))).to_be_true
    _ = dev.bar0_write!(hnet.HNET_BAR0_DOORBELL_OFF, 4_u32, 1_u64, 4000_u64)
    expect(dev.forwarded_tx_frames.size).to_eq(1_u64)
    expect(dev.telemetry.fw_drops).to_eq(2_u64)
  end
end
