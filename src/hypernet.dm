# Hyperion — Native 100% Custom PCIe NIC: HyperNet (`HNet`, 0x4859:0x0400)
#
# Clean-slate alternative to VirtIO-Net aligned with HyperBus (`0x4859`):
#   - PCIe Vendor 0x4859 ("HY"), Device 0x0400 (Class 0x02:0x00 Ethernet)
#   - BAR0 (16 KiB): Control regs + Read-Only Identity/IP Config Page (0x0400)
#                    + Doorbells (0x1000) + MSI-X (0x2000) + Seqlock Telemetry (0x3000)
#   - BAR2 (Shared SPSC Rings + Zero-Copy Packet Slab Arena):
#       * Fixed 16-byte descriptors (no indirect tables, no 12B virtio_net_hdr)
#       * Formally verified single-fetch slab bounds & ring wrap math (`dm verify`)
#   - Directly wired to transport-agnostic `VmNetPipeline` (Anti-Spoofing, Embedded DHCP,
#     Stateful Conntrack, IPv4/IPv6/L7 Firewall, Anti-DoS Rate Limits & Quotas)

module HyperionHyperNet

import net_firewall
import net_pipeline

# ============================================================================
# HyperNet PCIe & BAR0 Layout Constants
# ============================================================================

pub const HNET_VENDOR_ID: UInt16 = 0x4859_u16       # "HY" (Hyperion)
pub const HNET_DEVICE_ID: UInt16 = 0x0400_u16       # HyperNet Native NIC
pub const HNET_SUBSYS_VENDOR: UInt16 = 0x4859_u16
pub const HNET_SUBSYS_DEVICE: UInt16 = 0x0401_u16

pub const HNET_MAGIC: UInt32 = 0x484E_4554_u32      # "HNET"
pub const HNET_VERSION: UInt32 = 0x0001_0000_u32    # v1.0

pub const HNET_BAR0_SIZE: UInt64 = 16384_u64
pub const HNET_BAR0_CTRL_OFF: UInt64 = 0x0000_u64
pub const HNET_BAR0_IDCFG_OFF: UInt64 = 0x0400_u64
pub const HNET_BAR0_DOORBELL_OFF: UInt64 = 0x1000_u64
pub const HNET_BAR0_MSIX_OFF: UInt64 = 0x2000_u64
pub const HNET_BAR0_TELEMETRY_OFF: UInt64 = 0x3000_u64

pub const HNET_MAX_QUEUE_PAIRS: UInt16 = 64_u16
pub const HNET_MAX_RING_SIZE: UInt32 = 4096_u32
pub const HNET_DESC_BYTES: UInt64 = 16_u64
pub const HNET_DEFAULT_SLAB_STRIDE: UInt32 = 4096_u32
pub const HNET_MAX_SLAB_STRIDE: UInt32 = 65536_u32

# Feature bits advertised in BAR0+0x08
pub const HNET_FEAT_CSUM: UInt64              = 1_u64 << 0_u64
pub const HNET_FEAT_TSO4: UInt64              = 1_u64 << 1_u64
pub const HNET_FEAT_TSO6: UInt64              = 1_u64 << 2_u64
pub const HNET_FEAT_ZERO_COPY_SLAB: UInt64    = 1_u64 << 3_u64
pub const HNET_FEAT_MMIO_IP_CONFIG: UInt64    = 1_u64 << 4_u64
pub const HNET_FEAT_SEQLOCK_TELEMETRY: UInt64 = 1_u64 << 5_u64
pub const HNET_FEAT_ANTI_SPOOF: UInt64        = 1_u64 << 6_u64

# Descriptor flags
pub const HNET_DESC_F_CSUM_OFFLOAD: UInt32 = 1_u32 << 0_u32
pub const HNET_DESC_F_TSO4: UInt32         = 1_u32 << 1_u32
pub const HNET_DESC_F_TSO6: UInt32         = 1_u32 << 2_u32
pub const HNET_DESC_F_VALID_MASK: UInt32   = 0x0000_0007_u32

# Device status bits
pub const HNET_STATUS_READY: UInt32   = 1_u32 << 0_u32
pub const HNET_STATUS_LINK_UP: UInt32 = 1_u32 << 1_u32

# ============================================================================
# 1. Formally Verified HyperNet Ring & Slab Arena Kernels (`dm verify`)
# ============================================================================

pub verified total def hnet_queue_pairs_valid?(pairs: UInt16) -> res: Bool
  ensures res == (pairs >= 1 && pairs <= 64)

  pairs >= 1_u16 && pairs <= 64_u16
end

pub verified total def hnet_ring_slot(idx: UInt32, ring_size: UInt32) -> res: UInt32
  requires ring_size >= 2 && ring_size <= 4096
  ensures  res < ring_size && res == idx % ring_size

  idx % ring_size
end

# Overflow-safe single-fetch slab bounds proof: verifies slab_index and frame_len fit inside BAR2 Slab Arena.
pub verified total def hnet_slab_slice_valid?(
  slab_idx: UInt32,
  frame_len: UInt32,
  slab_count: UInt32,
  slab_stride: UInt32
) -> res: Bool
  requires slab_stride >= 64 && slab_stride <= 65536
  ensures  res == (slab_idx < slab_count && frame_len >= 14 && frame_len <= slab_stride)

  slab_idx < slab_count && frame_len >= 14_u32 && frame_len <= slab_stride
end

pub verified total def hnet_slab_byte_offset(slab_idx: UInt32, slab_stride: UInt32) -> res: UInt64
  requires slab_idx < 65536
  requires slab_stride >= 64 && slab_stride <= 65536
  ensures  res == slab_idx.to_u64 * slab_stride.to_u64

  slab_idx.to_u64 * slab_stride.to_u64
end

pub verified total def hnet_bar0_access_valid?(offset: UInt64, size: UInt32) -> res: Bool
  ensures res == ((size == 1 || size == 2 || size == 4 || size == 8) && offset <= 16384 && size.to_u64 <= 16384 - offset)

  (size == 1_u32 || size == 2_u32 || size == 4_u32 || size == 8_u32) &&
    offset <= 16384_u64 && size.to_u64 <= 16384_u64 - offset
end

pub verified total def hnet_desc_flags_valid?(flags: UInt32) -> res: Bool
  ensures res == ((flags & 0xFFFF_FFF8) == 0)

  (flags & 0xFFFF_FFF8_u32) == 0_u32
end

def hnet_power_of_two?(n: UInt32) -> Bool
  n >= 2_u32 && n <= HNET_MAX_RING_SIZE && (n & (n - 1_u32)) == 0_u32
end

# ============================================================================
# 2. Fixed 16-Byte SPSC Descriptor, Ring & Packet Slab Arena
# ============================================================================

pub struct HnetDesc
  slab_idx: UInt32
  len: UInt32
  flags: UInt32
  gso_size: UInt16
  csum_start: UInt16
end

pub struct HnetSpscRing
  size: UInt32
  producer: UInt32
  consumer: UInt32
  descs: Array[HnetDesc]
end

impl HnetSpscRing
  pub def create(size: UInt32) -> Result[HnetSpscRing, String]
    if !hnet_power_of_two?(size)
      return Err("HyperNet ring size must be power of two in 2..=4096".to_string)
    end
    mut descs = Array[HnetDesc].new
    i = 0_u32
    while i < size
      descs.push!(HnetDesc.new(slab_idx: 0_u32, len: 0_u32, flags: 0_u32, gso_size: 0_u16, csum_start: 0_u16))
      i += 1_u32
    end
    Ok(HnetSpscRing.new(size: size, producer: 0_u32, consumer: 0_u32, descs: descs))
  end

  pub def available -> UInt32 = @producer - @consumer
  pub def free_space -> UInt32 = @size - (@producer - @consumer)

  pub def push!(d: HnetDesc) -> Bool
    return false if free_space == 0_u32
    slot = hnet_ring_slot(@producer, @size)
    @descs[slot.to_u64] = d
    @producer += 1_u32
    true
  end

  pub def pop! -> HnetDesc?
    return nil if available == 0_u32
    slot = hnet_ring_slot(@consumer, @size)
    d = @descs[slot.to_u64]
    @consumer += 1_u32
    Some(d)
  end
end

pub struct HnetQueuePair
  pair_id: UInt16
  tx_ring: HnetSpscRing
  rx_ring: HnetSpscRing
  tx_doorbell_count: UInt64
  rx_irq_count: UInt64
end

pub struct HnetIdentityConfig
  mac: Array[UInt8]
  assigned_ipv4: UInt32
  prefix_len: UInt8
  gateway_ipv4: UInt32
  dns1_ipv4: UInt32
  dns2_ipv4: UInt32
  mtu: UInt16
  anti_spoof_active: Bool
end

pub struct HnetTelemetry
  seqlock: UInt64
  tx_packets: UInt64
  tx_bytes: UInt64
  rx_packets: UInt64
  rx_bytes: UInt64
  fw_drops: UInt64
  slab_oom_drops: UInt64
  invalid_desc_drops: UInt64
end

# ============================================================================
# 3. HyperNetDevice — Native PCIe NIC Wired to VmNetPipeline
# ============================================================================

pub struct HyperNetDevice
  queue_pairs: UInt16
  ring_size: UInt32
  slab_count: UInt32
  slab_stride: UInt32
  features: UInt64
  driver_features: UInt64
  status: UInt32
  identity: HnetIdentityConfig
  telemetry: HnetTelemetry
  queues: Array[HnetQueuePair]
  slabs: Array[Array[UInt8]]
  pipeline: net_pipeline.VmNetPipeline
  forwarded_tx_frames: Array[Array[UInt8]]
  irq_pending: Bool
end

impl HyperNetDevice
  pub def create(
    mac: Array[UInt8],
    queue_pairs: UInt16 = 4_u16,
    ring_size: UInt32 = 256_u32,
    slab_count: UInt32 = 512_u32,
    slab_stride: UInt32 = HNET_DEFAULT_SLAB_STRIDE,
    assigned_ipv4: UInt32 = 0_u32,
    prefix_len: UInt8 = 24_u8,
    gateway_ipv4: UInt32 = 0_u32,
    dns1_ipv4: UInt32 = 0_u32,
    mtu: UInt16 = 1500_u16,
    anti_spoof_active: Bool = true
  ) -> Result[HyperNetDevice, String]
    if !hnet_queue_pairs_valid?(queue_pairs)
      return Err("HyperNet queue_pairs must be in 1..=64".to_string)
    end
    if slab_count == 0_u32 || slab_count >= 65536_u32
      return Err("HyperNet slab_count must be in 1..=65535".to_string)
    end
    if slab_stride < 64_u32 || slab_stride > HNET_MAX_SLAB_STRIDE
      return Err("HyperNet slab_stride must be in 64..=65536".to_string)
    end

    mut qs = Array[HnetQueuePair].new
    p = 0_u16
    while p < queue_pairs
      tx = try HnetSpscRing.create(ring_size)
      rx = try HnetSpscRing.create(ring_size)
      qs.push!(HnetQueuePair.new(
        pair_id: p,
        tx_ring: take tx,
        rx_ring: take rx,
        tx_doorbell_count: 0_u64,
        rx_irq_count: 0_u64
      ))
      p += 1_u16
    end

    mut slabs = Array[Array[UInt8]].new
    si = 0_u32
    while si < slab_count
      slabs.push!(Array[UInt8].new)
      si += 1_u32
    end

    mut norm_mac = Array[UInt8].new
    mi = 0_u64
    while mi < 6_u64
      b = if mi < mac.size then mac[mi] else 0_u8 end
      norm_mac.push!(b)
      mi += 1_u64
    end

    feats = HNET_FEAT_CSUM | HNET_FEAT_TSO4 | HNET_FEAT_TSO6 |
      HNET_FEAT_ZERO_COPY_SLAB | HNET_FEAT_MMIO_IP_CONFIG | HNET_FEAT_SEQLOCK_TELEMETRY |
      (if anti_spoof_active then HNET_FEAT_ANTI_SPOOF else 0_u64 end)

    Ok(HyperNetDevice.new(
      queue_pairs: queue_pairs,
      ring_size: ring_size,
      slab_count: slab_count,
      slab_stride: slab_stride,
      features: feats,
      driver_features: 0_u64,
      status: HNET_STATUS_READY | HNET_STATUS_LINK_UP,
      identity: HnetIdentityConfig.new(
        mac: take norm_mac,
        assigned_ipv4: assigned_ipv4,
        prefix_len: prefix_len,
        gateway_ipv4: gateway_ipv4,
        dns1_ipv4: dns1_ipv4,
        dns2_ipv4: 0_u32,
        mtu: mtu,
        anti_spoof_active: anti_spoof_active
      ),
      telemetry: HnetTelemetry.new(
        seqlock: 0_u64,
        tx_packets: 0_u64,
        tx_bytes: 0_u64,
        rx_packets: 0_u64,
        rx_bytes: 0_u64,
        fw_drops: 0_u64,
        slab_oom_drops: 0_u64,
        invalid_desc_drops: 0_u64
      ),
      queues: take qs,
      slabs: take slabs,
      pipeline: net_pipeline.VmNetPipeline.passthrough,
      forwarded_tx_frames: Array[Array[UInt8]].new,
      irq_pending: false
    ))
  end

  pub def attach_pipeline!(p: net_pipeline.VmNetPipeline)
    @pipeline = take p
  end

  # Writes a packet payload into slab `slab_idx` (simulating guest DMA into BAR2 Slab Arena).
  pub def write_slab!(slab_idx: UInt32, frame: Array[UInt8]) -> Bool
    return false if slab_idx >= @slab_count || frame.size > @slab_stride.to_u64
    @slabs[slab_idx.to_u64] = frame
    true
  end

  # Guest submits a TX descriptor into queue pair `pair_id` and rings doorbell.
  pub def guest_submit_tx!(pair_id: UInt16, desc: HnetDesc) -> Bool
    return false if pair_id >= @queue_pairs
    @queues[pair_id.to_u64].tx_ring.push!(desc)
  end

  # Drains guest TX SPSC ring for `pair_id`, validating single-fetch descriptor bounds and
  # enforcing VmNetPipeline (Anti-Spoofing, Embedded DHCP, Quotas, Anti-DoS, Conntrack + L7 Firewall).
  pub def drain_tx!(pair_id: UInt16, now_ns: UInt64) -> UInt32
    return 0_u32 if pair_id >= @queue_pairs
    mut processed = 0_u32
    @queues[pair_id.to_u64].tx_doorbell_count += 1_u64

    while true
      desc = @queues[pair_id.to_u64].tx_ring.pop! or break
      if !hnet_desc_flags_valid?(desc.flags) || !hnet_slab_slice_valid?(desc.slab_idx, desc.len, @slab_count, @slab_stride)
        @telemetry = @telemetry with {
          seqlock: @telemetry.seqlock + 2_u64,
          invalid_desc_drops: @telemetry.invalid_desc_drops + 1_u64
        }
        processed += 1_u32
        next
      end

      frame = @slabs[desc.slab_idx.to_u64]
      if frame.size < desc.len.to_u64
        @telemetry = @telemetry with {
          seqlock: @telemetry.seqlock + 2_u64,
          invalid_desc_drops: @telemetry.invalid_desc_drops + 1_u64
        }
        processed += 1_u32
        next
      end

      match @pipeline.process_tx_frame!(frame, now_ns)
        when net_pipeline.TxPipelineAction::Forward
          @forwarded_tx_frames.push!(frame)
          @telemetry = @telemetry with {
            seqlock: @telemetry.seqlock + 2_u64,
            tx_packets: @telemetry.tx_packets + 1_u64,
            tx_bytes: @telemetry.tx_bytes + frame.size
          }
        when net_pipeline.TxPipelineAction::Drop(_)
          @telemetry = @telemetry with {
            seqlock: @telemetry.seqlock + 2_u64,
            fw_drops: @telemetry.fw_drops + 1_u64
          }
        when net_pipeline.TxPipelineAction::InjectReply(reply_eth)
          _ = inject_rx_into_ring!(pair_id, desc.slab_idx, reply_eth)
      end
      processed += 1_u32
    end
    processed
  end

  def inject_rx_into_ring!(pair_id: UInt16, slab_idx: UInt32, frame: Array[UInt8]) -> Bool
    return false if pair_id >= @queue_pairs || slab_idx >= @slab_count || frame.size > @slab_stride.to_u64
    @slabs[slab_idx.to_u64] = frame
    ok = @queues[pair_id.to_u64].rx_ring.push!(HnetDesc.new(
      slab_idx: slab_idx,
      len: frame.size.to_u32,
      flags: 0_u32,
      gso_size: 0_u16,
      csum_start: 0_u16
    ))
    if ok
      @queues[pair_id.to_u64].rx_irq_count += 1_u64
      @irq_pending = true
      @telemetry = @telemetry with {
        seqlock: @telemetry.seqlock + 2_u64,
        rx_packets: @telemetry.rx_packets + 1_u64,
        rx_bytes: @telemetry.rx_bytes + frame.size
      }
    else
      @telemetry = @telemetry with {
        seqlock: @telemetry.seqlock + 2_u64,
        slab_oom_drops: @telemetry.slab_oom_drops + 1_u64
      }
    end
    ok
  end

  # Evaluates an inbound host frame via VmNetPipeline and delivers into guest RX SPSC ring.
  pub def deliver_rx!(pair_id: UInt16, slab_idx: UInt32, frame: Array[UInt8], now_ns: UInt64) -> Bool
    if !@pipeline.process_rx_frame!(frame, now_ns)
      @telemetry = @telemetry with {
        seqlock: @telemetry.seqlock + 2_u64,
        fw_drops: @telemetry.fw_drops + 1_u64
      }
      return false
    end
    inject_rx_into_ring!(pair_id, slab_idx, frame)
  end

  pub def guest_pop_rx!(pair_id: UInt16) -> Array[UInt8]?
    return nil if pair_id >= @queue_pairs
    desc = @queues[pair_id.to_u64].rx_ring.pop! or return nil
    return nil if desc.slab_idx >= @slab_count
    Some(@slabs[desc.slab_idx.to_u64])
  end

  # BAR0 MMIO read: Control (0x0000), Read-Only Identity/IP Config (0x0400), Telemetry (0x3000).
  pub def bar0_read(offset: UInt64, size: UInt32) -> UInt64
    return 0_u64 if !hnet_bar0_access_valid?(offset, size)

    # Control region (0x0000)
    if offset == 0x0000_u64 then return HNET_MAGIC.to_u64 end
    if offset == 0x0004_u64 then return HNET_VERSION.to_u64 end
    if offset == 0x0008_u64 then return @features end
    if offset == 0x0010_u64 then return @driver_features end
    if offset == 0x0018_u64 then return @status.to_u64 end
    if offset == 0x001C_u64 then return @queue_pairs.to_u64 end
    if offset == 0x0020_u64 then return @ring_size.to_u64 end
    if offset == 0x0024_u64 then return @slab_count.to_u64 end
    if offset == 0x0028_u64 then return @slab_stride.to_u64 end

    # Read-Only Identity & IP Config Page (0x0400) — instant zero-DHCP guest IP configuration
    if offset == HNET_BAR0_IDCFG_OFF + 0x00_u64
      return @identity.mac[0].to_u64 | (@identity.mac[1].to_u64 << 8_u64) |
        (@identity.mac[2].to_u64 << 16_u64) | (@identity.mac[3].to_u64 << 24_u64)
    end
    if offset == HNET_BAR0_IDCFG_OFF + 0x04_u64
      return @identity.mac[4].to_u64 | (@identity.mac[5].to_u64 << 8_u64) |
        (@identity.mtu.to_u64 << 16_u64)
    end
    if offset == HNET_BAR0_IDCFG_OFF + 0x08_u64 then return @identity.assigned_ipv4.to_u64 end
    if offset == HNET_BAR0_IDCFG_OFF + 0x0C_u64 then return @identity.gateway_ipv4.to_u64 end
    if offset == HNET_BAR0_IDCFG_OFF + 0x10_u64 then return @identity.dns1_ipv4.to_u64 end
    if offset == HNET_BAR0_IDCFG_OFF + 0x14_u64 then return @identity.dns2_ipv4.to_u64 end
    if offset == HNET_BAR0_IDCFG_OFF + 0x18_u64
      spoof_bit = if @identity.anti_spoof_active then 1_u64 << 8_u64 else 0_u64 end
      return @identity.prefix_len.to_u64 | spoof_bit
    end

    # Seqlock Telemetry Page (0x3000) — 0-VM-exit observable counters
    if offset == HNET_BAR0_TELEMETRY_OFF + 0x00_u64 then return @telemetry.seqlock end
    if offset == HNET_BAR0_TELEMETRY_OFF + 0x08_u64 then return @telemetry.tx_packets end
    if offset == HNET_BAR0_TELEMETRY_OFF + 0x10_u64 then return @telemetry.tx_bytes end
    if offset == HNET_BAR0_TELEMETRY_OFF + 0x18_u64 then return @telemetry.rx_packets end
    if offset == HNET_BAR0_TELEMETRY_OFF + 0x20_u64 then return @telemetry.rx_bytes end
    if offset == HNET_BAR0_TELEMETRY_OFF + 0x28_u64 then return @telemetry.fw_drops end

    0_u64
  end

  # BAR0 MMIO write: negotiates driver_features (0x0010) and rings TX doorbells (0x1000 + pair*4).
  # Writes to Identity/IP Config Page (0x0400) are silently ignored (immutable hypervisor authority).
  pub def bar0_write!(offset: UInt64, size: UInt32, val: UInt64, now_ns: UInt64) -> Bool
    return false if !hnet_bar0_access_valid?(offset, size)
    if offset == 0x0010_u64
      @driver_features = val & @features
      return true
    end
    if offset >= HNET_BAR0_DOORBELL_OFF && offset < HNET_BAR0_MSIX_OFF
      pair_id = ((offset - HNET_BAR0_DOORBELL_OFF) / 4_u64).to_u16
      return drain_tx!(pair_id, now_ns) > 0_u32
    end
    false
  end
end
