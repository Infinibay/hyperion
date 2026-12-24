# Hyperion — Advanced High-Performance Networking Subsystem (NET-02 .. NET-06)
#
# Pure Demantoid implementation covering Stage 1 Networking:
#   - NET-02: VhostUserNet scalable multi-queue (>4 up to 64 pairs), Toeplitz RSS
#             hash & indirection table, TSO/GSO/USO/CSUM offload negotiation
#   - NET-03: Rootless User-Mode External Networking (passt / gvproxy 4-byte BE
#             stream/seqpacket framing, verified MTU bounds, zero CAP_NET_ADMIN)
#   - NET-04: AF_XDP Kernel-Bypass UMEM frame allocator & Fill/Completion/RX/TX
#             power-of-2 ring state machine
#   - NET-05: Dynamic NIC hotplug registry, IEEE 802.1Q VLAN tag/strip/filter,
#             Token-Bucket TX/RX QoS traffic shaper, Port Mirroring (SPAN) sink
#   - NET-06: SR-IOV + VirtioNet Failover (VIRTIO_NET_F_STANDBY state machine)

module HyperionNetAdvanced

import kvm_abi

#[repr(C)]
struct SocketPairFds
  fd0: Int32
  fd1: Int32
end

extern_spec("libc")
  def c_socketpair(domain: Int32, sock_type: Int32, protocol: Int32, mut sv: SocketPairFds) -> Int32 as "socketpair"
end

# ============================================================================
# VirtIO 1.2 Net Offload, Multi-Queue, RSS & Failover Feature Bits
# ============================================================================

pub const VIRTIO_NET_F_CSUM: UInt64 = 0x0000_0001_u64          # bit 0
pub const VIRTIO_NET_F_GUEST_CSUM: UInt64 = 0x0000_0002_u64    # bit 1
pub const VIRTIO_NET_F_MAC: UInt64 = 0x0000_0020_u64           # bit 5
pub const VIRTIO_NET_F_GUEST_TSO4: UInt64 = 0x0000_0080_u64    # bit 7
pub const VIRTIO_NET_F_GUEST_TSO6: UInt64 = 0x0000_0100_u64    # bit 8
pub const VIRTIO_NET_F_GUEST_ECN: UInt64 = 0x0000_0200_u64     # bit 9
pub const VIRTIO_NET_F_GUEST_UFO: UInt64 = 0x0000_0400_u64     # bit 10
pub const VIRTIO_NET_F_HOST_TSO4: UInt64 = 0x0000_0800_u64     # bit 11
pub const VIRTIO_NET_F_HOST_TSO6: UInt64 = 0x0000_1000_u64     # bit 12
pub const VIRTIO_NET_F_HOST_ECN: UInt64 = 0x0000_2000_u64      # bit 13
pub const VIRTIO_NET_F_HOST_UFO: UInt64 = 0x0000_4000_u64      # bit 14
pub const VIRTIO_NET_F_MRG_RXBUF: UInt64 = 0x0000_8000_u64     # bit 15
pub const VIRTIO_NET_F_STATUS: UInt64 = 0x0001_0000_u64        # bit 16
pub const VIRTIO_NET_F_CTRL_VQ: UInt64 = 0x0002_0000_u64       # bit 17
pub const VIRTIO_NET_F_CTRL_VLAN: UInt64 = 0x0008_0000_u64     # bit 19
pub const VIRTIO_NET_F_MQ: UInt64 = 0x0040_0000_u64            # bit 22
pub const VIRTIO_NET_F_VERSION_1: UInt64 = 0x1_0000_0000_u64   # bit 32
pub const VIRTIO_NET_F_GUEST_USO4: UInt64 = 0x40_0000_0000_0000_u64  # bit 54
pub const VIRTIO_NET_F_GUEST_USO6: UInt64 = 0x80_0000_0000_0000_u64  # bit 55
pub const VIRTIO_NET_F_HOST_USO: UInt64 = 0x100_0000_0000_0000_u64   # bit 56
pub const VIRTIO_NET_F_HASH_REPORT: UInt64 = 0x200_0000_0000_0000_u64 # bit 57
pub const VIRTIO_NET_F_RSS: UInt64 = 0x1000_0000_0000_0000_u64       # bit 60
pub const VIRTIO_NET_F_STANDBY: UInt64 = 0x4000_0000_0000_0000_u64   # bit 62

pub const VHOST_NET_MAX_QUEUE_PAIRS: UInt16 = 64_u16
pub const RSS_MAX_INDIR_TABLE_SIZE: UInt32 = 128_u32
pub const ETH_TPID_8021Q: UInt16 = 0x8100_u16
pub const PASST_MIN_FRAME_LEN: UInt32 = 14_u32
pub const PASST_MAX_MTU: UInt32 = 65535_u32

# ============================================================================
# 1. Formally Verified Networking Math Kernels (`dm verify`)
# ============================================================================

# NET-02: Validates vhost-user-net queue-pair count in `[1, 64]`.
pub verified total def vhost_net_queue_pairs_valid?(pairs: UInt16) -> res: Bool
  ensures res == (pairs >= 1 && pairs <= 64)

  pairs >= 1_u16 && pairs <= 64_u16
end

# NET-02: Total virtqueue count = `2 * pairs + (1 if ctrl_vq else 0)`.
pub verified total def vhost_net_total_queues(pairs: UInt16, has_ctrl_vq: Bool) -> res: UInt16
  requires pairs >= 1 && pairs <= 64
  ensures  has_ctrl_vq ==> res == pairs * 2 + 1
  ensures  !has_ctrl_vq ==> res == pairs * 2
  ensures  res >= 2 && res <= 129

  if has_ctrl_vq
    pairs * 2_u16 + 1_u16
  else
    pairs * 2_u16
  end
end

# NET-02: RX queue index for queue pair `p` is `2 * p`.
pub verified total def vhost_net_rx_queue_index(pair: UInt16) -> res: UInt16
  requires pair < 64
  ensures  res == pair * 2 && res < 128

  pair * 2_u16
end

# NET-02: TX queue index for queue pair `p` is `2 * p + 1`.
pub verified total def vhost_net_tx_queue_index(pair: UInt16) -> res: UInt16
  requires pair < 64
  ensures  res == pair * 2 + 1 && res < 128

  pair * 2_u16 + 1_u16
end

# NET-02: Control virtqueue index is `2 * pairs`.
pub verified total def vhost_net_ctrl_queue_index(pairs: UInt16) -> res: UInt16
  requires pairs >= 1 && pairs <= 64
  ensures  res == pairs * 2 && res <= 128

  pairs * 2_u16
end

# NET-02: RSS indirection table slot index (`hash % table_size`).
pub verified total def rss_indir_slot(hash: UInt32, table_size: UInt32) -> res: UInt32
  requires table_size >= 1 && table_size <= 128
  ensures  res < table_size && res == hash % table_size

  hash % table_size
end

# NET-03: Validates Ethernet frame length against MTU (14B Eth header .. MTU + 18B VLAN+Eth).
pub verified total def passt_frame_len_valid?(frame_len: UInt32, mtu: UInt32) -> res: Bool
  requires mtu >= 68 && mtu <= 65535
  ensures  res == (frame_len >= 14 && frame_len <= mtu + 18)

  frame_len >= 14_u32 && frame_len <= mtu + 18_u32
end

# NET-03: Total wire bytes for a 4-byte BE length-prefixed passt/gvproxy frame.
pub verified total def passt_wire_len(frame_len: UInt32) -> res: UInt32
  requires frame_len >= 14 && frame_len <= 65553
  ensures  res == frame_len + 4 && res <= 65557

  frame_len + 4_u32
end

# NET-04: AF_XDP ring wrap mask (`size - 1`) for ring sizes `2..=65536`.
pub verified total def xdp_ring_mask(size: UInt32) -> res: UInt32
  requires size >= 2 && size <= 65536
  ensures  res == size - 1 && res < size

  size - 1_u32
end

# NET-04: AF_XDP ring slot index (`idx % size`).
pub verified total def xdp_ring_slot(idx: UInt32, size: UInt32) -> res: UInt32
  requires size >= 2 && size <= 65536
  ensures  res < size && res == idx % size

  idx % size
end

# NET-04: Overflow-safe UMEM byte address for frame `frame_idx` of size `2048` or `4096`.
pub verified total def xdp_umem_frame_addr(frame_idx: UInt32, frame_size: UInt32) -> res: UInt64
  requires frame_idx < 65536
  requires frame_size == 2048 || frame_size == 4096
  ensures  res == frame_idx.to_u64 * frame_size.to_u64
  ensures  res <= 268431360

  frame_idx.to_u64 * frame_size.to_u64
end

# NET-04: Overflow-safe UMEM descriptor containment check `[addr, addr + len) ⊆ [0, umem_size)`.
pub verified total def xdp_umem_addr_valid?(addr: UInt64, len: UInt32, umem_size: UInt64) -> res: Bool
  ensures res == (addr <= umem_size && len.to_u64 <= umem_size - addr)

  addr <= umem_size && len.to_u64 <= umem_size - addr
end

# NET-05: Packs IEEE 802.1Q TCI field (`PCP[15:13] | DEI[12] | VID[11:0]`).
pub verified total def vlan_tci_pack(pcp: UInt8, dei: Bool, vid: UInt16) -> res: UInt16
  requires pcp <= 7 && vid <= 4095
  ensures  res % 4096 == vid && res <= 65535

  dei_bit = if dei then 4096_u16 else 0_u16 end
  pcp.to_u16 * 8192_u16 + dei_bit + vid
end

# NET-05: Extracts 12-bit VLAN ID (`0..=4095`) from IEEE 802.1Q TCI.
pub verified total def vlan_tci_vid(tci: UInt16) -> res: UInt16
  ensures res == (tci & 0x0FFF) && res <= 4095

  tci & 0x0FFF_u16
end

# NET-05: Extracts 3-bit Priority Code Point (`0..=7`) from IEEE 802.1Q TCI.
pub verified total def vlan_tci_pcp(tci: UInt16) -> res: UInt16
  ensures res <= 7

  (tci >> 13_u16) & 7_u16
end

pub def xdp_power_of_two?(n: UInt32) -> Bool
  n >= 2_u32 && n <= 65536_u32 && (n & (n - 1_u32)) == 0_u32
end

# ============================================================================
# 2. NET-02: VhostUserNet Multi-Queue, Toeplitz RSS & Offload Negotiation
# ============================================================================

pub struct OffloadSummary
  csum: Bool
  guest_csum: Bool
  host_tso4: Bool
  host_tso6: Bool
  guest_tso4: Bool
  guest_tso6: Bool
  host_uso: Bool
  guest_uso4: Bool
  guest_uso6: Bool
  host_gso_ufo: Bool
  rss: Bool
  mq: Bool
  standby: Bool
  effective_features: UInt64
end

# Negotiates VirtIO-Net offload & multi-queue features enforcing VirtIO 1.2 dependencies.
pub def negotiate_net_offloads(device_features: UInt64, driver_features: UInt64) -> OffloadSummary
  mut eff = device_features & driver_features

  # VirtIO 1.2 Section 5.1.3.1 feature dependencies:
  if (eff & VIRTIO_NET_F_CSUM) == 0_u64
    eff = eff & ((VIRTIO_NET_F_HOST_TSO4 | VIRTIO_NET_F_HOST_TSO6 | VIRTIO_NET_F_HOST_ECN | VIRTIO_NET_F_HOST_UFO | VIRTIO_NET_F_HOST_USO) ^ 0xFFFFFFFFFFFFFFFF_u64)
  end
  if (eff & VIRTIO_NET_F_GUEST_CSUM) == 0_u64
    eff = eff & ((VIRTIO_NET_F_GUEST_TSO4 | VIRTIO_NET_F_GUEST_TSO6 | VIRTIO_NET_F_GUEST_ECN | VIRTIO_NET_F_GUEST_UFO | VIRTIO_NET_F_GUEST_USO4 | VIRTIO_NET_F_GUEST_USO6) ^ 0xFFFFFFFFFFFFFFFF_u64)
  end
  if (eff & VIRTIO_NET_F_CTRL_VQ) == 0_u64
    eff = eff & ((VIRTIO_NET_F_MQ | VIRTIO_NET_F_RSS | VIRTIO_NET_F_CTRL_VLAN) ^ 0xFFFFFFFFFFFFFFFF_u64)
  end

  OffloadSummary.new(
    csum: (eff & VIRTIO_NET_F_CSUM) != 0_u64,
    guest_csum: (eff & VIRTIO_NET_F_GUEST_CSUM) != 0_u64,
    host_tso4: (eff & VIRTIO_NET_F_HOST_TSO4) != 0_u64,
    host_tso6: (eff & VIRTIO_NET_F_HOST_TSO6) != 0_u64,
    guest_tso4: (eff & VIRTIO_NET_F_GUEST_TSO4) != 0_u64,
    guest_tso6: (eff & VIRTIO_NET_F_GUEST_TSO6) != 0_u64,
    host_uso: (eff & VIRTIO_NET_F_HOST_USO) != 0_u64,
    guest_uso4: (eff & VIRTIO_NET_F_GUEST_USO4) != 0_u64,
    guest_uso6: (eff & VIRTIO_NET_F_GUEST_USO6) != 0_u64,
    host_gso_ufo: (eff & VIRTIO_NET_F_HOST_UFO) != 0_u64,
    rss: (eff & VIRTIO_NET_F_RSS) != 0_u64,
    mq: (eff & VIRTIO_NET_F_MQ) != 0_u64,
    standby: (eff & VIRTIO_NET_F_STANDBY) != 0_u64,
    effective_features: eff
  )
end

pub struct ToeplitzRss
  key: Array[UInt8]
  indir_table: Array[UInt16]
  queue_pairs: UInt16
end

# Standard Microsoft/Intel 40-byte Toeplitz RSS test key.
pub def default_toeplitz_key -> Array[UInt8]
  [
    0x6D_u8, 0x5A_u8, 0x56_u8, 0xDA_u8, 0x25_u8, 0x5B_u8, 0x0E_u8, 0xC2_u8,
    0x41_u8, 0x67_u8, 0x25_u8, 0x3D_u8, 0x43_u8, 0xA3_u8, 0x8F_u8, 0xB0_u8,
    0xD0_u8, 0xCA_u8, 0x2B_u8, 0xCB_u8, 0xAE_u8, 0x7B_u8, 0x30_u8, 0xB4_u8,
    0x77_u8, 0xCB_u8, 0x2D_u8, 0xA3_u8, 0x80_u8, 0x30_u8, 0xF2_u8, 0x0C_u8,
    0x6A_u8, 0x42_u8, 0xB7_u8, 0x3B_u8, 0xBE_u8, 0xAC_u8, 0x01_u8, 0xFA_u8
  ]
end

impl ToeplitzRss
  pub def create(queue_pairs: UInt16, table_size: UInt32 = 128_u32) -> ToeplitzRss
    qp = if vhost_net_queue_pairs_valid?(queue_pairs) then queue_pairs else 1_u16 end
    ts = if table_size >= 1_u32 && table_size <= RSS_MAX_INDIR_TABLE_SIZE then table_size else 128_u32 end
    mut indir = Array[UInt16].new
    i = 0_u32
    while i < ts
      indir.push!((i % qp.to_u32).to_u16)
      i += 1_u32
    end
    ToeplitzRss.new(key: default_toeplitz_key, indir_table: indir, queue_pairs: qp)
  end

  pub def set_key!(new_key: Array[UInt8]) -> Bool
    return false if new_key.size < 40_u64
    @key = new_key
    true
  end

  pub def set_indir_entry!(slot: UInt32, queue_pair: UInt16) -> Bool
    return false if slot.to_u64 >= @indir_table.size || queue_pair >= @queue_pairs
    @indir_table[slot.to_u64] = queue_pair
    true
  end

  # Computes 32-bit Toeplitz hash over arbitrary input byte sequence.
  pub def hash_bytes(input: Array[UInt8]) -> UInt32
    return 0_u32 if @key.size < 4_u64
    mut k = (@key[0_u64].to_u32 << 24_u32) |
      (@key[1_u64].to_u32 << 16_u32) |
      (@key[2_u64].to_u32 << 8_u32) |
      @key[3_u64].to_u32
    mut result = 0_u32
    mut next_key_byte = 4_u64

    i = 0_u64
    while i < input.size
      b = input[i]
      mut bit = 7_u8
      while true
        if ((b >> bit) & 1_u8) != 0_u8
          result = result ^ k
        end
        # Shift 32-bit key window left by 1, bringing in next key bit
        next_bit = if next_key_byte < @key.size
          ((@key[next_key_byte] >> bit) & 1_u8).to_u32
        else
          0_u32
        end
        k = (k << 1_u32) | next_bit
        break if bit == 0_u8
        bit -= 1_u8
      end
      next_key_byte += 1_u64
      i += 1_u64
    end
    result
  end

  pub def hash_ipv4_tuple(src_ip: UInt32, dst_ip: UInt32, src_port: UInt16, dst_port: UInt16) -> UInt32
    mut data = Array[UInt8].new
    data.push!(((src_ip >> 24_u32) & 0xFF_u32).to_u8)
    data.push!(((src_ip >> 16_u32) & 0xFF_u32).to_u8)
    data.push!(((src_ip >> 8_u32) & 0xFF_u32).to_u8)
    data.push!((src_ip & 0xFF_u32).to_u8)
    data.push!(((dst_ip >> 24_u32) & 0xFF_u32).to_u8)
    data.push!(((dst_ip >> 16_u32) & 0xFF_u32).to_u8)
    data.push!(((dst_ip >> 8_u32) & 0xFF_u32).to_u8)
    data.push!((dst_ip & 0xFF_u32).to_u8)
    data.push!(((src_port >> 8_u16) & 0xFF_u16).to_u8)
    data.push!((src_port & 0xFF_u16).to_u8)
    data.push!(((dst_port >> 8_u16) & 0xFF_u16).to_u8)
    data.push!((dst_port & 0xFF_u16).to_u8)
    hash_bytes(data)
  end

  pub def select_queue_pair(hash: UInt32) -> UInt16
    ts = @indir_table.size.to_u32
    return 0_u16 if ts == 0_u32 || ts > RSS_MAX_INDIR_TABLE_SIZE
    slot = rss_indir_slot(hash, ts)
    @indir_table[slot.to_u64]
  end
end

pub struct QueuePairStats
  rx_packets: UInt64
  rx_bytes: UInt64
  tx_packets: UInt64
  tx_bytes: UInt64
end

pub struct VhostUserNet
  socket_path: String
  max_queue_pairs: UInt16
  active_queue_pairs: UInt16
  has_ctrl_vq: Bool
  device_features: UInt64
  offloads: OffloadSummary
  rss: ToeplitzRss
  stats: Array[QueuePairStats]
end

impl VhostUserNet
  pub def create(socket_path: StrView, max_queue_pairs: UInt16 = 16_u16, has_ctrl_vq: Bool = true) -> Result[VhostUserNet, String]
    if !vhost_net_queue_pairs_valid?(max_queue_pairs)
      return Err("invalid vhost-user-net queue_pairs (must be 1..=64)".to_string)
    end
    dev_feats = VIRTIO_NET_F_CSUM | VIRTIO_NET_F_GUEST_CSUM |
      VIRTIO_NET_F_MAC | VIRTIO_NET_F_MRG_RXBUF | VIRTIO_NET_F_STATUS |
      VIRTIO_NET_F_HOST_TSO4 | VIRTIO_NET_F_HOST_TSO6 | VIRTIO_NET_F_HOST_UFO |
      VIRTIO_NET_F_GUEST_TSO4 | VIRTIO_NET_F_GUEST_TSO6 | VIRTIO_NET_F_GUEST_UFO |
      VIRTIO_NET_F_HOST_USO | VIRTIO_NET_F_GUEST_USO4 | VIRTIO_NET_F_GUEST_USO6 |
      VIRTIO_NET_F_VERSION_1 | VIRTIO_NET_F_HASH_REPORT | VIRTIO_NET_F_STANDBY |
      (if has_ctrl_vq then (VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_CTRL_VLAN | VIRTIO_NET_F_MQ | VIRTIO_NET_F_RSS) else 0_u64 end)

    mut stats = Array[QueuePairStats].new
    i = 0_u16
    while i < max_queue_pairs
      stats.push!(QueuePairStats.new(rx_packets: 0_u64, rx_bytes: 0_u64, tx_packets: 0_u64, tx_bytes: 0_u64))
      i += 1_u16
    end

    Ok(VhostUserNet.new(
      socket_path: socket_path.to_string,
      max_queue_pairs: max_queue_pairs,
      active_queue_pairs: max_queue_pairs,
      has_ctrl_vq: has_ctrl_vq,
      device_features: dev_feats,
      offloads: negotiate_net_offloads(dev_feats, dev_feats),
      rss: ToeplitzRss.create(max_queue_pairs, 128_u32),
      stats: stats
    ))
  end

  pub def total_queues -> UInt16
    vhost_net_total_queues(@active_queue_pairs, @has_ctrl_vq)
  end

  pub def negotiate!(driver_features: UInt64) -> OffloadSummary
    @offloads = negotiate_net_offloads(@device_features, driver_features)
    @offloads
  end

  pub def set_active_queue_pairs!(pairs: UInt16) -> Bool
    return false if pairs < 1_u16 || pairs > @max_queue_pairs
    @active_queue_pairs = pairs
    @rss = ToeplitzRss.create(pairs, 128_u32)
    true
  end

  pub def route_rx_flow!(src_ip: UInt32, dst_ip: UInt32, src_port: UInt16, dst_port: UInt16, pkt_bytes: UInt64) -> UInt16
    h = @rss.hash_ipv4_tuple(src_ip, dst_ip, src_port, dst_port)
    qp = @rss.select_queue_pair(h)
    if qp.to_u64 < @stats.size
      st = @stats[qp.to_u64]
      @stats[qp.to_u64] = st with { rx_packets: st.rx_packets + 1_u64, rx_bytes: st.rx_bytes + pkt_bytes }
    end
    vhost_net_rx_queue_index(qp)
  end
end

# ============================================================================
# 3. NET-03: Rootless User-Mode External Networking (`passt` / `gvproxy`)
# ============================================================================

pub enum RootlessBackendMode = PasstStream | GvproxyStream | Seqpacket

pub struct RootlessNetBackend
  mode: RootlessBackendMode
  socket_path: String
  mtu: UInt32
  rx_stream_buf: Array[UInt8]
  rx_ready_frames: Array[Array[UInt8]]
  tx_frames: UInt64
  rx_frames: UInt64
  dropped_invalid: UInt64
end

impl RootlessNetBackend
  pub def create(socket_path: StrView, mode: RootlessBackendMode = RootlessBackendMode::PasstStream, mtu: UInt32 = 1500_u32) -> Result[RootlessNetBackend, String]
    if mtu < 68_u32 || mtu > PASST_MAX_MTU
      return Err("invalid MTU (must be 68..=65535)".to_string)
    end
    Ok(RootlessNetBackend.new(
      mode: mode,
      socket_path: socket_path.to_string,
      mtu: mtu,
      rx_stream_buf: Array[UInt8].new,
      rx_ready_frames: Array[Array[UInt8]].new,
      tx_frames: 0_u64,
      rx_frames: 0_u64,
      dropped_invalid: 0_u64
    ))
  end

  # Rootless backends never require CAP_NET_ADMIN or root privileges.
  pub def requires_cap_net_admin? -> Bool = false

  # Encodes an Ethernet frame with a 4-byte big-endian length header (passt/gvproxy wire format).
  pub def encode_tx_frame!(eth_frame: Array[UInt8]) -> Result[Array[UInt8], String]
    if eth_frame.size > 65553_u64
      @dropped_invalid += 1_u64
      return Err("frame exceeds maximum wire length".to_string)
    end
    flen = eth_frame.size.to_u32
    if !passt_frame_len_valid?(flen, @mtu)
      @dropped_invalid += 1_u64
      return Err("frame length outside MTU bounds".to_string)
    end

    wire_len = passt_wire_len(flen)
    mut out = Array[UInt8].new
    out.push!(((flen >> 24_u32) & 0xFF_u32).to_u8)
    out.push!(((flen >> 16_u32) & 0xFF_u32).to_u8)
    out.push!(((flen >> 8_u32) & 0xFF_u32).to_u8)
    out.push!((flen & 0xFF_u32).to_u8)
    i = 0_u64
    while i < eth_frame.size
      out.push!(eth_frame[i])
      i += 1_u64
    end
    @tx_frames += 1_u64
    Ok(out)
  end

  # Feeds raw bytes received from the Unix stream socket and extracts complete frames.
  pub def feed_rx_stream!(chunk: Array[UInt8]) -> Result[UInt64, String]
    i = 0_u64
    while i < chunk.size
      @rx_stream_buf.push!(chunk[i])
      i += 1_u64
    end

    mut extracted = 0_u64
    mut consumed = 0_u64
    while @rx_stream_buf.size - consumed >= 4_u64
      flen = (@rx_stream_buf[consumed].to_u32 << 24_u32) |
        (@rx_stream_buf[consumed + 1_u64].to_u32 << 16_u32) |
        (@rx_stream_buf[consumed + 2_u64].to_u32 << 8_u32) |
        @rx_stream_buf[consumed + 3_u64].to_u32

      if !passt_frame_len_valid?(flen, @mtu)
        @dropped_invalid += 1_u64
        @rx_stream_buf = Array[UInt8].new
        return Err("invalid passt/gvproxy frame length header: #{flen}")
      end

      need = passt_wire_len(flen).to_u64
      break if @rx_stream_buf.size - consumed < need

      mut frame = Array[UInt8].new
      j = 0_u64
      while j < flen.to_u64
        frame.push!(@rx_stream_buf[consumed + 4_u64 + j])
        j += 1_u64
      end
      @rx_ready_frames.push!(frame)
      @rx_frames += 1_u64
      extracted += 1_u64
      consumed += need
    end

    if consumed > 0_u64
      mut rem = Array[UInt8].new
      k = consumed
      while k < @rx_stream_buf.size
        rem.push!(@rx_stream_buf[k])
        k += 1_u64
      end
      @rx_stream_buf = rem
    end

    Ok(extracted)
  end

  pub def pop_rx_frame! -> Array[UInt8]?
    return nil if @rx_ready_frames.size == 0_u64
    first = @rx_ready_frames[0_u64]
    mut rest = Array[Array[UInt8]].new
    i = 1_u64
    while i < @rx_ready_frames.size
      rest.push!(@rx_ready_frames[i])
      i += 1_u64
    end
    @rx_ready_frames = rest
    Some(first)
  end
end

# Real Linux AF_UNIX SOCK_STREAM live transport for passt/gvproxy 4-byte BE framed Ethernet I/O.
pub struct LiveRootlessSocket
  fd: Int32
  framer: RootlessNetBackend
end

impl LiveRootlessSocket
  # Creates a connected non-blocking Linux AF_UNIX SOCK_STREAM socketpair (zero root/CAP_NET_ADMIN).
  pub def socketpair(mtu: UInt32 = 1500_u32) -> Result[(LiveRootlessSocket, LiveRootlessSocket), String]
    f0 = try RootlessNetBackend.create("socketpair:0", RootlessBackendMode::PasstStream, mtu)
    f1 = try RootlessNetBackend.create("socketpair:1", RootlessBackendMode::PasstStream, mtu)
    mut sv = SocketPairFds.new(fd0: -1_i32, fd1: -1_i32)
    rc = trusted(reason: "POSIX socketpair(AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0, sv)") do
      libc.c_socketpair(kvm_abi.AF_UNIX, kvm_abi.SOCK_STREAM | kvm_abi.SOCK_NONBLOCK | kvm_abi.SOCK_CLOEXEC, 0_i32, mut sv)
    end
    if rc < 0_i32 || sv.fd0 < 0_i32 || sv.fd1 < 0_i32
      return Err("socketpair(AF_UNIX, SOCK_STREAM) failed (rc=#{rc})".to_string)
    end
    s0 = LiveRootlessSocket.new(fd: sv.fd0, framer: f0)
    s1 = LiveRootlessSocket.new(fd: sv.fd1, framer: f1)
    Ok((s0, s1))
  end

  # Connects to an existing passt/gvproxy AF_UNIX stream socket path.
  pub def connect(socket_path: StrView, mtu: UInt32 = 1500_u32) -> Result[LiveRootlessSocket, String]
    framer = try RootlessNetBackend.create(socket_path, RootlessBackendMode::PasstStream, mtu)
    fd = kvm_abi.unix_connect(socket_path)
    if fd < 0_i32
      return Err("unix_connect('#{socket_path}') failed (err=#{fd})")
    end
    Ok(LiveRootlessSocket.new(fd: fd, framer: framer))
  end

  pub def from_fd(fd: Int32, mtu: UInt32 = 1500_u32) -> Result[LiveRootlessSocket, String]
    return Err("invalid socket fd".to_string) if fd < 0_i32
    framer = try RootlessNetBackend.create("fd:#{fd}", RootlessBackendMode::PasstStream, mtu)
    Ok(LiveRootlessSocket.new(fd: fd, framer: framer))
  end

  pub def valid? -> Bool = @fd >= 0_i32

  # Encodes an Ethernet frame with 4-byte BE length header and writes it to the kernel AF_UNIX socket.
  pub def send_frame!(eth_frame: Array[UInt8]) -> Result[UInt64, String]
    return Err("LiveRootlessSocket is closed".to_string) if @fd < 0_i32
    wire = try @framer.encode_tx_frame!(eth_frame)
    wrc = kvm_abi.fd_write_bytes(@fd, wire)
    if wrc < 0_i32
      return Err("AF_UNIX write failed (err=#{wrc})")
    end
    Ok(eth_frame.size)
  end

  # Reads available bytes from the kernel AF_UNIX socket and returns the next complete Ethernet frame.
  pub def recv_frame! -> Result[Array[UInt8]?, String]
    return Err("LiveRootlessSocket is closed".to_string) if @fd < 0_i32
    # Return any already-buffered complete frame first
    match @framer.pop_rx_frame!
      when Some(frame) then return Ok(Some(frame))
      when None        then nil
    end

    match kvm_abi.fd_read_nonblock(@fd, 65560_u64)
      when Ok(chunk)
        if chunk.size > 0_u64
          _ = try @framer.feed_rx_stream!(chunk)
        end
        Ok(@framer.pop_rx_frame!)
      when Err(code)
        if code == 0_i32
          Err("peer closed AF_UNIX socket (EOF)".to_string)
        else
          Err("AF_UNIX read failed (err=#{code})")
        end
    end
  end

  pub def close!
    if @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end
end

impl Drop for LiveRootlessSocket
  def drop!
    close!
  end
end

# ============================================================================
# 4. NET-04: AF_XDP Kernel-Bypass UMEM Allocator & 4-Ring State Machine
# ============================================================================

pub struct XdpDesc
  addr: UInt64
  len: UInt32
  options: UInt32
end

pub struct XdpAddrRing
  size: UInt32
  producer: UInt32
  consumer: UInt32
  entries: Array[UInt64]
end

impl XdpAddrRing
  pub def create(size: UInt32) -> Result[XdpAddrRing, String]
    if !xdp_power_of_two?(size)
      return Err("XDP ring size must be a power of 2 in 2..=65536".to_string)
    end
    mut entries = Array[UInt64].new
    i = 0_u32
    while i < size
      entries.push!(0_u64)
      i += 1_u32
    end
    Ok(XdpAddrRing.new(size: size, producer: 0_u32, consumer: 0_u32, entries: entries))
  end

  pub def available -> UInt32 = @producer - @consumer
  pub def free_space -> UInt32 = @size - (@producer - @consumer)

  pub def push!(addr: UInt64) -> Bool
    return false if free_space == 0_u32
    slot = xdp_ring_slot(@producer, @size)
    @entries[slot.to_u64] = addr
    @producer += 1_u32
    true
  end

  pub def pop! -> UInt64?
    return nil if available == 0_u32
    slot = xdp_ring_slot(@consumer, @size)
    val = @entries[slot.to_u64]
    @consumer += 1_u32
    Some(val)
  end
end

pub struct XdpDescRing
  size: UInt32
  producer: UInt32
  consumer: UInt32
  entries: Array[XdpDesc]
end

impl XdpDescRing
  pub def create(size: UInt32) -> Result[XdpDescRing, String]
    if !xdp_power_of_two?(size)
      return Err("XDP ring size must be a power of 2 in 2..=65536".to_string)
    end
    mut entries = Array[XdpDesc].new
    i = 0_u32
    while i < size
      entries.push!(XdpDesc.new(addr: 0_u64, len: 0_u32, options: 0_u32))
      i += 1_u32
    end
    Ok(XdpDescRing.new(size: size, producer: 0_u32, consumer: 0_u32, entries: entries))
  end

  pub def available -> UInt32 = @producer - @consumer
  pub def free_space -> UInt32 = @size - (@producer - @consumer)

  pub def push!(desc: XdpDesc) -> Bool
    return false if free_space == 0_u32
    slot = xdp_ring_slot(@producer, @size)
    @entries[slot.to_u64] = desc
    @producer += 1_u32
    true
  end

  pub def pop! -> XdpDesc?
    return nil if available == 0_u32
    slot = xdp_ring_slot(@consumer, @size)
    val = @entries[slot.to_u64]
    @consumer += 1_u32
    Some(val)
  end
end

pub struct XdpUmemAllocator
  frame_size: UInt32
  frame_count: UInt32
  umem_size: UInt64
  allocated_flags: Array[Bool]
  free_stack: Array[UInt32]
  free_top: UInt64
end

impl XdpUmemAllocator
  pub def create(frame_count: UInt32, frame_size: UInt32 = 4096_u32) -> Result[XdpUmemAllocator, String]
    if frame_size != 2048_u32 && frame_size != 4096_u32
      return Err("UMEM frame_size must be 2048 or 4096".to_string)
    end
    if frame_count == 0_u32 || frame_count >= 65536_u32
      return Err("UMEM frame_count must be 1..=65535".to_string)
    end
    mut flags = Array[Bool].new
    mut stack = Array[UInt32].new
    i = 0_u32
    while i < frame_count
      flags.push!(false)
      stack.push!(frame_count - 1_u32 - i)
      i += 1_u32
    end
    Ok(XdpUmemAllocator.new(
      frame_size: frame_size,
      frame_count: frame_count,
      umem_size: frame_count.to_u64 * frame_size.to_u64,
      allocated_flags: flags,
      free_stack: stack,
      free_top: frame_count.to_u64
    ))
  end

  pub def free_frames -> UInt64 = @free_top

  pub def alloc_frame! -> UInt64?
    return nil if @free_top == 0_u64
    @free_top -= 1_u64
    idx = @free_stack[@free_top]
    @allocated_flags[idx.to_u64] = true
    Some(xdp_umem_frame_addr(idx, @frame_size))
  end

  pub def free_frame!(addr: UInt64) -> Bool
    return false if (addr % @frame_size.to_u64) != 0_u64
    idx = (addr / @frame_size.to_u64).to_u32
    return false if idx >= @frame_count
    return false if !@allocated_flags[idx.to_u64]
    @allocated_flags[idx.to_u64] = false
    @free_stack[@free_top] = idx
    @free_top += 1_u64
    true
  end
end

pub struct AfXdpSocket
  ifname: String
  queue_id: UInt32
  zero_copy: Bool
  umem: XdpUmemAllocator
  fill_ring: XdpAddrRing
  comp_ring: XdpAddrRing
  rx_ring: XdpDescRing
  tx_ring: XdpDescRing
end

impl AfXdpSocket
  pub def create(
    ifname: StrView,
    queue_id: UInt32,
    frame_count: UInt32 = 256_u32,
    ring_size: UInt32 = 64_u32,
    frame_size: UInt32 = 4096_u32,
    zero_copy: Bool = true
  ) -> Result[AfXdpSocket, String]
    umem = try XdpUmemAllocator.create(frame_count, frame_size)
    fill = try XdpAddrRing.create(ring_size)
    comp = try XdpAddrRing.create(ring_size)
    rx = try XdpDescRing.create(ring_size)
    tx = try XdpDescRing.create(ring_size)
    Ok(AfXdpSocket.new(
      ifname: ifname.to_string,
      queue_id: queue_id,
      zero_copy: zero_copy,
      umem: umem,
      fill_ring: fill,
      comp_ring: comp,
      rx_ring: rx,
      tx_ring: tx
    ))
  end

  # Allocates up to `count` UMEM frames and posts them to the kernel Fill ring.
  pub def refill_rx!(count: UInt32) -> UInt32
    mut posted = 0_u32
    while posted < count && @fill_ring.free_space > 0_u32
      match @umem.alloc_frame!
        when Some(addr)
          if !@fill_ring.push!(addr)
            @umem.free_frame!(addr)
            break
          end
          posted += 1_u32
        when None
          break
      end
    end
    posted
  end

  # Simulates kernel NIC DMA delivering a packet from Fill ring into RX ring.
  pub def kernel_deliver_rx!(pkt_len: UInt32) -> Bool
    return false if @rx_ring.free_space == 0_u32 || pkt_len > @umem.frame_size
    match @fill_ring.pop!
      when Some(addr)
        return false if !xdp_umem_addr_valid?(addr, pkt_len, @umem.umem_size)
        @rx_ring.push!(XdpDesc.new(addr: addr, len: pkt_len, options: 0_u32))
      when None
        false
    end
  end

  # Consumes one received descriptor from the RX ring.
  pub def poll_rx! -> XdpDesc?
    @rx_ring.pop!
  end

  # Submits a TX descriptor for zero-copy transmission.
  pub def submit_tx!(addr: UInt64, len: UInt32) -> Bool
    return false if !xdp_umem_addr_valid?(addr, len, @umem.umem_size)
    @tx_ring.push!(XdpDesc.new(addr: addr, len: len, options: 0_u32))
  end

  # Simulates kernel NIC completing pending TX descriptors into the Completion ring.
  pub def kernel_complete_tx! -> UInt32
    mut done = 0_u32
    while @tx_ring.available > 0_u32 && @comp_ring.free_space > 0_u32
      match @tx_ring.pop!
        when Some(desc)
          @comp_ring.push!(desc.addr)
          done += 1_u32
        when None
          break
      end
    end
    done
  end

  # Reclaims completed TX frames from the Completion ring back into UMEM.
  pub def reclaim_tx! -> UInt32
    mut reclaimed = 0_u32
    while @comp_ring.available > 0_u32
      match @comp_ring.pop!
        when Some(addr)
          if @umem.free_frame!(addr)
            reclaimed += 1_u32
          end
        when None
          break
      end
    end
    reclaimed
  end
end

# ============================================================================
# 5. NET-05: NIC Hotplug, IEEE 802.1Q VLAN, Token-Bucket QoS & SPAN Mirroring
# ============================================================================

pub struct NicDevice
  id: String
  pci_slot: UInt8
  mac: String
  queue_pairs: UInt16
  mtu: UInt32
  vlan_id: UInt16
  plugged: Bool
end

pub struct NicHotplugRegistry
  nics: Array[NicDevice]
end

impl NicHotplugRegistry
  pub def create -> NicHotplugRegistry
    NicHotplugRegistry.new(nics: Array[NicDevice].new)
  end

  pub def attach!(nic: NicDevice) -> Result[Bool, String]
    i = 0_u64
    while i < @nics.size
      if @nics[i].plugged && (@nics[i].id == nic.id || @nics[i].pci_slot == nic.pci_slot)
        return Err("NIC id or PCI slot already in use".to_string)
      end
      i += 1_u64
    end
    @nics.push!(nic with { plugged: true })
    Ok(true)
  end

  pub def detach!(nic_id: StrView) -> Result[NicDevice, String]
    i = 0_u64
    while i < @nics.size
      if @nics[i].plugged && @nics[i].id == nic_id
        removed = @nics[i] with { plugged: false }
        @nics[i] = removed
        return Ok(removed)
      end
      i += 1_u64
    end
    Err("NIC not found or already detached: #{nic_id}")
  end

  pub def active_count -> UInt64
    mut count = 0_u64
    i = 0_u64
    while i < @nics.size
      count += 1_u64 if @nics[i].plugged
      i += 1_u64
    end
    count
  end

  pub def find_active(nic_id: StrView) -> NicDevice?
    i = 0_u64
    while i < @nics.size
      return Some(@nics[i]) if @nics[i].plugged && @nics[i].id == nic_id
      i += 1_u64
    end
    nil
  end
end

# IEEE 802.1Q VLAN tagging, stripping & VID filtering
pub struct VlanStripResult
  tci: UInt16
  vid: UInt16
  pcp: UInt8
  dei: Bool
  frame: Array[UInt8]
end

pub def vlan_tag_frame(eth_frame: Array[UInt8], pcp: UInt8, dei: Bool, vid: UInt16) -> Result[Array[UInt8], String]
  return Err("Ethernet frame too short for VLAN tag".to_string) if eth_frame.size < 14_u64
  return Err("invalid VLAN PCP or VID".to_string) if pcp > 7_u8 || vid > 4095_u16
  tci = vlan_tci_pack(pcp, dei, vid)
  mut out = Array[UInt8].new
  # Copy dst MAC (6B) + src MAC (6B)
  i = 0_u64
  while i < 12_u64
    out.push!(eth_frame[i])
    i += 1_u64
  end
  # Insert TPID 0x8100 + 2-byte TCI
  out.push!(0x81_u8)
  out.push!(0x00_u8)
  out.push!(((tci >> 8_u16) & 0xFF_u16).to_u8)
  out.push!((tci & 0xFF_u16).to_u8)
  # Copy EtherType + payload
  j = 12_u64
  while j < eth_frame.size
    out.push!(eth_frame[j])
    j += 1_u64
  end
  Ok(out)
end

pub def vlan_strip_frame(eth_frame: Array[UInt8]) -> VlanStripResult?
  return nil if eth_frame.size < 18_u64
  tpid = (eth_frame[12_u64].to_u16 << 8_u16) | eth_frame[13_u64].to_u16
  return nil if tpid != ETH_TPID_8021Q
  tci = (eth_frame[14_u64].to_u16 << 8_u16) | eth_frame[15_u64].to_u16
  vid = vlan_tci_vid(tci)
  pcp = vlan_tci_pcp(tci).to_u8
  dei = (tci & 0x1000_u16) != 0_u16

  mut stripped = Array[UInt8].new
  i = 0_u64
  while i < 12_u64
    stripped.push!(eth_frame[i])
    i += 1_u64
  end
  j = 16_u64
  while j < eth_frame.size
    stripped.push!(eth_frame[j])
    j += 1_u64
  end
  Some(VlanStripResult.new(tci: tci, vid: vid, pcp: pcp, dei: dei, frame: stripped))
end

pub struct VlanFilter
  allowed_vids: Array[UInt16]
end

impl VlanFilter
  pub def create -> VlanFilter
    VlanFilter.new(allowed_vids: Array[UInt16].new)
  end

  pub def allow_vid!(vid: UInt16) -> Bool
    return false if vid > 4095_u16
    return true if accepts?(vid)
    @allowed_vids.push!(vid)
    true
  end

  pub def accepts?(vid: UInt16) -> Bool
    i = 0_u64
    while i < @allowed_vids.size
      return true if @allowed_vids[i] == vid
      i += 1_u64
    end
    false
  end
end

# Token-Bucket TX/RX Traffic Shaper (integer nanosecond precision)
pub struct TokenBucketShaper
  rate_bytes_per_sec: UInt64
  burst_bytes: UInt64
  tokens: UInt64
  last_ts_ns: UInt64
  passed_bytes: UInt64
  dropped_bytes: UInt64
end

impl TokenBucketShaper
  pub def create(rate_bytes_per_sec: UInt64, burst_bytes: UInt64, start_ts_ns: UInt64 = 0_u64) -> TokenBucketShaper
    TokenBucketShaper.new(
      rate_bytes_per_sec: rate_bytes_per_sec,
      burst_bytes: burst_bytes,
      tokens: burst_bytes,
      last_ts_ns: start_ts_ns,
      passed_bytes: 0_u64,
      dropped_bytes: 0_u64
    )
  end

  pub def refill!(now_ns: UInt64)
    return if now_ns <= @last_ts_ns
    elapsed_ns = now_ns - @last_ts_ns
    @last_ts_ns = now_ns
    # Compute added bytes without overflow: `(elapsed_ns / 1_000_000_000) * rate + ((elapsed_ns % 1e9) * rate) / 1e9`
    secs = elapsed_ns / 1_000_000_000_u64
    rem_ns = elapsed_ns % 1_000_000_000_u64
    added = secs * @rate_bytes_per_sec + (rem_ns * @rate_bytes_per_sec) / 1_000_000_000_u64
    next_tokens = @tokens + added
    @tokens = if next_tokens > @burst_bytes then @burst_bytes else next_tokens end
  end

  pub def consume!(pkt_bytes: UInt64, now_ns: UInt64) -> Bool
    refill!(now_ns)
    if @tokens >= pkt_bytes
      @tokens -= pkt_bytes
      @passed_bytes += pkt_bytes
      true
    else
      @dropped_bytes += pkt_bytes
      false
    end
  end
end

# Port Mirroring (SPAN) tap sink
pub enum SpanDirection = Tx | Rx

pub struct SpanPacket
  nic_id: String
  direction: SpanDirection
  timestamp_ns: UInt64
  frame: Array[UInt8]
end

pub struct SpanMirror
  enabled: Bool
  mirror_tx: Bool
  mirror_rx: Bool
  max_buffered: UInt64
  sink: Array[SpanPacket]
  mirrored_count: UInt64
end

impl SpanMirror
  pub def create(mirror_tx: Bool = true, mirror_rx: Bool = true, max_buffered: UInt64 = 1024_u64) -> SpanMirror
    SpanMirror.new(
      enabled: true,
      mirror_tx: mirror_tx,
      mirror_rx: mirror_rx,
      max_buffered: max_buffered,
      sink: Array[SpanPacket].new,
      mirrored_count: 0_u64
    )
  end

  pub def mirror!(nic_id: StrView, direction: SpanDirection, frame: Array[UInt8], now_ns: UInt64) -> Bool
    return false if !@enabled
    dir_ok = match direction
      when SpanDirection::Tx then @mirror_tx
      when SpanDirection::Rx then @mirror_rx
    end
    return false if !dir_ok
    return false if @sink.size >= @max_buffered
    @sink.push!(SpanPacket.new(nic_id: nic_id.to_string, direction: direction, timestamp_ns: now_ns, frame: frame))
    @mirrored_count += 1_u64
    true
  end

  pub def drain! -> Array[SpanPacket]
    out = @sink
    @sink = Array[SpanPacket].new
    out
  end
end

# ============================================================================
# 6. NET-06: SR-IOV + VirtioNet Failover (`VIRTIO_NET_F_STANDBY`)
# ============================================================================

pub enum FailoverState =
  StandbyOnly |
  PrimaryActive |
  MigratingQuiesce |
  FailoverToStandby |
  ReattachingPrimary

pub enum FailoverDataplane = PrimaryVf | StandbyVirtio

pub struct SriovFailoverController
  mac: String
  standby_negotiated: Bool
  primary_vf_bdf: String
  state: FailoverState
  transitions: UInt64
end

impl SriovFailoverController
  pub def create(mac: StrView, driver_features: UInt64) -> SriovFailoverController
    standby_ok = (driver_features & VIRTIO_NET_F_STANDBY) != 0_u64
    SriovFailoverController.new(
      mac: mac.to_string,
      standby_negotiated: standby_ok,
      primary_vf_bdf: "".to_string,
      state: FailoverState::StandbyOnly,
      transitions: 0_u64
    )
  end

  pub def active_dataplane -> FailoverDataplane
    match @state
      when FailoverState::PrimaryActive then FailoverDataplane::PrimaryVf
      when _                            then FailoverDataplane::StandbyVirtio
    end
  end

  pub def attach_primary_vf!(vf_bdf: StrView) -> Result[Bool, String]
    return Err("VIRTIO_NET_F_STANDBY not negotiated by guest".to_string) if !@standby_negotiated
    @primary_vf_bdf = vf_bdf.to_string
    @state = FailoverState::PrimaryActive
    @transitions += 1_u64
    Ok(true)
  end

  # Live migration pre-switchover: quiesces VF and fails traffic over to standby VirtIO-Net.
  pub def begin_live_migration! -> Result[Bool, String]
    match @state
      when FailoverState::PrimaryActive
        @state = FailoverState::MigratingQuiesce
        @transitions += 1_u64
        @primary_vf_bdf = "".to_string
        @state = FailoverState::FailoverToStandby
        @transitions += 1_u64
        Ok(true)
      when _
        Err("primary VF is not active".to_string)
    end
  end

  # Destination host re-attaches a fresh SR-IOV VF with the identical MAC after migration.
  pub def complete_migration_reattach!(new_vf_bdf: StrView) -> Result[Bool, String]
    return Err("VIRTIO_NET_F_STANDBY not negotiated".to_string) if !@standby_negotiated
    match @state
      when FailoverState::FailoverToStandby
        @state = FailoverState::ReattachingPrimary
        @transitions += 1_u64
        @primary_vf_bdf = new_vf_bdf.to_string
        @state = FailoverState::PrimaryActive
        @transitions += 1_u64
        Ok(true)
      when _
        Err("controller is not in FailoverToStandby state".to_string)
    end
  end

  # Hardware VF link loss or hot-unplug triggers immediate automatic failover to standby.
  pub def handle_vf_link_loss! -> Bool
    match @state
      when FailoverState::PrimaryActive
        @primary_vf_bdf = "".to_string
        @state = FailoverState::FailoverToStandby
        @transitions += 1_u64
        true
      when _
        false
    end
  end
end
