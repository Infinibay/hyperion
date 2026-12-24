# Hyperion — Native Host-Guest Fabric: HyperBus (`HBus`)
#
# Pure Demantoid implementation of Stage 1 HyperBus (BUS-01, BUS-03, BUS-04, BUS-05):
# - BUS-01: 3-Plane PCIe Fabric:
#     * Plane 1: 4 KiB Telemetry Page (0-VM-exit seqlock w/ bounded <=3 retry single-fetch copy)
#     * Plane 2: SPSC Lock-Free RPC Rings w/ fixed 32-byte `no_alloc` header, formally verified
#                bounds/capability/credit validation & single-fetch anti-TOCTOU
#     * Plane 3: Bulk Zero-Copy Slab Arena descriptors & generation-checked zero-copy slices
#     * `session_epoch` memfd layout & automatic binary `vhost-vsock` fallback transport
#     * Unified single micro-driver BAR0/BAR2/BAR4 PCIe ABI (`infinibay_bus.sys` / `helios_shm`)
# - BUS-03: On-Demand Capability Mounts (expiring scoped tokens, RO/RW policy) &
#           Zero-Copy Clipboard / DnD slab transfer protocol
# - BUS-04: `vdi.computer_use` & Native DX channel (`sys.exec` <1ms binary stream,
#           HFB0/UI-tree frame handle, deterministic input frames, opt-in capability-gated
#           `net.port_hint` with loopback-only & port/UID allowlist)
# - BUS-05: Collaborative Introspection (PSI pressure metrics, sub-second VSS/`fsfreeze`
#           quiesce handshake, window geometry metadata)

module HyperionHyperBus

import std.core.checksum as checksum
import std.crypto as crypto
import std.sync.atomic as atomic
import kvm_abi as kvm_abi

# ============================================================================
# PCIe Unified Micro-Driver ABI & Fabric Constants (BUS-01)
# ============================================================================

pub const HBUS_VENDOR_ID: UInt16 = 0x4859_u16       # "HY" (Hyperion)
pub const HBUS_DEVICE_ID: UInt16 = 0x0300_u16       # HyperBus 3-Plane Fabric
pub const HBUS_SUBSYS_VENDOR: UInt16 = 0x4859_u16
pub const HBUS_SUBSYS_DEVICE: UInt16 = 0x0301_u16

pub const HBUS_MAGIC: UInt32 = 0x48425553_u32       # "HBUS"
pub const HBUS_VERSION: UInt16 = 0x0100_u16         # v1.0
pub const HBUS_HEADER_BYTES: UInt64 = 32_u64

pub const HBUS_TELEMETRY_PAGE_BYTES: UInt64 = 4096_u64
pub const HBUS_SEQLOCK_MAX_RETRIES: UInt64 = 3_u64

pub const HBUS_BAR0_CTRL_SIZE: UInt64 = 16384_u64   # 16 KiB: regs + doorbell + MSI-X
pub const HBUS_BAR0_DOORBELL_OFF: UInt64 = 0x1000_u64
pub const HBUS_BAR0_MSIX_TBL_OFF: UInt64 = 0x2000_u64
pub const HBUS_BAR0_MSIX_PBA_OFF: UInt64 = 0x3000_u64

pub const HBUS_MAX_RING_SLOTS: UInt64 = 4096_u64
pub const HBUS_MAX_SLOT_BYTES: UInt64 = 65568_u64   # 32 B header + 64 KiB payload
pub const HBUS_MAX_PAYLOAD_BYTES: UInt32 = 65536_u32
pub const HBUS_DEFAULT_VSOCK_PORT: UInt32 = 4859_u32

# Feature bits advertised in BAR0 feature register
pub const HBUS_FEAT_TELEMETRY_SEQLOCK: UInt64 = 1_u64 << 0_u64
pub const HBUS_FEAT_SPSC_RPC: UInt64          = 1_u64 << 1_u64
pub const HBUS_FEAT_SLAB_ARENA: UInt64        = 1_u64 << 2_u64
pub const HBUS_FEAT_VSOCK_FALLBACK: UInt64    = 1_u64 << 3_u64
pub const HBUS_FEAT_SECRET_BROKER: UInt64     = 1_u64 << 4_u64
pub const HBUS_FEAT_CAP_MOUNTS: UInt64        = 1_u64 << 5_u64
pub const HBUS_FEAT_CLIPBOARD_SLAB: UInt64    = 1_u64 << 6_u64
pub const HBUS_FEAT_COMPUTER_USE: UInt64      = 1_u64 << 7_u64
pub const HBUS_FEAT_INTROSPECTION: UInt64     = 1_u64 << 8_u64

# Channel IDs
pub const HBUS_CHAN_CONTROL: UInt16       = 0_u16
pub const HBUS_CHAN_SECRET_BROKER: UInt16 = 1_u16
pub const HBUS_CHAN_CAP_MOUNT: UInt16     = 2_u16
pub const HBUS_CHAN_CLIPBOARD: UInt16     = 3_u16
pub const HBUS_CHAN_COMPUTER_USE: UInt16  = 4_u16
pub const HBUS_CHAN_SYS_EXEC: UInt16      = 5_u16
pub const HBUS_CHAN_PORT_HINT: UInt16     = 6_u16
pub const HBUS_CHAN_INTROSPECTION: UInt16 = 7_u16

# Capability bitmask (deny-by-default; explicit opt-in required per channel)
pub const HBUS_CAP_CONTROL: UInt64       = 1_u64 << 0_u64
pub const HBUS_CAP_SECRET_TOKEN: UInt64  = 1_u64 << 1_u64
pub const HBUS_CAP_SECRET_SIGN: UInt64   = 1_u64 << 2_u64
pub const HBUS_CAP_MOUNT_RO: UInt64      = 1_u64 << 3_u64
pub const HBUS_CAP_MOUNT_RW: UInt64      = 1_u64 << 4_u64
pub const HBUS_CAP_CLIPBOARD: UInt64     = 1_u64 << 5_u64
pub const HBUS_CAP_DND: UInt64           = 1_u64 << 6_u64
pub const HBUS_CAP_SYS_EXEC: UInt64      = 1_u64 << 7_u64
pub const HBUS_CAP_COMPUTER_USE: UInt64  = 1_u64 << 8_u64
pub const HBUS_CAP_NET_PORT_HINT: UInt64 = 1_u64 << 9_u64
pub const HBUS_CAP_INTROSPECT: UInt64    = 1_u64 << 10_u64
pub const HBUS_CAP_QUIESCE: UInt64       = 1_u64 << 11_u64

# RPC Flags
pub const HBUS_FLAG_NONE: UInt16         = 0_u16
pub const HBUS_FLAG_RESPONSE: UInt16     = 1_u16 << 0_u16
pub const HBUS_FLAG_ERROR: UInt16        = 1_u16 << 1_u16
pub const HBUS_FLAG_SLAB_REF: UInt16     = 1_u16 << 2_u16
pub const HBUS_FLAG_STREAM_EOF: UInt16   = 1_u16 << 3_u16

# ============================================================================
# Formally Verified HyperBus Kernels (`dm verify` — 0 errors)
# ============================================================================

pub verified total def hbus_header_valid?(
  magic: UInt32,
  version: UInt16,
  payload_len: UInt32,
  max_payload: UInt32,
  session_epoch: UInt64,
  expected_epoch: UInt64
) -> res: Bool
  ensures res == (magic == 0x48425553_u32 && version == 0x0100_u16 && payload_len <= max_payload && session_epoch == expected_epoch && expected_epoch > 0_u64)

  magic == 0x48425553_u32 &&
    version == 0x0100_u16 &&
    payload_len <= max_payload &&
    session_epoch == expected_epoch &&
    expected_epoch > 0_u64
end

pub verified total def hbus_capability_allowed?(granted_mask: UInt64, required_mask: UInt64) -> res: Bool
  ensures res == (required_mask != 0_u64 && (granted_mask & required_mask) == required_mask)

  required_mask != 0_u64 && (granted_mask & required_mask) == required_mask
end

pub verified total def hbus_credit_available?(credits: UInt64, cost: UInt64) -> res: Bool
  ensures res == (cost > 0_u64 && credits >= cost)

  cost > 0_u64 && credits >= cost
end

pub verified total def hbus_credit_consume(credits: UInt64, cost: UInt64) -> res: UInt64
  requires cost > 0_u64 && credits >= cost
  ensures  res == credits - cost
  ensures  res < credits

  credits - cost
end

pub verified total def hbus_validate_rpc_frame(
  magic: UInt32,
  version: UInt16,
  session_epoch: UInt64,
  expected_epoch: UInt64,
  payload_len: UInt32,
  max_payload: UInt32,
  granted_caps: UInt64,
  required_cap: UInt64,
  credits: UInt64,
  cost: UInt64
) -> res: Bool
  ensures res == (magic == 0x48425553_u32 && version == 0x0100_u16 && payload_len <= max_payload && session_epoch == expected_epoch && expected_epoch > 0_u64 && required_cap != 0_u64 && (granted_caps & required_cap) == required_cap && cost > 0_u64 && credits >= cost)

  hdr_ok = hbus_header_valid?(magic, version, payload_len, max_payload, session_epoch, expected_epoch)
  cap_ok = hbus_capability_allowed?(granted_caps, required_cap)
  crd_ok = hbus_credit_available?(credits, cost)
  hdr_ok && cap_ok && crd_ok
end

pub verified total def hbus_ring_index(seq: UInt64, capacity: UInt64) -> res: UInt64
  requires capacity >= 2_u64 && capacity <= 4096_u64
  ensures  res < capacity && res == seq % capacity

  seq % capacity
end

pub verified total def hbus_ring_count(head: UInt64, tail: UInt64, capacity: UInt64) -> res: UInt64
  requires capacity >= 2_u64 && capacity <= 4096_u64
  requires tail >= head && tail - head <= capacity
  ensures  res == tail - head && res <= capacity

  tail - head
end

pub verified total def hbus_ring_free_slots(head: UInt64, tail: UInt64, capacity: UInt64) -> res: UInt64
  requires capacity >= 2_u64 && capacity <= 4096_u64
  requires tail >= head && tail - head <= capacity
  ensures  res + (tail - head) == capacity
  ensures  res <= capacity

  capacity - (tail - head)
end

pub verified total def hbus_ring_slot_offset(slot_idx: UInt64, slot_bytes: UInt64, ring_capacity: UInt64) -> res: UInt64
  requires ring_capacity >= 2_u64 && ring_capacity <= 4096_u64
  requires slot_bytes >= 32_u64 && slot_bytes <= 65568_u64
  requires slot_idx < ring_capacity
  ensures  res == slot_idx * slot_bytes
  ensures  slot_idx < ring_capacity && res <= 268_500_960_u64

  slot_idx * slot_bytes
end

pub verified total def hbus_seqlock_even?(seq: UInt64) -> res: Bool
  ensures res == ((seq % 2_u64) == 0_u64)

  (seq & 1_u64) == 0_u64
end

pub verified total def hbus_seqlock_consistent?(seq_before: UInt64, seq_after: UInt64) -> res: Bool
  ensures res == ((seq_before % 2_u64) == 0_u64 && seq_before == seq_after)

  hbus_seqlock_even?(seq_before) && seq_before == seq_after
end

pub verified total def hbus_seqlock_retry_allowed?(attempt: UInt64) -> res: Bool
  ensures res == (attempt < 3_u64)

  attempt < 3_u64
end

pub verified total def hbus_slab_slice_valid?(
  slab_index: UInt64,
  slab_count: UInt64,
  offset: UInt64,
  length: UInt64,
  slab_size: UInt64
) -> res: Bool
  ensures res == (slab_count > 0_u64 && slab_size > 0_u64 && slab_index < slab_count && offset <= slab_size && length <= slab_size - offset)

  slab_count > 0_u64 &&
    slab_size > 0_u64 &&
    slab_index < slab_count &&
    offset <= slab_size &&
    length <= slab_size - offset
end

pub verified total def hbus_slab_byte_offset(slab_index: UInt64, slab_size: UInt64, offset: UInt64) -> res: UInt64
  requires slab_index < 1024_u64
  requires slab_size >= 4096_u64 && slab_size <= 16777216_u64
  requires offset <= slab_size
  ensures  res == slab_index * slab_size + offset

  slab_index * slab_size + offset
end

pub verified total def hbus_memfd_total_bytes(
  ring_slots: UInt64,
  slot_bytes: UInt64,
  slab_count: UInt64,
  slab_size: UInt64
) -> res: UInt64
  requires ring_slots >= 2_u64 && ring_slots <= 4096_u64
  requires slot_bytes >= 32_u64 && slot_bytes <= 65568_u64
  requires slab_count >= 1_u64 && slab_count <= 1024_u64
  requires slab_size >= 4096_u64 && slab_size <= 16777216_u64
  ensures  res == 4096_u64 + 2_u64 * ring_slots * slot_bytes + slab_count * slab_size
  ensures  res > 4096_u64

  4096_u64 + 2_u64 * ring_slots * slot_bytes + slab_count * slab_size
end

pub verified total def hbus_mount_token_valid?(
  now_ns: UInt64,
  expires_at_ns: UInt64,
  revoked: Bool,
  write_requested: Bool,
  allow_write: Bool
) -> res: Bool
  ensures res == (!revoked && now_ns < expires_at_ns && (!write_requested || allow_write))

  !revoked && now_ns < expires_at_ns && (!write_requested || allow_write)
end

pub verified total def hbus_port_hint_allowed?(
  is_loopback: Bool,
  port: UInt16,
  min_port: UInt16,
  max_port: UInt16,
  uid: UInt32,
  allowed_uid: UInt32,
  cap_granted: Bool
) -> res: Bool
  ensures res == (cap_granted && is_loopback && min_port <= max_port && port >= min_port && port <= max_port && uid == allowed_uid)

  cap_granted &&
    is_loopback &&
    min_port <= max_port &&
    port >= min_port &&
    port <= max_port &&
    uid == allowed_uid
end

pub verified total def hbus_quiesce_timeout_valid?(timeout_ms: UInt64) -> res: Bool
  ensures res == (timeout_ms >= 10_u64 && timeout_ms <= 1000_u64)

  timeout_ms >= 10_u64 && timeout_ms <= 1000_u64
end

pub verified total def hbus_vsock_cid_valid?(cid: UInt32) -> res: Bool
  ensures res == (cid >= 3_u32 && cid < 0xFFFFFFFF_u32)

  cid >= 3_u32 && cid < 0xFFFFFFFF_u32
end

# ============================================================================
# Little-Endian Byte Packing Helpers
# ============================================================================

def put_u16_le!(mut buf: Array[UInt8], off: UInt64, v: UInt16)
  return if off + 2_u64 > buf.size
  buf[off] = (v & 0xFF_u16).to_u8
  buf[off + 1_u64] = ((v >> 8_u16) & 0xFF_u16).to_u8
end

def put_u32_le!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  return if off + 4_u64 > buf.size
  buf[off] = (v & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((v >> 24_u32) & 0xFF_u32).to_u8
end

def put_u64_le!(mut buf: Array[UInt8], off: UInt64, v: UInt64)
  return if off + 8_u64 > buf.size
  put_u32_le!(mut buf, off, (v & 0xFFFFFFFF_u64).to_u32)
  put_u32_le!(mut buf, off + 4_u64, ((v >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
end

def get_u16_le(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if off + 2_u64 > buf.size
  buf[off].to_u16 | (buf[off + 1_u64].to_u16 << 8_u16)
end

def get_u32_le(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  buf[off].to_u32 |
    (buf[off + 1_u64].to_u32 << 8_u32) |
    (buf[off + 2_u64].to_u32 << 16_u32) |
    (buf[off + 3_u64].to_u32 << 24_u32)
end

def get_u64_le(buf: Array[UInt8], off: UInt64) -> UInt64
  return 0_u64 if off + 8_u64 > buf.size
  lo = get_u32_le(buf, off).to_u64
  hi = get_u32_le(buf, off + 4_u64).to_u64
  lo | (hi << 32_u64)
end

def align_up_4k(n: UInt64) -> UInt64
  rem = n % 4096_u64
  if rem == 0_u64 then n else n + (4096_u64 - rem) end
end

def next_pow2_min4k(n: UInt64) -> UInt64
  return 4096_u64 if n <= 4096_u64
  sz = 4096_u64
  while sz < n && sz < 0x4000_0000_0000_0000_u64
    sz = sz << 1_u64
  end
  sz
end

# ============================================================================
# Unified Single Micro-Driver BAR0 / BAR2 / BAR4 ABI & Session-Epoch Layout
# ============================================================================

pub struct HBusBarDescriptor
  bar_index: UInt8
  base_gpa: UInt64
  size: UInt64
  is_64bit: Bool
  prefetchable: Bool
  role: String
end

pub struct HBusMemfdLayout
  session_epoch: UInt64
  telemetry_offset: UInt64
  telemetry_size: UInt64
  tx_ring_offset: UInt64
  rx_ring_offset: UInt64
  ring_region_size: UInt64
  slab_arena_offset: UInt64
  slab_arena_size: UInt64
  ring_slots: UInt64
  slot_bytes: UInt64
  slab_count: UInt64
  slab_size: UInt64
  total_bytes: UInt64
end

impl HBusMemfdLayout
  pub def compute(
    session_epoch: UInt64,
    ring_slots: UInt64,
    slot_bytes: UInt64,
    slab_count: UInt64,
    slab_size: UInt64
  ) -> Result[HBusMemfdLayout, String]
    return Err("session_epoch must be >= 1") if session_epoch == 0_u64
    return Err("ring_slots must be in 2..=4096") if ring_slots < 2_u64 || ring_slots > HBUS_MAX_RING_SLOTS
    return Err("slot_bytes must be in 32..=65568") if slot_bytes < HBUS_HEADER_BYTES || slot_bytes > HBUS_MAX_SLOT_BYTES
    return Err("slab_count must be in 1..=1024") if slab_count < 1_u64 || slab_count > 1024_u64
    return Err("slab_size must be in 4096..=16777216") if slab_size < 4096_u64 || slab_size > 16777216_u64

    ring_bytes = ring_slots * slot_bytes
    tx_off = HBUS_TELEMETRY_PAGE_BYTES
    rx_off = tx_off + ring_bytes
    slab_off = rx_off + ring_bytes
    slab_bytes = slab_count * slab_size
    total = hbus_memfd_total_bytes(ring_slots, slot_bytes, slab_count, slab_size)

    Ok(HBusMemfdLayout.new(
      session_epoch: session_epoch,
      telemetry_offset: 0_u64,
      telemetry_size: HBUS_TELEMETRY_PAGE_BYTES,
      tx_ring_offset: tx_off,
      rx_ring_offset: rx_off,
      ring_region_size: ring_bytes,
      slab_arena_offset: slab_off,
      slab_arena_size: slab_bytes,
      ring_slots: ring_slots,
      slot_bytes: slot_bytes,
      slab_count: slab_count,
      slab_size: slab_size,
      total_bytes: total
    ))
  end

  pub def bar2_size -> UInt64
    next_pow2_min4k(@telemetry_size + 2_u64 * @ring_region_size)
  end

  pub def bar4_size -> UInt64
    next_pow2_min4k(@slab_arena_size)
  end
end

pub struct HBusMicroDriverAbi
  vendor_id: UInt16
  device_id: UInt16
  subsys_vendor: UInt16
  subsys_device: UInt16
  driver_win: String
  driver_linux: String
  features: UInt64
  msix_vectors: UInt16
  session_epoch: UInt64
  bar0: HBusBarDescriptor
  bar2: HBusBarDescriptor
  bar4: HBusBarDescriptor
end

impl HBusMicroDriverAbi
  pub def create(layout: HBusMemfdLayout, bar0_gpa: UInt64, bar2_gpa: UInt64, bar4_gpa: UInt64) -> HBusMicroDriverAbi
    all_feats = HBUS_FEAT_TELEMETRY_SEQLOCK |
      HBUS_FEAT_SPSC_RPC |
      HBUS_FEAT_SLAB_ARENA |
      HBUS_FEAT_VSOCK_FALLBACK |
      HBUS_FEAT_SECRET_BROKER |
      HBUS_FEAT_CAP_MOUNTS |
      HBUS_FEAT_CLIPBOARD_SLAB |
      HBUS_FEAT_COMPUTER_USE |
      HBUS_FEAT_INTROSPECTION

    HBusMicroDriverAbi.new(
      vendor_id: HBUS_VENDOR_ID,
      device_id: HBUS_DEVICE_ID,
      subsys_vendor: HBUS_SUBSYS_VENDOR,
      subsys_device: HBUS_SUBSYS_DEVICE,
      driver_win: "infinibay_bus.sys".to_string,
      driver_linux: "helios_shm".to_string,
      features: all_feats,
      msix_vectors: 8_u16,
      session_epoch: layout.session_epoch,
      bar0: HBusBarDescriptor.new(
        bar_index: 0_u8,
        base_gpa: bar0_gpa,
        size: HBUS_BAR0_CTRL_SIZE,
        is_64bit: false,
        prefetchable: false,
        role: "ctrl_doorbell_msix".to_string
      ),
      bar2: HBusBarDescriptor.new(
        bar_index: 2_u8,
        base_gpa: bar2_gpa,
        size: layout.bar2_size,
        is_64bit: true,
        prefetchable: true,
        role: "telemetry_and_spsc_rings".to_string
      ),
      bar4: HBusBarDescriptor.new(
        bar_index: 4_u8,
        base_gpa: bar4_gpa,
        size: layout.bar4_size,
        is_64bit: true,
        prefetchable: true,
        role: "bulk_zero_copy_slab_arena".to_string
      )
    )
  end

  pub def supports_feature?(feat: UInt64) -> Bool
    (@features & feat) == feat
  end
end

# ============================================================================
# Plane 1: 4 KiB Telemetry Page (0-VM-Exit Seqlock, Bounded <=3 Retry)
# ============================================================================

pub struct TelemetrySnapshot
  seq: UInt64
  session_epoch: UInt64
  host_monotonic_ns: UInt64
  guest_uptime_ns: UInt64
  cpu_pressure_avg10_ppm: UInt32
  mem_pressure_avg10_ppm: UInt32
  io_pressure_avg10_ppm: UInt32
  active_windows: UInt32
  vcpu_steal_ns: UInt64
  guest_free_mem_kb: UInt64
  quiesce_state: UInt32
  vsock_fallback_active: Bool
end

impl TelemetrySnapshot
  pub def empty(session_epoch: UInt64 = 1_u64) -> TelemetrySnapshot
    TelemetrySnapshot.new(
      seq: 0_u64,
      session_epoch: session_epoch,
      host_monotonic_ns: 0_u64,
      guest_uptime_ns: 0_u64,
      cpu_pressure_avg10_ppm: 0_u32,
      mem_pressure_avg10_ppm: 0_u32,
      io_pressure_avg10_ppm: 0_u32,
      active_windows: 0_u32,
      vcpu_steal_ns: 0_u64,
      guest_free_mem_kb: 0_u64,
      quiesce_state: 0_u32,
      vsock_fallback_active: false
    )
  end
end

pub struct TelemetryPage
  page: Array[UInt8]
  seq: UInt64
  session_epoch: UInt64
  torn_reads_remaining: UInt64
  total_publishes: UInt64
  total_retries: UInt64
end

impl TelemetryPage
  pub def create(session_epoch: UInt64 = 1_u64) -> TelemetryPage
    buf = Array[UInt8].new
    buf.resize!(HBUS_TELEMETRY_PAGE_BYTES)
    put_u32_le!(mut buf, 0_u64, HBUS_MAGIC)
    put_u16_le!(mut buf, 4_u64, HBUS_VERSION)
    put_u64_le!(mut buf, 8_u64, 0_u64)
    put_u64_le!(mut buf, 16_u64, session_epoch)
    TelemetryPage.new(
      page: buf,
      seq: 0_u64,
      session_epoch: session_epoch,
      torn_reads_remaining: 0_u64,
      total_publishes: 0_u64,
      total_retries: 0_u64
    )
  end

  pub def page_bytes -> UInt64 = @page.size
  pub def current_seq -> UInt64 = @seq

  # Fault injection hook for deterministic seqlock retry & livelock testing
  pub def inject_torn_reads!(count: UInt64)
    @torn_reads_remaining = count
  end

  pub def publish!(snap: TelemetrySnapshot)
    # 1. Enter write critical section (odd sequence number)
    @seq += 1_u64
    put_u64_le!(mut @page, 8_u64, @seq)

    # 2. Write payload fields into the 4 KiB telemetry page
    put_u32_le!(mut @page, 0_u64, HBUS_MAGIC)
    put_u16_le!(mut @page, 4_u64, HBUS_VERSION)
    put_u64_le!(mut @page, 16_u64, snap.session_epoch)
    put_u64_le!(mut @page, 24_u64, snap.host_monotonic_ns)
    put_u64_le!(mut @page, 32_u64, snap.guest_uptime_ns)
    put_u32_le!(mut @page, 40_u64, snap.cpu_pressure_avg10_ppm)
    put_u32_le!(mut @page, 44_u64, snap.mem_pressure_avg10_ppm)
    put_u32_le!(mut @page, 48_u64, snap.io_pressure_avg10_ppm)
    put_u32_le!(mut @page, 52_u64, snap.active_windows)
    put_u64_le!(mut @page, 56_u64, snap.vcpu_steal_ns)
    put_u64_le!(mut @page, 64_u64, snap.guest_free_mem_kb)
    put_u32_le!(mut @page, 72_u64, snap.quiesce_state)
    put_u32_le!(mut @page, 76_u64, if snap.vsock_fallback_active then 1_u32 else 0_u32 end)

    # 3. Commit write critical section (even sequence number)
    @seq += 1_u64
    put_u64_le!(mut @page, 8_u64, @seq)
    @session_epoch = snap.session_epoch
    @total_publishes += 1_u64
  end

  # Bounded <= 3 retry single-fetch seqlock reader (prevents livelock under adversarial writer).
  pub def read_consistent! -> Result[TelemetrySnapshot, String]
    attempt = 0_u64
    while hbus_seqlock_retry_allowed?(attempt)
      seq1 = get_u64_le(@page, 8_u64)
      # Single-fetch copy of the 80-byte telemetry header/body into local variables
      magic = get_u32_le(@page, 0_u64)
      epoch = get_u64_le(@page, 16_u64)
      host_ns = get_u64_le(@page, 24_u64)
      guest_ns = get_u64_le(@page, 32_u64)
      cpu_ppm = get_u32_le(@page, 40_u64)
      mem_ppm = get_u32_le(@page, 44_u64)
      io_ppm = get_u32_le(@page, 48_u64)
      wins = get_u32_le(@page, 52_u64)
      steal = get_u64_le(@page, 56_u64)
      free_kb = get_u64_le(@page, 64_u64)
      qstate = get_u32_le(@page, 72_u64)
      fb = get_u32_le(@page, 76_u64) != 0_u32

      seq2 = if @torn_reads_remaining > 0_u64
        @torn_reads_remaining -= 1_u64
        seq1 + 2_u64
      else
        get_u64_le(@page, 8_u64)
      end

      if hbus_seqlock_consistent?(seq1, seq2) && magic == HBUS_MAGIC
        return Ok(TelemetrySnapshot.new(
          seq: seq1,
          session_epoch: epoch,
          host_monotonic_ns: host_ns,
          guest_uptime_ns: guest_ns,
          cpu_pressure_avg10_ppm: cpu_ppm,
          mem_pressure_avg10_ppm: mem_ppm,
          io_pressure_avg10_ppm: io_ppm,
          active_windows: wins,
          vcpu_steal_ns: steal,
          guest_free_mem_kb: free_kb,
          quiesce_state: qstate,
          vsock_fallback_active: fb
        ))
      end

      @total_retries += 1_u64
      attempt += 1_u64
    end

    Err("Telemetry seqlock exceeded max retries (3)")
  end
end

# ============================================================================
# Plane 2: SPSC Lock-Free RPC Ring (Fixed 32-Byte Header + Single-Fetch TOCTOU)
# ============================================================================

#[repr(C, align(8))]
pub struct HBusRpcHeader
  magic: UInt32
  version: UInt16
  channel_id: UInt16
  opcode: UInt16
  flags: UInt16
  payload_len: UInt32
  req_id: UInt64
  session_epoch: UInt64
end

impl HBusRpcHeader
  pub def create(
    channel_id: UInt16,
    opcode: UInt16,
    req_id: UInt64,
    session_epoch: UInt64,
    payload_len: UInt32,
    flags: UInt16 = HBUS_FLAG_NONE
  ) -> HBusRpcHeader
    HBusRpcHeader.new(
      magic: HBUS_MAGIC,
      version: HBUS_VERSION,
      channel_id: channel_id,
      opcode: opcode,
      flags: flags,
      payload_len: payload_len,
      req_id: req_id,
      session_epoch: session_epoch
    )
  end

  pub def encode -> Array[UInt8]
    buf = Array[UInt8].new
    buf.resize!(HBUS_HEADER_BYTES)
    put_u32_le!(mut buf, 0_u64, @magic)
    put_u16_le!(mut buf, 4_u64, @version)
    put_u16_le!(mut buf, 6_u64, @channel_id)
    put_u16_le!(mut buf, 8_u64, @opcode)
    put_u16_le!(mut buf, 10_u64, @flags)
    put_u32_le!(mut buf, 12_u64, @payload_len)
    put_u64_le!(mut buf, 16_u64, @req_id)
    put_u64_le!(mut buf, 24_u64, @session_epoch)
    buf
  end

  pub def decode(buf: Array[UInt8], off: UInt64 = 0_u64) -> Result[HBusRpcHeader, String]
    return Err("RPC header truncated (< 32 bytes)") if off + HBUS_HEADER_BYTES > buf.size
    Ok(HBusRpcHeader.new(
      magic: get_u32_le(buf, off + 0_u64),
      version: get_u16_le(buf, off + 4_u64),
      channel_id: get_u16_le(buf, off + 6_u64),
      opcode: get_u16_le(buf, off + 8_u64),
      flags: get_u16_le(buf, off + 10_u64),
      payload_len: get_u32_le(buf, off + 12_u64),
      req_id: get_u64_le(buf, off + 16_u64),
      session_epoch: get_u64_le(buf, off + 24_u64)
    ))
  end
end

pub struct HBusRpcFrame
  header: HBusRpcHeader
  payload: Array[UInt8]
end

impl HBusRpcFrame
  pub def create(
    channel_id: UInt16,
    opcode: UInt16,
    req_id: UInt64,
    session_epoch: UInt64,
    payload: Array[UInt8],
    flags: UInt16 = HBUS_FLAG_NONE
  ) -> HBusRpcFrame
    hdr = HBusRpcHeader.create(
      channel_id, opcode, req_id, session_epoch, payload.size.to_u32, flags
    )
    HBusRpcFrame.new(header: hdr, payload: payload)
  end

  pub def encode_wire -> Array[UInt8]
    out = @header.encode
    i = 0_u64
    while i < @payload.size
      out.push!(@payload[i])
      i += 1_u64
    end
    out
  end
end

pub struct SpscRpcRing
  capacity: UInt64
  slot_bytes: UInt64
  max_payload: UInt32
  session_epoch: UInt64
  head: UInt64
  tail: UInt64
  credits: UInt64
  granted_caps: UInt64
  backing: Array[UInt8]
  rejected_frames: UInt64
end

impl SpscRpcRing
  pub def create(
    capacity: UInt64,
    slot_bytes: UInt64,
    session_epoch: UInt64,
    granted_caps: UInt64,
    initial_credits: UInt64
  ) -> Result[SpscRpcRing, String]
    return Err("ring capacity must be in 2..=4096") if capacity < 2_u64 || capacity > HBUS_MAX_RING_SLOTS
    return Err("slot_bytes must be in 32..=65568") if slot_bytes < HBUS_HEADER_BYTES || slot_bytes > HBUS_MAX_SLOT_BYTES
    return Err("session_epoch must be >= 1") if session_epoch == 0_u64

    backing = Array[UInt8].new
    backing.resize!(capacity * slot_bytes)
    Ok(SpscRpcRing.new(
      capacity: capacity,
      slot_bytes: slot_bytes,
      max_payload: (slot_bytes - HBUS_HEADER_BYTES).to_u32,
      session_epoch: session_epoch,
      head: 0_u64,
      tail: 0_u64,
      credits: initial_credits,
      granted_caps: granted_caps,
      backing: backing,
      rejected_frames: 0_u64
    ))
  end

  pub def len -> UInt64 = hbus_ring_count(@head, @tail, @capacity)
  pub def free_slots -> UInt64 = hbus_ring_free_slots(@head, @tail, @capacity)
  pub def empty? -> Bool = @head == @tail
  pub def full? -> Bool = (@tail - @head) >= @capacity
  pub def available_credits -> UInt64 = @credits

  pub def replenish_credits!(delta: UInt64)
    @credits += delta
  end

  pub def bump_session_epoch!(new_epoch: UInt64) -> Result[Unit, String]
    return Err("new_epoch must strictly increase") if new_epoch <= @session_epoch
    @session_epoch = new_epoch
    Ok(Unit)
  end

  pub def push!(frame: HBusRpcFrame) -> Result[UInt64, String]
    return Err("SPSC ring full") if full?
    return Err("payload exceeds slot capacity") if frame.payload.size.to_u32 > @max_payload

    slot_idx = hbus_ring_index(@tail, @capacity)
    base = hbus_ring_slot_offset(slot_idx, @slot_bytes, @capacity)
    hdr_bytes = frame.header.encode

    i = 0_u64
    while i < HBUS_HEADER_BYTES
      @backing[base + i] = hdr_bytes[i]
      i += 1_u64
    end

    j = 0_u64
    while j < frame.payload.size
      @backing[base + HBUS_HEADER_BYTES + j] = frame.payload[j]
      j += 1_u64
    end

    seq = @tail
    @tail += 1_u64
    Ok(seq)
  end

  # Test/adversarial hook: mutates raw shared ring slot bytes directly (simulates malicious guest DMA)
  pub def raw_mutate_slot_byte!(slot_idx: UInt64, byte_off: UInt64, val: UInt8)
    return if slot_idx >= @capacity || byte_off >= @slot_bytes
    base = hbus_ring_slot_offset(slot_idx, @slot_bytes, @capacity)
    @backing[base + byte_off] = val
  end

  # Single-fetch anti-TOCTOU pop:
  # 1. Copies the entire slot once from shared memory into a private owned buffer.
  # 2. Validates header, epoch, payload bounds, capability mask, and credits strictly on the private copy.
  # 3. Never re-reads shared memory after validation.
  pub def try_pop_validated!(required_cap: UInt64, credit_cost: UInt64 = 1_u64) -> Result[HBusRpcFrame, String]
    return Err("SPSC ring empty") if empty?

    slot_idx = hbus_ring_index(@head, @capacity)
    base = hbus_ring_slot_offset(slot_idx, @slot_bytes, @capacity)

    # Step 1: Single-fetch private copy of the 32-byte header
    priv_hdr_bytes = Array[UInt8].new
    priv_hdr_bytes.resize!(HBUS_HEADER_BYTES)
    i = 0_u64
    while i < HBUS_HEADER_BYTES
      priv_hdr_bytes[i] = @backing[base + i]
      i += 1_u64
    end

    hdr = try HBusRpcHeader.decode(priv_hdr_bytes, 0_u64)

    # Step 2: Verified single-fetch validation on private header fields
    valid = hbus_validate_rpc_frame(
      hdr.magic,
      hdr.version,
      hdr.session_epoch,
      @session_epoch,
      hdr.payload_len,
      @max_payload,
      @granted_caps,
      required_cap,
      @credits,
      credit_cost
    )

    if !valid
      @head += 1_u64
      @rejected_frames += 1_u64
      if !hbus_header_valid?(hdr.magic, hdr.version, hdr.payload_len, @max_payload, hdr.session_epoch, @session_epoch)
        return Err("RPC frame rejected: invalid header, bounds, or stale session_epoch")
      elsif !hbus_capability_allowed?(@granted_caps, required_cap)
        return Err("RPC frame rejected: capability denied")
      else
        return Err("RPC frame rejected: insufficient credits")
      end
    end

    # Step 3: Single-fetch private copy of the validated payload_len bytes
    plen = hdr.payload_len.to_u64
    priv_payload = Array[UInt8].new
    priv_payload.resize!(plen)
    j = 0_u64
    while j < plen
      priv_payload[j] = @backing[base + HBUS_HEADER_BYTES + j]
      j += 1_u64
    end

    @credits = hbus_credit_consume(@credits, credit_cost)
    @head += 1_u64
    Ok(HBusRpcFrame.new(header: hdr, payload: priv_payload))
  end
end

# ============================================================================
# Plane 3: Bulk Zero-Copy Slab Arena (`SlabDescriptor`, `SlabArena`)
# ============================================================================

pub struct SlabDescriptor
  slab_id: UInt32
  generation: UInt32
  offset: UInt64
  length: UInt64
  flags: UInt32
  session_epoch: UInt64
  crc32c: UInt32
end

pub struct SlabArena
  slab_count: UInt64
  slab_size: UInt64
  session_epoch: UInt64
  allocated: Array[Bool]
  generations: Array[UInt32]
  backing: Array[UInt8]
  free_count: UInt64
end

impl SlabArena
  pub def create(slab_count: UInt64, slab_size: UInt64, session_epoch: UInt64 = 1_u64) -> Result[SlabArena, String]
    return Err("slab_count must be in 1..=1024") if slab_count < 1_u64 || slab_count > 1024_u64
    return Err("slab_size must be in 4096..=16777216") if slab_size < 4096_u64 || slab_size > 16777216_u64
    return Err("session_epoch must be >= 1") if session_epoch == 0_u64

    alloc_arr = Array[Bool].new
    gen_arr = Array[UInt32].new
    i = 0_u64
    while i < slab_count
      alloc_arr.push!(false)
      gen_arr.push!(1_u32)
      i += 1_u64
    end

    backing = Array[UInt8].new
    backing.resize!(slab_count * slab_size)

    Ok(SlabArena.new(
      slab_count: slab_count,
      slab_size: slab_size,
      session_epoch: session_epoch,
      allocated: alloc_arr,
      generations: gen_arr,
      backing: backing,
      free_count: slab_count
    ))
  end

  pub def available_slabs -> UInt64 = @free_count

  pub def alloc_slab!(length: UInt64, flags: UInt32 = 0_u32) -> Result[SlabDescriptor, String]
    return Err("requested length exceeds slab_size") if length > @slab_size
    return Err("SlabArena exhausted") if @free_count == 0_u64

    i = 0_u64
    while i < @slab_count
      if !@allocated[i]
        @allocated[i] = true
        @free_count -= 1_u64
        gen = @generations[i]
        return Ok(SlabDescriptor.new(
          slab_id: i.to_u32,
          generation: gen,
          offset: 0_u64,
          length: length,
          flags: flags,
          session_epoch: @session_epoch,
          crc32c: 0_u32
        ))
      end
      i += 1_u64
    end
    Err("SlabArena exhausted")
  end

  pub def write_slab!(mut desc: SlabDescriptor, data: Array[UInt8]) -> Result[Unit, String]
    idx = desc.slab_id.to_u64
    return Err("stale session_epoch on slab") if desc.session_epoch != @session_epoch
    return Err("slab out of bounds or invalid slice") unless hbus_slab_slice_valid?(idx, @slab_count, desc.offset, data.size, @slab_size)
    return Err("slab not allocated or generation mismatch") if !@allocated[idx] || @generations[idx] != desc.generation

    base = hbus_slab_byte_offset(idx, @slab_size, desc.offset)
    i = 0_u64
    while i < data.size
      @backing[base + i] = data[i]
      i += 1_u64
    end
    desc.length = data.size
    desc.crc32c = checksum.crc32c(data.as_bytes)
    Ok(Unit)
  end

  pub def read_slab(desc: SlabDescriptor) -> Result[Array[UInt8], String]
    idx = desc.slab_id.to_u64
    return Err("stale session_epoch on slab") if desc.session_epoch != @session_epoch
    return Err("slab out of bounds or invalid slice") unless hbus_slab_slice_valid?(idx, @slab_count, desc.offset, desc.length, @slab_size)
    return Err("slab not allocated or generation mismatch") if !@allocated[idx] || @generations[idx] != desc.generation

    base = hbus_slab_byte_offset(idx, @slab_size, desc.offset)
    out = Array[UInt8].new
    out.resize!(desc.length)
    i = 0_u64
    while i < desc.length
      out[i] = @backing[base + i]
      i += 1_u64
    end

    if desc.crc32c != 0_u32
      actual_crc = checksum.crc32c(out.as_bytes)
      return Err("slab CRC32C mismatch") if actual_crc != desc.crc32c
    end
    Ok(out)
  end

  pub def free_slab!(desc: SlabDescriptor) -> Result[Unit, String]
    idx = desc.slab_id.to_u64
    return Err("slab_id out of range") if idx >= @slab_count
    return Err("double free or generation mismatch") if !@allocated[idx] || @generations[idx] != desc.generation

    @allocated[idx] = false
    @generations[idx] = @generations[idx] + 1_u32
    @free_count += 1_u64
    Ok(Unit)
  end
end

# ============================================================================
# Automatic Binary `vhost-vsock` Fallback Transport (BUS-01)
# ============================================================================

pub enum TransportMode = PcieDirect | VsockFallback

pub struct HBusTransport
  mode: TransportMode
  guest_cid: UInt32
  vsock_port: UInt32
  session_epoch: UInt64
  fallback_reason: String
  vsock_tx_queue: Array[Array[UInt8]]
  vsock_rx_queue: Array[Array[UInt8]]
end

impl HBusTransport
  pub def negotiate(pcie_ready: Bool, guest_cid: UInt32, session_epoch: UInt64, vsock_port: UInt32 = HBUS_DEFAULT_VSOCK_PORT) -> Result[HBusTransport, String]
    return Err("session_epoch must be >= 1") if session_epoch == 0_u64
    if pcie_ready
      return Ok(HBusTransport.new(
        mode: TransportMode::PcieDirect,
        guest_cid: guest_cid,
        vsock_port: vsock_port,
        session_epoch: session_epoch,
        fallback_reason: "".to_string,
        vsock_tx_queue: Array[Array[UInt8]].new,
        vsock_rx_queue: Array[Array[UInt8]].new
      ))
    end

    return Err("PCIe unavailable and invalid vhost-vsock guest CID") unless hbus_vsock_cid_valid?(guest_cid)
    Ok(HBusTransport.new(
      mode: TransportMode::VsockFallback,
      guest_cid: guest_cid,
      vsock_port: vsock_port,
      session_epoch: session_epoch,
      fallback_reason: "pcie_bar_unavailable".to_string,
      vsock_tx_queue: Array[Array[UInt8]].new,
      vsock_rx_queue: Array[Array[UInt8]].new
    ))
  end

  pub def pcie_direct? -> Bool
    match @mode
      when TransportMode::PcieDirect then true
      when TransportMode::VsockFallback then false
    end
  end

  pub def vsock_fallback? -> Bool = !pcie_direct?

  pub def force_vsock_fallback!(reason: StrView) -> Result[Unit, String]
    return Err("invalid vhost-vsock guest CID for fallback") unless hbus_vsock_cid_valid?(@guest_cid)
    @mode = TransportMode::VsockFallback
    @fallback_reason = reason.to_string
    Ok(Unit)
  end

  pub def send_vsock_binary!(frame: HBusRpcFrame) -> Result[UInt64, String]
    return Err("transport not in vhost-vsock fallback mode") unless vsock_fallback?
    wire = frame.encode_wire
    n = wire.size
    @vsock_tx_queue.push!(wire)
    Ok(n)
  end

  pub def inject_vsock_rx!(wire: Array[UInt8])
    @vsock_rx_queue.push!(wire)
  end

  pub def recv_vsock_binary!(granted_caps: UInt64, required_cap: UInt64, credits: UInt64) -> Result[HBusRpcFrame, String]
    return Err("no binary vsock frames pending") if @vsock_rx_queue.size == 0_u64
    raw = @vsock_rx_queue[0]
    # Shift queue left
    next_q = Array[Array[UInt8]].new
    i = 1_u64
    while i < @vsock_rx_queue.size
      next_q.push!(@vsock_rx_queue[i])
      i += 1_u64
    end
    @vsock_rx_queue = next_q

    hdr = try HBusRpcHeader.decode(raw, 0_u64)
    if !hbus_validate_rpc_frame(
      hdr.magic, hdr.version, hdr.session_epoch, @session_epoch,
      hdr.payload_len, HBUS_MAX_PAYLOAD_BYTES, granted_caps, required_cap, credits, 1_u64
    )
      return Err("vsock binary frame rejected by verified validator")
    end

    plen = hdr.payload_len.to_u64
    return Err("vsock binary frame payload truncated") if HBUS_HEADER_BYTES + plen > raw.size

    payload = Array[UInt8].new
    payload.resize!(plen)
    j = 0_u64
    while j < plen
      payload[j] = raw[HBUS_HEADER_BYTES + j]
      j += 1_u64
    end
    Ok(HBusRpcFrame.new(header: hdr, payload: payload))
  end
end

# ============================================================================
# BUS-03: On-Demand Capability Mounts & Zero-Copy Clipboard / DnD Slab Channel
# ============================================================================

pub enum MountPolicy = ReadOnly | ReadWrite

pub struct CapabilityMountToken
  token_id: UInt64
  guest_path: String
  host_scope: String
  policy: MountPolicy
  issued_at_ns: UInt64
  expires_at_ns: UInt64
  revoked: Bool
  session_epoch: UInt64
  scope_mac: FixedArray[UInt8, 32]
end

pub struct CapabilityMountManager
  session_epoch: UInt64
  next_token_id: UInt64
  hmac_key: FixedArray[UInt8, 32]
  tokens: Array[CapabilityMountToken]
end

def path_traversal_unsafe?(p: StrView) -> Bool
  return true if p.size == 0
  seg_start = 0
  i = 0
  while i <= p.size
    is_sep = if i == p.size then true else (p[i] == 47_u8 || p[i] == 92_u8) end
    if i < p.size && p[i] == 0_u8
      return true
    end
    if is_sep
      seg_len = i - seg_start
      if seg_len == 2 && p[seg_start] == 46_u8 && p[seg_start + 1] == 46_u8
        return true
      end
      seg_start = i + 1
    end
    i += 1
  end
  false
end

impl CapabilityMountManager
  pub def create(session_epoch: UInt64, hmac_key: FixedArray[UInt8, 32]) -> CapabilityMountManager
    CapabilityMountManager.new(
      session_epoch: session_epoch,
      next_token_id: 1_u64,
      hmac_key: hmac_key,
      tokens: Array[CapabilityMountToken].new
    )
  end

  def compute_scope_mac(token_id: UInt64, guest_path: StrView, host_scope: StrView, allow_write: Bool, expires_at_ns: UInt64) -> FixedArray[UInt8, 32]
    mode_tag = if allow_write then "rw" else "ro" end
    msg = "#{@session_epoch}:#{token_id}:#{guest_path}:#{host_scope}:#{mode_tag}:#{expires_at_ns}"
    key_arr = Array[UInt8].new
    i = 0_u64
    while i < 32_u64
      key_arr.push!(@hmac_key[i])
      i += 1_u64
    end
    crypto.hmac_sha256(key_arr.as_bytes, msg.as_bytes)
  end

  pub def issue_token!(
    guest_path: StrView,
    host_scope: StrView,
    policy: MountPolicy,
    now_ns: UInt64,
    ttl_ns: UInt64,
    granted_caps: UInt64
  ) -> Result[CapabilityMountToken, String]
    return Err("unsafe mount path") if path_traversal_unsafe?(guest_path) || path_traversal_unsafe?(host_scope)
    return Err("ttl_ns must be > 0") if ttl_ns == 0_u64

    is_rw = match policy
      when MountPolicy::ReadWrite then true
      when MountPolicy::ReadOnly then false
    end
    req_cap = if is_rw then HBUS_CAP_MOUNT_RW else HBUS_CAP_MOUNT_RO end
    return Err("capability denied for mount policy") unless hbus_capability_allowed?(granted_caps, req_cap)

    tid = @next_token_id
    @next_token_id += 1_u64
    exp = now_ns + ttl_ns
    mac = compute_scope_mac(tid, guest_path, host_scope, is_rw, exp)

    tok = CapabilityMountToken.new(
      token_id: tid,
      guest_path: guest_path.to_string,
      host_scope: host_scope.to_string,
      policy: policy,
      issued_at_ns: now_ns,
      expires_at_ns: exp,
      revoked: false,
      session_epoch: @session_epoch,
      scope_mac: mac
    )
    @tokens.push!(CapabilityMountToken.new(
      token_id: tok.token_id,
      guest_path: tok.guest_path.clone,
      host_scope: tok.host_scope.clone,
      policy: tok.policy,
      issued_at_ns: tok.issued_at_ns,
      expires_at_ns: tok.expires_at_ns,
      revoked: false,
      session_epoch: tok.session_epoch,
      scope_mac: tok.scope_mac
    ))
    Ok(tok)
  end

  pub def revoke_token!(token_id: UInt64) -> Bool
    i = 0_u64
    while i < @tokens.size
      if @tokens[i].token_id == token_id
        @tokens[i].revoked = true
        return true
      end
      i += 1_u64
    end
    false
  end

  pub def authorize_access(token_id: UInt64, scope_mac: FixedArray[UInt8, 32], write_requested: Bool, now_ns: UInt64) -> Result[String, String]
    i = 0_u64
    while i < @tokens.size
      if @tokens[i].token_id == token_id
        t = @tokens[i]
        return Err("mount token session_epoch mismatch") if t.session_epoch != @session_epoch
        return Err("mount token MAC mismatch") unless crypto.ct_eq_fixed32?(t.scope_mac, scope_mac)
        allow_write = match t.policy
          when MountPolicy::ReadWrite then true
          when MountPolicy::ReadOnly then false
        end
        if !hbus_mount_token_valid?(now_ns, t.expires_at_ns, t.revoked, write_requested, allow_write)
          if t.revoked
            return Err("mount token revoked")
          elsif now_ns >= t.expires_at_ns
            return Err("mount token expired")
          else
            return Err("write denied on ReadOnly mount token")
          end
        end
        return Ok(t.host_scope.clone)
      end
      i += 1_u64
    end
    Err("unknown mount token")
  end
end

pub enum TransferDirection = HostToGuest | GuestToHost

pub struct ClipboardOffer
  transfer_id: UInt64
  direction: TransferDirection
  mime_type: String
  slab_desc: SlabDescriptor
  byte_len: UInt64
  is_dnd: Bool
  filename: String
end

pub struct ClipboardSlabChannel
  next_transfer_id: UInt64
  offers: Array[ClipboardOffer]
end

impl ClipboardSlabChannel
  pub def create -> ClipboardSlabChannel
    ClipboardSlabChannel.new(next_transfer_id: 1_u64, offers: Array[ClipboardOffer].new)
  end

  pub def publish_transfer!(
    mut arena: SlabArena,
    direction: TransferDirection,
    mime_type: StrView,
    data: Array[UInt8],
    is_dnd: Bool,
    filename: StrView,
    granted_caps: UInt64
  ) -> Result[ClipboardOffer, String]
    req_cap = if is_dnd then HBUS_CAP_DND else HBUS_CAP_CLIPBOARD end
    return Err("capability denied for clipboard/DnD transfer") unless hbus_capability_allowed?(granted_caps, req_cap)
    return Err("unsafe DnD filename") if is_dnd && path_traversal_unsafe?(filename)

    mut desc = try arena.alloc_slab!(data.size, if is_dnd then 2_u32 else 1_u32 end)
    _ = try arena.write_slab!(mut desc, data)

    tid = @next_transfer_id
    @next_transfer_id += 1_u64
    offer = ClipboardOffer.new(
      transfer_id: tid,
      direction: direction,
      mime_type: mime_type.to_string,
      slab_desc: desc,
      byte_len: data.size,
      is_dnd: is_dnd,
      filename: filename.to_string
    )
    @offers.push!(ClipboardOffer.new(
      transfer_id: offer.transfer_id,
      direction: offer.direction,
      mime_type: offer.mime_type.clone,
      slab_desc: offer.slab_desc,
      byte_len: offer.byte_len,
      is_dnd: offer.is_dnd,
      filename: offer.filename.clone
    ))
    Ok(offer)
  end

  pub def consume_transfer!(mut arena: SlabArena, transfer_id: UInt64) -> Result[Array[UInt8], String]
    i = 0_u64
    while i < @offers.size
      if @offers[i].transfer_id == transfer_id
        desc = @offers[i].slab_desc
        bytes = try arena.read_slab(desc)
        _ = try arena.free_slab!(desc)
        return Ok(bytes)
      end
      i += 1_u64
    end
    Err("unknown clipboard/DnD transfer_id")
  end
end

# ============================================================================
# BUS-04: `vdi.computer_use` & Native DX Channel
# ============================================================================

pub struct ExecRequest
  exec_id: UInt64
  command: String
  args: Array[String]
  cwd: String
  timeout_ms: UInt32
end

pub struct ExecChunk
  exec_id: UInt64
  stream_id: UInt8    # 1 = stdout, 2 = stderr
  seq: UInt32
  data: Array[UInt8]
  eof: Bool
end

pub struct ExecExit
  exec_id: UInt64
  exit_code: Int32
  elapsed_us: UInt64
end

pub struct ExecStreamChannel
  next_exec_id: UInt64
  chunks: Array[ExecChunk]
  exits: Array[ExecExit]
end

impl ExecStreamChannel
  pub def create -> ExecStreamChannel
    ExecStreamChannel.new(
      next_exec_id: 1_u64,
      chunks: Array[ExecChunk].new,
      exits: Array[ExecExit].new
    )
  end

  pub def submit_exec!(command: StrView, args: Array[String], cwd: StrView, timeout_ms: UInt32, granted_caps: UInt64) -> Result[ExecRequest, String]
    return Err("capability denied for sys.exec") unless hbus_capability_allowed?(granted_caps, HBUS_CAP_SYS_EXEC)
    return Err("empty command") if command.size == 0
    eid = @next_exec_id
    @next_exec_id += 1_u64
    Ok(ExecRequest.new(
      exec_id: eid,
      command: command.to_string,
      args: args,
      cwd: cwd.to_string,
      timeout_ms: timeout_ms
    ))
  end

  pub def push_chunk!(chunk: ExecChunk)
    @chunks.push!(chunk)
  end

  pub def finish_exec!(exit_rec: ExecExit)
    @exits.push!(exit_rec)
  end

  pub def chunk_count -> UInt64 = @chunks.size
  pub def exit_count -> UInt64 = @exits.size
end

pub struct Hfb0FrameHandle
  frame_seq: UInt64
  width: UInt32
  height: UInt32
  stride: UInt32
  format_fourcc: UInt32
  slab_desc: SlabDescriptor
  damage_x: UInt32
  damage_y: UInt32
  damage_w: UInt32
  damage_h: UInt32
end

pub struct UiTreeNode
  node_id: UInt64
  parent_id: UInt64
  role: String
  name: String
  x: Int32
  y: Int32
  width: UInt32
  height: UInt32
  focused: Bool
  enabled: Bool
end

pub struct UiTreeSnapshot
  frame_seq: UInt64
  captured_at_ns: UInt64
  nodes: Array[UiTreeNode]
end

pub enum InputKind = KeyDown | KeyUp | PointerMoveAbs | PointerButton | PointerScroll

pub struct DeterministicInputFrame
  seq: UInt64
  target_frame_seq: UInt64
  timestamp_ns: UInt64
  kind: InputKind
  code: UInt32
  x: Int32
  y: Int32
  value: Int32
end

pub struct ComputerUseChannel
  last_input_seq: UInt64
  latest_frame_seq: UInt64
  input_log: Array[DeterministicInputFrame]
  ui_node_count: UInt64
end

impl ComputerUseChannel
  pub def create -> ComputerUseChannel
    ComputerUseChannel.new(
      last_input_seq: 0_u64,
      latest_frame_seq: 0_u64,
      input_log: Array[DeterministicInputFrame].new,
      ui_node_count: 0_u64
    )
  end

  pub def register_frame!(handle: Hfb0FrameHandle, ui_tree: UiTreeSnapshot, granted_caps: UInt64) -> Result[Unit, String]
    return Err("capability denied for vdi.computer_use") unless hbus_capability_allowed?(granted_caps, HBUS_CAP_COMPUTER_USE)
    return Err("frame_seq must strictly advance") if handle.frame_seq <= @latest_frame_seq
    return Err("UI tree frame_seq mismatch") if ui_tree.frame_seq != handle.frame_seq
    @latest_frame_seq = handle.frame_seq
    @ui_node_count = ui_tree.nodes.size
    Ok(Unit)
  end

  pub def submit_input!(frame: DeterministicInputFrame, granted_caps: UInt64) -> Result[Unit, String]
    return Err("capability denied for vdi.computer_use") unless hbus_capability_allowed?(granted_caps, HBUS_CAP_COMPUTER_USE)
    return Err("non-monotonic input seq") if frame.seq <= @last_input_seq
    @last_input_seq = frame.seq
    @input_log.push!(frame)
    Ok(Unit)
  end

  pub def input_count -> UInt64 = @input_log.size
end

# Opt-in capability-gated `net.port_hint` (loopback-only + port/UID allowlist)
pub struct PortHintPolicy
  enabled: Bool
  min_port: UInt16
  max_port: UInt16
  allowed_uid: UInt32
end

pub struct PortHintEntry
  port: UInt16
  uid: UInt32
  bind_addr: String
  label: String
end

pub struct PortHintRegistry
  policy: PortHintPolicy
  entries: Array[PortHintEntry]
end

def loopback_addr?(addr: StrView) -> Bool
  addr == "127.0.0.1" || addr == "::1"
end

impl PortHintRegistry
  pub def create_disabled -> PortHintRegistry
    PortHintRegistry.new(
      policy: PortHintPolicy.new(enabled: false, min_port: 3000_u16, max_port: 9999_u16, allowed_uid: 1000_u32),
      entries: Array[PortHintEntry].new
    )
  end

  pub def create_opt_in(min_port: UInt16, max_port: UInt16, allowed_uid: UInt32) -> PortHintRegistry
    PortHintRegistry.new(
      policy: PortHintPolicy.new(enabled: true, min_port: min_port, max_port: max_port, allowed_uid: allowed_uid),
      entries: Array[PortHintEntry].new
    )
  end

  pub def register_hint!(bind_addr: StrView, port: UInt16, uid: UInt32, label: StrView, granted_caps: UInt64) -> Result[Unit, String]
    return Err("net.port_hint is disabled (opt-in required)") unless @policy.enabled
    cap_ok = hbus_capability_allowed?(granted_caps, HBUS_CAP_NET_PORT_HINT)
    is_lo = loopback_addr?(bind_addr)

    if !hbus_port_hint_allowed?(is_lo, port, @policy.min_port, @policy.max_port, uid, @policy.allowed_uid, cap_ok)
      if !cap_ok
        return Err("net.port_hint capability denied")
      elsif !is_lo
        return Err("net.port_hint rejected non-loopback address")
      elsif port < @policy.min_port || port > @policy.max_port
        return Err("net.port_hint port outside allowlist")
      else
        return Err("net.port_hint UID not allowlisted")
      end
    end

    @entries.push!(PortHintEntry.new(
      port: port,
      uid: uid,
      bind_addr: bind_addr.to_string,
      label: label.to_string
    ))
    Ok(Unit)
  end

  pub def hint_count -> UInt64 = @entries.size
end

# ============================================================================
# BUS-05: Collaborative Introspection (PSI, Sub-Second Quiesce, Window Geometry)
# ============================================================================

pub struct PsiMetric
  some_avg10_ppm: UInt32
  some_avg60_ppm: UInt32
  some_avg300_ppm: UInt32
  full_avg10_ppm: UInt32
  full_total_us: UInt64
end

pub struct PsiSnapshot
  cpu: PsiMetric
  memory: PsiMetric
  io: PsiMetric
  captured_at_ns: UInt64
end

pub enum QuiesceState = Running | Freezing | Frozen | Thawing | Failed

pub struct QuiesceHandshake
  state: QuiesceState
  active_req_id: UInt64
  started_at_ns: UInt64
  frozen_at_ns: UInt64
  timeout_ms: UInt64
  freeze_duration_us: UInt64
end

impl QuiesceHandshake
  pub def create -> QuiesceHandshake
    QuiesceHandshake.new(
      state: QuiesceState::Running,
      active_req_id: 0_u64,
      started_at_ns: 0_u64,
      frozen_at_ns: 0_u64,
      timeout_ms: 0_u64,
      freeze_duration_us: 0_u64
    )
  end

  pub def state_code -> UInt32
    match @state
      when QuiesceState::Running then 0_u32
      when QuiesceState::Freezing then 1_u32
      when QuiesceState::Frozen then 2_u32
      when QuiesceState::Thawing then 3_u32
      when QuiesceState::Failed then 4_u32
    end
  end

  pub def request_freeze!(req_id: UInt64, timeout_ms: UInt64, now_ns: UInt64, granted_caps: UInt64) -> Result[Unit, String]
    return Err("capability denied for quiesce") unless hbus_capability_allowed?(granted_caps, HBUS_CAP_QUIESCE)
    return Err("quiesce timeout must be sub-second (10..=1000 ms)") unless hbus_quiesce_timeout_valid?(timeout_ms)
    match @state
      when QuiesceState::Running
        @state = QuiesceState::Freezing
        @active_req_id = req_id
        @started_at_ns = now_ns
        @timeout_ms = timeout_ms
        Ok(Unit)
      when _
        Err("quiesce freeze rejected: guest not in Running state")
    end
  end

  pub def ack_frozen!(req_id: UInt64, now_ns: UInt64) -> Result[UInt64, String]
    return Err("quiesce req_id mismatch") if req_id != @active_req_id
    match @state
      when QuiesceState::Freezing
        elapsed_ns = if now_ns >= @started_at_ns then now_ns - @started_at_ns else 0_u64 end
        budget_ns = @timeout_ms * 1_000_000_u64
        if elapsed_ns > budget_ns
          @state = QuiesceState::Failed
          return Err("quiesce freeze exceeded sub-second timeout budget")
        end
        @state = QuiesceState::Frozen
        @frozen_at_ns = now_ns
        @freeze_duration_us = elapsed_ns / 1000_u64
        Ok(@freeze_duration_us)
      when _
        Err("unexpected ack_frozen outside Freezing state")
    end
  end

  pub def request_thaw!(req_id: UInt64) -> Result[Unit, String]
    return Err("quiesce req_id mismatch") if req_id != @active_req_id
    match @state
      when QuiesceState::Frozen
        @state = QuiesceState::Thawing
        Ok(Unit)
      when _
        Err("cannot thaw: guest not Frozen")
    end
  end

  pub def ack_thawed!(req_id: UInt64) -> Result[Unit, String]
    return Err("quiesce req_id mismatch") if req_id != @active_req_id
    match @state
      when QuiesceState::Thawing
        @state = QuiesceState::Running
        Ok(Unit)
      when _
        Err("unexpected ack_thawed outside Thawing state")
    end
  end

  pub def check_timeout!(now_ns: UInt64) -> Bool
    match @state
      when QuiesceState::Freezing
        elapsed_ns = if now_ns >= @started_at_ns then now_ns - @started_at_ns else 0_u64 end
        if elapsed_ns > @timeout_ms * 1_000_000_u64
          @state = QuiesceState::Failed
          return true
        end
        false
      when _ then false
    end
  end
end

pub struct WindowGeometry
  window_id: UInt64
  pid: UInt32
  title: String
  app_id: String
  x: Int32
  y: Int32
  width: UInt32
  height: UInt32
  z_order: Int32
  focused: Bool
  visible: Bool
end

pub struct WindowGeometryTable
  windows: Array[WindowGeometry]
end

impl WindowGeometryTable
  pub def create -> WindowGeometryTable
    WindowGeometryTable.new(windows: Array[WindowGeometry].new)
  end

  pub def upsert!(win: WindowGeometry)
    i = 0_u64
    while i < @windows.size
      if @windows[i].window_id == win.window_id
        @windows[i] = win
        return
      end
      i += 1_u64
    end
    @windows.push!(win)
  end

  pub def remove!(window_id: UInt64) -> Bool
    next_w = Array[WindowGeometry].new
    removed = false
    i = 0_u64
    while i < @windows.size
      if @windows[i].window_id == window_id
        removed = true
      else
        next_w.push!(@windows[i])
      end
      i += 1_u64
    end
    @windows = next_w
    removed
  end

  pub def count -> UInt64 = @windows.size

  pub def focused_window_id -> Option[UInt64]
    i = 0_u64
    while i < @windows.size
      if @windows[i].focused && @windows[i].visible
        return Some(@windows[i].window_id)
      end
      i += 1_u64
    end
    None
  end
end

pub def publish_introspection_to_telemetry!(
  mut page: TelemetryPage,
  psi: PsiSnapshot,
  quiesce: QuiesceHandshake,
  windows: WindowGeometryTable,
  vsock_fallback: Bool,
  session_epoch: UInt64,
  host_monotonic_ns: UInt64,
  guest_uptime_ns: UInt64,
  vcpu_steal_ns: UInt64,
  guest_free_mem_kb: UInt64
)
  snap = TelemetrySnapshot.new(
    seq: page.current_seq,
    session_epoch: session_epoch,
    host_monotonic_ns: host_monotonic_ns,
    guest_uptime_ns: guest_uptime_ns,
    cpu_pressure_avg10_ppm: psi.cpu.some_avg10_ppm,
    mem_pressure_avg10_ppm: psi.memory.some_avg10_ppm,
    io_pressure_avg10_ppm: psi.io.some_avg10_ppm,
    active_windows: windows.count.to_u32,
    vcpu_steal_ns: vcpu_steal_ns,
    guest_free_mem_kb: guest_free_mem_kb,
    quiesce_state: quiesce.state_code,
    vsock_fallback_active: vsock_fallback
  )
  page.publish!(snap)
end

# ============================================================================
# LiveHBusRegion — Real Linux `memfd_create` + `mmap(MAP_SHARED)` 3-Plane Fabric
# ============================================================================
# Shared control offsets inside Plane 1 (4 KiB page, separate 64-byte cachelines
# from TelemetrySnapshot bytes 0..80):
#   256: tx_head (u64), 264: tx_tail (u64), 272: rx_head (u64), 280: rx_tail (u64)

pub const HBUS_LIVE_TX_HEAD_OFF: UInt64 = 256_u64
pub const HBUS_LIVE_TX_TAIL_OFF: UInt64 = 264_u64
pub const HBUS_LIVE_RX_HEAD_OFF: UInt64 = 272_u64
pub const HBUS_LIVE_RX_TAIL_OFF: UInt64 = 280_u64

pub struct LiveHBusRegion
  fd: Int32
  owns_fd: Bool
  base: RawPtr
  layout: HBusMemfdLayout
  granted_caps: UInt64
  credits: UInt64
  rejected_frames: UInt64
end

impl Drop for LiveHBusRegion
  def drop!
    close!
  end
end

impl LiveHBusRegion
  # Allocates a real kernel `memfd_create("hyperion-hbus", MFD_CLOEXEC)` + `ftruncate`
  # and maps it `MAP_SHARED | PROT_READ | PROT_WRITE`.
  pub def create(
    layout: HBusMemfdLayout,
    granted_caps: UInt64,
    initial_credits: UInt64
  ) -> Result[LiveHBusRegion, String]
    fd = kvm_abi.memfd_create("hyperion-hbus", layout.total_bytes)
    return Err("memfd_create('hyperion-hbus', #{layout.total_bytes}) failed (rc=#{fd})") if fd < 0_i32

    base = kvm_abi.mmap_file_shared(fd, layout.total_bytes)
    if Ffi.null?(base)
      _ = kvm_abi.close_fd(fd)
      return Err("mmap(MAP_SHARED, #{layout.total_bytes}) failed on hyperion-hbus memfd")
    end

    # Initialize Plane 1 telemetry header & ring cursors with Release fence
    kvm_abi.mem_write_u32(base, 0_u64, HBUS_MAGIC)
    kvm_abi.mem_write_u16(base, 4_u64, HBUS_VERSION)
    kvm_abi.mem_write_u64(base, 8_u64, 0_u64)
    kvm_abi.mem_write_u64(base, 16_u64, layout.session_epoch)
    kvm_abi.mem_write_u64(base, HBUS_LIVE_TX_HEAD_OFF, 0_u64)
    kvm_abi.mem_write_u64(base, HBUS_LIVE_TX_TAIL_OFF, 0_u64)
    kvm_abi.mem_write_u64(base, HBUS_LIVE_RX_HEAD_OFF, 0_u64)
    kvm_abi.mem_write_u64(base, HBUS_LIVE_RX_TAIL_OFF, 0_u64)
    atomic.fence_release

    Ok(LiveHBusRegion.new(
      fd: fd,
      owns_fd: true,
      base: base,
      layout: layout,
      granted_caps: granted_caps,
      credits: initial_credits,
      rejected_frames: 0_u64
    ))
  end

  # Maps an existing kernel `memfd` a second time (independent virtual address, same physical pages)
  # for zero-copy cross-mapping / cross-process host<->guest communication.
  pub def attach_fd(
    fd: Int32,
    layout: HBusMemfdLayout,
    granted_caps: UInt64,
    initial_credits: UInt64
  ) -> Result[LiveHBusRegion, String]
    return Err("invalid memfd for LiveHBusRegion.attach_fd") if fd < 0_i32
    base = kvm_abi.mmap_file_shared(fd, layout.total_bytes)
    return Err("mmap(MAP_SHARED) failed on attached memfd=#{fd}") if Ffi.null?(base)
    atomic.fence_acquire

    Ok(LiveHBusRegion.new(
      fd: fd,
      owns_fd: false,
      base: base,
      layout: layout,
      granted_caps: granted_caps,
      credits: initial_credits,
      rejected_frames: 0_u64
    ))
  end

  pub def raw_fd -> Int32 = @fd
  pub def base_addr -> UInt64 = kvm_abi.ptr_to_u64(@base)
  pub def mapped? -> Bool = !Ffi.null?(@base)
  pub def available_credits -> UInt64 = @credits

  # Plane 1: Release-fenced seqlock write to the shared 4 KiB Telemetry Page
  pub def publish_telemetry!(snap: TelemetrySnapshot) -> Result[UInt64, String]
    return Err("LiveHBusRegion is unmapped") if Ffi.null?(@base)
    cur_seq = kvm_abi.mem_read_u64(@base, 8_u64)
    odd_seq = cur_seq + 1_u64
    kvm_abi.mem_write_u64(@base, 8_u64, odd_seq)
    atomic.fence_release

    kvm_abi.mem_write_u32(@base, 0_u64, HBUS_MAGIC)
    kvm_abi.mem_write_u16(@base, 4_u64, HBUS_VERSION)
    kvm_abi.mem_write_u64(@base, 16_u64, snap.session_epoch)
    kvm_abi.mem_write_u64(@base, 24_u64, snap.host_monotonic_ns)
    kvm_abi.mem_write_u64(@base, 32_u64, snap.guest_uptime_ns)
    kvm_abi.mem_write_u32(@base, 40_u64, snap.cpu_pressure_avg10_ppm)
    kvm_abi.mem_write_u32(@base, 44_u64, snap.mem_pressure_avg10_ppm)
    kvm_abi.mem_write_u32(@base, 48_u64, snap.io_pressure_avg10_ppm)
    kvm_abi.mem_write_u32(@base, 52_u64, snap.active_windows)
    kvm_abi.mem_write_u64(@base, 56_u64, snap.vcpu_steal_ns)
    kvm_abi.mem_write_u64(@base, 64_u64, snap.guest_free_mem_kb)
    kvm_abi.mem_write_u32(@base, 72_u64, snap.quiesce_state)
    kvm_abi.mem_write_u32(@base, 76_u64, if snap.vsock_fallback_active then 1_u32 else 0_u32 end)

    atomic.fence_release
    even_seq = odd_seq + 1_u64
    kvm_abi.mem_write_u64(@base, 8_u64, even_seq)
    Ok(even_seq)
  end

  # Plane 1: Acquire-fenced bounded <=3 retry single-fetch seqlock read
  pub def read_telemetry_consistent -> Result[TelemetrySnapshot, String]
    return Err("LiveHBusRegion is unmapped") if Ffi.null?(@base)
    attempt = 0_u64
    while hbus_seqlock_retry_allowed?(attempt)
      seq1 = kvm_abi.mem_read_u64(@base, 8_u64)
      atomic.fence_acquire

      magic = kvm_abi.mem_read_u32(@base, 0_u64)
      epoch = kvm_abi.mem_read_u64(@base, 16_u64)
      host_ns = kvm_abi.mem_read_u64(@base, 24_u64)
      guest_ns = kvm_abi.mem_read_u64(@base, 32_u64)
      cpu_ppm = kvm_abi.mem_read_u32(@base, 40_u64)
      mem_ppm = kvm_abi.mem_read_u32(@base, 44_u64)
      io_ppm = kvm_abi.mem_read_u32(@base, 48_u64)
      wins = kvm_abi.mem_read_u32(@base, 52_u64)
      steal = kvm_abi.mem_read_u64(@base, 56_u64)
      free_kb = kvm_abi.mem_read_u64(@base, 64_u64)
      qstate = kvm_abi.mem_read_u32(@base, 72_u64)
      fb = kvm_abi.mem_read_u32(@base, 76_u64) != 0_u32

      atomic.fence_acquire
      seq2 = kvm_abi.mem_read_u64(@base, 8_u64)

      if hbus_seqlock_consistent?(seq1, seq2) && magic == HBUS_MAGIC
        return Ok(TelemetrySnapshot.new(
          seq: seq1,
          session_epoch: epoch,
          host_monotonic_ns: host_ns,
          guest_uptime_ns: guest_ns,
          cpu_pressure_avg10_ppm: cpu_ppm,
          mem_pressure_avg10_ppm: mem_ppm,
          io_pressure_avg10_ppm: io_ppm,
          active_windows: wins,
          vcpu_steal_ns: steal,
          guest_free_mem_kb: free_kb,
          quiesce_state: qstate,
          vsock_fallback_active: fb
        ))
      end
      attempt += 1_u64
    end
    Err("LiveHBusRegion telemetry seqlock exceeded max retries (3)")
  end

  # Plane 2: Shared-memory SPSC RPC push (Release-fenced tail publish)
  pub def push_tx_rpc!(frame: HBusRpcFrame) -> Result[UInt64, String]
    return Err("LiveHBusRegion is unmapped") if Ffi.null?(@base)
    max_pay = (@layout.slot_bytes - HBUS_HEADER_BYTES).to_u32
    return Err("payload exceeds slot capacity") if frame.payload.size.to_u32 > max_pay

    head = kvm_abi.mem_read_u64(@base, HBUS_LIVE_TX_HEAD_OFF)
    atomic.fence_acquire
    tail = kvm_abi.mem_read_u64(@base, HBUS_LIVE_TX_TAIL_OFF)
    return Err("LiveHBusRegion TX ring full") if (tail - head) >= @layout.ring_slots

    slot_idx = hbus_ring_index(tail, @layout.ring_slots)
    slot_off = @layout.tx_ring_offset + hbus_ring_slot_offset(slot_idx, @layout.slot_bytes, @layout.ring_slots)
    hdr_bytes = frame.header.encode

    i = 0_u64
    while i < HBUS_HEADER_BYTES
      kvm_abi.mem_write_u8(@base, slot_off + i, hdr_bytes[i])
      i += 1_u64
    end
    j = 0_u64
    while j < frame.payload.size
      kvm_abi.mem_write_u8(@base, slot_off + HBUS_HEADER_BYTES + j, frame.payload[j])
      j += 1_u64
    end

    atomic.fence_release
    kvm_abi.mem_write_u64(@base, HBUS_LIVE_TX_TAIL_OFF, tail + 1_u64)
    Ok(tail)
  end

  # Plane 2: Shared-memory SPSC RPC pop with single-fetch anti-TOCTOU copy & verified validation
  pub def pop_tx_rpc_validated!(required_cap: UInt64, credit_cost: UInt64 = 1_u64) -> Result[HBusRpcFrame, String]
    return Err("LiveHBusRegion is unmapped") if Ffi.null?(@base)
    head = kvm_abi.mem_read_u64(@base, HBUS_LIVE_TX_HEAD_OFF)
    tail = kvm_abi.mem_read_u64(@base, HBUS_LIVE_TX_TAIL_OFF)
    atomic.fence_acquire
    return Err("LiveHBusRegion TX ring empty") if head >= tail

    slot_idx = hbus_ring_index(head, @layout.ring_slots)
    slot_off = @layout.tx_ring_offset + hbus_ring_slot_offset(slot_idx, @layout.slot_bytes, @layout.ring_slots)

    # Single-fetch private copy of 32-byte header before any validation
    priv_hdr = Array[UInt8].new
    priv_hdr.resize!(HBUS_HEADER_BYTES)
    i = 0_u64
    while i < HBUS_HEADER_BYTES
      priv_hdr[i] = kvm_abi.mem_read_u8(@base, slot_off + i)
      i += 1_u64
    end

    hdr = try HBusRpcHeader.decode(priv_hdr, 0_u64)
    max_pay = (@layout.slot_bytes - HBUS_HEADER_BYTES).to_u32
    valid = hbus_validate_rpc_frame(
      hdr.magic, hdr.version, hdr.session_epoch, @layout.session_epoch,
      hdr.payload_len, max_pay, @granted_caps, required_cap, @credits, credit_cost
    )
    if !valid
      atomic.fence_release
      kvm_abi.mem_write_u64(@base, HBUS_LIVE_TX_HEAD_OFF, head + 1_u64)
      @rejected_frames += 1_u64
      return Err("LiveHBusRegion RPC frame rejected by verified validator")
    end

    plen = hdr.payload_len.to_u64
    priv_payload = Array[UInt8].new
    priv_payload.resize!(plen)
    j = 0_u64
    while j < plen
      priv_payload[j] = kvm_abi.mem_read_u8(@base, slot_off + HBUS_HEADER_BYTES + j)
      j += 1_u64
    end

    @credits = hbus_credit_consume(@credits, credit_cost)
    atomic.fence_release
    kvm_abi.mem_write_u64(@base, HBUS_LIVE_TX_HEAD_OFF, head + 1_u64)
    Ok(HBusRpcFrame.new(header: hdr, payload: priv_payload))
  end

  # Plane 3: Shared-memory Bulk Zero-Copy Slab Arena write (Release-fenced)
  pub def write_slab_shared!(slab_id: UInt32, offset: UInt64, data: Array[UInt8], flags: UInt32 = 0_u32) -> Result[SlabDescriptor, String]
    return Err("LiveHBusRegion is unmapped") if Ffi.null?(@base)
    idx = slab_id.to_u64
    return Err("shared slab out of bounds") unless hbus_slab_slice_valid?(idx, @layout.slab_count, offset, data.size, @layout.slab_size)

    base_off = @layout.slab_arena_offset + hbus_slab_byte_offset(idx, @layout.slab_size, offset)
    i = 0_u64
    while i < data.size
      kvm_abi.mem_write_u8(@base, base_off + i, data[i])
      i += 1_u64
    end
    atomic.fence_release

    crc = checksum.crc32c(data.as_bytes)
    Ok(SlabDescriptor.new(
      slab_id: slab_id,
      generation: 1_u32,
      offset: offset,
      length: data.size,
      flags: flags,
      session_epoch: @layout.session_epoch,
      crc32c: crc
    ))
  end

  # Plane 3: Shared-memory Bulk Zero-Copy Slab Arena read (Acquire-fenced + CRC32C)
  pub def read_slab_shared(desc: SlabDescriptor) -> Result[Array[UInt8], String]
    return Err("LiveHBusRegion is unmapped") if Ffi.null?(@base)
    return Err("stale session_epoch on shared slab") if desc.session_epoch != @layout.session_epoch
    idx = desc.slab_id.to_u64
    return Err("shared slab out of bounds") unless hbus_slab_slice_valid?(idx, @layout.slab_count, desc.offset, desc.length, @layout.slab_size)

    atomic.fence_acquire
    base_off = @layout.slab_arena_offset + hbus_slab_byte_offset(idx, @layout.slab_size, desc.offset)
    out = Array[UInt8].new
    out.resize!(desc.length)
    i = 0_u64
    while i < desc.length
      out[i] = kvm_abi.mem_read_u8(@base, base_off + i)
      i += 1_u64
    end

    if desc.crc32c != 0_u32
      actual_crc = checksum.crc32c(out.as_bytes)
      return Err("shared slab CRC32C mismatch") if actual_crc != desc.crc32c
    end
    Ok(out)
  end

  pub def close!
    if !Ffi.null?(@base)
      _ = kvm_abi.munmap_ptr(@base, @layout.total_bytes)
      @base = Ffi.null
    end
    if @owns_fd && @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end
end
