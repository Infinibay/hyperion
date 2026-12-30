# Hyperion — Pure Demantoid Linux Kernel Vhost-Vsock, Vhost-Net & VirtIO-Vsock PCI Device
#
# Zero QEMU, zero custom C files.
# Implements:
# - Formally verified vsock CID and vring geometry kernels (`dm verify`)
# - `VhostVsock`: RAII `/dev/vhost-vsock` kernel accelerator wrapper (guest CID >= 3 -> host CID=2)
# - `VhostNet`: RAII `/dev/vhost-net` kernel accelerator wrapper
# - `VirtioVsockPci`: VirtIO 1.0 Modern PCI device (`1AF4:1053`, SubSys `1AF4:1100`) with 3 queues
#   (RX=0, TX=1, Event=2), 64-bit `guest_cid` device config, kernel `eventfd` kick/call wiring,
#   optional `KVM_IRQFD` / `KVM_IOEVENTFD` fast-path, and polling/level-INTx/MSI-X delivery.

module HyperionVhost

import kvm_abi
import memory
import kvm

# ============================================================================
# VirtIO-Vsock & Vhost Constants
# ============================================================================

pub const VIRTIO_DEV_VSOCK: UInt32 = 19_u32
pub const VIRTIO_VSOCK_PCI_DEVICE_ID: UInt16 = 0x1053_u16

pub const VSOCK_QUEUE_RX: UInt16 = 0_u16
pub const VSOCK_QUEUE_TX: UInt16 = 1_u16
pub const VSOCK_QUEUE_EVENT: UInt16 = 2_u16
pub const VSOCK_NUM_QUEUES: UInt16 = 3_u16
pub const VSOCK_DEFAULT_QSIZE: UInt16 = 128_u16

pub const VSOCK_MMIO_COMMON_OFF: UInt64 = 0x0000_u64
pub const VSOCK_MMIO_NOTIFY_OFF: UInt64 = 0x1000_u64
pub const VSOCK_MMIO_ISR_OFF: UInt64 = 0x2000_u64
pub const VSOCK_MMIO_DEVICE_OFF: UInt64 = 0x3000_u64

pub const VSOCK_STATUS_ACKNOWLEDGE: UInt8 = 1_u8
pub const VSOCK_STATUS_DRIVER: UInt8 = 2_u8
pub const VSOCK_STATUS_DRIVER_OK: UInt8 = 4_u8
pub const VSOCK_STATUS_FEATURES_OK: UInt8 = 8_u8
pub const VSOCK_STATUS_FAILED: UInt8 = 128_u8

pub const VSOCK_F_VERSION_1: UInt64 = 0x1_0000_0000_u64
pub const VSOCK_F_RING_INDIRECT_DESC: UInt64 = 0x1000_0000_u64
pub const VSOCK_F_RING_EVENT_IDX: UInt64 = 0x2000_0000_u64
pub const VSOCK_F_SEQPACKET: UInt64 = 2_u64

# Feature mask allowed for split-ring direct-GPA vhost-vsock (excludes ACCESS_PLATFORM & PACKED).
pub const VSOCK_ALLOWED_VHOST_FEATURES: UInt64 = 0x1_3000_0003_u64

# ============================================================================
# Formally Verified Vsock CID & Vring Geometry Kernels (`dm verify`)
# ============================================================================

# Linux vhost_vsock requires guest CID >= 3 and < 0xFFFFFFFF (0=hypervisor, 1=local, 2=host).
pub verified total def vsock_cid_valid?(cid: UInt64) -> res: Bool
  ensures res == (cid >= 3 && cid < 0xFFFFFFFF)

  cid >= 3_u64 && cid < 0xFFFFFFFF_u64
end

# Vhost-vsock accelerates RX (0) and TX (1); Event queue (2) stays in userspace.
pub verified total def vsock_vring_valid?(idx: UInt32, qsize: UInt32) -> res: Bool
  ensures res == (idx < 2 && qsize >= 1 && qsize <= 32768)

  idx < 2_u32 && qsize >= 1_u32 && qsize <= 32768_u32
end

pub verified total def vsock_desc_bytes(qsize: UInt64) -> res: UInt64
  requires qsize >= 1 && qsize <= 32768
  ensures  res == qsize * 16 && res <= 524288

  qsize * 16_u64
end

pub verified total def vsock_avail_bytes(qsize: UInt64) -> res: UInt64
  requires qsize >= 1 && qsize <= 32768
  ensures  res == 6 + qsize * 2 && res <= 65542

  6_u64 + qsize * 2_u64
end

pub verified total def vsock_used_bytes(qsize: UInt64) -> res: UInt64
  requires qsize >= 1 && qsize <= 32768
  ensures  res == 6 + qsize * 8 && res <= 262150

  6_u64 + qsize * 8_u64
end

def vhost_power_of_two?(qsize: UInt64) -> Bool
  qsize >= 1_u64 && qsize <= 32768_u64 && (qsize & (qsize - 1_u64)) == 0_u64
end

def build_vhost_ram_regions(mem: memory.GuestMemory) -> Array[kvm_abi.VhostMemoryRegion]
  regions = Array[kvm_abi.VhostMemoryRegion].new
  i = 0_u64
  n = mem.slot_count
  while i < n
    match mem.slot_at(i)
      when Some(s)
        if s.ram? && !Ffi.null?(s.host_ptr) && s.size > 0_u64 && !s.readonly
          regions.push!(kvm_abi.VhostMemoryRegion.new(
            guest_phys_addr: s.gpa,
            memory_size: s.size,
            userspace_addr: s.userspace_addr,
            flags_padding: 0_u64
          ))
        end
      when None then nil
    end
    i += 1_u64
  end
  regions
end

# ============================================================================
# VhostVsock — RAII Linux `/dev/vhost-vsock` Handle
# ============================================================================

pub struct VhostVsock
  fd: Int32
  guest_cid: UInt32
  device_features: UInt64
  acked_features: UInt64
  mem_table_set: Bool
  running: Bool
  rx_configured: Bool
  tx_configured: Bool
end

impl Drop for VhostVsock
  def drop!
    close!
  end
end

impl VhostVsock
  pub def closed_stub(guest_cid: UInt32) -> VhostVsock
    VhostVsock.new(
      fd: -1_i32,
      guest_cid: guest_cid,
      device_features: VSOCK_F_VERSION_1 | VSOCK_F_RING_INDIRECT_DESC,
      acked_features: 0_u64,
      mem_table_set: false,
      running: false,
      rx_configured: false,
      tx_configured: false
    )
  end

  pub def open(guest_cid: UInt32) -> Result[VhostVsock, String]
    if !vsock_cid_valid?(guest_cid.to_u64)
      return Err("Invalid vsock guest CID #{guest_cid} (must be >= 3 and < 0xFFFFFFFF)")
    end

    fd = kvm_abi.open_rw("/dev/vhost-vsock")
    return Err("Failed to open /dev/vhost-vsock (rc=#{fd})") if fd < 0_i32

    rc_own = kvm_abi.vhost_set_owner(fd)
    if rc_own < 0_i32
      _ = kvm_abi.close_fd(fd)
      return Err("VHOST_SET_OWNER failed on /dev/vhost-vsock (rc=#{rc_own})")
    end

    feats = 0_u64
    rc_feat = kvm_abi.vhost_get_features(fd, mut feats)
    if rc_feat < 0_i32
      _ = kvm_abi.close_fd(fd)
      return Err("VHOST_GET_FEATURES failed on /dev/vhost-vsock (rc=#{rc_feat})")
    end

    rc_cid = kvm_abi.vhost_vsock_set_cid(fd, guest_cid.to_u64)
    if rc_cid < 0_i32
      _ = kvm_abi.close_fd(fd)
      return Err("VHOST_VSOCK_SET_GUEST_CID(#{guest_cid}) failed (rc=#{rc_cid})")
    end

    Ok(VhostVsock.new(
      fd: fd,
      guest_cid: guest_cid,
      device_features: (feats & VSOCK_ALLOWED_VHOST_FEATURES) | VSOCK_F_VERSION_1,
      acked_features: 0_u64,
      mem_table_set: false,
      running: false,
      rx_configured: false,
      tx_configured: false
    ))
  end

  pub def open? -> Bool = @fd >= 0_i32
  pub def raw_fd -> Int32 = @fd
  pub def cid -> UInt32 = @guest_cid
  pub def running? -> Bool = @running
  pub def features -> UInt64 = @device_features

  pub def set_features!(features: UInt64) -> Result[Unit, String]
    return Err("VhostVsock is closed") if @fd < 0_i32
    masked = features & @device_features
    rc = kvm_abi.vhost_set_features(@fd, masked)
    return Err("VHOST_SET_FEATURES failed (rc=#{rc})") if rc < 0_i32
    @acked_features = masked
    Ok(Unit)
  end

  pub def set_mem_table!(mem: memory.GuestMemory) -> Result[Unit, String]
    return Err("VhostVsock is closed") if @fd < 0_i32
    regions = build_vhost_ram_regions(mem)
    return Err("No guest RAM slots available for VHOST_SET_MEM_TABLE") if regions.size == 0_u64
    rc = kvm_abi.vhost_set_mem_table(@fd, regions)
    return Err("VHOST_SET_MEM_TABLE failed (rc=#{rc})") if rc < 0_i32
    @mem_table_set = true
    Ok(Unit)
  end

  pub def configure_vring!(
    idx: UInt32,
    num: UInt32,
    desc_hva: UInt64,
    used_hva: UInt64,
    avail_hva: UInt64,
    kick_fd: Int32,
    call_fd: Int32,
    base: UInt32 = 0_u32
  ) -> Result[Unit, String]
    return Err("VhostVsock is closed") if @fd < 0_i32
    return Err("Invalid vhost-vsock vring idx=#{idx} num=#{num}") unless vsock_vring_valid?(idx, num)
    return Err("Virtqueue size #{num} must be power of two") unless vhost_power_of_two?(num.to_u64)

    rc_num = kvm_abi.vhost_set_vring_num(@fd, idx, num)
    return Err("VHOST_SET_VRING_NUM(idx=#{idx}, num=#{num}) failed (rc=#{rc_num})") if rc_num < 0_i32

    rc_base = kvm_abi.vhost_set_vring_base(@fd, idx, base)
    return Err("VHOST_SET_VRING_BASE(idx=#{idx}) failed (rc=#{rc_base})") if rc_base < 0_i32

    rc_addr = kvm_abi.vhost_set_vring_addr(@fd, idx, 0_u32, desc_hva, used_hva, avail_hva, 0_u64)
    return Err("VHOST_SET_VRING_ADDR(idx=#{idx}) failed (rc=#{rc_addr})") if rc_addr < 0_i32

    if kick_fd >= 0_i32
      rc_kick = kvm_abi.vhost_set_vring_kick(@fd, idx, kick_fd)
      return Err("VHOST_SET_VRING_KICK(idx=#{idx}) failed (rc=#{rc_kick})") if rc_kick < 0_i32
    end

    if call_fd >= 0_i32
      rc_call = kvm_abi.vhost_set_vring_call(@fd, idx, call_fd)
      return Err("VHOST_SET_VRING_CALL(idx=#{idx}) failed (rc=#{rc_call})") if rc_call < 0_i32
    end

    if idx == 0_u32
      @rx_configured = true
    elsif idx == 1_u32
      @tx_configured = true
    end
    Ok(Unit)
  end

  pub def set_running!(running: Bool) -> Result[Unit, String]
    return Err("VhostVsock is closed") if @fd < 0_i32
    rc = kvm_abi.vhost_vsock_set_running(@fd, running)
    return Err("VHOST_VSOCK_SET_RUNNING(#{running}) failed (rc=#{rc})") if rc < 0_i32
    @running = running
    Ok(Unit)
  end

  pub def reset_owner! -> Result[Unit, String]
    return Err("VhostVsock is closed") if @fd < 0_i32
    if @running
      _ = kvm_abi.vhost_vsock_set_running(@fd, false)
      @running = false
    end
    rc = kvm_abi.vhost_reset_owner(@fd)
    return Err("VHOST_RESET_OWNER failed (rc=#{rc})") if rc < 0_i32
    @rx_configured = false
    @tx_configured = false
    @mem_table_set = false
    Ok(Unit)
  end

  pub def close!
    if @fd >= 0_i32
      if @running
        _ = kvm_abi.vhost_vsock_set_running(@fd, false)
        @running = false
      end
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end
end

# ============================================================================
# VhostNet — RAII Linux `/dev/vhost-net` Accelerator Wrapper
# ============================================================================

pub struct VhostNet
  fd: Int32
  device_features: UInt64
  acked_features: UInt64
  mem_table_set: Bool
end

impl Drop for VhostNet
  def drop!
    close!
  end
end

impl VhostNet
  pub def open -> Result[VhostNet, String]
    fd = kvm_abi.open_rw("/dev/vhost-net")
    return Err("Failed to open /dev/vhost-net (rc=#{fd})") if fd < 0_i32

    rc_own = kvm_abi.vhost_set_owner(fd)
    if rc_own < 0_i32
      _ = kvm_abi.close_fd(fd)
      return Err("VHOST_SET_OWNER failed on /dev/vhost-net (rc=#{rc_own})")
    end

    feats = 0_u64
    rc_feat = kvm_abi.vhost_get_features(fd, mut feats)
    if rc_feat < 0_i32
      _ = kvm_abi.close_fd(fd)
      return Err("VHOST_GET_FEATURES failed on /dev/vhost-net (rc=#{rc_feat})")
    end

    Ok(VhostNet.new(fd: fd, device_features: feats, acked_features: 0_u64, mem_table_set: false))
  end

  pub def open? -> Bool = @fd >= 0_i32
  pub def raw_fd -> Int32 = @fd
  pub def features -> UInt64 = @device_features

  pub def set_features!(features: UInt64) -> Result[Unit, String]
    return Err("VhostNet is closed") if @fd < 0_i32
    masked = features & @device_features
    rc = kvm_abi.vhost_set_features(@fd, masked)
    return Err("vhost-net VHOST_SET_FEATURES failed (rc=#{rc})") if rc < 0_i32
    @acked_features = masked
    Ok(Unit)
  end

  pub def set_mem_table!(mem: memory.GuestMemory) -> Result[Unit, String]
    return Err("VhostNet is closed") if @fd < 0_i32
    regions = build_vhost_ram_regions(mem)
    return Err("No guest RAM slots available for vhost-net VHOST_SET_MEM_TABLE") if regions.size == 0_u64
    rc = kvm_abi.vhost_set_mem_table(@fd, regions)
    return Err("vhost-net VHOST_SET_MEM_TABLE failed (rc=#{rc})") if rc < 0_i32
    @mem_table_set = true
    Ok(Unit)
  end

  pub def configure_vring!(
    idx: UInt32,
    num: UInt32,
    desc_hva: UInt64,
    used_hva: UInt64,
    avail_hva: UInt64,
    kick_fd: Int32,
    call_fd: Int32,
    base: UInt32 = 0_u32
  ) -> Result[Unit, String]
    return Err("VhostNet is closed") if @fd < 0_i32
    rc_num = kvm_abi.vhost_set_vring_num(@fd, idx, num)
    return Err("vhost-net VHOST_SET_VRING_NUM failed (rc=#{rc_num})") if rc_num < 0_i32
    rc_base = kvm_abi.vhost_set_vring_base(@fd, idx, base)
    return Err("vhost-net VHOST_SET_VRING_BASE failed (rc=#{rc_base})") if rc_base < 0_i32
    rc_addr = kvm_abi.vhost_set_vring_addr(@fd, idx, 0_u32, desc_hva, used_hva, avail_hva, 0_u64)
    return Err("vhost-net VHOST_SET_VRING_ADDR failed (rc=#{rc_addr})") if rc_addr < 0_i32
    if kick_fd >= 0_i32
      rc_k = kvm_abi.vhost_set_vring_kick(@fd, idx, kick_fd)
      return Err("vhost-net VHOST_SET_VRING_KICK failed (rc=#{rc_k})") if rc_k < 0_i32
    end
    if call_fd >= 0_i32
      rc_c = kvm_abi.vhost_set_vring_call(@fd, idx, call_fd)
      return Err("vhost-net VHOST_SET_VRING_CALL failed (rc=#{rc_c})") if rc_c < 0_i32
    end
    Ok(Unit)
  end

  pub def set_backend!(idx: UInt32, tap_fd: Int32) -> Result[Unit, String]
    return Err("VhostNet is closed") if @fd < 0_i32
    rc = kvm_abi.vhost_net_set_backend(@fd, idx, tap_fd)
    return Err("VHOST_NET_SET_BACKEND(idx=#{idx}) failed (rc=#{rc})") if rc < 0_i32
    Ok(Unit)
  end

  pub def close!
    if @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end
end

# ============================================================================
# VirtioVsockPci — VirtIO 1.0 Modern PCI Device (`1AF4:1053`) + VhostVsock
# ============================================================================

pub struct VsockQueueState
  index: UInt16
  max_size: UInt16
  size: UInt16
  msix_vector: UInt16
  enabled: Bool
  desc_gpa: UInt64
  avail_gpa: UInt64
  used_gpa: UInt64
end

impl VsockQueueState
  pub def create(index: UInt16, max_size: UInt16 = VSOCK_DEFAULT_QSIZE) -> VsockQueueState
    VsockQueueState.new(
      index: index,
      max_size: max_size,
      size: max_size,
      msix_vector: 0xFFFF_u16,
      enabled: false,
      desc_gpa: 0_u64,
      avail_gpa: 0_u64,
      used_gpa: 0_u64
    )
  end

  pub def reset!
    @size = @max_size
    @msix_vector = 0xFFFF_u16
    @enabled = false
    @desc_gpa = 0_u64
    @avail_gpa = 0_u64
    @used_gpa = 0_u64
  end

  pub def ready? -> Bool
    @enabled &&
      vhost_power_of_two?(@size.to_u64) &&
      @desc_gpa != 0_u64 &&
      @avail_gpa != 0_u64 &&
      @used_gpa != 0_u64
  end
end

pub struct VirtioVsockPci
  guest_cid: UInt64
  vhost: VhostVsock
  device_features: UInt64
  driver_features: UInt64
  device_feature_select: UInt32
  driver_feature_select: UInt32
  msix_config: UInt16
  device_status: UInt8
  config_generation: UInt8
  queue_select: UInt16
  isr_status: UInt8
  queues: Array[VsockQueueState]
  rx_kick_fd: Int32
  rx_call_fd: Int32
  tx_kick_fd: Int32
  tx_call_fd: Int32
  vhost_active: Bool
  pending_activate: Bool
  pending_deactivate: Bool
  rx_irq_pending: Bool
  tx_irq_pending: Bool
end

impl Drop for VirtioVsockPci
  def drop!
    close!
  end
end

def vsock_read_u16_le(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if off + 2_u64 > buf.size
  buf[off].to_u16 | (buf[off + 1_u64].to_u16 << 8_u16)
end

def vsock_read_u32_le(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  buf[off].to_u32 |
    (buf[off + 1_u64].to_u32 << 8_u32) |
    (buf[off + 2_u64].to_u32 << 16_u32) |
    (buf[off + 3_u64].to_u32 << 24_u32)
end

def vsock_write_u32_le!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  return if off + 4_u64 > buf.size
  buf[off] = (v & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((v >> 24_u32) & 0xFF_u32).to_u8
end

def vsock_buf_read_sized(buf: Array[UInt8], off: UInt64, size: UInt32) -> UInt64
  if size == 1_u32
    if off < buf.size then buf[off].to_u64 else 0_u64 end
  elsif size == 2_u32
    vsock_read_u16_le(buf, off).to_u64
  elsif size == 4_u32
    vsock_read_u32_le(buf, off).to_u64
  elsif size == 8_u32
    lo = vsock_read_u32_le(buf, off).to_u64
    hi = vsock_read_u32_le(buf, off + 4_u64).to_u64
    lo | (hi << 32_u64)
  else
    0_u64
  end
end

def make_vsock_queues -> Array[VsockQueueState]
  qs = Array[VsockQueueState].new
  qs.push!(VsockQueueState.create(VSOCK_QUEUE_RX, VSOCK_DEFAULT_QSIZE))
  qs.push!(VsockQueueState.create(VSOCK_QUEUE_TX, VSOCK_DEFAULT_QSIZE))
  qs.push!(VsockQueueState.create(VSOCK_QUEUE_EVENT, 16_u16))
  qs
end

impl VirtioVsockPci
  # Opens a live kernel `/dev/vhost-vsock` device with eventfds for RX (0) and TX (1).
  pub def open(guest_cid: UInt32) -> Result[VirtioVsockPci, String]
    vh = try VhostVsock.open(guest_cid)

    rx_k = kvm_abi.eventfd_create(0_u32, true)
    rx_c = kvm_abi.eventfd_create(0_u32, true)
    tx_k = kvm_abi.eventfd_create(0_u32, true)
    tx_c = kvm_abi.eventfd_create(0_u32, true)
    if rx_k < 0_i32 || rx_c < 0_i32 || tx_k < 0_i32 || tx_c < 0_i32
      _ = kvm_abi.close_fd(rx_k)
      _ = kvm_abi.close_fd(rx_c)
      _ = kvm_abi.close_fd(tx_k)
      _ = kvm_abi.close_fd(tx_c)
      return Err("Failed to allocate eventfds for VirtioVsockPci")
    end

    feats = vh.features
    Ok(VirtioVsockPci.new(
      guest_cid: guest_cid.to_u64,
      vhost: take vh,
      device_features: feats,
      driver_features: 0_u64,
      device_feature_select: 0_u32,
      driver_feature_select: 0_u32,
      msix_config: 0xFFFF_u16,
      device_status: 0_u8,
      config_generation: 0_u8,
      queue_select: 0_u16,
      isr_status: 0_u8,
      queues: make_vsock_queues,
      rx_kick_fd: rx_k,
      rx_call_fd: rx_c,
      tx_kick_fd: tx_k,
      tx_call_fd: tx_c,
      vhost_active: false,
      pending_activate: false,
      pending_deactivate: false,
      rx_irq_pending: false,
      tx_irq_pending: false
    ))
  end

  # Offline constructor (no `/dev/vhost-vsock` fd) for unit tests of PCI/VirtIO config space.
  pub def create_offline(guest_cid: UInt32) -> VirtioVsockPci
    vh = VhostVsock.closed_stub(guest_cid)
    feats = vh.features
    VirtioVsockPci.new(
      guest_cid: guest_cid.to_u64,
      vhost: take vh,
      device_features: feats,
      driver_features: 0_u64,
      device_feature_select: 0_u32,
      driver_feature_select: 0_u32,
      msix_config: 0xFFFF_u16,
      device_status: 0_u8,
      config_generation: 0_u8,
      queue_select: 0_u16,
      isr_status: 0_u8,
      queues: make_vsock_queues,
      rx_kick_fd: -1_i32,
      rx_call_fd: -1_i32,
      tx_kick_fd: -1_i32,
      tx_call_fd: -1_i32,
      vhost_active: false,
      pending_activate: false,
      pending_deactivate: false,
      rx_irq_pending: false,
      tx_irq_pending: false
    )
  end

  pub def cid -> UInt64 = @guest_cid
  pub def active? -> Bool = @vhost_active
  pub def vhost_open? -> Bool = @vhost.open?
  pub def driver_ok? -> Bool = (@device_status & VSOCK_STATUS_DRIVER_OK) != 0_u8
  pub def device_status -> UInt8 = @device_status
  pub def irq_asserted? -> Bool = @isr_status != 0_u8
  pub def needs_activation? -> Bool = @pending_activate
  pub def needs_deactivation? -> Bool = @pending_deactivate
  pub def rx_kick_fd -> Int32 = @rx_kick_fd
  pub def rx_call_fd -> Int32 = @rx_call_fd
  pub def tx_kick_fd -> Int32 = @tx_kick_fd
  pub def tx_call_fd -> Int32 = @tx_call_fd
  pub def msix_config_vector -> UInt16 = @msix_config

  pub def queue_msix_vector(qidx: UInt16) -> UInt16
    return 0xFFFF_u16 if qidx.to_u64 >= @queues.size
    @queues[qidx.to_u64].msix_vector
  end

  pub def reset!
    if @vhost_active
      @pending_deactivate = true
    end
    @pending_activate = false
    @driver_features = 0_u64
    @device_feature_select = 0_u32
    @driver_feature_select = 0_u32
    @msix_config = 0xFFFF_u16
    @device_status = 0_u8
    @queue_select = 0_u16
    @isr_status = 0_u8
    @rx_irq_pending = false
    @tx_irq_pending = false
    i = 0_u64
    while i < @queues.size
      @queues[i].reset!
      i += 1_u64
    end
  end

  # Wires guest RX (0) and TX (1) virtqueues into kernel `/dev/vhost-vsock` and starts packet flow.
  # Keeps `@pending_activate = true` on any error (e.g. queues not ready yet) so a subsequent
  # queue_enable or notify kick can retry activation cleanly instead of wedging vsock.
  pub def activate!(mem: memory.GuestMemory) -> Result[Unit, String]
    if @vhost_active
      @pending_activate = false
      return Ok(Unit)
    end

    q_rx = @queues[0]
    q_tx = @queues[1]
    return Err("VirtioVsockPci RX/TX queues not ready for vhost activation") unless q_rx.ready? && q_tx.ready?

    rx_desc_p = mem.host_ptr_for_gpa(q_rx.desc_gpa, vsock_desc_bytes(q_rx.size.to_u64)) or return Err("vsock RX desc GPA out of guest RAM")
    rx_avail_p = mem.host_ptr_for_gpa(q_rx.avail_gpa, vsock_avail_bytes(q_rx.size.to_u64)) or return Err("vsock RX avail GPA out of guest RAM")
    rx_used_p = mem.host_ptr_for_gpa(q_rx.used_gpa, vsock_used_bytes(q_rx.size.to_u64)) or return Err("vsock RX used GPA out of guest RAM")

    tx_desc_p = mem.host_ptr_for_gpa(q_tx.desc_gpa, vsock_desc_bytes(q_tx.size.to_u64)) or return Err("vsock TX desc GPA out of guest RAM")
    tx_avail_p = mem.host_ptr_for_gpa(q_tx.avail_gpa, vsock_avail_bytes(q_tx.size.to_u64)) or return Err("vsock TX avail GPA out of guest RAM")
    tx_used_p = mem.host_ptr_for_gpa(q_tx.used_gpa, vsock_used_bytes(q_tx.size.to_u64)) or return Err("vsock TX used GPA out of guest RAM")

    if !@vhost.open?
      @pending_activate = false
      return Ok(Unit)
    end

    _ = try @vhost.set_mem_table!(mem)
    _ = try @vhost.set_features!(@driver_features)
    _ = try @vhost.configure_vring!(
      0_u32, q_rx.size.to_u32,
      kvm_abi.ptr_to_u64(rx_desc_p), kvm_abi.ptr_to_u64(rx_used_p), kvm_abi.ptr_to_u64(rx_avail_p),
      @rx_kick_fd, @rx_call_fd, 0_u32
    )
    _ = try @vhost.configure_vring!(
      1_u32, q_tx.size.to_u32,
      kvm_abi.ptr_to_u64(tx_desc_p), kvm_abi.ptr_to_u64(tx_used_p), kvm_abi.ptr_to_u64(tx_avail_p),
      @tx_kick_fd, @tx_call_fd, 0_u32
    )
    _ = try @vhost.set_running!(true)
    @vhost_active = true
    @pending_activate = false

    # Kick both rings once in case guest pre-populated buffers prior to setting DRIVER_OK.
    if @rx_kick_fd >= 0_i32
      _ = kvm_abi.eventfd_signal(@rx_kick_fd)
    end
    if @tx_kick_fd >= 0_i32
      _ = kvm_abi.eventfd_signal(@tx_kick_fd)
    end
    Ok(Unit)
  end

  pub def deactivate! -> Result[Unit, String]
    @pending_deactivate = false
    return Ok(Unit) if !@vhost.open? || !@vhost_active
    _ = try @vhost.set_running!(false)
    @vhost_active = false
    Ok(Unit)
  end

  # Optional KVM ioeventfd fast-path for BAR4 notify writes (zero VM-exit guest kicks).
  pub def bind_kvm_ioeventfds!(vm: kvm.KvmVm, bar4_base: UInt64) -> Result[Unit, String]
    return Ok(Unit) if @rx_kick_fd < 0_i32 || @tx_kick_fd < 0_i32
    _ = try vm.ioeventfd(0_u64, bar4_base + VSOCK_MMIO_NOTIFY_OFF, 0_u32, @rx_kick_fd, 0_u32)
    _ = try vm.ioeventfd(0_u64, bar4_base + VSOCK_MMIO_NOTIFY_OFF + 4_u64, 0_u32, @tx_kick_fd, 0_u32)
    Ok(Unit)
  end

  pub def unbind_kvm_ioeventfds!(vm: kvm.KvmVm, bar4_base: UInt64)
    return if @rx_kick_fd < 0_i32 || @tx_kick_fd < 0_i32
    _ = vm.deassign_ioeventfd(0_u64, bar4_base + VSOCK_MMIO_NOTIFY_OFF, 0_u32, @rx_kick_fd, 0_u32)
    _ = vm.deassign_ioeventfd(0_u64, bar4_base + VSOCK_MMIO_NOTIFY_OFF + 4_u64, 0_u32, @tx_kick_fd, 0_u32)
  end

  # Optional KVM irqfd direct-delivery binding for call eventfds to a KVM GSI.
  pub def bind_kvm_irqfd!(vm: kvm.KvmVm, gsi: UInt32) -> Result[Unit, String]
    return Ok(Unit) if @rx_call_fd < 0_i32 || @tx_call_fd < 0_i32
    _ = try vm.irqfd(@rx_call_fd.to_u32, gsi, 0_u32, 0_u32)
    _ = try vm.irqfd(@tx_call_fd.to_u32, gsi, 0_u32, 0_u32)
    Ok(Unit)
  end

  pub def unbind_kvm_irqfd!(vm: kvm.KvmVm, gsi: UInt32)
    return if @rx_call_fd < 0_i32 || @tx_call_fd < 0_i32
    _ = vm.deassign_irqfd(@rx_call_fd.to_u32, gsi)
    _ = vm.deassign_irqfd(@tx_call_fd.to_u32, gsi)
  end

  # Non-blocking poll of vhost RX/TX call eventfds (for PollSet / MSI-X / level-INTx delivery).
  # Returns true when kernel vhost-vsock completed buffers and guest interrupt should be injected.
  pub def poll_call_events! -> Bool
    fired = false
    if @rx_call_fd >= 0_i32
      n = kvm_abi.eventfd_read(@rx_call_fd)
      if n > 0
        @rx_irq_pending = true
        @isr_status = @isr_status | 1_u8
        fired = true
      end
    end
    if @tx_call_fd >= 0_i32
      n = kvm_abi.eventfd_read(@tx_call_fd)
      if n > 0
        @tx_irq_pending = true
        @isr_status = @isr_status | 1_u8
        fired = true
      end
    end
    fired
  end

  pub def take_rx_irq_pending! -> Bool
    p = @rx_irq_pending
    @rx_irq_pending = false
    p
  end

  pub def take_tx_irq_pending! -> Bool
    p = @tx_irq_pending
    @tx_irq_pending = false
    p
  end

  def read_common(offset: UInt64, size: UInt32) -> UInt64
    qvalid = @queue_select.to_u64 < @queues.size
    qidx = @queue_select.to_u64

    dev_feat = if @device_feature_select == 0_u32
      (@device_features & 0xFFFFFFFF_u64).to_u32
    elsif @device_feature_select == 1_u32
      ((@device_features >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    else
      0_u32
    end

    drv_feat = if @driver_feature_select == 0_u32
      (@driver_features & 0xFFFFFFFF_u64).to_u32
    elsif @driver_feature_select == 1_u32
      ((@driver_features >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    else
      0_u32
    end

    q_size = if qvalid then @queues[qidx].size else 0_u16 end
    q_msix = if qvalid then @queues[qidx].msix_vector else 0xFFFF_u16 end
    q_en = if qvalid && @queues[qidx].enabled then 1_u16 else 0_u16 end
    q_noff = if qvalid then @queues[qidx].index else 0_u16 end
    q_desc = if qvalid then @queues[qidx].desc_gpa else 0_u64 end
    q_avail = if qvalid then @queues[qidx].avail_gpa else 0_u64 end
    q_used = if qvalid then @queues[qidx].used_gpa else 0_u64 end

    reg = Array[UInt8].new
    reg.resize!(56_u64)
    vsock_write_u32_le!(mut reg, 0x00_u64, @device_feature_select)
    vsock_write_u32_le!(mut reg, 0x04_u64, dev_feat)
    vsock_write_u32_le!(mut reg, 0x08_u64, @driver_feature_select)
    vsock_write_u32_le!(mut reg, 0x0C_u64, drv_feat)
    reg[0x10] = (@msix_config & 0xFF_u16).to_u8
    reg[0x11] = ((@msix_config >> 8_u16) & 0xFF_u16).to_u8
    reg[0x12] = (VSOCK_NUM_QUEUES & 0xFF_u16).to_u8
    reg[0x13] = ((VSOCK_NUM_QUEUES >> 8_u16) & 0xFF_u16).to_u8
    reg[0x14] = @device_status
    reg[0x15] = @config_generation
    reg[0x16] = (@queue_select & 0xFF_u16).to_u8
    reg[0x17] = ((@queue_select >> 8_u16) & 0xFF_u16).to_u8
    reg[0x18] = (q_size & 0xFF_u16).to_u8
    reg[0x19] = ((q_size >> 8_u16) & 0xFF_u16).to_u8
    reg[0x1A] = (q_msix & 0xFF_u16).to_u8
    reg[0x1B] = ((q_msix >> 8_u16) & 0xFF_u16).to_u8
    reg[0x1C] = (q_en & 0xFF_u16).to_u8
    reg[0x1D] = ((q_en >> 8_u16) & 0xFF_u16).to_u8
    reg[0x1E] = (q_noff & 0xFF_u16).to_u8
    reg[0x1F] = ((q_noff >> 8_u16) & 0xFF_u16).to_u8
    vsock_write_u32_le!(mut reg, 0x20_u64, (q_desc & 0xFFFFFFFF_u64).to_u32)
    vsock_write_u32_le!(mut reg, 0x24_u64, ((q_desc >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
    vsock_write_u32_le!(mut reg, 0x28_u64, (q_avail & 0xFFFFFFFF_u64).to_u32)
    vsock_write_u32_le!(mut reg, 0x2C_u64, ((q_avail >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
    vsock_write_u32_le!(mut reg, 0x30_u64, (q_used & 0xFFFFFFFF_u64).to_u32)
    vsock_write_u32_le!(mut reg, 0x34_u64, ((q_used >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
    vsock_buf_read_sized(reg, offset, size)
  end

  def write_common!(offset: UInt64, size: UInt32, val: UInt64)
    qvalid = @queue_select.to_u64 < @queues.size
    qidx = @queue_select.to_u64

    if offset == 0x00_u64
      @device_feature_select = (val & 0xFFFFFFFF_u64).to_u32
    elsif offset == 0x08_u64
      @driver_feature_select = (val & 0xFFFFFFFF_u64).to_u32
    elsif offset == 0x0C_u64
      if @driver_feature_select == 0_u32
        @driver_features = (@driver_features & 0xFFFFFFFF00000000_u64) | (val & 0xFFFFFFFF_u64)
      elsif @driver_feature_select == 1_u32
        @driver_features = (@driver_features & 0xFFFFFFFF_u64) | ((val & 0xFFFFFFFF_u64) << 32_u64)
      end
    elsif offset == 0x10_u64
      @msix_config = (val & 0xFFFF_u64).to_u16
    elsif offset == 0x14_u64
      st = (val & 0xFF_u64).to_u8
      if st == 0_u8
        reset!
      else
        if (st & VSOCK_STATUS_FEATURES_OK) != 0_u8
          unsupported = @driver_features & (@device_features ^ 0xFFFFFFFFFFFFFFFF_u64)
          if (@driver_features & VSOCK_F_VERSION_1) == 0_u64 || unsupported != 0_u64
            st = st & (VSOCK_STATUS_FEATURES_OK ^ 0xFF_u8)
          end
        end
        was_ok = (@device_status & VSOCK_STATUS_DRIVER_OK) != 0_u8
        @device_status = st
        now_ok = (@device_status & VSOCK_STATUS_DRIVER_OK) != 0_u8
        if !was_ok && now_ok
          @pending_activate = true
        end
        if (@device_status & VSOCK_STATUS_FAILED) != 0_u8 && @vhost_active
          @pending_deactivate = true
        end
      end
    elsif offset == 0x16_u64
      @queue_select = (val & 0xFFFF_u64).to_u16
    elsif offset == 0x18_u64
      if qvalid
        req_sz = (val & 0xFFFF_u64).to_u16
        if vhost_power_of_two?(req_sz.to_u64) && req_sz <= @queues[qidx].max_size
          @queues[qidx].size = req_sz
        end
      end
    elsif offset == 0x1A_u64
      if qvalid
        @queues[qidx].msix_vector = (val & 0xFFFF_u64).to_u16
      end
    elsif offset == 0x1C_u64
      if qvalid
        @queues[qidx].enabled = (val & 0xFFFF_u64) != 0_u64
        if driver_ok? && !@vhost_active && @queues[0].ready? && @queues[1].ready?
          @pending_activate = true
        end
      end
    elsif offset == 0x20_u64
      if qvalid
        if size == 8_u32
          @queues[qidx].desc_gpa = val
        else
          @queues[qidx].desc_gpa = (@queues[qidx].desc_gpa & 0xFFFFFFFF00000000_u64) | (val & 0xFFFFFFFF_u64)
        end
      end
    elsif offset == 0x24_u64
      if qvalid
        @queues[qidx].desc_gpa = (@queues[qidx].desc_gpa & 0xFFFFFFFF_u64) | ((val & 0xFFFFFFFF_u64) << 32_u64)
      end
    elsif offset == 0x28_u64
      if qvalid
        if size == 8_u32
          @queues[qidx].avail_gpa = val
        else
          @queues[qidx].avail_gpa = (@queues[qidx].avail_gpa & 0xFFFFFFFF00000000_u64) | (val & 0xFFFFFFFF_u64)
        end
      end
    elsif offset == 0x2C_u64
      if qvalid
        @queues[qidx].avail_gpa = (@queues[qidx].avail_gpa & 0xFFFFFFFF_u64) | ((val & 0xFFFFFFFF_u64) << 32_u64)
      end
    elsif offset == 0x30_u64
      if qvalid
        if size == 8_u32
          @queues[qidx].used_gpa = val
        else
          @queues[qidx].used_gpa = (@queues[qidx].used_gpa & 0xFFFFFFFF00000000_u64) | (val & 0xFFFFFFFF_u64)
        end
      end
    elsif offset == 0x34_u64
      if qvalid
        @queues[qidx].used_gpa = (@queues[qidx].used_gpa & 0xFFFFFFFF_u64) | ((val & 0xFFFFFFFF_u64) << 32_u64)
      end
    end
  end

  # Reads VirtIO-Vsock BAR4 MMIO (Common 0x0000, Notify 0x1000, ISR 0x2000, DeviceCfg 0x3000).
  # DeviceCfg `0x00..0x07` exposes the 64-bit little-endian `guest_cid`.
  pub def mmio_read(offset: UInt64, size: UInt32) -> UInt64
    if offset < VSOCK_MMIO_NOTIFY_OFF
      return read_common(offset, size)
    elsif offset >= VSOCK_MMIO_ISR_OFF && offset < VSOCK_MMIO_DEVICE_OFF
      val = @isr_status
      @isr_status = 0_u8
      return val.to_u64
    elsif offset >= VSOCK_MMIO_DEVICE_OFF
      rel = offset - VSOCK_MMIO_DEVICE_OFF
      if rel < 8_u64
        cfg = Array[UInt8].new
        cfg.resize!(8_u64)
        vsock_write_u32_le!(mut cfg, 0_u64, (@guest_cid & 0xFFFFFFFF_u64).to_u32)
        vsock_write_u32_le!(mut cfg, 4_u64, ((@guest_cid >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
        return vsock_buf_read_sized(cfg, rel, size)
      end
    end
    0_u64
  end

  # Handles VirtIO-Vsock BAR4 MMIO writes. Notify writes signal RX/TX kernel eventfds directly.
  # Returns true when activation/deactivation is pending (caller should invoke activate!/deactivate!).
  pub def mmio_write!(offset: UInt64, size: UInt32, val: UInt64) -> Bool
    if offset < VSOCK_MMIO_NOTIFY_OFF
      write_common!(offset, size, val)
      return @pending_activate || @pending_deactivate
    elsif offset >= VSOCK_MMIO_NOTIFY_OFF && offset < VSOCK_MMIO_ISR_OFF
      if driver_ok? && !@vhost_active && @queues[0].ready? && @queues[1].ready?
        @pending_activate = true
      end
      qidx = if offset > VSOCK_MMIO_NOTIFY_OFF
        ((offset - VSOCK_MMIO_NOTIFY_OFF) / 4_u64).to_u16
      else
        (val & 0xFFFF_u64).to_u16
      end
      if qidx == VSOCK_QUEUE_RX && @rx_kick_fd >= 0_i32
        _ = kvm_abi.eventfd_signal(@rx_kick_fd)
      elsif qidx == VSOCK_QUEUE_TX && @tx_kick_fd >= 0_i32
        _ = kvm_abi.eventfd_signal(@tx_kick_fd)
      end
      return @pending_activate
    end
    false
  end

  # Convenience MMIO write that automatically runs `activate!(mem)` on DRIVER_OK and `deactivate!` on reset.
  pub def mmio_write_with_mem!(offset: UInt64, size: UInt32, val: UInt64, mem: memory.GuestMemory) -> Result[Bool, String]
    changed = mmio_write!(offset, size, val)
    if @pending_deactivate
      _ = try deactivate!
    end
    if @pending_activate
      _ = try activate!(mem)
    end
    Ok(changed)
  end

  pub def close!
    @vhost.close!
    @vhost_active = false
    if @rx_kick_fd >= 0_i32
      _ = kvm_abi.close_fd(@rx_kick_fd)
      @rx_kick_fd = -1_i32
    end
    if @rx_call_fd >= 0_i32
      _ = kvm_abi.close_fd(@rx_call_fd)
      @rx_call_fd = -1_i32
    end
    if @tx_kick_fd >= 0_i32
      _ = kvm_abi.close_fd(@tx_kick_fd)
      @tx_kick_fd = -1_i32
    end
    if @tx_call_fd >= 0_i32
      _ = kvm_abi.close_fd(@tx_call_fd)
      @tx_call_fd = -1_i32
    end
  end
end
