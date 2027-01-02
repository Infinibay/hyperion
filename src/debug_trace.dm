# Hyperion — Native VM Lifecycle & Device Debug Tracer
#
# Zero-external-dependency, O(1) bounded circular trace buffer for diagnosing
# VM boot hangs, PCI BAR relocations, VirtIO driver init/status transitions,
# unmapped MMIO accesses, IRQ/MSI-X delivery, and pre-reset/BSOD snapshots
# live via HyperionCtl (`vm.debug.set_trace`, `vm.debug.trace_tail`,
# `vm.debug.devices`, `vm.debug.reset_snapshot`).

module HyperionDebugTrace

import std.data.json as json
import std.os.time
import kvm_abi

pub const DEBUG_RING_CAP: UInt64 = 256_u64
pub const TRACE_RING_CAP: UInt64 = 4096_u64
pub const TRACE_TAIL_MAX_LIMIT: UInt64 = 512_u64

pub const DEBUG_TRACE_TTL_MIN_SEC: UInt64 = 60_u64
pub const DEBUG_TRACE_TTL_DEFAULT_SEC: UInt64 = 1800_u64
pub const DEBUG_TRACE_TTL_MAX_SEC: UInt64 = 7200_u64

# Sanitized numeric device kinds (zero dynamic String allocation in hot path)
pub const TRACE_DEV_VMM: UInt16 = 0_u16
pub const TRACE_DEV_PCI_ECAM: UInt16 = 1_u16
pub const TRACE_DEV_PFLASH: UInt16 = 2_u16
pub const TRACE_DEV_HPET: UInt16 = 3_u16
pub const TRACE_DEV_AHCI: UInt16 = 4_u16
pub const TRACE_DEV_ICH9_HDA: UInt16 = 5_u16
pub const TRACE_DEV_TPM_CRB: UInt16 = 6_u16
pub const TRACE_DEV_FRAMEBUFFER: UInt16 = 7_u16
pub const TRACE_DEV_BOCHS_VBE: UInt16 = 8_u16
pub const TRACE_DEV_IVSHMEM: UInt16 = 9_u16
pub const TRACE_DEV_MSIX_TABLE: UInt16 = 10_u16
pub const TRACE_DEV_VIRTIO_VSOCK: UInt16 = 11_u16
pub const TRACE_DEV_VIRTIO_BLK: UInt16 = 12_u16
pub const TRACE_DEV_VIRTIO_NET: UInt16 = 13_u16
pub const TRACE_DEV_VIRTIO_VGA: UInt16 = 14_u16
pub const TRACE_DEV_VIRTIO_INPUT: UInt16 = 15_u16
pub const TRACE_DEV_VIRTIO_BALLOON: UInt16 = 16_u16
pub const TRACE_DEV_VIRTIO_RNG: UInt16 = 17_u16
pub const TRACE_DEV_VIRTIO_CHANNEL: UInt16 = 18_u16
pub const TRACE_DEV_MMIO: UInt16 = 19_u16
pub const TRACE_DEV_XHCI: UInt16 = 20_u16
pub const TRACE_DEV_NVME: UInt16 = 21_u16
pub const TRACE_DEV_PCI: UInt16 = 22_u16
pub const TRACE_DEV_HELIOS_GPU: UInt16 = 23_u16
pub const TRACE_DEV_OTHER: UInt16 = 24_u16

# Sanitized numeric trace op kinds
pub const TRACE_OP_NONE: UInt16 = 0_u16
pub const TRACE_OP_MMIO_READ: UInt16 = 1_u16
pub const TRACE_OP_MMIO_WRITE: UInt16 = 2_u16
pub const TRACE_OP_STATUS: UInt16 = 3_u16
pub const TRACE_OP_IRQ: UInt16 = 4_u16
pub const TRACE_OP_BAR_RELOC: UInt16 = 5_u16
pub const TRACE_OP_MSIX_W: UInt16 = 6_u16
pub const TRACE_OP_UNMAPPED_R: UInt16 = 7_u16
pub const TRACE_OP_UNMAPPED_W: UInt16 = 8_u16
pub const TRACE_OP_ACTIVATE_ERR: UInt16 = 9_u16
pub const TRACE_OP_RESET: UInt16 = 10_u16
pub const TRACE_OP_OTHER: UInt16 = 11_u16

# Formally verified TTL clamp into [60, 7200] seconds
pub verified total def clamp_trace_ttl_sec(ttl_sec: UInt64) -> res: UInt64
  ensures res >= 60 && res <= 7200

  if ttl_sec < 60
    60
  else
    if ttl_sec > 7200
      7200
    else
      ttl_sec
    end
  end
end

pub def trace_dev_name_to_id(dev: StrView) -> UInt16
  if dev == "vmm"
    TRACE_DEV_VMM
  elsif dev == "pci-ecam"
    TRACE_DEV_PCI_ECAM
  elsif dev == "pflash"
    TRACE_DEV_PFLASH
  elsif dev == "hpet"
    TRACE_DEV_HPET
  elsif dev == "ahci"
    TRACE_DEV_AHCI
  elsif dev == "ich9-hda"
    TRACE_DEV_ICH9_HDA
  elsif dev == "tpm-crb"
    TRACE_DEV_TPM_CRB
  elsif dev == "framebuffer"
    TRACE_DEV_FRAMEBUFFER
  elsif dev == "bochs-vbe" || dev == "bochs-msix"
    TRACE_DEV_BOCHS_VBE
  elsif dev == "ivshmem"
    TRACE_DEV_IVSHMEM
  elsif dev == "msix-table"
    TRACE_DEV_MSIX_TABLE
  elsif dev == "virtio-vsock"
    TRACE_DEV_VIRTIO_VSOCK
  elsif dev.starts_with?("virtio-blk")
    TRACE_DEV_VIRTIO_BLK
  elsif dev.starts_with?("virtio-net")
    TRACE_DEV_VIRTIO_NET
  elsif dev == "virtio-vga" || dev.starts_with?("virtio-gpu")
    TRACE_DEV_VIRTIO_VGA
  elsif dev.starts_with?("virtio-input") || dev.starts_with?("virtio-kbd") || dev.starts_with?("virtio-tablet")
    TRACE_DEV_VIRTIO_INPUT
  elsif dev.starts_with?("virtio-balloon")
    TRACE_DEV_VIRTIO_BALLOON
  elsif dev.starts_with?("virtio-rng")
    TRACE_DEV_VIRTIO_RNG
  elsif dev.starts_with?("virtio-serial") || dev.starts_with?("virtio-console") || dev.starts_with?("virtio-channel")
    TRACE_DEV_VIRTIO_CHANNEL
  elsif dev == "mmio"
    TRACE_DEV_MMIO
  elsif dev == "xhci" || dev == "qemu-xhci" || dev == "xhci-msix"
    TRACE_DEV_XHCI
  elsif dev == "nvme"
    TRACE_DEV_NVME
  elsif dev == "pci"
    TRACE_DEV_PCI
  elsif dev.starts_with?("helios-")
    TRACE_DEV_HELIOS_GPU
  else
    TRACE_DEV_OTHER
  end
end

pub def trace_dev_id_to_name(dev_id: UInt16) -> StrView
  if dev_id == TRACE_DEV_VMM
    "vmm"
  elsif dev_id == TRACE_DEV_PCI_ECAM
    "pci-ecam"
  elsif dev_id == TRACE_DEV_PFLASH
    "pflash"
  elsif dev_id == TRACE_DEV_HPET
    "hpet"
  elsif dev_id == TRACE_DEV_AHCI
    "ahci"
  elsif dev_id == TRACE_DEV_ICH9_HDA
    "ich9-hda"
  elsif dev_id == TRACE_DEV_TPM_CRB
    "tpm-crb"
  elsif dev_id == TRACE_DEV_FRAMEBUFFER
    "framebuffer"
  elsif dev_id == TRACE_DEV_BOCHS_VBE
    "bochs-vbe"
  elsif dev_id == TRACE_DEV_IVSHMEM
    "ivshmem"
  elsif dev_id == TRACE_DEV_MSIX_TABLE
    "msix-table"
  elsif dev_id == TRACE_DEV_VIRTIO_VSOCK
    "virtio-vsock"
  elsif dev_id == TRACE_DEV_VIRTIO_BLK
    "virtio-blk"
  elsif dev_id == TRACE_DEV_VIRTIO_NET
    "virtio-net"
  elsif dev_id == TRACE_DEV_VIRTIO_VGA
    "virtio-vga"
  elsif dev_id == TRACE_DEV_VIRTIO_INPUT
    "virtio-input"
  elsif dev_id == TRACE_DEV_VIRTIO_BALLOON
    "virtio-balloon"
  elsif dev_id == TRACE_DEV_VIRTIO_RNG
    "virtio-rng"
  elsif dev_id == TRACE_DEV_VIRTIO_CHANNEL
    "virtio-channel"
  elsif dev_id == TRACE_DEV_MMIO
    "mmio"
  elsif dev_id == TRACE_DEV_XHCI
    "xhci"
  elsif dev_id == TRACE_DEV_NVME
    "nvme"
  elsif dev_id == TRACE_DEV_PCI
    "pci"
  elsif dev_id == TRACE_DEV_HELIOS_GPU
    "helios-gpu"
  else
    "other"
  end
end

pub def trace_op_name_to_id(kind: StrView) -> UInt16
  if kind == "mmio_r" || kind == "mmio_read"
    TRACE_OP_MMIO_READ
  elsif kind == "mmio_w" || kind == "mmio_write" || kind == "w"
    TRACE_OP_MMIO_WRITE
  elsif kind == "status"
    TRACE_OP_STATUS
  elsif kind == "irq"
    TRACE_OP_IRQ
  elsif kind == "bar_reloc"
    TRACE_OP_BAR_RELOC
  elsif kind == "msix_w"
    TRACE_OP_MSIX_W
  elsif kind == "unmapped_r"
    TRACE_OP_UNMAPPED_R
  elsif kind == "unmapped_w"
    TRACE_OP_UNMAPPED_W
  elsif kind == "activate_err"
    TRACE_OP_ACTIVATE_ERR
  elsif kind == "reset"
    TRACE_OP_RESET
  else
    TRACE_OP_OTHER
  end
end

pub def trace_op_id_to_name(op_id: UInt16) -> StrView
  if op_id == TRACE_OP_MMIO_READ
    "mmio_read"
  elsif op_id == TRACE_OP_MMIO_WRITE
    "mmio_write"
  elsif op_id == TRACE_OP_STATUS
    "status"
  elsif op_id == TRACE_OP_IRQ
    "irq"
  elsif op_id == TRACE_OP_BAR_RELOC
    "bar_reloc"
  elsif op_id == TRACE_OP_MSIX_W
    "msix_w"
  elsif op_id == TRACE_OP_UNMAPPED_R
    "unmapped_r"
  elsif op_id == TRACE_OP_UNMAPPED_W
    "unmapped_w"
  elsif op_id == TRACE_OP_ACTIVATE_ERR
    "activate_err"
  elsif op_id == TRACE_OP_RESET
    "reset"
  else
    "event"
  end
end

# Pure value-type fixed-size ring entry (zero heap pointers, zero String allocs in hot path!)
pub struct TraceRingEntry
  seq: UInt64
  ts_ms: UInt64
  dev_id: UInt16
  op_id: UInt16
  aux: UInt32
  offset: UInt64
  value: UInt64
end

impl TraceRingEntry
  pub def empty -> TraceRingEntry
    TraceRingEntry.new(
      seq: 0_u64,
      ts_ms: 0_u64,
      dev_id: TRACE_DEV_OTHER,
      op_id: TRACE_OP_NONE,
      aux: 0_u32,
      offset: 0_u64,
      value: 0_u64
    )
  end

  pub def to_json -> String
    dev_str = trace_dev_id_to_name(@dev_id)
    op_str = trace_op_id_to_name(@op_id)
    jb = json.JsonBuilder.object
    jb.kv_i64!("seq", @seq.to_int)
    jb.kv_i64!("timestamp_ms", @ts_ms.to_int)
    jb.kv_i64!("ts_ms", @ts_ms.to_int)
    jb.kv_str!("device_kind", dev_str)
    jb.kv_str!("dev", dev_str)
    jb.kv_str!("kind", op_str)
    jb.kv_i64!("offset", @offset.to_int)
    jb.kv_i64!("value", @value.to_int)
    jb.kv_i64!("aux", @aux.to_int)
    jb.finish_object!
  end
end

pub struct DebugTraceEvent
  seq: UInt64
  ts_ms: UInt64
  dev: String
  kind: String
  a: UInt64
  b: UInt64
  c: UInt64
end

impl DebugTraceEvent
  pub def to_json -> String
    jb = json.JsonBuilder.object
    jb.kv_i64!("seq", @seq.to_int)
    jb.kv_i64!("ts_ms", @ts_ms.to_int)
    jb.kv_str!("dev", @dev)
    jb.kv_str!("kind", @kind)
    jb.kv_i64!("a", @a.to_int)
    jb.kv_i64!("b", @b.to_int)
    jb.kv_i64!("c", @c.to_int)
    jb.finish_object!
  end

  pub def to_sanitized_entry_json -> String
    jb = json.JsonBuilder.object
    jb.kv_i64!("seq", @seq.to_int)
    jb.kv_i64!("timestamp_ms", @ts_ms.to_int)
    jb.kv_i64!("ts_ms", @ts_ms.to_int)
    jb.kv_str!("device_kind", @dev)
    jb.kv_str!("dev", @dev)
    jb.kv_str!("kind", @kind)
    jb.kv_i64!("offset", @a.to_int)
    jb.kv_i64!("value", @b.to_int)
    jb.kv_i64!("aux", @c.to_int)
    jb.finish_object!
  end
end

pub struct DebugDeviceStats
  name: String
  reads: UInt64
  writes: UInt64
  irqs: UInt64
  errors: UInt64
  last_err_code: UInt64
  last_status: UInt64
  last_off: UInt64
  last_val: UInt64
  last_ts_ms: UInt64
end

impl DebugDeviceStats
  pub def to_json -> String
    jb = json.JsonBuilder.object
    jb.kv_str!("name", @name)
    jb.kv_i64!("reads", @reads.to_int)
    jb.kv_i64!("writes", @writes.to_int)
    jb.kv_i64!("irqs", @irqs.to_int)
    jb.kv_i64!("errors", @errors.to_int)
    jb.kv_i64!("last_err_code", @last_err_code.to_int)
    jb.kv_i64!("last_status", @last_status.to_int)
    jb.kv_i64!("last_off", @last_off.to_int)
    jb.kv_i64!("last_val", @last_val.to_int)
    jb.kv_i64!("last_ts_ms", @last_ts_ms.to_int)
    jb.finish_object!
  end
end

pub struct DebugTracer
  start_ns: Int64
  ring: Array[DebugTraceEvent]
  ring_head: UInt64
  total_events: UInt64
  reset_snapshot: Array[DebugTraceEvent]
  reset_count: UInt64
  last_reset_reason: String
  unmapped_mmio_count: UInt64
  last_unmapped_addr: UInt64
  devices: Array[DebugDeviceStats]
  trace_enabled: Bool
  trace_ttl_sec: UInt32
  trace_deadline_ns: Int64
  trace_ring: Array[TraceRingEntry]
  trace_head: UInt64
  trace_count: UInt64
  trace_seq: UInt64
  trace_dropped: UInt64
end

impl DebugTracer
  pub def create -> DebugTracer
    DebugTracer.new(
      start_ns: Clock.monotonic_ns,
      ring: Array[DebugTraceEvent].new,
      ring_head: 0_u64,
      total_events: 0_u64,
      reset_snapshot: Array[DebugTraceEvent].new,
      reset_count: 0_u64,
      last_reset_reason: "".to_string,
      unmapped_mmio_count: 0_u64,
      last_unmapped_addr: 0_u64,
      devices: Array[DebugDeviceStats].new,
      trace_enabled: false,
      trace_ttl_sec: 0_u32,
      trace_deadline_ns: 0,
      trace_ring: Array[TraceRingEntry].new,
      trace_head: 0_u64,
      trace_count: 0_u64,
      trace_seq: 0_u64,
      trace_dropped: 0_u64
    )
  end

  def elapsed_ms -> UInt64
    now = Clock.monotonic_ns
    if now > @start_ns
      ((now - @start_ns) / 1_000_000).to_u64
    else
      0_u64
    end
  end

  pub def poll_trace_expiry_at!(now_ns: Int64) -> Bool
    if @trace_enabled && @trace_deadline_ns > 0 && now_ns >= @trace_deadline_ns
      @trace_enabled = false
      @trace_deadline_ns = 0
      return true
    end
    false
  end

  pub def poll_trace_expiry! -> Bool
    poll_trace_expiry_at!(Clock.monotonic_ns)
  end

  pub def remaining_sec_at(now_ns: Int64) -> UInt64
    return 0_u64 if !@trace_enabled || @trace_deadline_ns <= 0 || now_ns >= @trace_deadline_ns
    rem_ns = @trace_deadline_ns - now_ns
    secs = ((rem_ns + 999_999_999) / 1_000_000_000).to_u64
    if secs > @trace_ttl_sec.to_u64 then @trace_ttl_sec.to_u64 else secs end
  end

  pub def remaining_sec! -> UInt64
    now = Clock.monotonic_ns
    _ = poll_trace_expiry_at!(now)
    remaining_sec_at(now)
  end

  pub def trace_enabled? -> Bool = @trace_enabled

  # Activates or disables the bounded fixed-size trace ring with a local monotonic TTL watchdog.
  # Pre-allocates TRACE_RING_CAP slots once on enable so hot-path recording performs zero heap growth.
  pub def set_trace_at!(enabled: Bool, ttl_sec: UInt64, now_ns: Int64) -> String
    if enabled
      clamped = clamp_trace_ttl_sec(ttl_sec)
      if @trace_ring.size < TRACE_RING_CAP
        i = @trace_ring.size
        while i < TRACE_RING_CAP
          @trace_ring.push!(TraceRingEntry.empty)
          i += 1_u64
        end
      end
      @trace_head = 0_u64
      @trace_count = 0_u64
      @trace_seq = 0_u64
      @trace_dropped = 0_u64
      @trace_enabled = true
      @trace_ttl_sec = clamped.to_u32
      @trace_deadline_ns = now_ns + (clamped.to_int * 1_000_000_000)
    else
      @trace_enabled = false
      @trace_ttl_sec = 0_u32
      @trace_deadline_ns = 0
    end
    rem = remaining_sec_at(now_ns)
    jb = json.JsonBuilder.object
    jb.kv_bool!("enabled", @trace_enabled)
    jb.kv_i64!("ttl_sec", @trace_ttl_sec.to_int)
    jb.kv_i64!("remaining_sec", rem.to_int)
    jb.finish_object!
  end

  pub def set_trace!(enabled: Bool, ttl_sec: UInt64 = DEBUG_TRACE_TTL_DEFAULT_SEC) -> String
    set_trace_at!(enabled, ttl_sec, Clock.monotonic_ns)
  end

  # Hot-path zero-alloc fixed-ring write (pure value-type overwrite, auto-disables on monotonic expiry).
  def push_trace_entry!(dev: StrView, op_id: UInt16, offset: UInt64, value: UInt64, aux: UInt32)
    return unless @trace_enabled
    now_ns = Clock.monotonic_ns
    if @trace_deadline_ns > 0 && now_ns >= @trace_deadline_ns
      @trace_enabled = false
      @trace_deadline_ns = 0
      return
    end
    return if @trace_ring.size < TRACE_RING_CAP
    ts = if now_ns > @start_ns then ((now_ns - @start_ns) / 1_000_000).to_u64 else 0_u64 end
    @trace_seq += 1_u64
    @trace_ring[@trace_head] = TraceRingEntry.new(
      seq: @trace_seq,
      ts_ms: ts,
      dev_id: trace_dev_name_to_id(dev),
      op_id: op_id,
      aux: aux,
      offset: offset,
      value: value
    )
    @trace_head = (@trace_head + 1_u64) % TRACE_RING_CAP
    if @trace_count < TRACE_RING_CAP
      @trace_count += 1_u64
    else
      @trace_dropped += 1_u64
    end
  end

  def find_or_add_device!(name: StrView) -> UInt64
    i = 0_u64
    while i < @devices.size
      if @devices[i].name == name
        return i
      end
      i += 1_u64
    end
    idx = @devices.size
    @devices.push!(DebugDeviceStats.new(
      name: name.to_string,
      reads: 0_u64,
      writes: 0_u64,
      irqs: 0_u64,
      errors: 0_u64,
      last_err_code: 0_u64,
      last_status: 0_u64,
      last_off: 0_u64,
      last_val: 0_u64,
      last_ts_ms: 0_u64
    ))
    idx
  end

  pub def record!(dev: StrView, kind: StrView, a: UInt64, b: UInt64, c: UInt64)
    @total_events += 1_u64
    ev = DebugTraceEvent.new(
      seq: @total_events,
      ts_ms: elapsed_ms,
      dev: dev.to_string,
      kind: kind.to_string,
      a: a,
      b: b,
      c: c
    )
    if @ring.size < DEBUG_RING_CAP
      @ring.push!(take ev)
    else
      @ring[@ring_head] = take ev
      @ring_head = (@ring_head + 1_u64) % DEBUG_RING_CAP
    end
    if @trace_enabled
      push_trace_entry!(dev, trace_op_name_to_id(kind), a, b, (c & 0xFFFFFFFF_u64).to_u32)
    end
  end

  pub def record_mmio_read!(dev: StrView, off: UInt64, val: UInt64)
    idx = find_or_add_device!(dev)
    @devices[idx].reads += 1_u64
    @devices[idx].last_off = off
    @devices[idx].last_val = val
    @devices[idx].last_ts_ms = elapsed_ms
    if @trace_enabled
      push_trace_entry!(dev, TRACE_OP_MMIO_READ, off, val, 0_u32)
    end
  end

  pub def record_mmio_write!(dev: StrView, off: UInt64, val: UInt64)
    idx = find_or_add_device!(dev)
    @devices[idx].writes += 1_u64
    @devices[idx].last_off = off
    @devices[idx].last_val = val
    if off == 0x14_u64
      @devices[idx].last_status = val & 0xFF_u64
    end
    @devices[idx].last_ts_ms = elapsed_ms
    if @trace_enabled
      push_trace_entry!(dev, TRACE_OP_MMIO_WRITE, off, val, 0_u32)
    end
  end

  pub def record_irq!(dev: StrView, vec: UInt64)
    idx = find_or_add_device!(dev)
    @devices[idx].irqs += 1_u64
    @devices[idx].last_ts_ms = elapsed_ms
    if @trace_enabled
      push_trace_entry!(dev, TRACE_OP_IRQ, vec, 1_u64, 0_u32)
    end
  end

  pub def record_device_error!(dev: StrView, kind: StrView, off: UInt64, val: UInt64, err_code: UInt64)
    idx = find_or_add_device!(dev)
    @devices[idx].errors += 1_u64
    @devices[idx].last_err_code = err_code
    @devices[idx].last_ts_ms = elapsed_ms
    record!(dev, kind, off, val, err_code)
  end

  pub def record_unmapped!(is_write: Bool, addr: UInt64, val: UInt64)
    @unmapped_mmio_count += 1_u64
    @last_unmapped_addr = addr
    if @unmapped_mmio_count <= 32_u64 || (@unmapped_mmio_count % 64_u64) == 0_u64
      k = if is_write then "unmapped_w" else "unmapped_r" end
      record!("mmio", k, addr, val, @unmapped_mmio_count)
    elsif @trace_enabled
      op = if is_write then TRACE_OP_UNMAPPED_W else TRACE_OP_UNMAPPED_R end
      push_trace_entry!("mmio", op, addr, val, (@unmapped_mmio_count & 0xFFFFFFFF_u64).to_u32)
    end
  end

  def ordered_tail(limit: UInt64) -> Array[DebugTraceEvent]
    out = Array[DebugTraceEvent].new
    n = @ring.size
    return out if n == 0_u64
    want = if limit == 0_u64 || limit > n then n else limit end
    start = if n < DEBUG_RING_CAP
      n - want
    else
      (@ring_head + DEBUG_RING_CAP - want) % DEBUG_RING_CAP
    end
    i = 0_u64
    while i < want
      idx = (start + i) % n
      e = @ring[idx]
      out.push!(DebugTraceEvent.new(
        seq: e.seq, ts_ms: e.ts_ms, dev: e.dev.to_string, kind: e.kind.to_string,
        a: e.a, b: e.b, c: e.c
      ))
      i += 1_u64
    end
    out
  end

  def ordered_trace_ring_tail(limit: UInt64) -> Array[TraceRingEntry]
    out = Array[TraceRingEntry].new
    n = @trace_count
    return out if n == 0_u64 || @trace_ring.size < TRACE_RING_CAP
    cap_lim = if limit == 0_u64 || limit > TRACE_TAIL_MAX_LIMIT then TRACE_TAIL_MAX_LIMIT else limit end
    want = if cap_lim > n then n else cap_lim end
    start = if n < TRACE_RING_CAP
      n - want
    else
      (@trace_head + TRACE_RING_CAP - want) % TRACE_RING_CAP
    end
    i = 0_u64
    while i < want
      idx = (start + i) % TRACE_RING_CAP
      out.push!(@trace_ring[idx])
      i += 1_u64
    end
    out
  end

  pub def snapshot_before_reset!(reason: StrView)
    record!("vmm", "reset", @reset_count + 1_u64, @unmapped_mmio_count, @last_unmapped_addr)
    @reset_count += 1_u64
    @last_reset_reason = reason.to_string
    @reset_snapshot = ordered_tail(64_u64)
  end

  pub def trace_tail_json(limit: UInt64) -> String
    rem = remaining_sec!
    events = ordered_tail(limit)
    ev_arr = json.JsonArrayBuilder.new
    i = 0_u64
    while i < events.size
      ev_arr.push_raw!(events[i].to_json)
      i += 1_u64
    end

    entries_arr = json.JsonArrayBuilder.new
    if @trace_count > 0_u64
      ring_entries = ordered_trace_ring_tail(limit)
      ri = 0_u64
      while ri < ring_entries.size
        entries_arr.push_raw!(ring_entries[ri].to_json)
        ri += 1_u64
      end
    else
      ei = 0_u64
      while ei < events.size
        entries_arr.push_raw!(events[ei].to_sanitized_entry_json)
        ei += 1_u64
      end
    end

    jb = json.JsonBuilder.object
    jb.kv_bool!("enabled", @trace_enabled)
    jb.kv_i64!("remaining_sec", rem.to_int)
    jb.kv_i64!("dropped", @trace_dropped.to_int)
    jb.kv_raw!("entries", entries_arr.finish!)
    jb.kv_i64!("total_events", @total_events.to_int)
    jb.kv_i64!("reset_count", @reset_count.to_int)
    jb.kv_i64!("unmapped_mmio_count", @unmapped_mmio_count.to_int)
    jb.kv_i64!("last_unmapped_addr", @last_unmapped_addr.to_int)
    jb.kv_i64!("count", events.size.to_int)
    jb.kv_raw!("events", ev_arr.finish!)
    jb.finish_object!
  end

  pub def reset_snapshot_json -> String
    arr = json.JsonArrayBuilder.new
    i = 0_u64
    while i < @reset_snapshot.size
      arr.push_raw!(@reset_snapshot[i].to_json)
      i += 1_u64
    end
    jb = json.JsonBuilder.object
    jb.kv_i64!("reset_count", @reset_count.to_int)
    jb.kv_str!("last_reset_reason", @last_reset_reason)
    jb.kv_i64!("unmapped_mmio_count", @unmapped_mmio_count.to_int)
    jb.kv_i64!("last_unmapped_addr", @last_unmapped_addr.to_int)
    jb.kv_i64!("count", @reset_snapshot.size.to_int)
    jb.kv_raw!("events", arr.finish!)
    jb.finish_object!
  end

  pub def devices_json -> String
    arr = json.JsonArrayBuilder.new
    i = 0_u64
    while i < @devices.size
      arr.push_raw!(@devices[i].to_json)
      i += 1_u64
    end
    jb = json.JsonBuilder.object
    jb.kv_i64!("uptime_ms", elapsed_ms.to_int)
    jb.kv_i64!("reset_count", @reset_count.to_int)
    jb.kv_i64!("unmapped_mmio_count", @unmapped_mmio_count.to_int)
    jb.kv_i64!("last_unmapped_addr", @last_unmapped_addr.to_int)
    jb.kv_raw!("devices", arr.finish!)
    jb.finish_object!
  end
end
