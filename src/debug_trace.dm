# Hyperion — Native VM Lifecycle & Device Debug Tracer
#
# Zero-external-dependency, O(1) bounded circular trace buffer for diagnosing
# VM boot hangs, PCI BAR relocations, VirtIO driver init/status transitions,
# unmapped MMIO accesses, IRQ/MSI-X delivery, and pre-reset/BSOD snapshots
# live via HyperionCtl (`vm.debug.trace_tail`, `vm.debug.devices`, `vm.debug.reset_snapshot`).

module HyperionDebugTrace

import std.data.json as json
import std.os.time
import kvm_abi

pub const DEBUG_RING_CAP: UInt64 = 256_u64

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
end

pub struct DebugDeviceStats
  name: String
  reads: UInt64
  writes: UInt64
  irqs: UInt64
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
      devices: Array[DebugDeviceStats].new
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
  end

  pub def record_mmio_read!(dev: StrView, off: UInt64, val: UInt64)
    idx = find_or_add_device!(dev)
    @devices[idx].reads += 1_u64
    @devices[idx].last_off = off
    @devices[idx].last_val = val
    @devices[idx].last_ts_ms = elapsed_ms
  end

  pub def record_mmio_write!(dev: StrView, off: UInt64, val: UInt64)
    idx = find_or_add_device!(dev)
    @devices[idx].writes += 1_u64
    @devices[idx].last_off = off
    @devices[idx].last_val = val
    @devices[idx].last_ts_ms = elapsed_ms
  end

  pub def record_irq!(dev: StrView, vec: UInt64)
    idx = find_or_add_device!(dev)
    @devices[idx].irqs += 1_u64
    @devices[idx].last_ts_ms = elapsed_ms
  end

  pub def record_unmapped!(is_write: Bool, addr: UInt64, val: UInt64)
    @unmapped_mmio_count += 1_u64
    @last_unmapped_addr = addr
    if @unmapped_mmio_count <= 32_u64 || (@unmapped_mmio_count % 64_u64) == 0_u64
      k = if is_write then "unmapped_w" else "unmapped_r" end
      record!("mmio", k, addr, val, @unmapped_mmio_count)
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

  pub def snapshot_before_reset!(reason: StrView)
    record!("vmm", "reset", @reset_count + 1_u64, @unmapped_mmio_count, @last_unmapped_addr)
    @reset_count += 1_u64
    @last_reset_reason = reason.to_string
    @reset_snapshot = ordered_tail(64_u64)
  end

  pub def trace_tail_json(limit: UInt64) -> String
    events = ordered_tail(limit)
    arr = json.JsonArrayBuilder.new
    i = 0_u64
    while i < events.size
      arr.push_raw!(events[i].to_json)
      i += 1_u64
    end
    jb = json.JsonBuilder.object
    jb.kv_i64!("total_events", @total_events.to_int)
    jb.kv_i64!("reset_count", @reset_count.to_int)
    jb.kv_i64!("unmapped_mmio_count", @unmapped_mmio_count.to_int)
    jb.kv_i64!("last_unmapped_addr", @last_unmapped_addr.to_int)
    jb.kv_i64!("count", events.size.to_int)
    jb.kv_raw!("events", arr.finish!)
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
