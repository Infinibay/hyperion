# Hyperion — Pure Demantoid Debugging, Observability & Forensics Subsystem
#
# Implements Stage 1 Observability features:
# - OBS-01: Deterministic I/O Event Recorder & Tamper-Evident Forensic Rollback Log.
# - OBS-02: GDB Remote Serial Protocol (RSP) Packet Parser/Encoder (`$...#cc` verified)
#   and ELF64 Guest Crash Dump (`ET_CORE`) Header Builder.
# - OBS-03: Native Structured Telemetry (Prometheus Exposition Exporter + VM-Exit
#   Latency Histogram Profiler).
# - OBS-04: Multiplexed Serial Console & Persistent Early-Boot Circular Ring Buffer
#   (formally verified wrap-around index arithmetic).
# - OBS-05: Selective Boundary VMI Hook Registry (strictly gated to `AgentSandbox`
#   profile, hard-denied under `Confidential` Zero-Trust Host profile).

module HyperionObservability

import std.crypto as crypto
import confidential

# ============================================================================
# Formally Verified Observability, Ring Buffer, RSP & ELF64 Kernels (`dm verify`)
# ============================================================================

pub verified total def ring_next_index(idx: UInt64, cap: UInt64) -> res: UInt64
  requires cap >= 1 && cap <= 1048576
  requires idx < cap
  ensures  res < cap && res == (idx + 1) % cap

  (idx + 1_u64) % cap
end

pub verified total def ring_read_index(head: UInt64, offset: UInt64, cap: UInt64) -> res: UInt64
  requires cap >= 1 && cap <= 1048576
  requires head < cap && offset < cap
  ensures  res < cap && res == (head + offset) % cap

  (head + offset) % cap
end

pub verified total def ring_new_len(len: UInt64, cap: UInt64) -> res: UInt64
  requires cap >= 1 && cap <= 1048576
  requires len <= cap
  ensures  res <= cap
  ensures  (len < cap ==> res == len + 1)
  ensures  (len == cap ==> res == cap)

  if len < cap
    len + 1_u64
  else
    cap
  end
end

pub verified total def rsp_checksum_mod256(sum: UInt64) -> res: UInt64
  ensures res < 256 && res == sum % 256

  sum % 256_u64
end

pub verified total def elf64_phdr_end_offset(phnum: UInt64) -> res: UInt64
  requires phnum <= 1024
  ensures  res == 64 + phnum * 56 && res <= 57408

  64_u64 + phnum * 56_u64
end

pub verified total def elf64_dump_header_size(phnum: UInt64, note_size: UInt64) -> res: UInt64
  requires phnum <= 1024 && note_size <= 1048576
  ensures  res == 64 + phnum * 56 + note_size

  64_u64 + phnum * 56_u64 + note_size
end

pub verified total def vmexit_histogram_bucket(latency_ns: UInt64) -> res: UInt64
  ensures res <= 7
  ensures (latency_ns < 1000 ==> res == 0)
  ensures (latency_ns >= 1000000 ==> res == 7)

  if latency_ns < 1000_u64
    0_u64
  elsif latency_ns < 5000_u64
    1_u64
  elsif latency_ns < 10000_u64
    2_u64
  elsif latency_ns < 50000_u64
    3_u64
  elsif latency_ns < 100000_u64
    4_u64
  elsif latency_ns < 500000_u64
    5_u64
  elsif latency_ns < 1000000_u64
    6_u64
  else
    7_u64
  end
end

# ============================================================================
# OBS-01: Deterministic I/O Event Recorder & Forensic Rollback Log
# ============================================================================

pub enum IoEventKind = PioRead | PioWrite | MmioRead | MmioWrite | IrqInject | RngSample | ClockRead | VirtioKick

def io_event_kind_code(kind: IoEventKind) -> UInt8
  match kind
    when IoEventKind::PioRead    then 1_u8
    when IoEventKind::PioWrite   then 2_u8
    when IoEventKind::MmioRead   then 3_u8
    when IoEventKind::MmioWrite  then 4_u8
    when IoEventKind::IrqInject  then 5_u8
    when IoEventKind::RngSample  then 6_u8
    when IoEventKind::ClockRead  then 7_u8
    when IoEventKind::VirtioKick then 8_u8
  end
end

pub struct IoEvent
  seq: UInt64
  vcpu_id: UInt32
  timestamp_ns: UInt64
  kind: IoEventKind
  addr: UInt64
  size: UInt32
  value: UInt64
  prev_hash: FixedArray[UInt8, 32]
  event_hash: FixedArray[UInt8, 32]
end

pub struct ForensicCheckpoint
  checkpoint_id: UInt32
  label: String
  event_seq: UInt64
  chain_hash: FixedArray[UInt8, 32]
end

def hash_u64_le!(mut h: crypto.Sha256Hasher, v: UInt64)
  h.update_byte!((v & 0xFF_u64).to_u8)
  h.update_byte!(((v >> 8_u64) & 0xFF_u64).to_u8)
  h.update_byte!(((v >> 16_u64) & 0xFF_u64).to_u8)
  h.update_byte!(((v >> 24_u64) & 0xFF_u64).to_u8)
  h.update_byte!(((v >> 32_u64) & 0xFF_u64).to_u8)
  h.update_byte!(((v >> 40_u64) & 0xFF_u64).to_u8)
  h.update_byte!(((v >> 48_u64) & 0xFF_u64).to_u8)
  h.update_byte!(((v >> 56_u64) & 0xFF_u64).to_u8)
end

def compute_io_event_hash(
  prev_hash: FixedArray[UInt8, 32],
  seq: UInt64,
  vcpu_id: UInt32,
  timestamp_ns: UInt64,
  kind: IoEventKind,
  addr: UInt64,
  size: UInt32,
  value: UInt64
) -> FixedArray[UInt8, 32]
  h = crypto.Sha256Hasher.new
  i = 0_u64
  while i < 32_u64
    h.update_byte!(prev_hash[i])
    i += 1_u64
  end
  hash_u64_le!(mut h, seq)
  hash_u64_le!(mut h, vcpu_id.to_u64)
  hash_u64_le!(mut h, timestamp_ns)
  h.update_byte!(io_event_kind_code(kind))
  hash_u64_le!(mut h, addr)
  hash_u64_le!(mut h, size.to_u64)
  hash_u64_le!(mut h, value)
  h.finalize
end

pub struct DeterministicIoRecorder
  events: Array[IoEvent]
  checkpoints: Array[ForensicCheckpoint]
  chain_hash: FixedArray[UInt8, 32]
  replay_cursor: UInt64
  next_checkpoint_id: UInt32
end

impl DeterministicIoRecorder
  pub def create -> DeterministicIoRecorder
    ch: FixedArray[UInt8, 32] = FixedArray.filled(0_u8)
    DeterministicIoRecorder.new(
      events: Array[IoEvent].new,
      checkpoints: Array[ForensicCheckpoint].new,
      chain_hash: ch,
      replay_cursor: 0_u64,
      next_checkpoint_id: 1_u32
    )
  end

  pub def record!(
    vcpu_id: UInt32,
    timestamp_ns: UInt64,
    kind: IoEventKind,
    addr: UInt64,
    size: UInt32,
    value: UInt64
  ) -> UInt64
    seq = @events.size + 1_u64
    prev = @chain_hash
    ehash = compute_io_event_hash(prev, seq, vcpu_id, timestamp_ns, kind, addr, size, value)
    @events.push!(IoEvent.new(
      seq: seq,
      vcpu_id: vcpu_id,
      timestamp_ns: timestamp_ns,
      kind: kind,
      addr: addr,
      size: size,
      value: value,
      prev_hash: prev,
      event_hash: ehash
    ))
    @chain_hash = ehash
    seq
  end

  pub def create_checkpoint!(label: StrView) -> UInt32
    cid = @next_checkpoint_id
    @next_checkpoint_id += 1_u32
    @checkpoints.push!(ForensicCheckpoint.new(
      checkpoint_id: cid,
      label: label.to_string,
      event_seq: @events.size,
      chain_hash: @chain_hash
    ))
    cid
  end

  pub def rollback_to_checkpoint!(checkpoint_id: UInt32) -> Result[UInt64, String]
    i = 0_u64
    while i < @checkpoints.size
      cp = @checkpoints[i]
      if cp.checkpoint_id == checkpoint_id
        # Rebuild truncated event list up to cp.event_seq
        kept = Array[IoEvent].new
        k = 0_u64
        while k < cp.event_seq && k < @events.size
          kept.push!(@events[k])
          k += 1_u64
        end
        @events = kept
        @chain_hash = cp.chain_hash
        @replay_cursor = 0_u64
        return Ok(cp.event_seq)
      end
      i += 1_u64
    end
    Err("forensic checkpoint #{checkpoint_id} not found")
  end

def zero_hash32 -> FixedArray[UInt8, 32]
  z: FixedArray[UInt8, 32] = FixedArray.filled(0_u8)
  z
end

  pub def verify_chain? -> Bool
    expected_prev = zero_hash32
    i = 0_u64
    while i < @events.size
      ev = @events[i]
      return false if ev.seq != i + 1_u64
      return false if !crypto.ct_eq_fixed32?(ev.prev_hash, expected_prev)
      recomputed = compute_io_event_hash(
        ev.prev_hash, ev.seq, ev.vcpu_id, ev.timestamp_ns, ev.kind, ev.addr, ev.size, ev.value
      )
      return false if !crypto.ct_eq_fixed32?(ev.event_hash, recomputed)
      expected_prev = ev.event_hash
      i += 1_u64
    end
    crypto.ct_eq_fixed32?(@chain_hash, expected_prev)
  end

  pub def reset_replay!
    @replay_cursor = 0_u64
  end

  pub def replay_next! -> Option[IoEvent]
    return None if @replay_cursor >= @events.size
    ev = @events[@replay_cursor]
    @replay_cursor += 1_u64
    Some(ev)
  end
end

# ============================================================================
# OBS-02: GDB Remote Serial Protocol (RSP) Codec & ELF64 Crash Dump Builder
# ============================================================================

def nibble_to_hex(n: UInt8) -> UInt8
  if n < 10_u8
    48_u8 + n
  else
    87_u8 + n # 'a' - 10
  end
end

def hex_to_nibble(b: UInt8) -> Option[UInt8]
  if b >= 48_u8 && b <= 57_u8
    Some(b - 48_u8)
  elsif b >= 97_u8 && b <= 102_u8
    Some(b - 87_u8)
  elsif b >= 65_u8 && b <= 70_u8
    Some(b - 55_u8)
  else
    None
  end
end

pub def rsp_checksum(payload: StrView) -> UInt8
  sum = 0_u64
  i = 0
  while i < payload.byte_len
    sum += payload[i].to_u64
    i += 1
  end
  rsp_checksum_mod256(sum).to_u8
end

pub def rsp_encode(payload: StrView) -> String
  csum = rsp_checksum(payload)
  mut out = String.with_capacity(payload.byte_len + 4)
  out.push_byte!(36_u8) # '$'
  out.push_str!(payload)
  out.push_byte!(35_u8) # '#'
  out.push_byte!(nibble_to_hex((csum >> 4_u8) & 0x0F_u8))
  out.push_byte!(nibble_to_hex(csum & 0x0F_u8))
  out
end

pub def rsp_parse(packet: StrView) -> Result[String, String]
  n = packet.byte_len
  if n < 4
    return Err("RSP packet too short")
  end
  if packet[0] != 36_u8 # '$'
    return Err("RSP packet missing '$' prefix")
  end
  if packet[n - 3] != 35_u8 # '#'
    return Err("RSP packet missing '#' checksum delimiter")
  end

  hi = match hex_to_nibble(packet[n - 2])
    when Some(v) then v
    when None    then return Err("invalid high hex nibble in RSP checksum")
  end
  lo = match hex_to_nibble(packet[n - 1])
    when Some(v) then v
    when None    then return Err("invalid low hex nibble in RSP checksum")
  end
  declared = (hi << 4_u8) | lo
  payload = packet.slice_bytes(1, n - 3)
  computed = rsp_checksum(payload)
  if declared != computed
    return Err("RSP checksum mismatch: declared=#{declared} computed=#{computed}")
  end
  Ok(payload.to_string)
end

pub enum GdbCommand = QuerySupported | HaltReason | ReadRegisters | WriteRegisters(String) | ReadMemory(UInt64, UInt64) | Continue | SingleStep | SetBreakpoint(UInt64) | RemoveBreakpoint(UInt64) | Detach | Unknown(String)

def parse_hex_u64(s: StrView) -> Option[UInt64]
  return None if s.byte_len == 0 || s.byte_len > 16
  acc = 0_u64
  i = 0
  while i < s.byte_len
    nib = match hex_to_nibble(s[i])
      when Some(v) then v.to_u64
      when None    then return None
    end
    acc = (acc << 4_u64) | nib
    i += 1
  end
  Some(acc)
end

pub def rsp_decode_command(payload: StrView) -> GdbCommand
  return GdbCommand::Unknown("".to_string) if payload.byte_len == 0
  op = payload[0]
  if op == 63_u8 && payload.byte_len == 1 # '?'
    return GdbCommand::HaltReason
  elsif op == 103_u8 && payload.byte_len == 1 # 'g'
    return GdbCommand::ReadRegisters
  elsif op == 71_u8 # 'G'
    return GdbCommand::WriteRegisters(payload.slice_bytes(1, payload.byte_len).to_string)
  elsif op == 99_u8 && payload.byte_len == 1 # 'c'
    return GdbCommand::Continue
  elsif op == 115_u8 && payload.byte_len == 1 # 's'
    return GdbCommand::SingleStep
  elsif op == 68_u8 && payload.byte_len == 1 # 'D'
    return GdbCommand::Detach
  elsif op == 109_u8 # 'm<addr>,<len>'
    rest = payload.slice_bytes(1, payload.byte_len)
    match rest.find(",")
      when Some(comma)
        a_opt = parse_hex_u64(rest.slice_bytes(0, comma))
        l_opt = parse_hex_u64(rest.slice_bytes(comma + 1, rest.byte_len))
        if a_opt.some? && l_opt.some?
          return GdbCommand::ReadMemory(a_opt.unwrap, l_opt.unwrap)
        end
      when None then nil
    end
  elsif op == 90_u8 || op == 122_u8 # 'Z0,<addr>,<kind>' or 'z0,<addr>,<kind>'
    # Extract address between first and second comma
    match payload.find(",")
      when Some(c1)
        tail = payload.slice_bytes(c1 + 1, payload.byte_len)
        match tail.find(",")
          when Some(c2)
            a_opt = parse_hex_u64(tail.slice_bytes(0, c2))
            if a_opt.some?
              if op == 90_u8
                return GdbCommand::SetBreakpoint(a_opt.unwrap)
              else
                return GdbCommand::RemoveBreakpoint(a_opt.unwrap)
              end
            end
          when None then nil
        end
      when None then nil
    end
  elsif payload.byte_len >= 10 && payload.slice_bytes(0, 10) == "qSupported"
    return GdbCommand::QuerySupported
  end
  GdbCommand::Unknown(payload.to_string)
end

# ELF64 Guest Crash Dump (ET_CORE) Header Builder
pub const ELF_MACHINE_X86_64: UInt16  = 62_u16
pub const ELF_MACHINE_AARCH64: UInt16 = 183_u16
pub const ELF_TYPE_CORE: UInt16       = 4_u16
pub const PT_LOAD: UInt32             = 1_u32
pub const PT_NOTE: UInt32             = 4_u32
pub const PF_R: UInt32                = 4_u32
pub const PF_W: UInt32                = 2_u32
pub const PF_X: UInt32                = 1_u32

def le_push_u16!(mut buf: Array[UInt8], v: UInt16)
  buf.push!((v & 0xFF_u16).to_u8)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
end

def le_push_u32!(mut buf: Array[UInt8], v: UInt32)
  buf.push!((v & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
end

def le_push_u64!(mut buf: Array[UInt8], v: UInt64)
  buf.push!((v & 0xFF_u64).to_u8)
  buf.push!(((v >> 8_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 16_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 24_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 32_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 40_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 48_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 56_u64) & 0xFF_u64).to_u8)
end

pub struct Elf64LoadSegment
  vaddr: UInt64
  paddr: UInt64
  filesz: UInt64
  memsz: UInt64
  flags: UInt32
end

pub struct Elf64CrashDumpBuilder
  machine: UInt16
  segments: Array[Elf64LoadSegment]
  note_bytes: Array[UInt8]
end

impl Elf64CrashDumpBuilder
  pub def create(machine: UInt16 = ELF_MACHINE_X86_64) -> Elf64CrashDumpBuilder
    Elf64CrashDumpBuilder.new(
      machine: machine,
      segments: Array[Elf64LoadSegment].new,
      note_bytes: Array[UInt8].new
    )
  end

  pub def add_ram_segment!(vaddr: UInt64, paddr: UInt64, size: UInt64, flags: UInt32 = PF_R | PF_W | PF_X)
    @segments.push!(Elf64LoadSegment.new(
      vaddr: vaddr,
      paddr: paddr,
      filesz: size,
      memsz: size,
      flags: flags
    ))
  end

  pub def add_note_bytes!(notes: Array[UInt8])
    i = 0_u64
    while i < notes.size
      @note_bytes.push!(notes[i])
      i += 1_u64
    end
  end

  pub def build_header -> Result[Array[UInt8], String]
    has_note = @note_bytes.size > 0_u64
    phnum = @segments.size + (if has_note then 1_u64 else 0_u64 end)
    if phnum > 1024_u64
      return Err("too many ELF64 program headers: #{phnum}")
    end
    if @note_bytes.size > 1_048_576_u64
      return Err("ELF64 PT_NOTE exceeds 1MiB limit")
    end

    note_off = elf64_phdr_end_offset(phnum)
    data_off = elf64_dump_header_size(phnum, @note_bytes.size)

    buf = Array[UInt8].new
    # e_ident[16]: \x7fELF, ELFCLASS64(2), ELFDATA2LSB(1), EV_CURRENT(1), OSABI(0), pad[8]
    buf.push!(0x7F_u8)
    buf.push!(69_u8) # 'E'
    buf.push!(76_u8) # 'L'
    buf.push!(70_u8) # 'F'
    buf.push!(2_u8)  # 64-bit
    buf.push!(1_u8)  # Little-endian
    buf.push!(1_u8)  # ELF version 1
    p = 0_u64
    while p < 9_u64
      buf.push!(0_u8)
      p += 1_u64
    end

    le_push_u16!(mut buf, ELF_TYPE_CORE) # e_type = ET_CORE
    le_push_u16!(mut buf, @machine)      # e_machine
    le_push_u32!(mut buf, 1_u32)         # e_version
    le_push_u64!(mut buf, 0_u64)         # e_entry
    le_push_u64!(mut buf, 64_u64)        # e_phoff
    le_push_u64!(mut buf, 0_u64)         # e_shoff
    le_push_u32!(mut buf, 0_u32)         # e_flags
    le_push_u16!(mut buf, 64_u16)        # e_ehsize
    le_push_u16!(mut buf, 56_u16)        # e_phentsize
    le_push_u16!(mut buf, phnum.to_u16)  # e_phnum
    le_push_u16!(mut buf, 0_u16)         # e_shentsize
    le_push_u16!(mut buf, 0_u16)         # e_shnum
    le_push_u16!(mut buf, 0_u16)         # e_shstrndx

    # Optional PT_NOTE header (56B)
    if has_note
      le_push_u32!(mut buf, PT_NOTE)
      le_push_u32!(mut buf, 0_u32)
      le_push_u64!(mut buf, note_off)
      le_push_u64!(mut buf, 0_u64)
      le_push_u64!(mut buf, 0_u64)
      le_push_u64!(mut buf, @note_bytes.size)
      le_push_u64!(mut buf, 0_u64)
      le_push_u64!(mut buf, 0_u64)
    end

    # PT_LOAD headers (56B each)
    mut cur_off = data_off
    si = 0_u64
    while si < @segments.size
      seg = @segments[si]
      le_push_u32!(mut buf, PT_LOAD)
      le_push_u32!(mut buf, seg.flags)
      le_push_u64!(mut buf, cur_off)
      le_push_u64!(mut buf, seg.vaddr)
      le_push_u64!(mut buf, seg.paddr)
      le_push_u64!(mut buf, seg.filesz)
      le_push_u64!(mut buf, seg.memsz)
      le_push_u64!(mut buf, 4096_u64)
      cur_off += seg.filesz
      si += 1_u64
    end

    # Append note payload
    ni = 0_u64
    while ni < @note_bytes.size
      buf.push!(@note_bytes[ni])
      ni += 1_u64
    end

    Ok(buf)
  end
end

# ============================================================================
# OBS-03: Native Structured Telemetry (Prometheus Exporter + VM-Exit Profiler)
# ============================================================================

pub enum VmExitReason = IoIn | IoOut | Mmio | Halt | Cpuid | MsrRead | MsrWrite | EptViolation | ExternalInterrupt | Shutdown

def vmexit_reason_index(r: VmExitReason) -> UInt64
  match r
    when VmExitReason::IoIn              then 0_u64
    when VmExitReason::IoOut             then 1_u64
    when VmExitReason::Mmio              then 2_u64
    when VmExitReason::Halt              then 3_u64
    when VmExitReason::Cpuid             then 4_u64
    when VmExitReason::MsrRead           then 5_u64
    when VmExitReason::MsrWrite          then 6_u64
    when VmExitReason::EptViolation      then 7_u64
    when VmExitReason::ExternalInterrupt then 8_u64
    when VmExitReason::Shutdown          then 9_u64
  end
end

def vmexit_reason_name(idx: UInt64) -> StrView
  if idx == 0_u64 then "io_in"
  elsif idx == 1_u64 then "io_out"
  elsif idx == 2_u64 then "mmio"
  elsif idx == 3_u64 then "halt"
  elsif idx == 4_u64 then "cpuid"
  elsif idx == 5_u64 then "msr_read"
  elsif idx == 6_u64 then "msr_write"
  elsif idx == 7_u64 then "ept_violation"
  elsif idx == 8_u64 then "external_irq"
  else "shutdown"
  end
end

pub struct VmExitProfiler
  reason_counts: FixedArray[UInt64, 10]
  latency_buckets: FixedArray[UInt64, 8]
  total_exits: UInt64
  total_latency_ns: UInt64
  max_latency_ns: UInt64
end

impl VmExitProfiler
  pub def create -> VmExitProfiler
    rc: FixedArray[UInt64, 10] = FixedArray.filled(0_u64)
    lb: FixedArray[UInt64, 8] = FixedArray.filled(0_u64)
    VmExitProfiler.new(
      reason_counts: rc,
      latency_buckets: lb,
      total_exits: 0_u64,
      total_latency_ns: 0_u64,
      max_latency_ns: 0_u64
    )
  end

  pub def record_exit!(reason: VmExitReason, latency_ns: UInt64)
    ridx = vmexit_reason_index(reason)
    @reason_counts[ridx] = @reason_counts[ridx] + 1_u64
    bidx = vmexit_histogram_bucket(latency_ns)
    @latency_buckets[bidx] = @latency_buckets[bidx] + 1_u64
    @total_exits += 1_u64
    @total_latency_ns += latency_ns
    if latency_ns > @max_latency_ns
      @max_latency_ns = latency_ns
    end
  end

  pub def count_for(reason: VmExitReason) -> UInt64
    @reason_counts[vmexit_reason_index(reason)]
  end

  pub def export_prometheus(vm_id: StrView) -> String
    mut out = String.new
    out.push_str!("# HELP hyperion_vm_exits_total Total KVM VM exits by reason\n")
    out.push_str!("# TYPE hyperion_vm_exits_total counter\n")
    i = 0_u64
    while i < 10_u64
      c = @reason_counts[i]
      if c > 0_u64
        rname = vmexit_reason_name(i)
        out.push_str!("hyperion_vm_exits_total{vm=\"#{vm_id}\",reason=\"#{rname}\"} #{c}\n")
      end
      i += 1_u64
    end

    out.push_str!("# HELP hyperion_vm_exit_latency_ns VM-exit handling latency histogram\n")
    out.push_str!("# TYPE hyperion_vm_exit_latency_ns histogram\n")
    bounds = ["1000", "5000", "10000", "50000", "100000", "500000", "1000000", "+Inf"]
    cum = 0_u64
    bi = 0_u64
    while bi < 8_u64
      cum += @latency_buckets[bi]
      le = bounds[bi]
      out.push_str!("hyperion_vm_exit_latency_ns_bucket{vm=\"#{vm_id}\",le=\"#{le}\"} #{cum}\n")
      bi += 1_u64
    end
    out.push_str!("hyperion_vm_exit_latency_ns_sum{vm=\"#{vm_id}\"} #{@total_latency_ns}\n")
    out.push_str!("hyperion_vm_exit_latency_ns_count{vm=\"#{vm_id}\"} #{@total_exits}\n")
    out
  end
end

# ============================================================================
# OBS-04: Multiplexed Serial Console & Persistent Early-Boot Ring Buffer
# ============================================================================

pub struct BootRingBuffer
  cap: UInt64
  data: Array[UInt8]
  head: UInt64
  tail: UInt64
  len: UInt64
  overwritten_bytes: UInt64
end

impl BootRingBuffer
  pub def create(capacity: UInt64 = 4096_u64) -> Result[BootRingBuffer, String]
    if capacity < 1_u64 || capacity > 1_048_576_u64
      return Err("ring buffer capacity must be in 1..1048576")
    end
    buf = Array[UInt8].new
    buf.resize!(capacity)
    Ok(BootRingBuffer.new(
      cap: capacity,
      data: buf,
      head: 0_u64,
      tail: 0_u64,
      len: 0_u64,
      overwritten_bytes: 0_u64
    ))
  end

  pub def write_byte!(b: UInt8)
    @data[@tail] = b
    if @len == @cap
      @head = ring_next_index(@head, @cap)
      @overwritten_bytes += 1_u64
    end
    @tail = ring_next_index(@tail, @cap)
    @len = ring_new_len(@len, @cap)
  end

  pub def write_str!(s: StrView)
    i = 0
    while i < s.byte_len
      write_byte!(s[i])
      i += 1
    end
  end

  pub def snapshot_string -> String
    mut out = String.with_capacity(@len.to_i64)
    i = 0_u64
    while i < @len
      idx = ring_read_index(@head, i, @cap)
      out.push_byte!(@data[idx])
      i += 1_u64
    end
    out
  end

  pub def clear!
    @head = 0_u64
    @tail = 0_u64
    @len = 0_u64
  end
end

pub struct SerialClient
  client_id: String
  queue: Array[UInt8]
end

pub struct MultiplexedSerialConsole
  early_boot_ring: BootRingBuffer
  clients: Array[SerialClient]
  tx_bytes: UInt64
end

impl MultiplexedSerialConsole
  pub def create(ring_capacity: UInt64 = 4096_u64) -> Result[MultiplexedSerialConsole, String]
    ring = try BootRingBuffer.create(ring_capacity)
    Ok(MultiplexedSerialConsole.new(
      early_boot_ring: ring,
      clients: Array[SerialClient].new,
      tx_bytes: 0_u64
    ))
  end

  pub def attach_client!(client_id: StrView, replay_boot_ring: Bool = true) -> Result[UInt64, String]
    i = 0_u64
    while i < @clients.size
      if @clients[i].client_id == client_id
        return Err("serial client '#{client_id}' is already attached")
      end
      i += 1_u64
    end
    q = Array[UInt8].new
    if replay_boot_ring
      snap = @early_boot_ring.snapshot_string
      si = 0
      while si < snap.byte_len
        q.push!(snap[si])
        si += 1
      end
    end
    replayed = q.size
    @clients.push!(SerialClient.new(client_id: client_id.to_string, queue: q))
    Ok(replayed)
  end

  pub def detach_client!(client_id: StrView) -> Bool
    kept = Array[SerialClient].new
    found = false
    i = 0_u64
    while i < @clients.size
      if @clients[i].client_id == client_id
        found = true
      else
        kept.push!(@clients[i])
      end
      i += 1_u64
    end
    @clients = kept
    found
  end

  pub def emit_guest_output!(data: StrView)
    @early_boot_ring.write_str!(data)
    @tx_bytes += data.byte_len.to_u64
    ci = 0_u64
    while ci < @clients.size
      di = 0
      while di < data.byte_len
        @clients[ci].queue.push!(data[di])
        di += 1
      end
      ci += 1_u64
    end
  end

  pub def drain_client!(client_id: StrView) -> Option[String]
    ci = 0_u64
    while ci < @clients.size
      if @clients[ci].client_id == client_id
        q = @clients[ci].queue
        mut s = String.with_capacity(q.size.to_i64)
        qi = 0_u64
        while qi < q.size
          s.push_byte!(q[qi])
          qi += 1_u64
        end
        @clients[ci].queue = Array[UInt8].new
        return Some(s)
      end
      ci += 1_u64
    end
    None
  end
end

# ============================================================================
# OBS-05: Selective Boundary VMI Hook Registry (AgentSandbox Profile ONLY)
# ============================================================================

pub enum VmiBoundaryEvent = SyscallEntry | SyscallExit | Cr3Switch | MsrWrite | HypercallBoundary | PageFaultBoundary

def vmi_event_eq?(a: VmiBoundaryEvent, b: VmiBoundaryEvent) -> Bool
  ca = match a
    when VmiBoundaryEvent::SyscallEntry      then 1_u8
    when VmiBoundaryEvent::SyscallExit       then 2_u8
    when VmiBoundaryEvent::Cr3Switch         then 3_u8
    when VmiBoundaryEvent::MsrWrite          then 4_u8
    when VmiBoundaryEvent::HypercallBoundary then 5_u8
    when VmiBoundaryEvent::PageFaultBoundary then 6_u8
  end
  cb = match b
    when VmiBoundaryEvent::SyscallEntry      then 1_u8
    when VmiBoundaryEvent::SyscallExit       then 2_u8
    when VmiBoundaryEvent::Cr3Switch         then 3_u8
    when VmiBoundaryEvent::MsrWrite          then 4_u8
    when VmiBoundaryEvent::HypercallBoundary then 5_u8
    when VmiBoundaryEvent::PageFaultBoundary then 6_u8
  end
  ca == cb
end

pub struct VmiHook
  hook_id: UInt32
  event: VmiBoundaryEvent
  name: String
  enabled: Bool
  hit_count: UInt64
end

pub struct VmiRegistry
  profile: confidential.SecurityProfile
  hooks: Array[VmiHook]
  next_id: UInt32
  blocked_attempts: UInt64
end

impl VmiRegistry
  pub def create(profile: confidential.SecurityProfile) -> VmiRegistry
    VmiRegistry.new(
      profile: profile,
      hooks: Array[VmiHook].new,
      next_id: 1_u32,
      blocked_attempts: 0_u64
    )
  end

  pub def allowed_in_profile? -> Bool
    match @profile
      when confidential.SecurityProfile::AgentSandbox then true
      when confidential.SecurityProfile::Confidential then false
    end
  end

  pub def register_hook!(event: VmiBoundaryEvent, name: StrView) -> Result[UInt32, String]
    if !allowed_in_profile?
      @blocked_attempts += 1_u64
      return Err("VMI hook registration strictly forbidden under Confidential (Zero-Trust Host) profile")
    end
    hid = @next_id
    @next_id += 1_u32
    @hooks.push!(VmiHook.new(
      hook_id: hid,
      event: event,
      name: name.to_string,
      enabled: true,
      hit_count: 0_u64
    ))
    Ok(hid)
  end

  pub def set_hook_enabled!(hook_id: UInt32, enabled: Bool) -> Bool
    i = 0_u64
    while i < @hooks.size
      if @hooks[i].hook_id == hook_id
        @hooks[i].enabled = enabled
        return true
      end
      i += 1_u64
    end
    false
  end

  pub def dispatch_event!(event: VmiBoundaryEvent) -> Result[UInt64, String]
    if !allowed_in_profile?
      @blocked_attempts += 1_u64
      return Err("VMI event dispatch strictly forbidden under Confidential (Zero-Trust Host) profile")
    end
    hits = 0_u64
    i = 0_u64
    while i < @hooks.size
      if @hooks[i].enabled && vmi_event_eq?(@hooks[i].event, event)
        @hooks[i].hit_count += 1_u64
        hits += 1_u64
      end
      i += 1_u64
    end
    Ok(hits)
  end
end
