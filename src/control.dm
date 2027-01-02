# Hyperion — Native Control Protocol (`HyperionCtl`) & Generic JSON `VmSpec` Schema v1
#
# 100% pure Demantoid. Standalone generic Linux KVM VMM control plane.
# Implements Hyperion's native NDJSON control plane (`hyperionctl/1.0`, multi-client
# AF_UNIX with HELLO greeting + async lifecycle/frame events) and generic JSON `VmSpec`
# Schema v1 parser mapping cleanly onto `vmm.VmConfig`.

module HyperionControl

import std.data.json
import std.io.path as fspath
import std.os.sys
import kvm_abi
import debug_trace
import pci
import vmm
import net_firewall
import net_pipeline
import x86_cpu
import devices

# ============================================================================
# Protocol Constants
# ============================================================================

pub const HYPERIONCTL_PROTOCOL: StrView = "hyperionctl/1.0"
pub const HYPERION_VERSION: StrView = "0.2.0"
pub const HYPERIONCTL_MAX_LINE_BYTES: UInt64 = 262_144_u64

# Formally verified HyperionCtl NDJSON line-buffer bound check (prevents unbounded OOM)
pub verified total def hyperionctl_line_len_valid?(byte_len: UInt64) -> res: Bool
  ensures res == (byte_len <= 262_144)

  byte_len <= 262_144_u64
end

# ============================================================================
# Formally Verified Sizing & Clamping Kernels (`dm verify`)
# ============================================================================

# Clamps VirtIO-net queue count cleanly into [1, 4] based on vCPU count
pub verified total def clamp_net_queues(cpu_cores: UInt64) -> res: UInt64
  ensures res >= 1 && res <= 4

  if cpu_cores <= 1
    1
  elsif cpu_cores >= 4
    4
  else
    cpu_cores
  end
end

# Clamps shared-memory BAR2 size (MiB) into safe bounds [1, 16384]
pub verified total def clamp_shm_mib(size_mib: UInt64) -> res: UInt64
  ensures res >= 1 && res <= 16384

  if size_mib < 1
    1
  elsif size_mib > 16384
    16384
  else
    size_mib
  end
end

# ============================================================================
# HyperionCtl Native Control Protocol (`hyperionctl/1.0`)
# ============================================================================

pub struct InputCmdParams
  kind: String
  x: Int32
  y: Int32
  absolute: Bool
  abs_x: UInt32
  abs_y: UInt32
  has_abs: Bool
  code: UInt32
  pressed: Bool
  dx: Int32
  dy: Int32
end

pub enum HyperionCtlCommand =
  VmStatus |
  VmVcpus |
  VmPowerdown |
  VmReset |
  VmStop |
  VmPause |
  VmResume |
  VmBalloon(UInt32) |
  VmBalloonInfo |
  VmBlockList |
  VmMediaEject(String, Bool) |
  VmMediaInsert(String, String) |
  VmFramebufferInfo |
  VmSetDisplaySize(UInt32, UInt32) |
  VmAudioInfo |
  VmUsbInfo |
  VmShmInfo |
  VmStats |
  VmMetrics |
  VmConsoleTail |
  VmSnapshot(String, String) |
  VmRestore(String) |
  VmHyperbusInfo |
  VmInjectInput(InputCmdParams) |
  NetFirewallStats |
  NetFirewallAuditTail(UInt64) |
  NetFirewallSetPolicy(Bool, Bool) |
  NetQuotaUpdate(UInt64, UInt64, UInt64, Bool, Bool) |
  NetRateLimitUpdate(UInt64, UInt64, UInt64, UInt64, UInt64) |
  VmDebugSetTrace(Bool, UInt64) |
  VmDebugTraceTail(UInt64) |
  VmDebugDevices |
  VmDebugResetSnapshot

pub struct HyperionCtlRequest
  id: String
  id_numeric: Bool
  cmd: HyperionCtlCommand
end

pub struct HyperionCtlResponse
  id: String
  id_numeric: Bool
  ok: Bool
  protocol: String
  payload_json: String
  error: String
  emit_event: String
  emit_event_data: String
end

impl HyperionCtlResponse
  pub def success(id: StrView, payload_json: StrView, emit_event: StrView = "", emit_event_data: StrView = "{}", id_numeric: Bool = false) -> HyperionCtlResponse
    HyperionCtlResponse.new(
      id: id.to_string,
      id_numeric: id_numeric,
      ok: true,
      protocol: HYPERIONCTL_PROTOCOL.to_string,
      payload_json: payload_json.to_string,
      error: "".to_string,
      emit_event: emit_event.to_string,
      emit_event_data: emit_event_data.to_string
    )
  end

  pub def failure(id: StrView, msg: StrView, id_numeric: Bool = false) -> HyperionCtlResponse
    HyperionCtlResponse.new(
      id: id.to_string,
      id_numeric: id_numeric,
      ok: false,
      protocol: HYPERIONCTL_PROTOCOL.to_string,
      payload_json: "{}".to_string,
      error: msg.to_string,
      emit_event: "".to_string,
      emit_event_data: "{}".to_string
    )
  end

  pub def to_json -> String
    jb = json.JsonBuilder.object
    jb.kv_str!("protocol", @protocol)
    if @id_numeric
      jb.kv_raw!("id", @id)
    else
      jb.kv_str!("id", @id)
    end
    jb.kv_bool!("ok", @ok)
    if @ok
      jb.kv_raw!("result", @payload_json)
    else
      jb.kv_str!("error", @error)
    end
    jb.finish_object!
  end
end

pub def extract_request_id(raw: StrView) -> (String, Bool)
  if !json.valid?(raw)
    return ("0".to_string, false)
  end
  match json.get_str(raw, "id")
    when Some(s) then return (s, false)
    when None then nil
  end
  match json.get_i64(raw, "id")
    when Some(n) then return ("#{n}", true)
    when None then nil
  end
  ("0".to_string, false)
end

pub def format_ctl_event(event_name: StrView, data_json: StrView = "{}") -> String
  jb = json.JsonBuilder.object
  jb.kv_str!("protocol", HYPERIONCTL_PROTOCOL)
  jb.kv_str!("event", event_name)
  jb.kv_raw!("data", data_json)
  jb.kv_i64!("ts", Clock.now_ms)
  jb.finish_object!
end

pub def format_hello_event(vm_id: StrView) -> String
  db = json.JsonBuilder.object
  db.kv_str!("version", HYPERION_VERSION)
  db.kv_str!("vm_id", vm_id)
  format_ctl_event("HELLO", db.finish_object!)
end

pub def parse_hyperionctl_request(raw: StrView) -> Result[HyperionCtlRequest, String]
  if !json.valid?(raw)
    return Err("invalid HyperionCtl JSON frame")
  end
  (req_id, req_id_num) = extract_request_id(raw)
  op = "".to_string
  match json.get_str(raw, "op")
    when Some(s) then op = s
    when None
      match json.get_str(raw, "cmd")
        when Some(s2) then op = s2
        when None
          return Err("missing required HyperionCtl 'op' field")
      end
  end

  cmd = if op == "vm.status"
    HyperionCtlCommand::VmStatus
  elsif op == "vm.vcpus"
    HyperionCtlCommand::VmVcpus
  elsif op == "vm.powerdown"
    HyperionCtlCommand::VmPowerdown
  elsif op == "vm.reset"
    HyperionCtlCommand::VmReset
  elsif op == "vm.stop"
    HyperionCtlCommand::VmStop
  elsif op == "vm.pause"
    HyperionCtlCommand::VmPause
  elsif op == "vm.resume"
    HyperionCtlCommand::VmResume
  elsif op == "vm.balloon"
    tb_opt = json.get_i64(raw, "target_bytes")
    target_mib = if tb_opt.some?
      tb = tb_opt
      if tb < 0
        return Err("vm.balloon target_bytes must be non-negative")
      end
      (tb / 1048576).to_u32
    else
      tm = json.get_i64(raw, "target_mib") ?? 0
      if tm < 0
        return Err("vm.balloon target_mib must be non-negative")
      end
      tm.to_u32
    end
    HyperionCtlCommand::VmBalloon(target_mib)
  elsif op == "vm.balloon_info"
    HyperionCtlCommand::VmBalloonInfo
  elsif op == "vm.block_list"
    HyperionCtlCommand::VmBlockList
  elsif op == "vm.media_eject"
    dev = json.get_str(raw, "device") ?? "".to_string
    if dev.empty?
      return Err("vm.media_eject requires 'device' field")
    end
    force = json.get_bool(raw, "force") ?? false
    HyperionCtlCommand::VmMediaEject(dev, force)
  elsif op == "vm.media_insert"
    dev = json.get_str(raw, "device") ?? "".to_string
    path = json.get_str(raw, "path") ?? "".to_string
    if dev.empty? || path.empty?
      return Err("vm.media_insert requires 'device' and 'path' fields")
    end
    HyperionCtlCommand::VmMediaInsert(dev, path)
  elsif op == "vm.framebuffer_info"
    HyperionCtlCommand::VmFramebufferInfo
  elsif op == "vm.set_display_size"
    w = json.get_i64(raw, "width") ?? 0
    h = json.get_i64(raw, "height") ?? 0
    if w < 64 || w > 7680 || h < 64 || h > 4320
      return Err("vm.set_display_size width/height out of range")
    end
    HyperionCtlCommand::VmSetDisplaySize(w.to_u32, h.to_u32)
  elsif op == "vm.audio_info"
    HyperionCtlCommand::VmAudioInfo
  elsif op == "vm.usb_info"
    HyperionCtlCommand::VmUsbInfo
  elsif op == "vm.shm_info"
    HyperionCtlCommand::VmShmInfo
  elsif op == "vm.stats"
    HyperionCtlCommand::VmStats
  elsif op == "vm.inject_input"
    kind = (json.get_str(raw, "kind") ?? (json.get_str(raw, "type") ?? "abs_pointer".to_string))
    x = (json.get_i64(raw, "x") ?? 0).to_i32
    y = (json.get_i64(raw, "y") ?? 0).to_i32
    absolute = json.get_bool(raw, "absolute") ?? true
    abs_x_opt = json.get_i64(raw, "abs_x")
    abs_y_opt = json.get_i64(raw, "abs_y")
    has_abs = abs_x_opt.some? || abs_y_opt.some?
    abs_x = if abs_x_opt.some?
      ax_v = abs_x_opt
      if ax_v < 0 then 0_u32 elsif ax_v > 32767 then 32767_u32 else ax_v.to_u32 end
    else
      0_u32
    end
    abs_y = if abs_y_opt.some?
      ay_v = abs_y_opt
      if ay_v < 0 then 0_u32 elsif ay_v > 32767 then 32767_u32 else ay_v.to_u32 end
    else
      0_u32
    end
    code_raw = json.get_i64(raw, "scancode") ?? (json.get_i64(raw, "button") ?? (json.get_i64(raw, "code") ?? (json.get_i64(raw, "x") ?? 0)))
    pressed = json.get_bool(raw, "pressed") ?? true
    dx = (json.get_i64(raw, "dx") ?? 0).to_i32
    dy = (json.get_i64(raw, "dy") ?? 0).to_i32
    HyperionCtlCommand::VmInjectInput(InputCmdParams.new(
      kind: kind,
      x: x,
      y: y,
      absolute: absolute,
      abs_x: abs_x,
      abs_y: abs_y,
      has_abs: has_abs,
      code: code_raw.to_u32,
      pressed: pressed,
      dx: dx,
      dy: dy
    ))
  elsif op == "vm.metrics"
    HyperionCtlCommand::VmMetrics
  elsif op == "vm.console_tail"
    HyperionCtlCommand::VmConsoleTail
  elsif op == "vm.snapshot"
    sid = json.get_str(raw, "snap_id") ?? (json.get_str(raw, "snapshot_id") ?? "snap-live")
    spath = json.get_str(raw, "path") ?? ""
    if spath.empty?
      return Err("vm.snapshot requires non-empty 'path'")
    end
    HyperionCtlCommand::VmSnapshot(sid.to_string, spath.to_string)
  elsif op == "vm.restore"
    rpath = json.get_str(raw, "path") ?? ""
    if rpath.empty?
      return Err("vm.restore requires non-empty 'path'")
    end
    HyperionCtlCommand::VmRestore(rpath.to_string)
  elsif op == "vm.hyperbus_info"
    HyperionCtlCommand::VmHyperbusInfo
  elsif op == "net.firewall.stats"
    HyperionCtlCommand::NetFirewallStats
  elsif op == "net.firewall.audit_tail"
    lim = (json.get_i64(raw, "limit") ?? 64).to_u64
    HyperionCtlCommand::NetFirewallAuditTail(lim)
  elsif op == "net.firewall.set_policy"
    def_deny = json.get_bool(raw, "default_deny") ?? false
    block_quic = json.get_bool(raw, "block_quic_443") ?? false
    HyperionCtlCommand::NetFirewallSetPolicy(def_deny, block_quic)
  elsif op == "net.quota.update"
    tx_lim = (json.get_i64(raw, "tx_limit_bytes") ?? 0).to_u64
    rx_lim = (json.get_i64(raw, "rx_limit_bytes") ?? 0).to_u64
    tot_lim = (json.get_i64(raw, "total_limit_bytes") ?? 0).to_u64
    alert_only = json.get_bool(raw, "alert_only") ?? false
    reset_usage = json.get_bool(raw, "reset_usage") ?? false
    HyperionCtlCommand::NetQuotaUpdate(tx_lim, rx_lim, tot_lim, alert_only, reset_usage)
  elsif op == "net.qos.update"
    tx_bps = (json.get_i64(raw, "tx_bytes_per_sec") ?? 0).to_u64
    rx_bps = (json.get_i64(raw, "rx_bytes_per_sec") ?? 0).to_u64
    max_pps = (json.get_i64(raw, "max_tx_pps") ?? 0).to_u64
    max_syn = (json.get_i64(raw, "max_syn_pps") ?? 0).to_u64
    max_bum = (json.get_i64(raw, "max_bum_pps") ?? 0).to_u64
    HyperionCtlCommand::NetRateLimitUpdate(tx_bps, rx_bps, max_pps, max_syn, max_bum)
  elsif op == "vm.debug.set_trace"
    en = match json.get_bool(raw, "enabled")
      when Some(b) then b
      when None
        return Err("vm.debug.set_trace requires boolean 'enabled' field")
    end
    ttl_sec = match json.get_i64(raw, "ttl_sec")
      when Some(t)
        if t <= 0 then 0_u64 else t.to_u64 end
      when None
        debug_trace.DEBUG_TRACE_TTL_DEFAULT_SEC
    end
    HyperionCtlCommand::VmDebugSetTrace(en, ttl_sec)
  elsif op == "vm.debug.trace_tail"
    lim = (json.get_i64(raw, "limit") ?? 64).to_u64
    HyperionCtlCommand::VmDebugTraceTail(lim)
  elsif op == "vm.debug.devices"
    HyperionCtlCommand::VmDebugDevices
  elsif op == "vm.debug.reset_snapshot"
    HyperionCtlCommand::VmDebugResetSnapshot
  else
    return Err("unknown HyperionCtl op '#{op}'")
  end

  Ok(HyperionCtlRequest.new(id: req_id, id_numeric: req_id_num, cmd: cmd))
end

pub def dispatch_hyperionctl!(mut vm: vmm.VirtualMachine, req: HyperionCtlRequest) -> HyperionCtlResponse
  mut resp = match req.cmd
    when HyperionCtlCommand::VmStatus
      jb = json.JsonBuilder.object
      jb.kv_str!("vm_id", vm.config.vm_id)
      jb.kv_str!("name", vm.config.name)
      jb.kv_str!("uuid", vm.config.vm_uuid)
      jb.kv_bool!("running", vm.is_running?)
      jb.kv_str!("state", vmm.vm_ctl_state_name(vm.state))
      jb.kv_i64!("vcpus", vm.vcpus.size.to_int)
      jb.kv_i64!("ram_mib", vm.config.ram_mib.to_int)
      jb.kv_bool!("q35", vm.config.use_q35)
      jb.kv_bool!("tpm_enabled", vm.config.enable_tpm)
      jb.kv_bool!("hyperv_enabled", vm.config.hyperv.enabled)
      jb.kv_bool!("secure_boot", vm.config.secure_boot)
      jb.kv_str!("gpu_driver_mode", vm.config.gpu_driver_mode)
      jb.kv_bool!("helios_gpu", vm.has_helios_gpu)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmVcpus
      arr = json.JsonArrayBuilder.new
      i = 0_u64
      while i < vm.vcpus.size
        vb = json.JsonBuilder.object
        vb.kv_i64!("vcpu_id", vm.vcpus[i].vcpu_id.to_int)
        tid = if i < vm.vcpu_thread_ids.size then vm.vcpu_thread_ids[i] else 0 end
        vb.kv_i64!("thread_id", tid)
        vb.kv_bool!("open", vm.vcpus[i].open?)
        if i < vm.config.cpu_pinning.size
          vb.kv_i64!("pinned_host_cpu", vm.config.cpu_pinning[i].to_int)
        else
          vb.kv_null!("pinned_host_cpu")
        end
        arr.push_raw!(vb.finish_object!)
        i += 1_u64
      end
      jb = json.JsonBuilder.object
      jb.kv_i64!("count", vm.vcpus.size.to_int)
      jb.kv_raw!("vcpus", arr.finish!)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmPowerdown
      vm.request_powerdown!
      jb = json.JsonBuilder.object
      jb.kv_str!("action", "acpi_power_button")
      jb.kv_bool!("sci_signaled", true)
      HyperionCtlResponse.success(req.id, jb.finish_object!, "POWERDOWN", "{}")

    when HyperionCtlCommand::VmReset
      vm.request_reset!
      jb = json.JsonBuilder.object
      jb.kv_str!("action", "reset")
      jb.kv_str!("state", vmm.vm_state_name(vm.state))
      ev = json.JsonBuilder.object
      ev.kv_bool!("guest", false)
      ev.kv_str!("reason", "host-ctl-reset")
      HyperionCtlResponse.success(req.id, jb.finish_object!, "RESET", ev.finish_object!)

    when HyperionCtlCommand::VmStop
      vm.request_stop!
      jb = json.JsonBuilder.object
      jb.kv_str!("action", "stop")
      jb.kv_str!("state", vmm.vm_state_name(vm.state))
      ev = json.JsonBuilder.object
      ev.kv_bool!("guest", false)
      ev.kv_str!("reason", "host-ctl-stop")
      HyperionCtlResponse.success(req.id, jb.finish_object!, "SHUTDOWN", ev.finish_object!)

    when HyperionCtlCommand::VmPause
      vm.request_pause!
      jb = json.JsonBuilder.object
      jb.kv_str!("action", "pause")
      jb.kv_bool!("running", vm.is_running?)
      jb.kv_str!("state", vmm.vm_ctl_state_name(vm.state))
      HyperionCtlResponse.success(req.id, jb.finish_object!, "STOP", "{}")

    when HyperionCtlCommand::VmResume
      vm.request_resume!
      jb = json.JsonBuilder.object
      jb.kv_str!("action", "resume")
      jb.kv_bool!("running", vm.is_running?)
      jb.kv_str!("state", vmm.vm_ctl_state_name(vm.state))
      HyperionCtlResponse.success(req.id, jb.finish_object!, "RESUME", "{}")

    when HyperionCtlCommand::VmBalloon(target_mib)
      vm.set_balloon_target_mib!(target_mib)
      target_bytes = target_mib.to_u64 * 1048576_u64
      total_bytes = vm.config.ram_mib * 1048576_u64
      reclaimed_bytes = vm.balloon.actual_pages.to_u64 * 4096_u64
      actual_bytes = if total_bytes > reclaimed_bytes then total_bytes - reclaimed_bytes else 0_u64 end
      jb = json.JsonBuilder.object
      jb.kv_i64!("target_mib", target_mib.to_int)
      jb.kv_i64!("target_bytes", target_bytes.to_int)
      jb.kv_i64!("actual_bytes", actual_bytes.to_int)
      jb.kv_i64!("target_pages", vm.balloon.num_pages.to_int)
      jb.kv_i64!("actual_pages", vm.balloon.actual_pages.to_int)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmBalloonInfo
      total_bytes = vm.config.ram_mib * 1048576_u64
      target_bytes = vm.balloon.num_pages.to_u64 * 4096_u64
      reclaimed_bytes = vm.balloon.actual_pages.to_u64 * 4096_u64
      actual_bytes = if total_bytes > reclaimed_bytes then total_bytes - reclaimed_bytes else 0_u64 end
      jb = json.JsonBuilder.object
      jb.kv_i64!("actual_bytes", actual_bytes.to_int)
      jb.kv_i64!("target_bytes", target_bytes.to_int)
      jb.kv_i64!("allocated_bytes", total_bytes.to_int)
      jb.kv_i64!("target_mib", (target_bytes / 1048576_u64).to_int)
      jb.kv_i64!("target_pages", vm.balloon.num_pages.to_int)
      jb.kv_i64!("actual_pages", vm.balloon.actual_pages.to_int)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmBlockList
      arr = json.JsonArrayBuilder.new
      i = 0_u64
      while i < vm.config.disks.size
        d = vm.config.disks[i]
        bb = json.JsonBuilder.object
        dev_name = if !d.id.empty? then d.id else d.serial end
        bb.kv_str!("device", dev_name)
        bb.kv_str!("type", if d.removable || d.read_only then "cdrom" else "disk" end)
        bb.kv_bool!("removable", d.removable || d.read_only)
        locked = false
        live_drv = "".to_string
        if i < vm.disk_attachments.size
          att = vm.disk_attachments[i]
          if att.is_ahci && vm.ahci_devices.size > 0_u64
            ports = vm.ahci_devices[0].describe_ports
            pidx = att.ahci_port.to_u64
            if pidx < ports.size
              locked = ports[pidx].locked
              if !ports[pidx].format.empty?
                live_drv = ports[pidx].format.to_string
              end
            end
          elsif !att.is_ahci && att.blk_index < vm.blk_devices.size
            live_drv = vm.blk_devices[att.blk_index].format_name.to_string
          end
        end
        bb.kv_bool!("locked", locked)
        if !d.path.empty?
          ins = json.JsonBuilder.object
          ins.kv_str!("file", d.path)
          ins.kv_bool!("ro", d.read_only)
          drv = if !live_drv.empty?
            live_drv
          elsif !d.format.empty?
            d.format.to_string
          else
            "raw".to_string
          end
          ins.kv_str!("drv", drv)
          bb.kv_raw!("inserted", ins.finish_object!)
        else
          bb.kv_null!("inserted")
        end
        arr.push_raw!(bb.finish_object!)
        i += 1_u64
      end
      jb = json.JsonBuilder.object
      jb.kv_raw!("blocks", arr.finish!)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmMediaEject(device, force)
      match vm.eject_media!(device, force)
        when Ok(_)
          jb = json.JsonBuilder.object
          jb.kv_str!("device", device)
          jb.kv_bool!("ejected", true)
          HyperionCtlResponse.success(req.id, jb.finish_object!)
        when Err(e)
          HyperionCtlResponse.failure(req.id, e)
      end

    when HyperionCtlCommand::VmMediaInsert(device, path)
      match vm.insert_media!(device, path)
        when Ok(_)
          jb = json.JsonBuilder.object
          jb.kv_str!("device", device)
          jb.kv_str!("path", path)
          jb.kv_bool!("inserted", true)
          HyperionCtlResponse.success(req.id, jb.finish_object!)
        when Err(e)
          HyperionCtlResponse.failure(req.id, e)
      end

    when HyperionCtlCommand::VmFramebufferInfo
      shm_path = if vm.hfb0_devices.size > 0_u64
        vm.hfb0_devices[0].shm_path.to_string
      elsif !vm.config.fb_shm_path.empty?
        vm.config.fb_shm_path.to_string
      else
        "".to_string
      end
      fb_w = if vm.hfb0_devices.size > 0_u64 && vm.hfb0_devices[0].current_width > 0_u32
        vm.hfb0_devices[0].current_width
      else
        vm.framebuffer.width
      end
      fb_h = if vm.hfb0_devices.size > 0_u64 && vm.hfb0_devices[0].current_height > 0_u32
        vm.hfb0_devices[0].current_height
      else
        vm.framebuffer.height
      end
      fb_stride = if vm.hfb0_devices.size > 0_u64 && vm.hfb0_devices[0].current_stride > 0_u32
        vm.hfb0_devices[0].current_stride
      else
        vm.framebuffer.stride
      end
      fb_seq = if vm.hfb0_devices.size > 0_u64
        vm.hfb0_devices[0].current_frame_seq
      else
        vm.framebuffer.dirty_seq
      end
      fb_en = if vm.hfb0_devices.size > 0_u64
        vm.hfb0_devices[0].display_enabled?
      else
        vm.framebuffer.enabled
      end
      jb = json.JsonBuilder.object
      jb.kv_str!("shm_path", shm_path)
      jb.kv_str!("magic", "HFB0")
      jb.kv_i64!("version", 1)
      jb.kv_i64!("width", fb_w.to_int)
      jb.kv_i64!("height", fb_h.to_int)
      jb.kv_i64!("stride", fb_stride.to_int)
      jb.kv_str!("pixel_format", "bgra")
      jb.kv_str!("format", "RGBX8888")
      jb.kv_i64!("ctrl_gpa", vm.framebuffer.ctrl_gpa.to_int)
      jb.kv_i64!("fb_gpa", vm.framebuffer.fb_gpa.to_int)
      jb.kv_i64!("fb_size_bytes", vm.framebuffer.fb_size.to_int)
      jb.kv_i64!("dirty_seq", fb_seq.to_int)
      jb.kv_bool!("enabled", fb_en)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmSetDisplaySize(width, height)
      match vm.set_display_size!(width, height)
        when Ok(_)
          jb = json.JsonBuilder.object
          jb.kv_i64!("width", vm.framebuffer.width.to_int)
          jb.kv_i64!("height", vm.framebuffer.height.to_int)
          jb.kv_i64!("stride", vm.framebuffer.stride.to_int)
          HyperionCtlResponse.success(req.id, jb.finish_object!)
        when Err(e)
          HyperionCtlResponse.failure(req.id, e)
      end

    when HyperionCtlCommand::VmAudioInfo
      jb = json.JsonBuilder.object
      if vm.hda_devices.size > 0_u64 && vm.hda_devices[0].shm_open?
        jb.kv_bool!("enabled", true)
        jb.kv_str!("shm_path", vm.hda_devices[0].shm_path)
        jb.kv_str!("magic", "HAU0")
        jb.kv_i64!("version", 1)
        pb = json.JsonBuilder.object
        pb.kv_i64!("sample_rate", vm.hda_devices[0].playback_sample_rate.to_int)
        pb.kv_i64!("channels", vm.hda_devices[0].playback_channels.to_int)
        pb.kv_str!("format", "pcm_s16le")
        pb.kv_bool!("active", vm.hda_devices[0].playback_active?)
        jb.kv_raw!("playback", pb.finish_object!)
        cap = json.JsonBuilder.object
        cap.kv_i64!("sample_rate", vm.hda_devices[0].capture_sample_rate.to_int)
        cap.kv_i64!("channels", vm.hda_devices[0].capture_channels.to_int)
        cap.kv_str!("format", "pcm_s16le")
        cap.kv_bool!("active", vm.hda_devices[0].capture_active?)
        jb.kv_raw!("capture", cap.finish_object!)
      else
        jb.kv_bool!("enabled", false)
        jb.kv_str!("shm_path", "")
      end
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmUsbInfo
      jb = json.JsonBuilder.object
      if vm.xhci_devices.size > 0_u64
        jb.kv_bool!("enabled", true)
        jb.kv_str!("controller", "qemu-xhci")
        jb.kv_i64!("pci_slot", vm.xhci_pci_slot.to_int)
        jb.kv_i64!("irq_line", vm.xhci_irq_line.to_int)
        jb.kv_bool!("running", vm.xhci_devices[0].running?)
        jb.kv_i64!("max_slots", vm.xhci_devices[0].max_slots.to_int)
        jb.kv_i64!("max_ports", vm.xhci_devices[0].max_ports.to_int)
        jb.kv_i64!("irq_count", vm.xhci_devices[0].irq_count.to_int)
        jb.kv_i64!("pending_transfers", vm.xhci_devices[0].pending_xfers.size.to_int)
        s_arr = json.JsonArrayBuilder.new
        si = 0_u64
        while si < vm.xhci_devices[0].usbredir_srv.slots.size
          sb = json.JsonBuilder.object
          sb.kv_i64!("slot", vm.xhci_devices[0].usbredir_srv.slots[si].slot_idx.to_int)
          sb.kv_str!("socket_path", vm.xhci_devices[0].usbredir_srv.slots[si].socket_path)
          sb.kv_bool!("listening", vm.xhci_devices[0].usbredir_srv.slots[si].listening?)
          sb.kv_bool!("client_connected", vm.xhci_devices[0].usbredir_srv.slots[si].client_connected?)
          sb.kv_bool!("device_connected", vm.xhci_devices[0].usbredir_srv.slots[si].device_connected)
          sb.kv_i64!("vendor_id", vm.xhci_devices[0].usbredir_srv.slots[si].vendor_id.to_int)
          sb.kv_i64!("product_id", vm.xhci_devices[0].usbredir_srv.slots[si].product_id.to_int)
          sb.kv_i64!("speed", vm.xhci_devices[0].usbredir_srv.slots[si].speed.to_int)
          sb.kv_i64!("port_num", vm.xhci_devices[0].usbredir_srv.slots[si].attached_port.to_int)
          sb.kv_i64!("rx_packets", vm.xhci_devices[0].usbredir_srv.slots[si].rx_packets.to_int)
          sb.kv_i64!("tx_packets", vm.xhci_devices[0].usbredir_srv.slots[si].tx_packets.to_int)
          s_arr.push_raw!(sb.finish_object!)
          si += 1_u64
        end
        jb.kv_raw!("redir_slots", s_arr.finish!)
      else
        jb.kv_bool!("enabled", false)
        jb.kv_raw!("redir_slots", "[]")
      end
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmShmInfo
      arr = json.JsonArrayBuilder.new
      if vm.has_helios_gpu && vm.helios_gpu_devices.size > 0_u64 && vm.helios_gpu_devices[0].bar4_size > 0_u64
        hg = vm.helios_gpu_devices[0]
        sb = json.JsonBuilder.object
        sb.kv_str!("id", "helios-gpu-bar4")
        sb.kv_str!("path", hg.shm_path)
        sb.kv_i64!("ctrl_gpa", hg.bar2_gpa.to_int)
        sb.kv_i64!("shm_gpa", hg.bar4_gpa.to_int)
        sb.kv_i64!("size_bytes", hg.bar4_size.to_int)
        sb.kv_bool!("mapped", hg.shm_mapped)
        arr.push_raw!(sb.finish_object!)
      end
      i = 0_u64
      while i < vm.shm_devices.size
        dev = vm.shm_devices[i]
        sb = json.JsonBuilder.object
        sb.kv_str!("id", dev.id)
        sb.kv_str!("path", dev.shm_path)
        sb.kv_i64!("ctrl_gpa", dev.ctrl_gpa.to_int)
        sb.kv_i64!("shm_gpa", dev.shm_gpa.to_int)
        sb.kv_i64!("size_bytes", dev.shm_size.to_int)
        is_mapped = if i < vm.shm_mapped.size then vm.shm_mapped[i] else false end
        sb.kv_bool!("mapped", is_mapped)
        arr.push_raw!(sb.finish_object!)
        i += 1_u64
      end
      jb = json.JsonBuilder.object
      jb.kv_raw!("shm_devices", arr.finish!)
      jb.kv_str!("gpu_driver_mode", vm.config.gpu_driver_mode)
      if vm.has_helios_gpu && vm.helios_gpu_devices.size > 0_u64
        jb.kv_str!("helios_irq_sock_path", vm.helios_gpu_devices[0].irq_sock_path)
      end
      jb.kv_i64!("vsock_cid", vm.config.vsock_cid.to_int)
      jb.kv_bool!("vsock_present", vm.vsock_devices.size > 0_u64)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmStats
      jb = json.JsonBuilder.object
      jb.kv_i64!("exits_total", vm.stats.exits_total.to_int)
      jb.kv_i64!("exits_io_in", vm.stats.exits_io_in.to_int)
      jb.kv_i64!("exits_io_out", vm.stats.exits_io_out.to_int)
      jb.kv_i64!("exits_mmio_read", vm.stats.exits_mmio_read.to_int)
      jb.kv_i64!("exits_mmio_write", vm.stats.exits_mmio_write.to_int)
      jb.kv_i64!("exits_hlt", vm.stats.exits_hlt.to_int)
      jb.kv_i64!("exits_shutdown", vm.stats.exits_shutdown.to_int)
      jb.kv_i64!("irqs_injected", vm.stats.irqs_injected.to_int)
      jb.kv_i64!("pci_devices", vm.pci_bus.device_count.to_int)
      jb.kv_i64!("mem_slots", vm.mem.slot_count.to_int)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmMetrics
      prom = vm.exit_profiler.export_prometheus(vm.config.vm_id)
      jb = json.JsonBuilder.object
      jb.kv_str!("vm_id", vm.config.vm_id)
      jb.kv_i64!("total_exits", vm.exit_profiler.total_exits.to_int)
      jb.kv_i64!("total_latency_ns", vm.exit_profiler.total_latency_ns.to_int)
      jb.kv_i64!("max_latency_ns", vm.exit_profiler.max_latency_ns.to_int)
      jb.kv_str!("prometheus", prom)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmConsoleTail
      snap_text = vm.boot_ring.snapshot_string
      jb = json.JsonBuilder.object
      jb.kv_i64!("len", vm.boot_ring.len.to_int)
      jb.kv_i64!("overwritten_bytes", vm.boot_ring.overwritten_bytes.to_int)
      jb.kv_str!("text", snap_text)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmSnapshot(snap_id, out_path)
      if vm.state != VmRunState::Paused || !vm.vcpus_drained
        return HyperionCtlResponse.failure(req.id, "vm.snapshot requires VM to be paused and all vCPUs drained (call vm.pause first)", req.id_numeric)
      end
      match vm.capture_live_snapshot!(snap_id, out_path)
        when Ok(payload)
          HyperionCtlResponse.success(req.id, payload, "SNAPSHOT_SAVED", payload)
        when Err(e)
          HyperionCtlResponse.failure(req.id, e)
      end

    when HyperionCtlCommand::VmRestore(snap_path)
      if vm.state != VmRunState::Paused || !vm.vcpus_drained
        return HyperionCtlResponse.failure(req.id, "vm.restore requires VM to be paused and all vCPUs drained (call vm.pause first)", req.id_numeric)
      end
      match vm.restore_live_snapshot!(snap_path)
        when Ok(payload)
          HyperionCtlResponse.success(req.id, payload, "SNAPSHOT_RESTORED", payload)
        when Err(e)
          HyperionCtlResponse.failure(req.id, e)
      end

    when HyperionCtlCommand::VmHyperbusInfo
      jb = json.JsonBuilder.object
      jb.kv_bool!("enabled", vm.hbus_active?)
      if vm.hbus_active?
        seq = match vm.publish_live_telemetry!
          when Ok(s) then s
          when Err(_) then 0_u64
        end
        jb.kv_i64!("fd", vm.hbus_raw_fd.to_int)
        jb.kv_i64!("base_addr", vm.hbus_regions[0].base_addr.to_int)
        jb.kv_i64!("session_epoch", vm.hbus_regions[0].layout.session_epoch.to_int)
        jb.kv_i64!("total_bytes", vm.hbus_regions[0].layout.total_bytes.to_int)
        jb.kv_i64!("telemetry_seq", seq.to_int)
      end
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::VmInjectInput(p)
      if p.kind == "abs_pointer"
        if p.has_abs
          vm.inject_abs_pointer!(p.abs_x, p.abs_y)
        else
          vm.inject_mouse_move!(p.x, p.y, true, 0_u32, 0_u32, false)
        end
      elsif p.kind == "mouse_move"
        vm.inject_mouse_move!(p.x, p.y, p.absolute, p.abs_x, p.abs_y, p.has_abs)
      elsif p.kind == "key"
        vm.inject_key!(p.code.to_u16, p.pressed)
      elsif p.kind == "mouse_button"
        vm.inject_mouse_button!(p.code.to_u8, p.pressed)
      elsif p.kind == "button"
        vm.inject_button!(p.code.to_u16, p.pressed)
      elsif p.kind == "mouse_wheel"
        vm.inject_mouse_wheel!(p.dx, p.dy)
      else
        return HyperionCtlResponse.failure(req.id, "unsupported input kind '#{p.kind}'", req.id_numeric)
      end
      jb = json.JsonBuilder.object
      jb.kv_str!("kind", p.kind)
      jb.kv_i64!("pending_events", (vm.input.pending_count + vm.input_kbd.pending_count).to_int)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::NetFirewallStats
      if vm.net_devices.size == 0_u64
        return HyperionCtlResponse.failure(req.id, "VM has no network devices", req.id_numeric)
      end
      HyperionCtlResponse.success(req.id, vm.net_devices[0].pipeline.stats_json)

    when HyperionCtlCommand::NetFirewallAuditTail(limit)
      if vm.net_devices.size == 0_u64
        return HyperionCtlResponse.failure(req.id, "VM has no network devices", req.id_numeric)
      end
      entries = vm.net_devices[0].pipeline.firewall.audit_tail_json(limit)
      arr = json.JsonArrayBuilder.new
      ai = 0_u64
      while ai < entries.size
        arr.push_raw!(entries[ai])
        ai += 1_u64
      end
      jb = json.JsonBuilder.object
      jb.kv_i64!("count", entries.size.to_int)
      jb.kv_raw!("entries", arr.finish!)
      HyperionCtlResponse.success(req.id, jb.finish_object!)

    when HyperionCtlCommand::NetFirewallSetPolicy(def_deny, block_quic)
      if vm.net_devices.size == 0_u64
        return HyperionCtlResponse.failure(req.id, "VM has no network devices", req.id_numeric)
      end
      pol = if def_deny then net_firewall.DefaultPolicy::DefaultDeny else net_firewall.DefaultPolicy::DefaultAllow end
      vm.net_devices[0].pipeline.hot_reload_rules!(vm.net_devices[0].pipeline.firewall.rules, pol)
      vm.net_devices[0].pipeline.firewall.set_strict_l7_guards!(block_quic, false, true)
      HyperionCtlResponse.success(req.id, vm.net_devices[0].pipeline.stats_json, "NET_FIREWALL_UPDATED", "{}")

    when HyperionCtlCommand::NetQuotaUpdate(tx_lim, rx_lim, tot_lim, alert_only, reset_usage)
      if vm.net_devices.size == 0_u64
        return HyperionCtlResponse.failure(req.id, "VM has no network devices", req.id_numeric)
      end
      vm.net_devices[0].pipeline.update_quota!(tx_lim, rx_lim, tot_lim, alert_only, reset_usage)
      HyperionCtlResponse.success(req.id, vm.net_devices[0].pipeline.stats_json, "NET_QUOTA_UPDATED", "{}")

    when HyperionCtlCommand::NetRateLimitUpdate(tx_bps, rx_bps, max_pps, max_syn, max_bum)
      if vm.net_devices.size == 0_u64
        return HyperionCtlResponse.failure(req.id, "VM has no network devices", req.id_numeric)
      end
      vm.net_devices[0].pipeline.update_rate_limits!(tx_bps, rx_bps, max_pps, max_syn, max_bum, kvm_abi.clock_monotonic_ns)
      HyperionCtlResponse.success(req.id, vm.net_devices[0].pipeline.stats_json, "NET_QOS_UPDATED", "{}")

    when HyperionCtlCommand::VmDebugSetTrace(enabled, ttl_sec)
      HyperionCtlResponse.success(req.id, vm.debug.set_trace!(enabled, ttl_sec))

    when HyperionCtlCommand::VmDebugTraceTail(limit)
      HyperionCtlResponse.success(req.id, vm.debug.trace_tail_json(limit))

    when HyperionCtlCommand::VmDebugDevices
      HyperionCtlResponse.success(req.id, vm.debug.devices_json)

    when HyperionCtlCommand::VmDebugResetSnapshot
      HyperionCtlResponse.success(req.id, vm.debug.reset_snapshot_json)
  end
  resp.id_numeric = req.id_numeric
  resp
end

pub def handle_hyperionctl_json!(mut vm: vmm.VirtualMachine, raw_json: StrView) -> String
  match parse_hyperionctl_request(raw_json)
    when Ok(req)
      resp = dispatch_hyperionctl!(mut vm, req)
      resp.to_json
    when Err(msg)
      (err_id, err_id_num) = extract_request_id(raw_json)
      HyperionCtlResponse.failure(err_id, msg, err_id_num).to_json
  end
end

# ============================================================================
# Live HyperionCtl Unix Domain Socket Server & Client (Multi-Client NDJSON)
# ============================================================================

pub struct HyperionCtlServer
  socket_path: String
  vm_id: String
  listen_fd: Int32
  client_fds: Array[Int32]
  client_bufs: Array[String]
  requests_served: UInt64
  events_broadcast: UInt64
end

impl Drop for HyperionCtlServer
  def drop!
    close!
  end
end

impl HyperionCtlServer
  pub def bind(socket_path: StrView, backlog: Int32 = 16_i32, vm_id: StrView = "") -> Result[HyperionCtlServer, String]
    fd = kvm_abi.unix_listen(socket_path, backlog)
    if fd < 0_i32
      return Err("failed to bind HyperionCtl socket '#{socket_path}' (rc=#{fd})")
    end
    Ok(HyperionCtlServer.new(
      socket_path: socket_path.to_string,
      vm_id: vm_id.to_string,
      listen_fd: fd,
      client_fds: Array[Int32].new,
      client_bufs: Array[String].new,
      requests_served: 0_u64,
      events_broadcast: 0_u64
    ))
  end

  pub def open? -> Bool = @listen_fd >= 0_i32

  pub def listen_raw_fd -> Int32 = @listen_fd

  pub def active_client_count -> UInt64 = @client_fds.size

  pub def client_fd_at(idx: UInt64) -> Int32
    return -1_i32 if idx >= @client_fds.size
    @client_fds[idx]
  end

  pub def accept_pending!(vm_id: StrView)
    return if @listen_fd < 0_i32
    effective_id = if !vm_id.empty? then vm_id else @vm_id end
    tries = 0_u64
    while tries < 16_u64
      cfd = kvm_abi.unix_accept(@listen_fd)
      break if cfd < 0_i32
      hello = "#{format_hello_event(effective_id)}\n"
      wrc = kvm_abi.fd_write_all(cfd, hello.as_bytes)
      if wrc < 0_i32
        _ = kvm_abi.close_fd(cfd)
      else
        @client_fds.push!(cfd)
        @client_bufs.push!("".to_string)
      end
      tries += 1_u64
    end
  end

  pub def broadcast_event!(event_name: StrView, data_json: StrView = "{}")
    return if @client_fds.size == 0_u64 || event_name.empty?
    wire = "#{format_ctl_event(event_name, data_json)}\n"
    keep_fds = Array[Int32].new
    keep_bufs = Array[String].new
    is_droppable = event_name == "frame_ready"
    i = 0_u64
    while i < @client_fds.size
      cfd = @client_fds[i]
      if is_droppable
        # Skip droppable frame_ready ticks if a slow synchronous client's send buffer is full;
        # reap dead sockets immediately if POLLHUP/POLLERR is asserted.
        match sys.poll_fd(cfd, sys.POLLOUT, 0_i32)
          when Ok(rev)
            if (rev & (sys.POLLHUP | sys.POLLERR)) != 0_i32
              _ = kvm_abi.close_fd(cfd)
              i += 1_u64
              next
            end
            if (rev & sys.POLLOUT) == 0_i32
              keep_fds.push!(cfd)
              keep_bufs.push!(@client_bufs[i].to_string)
              i += 1_u64
              next
            end
          when Err(_) then nil
        end
      end
      wrc = kvm_abi.fd_write_all(cfd, wire.as_bytes)
      if wrc < 0_i32 && !(is_droppable && wrc == -11_i32)
        _ = kvm_abi.close_fd(cfd)
      else
        keep_fds.push!(cfd)
        keep_bufs.push!(@client_bufs[i].to_string)
      end
      i += 1_u64
    end
    @client_fds = take keep_fds
    @client_bufs = take keep_bufs
    @events_broadcast += 1_u64
  end

  pub def broadcast_frame_ready!(seq: UInt64)
    jb = json.JsonBuilder.object
    jb.kv_i64!("seq", seq.to_int)
    broadcast_event!("frame_ready", jb.finish_object!)
  end

  def bytes_to_string(data: Array[UInt8]) -> String
    mut sb = String.new
    i = 0_u64
    while i < data.size
      sb.push_byte!(data[i])
      i += 1_u64
    end
    sb
  end

  # Polls listener + all connected clients once (non-blocking), serving complete NDJSON lines.
  pub def poll_once!(mut vm: vmm.VirtualMachine) -> UInt64
    accept_pending!(vm.config.vm_id)
    served_now = 0_u64
    keep_fds = Array[Int32].new
    keep_bufs = Array[String].new
    pending_events = Array[String].new
    pending_event_data = Array[String].new

    i = 0_u64
    while i < @client_fds.size
      cfd = @client_fds[i]
      buf = @client_bufs[i].to_string
      alive = true

      match kvm_abi.fd_read_nonblock(cfd, 4096_u64)
        when Ok(chunk)
          if chunk.size > 0_u64
            if !hyperionctl_line_len_valid?(buf.size + chunk.size)
              alive = false
            else
              mut sb = String.new
              sb << buf
              sb << bytes_to_string(chunk)
              buf = sb
            end
          end
        when Err(_)
          alive = false
      end

      while alive
        nl = buf.index_of('\n')
        break if nl < 0
        line = buf.slice(0, nl).to_string
        rest_start = nl + 1
        buf = if rest_start < buf.size.to_int
          buf.slice(rest_start, buf.size.to_int).to_string
        else
          "".to_string
        end
        if !line.empty?
          resp_str = match parse_hyperionctl_request(line)
            when Ok(req)
              resp = dispatch_hyperionctl!(mut vm, req)
              if !resp.emit_event.empty?
                pending_events.push!(resp.emit_event.to_string)
                pending_event_data.push!(resp.emit_event_data.to_string)
              end
              resp.to_json
            when Err(msg)
              (err_id, err_id_num) = extract_request_id(line)
              HyperionCtlResponse.failure(err_id, msg, err_id_num).to_json
          end
          wire = "#{resp_str}\n"
          wrc = kvm_abi.fd_write_all(cfd, wire.as_bytes)
          if wrc < 0_i32
            alive = false
          else
            @requests_served += 1_u64
            served_now += 1_u64
          end
        end
      end

      if alive
        keep_fds.push!(cfd)
        keep_bufs.push!(take buf)
      else
        _ = kvm_abi.close_fd(cfd)
      end
      i += 1_u64
    end

    @client_fds = take keep_fds
    @client_bufs = take keep_bufs

    ei = 0_u64
    while ei < pending_events.size
      broadcast_event!(pending_events[ei], pending_event_data[ei])
      ei += 1_u64
    end

    served_now
  end

  pub def close!
    i = 0_u64
    while i < @client_fds.size
      if @client_fds[i] >= 0_i32
        _ = kvm_abi.close_fd(@client_fds[i])
      end
      i += 1_u64
    end
    @client_fds.resize!(0_u64)
    @client_bufs.resize!(0_u64)
    if @listen_fd >= 0_i32
      _ = kvm_abi.close_fd(@listen_fd)
      @listen_fd = -1_i32
    end
    if !@socket_path.empty?
      _ = kvm_abi.unlink_path(@socket_path)
      @socket_path = "".to_string
    end
  end
end

pub struct HyperionCtlClient
  fd: Int32
  rx_buf: String
end

impl Drop for HyperionCtlClient
  def drop!
    close!
  end
end

impl HyperionCtlClient
  pub def connect(socket_path: StrView) -> Result[HyperionCtlClient, String]
    fd = kvm_abi.unix_connect(socket_path)
    if fd < 0_i32
      return Err("failed to connect HyperionCtl client to '#{socket_path}' (rc=#{fd})")
    end
    Ok(HyperionCtlClient.new(fd: fd, rx_buf: "".to_string))
  end

  pub def send_line!(json_req: StrView) -> Result[Unit, String]
    return Err("HyperionCtlClient is closed") if @fd < 0_i32
    wire = "#{json_req}\n"
    rc = kvm_abi.fd_write_all(@fd, wire.as_bytes)
    if rc < 0_i32
      Err("HyperionCtlClient write failed (rc=#{rc})")
    else
      Ok(Unit)
    end
  end

  pub def recv_line!(max_reads: UInt64 = 1000_u64) -> Result[String, String]
    return Err("HyperionCtlClient is closed") if @fd < 0_i32
    tries = 0_u64
    while tries < max_reads
      nl = @rx_buf.index_of('\n')
      if nl >= 0
        line = @rx_buf.slice(0, nl).to_string
        rest_start = nl + 1
        @rx_buf = if rest_start < @rx_buf.size.to_int
          @rx_buf.slice(rest_start, @rx_buf.size.to_int).to_string
        else
          "".to_string
        end
        return Ok(line)
      end
      match kvm_abi.fd_read_nonblock(@fd, 4096_u64)
        when Ok(chunk)
          if chunk.size > 0_u64
            mut sb = String.new
            sb << @rx_buf
            ci = 0_u64
            while ci < chunk.size
              sb.push_byte!(chunk[ci])
              ci += 1_u64
            end
            @rx_buf = sb
          end
        when Err(code)
          return Err("HyperionCtlClient read closed/failed (code=#{code})")
      end
      tries += 1_u64
    end
    Err("HyperionCtlClient timed out waiting for response line")
  end

  pub def close!
    if @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end
end

pub def run_selftest_hyperionctl_socket -> Result[String, String]
  sock_path = "/tmp/hyperion_selftest_ctl.sock"
  shm_path = "/tmp/hyperion_selftest_sock.shm"
  sfd = kvm_abi.open_create_rw(shm_path, 0x180_u32)
  if sfd >= 0_i32
    _ = kvm_abi.ftruncate_fd(sfd, 1048576)
    _ = kvm_abi.close_fd(sfd)
  end
  cfg = vmm.VmConfig.new_default("selftest-sock-ctl", 2_u32, 64_u64)
  cfg.add_shm_device!(shm_path, 1_u64, "shm0")
  cfg.with_vsock!(77_u32)
  vm = try vmm.VirtualMachine.create(take cfg)
  server = try HyperionCtlServer.bind(sock_path, 8_i32, vm.config.vm_id)
  client = try HyperionCtlClient.connect(sock_path)

  _ = try client.send_line!("{\"id\":\"s1\",\"op\":\"vm.status\"}")
  _ = try client.send_line!("{\"id\":\"s2\",\"op\":\"vm.shm_info\"}")
  _ = try client.send_line!("{\"id\":\"s3\",\"op\":\"vm.stats\"}")

  pumps = 0_u64
  while server.requests_served < 3_u64 && pumps < 100_u64
    _ = server.poll_once!(mut vm)
    pumps += 1_u64
  end

  hello = try client.recv_line!
  r1 = try client.recv_line!
  r2 = try client.recv_line!
  r3 = try client.recv_line!

  client.close!
  server.close!
  _ = kvm_abi.unlink_path(shm_path)

  if !("\"event\":\"HELLO\"" in hello) || !("hyperionctl/1.0" in hello)
    return Err("socket HELLO greeting mismatch: #{hello}")
  end
  if !("\"ok\":true" in r1) || !("selftest-sock-ctl" in r1)
    return Err("socket vm.status mismatch: #{r1}")
  end
  if !("\"vsock_cid\":77" in r2) || !("\"shm_devices\":[" in r2)
    return Err("socket vm.shm_info mismatch: #{r2}")
  end
  if !("\"ok\":true" in r3) || !("\"pci_devices\":" in r3)
    return Err("socket vm.stats mismatch: #{r3}")
  end
  Ok("HELLO + 3/3 NDJSON requests served over live AF_UNIX socket (#{sock_path})")
end

# ============================================================================
# Generic VM Specification Schema v1 (`VmSpec`) -> `vmm.VmConfig`
# ============================================================================

pub struct SpecDisk
  id: String
  path: String
  format: String
  cache: String
  bus: String
  discard: Bool
  readonly: Bool
end

pub struct SpecCdrom
  id: String
  path: String
  readonly: Bool
end

pub struct SpecSerialChannel
  name: String
  socket_path: String
end

pub struct SpecShmDevice
  id: String
  path: String
  size_mib: UInt64
end

pub struct VmSpec
  schema_version: UInt32
  vm_id: String
  name: String
  internal_name: String
  uuid: String
  os: String
  cpu_cores: UInt32
  ram_gb: UInt64
  ram_mb: UInt64
  use_q35: Bool
  disks: Array[SpecDisk]
  cdroms: Array[SpecCdrom]
  tap_device: String
  mac_address: String
  net_queues: UInt16
  net_vhost: Bool
  net_model: String
  net_assigned_ip: String
  net_prefix_len: UInt32
  net_gateway_ip: String
  net_dns_ip: String
  net_embedded_dhcp: Bool
  net_anti_spoof: Bool
  net_fw_enabled: Bool
  net_fw_default_deny: Bool
  net_fw_block_quic: Bool
  net_quota_tx_bytes: UInt64
  net_quota_rx_bytes: UInt64
  net_quota_total_bytes: UInt64
  net_rate_tx_bps: UInt64
  net_rate_rx_bps: UInt64
  net_rate_max_pps: UInt64
  net_rate_max_syn_pps: UInt64
  net_rate_max_bum_pps: UInt64
  uefi_firmware: String
  uefi_vars_path: String
  secure_boot: Bool
  boot_order: Array[String]
  boot_once: String
  kernel_path: String
  cmdline: String
  initrd_path: String
  hyperv: Bool
  tpm_enabled: Bool
  tpm_socket_path: String
  serial_channels: Array[SpecSerialChannel]
  hugepages: Bool
  memory_balloon: Bool
  enable_tablet: Bool
  enable_audio: Bool
  audio_shm_path: String
  usb_redir_sockets: Array[String]
  cpu_pinning: Array[Int32]
  shm_devices: Array[SpecShmDevice]
  vsock_enabled: Bool
  vsock_cid: UInt32
  fb_width: UInt32
  fb_height: UInt32
  fb_shm_path: String
  gpu_driver_mode: String
  helios_irq_socket_path: String
  helios_gpu_subclass: UInt8
  ctl_socket_path: String
  pidfile_path: String
  enable_hyperbus: Bool
  sandbox: Bool
end

def hex_nibble(b: UInt8) -> Int32
  if b >= 48_u8 && b <= 57_u8
    (b - 48_u8).to_i32
  elsif b >= 65_u8 && b <= 70_u8
    (b - 55_u8).to_i32
  elsif b >= 97_u8 && b <= 102_u8
    (b - 87_u8).to_i32
  else
    -1_i32
  end
end

pub def parse_mac_address(mac_str: StrView) -> Array[UInt8]
  out = Array[UInt8].new
  b = mac_str.as_bytes
  i = 0_u64
  while i + 1_u64 < b.size && out.size < 6_u64
    hi = hex_nibble(b[i])
    if hi >= 0_i32
      lo = hex_nibble(b[i + 1_u64])
      if lo >= 0_i32
        out.push!(((hi << 4_i32) | lo).to_u8)
        i += 2_u64
        next
      end
    end
    i += 1_u64
  end
  if out.size != 6_u64
    out.resize!(0_u64)
    out.push!(0x52_u8); out.push!(0x54_u8); out.push!(0x00_u8)
    out.push!(0x48_u8); out.push!(0x59_u8); out.push!(0x10_u8)
  end
  out
end

def parse_json_str_elem(elem_raw: StrView) -> Option[String]
  wrapped = "{\"v\":#{elem_raw}}"
  json.get_str(wrapped, "v")
end

def parse_json_i64_elem(elem_raw: StrView) -> Option[Int64]
  wrapped = "{\"v\":#{elem_raw}}"
  json.get_i64(wrapped, "v")
end

impl VmSpec
  pub def new_default(
    name: StrView = "hyperion-vm",
    cpu_cores: UInt32 = 2_u32,
    ram_mb: UInt64 = 1024_u64
  ) -> VmSpec
    vc = if cpu_cores == 0_u32 then 1_u32 else cpu_cores end
    rm = if ram_mb < 16_u64 then 16_u64 else ram_mb end
    VmSpec.new(
      schema_version: 1_u32,
      vm_id: name.to_string,
      name: name.to_string,
      internal_name: name.to_string,
      uuid: "00000000-0000-4000-8000-000000000000".to_string,
      os: "".to_string,
      cpu_cores: vc,
      ram_gb: (rm + 1023_u64) / 1024_u64,
      ram_mb: rm,
      use_q35: true,
      disks: Array[SpecDisk].new,
      cdroms: Array[SpecCdrom].new,
      tap_device: "".to_string,
      mac_address: "52:54:00:48:59:01".to_string,
      net_queues: clamp_net_queues(vc.to_u64).to_u16,
      net_vhost: false,
      net_model: "virtio-net".to_string,
      net_assigned_ip: "".to_string,
      net_prefix_len: 24_u32,
      net_gateway_ip: "".to_string,
      net_dns_ip: "".to_string,
      net_embedded_dhcp: false,
      net_anti_spoof: false,
      net_fw_enabled: false,
      net_fw_default_deny: false,
      net_fw_block_quic: false,
      net_quota_tx_bytes: 0_u64,
      net_quota_rx_bytes: 0_u64,
      net_quota_total_bytes: 0_u64,
      net_rate_tx_bps: 0_u64,
      net_rate_rx_bps: 0_u64,
      net_rate_max_pps: 0_u64,
      net_rate_max_syn_pps: 0_u64,
      net_rate_max_bum_pps: 0_u64,
      uefi_firmware: "".to_string,
      uefi_vars_path: "".to_string,
      secure_boot: false,
      boot_order: Array[String].new,
      boot_once: "".to_string,
      kernel_path: "".to_string,
      cmdline: "".to_string,
      initrd_path: "".to_string,
      hyperv: false,
      tpm_enabled: false,
      tpm_socket_path: "".to_string,
      serial_channels: Array[SpecSerialChannel].new,
      hugepages: false,
      memory_balloon: true,
      enable_tablet: true,
      enable_audio: false,
      audio_shm_path: "".to_string,
      usb_redir_sockets: Array[String].new,
      cpu_pinning: Array[Int32].new,
      shm_devices: Array[SpecShmDevice].new,
      vsock_enabled: false,
      vsock_cid: 0_u32,
      fb_width: 1280_u32,
      fb_height: 720_u32,
      fb_shm_path: "".to_string,
      gpu_driver_mode: "legacy".to_string,
      helios_irq_socket_path: "".to_string,
      helios_gpu_subclass: pci.HELIOS_GPU_SUBCLASS_VGA,
      ctl_socket_path: "".to_string,
      pidfile_path: "".to_string,
      enable_hyperbus: false,
      sandbox: false
    )
  end

  pub def to_vm_config -> vmm.VmConfig
    ram_mib = if @ram_mb > 0_u64
      @ram_mb
    elsif @ram_gb > 0_u64
      @ram_gb * 1024_u64
    else
      1024_u64
    end

    cfg = vmm.VmConfig.new_default(@name, @cpu_cores, ram_mib)
    cfg.vm_id = @vm_id.to_string
    cfg.internal_name = @internal_name.to_string
    cfg.vm_uuid = @uuid.to_string
    cfg.use_q35 = @use_q35
    cfg.hugepages = @hugepages
    cfg.enable_balloon = @memory_balloon
    cfg.enable_tablet = @enable_tablet
    eff_audio_path = if !@enable_audio
      "".to_string
    elsif !@audio_shm_path.empty?
      @audio_shm_path.to_string
    elsif !@fb_shm_path.empty?
      fb_dir = fspath.dirname(@fb_shm_path)
      base_id = if !@vm_id.empty? then @vm_id else @name end
      if !fb_dir.empty? && fb_dir != "."
        "#{fb_dir}/#{base_id}.audio"
      else
        "#{base_id}.audio"
      end
    else
      "".to_string
    end
    cfg.with_audio!(@enable_audio, eff_audio_path)
    cfg.with_uefi!(@uefi_firmware, @uefi_vars_path, @secure_boot)
    cfg.with_tpm!(@tpm_enabled, @tpm_socket_path)
    cfg.with_hyperv!(@hyperv)
    cfg.kernel_path = @kernel_path.to_string
    if !@cmdline.empty?
      cfg.cmdline = @cmdline.to_string
    end
    cfg.initrd_path = @initrd_path.to_string

    nq = if @net_queues > 0_u16 then @net_queues else clamp_net_queues(@cpu_cores.to_u64).to_u16 end
    cfg.with_net!(@tap_device, parse_mac_address(@mac_address), nq, @net_vhost && !@tap_device.empty?)
    cfg.net_model = @net_model.to_string
    cfg.net_assigned_ip = net_pipeline.parse_ipv4_str(@net_assigned_ip) ?? 0_u32
    cfg.net_prefix_len = @net_prefix_len
    cfg.net_gateway_ip = net_pipeline.parse_ipv4_str(@net_gateway_ip) ?? 0_u32
    cfg.net_dns_ip = net_pipeline.parse_ipv4_str(@net_dns_ip) ?? 0_u32
    cfg.net_embedded_dhcp = @net_embedded_dhcp
    cfg.net_anti_spoof = @net_anti_spoof
    cfg.net_fw_enabled = @net_fw_enabled
    cfg.net_fw_default_deny = @net_fw_default_deny
    cfg.net_fw_block_quic = @net_fw_block_quic
    cfg.net_quota_tx_bytes = @net_quota_tx_bytes
    cfg.net_quota_rx_bytes = @net_quota_rx_bytes
    cfg.net_quota_total_bytes = @net_quota_total_bytes
    cfg.net_rate_tx_bps = @net_rate_tx_bps
    cfg.net_rate_rx_bps = @net_rate_rx_bps
    cfg.net_rate_max_pps = @net_rate_max_pps
    cfg.net_rate_max_syn_pps = @net_rate_max_syn_pps
    cfg.net_rate_max_bum_pps = @net_rate_max_bum_pps

    bo = Array[String].new
    bi = 0_u64
    while bi < @boot_order.size
      bo.push!(@boot_order[bi].to_string)
      bi += 1_u64
    end
    cfg.boot_order = take bo
    cfg.boot_once = @boot_once.to_string

    pin_copy = Array[Int32].new
    pi = 0_u64
    while pi < @cpu_pinning.size
      pin_copy.push!(@cpu_pinning[pi])
      pi += 1_u64
    end
    cfg.with_cpu_pinning!(take pin_copy)

    cfg.with_display!(@fb_width, @fb_height, @fb_shm_path)
    if @gpu_driver_mode == "helios-wddm"
      cfg.with_gpu_driver_mode!(@gpu_driver_mode, @helios_irq_socket_path, @helios_gpu_subclass)
    end
    cfg.ctl_socket_path = @ctl_socket_path.to_string
    cfg.pidfile_path = @pidfile_path.to_string

    # Structured disks[]
    i = 0_u64
    while i < @disks.size
      d = @disks[i]
      if !d.path.empty?
        did = if !d.id.empty? then d.id.to_string else "disk#{i}" end
        cfg.disks.push!(vmm.VmDiskSpec.new(
          id: did.to_string,
          path: d.path.to_string,
          read_only: d.readonly,
          removable: false,
          bus: d.bus.to_string,
          serial: did,
          cache_mode: if !d.cache.empty? then d.cache.to_string else "writeback".to_string end,
          format: if !d.format.empty? then d.format.to_string else "raw".to_string end,
          discard: d.discard
        ))
      end
      i += 1_u64
    end

    # Structured cdroms[]
    ci = 0_u64
    while ci < @cdroms.size
      c = @cdroms[ci]
      cid = if !c.id.empty? then c.id.to_string else "cdrom#{ci}" end
      cfg.disks.push!(vmm.VmDiskSpec.new(
        id: cid.to_string,
        path: c.path.to_string,
        read_only: true,
        removable: true,
        bus: "ahci".to_string,
        serial: cid,
        cache_mode: "none".to_string,
        format: "raw".to_string,
        discard: false
      ))
      ci += 1_u64
    end

    # Structured serialChannels[]
    si = 0_u64
    while si < @serial_channels.size
      cfg.add_serial_channel!(@serial_channels[si].name, @serial_channels[si].socket_path)
      si += 1_u64
    end

    # Structured shmDevices[]
    hi = 0_u64
    while hi < @shm_devices.size
      sd = @shm_devices[hi]
      if !sd.path.empty? && sd.size_mib > 0_u64
        sid = if !sd.id.empty? then sd.id.to_string else "shm#{hi}" end
        cfg.add_shm_device!(sd.path, clamp_shm_mib(sd.size_mib), sid)
      end
      hi += 1_u64
    end

    # Structured vsock{}
    if @vsock_enabled && @vsock_cid >= 3_u32
      cfg.with_vsock!(@vsock_cid)
    end
    # USB redirection sockets (xHCI 1.2 + usbredir 0.7)
    ui = 0_u64
    while ui < @usb_redir_sockets.size
      if !@usb_redir_sockets[ui].empty?
        cfg.add_usb_redir_socket!(@usb_redir_sockets[ui])
      end
      ui += 1_u64
    end
    cfg.with_hyperbus!(@enable_hyperbus)
    cfg.with_sandbox!(@sandbox)
    cfg
  end

  pub def to_json -> String
    jb = json.JsonBuilder.object
    jb.kv_i64!("schemaVersion", @schema_version.to_int)
    jb.kv_str!("vmId", @vm_id)
    jb.kv_str!("name", @name)
    jb.kv_str!("internalName", @internal_name)
    jb.kv_str!("uuid", @uuid)
    jb.kv_str!("os", @os)
    jb.kv_i64!("cpuCores", @cpu_cores.to_int)
    jb.kv_i64!("ramGB", @ram_gb.to_int)
    jb.kv_i64!("ramMB", @ram_mb.to_int)
    jb.kv_bool!("useQ35", @use_q35)
    jb.kv_bool!("hugepages", @hugepages)
    jb.kv_bool!("memoryBalloon", @memory_balloon)
    jb.kv_bool!("hyperv", @hyperv)
    jb.kv_bool!("secureBoot", @secure_boot)
    jb.kv_bool!("enableHyperbus", @enable_hyperbus)
    jb.kv_bool!("sandbox", @sandbox)
    jb.kv_str!("uefiFirmware", @uefi_firmware)
    jb.kv_str!("uefiVarsPath", @uefi_vars_path)
    if !@boot_once.empty?
      jb.kv_str!("bootOnce", @boot_once)
    end

    d_arr = json.JsonArrayBuilder.new
    di = 0_u64
    while di < @disks.size
      db = json.JsonBuilder.object
      db.kv_str!("id", @disks[di].id)
      db.kv_str!("path", @disks[di].path)
      db.kv_str!("format", @disks[di].format)
      db.kv_str!("cache", @disks[di].cache)
      if !@disks[di].bus.empty?
        db.kv_str!("bus", @disks[di].bus)
      end
      db.kv_bool!("discard", @disks[di].discard)
      db.kv_bool!("readonly", @disks[di].readonly)
      d_arr.push_raw!(db.finish_object!)
      di += 1_u64
    end
    jb.kv_raw!("disks", d_arr.finish!)

    c_arr = json.JsonArrayBuilder.new
    ci = 0_u64
    while ci < @cdroms.size
      cb = json.JsonBuilder.object
      cb.kv_str!("id", @cdroms[ci].id)
      cb.kv_str!("path", @cdroms[ci].path)
      cb.kv_bool!("readonly", @cdroms[ci].readonly)
      c_arr.push_raw!(cb.finish_object!)
      ci += 1_u64
    end
    jb.kv_raw!("cdroms", c_arr.finish!)

    nb = json.JsonBuilder.object
    nb.kv_str!("tapDevice", @tap_device)
    nb.kv_str!("macAddress", @mac_address)
    nb.kv_i64!("queues", @net_queues.to_int)
    nb.kv_bool!("vhost", @net_vhost)
    jb.kv_raw!("network", nb.finish_object!)

    tb = json.JsonBuilder.object
    tb.kv_bool!("enabled", @tpm_enabled)
    tb.kv_str!("socketPath", @tpm_socket_path)
    jb.kv_raw!("tpm", tb.finish_object!)

    s_arr = json.JsonArrayBuilder.new
    si = 0_u64
    while si < @serial_channels.size
      sb = json.JsonBuilder.object
      sb.kv_str!("name", @serial_channels[si].name)
      sb.kv_str!("socketPath", @serial_channels[si].socket_path)
      s_arr.push_raw!(sb.finish_object!)
      si += 1_u64
    end
    jb.kv_raw!("serialChannels", s_arr.finish!)

    jb.kv_bool!("enableTablet", @enable_tablet)
    jb.kv_bool!("enableAudio", @enable_audio)
    aud = json.JsonBuilder.object
    aud.kv_bool!("enabled", @enable_audio)
    aud.kv_str!("shmPath", @audio_shm_path)
    jb.kv_raw!("audio", aud.finish_object!)

    disp = json.JsonBuilder.object
    disp.kv_i64!("width", @fb_width.to_int)
    disp.kv_i64!("height", @fb_height.to_int)
    disp.kv_str!("fbShmPath", @fb_shm_path)
    jb.kv_raw!("display", disp.finish_object!)
    jb.kv_str!("gpuDriverMode", @gpu_driver_mode)
    if !@helios_irq_socket_path.empty?
      jb.kv_str!("heliosIrqSocketPath", @helios_irq_socket_path)
    end
    if @helios_gpu_subclass != pci.HELIOS_GPU_SUBCLASS_VGA
      jb.kv_i64!("heliosGpuSubclass", @helios_gpu_subclass.to_int)
    end

    shm_arr = json.JsonArrayBuilder.new
    hi = 0_u64
    while hi < @shm_devices.size
      hb = json.JsonBuilder.object
      hb.kv_str!("id", @shm_devices[hi].id)
      hb.kv_str!("path", @shm_devices[hi].path)
      hb.kv_i64!("sizeMB", @shm_devices[hi].size_mib.to_int)
      shm_arr.push_raw!(hb.finish_object!)
      hi += 1_u64
    end
    jb.kv_raw!("shmDevices", shm_arr.finish!)

    vb = json.JsonBuilder.object
    vb.kv_bool!("enabled", @vsock_enabled)
    vb.kv_i64!("cid", @vsock_cid.to_int)
    jb.kv_raw!("vsock", vb.finish_object!)

    if @usb_redir_sockets.size > 0_u64
      u_arr = json.JsonArrayBuilder.new
      ui = 0_u64
      while ui < @usb_redir_sockets.size
        u_arr.push_str!(@usb_redir_sockets[ui])
        ui += 1_u64
      end
      jb.kv_raw!("usbRedirSockets", u_arr.finish!)
    end

    jb.kv_str!("ctlSocketPath", @ctl_socket_path)
    jb.kv_str!("pidfilePath", @pidfile_path)
    jb.finish_object!
  end

  pub def from_json(raw: StrView) -> Result[VmSpec, String]
    if !json.valid?(raw)
      return Err("invalid VmSpec JSON")
    end
    vm_id = json.get_str(raw, "vmId") ?? "vm-0001".to_string
    name = json.get_str(raw, "name") ?? vm_id
    cores = (json.get_i64(raw, "cpuCores") ?? 2).to_u32

    ram_mb_opt = json.get_i64(raw, "ramMB")
    ram_gb_opt = json.get_i64(raw, "ramGB")
    ram_mb_val: UInt64 = if ram_mb_opt.some? && ram_mb_opt > 0
      ram_mb_opt.to_u64
    elsif ram_gb_opt.some? && ram_gb_opt > 0
      ram_gb_opt.to_u64 * 1024_u64
    else
      1024_u64
    end
    ram_gb_val: UInt64 = if ram_gb_opt.some? && ram_gb_opt > 0
      ram_gb_opt.to_u64
    else
      (ram_mb_val + 1023_u64) / 1024_u64
    end

    spec = VmSpec.new_default(name, cores, ram_mb_val)
    spec.vm_id = vm_id
    spec.ram_gb = ram_gb_val

    if v = json.get_i64(raw, "schemaVersion")
      spec.schema_version = v.to_u32
    end
    if v = json.get_str(raw, "internalName")
      spec.internal_name = v
    end
    if v = json.get_str(raw, "uuid")
      spec.uuid = v
    end
    if v = json.get_str(raw, "os")
      spec.os = v
    end
    if v = json.get_bool(raw, "useQ35")
      spec.use_q35 = v
    end
    if v = json.get_str(raw, "uefiFirmware")
      spec.uefi_firmware = v
    end
    if v = json.get_str(raw, "uefiVarsPath")
      spec.uefi_vars_path = v
    end
    if v = json.get_bool(raw, "secureBoot")
      spec.secure_boot = v
    end
    if v = json.get_bool(raw, "hyperv")
      spec.hyperv = v
    end
    if v = json.get_str(raw, "bootOnce")
      spec.boot_once = v
    end
    if v = json.get_str(raw, "kernelPath")
      spec.kernel_path = v
    end
    if v = json.get_str(raw, "cmdline")
      spec.cmdline = v
    end
    if v = json.get_str(raw, "initrdPath")
      spec.initrd_path = v
    end
    if v = json.get_bool(raw, "hugepages")
      spec.hugepages = v
    end
    if v = json.get_bool(raw, "memoryBalloon")
      spec.memory_balloon = v
    end
    if v = json.get_bool(raw, "enableTablet")
      spec.enable_tablet = v
    end
    if v = json.get_bool(raw, "enableAudio")
      spec.enable_audio = v
    end
    if v = json.get_bool(raw, "enableHyperbus")
      spec.enable_hyperbus = v
    elsif v = json.get_bool(raw, "enable_hyperbus")
      spec.enable_hyperbus = v
    end
    if v = json.get_bool(raw, "sandbox")
      spec.sandbox = v
    end
    if v = json.get_str(raw, "gpuDriverMode")
      spec.gpu_driver_mode = if v == "helios-wddm" then "helios-wddm".to_string else "legacy".to_string end
    elsif v = json.get_str(raw, "gpu_driver_mode")
      spec.gpu_driver_mode = if v == "helios-wddm" then "helios-wddm".to_string else "legacy".to_string end
    end
    if v = json.get_str(raw, "heliosIrqSocketPath")
      spec.helios_irq_socket_path = v
    elsif v = json.get_str(raw, "helios_irq_socket_path")
      spec.helios_irq_socket_path = v
    end
    if v = json.get_i64(raw, "heliosGpuSubclass")
      spec.helios_gpu_subclass = if v == 2 then pci.HELIOS_GPU_SUBCLASS_3D else pci.HELIOS_GPU_SUBCLASS_VGA end
    elsif v = json.get_i64(raw, "helios_gpu_subclass")
      spec.helios_gpu_subclass = if v == 2 then pci.HELIOS_GPU_SUBCLASS_3D else pci.HELIOS_GPU_SUBCLASS_VGA end
    end
    if v = json.get_str(raw, "ctlSocketPath")
      spec.ctl_socket_path = v
    end
    if v = json.get_str(raw, "pidfilePath")
      spec.pidfile_path = v
    end

    # Parse cpuPinning[]
    match json.get_raw(raw, "cpuPinning")
      when Some(pin_raw)
        n = json.array_len(pin_raw)
        i = 0
        while i < n
          match json.array_get(pin_raw, i)
            when Some(elem)
              match parse_json_i64_elem(elem)
                when Some(c) then spec.cpu_pinning.push!(c.to_i32)
                when None then nil
              end
            when None then nil
          end
          i += 1
        end
      when None then nil
    end

    # Parse bootOrder[]
    match json.get_raw(raw, "bootOrder")
      when Some(bo_raw)
        n = json.array_len(bo_raw)
        if n > 0
          spec.boot_order = Array[String].new
          i = 0
          while i < n
            match json.array_get(bo_raw, i)
              when Some(elem)
                match parse_json_str_elem(elem)
                  when Some(s) then spec.boot_order.push!(s)
                  when None then nil
                end
              when None then nil
            end
            i += 1
          end
        end
      when None then nil
    end

    # Parse disks[]
    match json.get_raw(raw, "disks")
      when Some(disks_raw)
        n = json.array_len(disks_raw)
        i = 0
        while i < n
          match json.array_get(disks_raw, i)
            when Some(obj)
              d_path = json.get_str(obj, "path") ?? "".to_string
              if !d_path.empty?
                d_id = json.get_str(obj, "id") ?? "disk#{i}"
                d_fmt = json.get_str(obj, "format") ?? "raw".to_string
                d_cache = json.get_str(obj, "cache") ?? "writeback".to_string
                d_bus = json.get_str(obj, "bus") ?? "".to_string
                d_disc = json.get_bool(obj, "discard") ?? true
                d_ro = json.get_bool(obj, "readonly") ?? false
                spec.disks.push!(SpecDisk.new(
                  id: d_id, path: d_path, format: d_fmt, cache: d_cache, bus: d_bus, discard: d_disc, readonly: d_ro
                ))
              end
            when None then nil
          end
          i += 1
        end
      when None then nil
    end

    # Parse cdroms[]
    match json.get_raw(raw, "cdroms")
      when Some(cds_raw)
        n = json.array_len(cds_raw)
        i = 0
        while i < n
          match json.array_get(cds_raw, i)
            when Some(obj)
              c_id = json.get_str(obj, "id") ?? "cdrom#{i}"
              c_path = json.get_str(obj, "path") ?? "".to_string
              c_ro = json.get_bool(obj, "readonly") ?? true
              spec.cdroms.push!(SpecCdrom.new(id: c_id, path: c_path, readonly: c_ro))
            when None then nil
          end
          i += 1
        end
      when None then nil
    end

    # Parse network{}
    match json.get_raw(raw, "network")
      when Some(net_raw)
        if v = json.get_str(net_raw, "tapDevice")
          spec.tap_device = v
        end
        if v = json.get_str(net_raw, "macAddress")
          spec.mac_address = v
        end
        if v = json.get_i64(net_raw, "queues")
          spec.net_queues = v.to_u16
        end
        if v = json.get_bool(net_raw, "vhost")
          spec.net_vhost = v
        end
        if v = json.get_str(net_raw, "model")
          spec.net_model = v
        end
        match json.get_raw(net_raw, "ipConfig")
          when Some(ip_raw)
            if v = json.get_str(ip_raw, "assignedIp") then spec.net_assigned_ip = v end
            if v = json.get_i64(ip_raw, "prefixLen") then spec.net_prefix_len = v.to_u32 end
            if v = json.get_str(ip_raw, "gatewayIp") then spec.net_gateway_ip = v end
            if v = json.get_str(ip_raw, "dnsIp") then spec.net_dns_ip = v end
            if v = json.get_bool(ip_raw, "embeddedDhcp") then spec.net_embedded_dhcp = v end
            if v = json.get_bool(ip_raw, "antiSpoofing") then spec.net_anti_spoof = v end
          when None then nil
        end
        match json.get_raw(net_raw, "firewall")
          when Some(fw_raw)
            if v = json.get_bool(fw_raw, "enabled") then spec.net_fw_enabled = v end
            if v = json.get_str(fw_raw, "defaultPolicy")
              spec.net_fw_default_deny = (v == "deny" || v == "DROP" || v == "DefaultDeny")
            end
            if v = json.get_bool(fw_raw, "blockQuic443") then spec.net_fw_block_quic = v end
          when None then nil
        end
        match json.get_raw(net_raw, "quota")
          when Some(q_raw)
            if v = json.get_i64(q_raw, "txLimitBytes") then spec.net_quota_tx_bytes = v.to_u64 end
            if v = json.get_i64(q_raw, "rxLimitBytes") then spec.net_quota_rx_bytes = v.to_u64 end
            if v = json.get_i64(q_raw, "totalLimitBytes") then spec.net_quota_total_bytes = v.to_u64 end
          when None then nil
        end
        match json.get_raw(net_raw, "rateLimits")
          when Some(rl_raw)
            if v = json.get_i64(rl_raw, "txBytesPerSec") then spec.net_rate_tx_bps = v.to_u64 end
            if v = json.get_i64(rl_raw, "rxBytesPerSec") then spec.net_rate_rx_bps = v.to_u64 end
            if v = json.get_i64(rl_raw, "maxTxPps") then spec.net_rate_max_pps = v.to_u64 end
            if v = json.get_i64(rl_raw, "maxSynPps") then spec.net_rate_max_syn_pps = v.to_u64 end
            if v = json.get_i64(rl_raw, "maxBumPps") then spec.net_rate_max_bum_pps = v.to_u64 end
          when None then nil
        end
      when None then nil
    end

    # Parse tpm{}
    match json.get_raw(raw, "tpm")
      when Some(tpm_raw)
        if v = json.get_bool(tpm_raw, "enabled")
          spec.tpm_enabled = v
        end
        if v = json.get_str(tpm_raw, "socketPath")
          spec.tpm_socket_path = v
        end
      when None then nil
    end

    # Parse serialChannels[]
    match json.get_raw(raw, "serialChannels")
      when Some(ch_raw)
        n = json.array_len(ch_raw)
        i = 0
        while i < n
          match json.array_get(ch_raw, i)
            when Some(obj)
              cname = json.get_str(obj, "name") ?? "".to_string
              csock = json.get_str(obj, "socketPath") ?? "".to_string
              if !cname.empty?
                spec.serial_channels.push!(SpecSerialChannel.new(name: cname, socket_path: csock))
              end
            when None then nil
          end
          i += 1
        end
      when None then nil
    end

    # Parse display{}
    match json.get_raw(raw, "display")
      when Some(disp_raw)
        if v = json.get_i64(disp_raw, "width")
          spec.fb_width = v.to_u32
        end
        if v = json.get_i64(disp_raw, "height")
          spec.fb_height = v.to_u32
        end
        if v = json.get_str(disp_raw, "fbShmPath")
          spec.fb_shm_path = v
        end
      when None then nil
    end

    # Parse audio{}
    match json.get_raw(raw, "audio")
      when Some(aud_raw)
        if v = json.get_bool(aud_raw, "enabled")
          spec.enable_audio = v
        end
        if v = json.get_str(aud_raw, "shmPath")
          spec.audio_shm_path = v
        end
      when None then nil
    end

    # Parse shmDevices[]
    match json.get_raw(raw, "shmDevices")
      when Some(shm_raw)
        n = json.array_len(shm_raw)
        i = 0
        while i < n
          match json.array_get(shm_raw, i)
            when Some(obj)
              s_id = json.get_str(obj, "id") ?? "shm#{i}"
              s_path = json.get_str(obj, "path") ?? "".to_string
              s_mb = (json.get_i64(obj, "sizeMB") ?? 0).to_u64
              if !s_path.empty? && s_mb > 0_u64
                spec.shm_devices.push!(SpecShmDevice.new(id: s_id, path: s_path, size_mib: s_mb))
              end
            when None then nil
          end
          i += 1
        end
      when None then nil
    end

    # Parse vsock{}
    match json.get_raw(raw, "vsock")
      when Some(vs_raw)
        if v = json.get_bool(vs_raw, "enabled")
          spec.vsock_enabled = v
        end
        if v = json.get_i64(vs_raw, "cid")
          spec.vsock_cid = v.to_u32
          if v >= 3 && json.get_bool(vs_raw, "enabled").none?
            spec.vsock_enabled = true
          end
        end
      when None then nil
    end

    # Parse usbRedirSockets[]
    match json.get_raw(raw, "usbRedirSockets")
      when Some(usb_raw)
        n = json.array_len(usb_raw)
        i = 0
        while i < n
          match json.array_get(usb_raw, i)
            when Some(elem)
              match parse_json_str_elem(elem)
                when Some(s)
                  if !s.empty?
                    spec.usb_redir_sockets.push!(s)
                  end
                when None then nil
              end
            when None then nil
          end
          i += 1
        end
      when None then nil
    end

    Ok(spec)
  end
end
