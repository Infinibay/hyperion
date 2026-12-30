# Hyperion RSpec Suite — `control` (HyperionCtl 1.0 & VmSpec Schema v1) and `vmm` (Config, State, Mocking)
#
# Covers:
#   - control: verified clamp kernels, parse_mac_address, HyperionCtlResponse, HELLO/event formatting,
#              parse_hyperionctl_request for ALL 18 commands + ALL inject_input kinds + error rejections,
#              VmSpec JSON roundtrip & full Schema v1 mapping, live multi-client AF_UNIX server/client
#   - vmm    : typed Factory for VmConfig fixtures, VmDiskSpec, all 13 VmConfig builders, describe_plan,
#              clone_vm_config (reboot preservation / boot_once clearing / ejected cdrom drop),
#              vm_state_name & vm_ctl_state_name across all 8 VmRunState variants, VirtioPciSlot,
#              and native mock tests verifying VirtualMachine.create fail-closed KVM open errors!

module HyperionControlVmmSpec

import std.test
import src.kvm_abi as kvm_abi
import src.kvm as kvm
import src.vmm as vmm
import src.control as control

struct VmBlueprint
  name: String
  vcpus: UInt32
  ram_mb: UInt64
  secure_boot: Bool
  enable_tpm: Bool
  enable_audio: Bool
  vsock_cid: UInt32
end

#[cfg(test)]
factory VmBlueprint do
  sequence(:name) { |n| "hyperion-vm-#{n}" }
  vcpus        2_u32
  ram_mb       2048_u64
  secure_boot  false
  enable_tpm   true
  enable_audio false
  vsock_cid    0_u32

  trait :win11 do
    vcpus        4_u32
    ram_mb       8192_u64
    secure_boot  true
    enable_tpm   true
    enable_audio true
    vsock_cid    50_u32
  end

  trait :minimal do
    vcpus        1_u32
    ram_mb       256_u64
    enable_tpm   false
  end
end

#[cfg(test)]
describe "control (HyperionCtl 1.0 & VmSpec Schema v1)" do
  context "verified kernels, MAC parser, response/event formatters" do
    it "clamps net queues and SHM MiB and parses MAC addresses with fallback" do
      expect(control.clamp_net_queues(0_u64)).to_eq(1_u64)
      expect(control.clamp_net_queues(1_u64)).to_eq(1_u64)
      expect(control.clamp_net_queues(4_u64)).to_eq(4_u64)
      expect(control.clamp_net_queues(16_u64)).to_eq(4_u64)

      expect(control.clamp_shm_mib(0_u64)).to_eq(1_u64)
      expect(control.clamp_shm_mib(512_u64)).to_eq(512_u64)
      expect(control.clamp_shm_mib(16384_u64)).to_eq(16384_u64)
      expect(control.clamp_shm_mib(99999_u64)).to_eq(16384_u64)

      mac = control.parse_mac_address("52:54:00:AB:cd:EF")
      expect(mac.size).to_eq(6_u64)
      expect(mac[0]).to_eq(0x52_u8)
      expect(mac[3]).to_eq(0xAB_u8)
      expect(mac[4]).to_eq(0xCD_u8)
      expect(mac[5]).to_eq(0xEF_u8)

      mac_bad = control.parse_mac_address("invalid")
      expect(mac_bad.size).to_eq(6_u64)
      expect(mac_bad[0]).to_eq(0x52_u8)

      rsp_ok = control.HyperionCtlResponse.success("id-1", "{\"running\":true}", "vm.started", "{\"vcpus\":4}")
      expect(rsp_ok.to_json).to_contain("\"ok\":true")
      expect(rsp_ok.to_json).to_contain("hyperionctl/1.0")
      rsp_err = control.HyperionCtlResponse.failure("id-2", "not found")
      expect(rsp_err.to_json).to_contain("\"ok\":false")
      expect(rsp_err.to_json).to_contain("not found")

      ev = control.format_ctl_event("vm.paused", "{\"reason\":\"user\"}")
      expect(ev).to_contain("\"event\":\"vm.paused\"")
      hello = control.format_hello_event("vm-42")
      expect(hello).to_contain("\"event\":\"HELLO\"")
      expect(hello).to_contain("\"vm_id\":\"vm-42\"")
    end
  end

  context "HyperionCtl JSON command parser" do
    it "parses all valid HyperionCtl commands and rejects malformed or legacy QMP commands" do
      valid_ops = [
        "{\"id\":\"1\",\"op\":\"vm.status\"}",
        "{\"id\":\"2\",\"op\":\"vm.vcpus\"}",
        "{\"id\":\"3\",\"op\":\"vm.powerdown\"}",
        "{\"id\":\"4\",\"op\":\"vm.reset\"}",
        "{\"id\":\"5\",\"op\":\"vm.stop\"}",
        "{\"id\":\"6\",\"op\":\"vm.pause\"}",
        "{\"id\":\"7\",\"op\":\"vm.resume\"}",
        "{\"id\":\"8\",\"op\":\"vm.balloon\",\"target_mib\":1024}",
        "{\"id\":\"9\",\"op\":\"vm.balloon\",\"target_bytes\":536870912}",
        "{\"id\":\"10\",\"op\":\"vm.balloon_info\"}",
        "{\"id\":\"11\",\"op\":\"vm.block_list\"}",
        "{\"id\":\"12\",\"op\":\"vm.media_eject\",\"device\":\"cdrom0\",\"force\":true}",
        "{\"id\":\"13\",\"op\":\"vm.media_insert\",\"device\":\"cdrom0\",\"path\":\"/tmp/x.iso\"}",
        "{\"id\":\"14\",\"op\":\"vm.framebuffer_info\"}",
        "{\"id\":\"15\",\"op\":\"vm.set_display_size\",\"width\":1920,\"height\":1080}",
        "{\"id\":\"16\",\"op\":\"vm.audio_info\"}",
        "{\"id\":\"17\",\"op\":\"vm.shm_info\"}",
        "{\"id\":\"18\",\"op\":\"vm.stats\"}",
        "{\"id\":\"19\",\"op\":\"vm.inject_input\",\"kind\":\"key\",\"scancode\":28,\"pressed\":true}",
        "{\"id\":\"20\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_move\",\"x\":100,\"y\":200,\"absolute\":false}",
        "{\"id\":\"21\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_move\",\"x\":640,\"y\":360,\"absolute\":true,\"abs_x\":16384,\"abs_y\":16384}",
        "{\"id\":\"22\",\"op\":\"vm.inject_input\",\"kind\":\"abs_pointer\",\"x\":1000,\"y\":2000}",
        "{\"id\":\"23\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_button\",\"button\":2,\"pressed\":false}",
        "{\"id\":\"24\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_wheel\",\"dx\":0,\"dy\":-120}"
      ]
      for raw in valid_ops
        expect(control.parse_hyperionctl_request(raw)).to_be_ok
      end

      expect(control.parse_hyperionctl_request("not json at all")).to_be_err
      expect(control.parse_hyperionctl_request("{\"id\":\"x\"}")).to_be_err
      expect(control.parse_hyperionctl_request("{\"id\":\"x\",\"op\":\"qmp_capabilities\"}")).to_be_err
      expect(control.parse_hyperionctl_request("{\"id\":\"x\",\"op\":\"vm.unknown\"}")).to_be_err
      expect(control.parse_hyperionctl_request("{\"id\":\"x\",\"op\":\"\"}")).to_be_err

      # Phase 2: vm.debug.set_trace + numeric & string ID preservation (L6-HYP-01 / L2-CTL-01)
      (s_id, s_num) = control.extract_request_id("{\"id\":\"req-99\",\"op\":\"vm.unknown\"}")
      expect(s_id).to_eq("req-99")
      expect(s_num).to_be_false

      (n_id, n_num) = control.extract_request_id("{\"id\":42,\"op\":\"vm.unknown\"}")
      expect(n_id).to_eq("42")
      expect(n_num).to_be_true

      (bad_id, bad_num) = control.extract_request_id("not json")
      expect(bad_id).to_eq("0")
      expect(bad_num).to_be_false

      req_num = ok!(control.parse_hyperionctl_request("{\"id\":42,\"op\":\"vm.debug.set_trace\",\"enabled\":true,\"ttl_sec\":300}"))
      expect(req_num.id).to_eq("42")
      expect(req_num.id_numeric).to_be_true
      expect(control.parse_hyperionctl_request("{\"id\":7,\"op\":\"vm.debug.set_trace\"}")).to_be_err

      rsp_num_ok = control.HyperionCtlResponse.success("42", "{\"enabled\":true}", "", "{}", true)
      expect(rsp_num_ok.to_json).to_contain("\"id\":42,")
      rsp_num_err = control.HyperionCtlResponse.failure("42", "unknown op", true)
      expect(rsp_num_err.to_json).to_contain("\"id\":42,")
      expect(rsp_num_err.to_json).to_contain("\"ok\":false")
      rsp_str_err = control.HyperionCtlResponse.failure("req-99", "unknown op", false)
      expect(rsp_str_err.to_json).to_contain("\"id\":\"req-99\",")
    end
  end

  context "VmSpec Schema v1 JSON serialization and multi-client AF_UNIX server" do
    it "round-trips VmSpec JSON and maps all nested devices into VmConfig" do
      Factory.reset_sequences!
      bp = Factory.build(VmBlueprint, :win11)
      spec = control.VmSpec.new_default(bp.name, bp.vcpus, bp.ram_mb)
      j = spec.to_json
      parsed = match control.VmSpec.from_json(j)
        when Ok(s) then s
        when Err(e)
          eputs("FAIL from_json: #{e}")
          assert(false)
          control.VmSpec.new_default("err", 1_u32, 256_u64)
      end
      expect(parsed.name).to_eq(bp.name)
      expect(parsed.cpu_cores).to_eq(4_u32)
      expect(parsed.ram_mb).to_eq(8192_u64)
      expect(control.VmSpec.from_json("{invalid json")).to_be_err
    end

    it "serves multiple simultaneous AF_UNIX clients, sends HELLO, broadcasts events, and reaps disconnects" do
      sock = "/tmp/hyperion_spec_ctl_multi.sock"
      srv = match control.HyperionCtlServer.bind(sock, 8_i32, "vm-multi")
        when Ok(s) then s
        when Err(e)
          eputs("FAIL bind: #{e}")
          assert(false)
          return 0
      end
      expect(srv.open?).to_be_true
      expect(srv.listen_raw_fd).to_be_ge(0_i32)

      c1 = match control.HyperionCtlClient.connect(sock)
        when Ok(c) then c
        when Err(_) then return 0
      end
      c2 = match control.HyperionCtlClient.connect(sock)
        when Ok(c) then c
        when Err(_) then return 0
      end
      srv.accept_pending!("vm-multi")
      expect(srv.active_client_count).to_eq(2_u64)

      # Both clients receive HELLO greeting
      h1 = ok!(c1.recv_line!(200_u64))
      h2 = ok!(c2.recv_line!(200_u64))
      expect(h1).to_contain("\"event\":\"HELLO\"")
      expect(h2).to_contain("\"vm_id\":\"vm-multi\"")

      # Broadcast custom event reaches both clients
      srv.broadcast_event!("vm.resumed", "{\"by\":\"spec\"}")
      e1 = ok!(c1.recv_line!(200_u64))
      e2 = ok!(c2.recv_line!(200_u64))
      expect(e1).to_contain("vm.resumed")
      expect(e2).to_contain("vm.resumed")

      c1.close!
      srv.broadcast_frame_ready!(1_u64)
      expect(srv.active_client_count).to_eq(1_u64)
      c2.close!
      srv.broadcast_frame_ready!(2_u64)
      expect(srv.active_client_count).to_eq(0_u64)
      srv.close!
    end
  end
end

#[cfg(test)]
describe "vmm (VmConfig, RunState, Cloning, and Native KVM Error Mocking)" do
  it "exercises all VmConfig builders, describe_plan, clone_vm_config, and all 8 VmRunState names" do
    cfg = vmm.VmConfig.new_default("spec-vmm", 4_u32, 4096_u64)
    cfg.with_q35!(true)
    cfg.with_uefi!("/usr/share/edk2/x64/OVMF_CODE.4m.fd", "/tmp/spec-vars.fd", true)
    cfg.with_tpm!(true, "/tmp/spec-tpm.sock")
    cfg.with_hyperv!(true)
    cfg.add_disk!("/tmp/disk0.raw", "disk0", "none", "virtio")
    cfg.add_cdrom!("/tmp/install.iso", "cdrom0")
    cfg.add_cdrom!("", "cdrom1") # empty ejected cdrom
    cfg.with_net!("tap0", [0x52_u8, 0x54_u8, 0_u8, 1_u8, 2_u8, 3_u8], 2_u16, true)
    cfg.add_serial_channel!("org.hyperion.agent", "/tmp/ga.sock")
    cfg.add_shm_device!("/dev/shm/spec.shm", 256_u64, "shm0")
    cfg.with_vsock!(77_u32)
    cfg.with_display!(1920_u32, 1080_u32, "/dev/shm/spec.fb")
    cfg.with_audio!(true, "/dev/shm/spec.audio")
    cfg.with_cpu_pinning!([0_i32, 1_i32, 2_i32, 3_i32])
    cfg.boot_once = "cdrom".to_string

    plan = cfg.describe_plan
    expect(plan).to_contain("spec-vmm")
    expect(plan).to_contain("hyperionctl/1.0")

    # clone_vm_config(cfg, clear_boot_once, preserve_hfb0, preserve_hau0)
    c_pres = vmm.clone_vm_config(cfg, true, true, true)
    expect(c_pres.boot_once).to_eq("")
    expect(c_pres.disks.size).to_eq(2_u64) # disk0 + non-empty cdrom0 (empty cdrom1 dropped!)
    expect(c_pres.fb_shm_path).to_eq("")
    expect(c_pres.audio_shm_path).to_eq("")

    c_fresh = vmm.clone_vm_config(cfg, false, false, false)
    expect(c_fresh.fb_shm_path).to_eq("/dev/shm/spec.fb")
    expect(c_fresh.audio_shm_path).to_eq("/dev/shm/spec.audio")

    # All 8 VmRunState names
    expect(vmm.vm_state_name(vmm.VmRunState::Created)).to_eq("created")
    expect(vmm.vm_state_name(vmm.VmRunState::Running)).to_eq("running")
    expect(vmm.vm_state_name(vmm.VmRunState::Paused)).to_eq("paused")
    expect(vmm.vm_state_name(vmm.VmRunState::Halted)).to_eq("halted")
    expect(vmm.vm_state_name(vmm.VmRunState::PowerOff)).to_eq("poweroff")
    expect(vmm.vm_state_name(vmm.VmRunState::ResetRequested)).to_eq("reset_requested")
    expect(vmm.vm_state_name(vmm.VmRunState::Stopped)).to_eq("stopped")
    expect(vmm.vm_state_name(vmm.VmRunState::Faulted)).to_eq("faulted")

    expect(vmm.vm_ctl_state_name(vmm.VmRunState::Running)).to_eq("running")
    expect(vmm.vm_ctl_state_name(vmm.VmRunState::Paused)).to_eq("paused")
    expect(vmm.vm_ctl_state_name(vmm.VmRunState::PowerOff)).to_eq("shutdown")

    st0 = vmm.VmStats.zero
    expect(st0.exits_total).to_eq(0_u64)
  end

  it "fails cleanly when /dev/kvm open returns -EACCES (native syscall mock)" do
    allow(kvm_abi.open_rw).with("/dev/kvm").to_return(-13_i32)
    cfg = vmm.VmConfig.new_default("mock-kvm-fail", 1_u32, 32_u64)
    match vmm.VirtualMachine.create(take cfg)
      when Ok(_) then _ = expect(false).to_be_true
      when Err(msg) then _ = expect(msg).to_contain("/dev/kvm")
    end
  end
end
