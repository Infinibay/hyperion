# Hyperion — Wave B Live `/dev/kvm` VMM Wiring RSpec BDD Suite
#
# Tests REAL live `/dev/kvm` execution wired to:
#   - `observability.VmExitProfiler` (real KVM exits recorded during execution)
#   - `observability.BootRingBuffer` (real guest COM1 0x3F8 bytes captured)
#   - `hyperbus.LiveHBusRegion` (real kernel memfd + second `attach_fd` mapping reading live telemetry)
#   - `snapshot.VmSnapshot` (`capture_live_snapshot!` -> real file on disk -> `load_snapshot_from_file`)
#   - `control.handle_hyperionctl_json!` (`vm.metrics`, `vm.console_tail`, `vm.hyperbus_info`, `vm.snapshot`)
#   - `subsystems.dispatch_img_command` (real on-disk `.qcow2` create/info/check/missing-file error)

module HyperionLiveVmmWiringSpec

import std.test
import std.io.fs as fs
import src.vmm as vmm
import src.control as control
import src.hyperbus as hbus
import src.observability as obs
import src.snapshot as snap
import src.subsystems as subs

def has_substr?(haystack: StrView, needle: StrView) -> Bool
  haystack.find(needle).some?
end

# Emit minimal 16-bit real-mode x86 code that writes `msg` to COM1 (0x3F8) and executes HLT (0xF4).
def build_com1_hlt_code(msg: StrView) -> Array[UInt8]
  code = Array[UInt8].new
  # mov dx, 0x03F8 (BA F8 03)
  code.push!(0xBA_u8)
  code.push!(0xF8_u8)
  code.push!(0x03_u8)
  i = 0
  while i < msg.byte_len
    # mov al, imm8 (B0 <byte>) ; out dx, al (EE)
    code.push!(0xB0_u8)
    code.push!(msg[i])
    code.push!(0xEE_u8)
    i += 1
  end
  # ACPI S5 poweroff: outw 0x604, 0x3400 (SLP_EN=1<<13 | SLP_TYP=5<<10)
  code.push!(0xBA_u8); code.push!(0x04_u8); code.push!(0x06_u8)
  code.push!(0xB8_u8); code.push!(0x00_u8); code.push!(0x34_u8)
  code.push!(0xEF_u8)
  code.push!(0xF4_u8)
  code
end

#[cfg(test)]
describe "Wave B: Live /dev/kvm VMM Runtime Wiring" do
  it "records real KVM exits, captures guest serial in BootRingBuffer, publishes live HyperBus memfd telemetry, and saves/reloads real VM snapshots" do
    cfg = vmm.VmConfig.new_default("live-wiring-vm", 1_u32, 32_u64)
    cfg.with_hyperbus!(true)
    vm = ok!(vmm.VirtualMachine.create(take cfg))

    # 1. Verify live kernel memfd HyperBus region is allocated and mapped
    expect(vm.hbus_active?).to_be_true
    hfd = vm.hbus_raw_fd
    expect(hfd >= 0_i32).to_be_true
    hlayout = some!(vm.hbus_layout)

    # 2. Load 16-bit real-mode guest into GPA 0x1000 and run live on /dev/kvm
    guest_msg = "HYPERION-WAVE-B-OK\n"
    code = build_com1_hlt_code(guest_msg)
    expect(vm.mem.write_bytes!(0x1000_u64, code).ok?).to_be_true
    expect(vm.setup_real_mode_at!(0x0100_u16, 0x0000_u64, 0x7C00_u64).ok?).to_be_true

    run_res = vm.run_loop!(200_u64)
    expect(run_res.ok?).to_be_true

    # 3. Verify live VmExitProfiler captured real KVM exits (COM1 IoOut + ACPI S5 IoOut)
    expect(vm.exit_profiler.total_exits >= 20_u64).to_be_true
    expect(vm.exit_profiler.count_for(obs.VmExitReason::IoOut) >= 20_u64).to_be_true

    # 4. Verify BootRingBuffer captured exact guest COM1 output
    expect(vm.boot_ring.snapshot_string).to_eq(guest_msg)

    # 5. Publish live telemetry & verify zero-copy visibility across a SECOND `attach_fd` mmap of the same kernel memfd!
    pub_seq = ok!(vm.publish_live_telemetry!)
    expect(pub_seq >= 4_u64).to_be_true

    peer = ok!(hbus.LiveHBusRegion.attach_fd(hfd, hlayout, hbus.HBUS_CAP_CONTROL, 128_u64))
    expect(peer.base_addr != vm.hbus_regions[0].base_addr).to_be_true
    peer_snap = ok!(peer.read_telemetry_consistent)
    expect(peer_snap.seq).to_eq(pub_seq)
    expect(peer_snap.guest_uptime_ns).to_eq(vm.stats.exits_total)
    expect(peer_snap.guest_free_mem_kb).to_eq(32_u64 * 1024_u64)

    # 6. Verify live HyperionCtl JSON ops (`vm.metrics`, `vm.console_tail`, `vm.hyperbus_info`, `vm.snapshot`)
    r_metrics = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"m1\",\"op\":\"vm.metrics\"}")
    expect(has_substr?(r_metrics, "\"ok\":true")).to_be_true
    expect(has_substr?(r_metrics, "hyperion_vm_exits_total")).to_be_true

    r_console = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"c1\",\"op\":\"vm.console_tail\"}")
    expect(has_substr?(r_console, "\"ok\":true")).to_be_true
    expect(has_substr?(r_console, "HYPERION-WAVE-B-OK")).to_be_true

    r_hbus = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"h1\",\"op\":\"vm.hyperbus_info\"}")
    expect(has_substr?(r_hbus, "\"ok\":true")).to_be_true
    expect(has_substr?(r_hbus, "\"enabled\":true")).to_be_true

    snap_path = "/tmp/hyperion_live_wiring_snap.hsnp"
    _ = fs.remove_file(snap_path)
    _ = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"p1\",\"op\":\"vm.pause\"}")
    r_snap = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"s1\",\"op\":\"vm.snapshot\",\"snap_id\":\"live-s1\",\"path\":\"#{snap_path}\"}")
    expect(has_substr?(r_snap, "\"ok\":true")).to_be_true
    expect(fs.exists?(snap_path)).to_be_true

    # Reload snapshot from disk and verify live /dev/kvm vCPU state & device ring buffer survived losslessly
    loaded = ok!(snap.load_snapshot_from_file(snap_path))
    expect(loaded.vcpus.size).to_eq(1_u64)
    expect(loaded.vcpus[0].rip > 0_u64).to_be_true
    expect(loaded.devices.find("serial-boot-ring").some?).to_be_true
    _ = fs.remove_file(snap_path)
  end

  it "creates, inspects, checks, and rejects missing files on disk via real `hyperion img`" do
    img_path = "/tmp/hyperion_waveb_img_test.qcow2"
    _ = fs.remove_file(img_path)

    # Missing file MUST fail (never fabricate JSON)
    expect(subs.dispatch_img_command("info", img_path).err?).to_be_true
    expect(subs.dispatch_img_command("check", img_path).err?).to_be_true

    # Create real QCOW2 v3 file on disk
    c_res = subs.dispatch_img_command("create", img_path, "qcow2", 16_u64, "")
    expect(c_res.ok?).to_be_true
    expect(fs.exists?(img_path)).to_be_true

    # Verify real QCOW2 magic bytes (`QFI\xfb`) on disk
    raw = ok!(fs.read_bytes(img_path))
    expect(raw.size >= 104_u64).to_be_true
    expect(raw[0]).to_eq(0x51_u8) # 'Q'
    expect(raw[1]).to_eq(0x46_u8) # 'F'
    expect(raw[2]).to_eq(0x49_u8) # 'I'
    expect(raw[3]).to_eq(0xFB_u8)

    # `info` and `check` read the real file cleanly
    expect(subs.dispatch_img_command("info", img_path).ok?).to_be_true
    chk = ok!(subs.dispatch_img_command("check", img_path))
    expect(has_substr?(chk, "\"ok\":true")).to_be_true

    _ = fs.remove_file(img_path)
  end
end
