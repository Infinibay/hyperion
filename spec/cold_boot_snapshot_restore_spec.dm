# Hyperion — Fast Cold Boot & Real LIVE `/dev/kvm` Snapshot Save/Restore/Resume RSpec Suite
#
# Proves end-to-end on real `/dev/kvm`:
#   1. MicroVM cold-boot latency (`VmConfig.microvm` -> 64-bit guest -> first COM1 output).
#   2. Full 64-bit guest live Save -> Destroy VM #1 -> Create fresh VM #2 ->
#      Restore from `.hsnp` file -> Resume on `/dev/kvm` verifying both RAM (`0x50000`)
#      and CPU registers (`RBX`, `RDI`, `RIP`, `CR3`, page tables) survived losslessly!
#   3. Live `HyperionCtl` `vm.restore` JSON dispatch.

module HyperionColdBootSnapshotRestoreSpec

import std.test
import std.io.fs as fs
import src.vmm as vmm
import src.control as control

def has_substr?(haystack: StrView, needle: StrView) -> Bool
  haystack.find(needle).some?
end

def push_u64_le!(mut buf: Array[UInt8], v: UInt64)
  buf.push!((v & 0xFF_u64).to_u8)
  buf.push!(((v >> 8_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 16_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 24_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 32_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 40_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 48_u64) & 0xFF_u64).to_u8)
  buf.push!(((v >> 56_u64) & 0xFF_u64).to_u8)
end

def push_com1_64!(mut code: Array[UInt8], msg: StrView)
  # mov dx, 0x03F8
  code.push!(0x66_u8); code.push!(0xBA_u8); code.push!(0xF8_u8); code.push!(0x03_u8)
  i = 0
  while i < msg.byte_len
    code.push!(0xB0_u8); code.push!(msg[i])
    code.push!(0xEE_u8)
    i += 1
  end
end

def push_acpi_s5_checkpoint!(mut code: Array[UInt8])
  # mov dx, 0x0604 ; mov ax, 0x3400 ; out dx, ax
  code.push!(0x66_u8); code.push!(0xBA_u8); code.push!(0x04_u8); code.push!(0x06_u8)
  code.push!(0x66_u8); code.push!(0xB8_u8); code.push!(0x00_u8); code.push!(0x34_u8)
  code.push!(0x66_u8); code.push!(0xEF_u8)
end

# 64-bit guest that runs Stage 1 -> checkpoint -> (destroyed & restored in fresh VM) -> Stage 2
def build_64bit_save_restore_guest -> Array[UInt8]
  code = Array[UInt8].new
  # mov rbx, 0xCAFEBABE_12345678
  code.push!(0x48_u8); code.push!(0xBB_u8)
  push_u64_le!(mut code, 0xCAFE_BABE_1234_5678_u64)
  # mov rdi, 0x0005_0000
  code.push!(0x48_u8); code.push!(0xBF_u8)
  push_u64_le!(mut code, 0x0005_0000_u64)
  # mov [rdi], rbx
  code.push!(0x48_u8); code.push!(0x89_u8); code.push!(0x1F_u8)
  # Write "BEFORE-SNAP\n" to COM1 (12 PIO exits)
  push_com1_64!(mut code, "BEFORE-SNAP\n")
  # Checkpoint 1: harmless POST port 0x80 PIO exit (13th exit)
  code.push!(0xE6_u8); code.push!(0x80_u8)

  # --- RESUME POINT IN FRESH VM #2 ---
  # mov rax, [rdi]  (read back restored RAM at 0x50000)
  code.push!(0x48_u8); code.push!(0x8B_u8); code.push!(0x07_u8)
  # cmp rax, rbx    (verify restored RAM == restored RBX register!)
  code.push!(0x48_u8); code.push!(0x39_u8); code.push!(0xD8_u8)
  # je +2 (skip ud2 if match)
  code.push!(0x74_u8); code.push!(0x02_u8)
  # ud2 (mismatch failure trap)
  code.push!(0x0F_u8); code.push!(0x0B_u8)
  # Write "AFTER-RESTORE-OK\n" to COM1
  push_com1_64!(mut code, "AFTER-RESTORE-OK\n")
  # Checkpoint 2: clean shutdown
  push_acpi_s5_checkpoint!(mut code)
  code.push!(0xF4_u8)
  code
end

def run_stage1_and_snapshot(snap_path: StrView) -> Result[String, String]
  cfg1 = vmm.VmConfig.microvm("snap-src-vm", 1_u32, 64_u64)
  vm1 = try vmm.VirtualMachine.create(take cfg1)
  code = build_64bit_save_restore_guest
  entry_gpa = 0x0010_0000_u64
  stack_gpa = 0x0020_0000_u64
  _ = try vm1.mem.write_bytes!(entry_gpa, code)
  _ = try vm1.setup_long_mode_64!(entry_gpa, stack_gpa, 0x9000_u64, 0x0500_u64, 4_u64, 0_u64)

  _ = try vm1.run_loop!(13_u64)
  if vm1.boot_ring.snapshot_string != "BEFORE-SNAP\n"
    return Err("VM #1 expected BEFORE-SNAP, got '#{vm1.boot_ring.snapshot_string}'")
  end

  snap_json = try vm1.capture_live_snapshot!("live-chk-1", snap_path)
  # VM #1 is deterministically dropped upon return from this function!
  Ok(snap_json)
end

#[cfg(test)]
describe "Fast Cold Boot & Live /dev/kvm Snapshot Restore" do
  it "measures microVM cold-boot latency to first 64-bit guest COM1 output on /dev/kvm" do
    t0 = Clock.monotonic_ns
    cfg = vmm.VmConfig.microvm("cold-boot-bench", 1_u32, 64_u64)
    vm = ok!(vmm.VirtualMachine.create(take cfg))

    code = Array[UInt8].new
    push_com1_64!(mut code, "MICROVM-BOOT-OK\n")
    push_acpi_s5_checkpoint!(mut code)
    code.push!(0xF4_u8)

    expect(vm.mem.write_bytes!(0x0010_0000_u64, code).ok?).to_be_true
    expect(vm.setup_long_mode_64!(0x0010_0000_u64, 0x0020_0000_u64, 0x9000_u64, 0x0500_u64, 4_u64, 0_u64).ok?).to_be_true
    expect(vm.run_loop!(500_u64).ok?).to_be_true
    elapsed_us = (Clock.monotonic_ns - t0) / 1000
    puts("  [METRIC] microvm_cold_boot_us=#{elapsed_us}")

    expect(vm.boot_ring.snapshot_string).to_eq("MICROVM-BOOT-OK\n")
  end

  it "captures a live 64-bit /dev/kvm VM, destroys it, restores into a brand-new VM, and resumes execution losslessly" do
    snap_path = "/tmp/hyperion_live_restore_proof.hsnp"
    _ = fs.remove_file(snap_path)

    # 1. Boot VM #1, execute Stage 1, save sparse snapshot, and DESTROY VM #1
    snap_json = ok!(run_stage1_and_snapshot(snap_path))
    puts("  [METRIC] capture_live_snapshot=#{snap_json}")
    expect(fs.exists?(snap_path)).to_be_true
    expect(has_substr?(snap_json, "\"capture_us\":")).to_be_true

    # 2. Create a BRAND-NEW /dev/kvm VM #2 (completely clean zeroed RAM & regs)
    cfg2 = vmm.VmConfig.microvm("snap-dst-vm", 1_u32, 64_u64)
    cfg2.with_hyperbus!(true)
    vm2 = ok!(vmm.VirtualMachine.create(take cfg2))
    expect(ok!(vm2.mem.read_u64(0x0005_0000_u64))).to_eq(0_u64)

    # 3. Restore live snapshot into VM #2
    restore_json = ok!(vm2.restore_live_snapshot!(snap_path))
    puts("  [METRIC] restore_live_snapshot=#{restore_json}")
    expect(has_substr?(restore_json, "\"restore_us\":")).to_be_true
    # Post-restore hygiene: HyperBus session_epoch must have bumped from 1 -> 2
    expect(vm2.hbus_regions[0].layout.session_epoch).to_eq(2_u64)

    # 4. Resume VM #2 on live /dev/kvm -> executes Stage 2, verifies [0x50000] == RBX, prints AFTER-RESTORE-OK
    expect(vm2.run_loop!(500_u64).ok?).to_be_true
    expect(ok!(vm2.mem.read_u64(0x0005_0000_u64))).to_eq(0xCAFE_BABE_1234_5678_u64)
    expect(vm2.boot_ring.snapshot_string).to_eq("BEFORE-SNAP\nAFTER-RESTORE-OK\n")

    # 5. Also verify HyperionCtl `vm.restore` JSON dispatch works cleanly on a 3rd fresh VM
    cfg3 = vmm.VmConfig.microvm("snap-ctl-vm", 1_u32, 64_u64)
    vm3 = ok!(vmm.VirtualMachine.create(take cfg3))
    _ = control.handle_hyperionctl_json!(mut vm3, "{\"id\":\"p1\",\"op\":\"vm.pause\"}")
    r_ctl = control.handle_hyperionctl_json!(mut vm3, "{\"id\":\"r1\",\"op\":\"vm.restore\",\"path\":\"#{snap_path}\"}")
    expect(has_substr?(r_ctl, "\"ok\":true")).to_be_true
    _ = control.handle_hyperionctl_json!(mut vm3, "{\"id\":\"res1\",\"op\":\"vm.resume\"}")
    expect(vm3.run_loop!(500_u64).ok?).to_be_true
    expect(vm3.boot_ring.snapshot_string).to_eq("BEFORE-SNAP\nAFTER-RESTORE-OK\n")

    _ = fs.remove_file(snap_path)
  end
end
