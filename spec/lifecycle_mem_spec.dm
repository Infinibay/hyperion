# Hyperion — Stage 1 Lifecycle & Advanced Memory RSpec BDD Suite
#
# Covers all 11 Stage 1 Lifecycle & Memory features:
# - LIFE-04: Full VM Snapshot Engine (binary schema, vCPU, device registry, quiesced disk, RAM)
# - LIFE-01: vm.fork() + Branching CoW + UFFD fault tracker + Post-fork crypto hygiene
# - LIFE-02: Hitless VMM Live-Upgrade (memfd/SCM_RIGHTS manifest, security gate, <5ms pause)
# - LIFE-03: GPU-Aware Suspend / Resume (Helios SHM quiesce/checkpoint/restore, HFB0, multi-vendor)
# - LIFE-05: Host-to-Host Live Migration (Pre-Copy convergence, Post-Copy UFFD, Storage framing, downtime)
# - LIFE-06: ACPI S3/S4 Sleep State Machine & Virtual Watchdog (iTCO / virtio-watchdog)
# - MEM-01:  virtio-mem Elastic Memory (block plug/unplug + verified alignment)
# - MEM-02:  virtio-pmem / Virtual NVDIMM (persistent region & flush queue)
# - MEM-03:  KSM (MADV_MERGEABLE) Policy Guard (strict multi-tenant & TEE denial)
# - MEM-04:  KVM_CAP_DIRTY_LOG_RING per-vCPU dirty ring consumer & verified slot math
# - MEM-05:  1 GiB Hugepages (align_up_1g verified) & Controlled Pre-Fault Planner

module HyperionLifecycleMemSpec

import std.test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.memory as gmem
import src.snapshot as snap
import src.migration as mig
import src.mem_elastic as mem

# ============================================================================
# Compile-Time Trait Double Target for Migration Transport & Storage Quiesce
# ============================================================================

trait QuiesceTransport
  def freeze_guest_fs(disk_id: StrView) -> Result[UInt64, String]
  def send_upgrade_fds(fd_count: UInt32) -> Result[Bool, String]
end

def orchestrate_quiesced_handoff[T: QuiesceTransport](
  transport: T,
  disk_id: StrView,
  fd_count: UInt32
) -> Result[UInt64, String]
  epoch = try transport.freeze_guest_fs(disk_id)
  sent = try transport.send_upgrade_fds(fd_count)
  if !sent
    return Err("FD bundle transfer rejected")
  end
  Ok(epoch)
end

# ============================================================================
# Typed Factories for Snapshot & GPU Target Profiles
# ============================================================================

struct DiskSpecFixture
  disk_id: String
  path: String
  quiesced: Bool
  fsfreeze_epoch: UInt64
  size_bytes: UInt64
end

#[cfg(test)]
factory DiskSpecFixture do
  sequence(:disk_id) { |n| "vda-#{n}" }
  path "/var/lib/hyperion/disks/root.qcow2"
  quiesced true
  fsfreeze_epoch 42_u64
  size_bytes 68_719_476_736_u64

  trait :unquiesced do
    quiesced false
    fsfreeze_epoch 0_u64
  end
end

# ============================================================================
# LIFE-04: Full VM Snapshot Engine
# ============================================================================

#[cfg(test)]
describe "LIFE-04: Full VM Snapshot Engine" do
  it "validates verified header/section bounds and round-trips deterministic binary snapshots" do
    Factory.reset_sequences!
    expect(snap.align_up_8(0_u64)).to_eq(0_u64)
    expect(snap.align_up_8(13_u64)).to_eq(16_u64)
    expect(snap.snapshot_header_valid?(snap.SNAPSHOT_MAGIC, 1_u32, 64_u64, 4_u32, 256_u64)).to_be_true
    expect(snap.snapshot_header_valid?(0x1234_u32, 1_u32, 64_u64, 4_u32, 256_u64)).to_be_false
    expect(snap.section_bounds_valid?(64_u64, 128_u64, 256_u64)).to_be_true
    expect(snap.section_bounds_valid?(200_u64, 128_u64, 256_u64)).to_be_false
    expect(snap.sections_disjoint?(64_u64, 64_u64, 128_u64, 64_u64)).to_be_true
    expect(snap.sections_disjoint?(64_u64, 80_u64, 128_u64, 64_u64)).to_be_false

    mut s = snap.VmSnapshot.new_empty("snap-001", 0xABCD_1234_u64, 1_700_000_000_u64)

    mut vcpu0 = snap.VcpuSnapshotState.new_default(0_u32)
    vcpu0.rip = 0xFFFF_8000_0010_0000_u64
    vcpu0.cr3 = 0x0010_2000_u64
    vcpu0.set_msr!(snap.HV_X64_MSR_TIME_REF_COUNT, 9_999_000_u64)
    expect(vcpu0.get_msr(snap.HV_X64_MSR_TIME_REF_COUNT)).to_be_some_eq(9_999_000_u64)
    s.add_vcpu!(vcpu0)

    mut dev_payload = Array[UInt8].new
    dev_payload.push!(0xDE_u8)
    dev_payload.push!(0xAD_u8)
    dev_payload.push!(0xBE_u8)
    dev_payload.push!(0xEF_u8)
    dev_res = s.devices.register!("virtio-blk-0", "virtio-blk", 1_u32, dev_payload)
    expect(dev_res.ok?).to_be_true
    expect(s.devices.count).to_eq(1_u64)
    expect(s.devices.find("virtio-blk-0").some?).to_be_true

    fx = Factory.build(DiskSpecFixture)
    s.add_disk!(snap.DiskSnapshotEntry.new(
      disk_id: fx.disk_id,
      path: fx.path,
      format: snap.SnapshotDiskFormat::Qcow2,
      quiesced: fx.quiesced,
      fsfreeze_epoch: fx.fsfreeze_epoch,
      dirty_bitmap_id: "bm-0",
      size_bytes: fx.size_bytes
    ))

    mut ram_page = Array[UInt8].new
    ram_page.push!(0x42_u8)
    ram_page.push!(0x99_u8)
    ram_res = s.add_ram_region!(0_u32, 0x0000_u64, ram_page, zero_pages_elided: 16_u64)
    expect(ram_res.ok?).to_be_true

    encoded = s.encode_binary
    expect(encoded.ok?).to_be_true
    mut raw = encoded.unwrap
    decoded = snap.decode_snapshot_binary(raw)
    expect(decoded.ok?).to_be_true
    restored = decoded.unwrap
    expect(restored.snapshot_id).to_eq("snap-001")
    expect(restored.vcpus.size).to_eq(1_u64)
    expect(restored.vcpus[0_u64].rip).to_eq(0xFFFF_8000_0010_0000_u64)
    expect(restored.vcpus[0_u64].cr3).to_eq(0x0010_2000_u64)
    expect(restored.vcpus[0_u64].get_msr(snap.HV_X64_MSR_TIME_REF_COUNT)).to_be_some_eq(9_999_000_u64)
    expect(restored.devices.count).to_eq(1_u64)
    restored_dev = restored.devices.find("virtio-blk-0")
    expect(restored_dev.some?).to_be_true
    rdev = restored_dev.unwrap
    expect(rdev.device_class).to_eq("virtio-blk")
    expect(rdev.payload.size).to_eq(4_u64)
    expect(rdev.payload[0_u64]).to_eq(0xDE_u8)
    expect(restored.disks.size).to_eq(1_u64)
    expect(restored.disks[0_u64].fsfreeze_epoch).to_eq(42_u64)
    expect(restored.ram_regions.size).to_eq(1_u64)
    expect(restored.ram_regions[0_u64].data[0_u64]).to_eq(0x42_u8)
    expect(restored.ram_regions[0_u64].data[1_u64]).to_eq(0x99_u8)

    # LIVE file persistence test via std.io.fs (atomic save + load from /tmp)
    snap_path = "/tmp/hyperion_wave_a_snap_test.hsn"
    save_res = s.save_to_file!(snap_path)
    expect(save_res.ok?).to_be_true
    loaded_res = snap.load_snapshot_from_file(snap_path)
    _ = fs.remove_file(snap_path)
    expect(loaded_res.ok?).to_be_true
    loaded = loaded_res.unwrap
    expect(loaded.snapshot_id).to_eq("snap-001")
    expect(loaded.vcpus[0_u64].rip).to_eq(0xFFFF_8000_0010_0000_u64)
    expect(loaded.ram_regions[0_u64].data[0_u64]).to_eq(0x42_u8)

    # Corrupting a payload byte must fail checksum verification
    last_idx = raw.size - 1_u64
    raw[last_idx] = raw[last_idx] ^ 0xFF_u8
    corrupt_res = snap.decode_snapshot_binary(raw)
    expect(corrupt_res.err?).to_be_true
  end

  it "rejects committing a snapshot when disks are not quiesced unless crash_consistent_ok" do
    mut s = snap.VmSnapshot.new_empty("snap-unq", 0x1111_u64, 1000_u64)
    fx = DiskSpecFixture.factory(:unquiesced)
    s.add_disk!(snap.DiskSnapshotEntry.new(
      disk_id: fx.disk_id,
      path: fx.path,
      format: snap.SnapshotDiskFormat::Raw,
      quiesced: fx.quiesced,
      fsfreeze_epoch: fx.fsfreeze_epoch,
      dirty_bitmap_id: "",
      size_bytes: fx.size_bytes
    ))
    expect(s.encode_binary.err?).to_be_true
    s.crash_consistent_ok = true
    expect(s.encode_binary.ok?).to_be_true
  end

  it "streams zero-copy pread file slices, scans sparse non-zero RAM chunks, and round-trips full KvmRegs/KvmSregs" do
    # 1. Zero-copy load_file_slice_at! test
    slice_path = "/tmp/hyperion_slice_test.bin"
    mut fdata = Array[UInt8].new
    i = 0_u64
    while i < 8192_u64
      fdata.push!((i & 0xFF_u64).to_u8)
      i += 1_u64
    end
    expect(fs.write_bytes(slice_path, fdata.as_bytes).ok?).to_be_true

    mem_res = gmem.GuestMemory.allocate_ram(4_u64 * 1_048_576_u64)
    expect(mem_res.ok?).to_be_true
    mut gm = mem_res.unwrap

    loaded_res = gm.load_file_slice_at!(0x0010_0000_u64, slice_path, 4096_u64, 4096_u64)
    _ = fs.remove_file(slice_path)
    expect(loaded_res).to_be_ok_eq(4096_u64)
    expect(gm.read_u8(0x0010_0000_u64)).to_be_ok_eq(0_u8)
    expect(gm.read_u8(0x0010_0001_u64)).to_be_ok_eq(1_u8)
    expect(gm.read_u8(0x0010_00FF_u64)).to_be_ok_eq(255_u8)

    # 2. Sparse non-zero RAM scanner (4 MiB RAM with 2 non-contiguous runs: 1 page at 1 MiB + 2 contiguous pages at 2 MiB)
    expect(gm.write_u64!(0x0020_0000_u64, 0x1111_2222_3333_4444_u64).ok?).to_be_true
    expect(gm.write_u64!(0x0020_1000_u64, 0x5555_6666_7777_8888_u64).ok?).to_be_true
    chunks_res = gm.collect_nonzero_ram_chunks(0_u64)
    expect(chunks_res.ok?).to_be_true
    chunks = chunks_res.unwrap
    expect(chunks.size).to_eq(2_u64)
    expect(chunks[0_u64].gpa).to_eq(0x0010_0000_u64)
    expect(chunks[0_u64].data.size).to_eq(4096_u64)
    expect(chunks[1_u64].gpa).to_eq(0x0020_0000_u64)
    expect(chunks[1_u64].data.size).to_eq(8192_u64)

    # 3. Full KvmRegs + KvmSregs + sparse RAM capture -> save_to_file! -> load_snapshot_from_file -> restore_ram_into!
    mut regs = kvm_abi.zero_regs
    regs.rip = 0xFFFF_8000_1234_5678_u64
    regs.rsi = 0x7000_u64
    regs.rdi = 0x9000_u64
    regs.r8 = 0x8888_u64
    regs.r15 = 0xF15F_1500_u64
    mut sregs = kvm_abi.zero_sregs
    sregs.cr0 = 0x8005_0033_u64
    sregs.cr3 = 0x0000_9000_u64
    sregs.cr8 = 0x4_u64
    sregs.efer = 0x500_u64
    sregs.cs.selector = 0x08_u16
    sregs.cs.l = 1_u8
    sregs.gdt.base = 0x0500_u64
    sregs.gdt.limit = 0x27_u16

    mut full_snap = snap.VmSnapshot.new_empty("sparse-kvm-01", 0x9999_u64, 2_000_000_u64)
    full_snap.add_vcpu!(snap.VcpuSnapshotState.from_kvm(0_u32, regs, sregs, 0_u32))
    cap_res = full_snap.capture_sparse_ram!(gm, 0_u64)
    expect(cap_res).to_be_ok_eq(12288_u64)

    sparse_path = "/tmp/hyperion_sparse_snap.hsn"
    expect(full_snap.save_to_file!(sparse_path).ok?).to_be_true
    reloaded_res = snap.load_snapshot_from_file(sparse_path)
    _ = fs.remove_file(sparse_path)
    expect(reloaded_res.ok?).to_be_true
    reloaded = reloaded_res.unwrap

    r_regs = reloaded.vcpus[0_u64].to_kvm_regs
    r_sregs = reloaded.vcpus[0_u64].to_kvm_sregs
    expect(r_regs.rip).to_eq(0xFFFF_8000_1234_5678_u64)
    expect(r_regs.rsi).to_eq(0x7000_u64)
    expect(r_regs.r15).to_eq(0xF15F_1500_u64)
    expect(r_sregs.cr3).to_eq(0x0000_9000_u64)
    expect(r_sregs.cs.selector).to_eq(0x08_u16)
    expect(r_sregs.cs.l).to_eq(1_u8)
    expect(r_sregs.gdt.base).to_eq(0x0500_u64)
    expect(r_sregs.gdt.limit).to_eq(0x27_u16)

    gm2_res = gmem.GuestMemory.allocate_ram(4_u64 * 1_048_576_u64)
    expect(gm2_res.ok?).to_be_true
    mut gm2 = gm2_res.unwrap
    expect(reloaded.restore_ram_into!(mut gm2)).to_be_ok_eq(12288_u64)
    expect(gm2.read_u64(0x0020_0000_u64)).to_be_ok_eq(0x1111_2222_3333_4444_u64)
    expect(gm2.read_u64(0x0020_1000_u64)).to_be_ok_eq(0x5555_6666_7777_8888_u64)
    gm.close!
    gm2.close!
  end
end

# ============================================================================
# LIFE-01: vm.fork() + Branching CoW + UFFD + Post-Fork Crypto Hygiene
# ============================================================================

#[cfg(test)]
describe "LIFE-01: vm.fork(), CoW Branch Tree & Post-Fork Crypto Hygiene" do
  it "enforces mandatory VMGENID rotation, virtio-rng reseed, HV time rebase, and HyperBus epoch bump" do
    mut tree = snap.CowBranchTree.new_with_root("snap-root", 0x1111_u64, 0x2222_u64, 10_u64, max_depth: 8_u32)
    expect(tree.branch_count).to_eq(1_u64)

    # Reusing parent VMGENID must fail
    bad_gen = tree.fork_branch!(1_u64, 0x1111_u64, 0x2222_u64, true, 500_u64)
    expect(bad_gen.err?).to_be_true

    # Skipping virtio-rng reseed must fail
    bad_rng = tree.fork_branch!(1_u64, 0x3333_u64, 0x4444_u64, false, 500_u64)
    expect(bad_rng.err?).to_be_true

    # Valid fork succeeds and returns complete hygiene report
    ok_fork = tree.fork_branch!(1_u64, 0xAAAA_u64, 0xBBBB_u64, true, 12_500_u64)
    expect(ok_fork.ok?).to_be_true
    report = ok_fork.unwrap
    expect(report.branch_id).to_eq(2_u64)
    expect(report.new_vmgenid_lo).to_eq(0xAAAA_u64)
    expect(report.new_vmgenid_hi).to_eq(0xBBBB_u64)
    expect(report.rng_reseeded).to_be_true
    expect(report.hv_time_rebased).to_be_true
    expect(report.hv_time_ref_offset).to_eq(12_500_u64)
    expect(report.new_hyperbus_epoch).to_eq(11_u64)
    expect(tree.branch_count).to_eq(2_u64)
  end

  it "tracks userfaultfd lazy CoW page materialization without double-copying" do
    tracker_res = snap.UffdFaultTracker.create(0x10_0000_u64, 4_u64 * snap.PAGE_SIZE_4K)
    expect(tracker_res.ok?).to_be_true
    mut tracker = tracker_res.unwrap
    expect(tracker.page_count).to_eq(4_u64)

    first_fault = tracker.handle_write_fault!(0x10_1000_u64)
    expect(first_fault).to_be_ok_eq(true)
    expect(tracker.cow_copies).to_eq(1_u64)

    second_fault = tracker.handle_write_fault!(0x10_1000_u64)
    expect(second_fault).to_be_ok_eq(false)
    expect(tracker.cow_copies).to_eq(1_u64)
    expect(tracker.total_faults).to_eq(2_u64)

    oob_fault = tracker.handle_write_fault!(0x99_0000_u64)
    expect(oob_fault.err?).to_be_true
  end

  it "LIVE: runs real Linux memfd_create + SYS_userfaultfd probe + mprotect MAP_PRIVATE CoW isolation" do
    fork_res = snap.LiveUffdFork.create("hyperion-cow-test", 2_u64 * snap.PAGE_SIZE_4K)
    expect(fork_res.ok?).to_be_true
    mut live = fork_res.unwrap

    # Write parent RAM and observe shared initial read from child mapping
    expect(live.write_parent_u64!(0_u64, 0x1122_3344_5566_7788_u64).ok?).to_be_true
    expect(live.read_child_u64(0_u64)).to_be_ok_eq(0x1122_3344_5566_7788_u64)

    # Fault & write child page via mprotect(PROT_READ|PROT_WRITE): parent MUST remain untouched (true CoW!)
    expect(live.fault_and_write_child_u64!(0_u64, 0xDEAD_BEEF_CAFE_BABE_u64).ok?).to_be_true
    expect(live.read_child_u64(0_u64)).to_be_ok_eq(0xDEAD_BEEF_CAFE_BABE_u64)
    expect(live.read_parent_u64(0_u64)).to_be_ok_eq(0x1122_3344_5566_7788_u64)
    live.close!
  end
end

# ============================================================================
# LIFE-03: GPU-Aware Suspend / Resume (Helios SHM + HFB0 + Multi-Vendor)
# ============================================================================

#[cfg(test)]
describe "LIFE-03: GPU-Aware Suspend / Resume & Heterogeneous Portability" do
  it "quiesces Helios SHM queue, checkpoints HFB0 scanout, and resumes on heterogeneous vendor GPU" do
    scanout_res = snap.Hfb0ScanoutMeta.create(1920_u32, 1080_u32, 4_u32, 7680_u32, 120_u64, 0x4000_u64, hdr_enabled: true)
    expect(scanout_res.ok?).to_be_true
    scanout = scanout_res.unwrap
    expect(scanout.framebuffer_bytes).to_eq(8_294_400_u64)

    req_caps = snap.GPU_CAP_VULKAN_1_3 | snap.GPU_CAP_HFB0_SCANOUT | snap.GPU_CAP_SHM_COHERENT
    mut coord = snap.HeliosGpuCoordinator.new_running(5_u32, 100_u64, 105_u64, 88_u64, req_caps, 2_147_483_648_u64, scanout)

    # Checkpoint before quiesce must fail
    expect(coord.checkpoint!.err?).to_be_true

    expect(coord.quiesce!.ok?).to_be_true
    expect(coord.in_flight_cmds).to_eq(0_u32)

    ckpt_res = coord.checkpoint!
    expect(ckpt_res.ok?).to_be_true
    ckpt = ckpt_res.unwrap

    # Target AMD GPU with matching capabilities and >= VRAM succeeds (heterogeneous portability)
    amd_target = snap.GpuTargetProfile.new(
      vendor: snap.GpuVendor::Amd,
      device_name: "AMD Radeon RX 7900 XTX",
      helios_abi_version: snap.HELIOS_ABI_V1,
      cap_mask: req_caps | snap.GPU_CAP_COMPUTE_SHADERS,
      vram_bytes: 25_769_803_776_u64
    )
    expect(coord.restore_on_target!(ckpt, amd_target).ok?).to_be_true

    # Target GPU missing HFB0 scanout capability must be rejected
    weak_target = snap.GpuTargetProfile.new(
      vendor: snap.GpuVendor::Intel,
      device_name: "Minimal GPU",
      helios_abi_version: snap.HELIOS_ABI_V1,
      cap_mask: snap.GPU_CAP_VULKAN_1_3,
      vram_bytes: 4_294_967_296_u64
    )
    expect(coord.restore_on_target!(ckpt, weak_target).err?).to_be_true
  end
end

# ============================================================================
# LIFE-06: ACPI S3/S4 Sleep State Machine & Virtual Watchdog
# ============================================================================

#[cfg(test)]
describe "LIFE-06: ACPI S3/S4 Sleep States & Virtual Watchdog" do
  it "enforces valid ACPI S0/S3/S4/S5 transitions and records wake vectors" do
    mut pm = snap.AcpiPowerController.new_working
    expect(pm.state_code).to_eq(snap.ACPI_STATE_S0)

    expect(pm.enter_s3!(0x0009_E000_u64).ok?).to_be_true
    expect(pm.state_code).to_eq(snap.ACPI_STATE_S3)
    # Direct S3 -> S4 transition is invalid
    expect(pm.enter_s4!("snap-s4").err?).to_be_true

    wake_res = pm.wake_to_s0!(snap.WakeSource::HyperBusEvent)
    expect(wake_res).to_be_ok_eq(0x0009_E000_u64)
    expect(pm.state_code).to_eq(snap.ACPI_STATE_S0)

    expect(pm.enter_s4!("snap-hib-01").ok?).to_be_true
    expect(pm.state_code).to_eq(snap.ACPI_STATE_S4)
    expect(pm.wake_to_s0!(snap.WakeSource::PowerButton).ok?).to_be_true
    expect(pm.power_off_s5!.ok?).to_be_true
  end

  it "fires virtual watchdog action when heartbeat misses timeout" do
    wd_res = snap.VirtualWatchdog.create(snap.WatchdogKind::VirtioWatchdog, snap.WatchdogAction::Reset, 5000_u64)
    expect(wd_res.ok?).to_be_true
    mut wd = wd_res.unwrap

    wd.arm!(1000_u64)
    expect(wd.tick!(4000_u64).none?).to_be_true
    expect(wd.heartbeat!(4000_u64).ok?).to_be_true
    expect(wd.tick!(8999_u64).none?).to_be_true

    fired = wd.tick!(9000_u64)
    expect(fired.some?).to_be_true
    expect(wd.expirations).to_eq(1_u64)
  end
end

# ============================================================================
# LIFE-02: Hitless VMM Live-Upgrade (<5ms Pause)
# ============================================================================

#[cfg(test)]
describe "LIFE-02: Hitless VMM Live-Upgrade" do
  it "validates sandbox/signature gate, transfers FD bundle, and completes under 5ms pause budget" do
    mut manifest = mig.LiveUpgradeManifest.new_empty(0xFACE_B00C_u64)
    _ = manifest.add_fd!(mig.FdKind::GuestRamMemfd, 0_u64, 1_073_741_824_u64, "ram-low")
    _ = manifest.add_fd!(mig.FdKind::KvmVmFd, 0_u64, 0_u64, "kvm-vm")
    mut state_blob = Array[UInt8].new
    state_blob.push!(1_u8)
    state_blob.push!(2_u8)
    state_blob.push!(3_u8)
    manifest.set_vm_state!(state_blob)

    raw_res = manifest.encode_binary
    expect(raw_res.ok?).to_be_true
    raw = raw_res.unwrap

    good_gate = mig.UpgradeSecurityGate.new(
      target_binary_sha256: "sha256:aaa111",
      expected_binary_sha256: "sha256:aaa111",
      signature_valid: true,
      seccomp_active: true,
      landlock_active: true,
      dst_min_schema: 1_u32,
      dst_max_schema: 2_u32
    )
    bad_gate = good_gate with { seccomp_active: false }

    mut coord = mig.LiveUpgradeCoordinator.create(mig.DEFAULT_UPGRADE_PAUSE_BUDGET_US)
    expect(coord.prepare!(manifest, bad_gate).err?).to_be_true
    expect(coord.prepare!(manifest, good_gate).ok?).to_be_true

    # Verify trait double orchestration for freeze + FD send
    transport = mock(QuiesceTransport) do |m|
      m.expect(:freeze_guest_fs).with("vda-1").once.and_return(Ok(77_u64))
      m.expect(:send_upgrade_fds).with(2_u32).once.and_return(Ok(true))
    end
    expect(orchestrate_quiesced_handoff(transport, "vda-1", 2_u32)).to_be_ok_eq(77_u64)

    expect(coord.quiesce!(1_000_000_u64).ok?).to_be_true
    expect(coord.transfer_fds!(2_u32).ok?).to_be_true
    dec_res = coord.deserialize_state!(raw)
    expect(dec_res.ok?).to_be_true
    expect(dec_res.unwrap.vm_state_len).to_eq(3_u32)

    pause_res = coord.resume!(1_002_800_u64)
    expect(pause_res).to_be_ok_eq(2800_u64)
    expect(coord.within_pause_budget?).to_be_true
  end

  it "LIVE: transfers real memfd FD across AF_UNIX socketpair via SCM_RIGHTS and reads shared RAM" do
    sp_res = mig.UnixSocketPair.create
    expect(sp_res.ok?).to_be_true
    mut sp = sp_res.unwrap

    mfd_res = mig.create_shared_memfd("hyperion-live-upgrade-ram", 4096_u64)
    expect(mfd_res.ok?).to_be_true
    src_fd = mfd_res.unwrap

    # Write magic bytes into source memfd mapping
    src_ptr = kvm_abi.mmap_fd(src_fd, 4096_u64, 0_u64, true, true)
    expect(Ffi.null?(src_ptr)).to_be_false
    kvm_abi.mem_write_u64(src_ptr, 0_u64, 0xCAFE_BABE_1234_5678_u64)
    _ = kvm_abi.munmap_ptr(src_ptr, 4096_u64)

    # Transfer live memfd over AF_UNIX via real sendmsg(SCM_RIGHTS) + recvmsg(SCM_RIGHTS)
    mut send_fds = Array[Int32].new
    send_fds.push!(src_fd)
    sent_res = mig.send_upgrade_fds!(sp.tx_fd, send_fds)
    expect(sent_res.ok?).to_be_true

    recv_res = mig.recv_upgrade_fds!(sp.rx_fd, max_fds: 4_u32)
    expect(recv_res.ok?).to_be_true
    recv_fds = recv_res.unwrap
    expect(recv_fds.size).to_eq(1_u64)
    dst_fd = recv_fds[0_u64]
    expect(dst_fd >= 0_i32).to_be_true
    expect(dst_fd != src_fd).to_be_true

    # Map received FD and verify exact same shared RAM bytes!
    dst_ptr = kvm_abi.mmap_fd(dst_fd, 4096_u64, 0_u64, true, true)
    expect(Ffi.null?(dst_ptr)).to_be_false
    read_back = kvm_abi.mem_read_u64(dst_ptr, 0_u64)
    expect(read_back).to_eq(0xCAFE_BABE_1234_5678_u64)

    _ = kvm_abi.munmap_ptr(dst_ptr, 4096_u64)
    mig.close_live_fd!(dst_fd)
    mig.close_live_fd!(src_fd)
    sp.close!
  end
end

# ============================================================================
# LIFE-05: Host-to-Host Live Migration (Pre-Copy, Post-Copy, Storage)
# ============================================================================

#[cfg(test)]
describe "LIFE-05: Host-to-Host Live Migration" do
  it "converges Pre-Copy iterative dirty pages and throttles vCPUs on high dirty rate" do
    est_res = mig.estimate_downtime(100_u64, 65536_u64, 1_000_000_000_u64, 50_u64)
    expect(est_res.ok?).to_be_true
    expect(est_res.unwrap.meets_budget).to_be_true

    eng_res = mig.PreCopyEngine.create(10_000_u64, 100_000_000_u64, max_downtime_ms: 50_u64, convergence_threshold_pages: 128_u64, max_iterations: 8_u32)
    expect(eng_res.ok?).to_be_true
    mut eng = eng_res.unwrap

    # Round 1: 4000 newly dirtied (still iterating)
    _ = eng.step_round!(10_000_u64, 4_000_u64)
    expect(eng.vcpu_throttle_pct).to_eq(0_u32)

    # Round 2: dirtying stalls at 4500 >= 4000 -> auto-converge throttle kicks in
    _ = eng.step_round!(4_000_u64, 4_500_u64)
    expect(eng.vcpu_throttle_pct).to_eq(10_u32)

    # Round 3: converges down to 64 pages
    r3 = eng.step_round!(4_500_u64, 64_u64)
    expect(r3.ok?).to_be_true
    expect(eng.complete!.ok?).to_be_true
  end

  it "forwards Post-Copy userfaultfd faults urgently and sweeps background pages to completion" do
    pc_res = mig.PostCopyEngine.create(4_u64)
    expect(pc_res.ok?).to_be_true
    mut pc = pc_res.unwrap

    expect(pc.request_urgent_fault!(2_u64)).to_be_ok_eq(true)
    expect(pc.request_urgent_fault!(2_u64)).to_be_ok_eq(false)
    expect(pc.resolve_page!(2_u64, true).ok?).to_be_true
    expect(pc.urgent_faults_served).to_eq(1_u64)
    expect(pc.all_pages_local?).to_be_false

    pulled = pc.sweep_background!(10_u64)
    expect(pulled).to_eq(3_u64)
    expect(pc.all_pages_local?).to_be_true
  end

  it "encodes and decodes storage migration stream frames with checksum verification" do
    mut data = Array[UInt8].new
    data.push!(0xAA_u8)
    data.push!(0xBB_u8)
    data.push!(0xCC_u8)
    frame = mig.StorageMigrationFrame.new(
      kind: mig.StorageFrameKind::DirtyExtent,
      disk_id: 1_u32,
      lba_offset: 4096_u64,
      seqno: 9_u64,
      payload: data
    )
    encoded = mig.encode_storage_frame(frame)
    decoded_res = mig.decode_storage_frame(encoded)
    expect(decoded_res.ok?).to_be_true
    dec = decoded_res.unwrap
    expect(dec.disk_id).to_eq(1_u32)
    expect(dec.lba_offset).to_eq(4096_u64)
    expect(dec.seqno).to_eq(9_u64)
    expect(dec.payload.size).to_eq(3_u64)
  end
end

# ============================================================================
# MEM-01..MEM-05: Advanced Memory & Elasticity
# ============================================================================

#[cfg(test)]
describe "MEM-01..MEM-05: Advanced Memory & Elasticity" do
  it "MEM-01: plugs and unplugs virtio-mem blocks with verified alignment" do
    dev_res = mem.VirtioMemDevice.create(0x1_0000_0000_u64, 8_u64 * mem.PAGE_SIZE_2M, 6_u64 * mem.PAGE_SIZE_2M, block_size: mem.PAGE_SIZE_2M)
    expect(dev_res.ok?).to_be_true
    mut dev = dev_res.unwrap
    expect(dev.block_count).to_eq(8_u64)

    # Misaligned request rejected
    expect(dev.request_size!(12345_u64).err?).to_be_true
    expect(dev.request_size!(2_u64 * mem.PAGE_SIZE_2M).ok?).to_be_true

    b0 = dev.plug_block!(0_u64)
    expect(b0).to_be_ok_eq(0x1_0000_0000_u64)
    b1 = dev.plug_block!(1_u64)
    expect(b1).to_be_ok_eq(0x1_0020_0000_u64)
    # Exceeding requested_size fails
    expect(dev.plug_block!(2_u64).err?).to_be_true
    expect(dev.plugged_size).to_eq(2_u64 * mem.PAGE_SIZE_2M)

    expect(dev.unplug_block!(1_u64).ok?).to_be_true
    expect(dev.plugged_size).to_eq(mem.PAGE_SIZE_2M)
    freed = dev.unplug_all!
    expect(freed).to_eq(mem.PAGE_SIZE_2M)
    expect(dev.plugged_size).to_eq(0_u64)
  end

  it "MEM-02: queues and processes virtio-pmem persistent flush requests" do
    pmem_res = mem.VirtioPmemDevice.create(0x2_0000_0000_u64, 67_108_864_u64, "/var/lib/hyperion/pmem0.img", readonly: false)
    expect(pmem_res.ok?).to_be_true
    mut pmem = pmem_res.unwrap

    expect(pmem.enqueue_flush!(1_u64, 0_u64, 4096_u64).ok?).to_be_true
    expect(pmem.enqueue_flush!(2_u64, 67_108_864_u64, 4096_u64).err?).to_be_true
    expect(pmem.pending_flushes).to_eq(1_u64)

    flushed = pmem.process_flushes!
    expect(flushed).to_eq(1_u64)
    expect(pmem.completed_flushes).to_eq(1_u64)
    expect(pmem.sync_epoch).to_eq(1_u64)
    expect(pmem.pending_flushes).to_eq(0_u64)

    # LIVE msync(MS_SYNC) on a real MAP_SHARED backing file in /tmp
    pmem_path = "/tmp/hyperion_wave_a_pmem_test.img"
    live_pmem_res = mem.VirtioPmemDevice.create(0x2_0000_0000_u64, 8192_u64, pmem_path, readonly: false)
    expect(live_pmem_res.ok?).to_be_true
    mut live_pmem = live_pmem_res.unwrap
    sync_res = live_pmem.flush_backing_file_live!(0_u64, 4096_u64)
    _ = fs.remove_file(pmem_path)
    expect(sync_res).to_be_ok_eq(1_u64)
  end

  it "MEM-03: enforces KSM policy guard, overcommit cap, and invokes real madvise(MADV_MERGEABLE)" do
    mut strict = mem.KsmPolicyGuard.create(mem.TenantIsolationMode::MultiTenantStrict, explicit_opt_in: true)
    expect(strict.apply_madv_mergeable!(false).err?).to_be_true

    mut tee = mem.KsmPolicyGuard.create(mem.TenantIsolationMode::ConfidentialTee, explicit_opt_in: true)
    expect(tee.apply_madv_mergeable!(false).err?).to_be_true

    mut single = mem.KsmPolicyGuard.create(mem.TenantIsolationMode::SingleTenant, explicit_opt_in: true, max_overcommit_pct: 125_u32)
    expect(single.apply_madv_mergeable!(true).err?).to_be_true
    expect(single.apply_madv_mergeable!(false)).to_be_ok_eq(true)
    expect(single.madvise_applied_slots).to_eq(1_u64)

    # Overcommit cap enforcement (125% of 1000 MiB = 1250 MiB max)
    expect(single.check_overcommit(1000_u64, 1250_u64).ok?).to_be_true
    expect(single.check_overcommit(1000_u64, 1251_u64).err?).to_be_true

    # LIVE madvise(MADV_MERGEABLE) on a real anonymous mmap region
    alloc_res = mem.allocate_hugepage_live(4096_u64, prefer_1g: false)
    expect(alloc_res.ok?).to_be_true
    mut alloc = alloc_res.unwrap
    expect(alloc.valid?).to_be_true
    # Overcommit violation must block madvise
    expect(single.apply_madv_mergeable_live!(alloc.ptr, 4096_u64, false, 1000_u64, 1500_u64).err?).to_be_true
    # Within overcommit limit invokes real madvise(MADV_MERGEABLE)
    live_ksm = single.apply_madv_mergeable_live!(alloc.ptr, 4096_u64, false, 1000_u64, 1000_u64)
    expect(live_ksm.ok?).to_be_true
    alloc.release!
  end

  it "MEM-04: consumes per-vCPU KVM_CAP_DIRTY_LOG_RING entries with verified slot math" do
    expect(mem.dirty_ring_size_valid?(4096_u32)).to_be_true
    expect(mem.dirty_ring_size_valid?(3000_u32)).to_be_false
    expect(mem.dirty_ring_size_valid?(512_u32)).to_be_false

    ring_res = mem.DirtyRingBuffer.create(0_u32, ring_entries: 1024_u32)
    expect(ring_res.ok?).to_be_true
    mut ring = ring_res.unwrap

    expect(ring.push_dirty_gfn!(0_u32, 10_u64).ok?).to_be_true
    expect(ring.push_dirty_gfn!(0_u32, 25_u64).ok?).to_be_true
    expect(ring.pending).to_eq(2_u64)

    gpas_res = ring.harvest_dirty_gpas!(0x1000_0000_u64, max_batch: 64_u64)
    expect(gpas_res.ok?).to_be_true
    gpas = gpas_res.unwrap
    expect(gpas.size).to_eq(2_u64)
    expect(gpas[0_u64]).to_eq(0x1000_A000_u64)
    expect(gpas[1_u64]).to_eq(0x1001_9000_u64)
    expect(ring.pending).to_eq(0_u64)
    expect(ring.total_reset).to_eq(2_u64)
  end

  it "MEM-05: verifies 1 GiB hugepage alignment and plans bounded pre-faulting batches" do
    expect(mem.aligned_1g?(mem.PAGE_SIZE_1G)).to_be_true
    expect(mem.aligned_1g?(mem.PAGE_SIZE_2M)).to_be_false
    expect(mem.align_up_1g(1_u64)).to_eq(mem.PAGE_SIZE_1G)
    expect(mem.align_up_1g(mem.PAGE_SIZE_1G)).to_eq(mem.PAGE_SIZE_1G)
    expect(mem.hugepage_1g_count(4_u64 * mem.PAGE_SIZE_1G)).to_eq(4_u64)

    plan_res = mem.plan_hugepage_backing(3_u64 * mem.PAGE_SIZE_1G + 4_u64 * mem.PAGE_SIZE_2M, 2_u64, 1024_u64)
    expect(plan_res.ok?).to_be_true
    plan = plan_res.unwrap
    expect(plan.pages_1g).to_eq(2_u64)
    expect(plan.pages_2m).to_eq(516_u64)
    expect(plan.pages_4k).to_eq(0_u64)
    expect(plan.total_backed_bytes).to_eq(3_u64 * mem.PAGE_SIZE_1G + 4_u64 * mem.PAGE_SIZE_2M)

    pf_res = mem.PrefaultPlanner.create(0_u64, 150_u64 * 1_048_576_u64, batch_bytes: 64_u64 * 1_048_576_u64)
    expect(pf_res.ok?).to_be_true
    mut pf = pf_res.unwrap

    b1 = pf.next_batch!
    expect(b1.some?).to_be_true
    expect(b1.unwrap.length_bytes).to_eq(64_u64 * 1_048_576_u64)
    b2 = pf.next_batch!
    expect(b2.some?).to_be_true
    expect(b2.unwrap.gpa_start).to_eq(64_u64 * 1_048_576_u64)
    b3 = pf.next_batch!
    expect(b3.some?).to_be_true
    expect(b3.unwrap.length_bytes).to_eq(22_u64 * 1_048_576_u64)
    expect(pf.done?).to_be_true
    expect(pf.next_batch!.none?).to_be_true

    # LIVE mmap(MAP_HUGETLB) with graceful fallback to 4 KiB pages
    hp_res = mem.allocate_hugepage_live(2_u64 * 1_048_576_u64, prefer_1g: false)
    expect(hp_res.ok?).to_be_true
    mut hp = hp_res.unwrap
    expect(hp.valid?).to_be_true
    hp.release!
  end
end
