# Hyperion — Lifecycle, Snapshot, Migration, Memory Elasticity & CtlV2 Test Suite
#
# Covers:
#   - src/snapshot.dm    : Verified header/section/CoW/hygiene/GPU/ACPI/watchdog kernels,
#                          VcpuSnapshotState (MSRs/KVM regs), DeviceStateRegistry, VmSnapshot
#                          (sparse RAM capture/restore, binary encode/decode, save/load file,
#                          quiesce check), UffdFaultTracker, LiveUffdFork (live memfd CoW),
#                          CowBranchTree post-fork hygiene, HeliosGpuCoordinator checkpoint/restore,
#                          AcpiPowerController (S0/S3/S4/S5), VirtualWatchdog
#   - src/migration.dm   : Verified schema/pause/dirty/convergence/throttle/storage kernels,
#                          LiveUpgradeManifest encode/decode, UpgradeSecurityGate,
#                          LiveUpgradeCoordinator FSM + rollback, UnixSocketPair + SCM_RIGHTS
#                          live memfd handoff, PreCopyEngine convergence/auto-converge,
#                          PostCopyEngine urgent fault + background sweep, StorageMigrationFrame
#   - src/mem_elastic.dm : Verified 1G/prefault/virtio-mem/pmem/KSM/dirty-ring kernels,
#                          VirtioMemDevice plug/unplug/unplug_all, VirtioPmemDevice queue & live
#                          file flush, KsmPolicyGuard multi-tenant/TEE/overcommit policy,
#                          DirtyRingBuffer push/harvest, plan_hugepage_backing, PrefaultPlanner
#   - src/ctl_v2.dm      : Verified ctl/qcow2/cgroup/bucket/handle kernels, HyperionCtlV2Engine
#                          plan/apply/rollback, parse_oci_kata_bundle, cloud-init & Ignition fw_cfg,
#                          ManagedDiskImage (Raw/Qcow2/Hdi create/open/info/check/resize/snapshot/
#                          compact/convert), LibHyperionRuntime C ABI slots, CgroupV2Policy & limiter

module HyperionLifecycleTest

import std.test as test
import std.io.fs as fs
import src.memory as memory
import src.snapshot as snap
import src.migration as mig
import src.mem_elastic as elastic
import src.ctl_v2 as ctl

# ============================================================================
# 1. snapshot.dm
# ============================================================================

def test_snapshot!
  # Verified kernels
  test.eq!(snap.align_up_8(9_u64), 16_u64)
  assert(snap.cow_depth_valid?(1_u32, 32_u32))
  assert(!snap.cow_depth_valid?(33_u32, 32_u32))
  match snap.cow_page_index(0x2000_u64, 0x1000_u64, 0x4000_u64)
    when Some(idx) then test.eq!(idx, 1_u64)
    when None then assert(false)
  end
  assert(snap.hfb0_stride_valid?(1920_u32, 4_u32, 7680_u32))
  test.eq!(snap.hfb0_buffer_size(7680_u32, 1080_u32), 8_294_400_u64)
  assert(snap.gpu_caps_compatible?(0x07_u64, 0x0F_u64, 2048_u64, 4096_u64))
  assert(!snap.gpu_caps_compatible?(0x07_u64, 0x03_u64, 2048_u64, 4096_u64))
  assert(snap.acpi_transition_valid?(0_u8, 3_u8))
  assert(snap.watchdog_expired?(1000_u64, 3000_u64, 5000_u64))

  # VcpuSnapshotState + DeviceStateRegistry + VmSnapshot binary + file roundtrip
  mut vcpu = snap.VcpuSnapshotState.new_default(0_u32)
  vcpu.set_msr!(0xC000_0080_u32, 0x501_u64) # IA32_EFER
  match vcpu.get_msr(0xC000_0080_u32)
    when Some(v) then test.eq!(v, 0x501_u64)
    when None then assert(false)
  end
  _ = vcpu.to_kvm_regs
  _ = vcpu.to_kvm_sregs

  mut vm_snap = snap.VmSnapshot.new_empty("snap-001", 0xABCD_1234_u64, 1_700_000_000_u64)
  vm_snap.add_vcpu!(take vcpu)
  mut dev_blob = Array[UInt8].new
  dev_blob.push!(0x01_u8)
  dev_blob.push!(0x02_u8)
  assert(vm_snap.devices.register!("uart0", "16550a", 1_u32, dev_blob).ok?)
  assert(vm_snap.devices.find("uart0").some?)
  vm_snap.add_disk!(snap.DiskSnapshotEntry.new(
    disk_id: "vda".to_string, path: "/var/lib/vm/root.qcow2".to_string,
    format: snap.SnapshotDiskFormat::Qcow2, quiesced: true,
    fsfreeze_epoch: 1_u64, dirty_bitmap_id: "cbt0".to_string, size_bytes: 1_048_576_u64
  ))
  assert(vm_snap.all_disks_quiesced?)
  assert(vm_snap.validate_quiesce.ok?)

  # Capture & restore sparse GuestMemory
  mut gm = match memory.GuestMemory.allocate_ram(2_u64 * 1024_u64 * 1024_u64)
    when Ok(m) then m
    when Err(_) then assert(false); return
  end
  assert(gm.write_u64!(0x1000_u64, 0xCAFE_BABE_1234_5678_u64).ok?)
  assert(vm_snap.capture_sparse_ram!(gm, 65536_u64).ok?)

  raw_snap = match vm_snap.encode_binary
    when Ok(b) then b
    when Err(e)
      eputs("encode_binary failed: #{e}")
      assert(false)
      return
  end
  decoded = match snap.decode_snapshot_binary(raw_snap)
    when Ok(d) then d
    when Err(e)
      eputs("decode_snapshot_binary failed: #{e}")
      assert(false)
      return
  end
  test.eq!(decoded.vcpus.size, 1_u64)
  test.eq!(decoded.devices.count, 1_u64)

  # Restore RAM into a fresh GuestMemory
  mut gm2 = match memory.GuestMemory.allocate_ram(2_u64 * 1024_u64 * 1024_u64)
    when Ok(m) then m
    when Err(_) then assert(false); return
  end
  assert(decoded.restore_ram_into!(mut gm2).ok?)
  match gm2.read_u64(0x1000_u64)
    when Ok(val) then test.eq!(val, 0xCAFE_BABE_1234_5678_u64)
    when Err(_) then assert(false)
  end

  # Save / load file roundtrip
  snap_path = "/tmp/hyperion_lifecycle_test.hsnap"
  _ = fs.remove_file(snap_path)
  assert(vm_snap.save_to_file!(snap_path).ok?)
  assert(snap.load_snapshot_from_file(snap_path).ok?)
  _ = fs.remove_file(snap_path)

  # UffdFaultTracker + LiveUffdFork (live CoW parent/child isolation!)
  mut tracker = match snap.UffdFaultTracker.create(0x10000_u64, 16384_u64)
    when Ok(t) then t
    when Err(_) then assert(false); return
  end
  test.eq!(tracker.page_count, 4_u64)
  match tracker.handle_write_fault!(0x11000_u64)
    when Ok(cow_copied) then assert(cow_copied)
    when Err(_) then assert(false)
  end
  match tracker.state_at_gpa(0x11000_u64)
    when Some(snap.UffdPageState::PrivateCow) then nil
    when _ then assert(false)
  end

  match snap.LiveUffdFork.create("hyp-cow-test", 8192_u64)
    when Ok(f)
      mut fork = f
      assert(fork.write_parent_u64!(0_u64, 0x1122_3344_5566_7788_u64).ok?)
      match fork.read_child_u64(0_u64)
        when Ok(v) then test.eq!(v, 0x1122_3344_5566_7788_u64)
        when Err(_) then assert(false)
      end
      assert(fork.fault_and_write_child_u64!(0_u64, 0xDEAD_BEEF_0000_0001_u64).ok?)
      # Parent MUST still see original value after child CoW fault!
      match fork.read_parent_u64(0_u64)
        when Ok(pv) then test.eq!(pv, 0x1122_3344_5566_7788_u64)
        when Err(_) then assert(false)
      end
      match fork.read_child_u64(0_u64)
        when Ok(cv) then test.eq!(cv, 0xDEAD_BEEF_0000_0001_u64)
        when Err(_) then assert(false)
      end
      fork.close!
    when Err(_) then nil
  end

  # CowBranchTree post-fork cryptographic hygiene
  mut tree = snap.CowBranchTree.new_with_root("root-snap", 0x1111_u64, 0x2222_u64, 1_u64, 16_u32)
  # Reject duplicate VMGENID or un-reseeded RNG!
  assert(tree.fork_branch!(1_u64, 0x1111_u64, 0x2222_u64, true, 100_u64).err?)
  assert(tree.fork_branch!(1_u64, 0x3333_u64, 0x4444_u64, false, 100_u64).err?)
  match tree.fork_branch!(1_u64, 0x3333_u64, 0x4444_u64, true, 100_u64)
    when Ok(rep)
      test.eq!(rep.branch_id, 2_u64)
      assert(tree.record_cow_page!(2_u64).ok?)
    when Err(e)
      eputs("fork_branch! failed: #{e}")
      assert(false)
  end
  test.eq!(tree.branch_count, 2_u64)

  # HeliosGpuCoordinator quiesce -> checkpoint -> restore (compatible vs incompatible)
  scanout = match snap.Hfb0ScanoutMeta.create(1920_u32, 1080_u32, 4_u32, 7680_u32, 1_u64, 0_u64, false)
    when Ok(s) then s
    when Err(_) then assert(false); return
  end
  mut gpu_coord = snap.HeliosGpuCoordinator.new_running(3_u32, 10_u64, 13_u64, 42_u64, 0x07_u64, 2_097_152_u64, scanout)
  assert(gpu_coord.quiesce!.ok?)
  ckpt = match gpu_coord.checkpoint!
    when Ok(c) then c
    when Err(_) then assert(false); return
  end
  bad_tgt = snap.GpuTargetProfile.new(
    vendor: snap.GpuVendor::Intel, device_name: "low".to_string,
    helios_abi_version: ckpt.helios_abi_version, cap_mask: 0x01_u64, vram_bytes: 4_194_304_u64
  )
  assert(gpu_coord.restore_on_target!(ckpt, bad_tgt).err?)
  ok_tgt = snap.GpuTargetProfile.new(
    vendor: snap.GpuVendor::Nvidia, device_name: "rtx".to_string,
    helios_abi_version: ckpt.helios_abi_version, cap_mask: 0xFF_u64, vram_bytes: 16_777_216_u64
  )
  assert(gpu_coord.restore_on_target!(ckpt, ok_tgt).ok?)

  # AcpiPowerController S0 -> S3 -> S0 -> S4 -> S0 -> S5 & VirtualWatchdog
  mut pwr = snap.AcpiPowerController.new_working
  test.eq!(pwr.state_code, 0_u8)
  assert(pwr.enter_s3!(0x8000_u64).ok?)
  test.eq!(pwr.state_code, 3_u8)
  match pwr.wake_to_s0!(snap.WakeSource::RtcAlarm)
    when Ok(vec) then test.eq!(vec, 0x8000_u64)
    when Err(_) then assert(false)
  end
  assert(pwr.enter_s4!("hib-snap").ok?)
  assert(pwr.wake_to_s0!(snap.WakeSource::PowerButton).ok?)
  assert(pwr.power_off_s5!.ok?)
  test.eq!(pwr.state_code, 5_u8)

  mut wdt = match snap.VirtualWatchdog.create(snap.WatchdogKind::ITco, snap.WatchdogAction::Reset, 3000_u64)
    when Ok(w) then w
    when Err(_) then assert(false); return
  end
  wdt.arm!(1000_u64)
  assert(wdt.tick!(2500_u64).none?)
  assert(wdt.heartbeat!(2500_u64).ok?)
  assert(wdt.tick!(4000_u64).none?)
  match wdt.tick!(6000_u64)
    when Some(snap.WatchdogAction::Reset) then nil
    when _ then assert(false)
  end
  wdt.disarm!
  puts("  [ok] snapshot (VmSnapshot sparse RAM/file, UFFD CoW fork, CowBranchTree, Helios GPU, ACPI S3/S4/S5, Watchdog)")
end

# ============================================================================
# 2. migration.dm
# ============================================================================

def test_migration!
  assert(mig.upgrade_schema_compatible?(1_u32, 1_u32, 2_u32))
  assert(mig.pause_within_budget?(1000_u64, 6000_u64, 50_000_u64))
  test.eq!(mig.dirty_bytes_total(10_u64, 4096_u64), 40960_u64)
  assert(mig.migration_converged?(100_u64, 256_u64))
  test.eq!(mig.clamp_throttle_pct(85_u32, 10_u32, 90_u32), 90_u32)
  test.eq!(mig.cmsg_align_8(5_u64), 8_u64)

  # LiveUpgradeManifest + UpgradeSecurityGate + LiveUpgradeCoordinator FSM
  mut manifest = mig.LiveUpgradeManifest.new_empty(0x1234_5678_u64)
  _ = manifest.add_fd!(mig.FdKind::GuestRamMemfd, 0_u64, 67_108_864_u64, "ram0")
  _ = manifest.add_fd!(mig.FdKind::KvmVmFd, 0_u64, 0_u64, "kvm-vm")
  mut st_bytes = Array[UInt8].new
  st_bytes.push!(0xAA_u8)
  st_bytes.push!(0xBB_u8)
  manifest.set_vm_state!(st_bytes)
  raw_m = match manifest.encode_binary
    when Ok(b) then b
    when Err(_) then assert(false); return
  end
  dec_m = match mig.decode_upgrade_manifest(raw_m)
    when Ok(d) then d
    when Err(_) then assert(false); return
  end
  test.eq!(dec_m.fd_count, 2_u32)

  bad_gate = mig.UpgradeSecurityGate.new(
    target_binary_sha256: "aaa".to_string, expected_binary_sha256: "bbb".to_string,
    signature_valid: true, seccomp_active: true, landlock_active: true,
    dst_min_schema: 1_u32, dst_max_schema: 2_u32
  )
  assert(mig.verify_handoff_gate(manifest, bad_gate).err?)

  ok_gate = mig.UpgradeSecurityGate.new(
    target_binary_sha256: "deadbeef".to_string, expected_binary_sha256: "deadbeef".to_string,
    signature_valid: true, seccomp_active: true, landlock_active: true,
    dst_min_schema: 1_u32, dst_max_schema: 2_u32
  )
  mut coord = mig.LiveUpgradeCoordinator.create(50_000_u64)
  assert(coord.prepare!(manifest, ok_gate).ok?)
  assert(coord.quiesce!(1_000_000_u64).ok?)
  assert(coord.transfer_fds!(2_u32).ok?)
  assert(coord.deserialize_state!(raw_m).ok?)
  match coord.resume!(1_012_000_u64)
    when Ok(pause_us)
      test.eq!(pause_us, 12_000_u64)
      assert(coord.within_pause_budget?)
    when Err(_) then assert(false)
  end

  # Rollback path on a fresh coordinator
  mut coord2 = mig.LiveUpgradeCoordinator.create(50_000_u64)
  assert(coord2.prepare!(manifest, ok_gate).ok?)
  assert(coord2.quiesce!(100_u64).ok?)
  assert(coord2.rollback!.ok?)

  # Live UnixSocketPair + SCM_RIGHTS FD passing
  match mig.UnixSocketPair.create
    when Ok(sp_raw)
      mut sp = sp_raw
      mfd = match mig.create_shared_memfd("mig-fd-test", 4096_u64)
        when Ok(f) then f
        when Err(_) then assert(false); return
      end
      mut send_list = Array[Int32].new
      send_list.push!(mfd)
      assert(mig.send_upgrade_fds!(sp.tx_fd, send_list, 0x55_u8).ok?)
      match mig.recv_upgrade_fds!(sp.rx_fd, 4_u32)
        when Ok(rfds)
          test.eq!(rfds.size, 1_u64)
          assert(rfds[0] >= 0_i32)
          mig.close_live_fd!(rfds[0])
        when Err(_) then assert(false)
      end
      mig.close_live_fd!(mfd)
      sp.close!
    when Err(_) then assert(false)
  end

  # PreCopyEngine convergence + auto-converge throttling
  mut pre = match mig.PreCopyEngine.create(1000_u64, 10_000_000_u64, 100_u64, 256_u64, 8_u32, 65536_u64)
    when Ok(e) then e
    when Err(_) then assert(false); return
  end
  _ = mig.estimate_downtime(200_u64, 65536_u64, 10_000_000_u64, 100_u64)
  assert(pre.step_round!(400_u64, 800_u64).ok?) # round 1: still iterating
  assert(pre.step_round!(400_u64, 900_u64).ok?) # round 2: dirty rate > prev_remaining -> throttle!
  assert(pre.vcpu_throttle_pct > 0_u32)
  match pre.step_round!(900_u64, 100_u64)
    when Ok(mig.PreCopyPhase::Converged) then nil
    when Ok(mig.PreCopyPhase::SwitchoverRecommended) then nil
    when _ then assert(false)
  end
  assert(pre.complete!.ok?)

  # PostCopyEngine urgent fault + background sweep
  mut post = match mig.PostCopyEngine.create(4_u64)
    when Ok(p) then p
    when Err(_) then assert(false); return
  end
  assert(!post.all_pages_local?)
  assert(post.request_urgent_fault!(2_u64).ok?)
  assert(post.resolve_page!(2_u64, true).ok?)
  swept = post.sweep_background!(10_u64)
  test.eq!(swept, 3_u64)
  assert(post.all_pages_local?)

  # StorageMigrationFrame encode/decode roundtrip
  mut ext_data = Array[UInt8].new
  ext_data.push!(0xDE_u8)
  ext_data.push!(0xAD_u8)
  sframe = mig.StorageMigrationFrame.new(
    kind: mig.StorageFrameKind::DirtyExtent, disk_id: 1_u32,
    lba_offset: 64_u64, seqno: 7_u64, payload: ext_data
  )
  sraw = mig.encode_storage_frame(sframe)
  match mig.decode_storage_frame(sraw)
    when Ok(dsf)
      test.eq!(dsf.disk_id, 1_u32)
      test.eq!(dsf.lba_offset, 64_u64)
      test.eq!(dsf.payload.size, 2_u64)
      test.eq!(dsf.payload[0], 0xDE_u8)
    when Err(_) then assert(false)
  end
  puts("  [ok] migration (LiveUpgrade FSM/gate/rollback, SCM_RIGHTS FD handoff, PreCopy, PostCopy, StorageFrame)")
end

# ============================================================================
# 3. mem_elastic.dm
# ============================================================================

def test_mem_elastic!
  assert(elastic.aligned_1g?(0x4000_0000_u64))
  test.eq!(elastic.align_up_1g(1_u64), 0x4000_0000_u64)
  test.eq!(elastic.hugepage_1g_count(0x8000_0000_u64), 2_u64)
  test.eq!(elastic.prefault_chunk_len(100_u64, 64_u64), 64_u64)
  assert(elastic.virtio_mem_block_aligned?(0x0020_0000_u64, 0x0020_0000_u64))
  assert(elastic.pmem_range_valid?(0_u64, 4096_u64, 65536_u64))
  assert(elastic.overcommit_within_limit?(1024_u64, 1200_u64, 125_u32))
  assert(!elastic.overcommit_within_limit?(1024_u64, 1500_u64, 125_u32))
  assert(elastic.dirty_ring_size_valid?(4096_u32))
  test.eq!(elastic.dirty_gfn_to_gpa(4_u64), 16384_u64)

  # VirtioMemDevice plug/unplug/unplug_all
  mut vmem = match elastic.VirtioMemDevice.create(0x1_0000_0000_u64, 8_u64 * 2_097_152_u64, 8_u64 * 2_097_152_u64, 2_097_152_u64)
    when Ok(d) then d
    when Err(_) then assert(false); return
  end
  test.eq!(vmem.block_count, 8_u64)
  assert(vmem.request_size!(4_u64 * 2_097_152_u64).ok?)
  assert(vmem.plug_block!(0_u64).ok?)
  assert(vmem.plug_block!(1_u64).ok?)
  assert(vmem.unplug_block!(1_u64).ok?)
  unplugged = vmem.unplug_all!
  test.eq!(unplugged, 2_097_152_u64)

  # VirtioPmemDevice queue + live file flush
  pmem_file = "/tmp/hyperion_pmem_test.img"
  _ = fs.remove_file(pmem_file)
  mut pmem = match elastic.VirtioPmemDevice.create(0x2_0000_0000_u64, 8192_u64, pmem_file, false)
    when Ok(p) then p
    when Err(_) then assert(false); return
  end
  assert(pmem.enqueue_flush!(1_u64, 0_u64, 4096_u64).ok?)
  test.eq!(pmem.pending_flushes, 1_u64)
  test.eq!(pmem.process_flushes!, 1_u64)
  match pmem.flush_backing_file_live!(0_u64, 4096_u64)
    when Ok(_) then nil
    when Err(e)
      eputs("flush_backing_file_live! err: #{e}")
      assert(false)
  end
  _ = fs.remove_file(pmem_file)

  # KsmPolicyGuard: strict multi-tenant & confidential TEE deny KSM; single-tenant opt-in allows
  mut ksm_strict = elastic.KsmPolicyGuard.create(elastic.TenantIsolationMode::MultiTenantStrict, true, 125_u32)
  match ksm_strict.evaluate_slot(false)
    when elastic.KsmDecision::DeniedMultiTenantStrict then nil
    when _ then assert(false)
  end
  mut ksm_tee = elastic.KsmPolicyGuard.create(elastic.TenantIsolationMode::ConfidentialTee, true, 125_u32)
  match ksm_tee.evaluate_slot(false)
    when elastic.KsmDecision::DeniedConfidentialTee then nil
    when _ then assert(false)
  end
  mut ksm_ok = elastic.KsmPolicyGuard.create(elastic.TenantIsolationMode::SingleTenant, true, 125_u32)
  match ksm_ok.evaluate_slot(false)
    when elastic.KsmDecision::Allowed then nil
    when _ then assert(false)
  end
  assert(ksm_ok.check_overcommit(4096_u64, 4500_u64).ok?)
  assert(ksm_ok.check_overcommit(4096_u64, 6000_u64).err?)
  assert(ksm_ok.apply_madv_mergeable!(false).ok?)

  # DirtyRingBuffer push & harvest
  assert(elastic.DirtyRingBuffer.create(0_u32, 64_u32).err?)
  mut dr = match elastic.DirtyRingBuffer.create(0_u32, 1024_u32)
    when Ok(r) then r
    when Err(_) then assert(false); return
  end
  assert(dr.push_dirty_gfn!(0_u32, 1_u64).ok?)
  assert(dr.push_dirty_gfn!(0_u32, 5_u64).ok?)
  test.eq!(dr.pending, 2_u64)
  match dr.harvest_dirty_gpas!(0_u64, 10_u64)
    when Ok(gpas)
      test.eq!(gpas.size, 2_u64)
      test.eq!(gpas[0], 4096_u64)
      test.eq!(gpas[1], 20480_u64)
    when Err(_) then assert(false)
  end

  # Hugepage backing planner & PrefaultPlanner
  plan = match elastic.plan_hugepage_backing(0x4020_1000_u64, 1_u64, 4_u64)
    when Ok(p) then p
    when Err(_) then assert(false); return
  end
  test.eq!(plan.pages_1g, 1_u64)
  test.eq!(plan.pages_2m, 1_u64)
  test.eq!(plan.pages_4k, 1_u64)

  mut pf = match elastic.PrefaultPlanner.create(0_u64, 128_u64 * 1024_u64 * 1024_u64, 64_u64 * 1024_u64 * 1024_u64)
    when Ok(p) then p
    when Err(_) then assert(false); return
  end
  assert(pf.next_batch!.some?)
  assert(pf.next_batch!.some?)
  assert(pf.done?)
  puts("  [ok] mem_elastic (VirtioMem, VirtioPmem+live flush, KsmPolicyGuard, DirtyRing, Hugepages, Prefault)")
end

# ============================================================================
# 4. ctl_v2.dm (comprehensive beyond audit)
# ============================================================================

def test_ctl_v2_comprehensive!
  test.eq!(ctl.ctl_generation_next(5_u64), 6_u64)
  test.eq!(ctl.qcow2_clusters_for_size(65537_u64, 65536_u64), 2_u64)
  assert(ctl.cgroup_cpu_quota_valid?(50000_u64, 100000_u64))
  assert(ctl.cgroup_mem_bounds_valid?(512_u64, 1024_u64))
  test.eq!(ctl.token_bucket_consume(100_u64, 40_u64), 60_u64)
  assert(ctl.libhyperion_handle_valid?(0_u32, 64_u32))

  # Declarative HyperionCtlV2Engine plan / apply / rollback
  st0 = ctl.DeclarativeVmState.new(
    vcpus: 2_u32, ram_mib: 2048_u64, balloon_mib: 0_u32,
    nic_count: 1_u32, disk_count: 1_u32, cpu_quota_us: 200_000_u64, io_iops_cap: 5000_u64
  )
  st1 = ctl.DeclarativeVmState.new(
    vcpus: 4_u32, ram_mib: 4096_u64, balloon_mib: 512_u32,
    nic_count: 2_u32, disk_count: 1_u32, cpu_quota_us: 400_000_u64, io_iops_cap: 10000_u64
  )
  mut eng = ctl.HyperionCtlV2Engine.create(st0)
  plan = eng.plan!(st1)
  assert(plan.changes.size >= 4_u64)
  match eng.apply!(plan)
    when Ok(gen) then test.eq!(gen, 2_u64)
    when Err(_) then assert(false)
  end
  test.eq!(eng.current.vcpus, 4_u32)
  assert(eng.rollback!.ok?)
  test.eq!(eng.current.vcpus, 2_u32)

  # OCI/Kata bundle parser + cloud-init & Ignition fw_cfg generators
  oci_json = "{\"id\":\"kata-pod-1\",\"rootfs\":\"/var/lib/kata/root\",\"vcpus\":2,\"memory_mib\":512,\"hostname\":\"kata-pod-1\"}"
  match ctl.parse_oci_kata_bundle(oci_json)
    when Ok(spec)
      test.eq!(spec.container_id, "kata-pod-1".to_string)
      test.eq!(spec.vcpus, 2_u32)
      test.eq!(spec.memory_mib, 512_u64)
    when Err(e)
      eputs("parse_oci_kata_bundle failed: #{e}")
      assert(false)
  end
  ci = ctl.build_cloud_init_fw_cfg("i-1234", "web-01", "#cloud-config\npackages: [curl]")
  test.eq!(ci.size, 2_u64)
  assert(ctl.build_ignition_fw_cfg("{\"ignition\":{\"version\":\"3.4.0\"}}").ok?)
  assert(ctl.build_ignition_fw_cfg("not-json").err?)

  # ManagedDiskImage lifecycle (Raw create -> resize -> convert to Qcow2 -> snapshot -> check -> compact)
  raw_p = "/tmp/hyperion_ctlv2_raw.img"
  qcow_p = "/tmp/hyperion_ctlv2_conv.qcow2"
  _ = fs.remove_file(raw_p)
  _ = fs.remove_file(qcow_p)
  mut raw_img = match ctl.ManagedDiskImage.create(raw_p, ctl.DiskImageFormat::ImgRaw, 131_072_u64)
    when Ok(img) then img
    when Err(e)
      eputs("ManagedDiskImage.create failed: #{e}")
      assert(false)
      return
  end
  assert(raw_img.resize!(262_144_u64).ok?)
  assert(raw_img.info_json.contains?("262144"))
  mut q_img = match raw_img.convert(qcow_p, ctl.DiskImageFormat::ImgQcow2)
    when Ok(img) then img
    when Err(e)
      eputs("ManagedDiskImage.convert failed: #{e}")
      assert(false)
      return
  end
  assert(q_img.create_snapshot!("snap-before-upgrade").ok?)
  rep = q_img.check
  assert(rep.ok)
  _ = q_img.compact!
  assert(ctl.ManagedDiskImage.open(qcow_p).ok?)
  _ = fs.remove_file(raw_p)
  _ = fs.remove_file(qcow_p)

  # LibHyperionRuntime C ABI handle lifecycle
  mut rt = ctl.LibHyperionRuntime.create(8_u32)
  cfg = ctl.LibHyperionVmConfigC.new(vcpus: 2_u32, ram_mib: 1024_u64, flags: 0_u32)
  handle = match rt.vm_create!(cfg)
    when Ok(h) then h
    when Err(_) then assert(false); return
  end
  test.eq!(rt.vm_start!(handle), 0_i32)
  match rt.vm_info(handle)
    when Ok(info) then test.eq!(info.vcpus, 2_u32)
    when Err(_) then assert(false)
  end
  test.eq!(rt.vm_destroy!(handle), 0_i32)

  # CgroupV2Policy & TokenBucketLimiter
  cg = ctl.CgroupV2Policy.new(
    cgroup_path: "/sys/fs/cgroup/hyperion-vm1".to_string,
    cpu_quota_us: 200_000_u64, cpu_period_us: 100_000_u64, cpu_weight: 100_u32,
    mem_high_bytes: 1_073_741_824_u64, mem_max_bytes: 2_147_483_648_u64,
    io_rbps: 104_857_600_u64, io_wbps: 104_857_600_u64,
    io_riops: 5000_u64, io_wiops: 5000_u64, net_tx_bps: 125_000_000_u64
  )
  assert(cg.validate.ok?)
  test.eq!(cg.render_cpu_max, "200000 100000".to_string)
  assert(cg.render_io_max("8:0").contains?("rbps=104857600"))

  mut lim = ctl.TokenBucketLimiter.create(1000_u64, 500_u64)
  assert(lim.try_consume!(400_u64))
  assert(!lim.try_consume!(200_u64))
  lim.refill!(500_u64)
  assert(lim.try_consume!(200_u64))
  puts("  [ok] ctl_v2 (declarative plan/apply/rollback, OCI/cloud-init/Ignition, ManagedDiskImage, LibHyperion, cgroupv2)")
end

def main
  puts("=== Hyperion Lifecycle, Migration, Elasticity & CtlV2 Test Suite ===")
  test_snapshot!
  test_migration!
  test_mem_elastic!
  test_ctl_v2_comprehensive!
  puts("OK all 4 lifecycle & ctl_v2 test groups passed")
end
