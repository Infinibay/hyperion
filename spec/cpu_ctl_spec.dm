# Hyperion Stage 1 RSpec Suite — CPU Engine & Control Plane v2 (`cpu_advanced`, `ctl_v2`)
#
# Covers CPU-01 (CPUID profiles), CPU-02 (NUMA SRAT/SLIT + mbind), CPU-03 (CPU Hotplug + GED),
# CPU-05 (Nested VMX/SVM + eVMCS), CPU-06 (vPMU + kvmclock/steal-time + pv spinlocks),
# CTL-01 (HyperionCtl v2 transactional hot-reconfig), CTL-02 (OCI/Kata + cloud-init/Ignition),
# CTL-03 (`hyperion img`), CTL-04 (`libhyperion` C ABI), and CTL-05 (`cgroups v2` + QoS).

module HyperionCpuCtlSpec

import std.test
import std.io.fs as fs
import src.qcow2 as qcow2
import src.cpu_advanced as cpu
import src.ctl_v2 as ctl

def sig4(buf: Array[UInt8]) -> String
  mut s = String.with_capacity(4_u64)
  s.push_byte!(buf[0])
  s.push_byte!(buf[1])
  s.push_byte!(buf[2])
  s.push_byte!(buf[3])
  s
end

#[cfg(test)]
describe "CPU-01: Migratable CPUID Feature-Mask Profiles" do
  it "intersects host features cleanly across x86-64-v2/v3/v4, EPYC-Genoa, SapphireRapids, and host-passthrough" do
    full_ecx = 0xFFFF_FFFF_u32
    full_ebx7 = 0xFFFF_FFFF_u32

    v2 = cpu.CpuFeatureProfile.for_kind(cpu.CpuProfileKind::X86_64_V2)
    expect(v2.migratable).to_be_true
    expect((v2.apply_leaf1_ecx(full_ecx) & cpu.CPUID_1_ECX_SSE42) != 0_u32).to_be_true
    expect((v2.apply_leaf1_ecx(full_ecx) & cpu.CPUID_1_ECX_AVX) == 0_u32).to_be_true
    expect(v2.apply_leaf7_ebx(full_ebx7)).to_eq(0_u32)

    v3 = cpu.CpuFeatureProfile.for_kind(cpu.CpuProfileKind::X86_64_V3)
    expect((v3.apply_leaf1_ecx(full_ecx) & cpu.CPUID_1_ECX_AVX) != 0_u32).to_be_true
    expect((v3.apply_leaf7_ebx(full_ebx7) & cpu.CPUID_7_EBX_AVX2) != 0_u32).to_be_true
    expect((v3.apply_leaf7_ebx(full_ebx7) & cpu.CPUID_7_EBX_AVX512F) == 0_u32).to_be_true

    v4 = cpu.CpuFeatureProfile.for_kind(cpu.CpuProfileKind::X86_64_V4)
    expect((v4.apply_leaf7_ebx(full_ebx7) & cpu.CPUID_7_EBX_AVX512F) != 0_u32).to_be_true

    genoa = cpu.CpuFeatureProfile.for_kind(cpu.CpuProfileKind::EpycGenoa)
    expect(genoa.name).to_eq("EPYC-Genoa")
    expect(genoa.migratable).to_be_true

    spr = cpu.CpuFeatureProfile.for_kind(cpu.CpuProfileKind::SapphireRapids)
    expect(spr.name).to_eq("SapphireRapids")

    hp = cpu.CpuFeatureProfile.for_kind(cpu.CpuProfileKind::HostPassthrough)
    expect(hp.migratable).to_be_false
    expect(hp.apply_leaf7_ebx(0x1234_5678_u32)).to_eq(0x1234_5678_u32)
  end
end

#[cfg(test)]
describe "CPU-02: Virtual NUMA Topology (SRAT, SLIT & mbind Planner)" do
  it "generates checksum-valid SRAT and SLIT ACPI tables and mbind affinity plans" do
    n0 = cpu.NumaNodeSpec.new(
      node_id: 0_u32, host_numa_node: 0_u32,
      mem_base: 0x0_u64, mem_size: 0x8000_0000_u64,
      apic_ids: [0_u32, 1_u32], mbind_policy: cpu.MPOL_BIND
    )
    n1 = cpu.NumaNodeSpec.new(
      node_id: 1_u32, host_numa_node: 1_u32,
      mem_base: 0x1_0000_0000_u64, mem_size: 0x8000_0000_u64,
      apic_ids: [2_u32, 3_u32], mbind_policy: cpu.MPOL_BIND
    )
    nodes = [n0, n1]

    srat = cpu.build_srat_table(nodes)
    expect(sig4(srat)).to_eq("SRAT")
    expect(cpu.verify_acpi_table_checksum?(srat)).to_be_true

    slit = cpu.build_slit_table(2_u64, 21_u8).unwrap
    expect(sig4(slit)).to_eq("SLIT")
    expect(slit.size).to_eq(cpu.slit_table_size(2_u64))
    expect(cpu.verify_acpi_table_checksum?(slit)).to_be_true
    # Matrix at offset 44: [10, 21, 21, 10]
    expect(slit[44]).to_eq(10_u8)
    expect(slit[45]).to_eq(21_u8)
    expect(slit[46]).to_eq(21_u8)
    expect(slit[47]).to_eq(10_u8)

    plan = cpu.plan_numa_mbind(nodes)
    expect(plan.size).to_eq(2_u64)
    expect(plan[0].nodemask).to_eq(1_u64)
    expect(plan[1].nodemask).to_eq(2_u64)
    expect(plan[1].policy).to_eq(cpu.MPOL_BIND)
  end
end

#[cfg(test)]
describe "CPU-03, CPU-05, CPU-06: Hotplug, Nested VMX/SVM/eVMCS, vPMU & Steal Time" do
  it "manages vCPU hot-add/hot-remove transitions and emits ACPI GED AML" do
    mut hp = cpu.CpuHotplugController.create(2_u32, 4_u32, 9_u32).unwrap
    expect(hp.online_count).to_eq(2_u32)
    expect(hp.hot_add!(2_u32).ok?).to_be_true
    expect(hp.online_count).to_eq(3_u32)

    # Cannot unplug BSP vCPU 0
    expect(hp.request_hot_remove!(0_u32).err?).to_be_true

    expect(hp.request_hot_remove!(2_u32).ok?).to_be_true
    expect(hp.complete_eject!(2_u32).ok?).to_be_true
    expect(hp.online_count).to_eq(2_u32)
    expect(hp.ged_events_raised).to_eq(2_u64)

    aml = hp.build_ged_aml
    expect(aml[0]).to_eq(0x5B_u8)
    expect(aml[aml.size - 1_u64]).to_eq(9_u8)
  end

  it "configures Nested Intel VMX + eVMCS and AMD SVM capabilities" do
    vmx = cpu.NestedVirtState.intel_vmx(true)
    expect((vmx.patch_cpuid1_ecx(0_u32) & cpu.CPUID_1_ECX_VMX) != 0_u32).to_be_true
    expect(vmx.hv_nested_cpuid_eax).to_eq(0x0101_0101_u32)

    svm = cpu.NestedVirtState.amd_svm
    expect((svm.patch_ext1_ecx(0_u32) & cpu.CPUID_EXT1_ECX_SVM) != 0_u32).to_be_true
    expect(svm.hv_nested_cpuid_eax).to_eq(0_u32)
  end

  it "filters vPMU events and tracks kvmclock, monotonic steal time, and PV spinlocks" do
    pmu = cpu.VpmuEventFilter.default_safe
    expect(pmu.event_permitted?(0x003C_u64)).to_be_true
    expect(pmu.event_permitted?(0xDEAD_u64)).to_be_false

    mut pv = cpu.PvClockStealState.create(0x1000_0000_u64)
    feats = pv.kvm_cpuid_features_eax
    expect((feats & cpu.KVM_FEATURE_CLOCKSOURCE2) != 0_u32).to_be_true
    expect((feats & cpu.KVM_FEATURE_STEAL_TIME) != 0_u32).to_be_true
    expect((feats & cpu.KVM_FEATURE_PV_UNHALT) != 0_u32).to_be_true

    expect(pv.record_steal_sample!(5000_u64).unwrap).to_eq(5000_u64)
    expect(pv.record_steal_sample!(12000_u64).unwrap).to_eq(7000_u64)
    expect(pv.record_steal_sample!(10000_u64).err?).to_be_true
    pv.pv_spinlock_kick!
    expect(pv.pv_kick_count).to_eq(1_u64)
  end
end

#[cfg(test)]
describe "CTL-01 & CTL-02: HyperionCtl v2 Transactional Reconfig & Cloud-Native OCI/fw_cfg" do
  it "plans, diffs, applies, rejects stale/cold plans, and rolls back declaratively" do
    init = ctl.DeclarativeVmState.new(
      vcpus: 4_u32, ram_mib: 4096_u64, balloon_mib: 0_u32,
      nic_count: 1_u32, disk_count: 1_u32, cpu_quota_us: 400000_u64, io_iops_cap: 10000_u64
    )
    mut eng = ctl.HyperionCtlV2Engine.create(init)

    # Hot-applicable scale-up plan
    desired = ctl.DeclarativeVmState.new(
      vcpus: 8_u32, ram_mib: 8192_u64, balloon_mib: 0_u32,
      nic_count: 2_u32, disk_count: 1_u32, cpu_quota_us: 800000_u64, io_iops_cap: 20000_u64
    )
    plan1 = eng.plan!(desired)
    expect(plan1.all_hot_applicable).to_be_true
    expect(plan1.changes.size).to_eq(5_u64)

    gen2 = eng.apply!(plan1).unwrap
    expect(gen2).to_eq(2_u64)
    expect(eng.current.vcpus).to_eq(8_u32)

    # Re-applying stale plan fails
    expect(eng.apply!(plan1).err?).to_be_true

    # Cold RAM shrink plan is flagged non-hot-applicable and rejected
    shrink = ctl.DeclarativeVmState.new(
      vcpus: 8_u32, ram_mib: 2048_u64, balloon_mib: 0_u32,
      nic_count: 2_u32, disk_count: 1_u32, cpu_quota_us: 800000_u64, io_iops_cap: 20000_u64
    )
    bad_plan = eng.plan!(shrink)
    expect(bad_plan.all_hot_applicable).to_be_false
    expect(eng.apply!(bad_plan).err?).to_be_true

    # Rollback restores previous state and bumps generation
    gen3 = eng.rollback!.unwrap
    expect(gen3).to_eq(3_u64)
    expect(eng.current.vcpus).to_eq(4_u32)
    expect(eng.current.ram_mib).to_eq(4096_u64)
  end

  it "parses OCI/Kata bundle specs and builds cloud-init & Ignition fw_cfg payloads" do
    spec = ctl.parse_oci_kata_bundle("{\"id\":\"kata-pod-1\",\"rootfs\":\"/mnt/rootfs\",\"vcpus\":4,\"memory_mib\":2048}").unwrap
    expect(spec.container_id).to_eq("kata-pod-1")
    expect(spec.vcpus).to_eq(4_u32)
    expect(spec.memory_mib).to_eq(2048_u64)
    expect(ctl.parse_oci_kata_bundle("not-json").err?).to_be_true

    ci = ctl.build_cloud_init_fw_cfg("i-1234", "hyperion-node", "#cloud-config\npackages: [htop]\n")
    expect(ci.size).to_eq(2_u64)
    expect(ci[0].selector_name).to_eq("opt/org.hyperion/cloud-init/meta-data")
    expect(ci[1].selector_name).to_eq("opt/org.hyperion/cloud-init/user-data")

    ign = ctl.build_ignition_fw_cfg("{\"ignition\":{\"version\":\"3.4.0\"}}").unwrap
    expect(ign.selector_name).to_eq("opt/com.coreos/config")
    expect(ctl.build_ignition_fw_cfg("bad").err?).to_be_true
  end
end

#[cfg(test)]
describe "CTL-03, CTL-04, CTL-05: hyperion img, libhyperion C ABI & cgroups v2 QoS" do
  it "supports real on-disk hyperion img lifecycle (create, open, check, resize, rebase, convert, cleanup)" do
    qpath = "/tmp/hyperion_wave_a_test.qcow2"
    rpath = "/tmp/hyperion_wave_a_test.raw"
    _ = fs.remove_file(qpath)
    _ = fs.remove_file(rpath)

    # Opening a missing file MUST return Err (never fabricate JSON)
    expect(ctl.ManagedDiskImage.open("/tmp/hyperion_definitely_missing_99999.qcow2").err?).to_be_true

    # Create a real 1 MiB QCOW2 v3 file on disk
    mut img = ctl.ManagedDiskImage.create(qpath, ctl.DiskImageFormat::ImgQcow2, 1048576_u64).unwrap
    expect(fs.exists?(qpath)).to_be_true

    # Verify real on-disk magic bytes QFI\xfb and version 3
    raw_bytes = fs.read_bytes(qpath).unwrap
    expect(raw_bytes.size >= 262144_u64).to_be_true
    expect(raw_bytes[0]).to_eq(0x51_u8)
    expect(raw_bytes[1]).to_eq(0x46_u8)
    expect(raw_bytes[2]).to_eq(0x49_u8)
    expect(raw_bytes[3]).to_eq(0xFB_u8)
    expect(raw_bytes[7]).to_eq(3_u8)

    # Verify qcow2.BlockImage.open opens the newly created QCOW2 v3 file cleanly
    mut blk = qcow2.BlockImage.open(qpath, true).unwrap
    expect(blk.size_bytes).to_eq(1048576_u64)
    blk.close!

    # Re-open via ManagedDiskImage.open and run real check
    opened = ctl.ManagedDiskImage.open(qpath).unwrap
    expect(opened.virtual_size).to_eq(1048576_u64)
    expect(opened.info_json.find("\"qcow2\"").some?).to_be_true
    chk = img.check
    expect(chk.ok).to_be_true
    expect(chk.corrupt_entries).to_eq(0_u64)

    # Resize on disk (grow ok, shrink err) and verify persistence via fresh open
    expect(img.resize!(2097152_u64).ok?).to_be_true
    expect(img.resize!(524288_u64).err?).to_be_true
    reopened_sz = ctl.ManagedDiskImage.open(qpath).unwrap
    expect(reopened_sz.virtual_size).to_eq(2097152_u64)

    # Snapshot + Rebase on disk and verify backing_file persists
    sid = img.create_snapshot!("pre-upgrade").unwrap
    expect(sid).to_eq(1_u32)
    expect(img.rebase!("/tmp/base.qcow2").ok?).to_be_true
    reopened_rb = ctl.ManagedDiskImage.open(qpath).unwrap
    expect(reopened_rb.backing_file).to_eq("/tmp/base.qcow2")

    # Clear backing file before convert so qcow2.BlockImage.open doesn't look for /tmp/base.qcow2
    expect(img.rebase!("").ok?).to_be_true
    raw_img = img.convert(rpath, ctl.DiskImageFormat::ImgRaw).unwrap
    expect(fs.exists?(rpath)).to_be_true
    expect(fs.stat(rpath).unwrap.size).to_eq(2097152)
    expect(raw_img.cluster_size).to_eq(4096_u64)
    expect(raw_img.create_snapshot!("nope").err?).to_be_true

    _ = fs.remove_file(qpath)
    _ = fs.remove_file(rpath)
  end

  it "manages generational handles in libhyperion C ABI facade" do
    mut rt = ctl.LibHyperionRuntime.create(2_u32)
    cfg = ctl.LibHyperionVmConfigC.new(vcpus: 2_u32, ram_mib: 1024_u64, flags: 0_u32)
    h1 = rt.vm_create!(cfg).unwrap
    h2 = rt.vm_create!(cfg).unwrap
    # Capacity exhausted -> NOMEM
    expect(rt.vm_create!(cfg).err?).to_be_true

    expect(rt.vm_start!(h1)).to_eq(ctl.LIBHYPERION_OK)
    expect(rt.vm_start!(h1)).to_eq(ctl.LIBHYPERION_ERR_STATE)
    info = rt.vm_info(h1).unwrap
    expect(info.vcpus).to_eq(2_u32)
    expect(info.running).to_eq(1_u32)

    expect(rt.vm_destroy!(h1)).to_eq(ctl.LIBHYPERION_OK)
    # Stale handle rejected after generation bump
    expect(rt.vm_info(h1).err?).to_be_true
    expect(rt.vm_destroy!(h2)).to_eq(ctl.LIBHYPERION_OK)
  end

  it "validates cgroups v2 QoS policies and enforces token-bucket rate limiting" do
    pol = ctl.CgroupV2Policy.new(
      cgroup_path: "/sys/fs/cgroup/hyperion/vm-1".to_string,
      cpu_quota_us: 200000_u64, cpu_period_us: 100000_u64, cpu_weight: 200_u32,
      mem_high_bytes: 2147483648_u64, mem_max_bytes: 4294967296_u64,
      io_rbps: 500000000_u64, io_wbps: 250000000_u64,
      io_riops: 20000_u64, io_wiops: 10000_u64, net_tx_bps: 125000000_u64
    )
    expect(pol.validate.ok?).to_be_true
    expect(pol.render_cpu_max).to_eq("200000 100000")
    expect(pol.render_io_max("8:0")).to_eq("8:0 rbps=500000000 wbps=250000000 riops=20000 wiops=10000")

    mut tb = ctl.TokenBucketLimiter.create(1000_u64, 500_u64)
    expect(tb.try_consume!(300_u64)).to_be_true
    expect(tb.try_consume!(300_u64)).to_be_false
    expect(tb.throttled_ops).to_eq(1_u64)
    tb.refill!(200_u64) # +200 tokens -> 400
    expect(tb.try_consume!(300_u64)).to_be_true
  end
end
