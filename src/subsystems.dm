# Hyperion — Unified Stage-1 & Stage-2 Subsystem Registry & Capability Probe
#
# Imports and unifies all 25 Stage-1 (56 features) and Stage-2 (3 features)
# pure-Demantoid VMM modules so `dm check src/main.dm` validates the complete
# integrated VMM without symbol collisions, exposes `hyperion img` backed by
# `ctl_v2`, and renders the full subsystem inventory for `hyperion probe`.

module HyperionSubsystems

import hyperbus as hyperbus
import secret_broker as secret_broker
import snapshot as snapshot
import migration as migration
import mem_elastic as mem_elastic
import jailer as jailer
import confidential as confidential
import observability as observability
import io_uring as io_uring
import vhost_user as vhost_user
import nvme as nvme
import virtio_storage as virtio_storage
import net_firewall as net_firewall
import net_advanced as net_advanced
import slirp as slirp
import vfio as vfio
import iommu as iommu
import xhci as xhci
import gpu3d as gpu3d
import cpu_advanced as cpu_advanced
import ctl_v2 as ctl_v2
import arch_arm64 as arch_arm64
import arch_riscv as arch_riscv
import legacy_hw as legacy_hw
import disk_formats as disk_formats

# ============================================================================
# Formally Verified Inventory & Image Size Kernels (`dm verify`)
# ============================================================================

pub verified total def subsystem_total_valid?(stage1: UInt64, stage2: UInt64) -> res: Bool
  requires stage1 <= 100 && stage2 <= 100
  ensures  res == (stage1 + stage2 == 25 && stage1 == 21 && stage2 == 4)

  stage1 == 21_u64 && stage2 == 4_u64
end

pub verified total def img_mib_to_bytes(size_mib: UInt64) -> res: UInt64
  requires size_mib >= 1 && size_mib <= 16777216
  ensures  res == size_mib * 1048576

  size_mib * 1048576_u64
end

# ============================================================================
# Unified Subsystem Inventory
# ============================================================================

pub enum SubsystemStage = Stage1 | Stage2

pub struct SubsystemEntry
  module_name: String
  stage: SubsystemStage
  features: String
  summary: String
end

pub struct SubsystemRegistry
  entries: Array[SubsystemEntry]
end

impl SubsystemRegistry
  pub def full_inventory -> SubsystemRegistry
    items = Array[SubsystemEntry].new
    # Stage 1 (21 modules covering 56 features)
    items.push!(SubsystemEntry.new(module_name: "hyperbus".to_string, stage: SubsystemStage::Stage1, features: "BUS-01,BUS-03,BUS-04,BUS-05".to_string, summary: "3-Plane PCIe Fabric, Capability Mounts, Computer-Use DX, Collaborative Introspection".to_string))
    items.push!(SubsystemEntry.new(module_name: "secret_broker".to_string, stage: SubsystemStage::Stage1, features: "BUS-02".to_string, summary: "Host-Anchored Zero-Disk Secret & Identity Broker (Ed25519 blind-sign, OIDC/mTLS)".to_string))
    items.push!(SubsystemEntry.new(module_name: "snapshot".to_string, stage: SubsystemStage::Stage1, features: "LIFE-01,LIFE-03,LIFE-04,LIFE-06".to_string, summary: "vm.fork() CoW Branching, GPU Suspend/Resume, Full Snapshots, ACPI S3/S4 & Watchdog".to_string))
    items.push!(SubsystemEntry.new(module_name: "migration".to_string, stage: SubsystemStage::Stage1, features: "LIFE-02,LIFE-05".to_string, summary: "Hitless VMM Live-Upgrade (<5ms) & Host-to-Host Pre/Post-Copy Live Migration".to_string))
    items.push!(SubsystemEntry.new(module_name: "mem_elastic".to_string, stage: SubsystemStage::Stage1, features: "MEM-01..MEM-05".to_string, summary: "virtio-mem, virtio-pmem, KSM Guard, Dirty-Log Ring, 1 GiB Hugepages".to_string))
    items.push!(SubsystemEntry.new(module_name: "jailer".to_string, stage: SubsystemStage::Stage1, features: "SEC-01,SEC-04".to_string, summary: "Device-Driven seccomp-bpf, Landlock, Namespaces/Chroot Planner & vhost-user Worker Isolation".to_string))
    items.push!(SubsystemEntry.new(module_name: "confidential".to_string, stage: SubsystemStage::Stage1, features: "SEC-02,SEC-03,SEC-05,SEC-06".to_string, summary: "Combined TEE+specs.lock Attestation, SEV-SNP/TDX guest_memfd, Dual Profiles, AES-XTS & RAM Zeroize".to_string))
    items.push!(SubsystemEntry.new(module_name: "observability".to_string, stage: SubsystemStage::Stage1, features: "OBS-01..OBS-05".to_string, summary: "Forensic I/O Recorder, GDB RSP & ELF64 Crash Dump, Prometheus Profiler, Boot Ring & Boundary VMI".to_string))
    items.push!(SubsystemEntry.new(module_name: "io_uring".to_string, stage: SubsystemStage::Stage1, features: "STO-01".to_string, summary: "Linux io_uring Async I/O SQ/CQ Ring Scheduler".to_string))
    items.push!(SubsystemEntry.new(module_name: "vhost_user".to_string, stage: SubsystemStage::Stage1, features: "STO-02".to_string, summary: "Standard vhost-user v1 Protocol Client/Server & SCM_RIGHTS FD Table".to_string))
    items.push!(SubsystemEntry.new(module_name: "nvme".to_string, stage: SubsystemStage::Stage1, features: "STO-04".to_string, summary: "Emulated PCIe NVMe 1.4/2.0 Controller (Admin + NVM I/O Queues & Namespaces)".to_string))
    items.push!(SubsystemEntry.new(module_name: "virtio_storage".to_string, stage: SubsystemStage::Stage1, features: "STO-01,STO-03,STO-05,STO-06".to_string, summary: "Packed Virtqueue Blk MQ, virtio-fs DAX, virtio-scsi Hotplug/QoS & Dirty-Bitmap CBT".to_string))
    items.push!(SubsystemEntry.new(module_name: "net_firewall".to_string, stage: SubsystemStage::Stage1, features: "NET-01".to_string, summary: "Programmable L7 Firewall Sidecar (CIDR, TLS SNI, HTTP/1.1 Mock, Audit)".to_string))
    items.push!(SubsystemEntry.new(module_name: "net_advanced".to_string, stage: SubsystemStage::Stage1, features: "NET-02..NET-06".to_string, summary: "vhost-user-net MQ/RSS, Rootless passt/gvproxy, AF_XDP, VLAN/QoS/SPAN & SR-IOV Failover".to_string))
    items.push!(SubsystemEntry.new(module_name: "slirp".to_string, stage: SubsystemStage::Stage1, features: "TRAP-02".to_string, summary: "Optional Embedded User-Mode SLiRP Stack (ARP/ICMP/DHCP/DNS/NAT)".to_string))
    items.push!(SubsystemEntry.new(module_name: "vfio".to_string, stage: SubsystemStage::Stage1, features: "HW-01,HW-03".to_string, summary: "VFIO / iommufd PCIe Passthrough, MSI-X, FLR & Native PCIe Hotplug Root Ports".to_string))
    items.push!(SubsystemEntry.new(module_name: "iommu".to_string, stage: SubsystemStage::Stage1, features: "HW-02".to_string, summary: "Formally Verified vIOMMU (virtio-iommu + Intel VT-d DMAR ACPI)".to_string))
    items.push!(SubsystemEntry.new(module_name: "xhci".to_string, stage: SubsystemStage::Stage1, features: "HW-04".to_string, summary: "USB 3.x xHCI Controller, TRB Rings, USB Passthrough & USB/IP Wire Framing".to_string))
    items.push!(SubsystemEntry.new(module_name: "gpu3d".to_string, stage: SubsystemStage::Stage1, features: "HW-05,HW-06".to_string, summary: "virtio-gpu 3D Native Context, Helios Bridge, Multi-Monitor HDR/VRR & virtio-video".to_string))
    items.push!(SubsystemEntry.new(module_name: "cpu_advanced".to_string, stage: SubsystemStage::Stage1, features: "CPU-01..03,CPU-05..06".to_string, summary: "Migratable CPUID Profiles, Virtual NUMA SRAT/SLIT, CPU Hotplug, Nested VMX/SVM & vPMU".to_string))
    items.push!(SubsystemEntry.new(module_name: "ctl_v2".to_string, stage: SubsystemStage::Stage1, features: "CTL-01..CTL-05".to_string, summary: "HyperionCtl v2 Transactional Reconfig, OCI/Kata, hyperion img, libhyperion C ABI & cgroups v2".to_string))

    # Stage 2 (4 modules covering 3 features)
    items.push!(SubsystemEntry.new(module_name: "arch_arm64".to_string, stage: SubsystemStage::Stage2, features: "CPU-04".to_string, summary: "ARM64 (aarch64) KVM virt Machine, GICv3, PL011, FDT/DTB & ACPI GTDT/MADT".to_string))
    items.push!(SubsystemEntry.new(module_name: "arch_riscv".to_string, stage: SubsystemStage::Stage2, features: "CPU-04".to_string, summary: "RISC-V 64 (riscv64) KVM virt Machine, PLIC/AIA IMSIC, 16550 & OpenSBI/FDT".to_string))
    items.push!(SubsystemEntry.new(module_name: "legacy_hw".to_string, stage: SubsystemStage::Stage2, features: "TRAP-01".to_string, summary: "Opt-In Legacy 90s Hardware (i440FX/PIIX3/SeaBIOS, VENOM-Safe FDC, IDE, e1000, AC97, UHCI)".to_string))
    items.push!(SubsystemEntry.new(module_name: "disk_formats".to_string, stage: SubsystemStage::Stage2, features: "TRAP-04".to_string, summary: "Strict Fail-Closed VMDK, VHDX & VDI Parsers (No Auto-Probing) + RAW/QCOW2 Conversion".to_string))

    SubsystemRegistry.new(entries: items)
  end

  pub def stage1_count -> UInt64
    cnt = 0_u64
    i = 0_u64
    while i < @entries.size
      match @entries[i].stage
        when SubsystemStage::Stage1 then cnt += 1_u64
        when SubsystemStage::Stage2 then nil
      end
      i += 1_u64
    end
    cnt
  end

  pub def stage2_count -> UInt64
    cnt = 0_u64
    i = 0_u64
    while i < @entries.size
      match @entries[i].stage
        when SubsystemStage::Stage1 then nil
        when SubsystemStage::Stage2 then cnt += 1_u64
      end
      i += 1_u64
    end
    cnt
  end

  pub def total_count -> UInt64
    @entries.size
  end

  pub def find_by_module(mod_name: StrView) -> Option[SubsystemEntry]
    i = 0_u64
    while i < @entries.size
      if @entries[i].module_name == mod_name
        return Some(@entries[i])
      end
      i += 1_u64
    end
    None
  end

  pub def render_probe_report -> String
    mut out = String.new
    out.push_str!("=== Hyperion Integrated Subsystems (Stage 1: #{stage1_count} modules / 56 features; Stage 2: #{stage2_count} modules / 3 features) ===\n")
    i = 0_u64
    while i < @entries.size
      e = @entries[i]
      st = match e.stage
        when SubsystemStage::Stage1 then "S1"
        when SubsystemStage::Stage2 then "S2"
      end
      out.push_str!("  [#{st}] #{e.module_name} (#{e.features}): #{e.summary}\n")
      i += 1_u64
    end
    out
  end
end

# Cross-module linkage verification exercising verified kernels across subsystem domains
pub def verify_subsystems_linkage -> Result[UInt64, String]
  reg = SubsystemRegistry.full_inventory
  s1 = reg.stage1_count
  s2 = reg.stage2_count
  if !subsystem_total_valid?(s1, s2)
    return Err("subsystem inventory count mismatch: s1=#{s1} s2=#{s2}")
  end

  # Spot-check verified kernels across domains to ensure live cross-module linkage
  if !jailer.bpf_prog_len_valid?(16_u64)
    return Err("jailer linkage check failed")
  end
  if !confidential.profile_invariants_valid?(true, false, false, false, true)
    return Err("confidential linkage check failed")
  end
  if observability.ring_next_index(7_u64, 8_u64) != 0_u64
    return Err("observability linkage check failed")
  end
  if !mem_elastic.aligned_1g?(1_073_741_824_u64)
    return Err("mem_elastic linkage check failed")
  end
  if !arch_arm64.arm64_aligned_4k?(4096_u64)
    return Err("arch_arm64 linkage check failed")
  end
  if !arch_riscv.riscv_aligned_4k?(4096_u64)
    return Err("arch_riscv linkage check failed")
  end
  if !legacy_hw.fdc_fifo_can_push?(0_u64)
    return Err("legacy_hw linkage check failed")
  end
  if !disk_formats.disk_explicit_format_allowed?(1_u32, 1_u32)
    return Err("disk_formats linkage check failed")
  end

  Ok(reg.total_count)
end

# ============================================================================
# `hyperion img` CLI Subcommand Dispatcher (backed by `ctl_v2`)
# ============================================================================

def parse_img_format(fmt_str: StrView) -> Result[ctl_v2.DiskImageFormat, String]
  if fmt_str == "raw" || fmt_str == "RAW"
    Ok(ctl_v2.DiskImageFormat::ImgRaw)
  elsif fmt_str == "qcow2" || fmt_str == "QCOW2"
    Ok(ctl_v2.DiskImageFormat::ImgQcow2)
  elsif fmt_str == "hdi" || fmt_str == "HDI"
    Ok(ctl_v2.DiskImageFormat::ImgHdi)
  else
    Err("unsupported image format '#{fmt_str}' (expected 'raw', 'qcow2', or 'hdi')")
  end
end

pub def dispatch_img_command(
  op: StrView,
  path: StrView,
  fmt_str: StrView = "qcow2",
  size_mib: UInt64 = 1024_u64,
  extra: StrView = ""
) -> Result[String, String]
  if path.byte_len == 0
    return Err("hyperion img: image path is required")
  end

  if op == "create"
    if size_mib < 1_u64 || size_mib > 16_777_216_u64
      return Err("hyperion img: size_mib must be in 1..16777216")
    end
    fmt = try parse_img_format(fmt_str)
    vsize = img_mib_to_bytes(size_mib)
    img = try ctl_v2.ManagedDiskImage.create(path, fmt, vsize, extra)
    Ok(img.info_json)
  elsif op == "info"
    img = try ctl_v2.ManagedDiskImage.open(path)
    Ok(img.info_json)
  elsif op == "check"
    img = try ctl_v2.ManagedDiskImage.open(path)
    rep = img.check
    Ok("{\"path\":\"#{path}\",\"ok\":#{rep.ok},\"corrupt_entries\":#{rep.corrupt_entries},\"leaked_clusters\":#{rep.leaked_clusters}}")
  elsif op == "resize"
    if size_mib < 1_u64 || size_mib > 16_777_216_u64
      return Err("hyperion img: size_mib must be in 1..16777216")
    end
    img = try ctl_v2.ManagedDiskImage.open(path)
    new_bytes = img_mib_to_bytes(size_mib)
    try img.resize!(new_bytes)
    Ok(img.info_json)
  elsif op == "snapshot"
    snap_name = if extra.byte_len > 0 then extra else "snap-1" end
    img = try ctl_v2.ManagedDiskImage.open(path)
    sid = try img.create_snapshot!(snap_name)
    Ok("{\"path\":\"#{path}\",\"snapshot_id\":#{sid},\"name\":\"#{snap_name}\"}")
  elsif op == "rebase"
    img = try ctl_v2.ManagedDiskImage.open(path)
    try img.rebase!(extra)
    Ok(img.info_json)
  elsif op == "compact"
    img = try ctl_v2.ManagedDiskImage.open(path)
    reclaimed = img.compact!
    Ok("{\"path\":\"#{path}\",\"reclaimed_bytes\":#{reclaimed}}")
  elsif op == "convert"
    dst = if extra.byte_len > 0 then extra else "#{path}.converted" end
    dst_fmt = try parse_img_format(fmt_str)
    img = try ctl_v2.ManagedDiskImage.open(path)
    out_img = try img.convert(dst, dst_fmt)
    Ok(out_img.info_json)
  else
    Err("unknown hyperion img operation '#{op}' (supported: create, info, check, resize, snapshot, rebase, compact, convert)")
  end
end
