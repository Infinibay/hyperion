# Hyperion — Live /dev/kvm End-to-End Integration Test Suite
#
# Executes real guest x86-64 workloads directly on the Linux KVM hypervisor:
#   1. KVM API v12 + Hyper-V capability probe + CPUID builder with Win11 Hyper-V leaves
#   2. Real 16-bit Real Mode guest -> COM1 ("HYPERION-RM-OK\n") + UTC CMOS RTC + ACPI S5 poweroff
#   3. Real 64-bit Long Mode guest (4-level identity paging) -> HyperionBootInfoPort ("HYPR") +
#      PCIe ECAM Root Complex + TPM 2.0 CRB Interface ID (0x4111) + COM1 ("HYPERION-LM64-OK\n")
#   4. Live KVM VirtualMachine + attached VirtioBlk DMA write/read + HyperionCtl live JSON dispatch

module HyperionKvmTest

import std.test as test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.memory as memory
import src.kvm as kvm
import src.x86_cpu as x86_cpu
import src.pci as pci
import src.devices as devices
import src.tpm as tpm
import src.virtio as virtio
import src.vmm as vmm
import src.control as control

def ok_unit!(res: Result[Unit, String])
  match res
    when Ok(_) then nil
    when Err(e)
      eputs("FAIL ok_unit!: #{e}")
      assert(false)
  end
end

def bytes_to_str(arr: Array[UInt8]) -> String
  mut sb = String.new
  i = 0_u64
  while i < arr.size
    sb.push_byte!(arr[i])
    i += 1_u64
  end
  sb
end

# ============================================================================
# 1. Live /dev/kvm API v12 + Hyper-V Capability Probe & CPUID Leaves
# ============================================================================

def test_kvm_probe_and_cpuid
  sys = test.ok!(kvm.KvmSystem.open)
  test.eq!(sys.version, KVM_API_VERSION)
  test.true!(sys.vcpu_mmap_size_bytes >= 4096_u64, "vcpu mmap size >= 4K")

  caps = sys.probe_caps
  test.true!(caps.irqchip, "KVM_CAP_IRQCHIP supported")
  test.true!(caps.user_memory, "KVM_CAP_USER_MEMORY supported")
  test.true!(caps.ext_cpuid, "KVM_CAP_EXT_CPUID supported")
  test.true!(caps.max_vcpus >= 1_i32, "KVM_CAP_MAX_VCPUS >= 1")
  test.true!(caps.nr_memslots >= 32_i32, "KVM_CAP_NR_MEMSLOTS >= 32")
  test.true!(caps.hyperv, "KVM_CAP_HYPERV supported on host kernel")

  # Verify Windows 11 Hyper-V CPUID leaves are populated
  topo = x86_cpu.CpuTopology.smp(0_u32, 4_u32, 1_u32)
  hv = x86_cpu.HypervConfig.win11_defaults
  entries = x86_cpu.build_cpuid(sys, topo, hv, caps)
  test.true!(entries.size > 0_u64, "CPUID table populated")

  found_hv_sig = false
  found_hv_feat = false
  i = 0_u64
  while i < entries.size
    if entries[i].function == 0x4000_0000_u32
      found_hv_sig = true
    elsif entries[i].function == 0x4000_0003_u32
      found_hv_feat = true
    end
    i += 1_u64
  end
  test.true!(found_hv_sig, "Hyper-V signature leaf 0x40000000 present")
  test.true!(found_hv_feat, "Hyper-V features leaf 0x40000003 present")
  puts("  [ok] KVM probe (API v#{sys.version}, max_vcpus=#{caps.max_vcpus}, hyperv=#{caps.hyperv}, cpuid_leaves=#{entries.size})")
end

# ============================================================================
# 2. Live 16-bit Real Mode Guest: COM1 + UTC RTC + ACPI S5 Poweroff
# ============================================================================

def test_live_real_mode_guest
  rm = test.ok!(vmm.run_selftest_real_mode)
  test.eq!(rm.serial_output, "HYPERION-RM-OK\n")
  test.true!(rm.poweroff_clean, "16-bit guest triggered clean ACPI S5 poweroff")
  test.true!(rm.exits_total >= 15_u64, "recorded PIO exits on /dev/kvm")
  hr = devices.from_bcd(rm.rtc_hour_bcd)
  yr = devices.from_bcd(rm.rtc_year_bcd)
  test.true!(hr <= 23_u8, "guest-read UTC RTC hour valid")
  test.true!(yr >= 24_u8 && yr <= 99_u8, "guest-read UTC RTC year valid")
  puts("  [ok] Live KVM 16-bit Real Mode (COM1='HYPERION-RM-OK', UTC hr=#{hr}, yr=20#{yr}, S5=true, exits=#{rm.exits_total})")
end

# ============================================================================
# 3. Live 64-bit Long Mode Guest: 4-level Paging + BootInfo + ECAM + TPM2 + COM1
# ============================================================================

def test_live_long_mode_64_guest
  lm = test.ok!(vmm.run_selftest_long_mode_64)
  expected_rc = (HYPERION_DEV_HOST_BRIDGE.to_u32 << 16_u32) | HYPERION_VENDOR_ID.to_u32
  test.eq!(lm.serial_output, "HYPERION-LM64-OK\n")
  test.eq!(lm.boot_info_magic, HYPERION_BOOT_INFO_MAGIC)
  test.eq!(lm.ecam_root_vid_did, expected_rc)
  test.eq!(lm.tpm_crb_intf_id, TPM_CRB_INTF_ID_VAL)
  test.true!(lm.halted_clean, "64-bit guest exited cleanly")
  test.true!(lm.exits_total >= 16_u64, "recorded PIO + MMIO exits on /dev/kvm")
  puts("  [ok] Live KVM 64-bit Long Mode (COM1='HYPERION-LM64-OK', HYPR=0x48595052, ECAM=0x00014859, TPM2=0x5911, exits=#{lm.exits_total})")
end

# ============================================================================
# 4. Live VirtualMachine + VirtIO-blk DMA + HyperionCtl Live Control Plane
# ============================================================================

def test_live_vm_virtio_blk_and_hyperionctl
  tmp_disk = "/tmp/hyperion_kvm_blk_e2e.raw"
  fd = kvm_abi.open_create_rw(tmp_disk, 0x180_u32)
  test.true!(fd >= 0_i32, "create temp disk for live VM")
  test.eq!(kvm_abi.ftruncate_fd(fd, 131072), 0_i32)
  _ = kvm_abi.close_fd(fd)

  tmp_shm = "/tmp/hyperion_kvm_e2e_ivshmem.shm"
  sfd = kvm_abi.open_create_rw(tmp_shm, 0x180_u32)
  test.true!(sfd >= 0_i32, "create temp SHM for live VM")
  test.eq!(kvm_abi.ftruncate_fd(sfd, 1048576), 0_i32)
  _ = kvm_abi.close_fd(sfd)

  cfg = vmm.VmConfig.new_default("kvm-e2e-vm", 2_u32, 64_u64)
  cfg.add_disk!(tmp_disk, "e2e-disk0", "writeback")
  cfg.add_shm_device!(tmp_shm, 1_u64, "shm0")
  cfg.with_vsock!(55_u32)
  vm = test.ok!(vmm.VirtualMachine.create(take cfg))

  test.eq!(vm.blk_devices.size, 1_u64)
  test.eq!(vm.vcpus.size, 2_u64)

  # Drive VirtIO-blk 1.2 DMA directly inside the live VM's KVM-registered GuestMemory
  desc_gpa = 0x0008_0000_u64
  avail_gpa = 0x0008_1000_u64
  used_gpa = 0x0008_2000_u64
  hdr_gpa = 0x0008_3000_u64
  wbuf_gpa = 0x0008_4000_u64
  rbuf_gpa = 0x0008_5000_u64
  st_gpa = 0x0008_6000_u64

  vm.blk_devices[0].transport.configure_queue!(0_u64, 16_u16, desc_gpa, avail_gpa, used_gpa)
  vm.blk_devices[0].transport.device_status = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK

  marker = "KVM-LIVE-VIRTIO-BLK-OK"
  mb = marker.as_bytes
  i = 0_u64
  while i < mb.size
    ok_unit!(vm.mem.write_u8!(wbuf_gpa + i, mb[i]))
    i += 1_u64
  end

  # Write request (sector 4)
  ok_unit!(vm.mem.write_u32!(hdr_gpa + 0_u64, VIRTIO_BLK_T_OUT))
  ok_unit!(vm.mem.write_u64!(hdr_gpa + 8_u64, 4_u64))
  ok_unit!(vm.mem.write_u8!(st_gpa, 0xFF_u8))
  ok_unit!(vm.mem.write_u64!(desc_gpa + 0_u64, hdr_gpa))
  ok_unit!(vm.mem.write_u32!(desc_gpa + 8_u64, 16_u32))
  ok_unit!(vm.mem.write_u16!(desc_gpa + 12_u64, VIRTQ_DESC_F_NEXT))
  ok_unit!(vm.mem.write_u16!(desc_gpa + 14_u64, 1_u16))
  ok_unit!(vm.mem.write_u64!(desc_gpa + 16_u64, wbuf_gpa))
  ok_unit!(vm.mem.write_u32!(desc_gpa + 24_u64, 512_u32))
  ok_unit!(vm.mem.write_u16!(desc_gpa + 28_u64, VIRTQ_DESC_F_NEXT))
  ok_unit!(vm.mem.write_u16!(desc_gpa + 30_u64, 2_u16))
  ok_unit!(vm.mem.write_u64!(desc_gpa + 32_u64, st_gpa))
  ok_unit!(vm.mem.write_u32!(desc_gpa + 40_u64, 1_u32))
  ok_unit!(vm.mem.write_u16!(desc_gpa + 44_u64, VIRTQ_DESC_F_WRITE))
  ok_unit!(vm.mem.write_u16!(desc_gpa + 46_u64, 0_u16))
  ok_unit!(vm.mem.write_u16!(avail_gpa + 4_u64, 0_u16))
  ok_unit!(vm.mem.write_u16!(avail_gpa + 2_u64, 1_u16))

  span = vm.low_ram_span
  test.eq!(vm.blk_devices[0].process_queue!(span), 1_u32)
  test.eq!(test.ok!(vm.mem.read_u8(st_gpa)), VIRTIO_BLK_S_OK)

  # Read request (sector 4 -> rbuf_gpa)
  ok_unit!(vm.mem.write_u32!(hdr_gpa + 0_u64, VIRTIO_BLK_T_IN))
  ok_unit!(vm.mem.write_u64!(hdr_gpa + 8_u64, 4_u64))
  ok_unit!(vm.mem.write_u8!(st_gpa, 0xFF_u8))
  ok_unit!(vm.mem.write_u64!(desc_gpa + 16_u64, rbuf_gpa))
  ok_unit!(vm.mem.write_u16!(desc_gpa + 28_u64, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE))
  ok_unit!(vm.mem.write_u16!(avail_gpa + 6_u64, 0_u16))
  ok_unit!(vm.mem.write_u16!(avail_gpa + 2_u64, 2_u16))

  test.eq!(vm.blk_devices[0].process_queue!(span), 1_u32)
  test.eq!(test.ok!(vm.mem.read_u8(st_gpa)), VIRTIO_BLK_S_OK)
  got_bytes = test.ok!(vm.mem.read_bytes(rbuf_gpa, mb.size))
  test.eq!(bytes_to_str(got_bytes), marker)
  test.eq!(test.ok!(vm.mem.read_u16(used_gpa + 2_u64)).to_u64, 2_u64)

  # Exercise HyperionCtl native control plane against the live KVM VirtualMachine
  r_st = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"1\",\"op\":\"vm.status\"}")
  r_vc = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"2\",\"op\":\"vm.vcpus\"}")
  r_he = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"3\",\"op\":\"vm.shm_info\"}")
  r_fb = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"4\",\"op\":\"vm.framebuffer_info\"}")
  r_ba = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"5\",\"op\":\"vm.balloon\",\"target_mib\":64}")
  r_in = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"6\",\"op\":\"vm.inject_input\",\"kind\":\"abs_pointer\",\"x\":8000,\"y\":9000}")
  r_pw = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"7\",\"op\":\"vm.powerdown\"}")
  r_sp = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"8\",\"op\":\"vm.stop\"}")

  test.true!("\"ok\":true" in r_st && "kvm-e2e-vm" in r_st, "HyperionCtl vm.status")
  test.true!("\"count\":2" in r_vc, "HyperionCtl vm.vcpus")
  test.true!("\"vsock_cid\":55" in r_he && "\"shm_devices\":[" in r_he, "HyperionCtl vm.shm_info")
  test.true!("RGBX8888" in r_fb, "HyperionCtl vm.framebuffer_info")
  test.true!("\"target_mib\":64" in r_ba, "HyperionCtl vm.balloon")
  test.true!("\"ok\":true" in r_in, "HyperionCtl vm.inject_input")
  test.true!("\"sci_signaled\":true" in r_pw, "HyperionCtl vm.powerdown")
  test.true!("\"state\":\"stopped\"" in r_sp, "HyperionCtl vm.stop")

  vm.blk_devices[0].close!
  _ = fs.remove_file(tmp_disk)
  _ = fs.remove_file(tmp_shm)
  puts("  [ok] Live KVM VirtualMachine + VirtIO-blk DMA + 8/8 HyperionCtl commands")
end

# ============================================================================
# 5. Phase 2: Modular HyperionDeviceBus + Pluggable PciAccelDevice + PCIe BAR Probe on Live VM
# ============================================================================

def test_live_vm_modular_bus_and_accel
  cfg = vmm.VmConfig.new_default("kvm-accel-vm", 1_u32, 32_u64)
  vm = test.ok!(vmm.VirtualMachine.create(take cfg))

  prof = pci.PciAccelDevice.accel_device("live-accel", 256_u64, "/dev/shm/hyperion/live-accel.shm", 88_u32, 8_u16, 11_u8)
  reg = test.ok!(vm.register_accel_device!(prof))

  # Read PciAccel MMIO magic & trigger doorbell via VirtualMachine.handle_mmio_*
  magic = vm.handle_mmio_read!(reg.bar0_gpa, 4_u32)
  test.eq!(magic, pci.PCI_ACCEL_MAGIC.to_u64)
  vm.handle_mmio_write!(reg.bar0_gpa + 0x18_u64, 4_u32, 1_u64)

  # Probe 64-bit BAR2 size through VirtualMachine's live ECAM MMIO path
  bar2_ecam = 0xE000_0000_u64 + pci.ecam_offset(reg.bus.to_u64, reg.dev_slot.to_u64, reg.fn_num.to_u64, 0x18_u64)
  orig_lo = vm.handle_mmio_read!(bar2_ecam, 4_u32)
  vm.handle_mmio_write!(bar2_ecam, 4_u32, 0xFFFF_FFFF_u64)
  probed_lo = vm.handle_mmio_read!(bar2_ecam, 4_u32)
  test.eq!(probed_lo, pci.bar_probe_value32(reg.bar2_size, 0x0C_u64))
  vm.handle_mmio_write!(bar2_ecam, 4_u32, orig_lo)
  test.eq!(vm.handle_mmio_read!(bar2_ecam, 4_u32), orig_lo)
  puts("  [ok] Live VM modular HyperionDeviceBus + PciAccelDevice + 64-bit PCIe BAR probe")
end

# ============================================================================
# 6. Phase 2: Concurrent 2-vCPU SMP Execution on Live /dev/kvm
# ============================================================================

def test_live_smp_2vcpu
  smp = test.ok!(vmm.run_selftest_smp_2vcpu)
  test.true!(smp.ok, "2-vCPU concurrent SMP self-test succeeded")
  test.eq!(smp.vcpu0_rc, 0_i32)
  test.eq!(smp.vcpu1_rc, 0_i32)
  test.eq!(smp.vcpu0_marker, 0x48590010_u32)
  test.eq!(smp.vcpu1_marker, 0x48590011_u32)
  test.eq!(smp.atomic_counter, 2_u32)
  puts("  [ok] Live KVM 2-vCPU concurrent SMP (BSP=0x48590010, AP=0x48590011, lock_add=2)")
end

# ============================================================================
# 7. Phase 2: Live HyperionCtl AF_UNIX Domain Socket Server/Client Round-Trip
# ============================================================================

def test_live_hyperionctl_unix_socket
  summary = test.ok!(control.run_selftest_hyperionctl_socket)
  test.true!("3/3 NDJSON" in summary, "HyperionCtl AF_UNIX socket round-trip passed")
  puts("  [ok] Live HyperionCtl AF_UNIX socket (#{summary})")
end

# ============================================================================
# 8. Phase 2: Live OVMF UEFI Firmware Boot Probe on /dev/kvm
# ============================================================================

def test_live_ovmf_uefi_probe
  res = test.ok!(vmm.run_selftest_uefi_probe(2000_u64))
  test.true!(res.clean, "OVMF UEFI firmware probe ran cleanly with zero FailEntry/faults")
  if !res.skipped
    test.true!(res.exits_executed >= 1000_u64, "OVMF executed >= 1000 real KVM exits")
    test.true!(res.final_cr0 != 0_u64, "OVMF transitioned CPU CR0 from real mode")
    puts("  [ok] Live OVMF UEFI boot probe (exits=#{res.exits_executed}, io=#{res.io_exits}, mmio=#{res.mmio_exits}, cr0=#{res.final_cr0})")
  else
    puts("  [ok] Live OVMF UEFI boot probe (skipped: OVMF firmware not installed)")
  end
end

# ============================================================================
# 9. Phase 2: Live Q35 VM (4 GiB RAM + AHCI + FwCfg + HPET + Bochs-VBE/HFB0 + IVSHMEM BAR2 + BAR Relocation)
# ============================================================================

def test_live_q35_full_platform_and_ivshmem
  # Create a pre-populated SHM file and verify Hyperion maps it WITHOUT truncating/zeroing!
  shm_path = "/tmp/hyperion_kvm_shm_preserve.shm"
  sfd = kvm_abi.open_create_rw(shm_path, 0x180_u32)
  test.true!(sfd >= 0_i32, "create temp external SHM file")
  test.eq!(kvm_abi.ftruncate_fd(sfd, 4194304), 0_i32) # 4 MiB
  magic_bytes = "SHM0-PRESERVE-OK".as_bytes
  _ = kvm_abi.fd_write_all(sfd, magic_bytes)
  _ = kvm_abi.close_fd(sfd)

  fb_path = "/tmp/hyperion_kvm_q35.fb"
  # Test generic Schema v1 JSON spec with 4096 MiB RAM (verifies >=3 GiB RAM + MMIO32 >= 0xC000_0000!)
  spec_json = "{\"schemaVersion\":1,\"vmId\":\"kvm-q35-spec\",\"name\":\"kvm-q35-e2e\",\"cpuCores\":2,\"ramMB\":4096,\"display\":{\"width\":1280,\"height\":720,\"fbShmPath\":\"#{fb_path}\"},\"shmDevices\":[{\"id\":\"shm0\",\"path\":\"#{shm_path}\",\"sizeMB\":4}],\"vsock\":{\"enabled\":true,\"cid\":44}}"
  parsed_spec = test.ok!(control.VmSpec.from_json(spec_json))
  cfg = parsed_spec.to_vm_config
  cfg.serial_stdout = false
  vm = test.ok!(vmm.VirtualMachine.create(take cfg))

  # Verify Q35 MCH (8086:29C0), AHCI (8086:2922 @ 00:1F.2), HPET, HFB0, Bochs-VBE, Vsock, IVSHMEM BAR2 memslot
  rc_vid = vm.handle_mmio_read!(0xE000_0000_u64, 4_u32)
  test.eq!(rc_vid, (pci.Q35_MCH_DEVICE_ID.to_u64 << 16_u64) | pci.INTEL_VENDOR_ID.to_u64)
  ahci_ecam = 0xE000_0000_u64 + pci.ecam_offset(0_u64, 0x1F_u64, 2_u64, 0_u64)
  test.eq!(vm.handle_mmio_read!(ahci_ecam, 4_u32), (pci.ICH9_AHCI_DEVICE_ID.to_u64 << 16_u64) | pci.INTEL_VENDOR_ID.to_u64)
  test.true!(vm.ahci_devices.size == 1_u64, "Q35 VM attached ICH9 AHCI HBA")
  test.true!(vm.hfb0_devices.size == 1_u64, "Q35 VM created HFB0 SHM framebuffer")
  test.true!(vm.has_vga_vram, "Q35 VM allocated 16 MiB Bochs-VBE linear VRAM KVM memslot cleanly above 3 GiB")
  test.true!(vm.vsock_devices.size == 1_u64, "Q35 VM attached VirtIO-Vsock PCI (CID 44)")
  test.true!(vm.shm_devices.size == 1_u64 && vm.shm_mapped[0], "IVSHMEM BAR2 SHM file mapped into KVM memslot")

  # Verify existing SHM bytes were NOT truncated/zeroed on open!
  h_gpa = vm.shm_devices[0].shm_gpa
  preserved = test.ok!(vm.mem.read_bytes(h_gpa, magic_bytes.size))
  test.eq!(bytes_to_str(preserved), "SHM0-PRESERVE-OK")

  # Verify dynamic PCIe BAR relocation moves AHCI BAR5 live and responds at new GPA!
  bar5_cfg = ahci_ecam + 0x24_u64
  vm.handle_mmio_write!(bar5_cfg, 4_u32, 0xC800_0000_u64)
  ahci_vs = vm.handle_mmio_read!(0xC800_0010_u64, 4_u32)
  test.eq!(ahci_vs, 0x0001_0301_u64)

  # Verify fw_cfg signature "QEMU" via PIO 0x510/0x511
  vm.handle_io_out!(0x0510_u16, 2_u8, 0_u32)
  test.eq!(vm.handle_io_in!(0x0511_u16, 1_u8), 0x51_u32) # 'Q'

  # Verify HPET MMIO CAP_ID read via HyperionDeviceBus
  hpet_cap = vm.handle_mmio_read!(0xFED0_0000_u64, 8_u32)
  test.true!((hpet_cap & 0xFFFF_u64) != 0_u64, "HPET CAP_ID readable via MMIO")

  # Verify 64-bit MMIO read through dispatch_vcpu_run_exit! preserves upper 32 bits (HPET CAP_ID period = 100_000_000 fs)
  # Guest code: mov eax, 0xFED00000; mov r11, qword ptr [rax]; mov dx, 0x604; mov ax, 0x3400; out dx, ax; hlt
  code64 = Array[UInt8].new
  code64.push!(0xB8_u8); code64.push!(0x00_u8); code64.push!(0x00_u8); code64.push!(0xD0_u8); code64.push!(0xFE_u8) # mov eax, 0xFED00000
  code64.push!(0x4C_u8); code64.push!(0x8B_u8); code64.push!(0x18_u8)                                            # mov r11, qword ptr [rax]
  code64.push!(0x66_u8); code64.push!(0xBA_u8); code64.push!(0x04_u8); code64.push!(0x06_u8)                     # mov dx, 0x0604
  code64.push!(0x66_u8); code64.push!(0xB8_u8); code64.push!(0x00_u8); code64.push!(0x34_u8)                     # mov ax, 0x3400
  code64.push!(0x66_u8); code64.push!(0xEF_u8)                                                                   # out dx, ax
  code64.push!(0xF4_u8)                                                                                          # hlt
  ok_unit!(vm.mem.write_bytes!(0x0010_0000_u64, code64))
  ok_unit!(vm.setup_long_mode_64!(0x0010_0000_u64, 0x0020_0000_u64, 0x9000_u64, 0x0500_u64, 4_u64, 0_u64))
  vm.state = vmm.VmRunState::Running
  steps64 = 0_u64
  while steps64 < 32_u64
    rc64 = kvm_abi.kvm_run(vm.vcpus[0].raw_fd)
    cont64 = vm.dispatch_vcpu_run_exit!(0_u64, rc64)
    break if cont64 <= 0_i32
    steps64 += 1_u64
  end
  regs64 = test.ok!(vm.vcpus[0].get_regs)
  hpet_period_hi = regs64.r11 >> 32_u64
  test.eq!(hpet_period_hi, 100_000_000_u64)

  # Verify split keyboard + PS/2 key injection
  vm.inject_key!(0x1C_u16, true)
  test.eq!(vm.handle_io_in!(0x0060_u16, 1_u8), 0x1C_u32)

  vm.shutdown_cleanup!
  _ = fs.remove_file(shm_path)
  _ = fs.remove_file(fb_path)
  puts("  [ok] Live Q35 4 GiB full platform (AHCI+BAR reloc, FwCfg, HPET, VRAM/HFB0, IVSHMEM BAR2 preserved, Vsock, Kbd+PS/2)")
end

def main -> Int64
  puts("=== Hyperion Live /dev/kvm Integration Test Suite ===")
  test_kvm_probe_and_cpuid
  test_live_real_mode_guest
  test_live_long_mode_64_guest
  test_live_vm_virtio_blk_and_hyperionctl
  test_live_vm_modular_bus_and_accel
  test_live_smp_2vcpu
  test_live_hyperionctl_unix_socket
  test_live_ovmf_uefi_probe
  test_live_q35_full_platform_and_ivshmem
  puts("OK all 9 live /dev/kvm integration tests passed")
  0
end
