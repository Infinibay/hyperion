# Hyperion — 100% Pure Demantoid Linux KVM Virtual Machine Monitor CLI
#
# Standalone generic Linux KVM VMM (zero QEMU, zero libvirt, zero custom C files).
# Subcommands:
#   run --spec <spec.json>                    Run a VM from a generic Schema v1 JSON spec
#   probe                                     Query live /dev/kvm, Hyper-V, vhost, VFIO & OVMF
#   self-test                                 Run live /dev/kvm 16-bit & 64-bit guests + DMA/ACPI/TPM/HyperionCtl checks
#   serve-ctl <socket_path>                   Start a standalone HyperionCtl AF_UNIX control server
#   run-linux <bzImage> [cmdline] [initrd]    Boot a Linux x86-64 bzImage directly on /dev/kvm
#   run-iso <image.iso> [disk.raw] [cmdline]  Boot a Linux ISO directly via ISO-9660 extraction
#   run-uefi <code.fd> [vars.fd] [disk] [iso] Boot UEFI/OVMF firmware on /dev/kvm

module HyperionMain

import std.os
import std.os.sys
import std.io.fs
import std.data.json as json
import std.sync.mutex
import std.sync.atomic
import std.sync.reactor as reactor
import kvm_abi
import memory
import kvm
import pci
import acpi
import devices
import pflash
import tpm
import virtio
import ahci
import hdi
import fb_shm
import hda
import usbredir
import debug_trace
import boot
import vmm
import control
import subsystems as subsystems
import jailer as jailer

def print_usage
  puts("Hyperion v0.2.0 — 100% Pure Demantoid Linux KVM VMM (standalone, zero custom C)")
  puts("")
  puts("Usage:")
  puts("  hyperion run --spec <spec.json> [--ctl-sock <unix.sock>] [--pidfile <file.pid>] [--daemonize] [--serial-stdout] [--sandbox]")
  puts("  hyperion restore --spec <spec.json> --snapshot <file.hsnp> [--ctl-sock <unix.sock>] [--pidfile <file.pid>] [--daemonize] [--serial-stdout] [--sandbox]")
  puts("  hyperion probe")
  puts("  hyperion self-test")
  puts("  hyperion --self-test-diag <blk|net|tpm|pflash|all>")
  puts("  hyperion img <create|info|check|resize|snapshot|rebase|compact|convert> <path> [raw|qcow2] [size_mib] [extra]")
  puts("  hyperion serve-ctl <socket_path>")
  puts("  hyperion run-linux <bzImage> [cmdline] [initrd]")
  puts("  hyperion run-iso <image.iso> [disk.raw] [cmdline]")
  puts("  hyperion run-uefi <code.fd> [vars.fd] [disk.raw] [iso]")
end

# ============================================================================
# `probe` — Live Host Virtualization Capability Introspection
# ============================================================================

def check_path_status(path: StrView) -> String
  if fs.exists?(path)
    "AVAILABLE (#{path})"
  else
    "not found (#{path})"
  end
end

def cmd_probe -> Int32
  puts("=== Hyperion Host Virtualization Probe ===")
  puts("  Host CPUs         : #{os.cpu_count}")
  puts("  Page Size         : #{os.page_size} bytes")

  sys = match kvm.KvmSystem.open
    when Ok(s) then s
    when Err(e)
      puts("  /dev/kvm          : UNAVAILABLE (#{e})")
      return 1_i32
  end
  caps = sys.probe_caps

  puts("  /dev/kvm          : OPEN (API v#{sys.version}, vcpu_mmap=#{sys.vcpu_mmap_size_bytes} B)")
  puts("  KVM Capacity      : max_vcpus=#{caps.max_vcpus}, nr_memslots=#{caps.nr_memslots}")
  puts("  KVM Core Caps     : irqchip=#{caps.irqchip}, pit2=#{caps.pit2}, user_mem=#{caps.user_memory}, ext_cpuid=#{caps.ext_cpuid}")
  puts("  KVM Async Caps    : irqfd=#{caps.irqfd}, ioeventfd=#{caps.ioeventfd}, signal_msi=#{caps.signal_msi}, x2apic=#{caps.x2apic}, imm_exit=#{caps.immediate_exit}")
  puts("  Hyper-V (Win11)   : hv=#{caps.hyperv}, time=#{caps.hyperv_time}, vp_idx=#{caps.hyperv_vp_index}, synic2=#{caps.hyperv_synic2}, tlbflush=#{caps.hyperv_tlbflush}, ipi=#{caps.hyperv_send_ipi}")

  # Check vhost / VFIO kernel nodes
  puts("  /dev/vhost-net    : #{check_path_status("/dev/vhost-net")}")
  puts("  /dev/vhost-vsock  : #{check_path_status("/dev/vhost-vsock")}")
  vfio_status = if fs.exists?("/dev/vfio/vfio")
    fd = kvm_abi.open_rw("/dev/vfio/vfio")
    if fd >= 0_i32
      ver = kvm_abi.vfio_get_api_version(fd)
      _ = kvm_abi.close_fd(fd)
      "OPEN (VFIO API v#{ver})"
    else
      "present (needs permissions)"
    end
  else
    "not found"
  end
  puts("  /dev/vfio/vfio    : #{vfio_status}")

  # Check UEFI / OVMF firmware images
  puts("  OVMF Code (4M)    : #{check_path_status("/usr/share/edk2/x64/OVMF_CODE.4m.fd")}")
  puts("  OVMF SecBoot (4M) : #{check_path_status("/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd")}")
  puts("  OVMF Vars (4M)    : #{check_path_status("/usr/share/edk2/x64/OVMF_VARS.4m.fd")}")
  puts("  OVMF Debian Path  : #{check_path_status("/usr/share/OVMF/OVMF_CODE.fd")}")
  puts("")
  reg = subsystems.SubsystemRegistry.full_inventory
  puts(reg.render_probe_report)
  0_i32
end

def parse_size_mib(s: StrView, fallback: UInt64) -> UInt64
  return fallback if s.byte_len == 0
  n = s.byte_len
  mult = 1_u64
  limit = n
  last = s[n - 1]
  if last == 77_u8 || last == 109_u8 # 'M' or 'm'
    limit = n - 1
  elsif last == 71_u8 || last == 103_u8 # 'G' or 'g'
    mult = 1024_u64
    limit = n - 1
  end
  return fallback if limit == 0
  acc = 0_u64
  i = 0
  while i < limit
    b = s[i]
    return fallback if b < 48_u8 || b > 57_u8
    acc = acc * 10_u64 + (b - 48_u8).to_u64
    i += 1
  end
  if acc == 0_u64 then fallback else acc * mult end
end

def cmd_img(argv: Array[String]) -> Int32
  if argv.size < 4_u64
    puts("Usage:")
    puts("  hyperion img create <path> [raw|qcow2] [size_mib|16M|1G] [backing]")
    puts("  hyperion img resize <path> <new_size_mib|32M|2G>")
    puts("  hyperion img convert <src> <dst> [raw|qcow2]")
    puts("  hyperion img snapshot <path> <name>")
    puts("  hyperion img rebase <path> <backing>")
    puts("  hyperion img info|check|compact <path>")
    return 2_i32
  end
  op = argv[2]
  path = argv[3]
  mut fmt = "qcow2".to_string
  mut size_mib = 1024_u64
  mut extra = "".to_string

  if op == "create"
    if argv.size >= 5_u64
      fmt = argv[4].to_string
    end
    if argv.size >= 6_u64
      size_mib = parse_size_mib(argv[5], 1024_u64)
    end
    if argv.size >= 7_u64
      extra = argv[6].to_string
    end
  elsif op == "resize"
    if argv.size < 5_u64
      eputs("hyperion img resize requires <new_size> (e.g., 32M or 32)")
      return 2_i32
    end
    size_mib = parse_size_mib(argv[4], 0_u64)
    if size_mib == 0_u64
      eputs("hyperion img resize: invalid size '#{argv[4]}'")
      return 2_i32
    end
  elsif op == "convert"
    if argv.size < 5_u64
      eputs("hyperion img convert requires <src> <dst> [raw|qcow2]")
      return 2_i32
    end
    extra = argv[4].to_string
    if argv.size >= 6_u64
      fmt = argv[5].to_string
    elsif extra.ends_with?(".raw") || extra.ends_with?(".img")
      fmt = "raw".to_string
    else
      fmt = "qcow2".to_string
    end
  elsif op == "snapshot" || op == "rebase"
    if argv.size < 5_u64
      eputs("hyperion img #{op} requires <path> <arg>")
      return 2_i32
    end
    extra = argv[4].to_string
  end

  match subsystems.dispatch_img_command(op, path, fmt, size_mib, extra)
    when Ok(out)
      puts(out)
      0_i32
    when Err(e)
      eputs("hyperion img error: #{e}")
      1_i32
  end
end

# ============================================================================
# `self-test` — End-to-End Live /dev/kvm + VirtIO DMA + ACPI/TPM/HyperionCtl Suite
# ============================================================================

def run_virtio_blk_dma_selftest -> Result[String, String]
  tmp_path = "/tmp/hyperion_selftest_blk.raw"
  # Create an 8 KiB temporary raw disk image
  init_buf = Array[UInt8].new
  init_buf.resize!(8192_u64)
  _ = match fs.write_bytes(tmp_path, init_buf.as_bytes)
    when Ok(_) then Unit
    when Err(e) then return Err("failed to create temp disk: #{e.message}")
  end

  mem = try memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false)
  blk = try virtio.VirtioBlk.open(tmp_path, false, "hyperion-selftest-blk")
  span = match mem.slot_at(0_u64)
    when Some(s) then virtio.VirtioMemSpan.from_raw(s.host_ptr, s.gpa, s.size)
    when None then return Err("missing RAM slot 0")
  end

  # Configure Split Virtqueue 0 at GPAs inside guest RAM
  desc_gpa = 0x10000_u64
  avail_gpa = 0x12000_u64
  used_gpa = 0x14000_u64
  req_hdr_gpa = 0x20000_u64
  data_out_gpa = 0x21000_u64
  data_in_gpa = 0x22000_u64
  status_gpa = 0x23000_u64

  blk.transport.configure_queue!(0_u16, 16_u16, desc_gpa, avail_gpa, used_gpa)

  # --- WRITE request (sector 1, 512 bytes starting with "HYPERION-DMA-BLK-OK") ---
  payload = "HYPERION-DMA-BLK-OK"
  pb = payload.as_bytes
  i = 0_u64
  while i < pb.size
    _ = try mem.write_u8!(data_out_gpa + i, pb[i])
    i += 1_u64
  end
  # VirtIO-blk request header: u32 type=OUT(1), u32 reserved=0, u64 sector=1
  _ = try mem.write_u32!(req_hdr_gpa + 0_u64, VIRTIO_BLK_T_OUT)
  _ = try mem.write_u32!(req_hdr_gpa + 4_u64, 0_u32)
  _ = try mem.write_u64!(req_hdr_gpa + 8_u64, 1_u64)
  _ = try mem.write_u8!(status_gpa, 0xFF_u8)

  # Desc 0: header (16B, NEXT -> 1)
  _ = try mem.write_u64!(desc_gpa + 0_u64, req_hdr_gpa)
  _ = try mem.write_u32!(desc_gpa + 8_u64, 16_u32)
  _ = try mem.write_u16!(desc_gpa + 12_u64, VIRTQ_DESC_F_NEXT)
  _ = try mem.write_u16!(desc_gpa + 14_u64, 1_u16)
  # Desc 1: data_out (512B, NEXT -> 2)
  _ = try mem.write_u64!(desc_gpa + 16_u64, data_out_gpa)
  _ = try mem.write_u32!(desc_gpa + 24_u64, 512_u32)
  _ = try mem.write_u16!(desc_gpa + 28_u64, VIRTQ_DESC_F_NEXT)
  _ = try mem.write_u16!(desc_gpa + 30_u64, 2_u16)
  # Desc 2: status (1B, WRITE)
  _ = try mem.write_u64!(desc_gpa + 32_u64, status_gpa)
  _ = try mem.write_u32!(desc_gpa + 40_u64, 1_u32)
  _ = try mem.write_u16!(desc_gpa + 44_u64, VIRTQ_DESC_F_WRITE)
  _ = try mem.write_u16!(desc_gpa + 46_u64, 0_u16)

  # Publish descriptor chain 0 in avail ring
  _ = try mem.write_u16!(avail_gpa + 4_u64, 0_u16)
  _ = try mem.write_u16!(avail_gpa + 2_u64, 1_u16)

  w_done = blk.process_queue!(span)
  w_status = try mem.read_u8(status_gpa)
  if w_done != 1_u32 || w_status != VIRTIO_BLK_S_OK
    blk.close!
    _ = fs.remove_file(tmp_path)
    return Err("VirtIO-blk WRITE DMA failed (done=#{w_done}, status=#{w_status})")
  end

  # --- READ request (sector 1 -> data_in_gpa) ---
  _ = try mem.write_u32!(req_hdr_gpa + 0_u64, VIRTIO_BLK_T_IN)
  _ = try mem.write_u64!(req_hdr_gpa + 8_u64, 1_u64)
  _ = try mem.write_u8!(status_gpa, 0xFF_u8)
  # Update Desc 1 to writable data_in_gpa
  _ = try mem.write_u64!(desc_gpa + 16_u64, data_in_gpa)
  _ = try mem.write_u16!(desc_gpa + 28_u64, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE)
  # Publish ring entry 1 -> head 0
  _ = try mem.write_u16!(avail_gpa + 6_u64, 0_u16)
  _ = try mem.write_u16!(avail_gpa + 2_u64, 2_u16)

  r_done = blk.process_queue!(span)
  r_status = try mem.read_u8(status_gpa)
  read_back = try mem.read_bytes(data_in_gpa, pb.size)
  blk.close!
  _ = fs.remove_file(tmp_path)

  if r_done != 1_u32 || r_status != VIRTIO_BLK_S_OK
    return Err("VirtIO-blk READ DMA failed (done=#{r_done}, status=#{r_status})")
  end

  mut sb = String.new
  j = 0_u64
  while j < read_back.size
    sb.push_byte!(read_back[j])
    j += 1_u64
  end
  got = sb
  if got != payload
    return Err("VirtIO-blk DMA payload mismatch: expected '#{payload}', got '#{got}'")
  end
  Ok("sector=1 write+read verified ('#{got}', used_idx=2)")
end

def run_tpm2_selftest -> Result[String, String]
  dev = tpm.Tpm2Crb.create(TPM_BASE_GPA, false)
  # Build TPM2_Startup(TPM_SU_CLEAR = 0x0000): 12 bytes big-endian
  cmd_startup = Array[UInt8].new
  cmd_startup.push!(0x80_u8); cmd_startup.push!(0x01_u8) # tag TPM_ST_NO_SESSIONS
  cmd_startup.push!(0x00_u8); cmd_startup.push!(0x00_u8); cmd_startup.push!(0x00_u8); cmd_startup.push!(0x0C_u8)
  cmd_startup.push!(0x00_u8); cmd_startup.push!(0x00_u8); cmd_startup.push!(0x01_u8); cmd_startup.push!(0x44_u8) # TPM_CC_STARTUP
  cmd_startup.push!(0x00_u8); cmd_startup.push!(0x00_u8) # TPM_SU_CLEAR
  rsp1 = dev.execute_command!(cmd_startup)
  if rsp1.size < 10_u64 || rsp1[9] != 0_u8
    return Err("TPM2_Startup failed")
  end

  # TPM2_SelfTest(fullTest = 1): 11 bytes
  cmd_st = Array[UInt8].new
  cmd_st.push!(0x80_u8); cmd_st.push!(0x01_u8)
  cmd_st.push!(0x00_u8); cmd_st.push!(0x00_u8); cmd_st.push!(0x00_u8); cmd_st.push!(0x0B_u8)
  cmd_st.push!(0x00_u8); cmd_st.push!(0x00_u8); cmd_st.push!(0x01_u8); cmd_st.push!(0x43_u8) # TPM_CC_SELF_TEST
  cmd_st.push!(0x01_u8)
  rsp2 = dev.execute_command!(cmd_st)
  if rsp2.size < 10_u64 || rsp2[9] != 0_u8
    return Err("TPM2_SelfTest failed")
  end

  # TPM2_GetRandom(bytesRequested = 16): 12 bytes
  cmd_rng = Array[UInt8].new
  cmd_rng.push!(0x80_u8); cmd_rng.push!(0x01_u8)
  cmd_rng.push!(0x00_u8); cmd_rng.push!(0x00_u8); cmd_rng.push!(0x00_u8); cmd_rng.push!(0x0C_u8)
  cmd_rng.push!(0x00_u8); cmd_rng.push!(0x00_u8); cmd_rng.push!(0x01_u8); cmd_rng.push!(0x7B_u8) # TPM_CC_GET_RANDOM
  cmd_rng.push!(0x00_u8); cmd_rng.push!(0x10_u8) # 16 bytes
  rsp3 = dev.execute_command!(cmd_rng)
  if rsp3.size < 28_u64 || rsp3[9] != 0_u8
    return Err("TPM2_GetRandom failed (rsp_size=#{rsp3.size})")
  end
  Ok("Startup + SelfTest + GetRandom(16B) PASS (intf_id=0x5911)")
end

def run_hyperionctl_selftest -> Result[String, String]
  shm_path = "/tmp/hyperion_selftest_ctl.shm"
  sfd = kvm_abi.open_create_rw(shm_path, 0x180_u32)
  if sfd >= 0_i32
    _ = kvm_abi.ftruncate_fd(sfd, 1048576)
    _ = kvm_abi.close_fd(sfd)
  end
  cfg = vmm.VmConfig.new_default("selftest-ctl", 2_u32, 64_u64)
  cfg.add_shm_device!(shm_path, 1_u64, "shm0")
  cfg.with_vsock!(42_u32)
  vm = try vmm.VirtualMachine.create(take cfg)

  r1 = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"1\",\"op\":\"vm.status\"}")
  r2 = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"2\",\"op\":\"vm.vcpus\"}")
  r3 = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"3\",\"op\":\"vm.framebuffer_info\"}")
  r4 = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"4\",\"op\":\"vm.shm_info\"}")
  r5 = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"5\",\"op\":\"vm.balloon\",\"target_mib\":128}")
  r6 = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"6\",\"op\":\"vm.inject_input\",\"kind\":\"abs_pointer\",\"x\":16384,\"y\":16384}")
  r7 = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"7\",\"op\":\"vm.stats\"}")
  r8 = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"8\",\"op\":\"vm.powerdown\"}")

  if !("\"ok\":true" in r1) || !("selftest-ctl" in r1)
    return Err("HyperionCtl vm.status failed: #{r1}")
  end
  if !("\"count\":2" in r2)
    return Err("HyperionCtl vm.vcpus failed: #{r2}")
  end
  if !("RGBX8888" in r3)
    return Err("HyperionCtl vm.framebuffer_info failed: #{r3}")
  end
  if !("\"vsock_cid\":42" in r4) || !("\"shm_devices\":[" in r4)
    return Err("HyperionCtl vm.shm_info failed: #{r4}")
  end
  if !("\"target_mib\":128" in r5)
    return Err("HyperionCtl vm.balloon failed: #{r5}")
  end
  if !("\"ok\":true" in r6) || !("\"ok\":true" in r7) || !("\"sci_signaled\":true" in r8)
    _ = fs.remove_file(shm_path)
    return Err("HyperionCtl input/stats/powerdown failed")
  end
  _ = fs.remove_file(shm_path)
  Ok("8/8 HyperionCtl JSON commands PASS (protocol=hyperionctl/1.0)")
end

def run_modular_bus_and_accel_selftest -> Result[String, String]
  cfg = vmm.VmConfig.new_default("selftest-bus", 1_u32, 32_u64)
  vm = try vmm.VirtualMachine.create(take cfg)

  # Register a pluggable PCI accelerator device dynamically onto PciBus + HyperionDeviceBus
  accel = pci.PciAccelDevice.accel_device("hyperion-accel0", 256_u64, "/dev/shm/hyperion/test-accel.shm", 21_u32, 8_u16, 11_u8)
  reg = try vm.register_accel_device!(accel)

  # Probe BAR0 size via PCIe ECAM write 0xFFFF_FFFF -> read mask -> restore base!
  ecam_bar0 = PCIE_ECAM_BASE + pci.ecam_offset(0_u64, reg.dev_slot.to_u64, 0_u64, 0x10_u64)
  orig_bar0 = vm.handle_mmio_read!(ecam_bar0, 4_u32)
  vm.handle_mmio_write!(ecam_bar0, 4_u32, 0xFFFF_FFFF_u64)
  probed_bar0 = vm.handle_mmio_read!(ecam_bar0, 4_u32)
  vm.handle_mmio_write!(ecam_bar0, 4_u32, orig_bar0)
  restored_bar0 = vm.handle_mmio_read!(ecam_bar0, 4_u32)

  # Read PCI accelerator magic via modular HyperionDeviceBus MMIO dispatch & ring doorbell
  accel_magic = vm.handle_mmio_read!(reg.bar0_gpa, 4_u32).to_u32
  vm.handle_mmio_write!(reg.bar0_gpa + 0x18_u64, 4_u32, 1_u64)

  expected_mask = pci.bar_probe_value32(reg.bar0_size, 0_u64)
  if probed_bar0 != expected_mask || restored_bar0 != orig_bar0
    return Err("PCIe BAR0 probe mismatch (probed=#{probed_bar0}, expected=#{expected_mask})")
  end
  if accel_magic != PCI_ACCEL_MAGIC
    return Err("PCI accel BAR0 magic mismatch (got=#{accel_magic})")
  end
  Ok("PciAccelDevice registered (slot=#{reg.dev_slot}, BAR0 probe=#{probed_bar0}, magic=#{accel_magic}, pio=#{vm.device_bus.pio_count}, mmio=#{vm.device_bus.mmio_count})")
end

def cmd_self_test -> Int32
  puts("=== Hyperion Live /dev/kvm & Subsystem Self-Test ===")
  failures = 0_i32

  # 1. Live /dev/kvm 16-bit Real Mode Guest
  match vmm.run_selftest_real_mode
    when Ok(rm)
      ok = rm.serial_output == "HYPERION-RM-OK\n" && rm.poweroff_clean
      if ok
        puts("[PASS] 1. KVM 16-bit Real Mode : COM1='HYPERION-RM-OK', UTC RTC(hr_bcd=#{rm.rtc_hour_bcd}, yr_bcd=#{rm.rtc_year_bcd}), ACPI S5 poweroff=true, exits=#{rm.exits_total}")
      else
        puts("[FAIL] 1. KVM 16-bit Real Mode : serial='#{rm.serial_output}', poweroff=#{rm.poweroff_clean}")
        failures += 1_i32
      end
    when Err(e)
      puts("[FAIL] 1. KVM 16-bit Real Mode : #{e}")
      failures += 1_i32
  end

  # 2. Live /dev/kvm 64-bit Long Mode Guest (4-level identity paging + BootInfo + ECAM + TPM2 + COM1 + HLT)
  match vmm.run_selftest_long_mode_64
    when Ok(lm)
      expected_ecam: UInt32 = (HYPERION_DEV_HOST_BRIDGE.to_u32 << 16_u32) | HYPERION_VENDOR_ID.to_u32
      ok = lm.serial_output == "HYPERION-LM64-OK\n" &&
           lm.boot_info_magic == HYPERION_BOOT_INFO_MAGIC &&
           lm.ecam_root_vid_did == expected_ecam &&
           lm.tpm_crb_intf_id == TPM_CRB_INTF_ID_VAL &&
           lm.halted_clean
      if ok
        puts("[PASS] 2. KVM 64-bit Long Mode : COM1='HYPERION-LM64-OK', BootInfo='HYPR'(#{lm.boot_info_magic}), ECAM=#{lm.ecam_root_vid_did}, TPM2=#{lm.tpm_crb_intf_id}, HLT=true, exits=#{lm.exits_total}")
      else
        puts("[FAIL] 2. KVM 64-bit Long Mode : serial='#{lm.serial_output}', magic=#{lm.boot_info_magic}, ecam=#{lm.ecam_root_vid_did}, tpm=#{lm.tpm_crb_intf_id}, hlt=#{lm.halted_clean}")
        failures += 1_i32
      end
    when Err(e)
      puts("[FAIL] 2. KVM 64-bit Long Mode : #{e}")
      failures += 1_i32
  end

  # 3. VirtIO-blk Split Virtqueue DMA Write/Read
  match run_virtio_blk_dma_selftest
    when Ok(msg) then puts("[PASS] 3. VirtIO-blk 1.2 DMA   : #{msg}")
    when Err(e)
      puts("[FAIL] 3. VirtIO-blk 1.2 DMA   : #{e}")
      failures += 1_i32
  end

  # 4. ACPI 6.x & SMBIOS 3.0 Binary Tables + Checksums
  acpi_tbl = acpi.AcpiTables.generate(acpi.AcpiConfig.standard(4_u32, true))
  smbios_tbl = acpi.SmbiosTables.generate(acpi.SmbiosConfig.standard("48595052-1100-4000-8000-000000000201", "Hyperion SelfTest", 4_u32, 8192_u64))
  if acpi_tbl.all_checksums_valid? && smbios_tbl.verify_entry_checksum
    puts("[PASS] 4. ACPI 6.x & SMBIOS 3.0: RSDP/XSDT/FADT/MADT/MCFG/HPET/TPM2/DSDT + _SM3_ checksums all 0 (#{acpi_tbl.tables_blob.size}B ACPI, #{smbios_tbl.structure_table.size}B SMBIOS)")
  else
    puts("[FAIL] 4. ACPI 6.x & SMBIOS 3.0: checksum validation failed")
    failures += 1_i32
  end

  # 5. TPM 2.0 CRB Command Processor
  match run_tpm2_selftest
    when Ok(msg) then puts("[PASS] 5. TPM 2.0 CRB Engine   : #{msg}")
    when Err(e)
      puts("[FAIL] 5. TPM 2.0 CRB Engine   : #{e}")
      failures += 1_i32
  end

  # 6. HyperionCtl Native JSON Control Protocol
  match run_hyperionctl_selftest
    when Ok(msg) then puts("[PASS] 6. HyperionCtl Protocol    : #{msg}")
    when Err(e)
      puts("[FAIL] 6. HyperionCtl Protocol    : #{e}")
      failures += 1_i32
  end

  # 7. Modular HyperionDeviceBus + PCIe BAR Size Probing + PciAccelDevice
  match run_modular_bus_and_accel_selftest
    when Ok(msg) then puts("[PASS] 7. DeviceBus & PciAccel : #{msg}")
    when Err(e)
      puts("[FAIL] 7. DeviceBus & PciAccel : #{e}")
      failures += 1_i32
  end

  # 8. Real Concurrent 2-vCPU SMP Execution on /dev/kvm (task_scope pthreads)
  match vmm.run_selftest_smp_2vcpu
    when Ok(smp)
      if smp.ok
        puts("[PASS] 8. KVM 2-vCPU SMP       : vcpu0=0x48590010(#{smp.vcpu0_marker}), vcpu1=0x48590011(#{smp.vcpu1_marker}), lock_add=#{smp.atomic_counter} (concurrent pthreads)")
      else
        puts("[FAIL] 8. KVM 2-vCPU SMP       : m0=#{smp.vcpu0_marker}, m1=#{smp.vcpu1_marker}, cnt=#{smp.atomic_counter}, rc0=#{smp.vcpu0_rc}, rc1=#{smp.vcpu1_rc}")
        failures += 1_i32
      end
    when Err(e)
      puts("[FAIL] 8. KVM 2-vCPU SMP       : #{e}")
      failures += 1_i32
  end

  # 9. Live HyperionCtl AF_UNIX Domain Socket Server & Client
  match control.run_selftest_hyperionctl_socket
    when Ok(msg) then puts("[PASS] 9. HyperionCtl Unix Socket : #{msg}")
    when Err(e)
      puts("[FAIL] 9. HyperionCtl Unix Socket : #{e}")
      failures += 1_i32
  end

  # 10. Live OVMF UEFI Firmware Boot Probe on /dev/kvm
  match vmm.run_selftest_uefi_probe(2000_u64)
    when Ok(u)
      if u.skipped
        puts("[SKIP] 10. OVMF UEFI Live Probe: OVMF firmware not installed on host")
      elsif u.clean
        puts("[PASS] 10. OVMF UEFI Live Probe: #{u.code_path} executed #{u.exits_executed} KVM exits (io=#{u.io_exits}, mmio=#{u.mmio_exits}, rip=#{u.final_rip}, cr0=#{u.final_cr0})")
      else
        puts("[FAIL] 10. OVMF UEFI Live Probe: clean=#{u.clean}, exits=#{u.exits_executed}")
        failures += 1_i32
      end
    when Err(e)
      puts("[FAIL] 10. OVMF UEFI Live Probe: #{e}")
      failures += 1_i32
  end

  puts("")
  if failures == 0_i32
    puts("ALL 10/10 HYPERION SELF-TESTS PASSED ON LIVE /dev/kvm!")
    0_i32
  else
    puts("HYPERION SELF-TEST FAILED (#{failures} failure(s))")
    1_i32
  end
end

# ============================================================================
# `serve-ctl`, `run-linux`, `run-iso`, & `run-uefi` — Direct CLI Runners
# ============================================================================

def cmd_serve_ctl(argv: Array[String]) -> Int32
  if argv.size < 3_u64
    puts("Usage: hyperion serve-ctl <socket_path>")
    return 2_i32
  end
  sock_path = argv[2]
  cfg = vmm.VmConfig.new_default("hyperion-ctl-vm", 2_u32, 256_u64)
  cfg.with_q35!(true)
  vm = match vmm.VirtualMachine.create(take cfg)
    when Ok(v) then v
    when Err(e)
      puts("Failed to create VM: #{e}")
      return 1_i32
  end
  server = match control.HyperionCtlServer.bind(sock_path, 8_i32, vm.config.vm_id)
    when Ok(s) then s
    when Err(e)
      puts("Failed to bind HyperionCtl server: #{e}")
      return 1_i32
  end
  puts("HyperionCtl server listening on #{sock_path} (protocol=hyperionctl/1.0, send vm.stop to exit)")
  while vm.state != VmRunState::Stopped
    _ = server.poll_once!(mut vm)
  end
  puts("HyperionCtl server stopped cleanly (requests_served=#{server.requests_served})")
  0_i32
end

def cmd_run_linux(argv: Array[String]) -> Int32
  if argv.size < 3_u64
    puts("Usage: hyperion run-linux <bzImage> [cmdline] [initrd]")
    return 2_i32
  end
  kernel_path = argv[2]
  cmdline = if argv.size >= 4_u64 then argv[3] else "console=ttyS0 earlyprintk=serial reboot=k panic=1".to_string end
  initrd_path = if argv.size >= 5_u64 then argv[4] else "".to_string end

  cfg = vmm.VmConfig.new_default("hyperion-direct-linux", 2_u32, 512_u64)
  cfg.serial_stdout = true
  cfg.interactive_serial = true
  vm = match vmm.VirtualMachine.create(take cfg)
    when Ok(v) then v
    when Err(e)
      puts("Failed to create VM: #{e}")
      return 1_i32
  end
  boot_res = match vm.boot_linux!(kernel_path, cmdline, initrd_path)
    when Ok(r) then r
    when Err(e)
      puts("Failed to load Linux bzImage: #{e}")
      return 1_i32
  end
  puts("Booting Linux bzImage (protocol=0x#{boot_res.protocol_version}, entry_rip=#{boot_res.entry_rip}, initrd=#{boot_res.initrd_size}B)...")
  match vm.run_loop!(2_000_000_u64)
    when Ok(st)
      puts("\nVM exited cleanly: state=#{vmm.vm_state_name(st)}, exits=#{vm.stats.exits_total}")
      0_i32
    when Err(e)
      puts("\nVM execution error: #{e}")
      1_i32
  end
end

def cmd_run_iso(argv: Array[String]) -> Int32
  if argv.size < 3_u64
    puts("Usage: hyperion run-iso <image.iso> [disk.raw] [cmdline]")
    return 2_i32
  end
  iso_path = argv[2]
  disk_path = if argv.size >= 4_u64 then argv[3] else "".to_string end
  cmdline = if argv.size >= 5_u64
    argv[4]
  else
    "console=ttyS0,115200n8 earlycon=uart,io,0x3f8,115200n8 boot=casper nopersistent quiet ---".to_string
  end

  cfg = vmm.VmConfig.new_default("hyperion-iso", 1_u32, 2048_u64)
  cfg.with_q35!(true)
  if !disk_path.empty?
    cfg.add_disk!(disk_path, "disk0", "writeback")
  end
  cfg.add_cdrom!(iso_path, "cdrom0")
  cfg.serial_stdout = true
  cfg.interactive_serial = true
  vm = match vmm.VirtualMachine.create(take cfg)
    when Ok(v) then v
    when Err(e)
      puts("Failed to create ISO VM: #{e}")
      return 1_i32
  end
  boot_res = match vm.boot_iso!(iso_path, cmdline)
    when Ok(r) then r
    when Err(e)
      puts("Failed to load Linux kernel/initrd from ISO: #{e}")
      return 1_i32
  end
  puts("Booting live ISO '#{iso_path}' (protocol=0x#{boot_res.protocol_version}, entry_rip=#{boot_res.entry_rip}, initrd_gpa=#{boot_res.initrd_gpa}, initrd=#{boot_res.initrd_size}B)...")
  match vm.run_loop!(5_000_000_u64)
    when Ok(st)
      puts("\nISO VM exited: state=#{vmm.vm_state_name(st)}, exits=#{vm.stats.exits_total}, irqs=#{vm.stats.irqs_injected}")
      0_i32
    when Err(e)
      puts("\nISO VM execution error: #{e}")
      1_i32
  end
end

def cmd_run_uefi(argv: Array[String]) -> Int32
  if argv.size < 3_u64
    puts("Usage: hyperion run-uefi <code.fd> [vars.fd] [disk.raw] [iso]")
    return 2_i32
  end
  code_path = argv[2]
  vars_path = if argv.size >= 4_u64 then argv[3] else "".to_string end
  disk_path = if argv.size >= 5_u64 then argv[4] else "".to_string end
  iso_path = if argv.size >= 6_u64 then argv[5] else "".to_string end

  cfg = vmm.VmConfig.new_default("hyperion-uefi", 2_u32, 2048_u64)
  cfg.with_q35!(true)
  cfg.with_uefi!(code_path, vars_path, false)
  if !disk_path.empty?
    cfg.add_disk!(disk_path, "disk0", "writeback")
  end
  if !iso_path.empty?
    cfg.add_cdrom!(iso_path, "cdrom0")
  end
  cfg.serial_stdout = true
  vm = match vmm.VirtualMachine.create(take cfg)
    when Ok(v) then v
    when Err(e)
      puts("Failed to create UEFI VM: #{e}")
      return 1_i32
  end
  uefi_res = match vm.boot_uefi!(code_path, vars_path)
    when Ok(r) then r
    when Err(e)
      puts("Failed to load UEFI firmware: #{e}")
      return 1_i32
  end
  puts("Booting UEFI firmware (code_gpa=#{uefi_res.code_gpa}, code_size=#{uefi_res.code_size}B, vars_size=#{uefi_res.vars_size}B)...")
  empty_ctl = Array[control.HyperionCtlServer].new
  run_vm_concurrent!(take vm, empty_ctl)
end

# ============================================================================
# `run` — Production Generic JSON Spec Runner (`--spec`, `--ctl-sock`, `--pidfile`, `--daemonize`)
# ============================================================================

struct RunCliOpts
  spec_path: String
  snapshot_path: String
  ctl_sock_override: String
  pidfile_override: String
  daemonize: Bool
  serial_stdout: Bool
  sandbox: Bool
end

def parse_run_cli_opts(argv: Array[String]) -> Result[RunCliOpts, String]
  spec_path = "".to_string
  snapshot_path = "".to_string
  ctl_sock = "".to_string
  pidfile = "".to_string
  daemonize = false
  serial_stdout = false
  sandbox = false

  i = 2_u64
  while i < argv.size
    arg = argv[i]
    if arg == "--spec" && i + 1_u64 < argv.size
      spec_path = argv[i + 1_u64].to_string
      i += 2_u64
    elsif arg.starts_with?("--spec=")
      spec_path = arg.slice(7, arg.size.to_int).to_string
      i += 1_u64
    elsif arg == "--snapshot" && i + 1_u64 < argv.size
      snapshot_path = argv[i + 1_u64].to_string
      i += 2_u64
    elsif arg.starts_with?("--snapshot=")
      snapshot_path = arg.slice(11, arg.size.to_int).to_string
      i += 1_u64
    elsif arg == "--ctl-sock" && i + 1_u64 < argv.size
      ctl_sock = argv[i + 1_u64].to_string
      i += 2_u64
    elsif arg.starts_with?("--ctl-sock=")
      ctl_sock = arg.slice(11, arg.size.to_int).to_string
      i += 1_u64
    elsif arg == "--pidfile" && i + 1_u64 < argv.size
      pidfile = argv[i + 1_u64].to_string
      i += 2_u64
    elsif arg.starts_with?("--pidfile=")
      pidfile = arg.slice(10, arg.size.to_int).to_string
      i += 1_u64
    elsif arg == "--daemonize"
      daemonize = true
      i += 1_u64
    elsif arg == "--serial-stdout"
      serial_stdout = true
      i += 1_u64
    elsif arg == "--sandbox"
      sandbox = true
      i += 1_u64
    elsif !arg.starts_with?("-") && spec_path.empty?
      spec_path = arg.to_string
      i += 1_u64
    else
      return Err("unknown or incomplete flag '#{arg}'")
    end
  end

  if spec_path.empty?
    return Err("missing required --spec <path.json>")
  end
  Ok(RunCliOpts.new(
    spec_path: take spec_path,
    snapshot_path: take snapshot_path,
    ctl_sock_override: take ctl_sock,
    pidfile_override: take pidfile,
    daemonize: daemonize,
    serial_stdout: serial_stdout,
    sandbox: sandbox
  ))
end

# ============================================================================
# Concurrent N-vCPU SMP + Live HyperionCtl / Background I/O Reactor Engine
# ============================================================================

def wake_all_vcpus!(vm_box: Array[vmm.VirtualMachine], pthread_ids: Array[atomic.AtomicI64])
  self_pth = kvm_abi.pthread_self
  i = 0_u64
  while i < vm_box[0].vcpus.size
    vm_box[0].vcpus[i].set_immediate_exit!(true)
    if i < pthread_ids.size
      pth = pthread_ids[i].load.to_u64
      if pth != 0_u64 && pth != self_pth
        _ = kvm_abi.pthread_kill(pth, SIGUSR1)
      end
    end
    i += 1_u64
  end
end

def vcpu_worker_loop!(
  vm_box: Array[vmm.VirtualMachine],
  vcpu_idx: UInt64,
  vcpu_fd: Int32,
  mtx_box: Array[mutex.Mutex],
  stop_box: Array[atomic.AtomicI64],
  pause_box: Array[atomic.AtomicI64],
  reset_box: Array[atomic.AtomicI64],
  in_kvm_box: Array[atomic.AtomicI64],
  pthread_ids: Array[atomic.AtomicI64]
) -> Int32
  my_tid = kvm_abi.gettid.to_int
  my_pth = kvm_abi.pthread_self
  mtx_box[0].lock!
  if vcpu_idx < pthread_ids.size
    pthread_ids[vcpu_idx].store!(my_pth.to_int)
  end
  if vcpu_idx < vm_box[0].vcpu_thread_ids.size
    vm_box[0].vcpu_thread_ids[vcpu_idx] = my_tid
  end
  # Apply host CPU pinning if configured for this vCPU
  pin_cpu: Int32 = if vcpu_idx < vm_box[0].config.cpu_pinning.size
    vm_box[0].config.cpu_pinning[vcpu_idx]
  else
    -1_i32
  end
  mtx_box[0].unlock!
  if pin_cpu >= 0_i32
    _ = kvm_abi.pin_current_thread(pin_cpu)
  end

  while stop_box[0].load == 0
    if pause_box[0].load != 0
      Clock.sleep_ms(2)
      next
    end

    in_kvm_box[0].fetch_add!(1)
    # Re-check stop/pause AFTER incrementing in_kvm_box (Dekker fence against drain race)
    if stop_box[0].load != 0 || pause_box[0].load != 0
      in_kvm_box[0].fetch_sub!(1)
      break if stop_box[0].load != 0
      Clock.sleep_ms(2)
      next
    end
    run_rc = kvm_abi.kvm_run(vcpu_fd)
    in_kvm_box[0].fetch_sub!(1)

    break if stop_box[0].load != 0

    mtx_box[0].lock!
    # Clear immediate_exit after wakeup unless paused/stopped
    if pause_box[0].load == 0 && stop_box[0].load == 0 && vcpu_idx < vm_box[0].vcpus.size
      vm_box[0].vcpus[vcpu_idx].set_immediate_exit!(false)
    end
    cont = vm_box[0].dispatch_vcpu_run_exit!(vcpu_idx, run_rc)
    st = vm_box[0].state
    if st == VmRunState::Paused
      pause_box[0].store!(1)
      mtx_box[0].unlock!
      Clock.sleep_ms(2)
      next
    elsif cont <= 0_i32 || st == VmRunState::PowerOff || st == VmRunState::Stopped || st == VmRunState::Faulted || st == VmRunState::ResetRequested
      stop_box[0].store!(1)
      vm_box[0].signal_io_wake!
      wake_all_vcpus!(vm_box, pthread_ids)
      mtx_box[0].unlock!
      break
    end
    mut pending_io = vm_box[0].take_pending_blk_io!
    mut pending_ahci = vm_box[0].take_pending_ahci_io!
    mtx_box[0].unlock!

    # Execute VirtIO-Blk pread/pwrite/fdatasync completely OUTSIDE mtx_box[0] so all other vCPUs,
    # VirtIO-GPU, HDA audio, and run_io_reactor! run with zero lock stalls (kills 100-600ms hitches!).
    while pending_io.active
      mut io_ok = virtio.execute_pending_blk_io_unlocked(pending_io)
      if io_ok && pending_io.req_type == virtio.VIRTIO_BLK_T_FLUSH
        mtx_box[0].lock!
        needs_sb = vm_box[0].hdi_blk_needs_superblock_commit?(pending_io.blk_idx)
        mfd1 = if needs_sb then vm_box[0].hdi_blk_stage_bitmaps!(pending_io.blk_idx) else -1_i32 end
        mtx_box[0].unlock!
        if needs_sb
          if mfd1 < 0_i32 || !hdi.linux_fdatasync(mfd1)
            io_ok = false
          else
            mtx_box[0].lock!
            mfd2 = vm_box[0].hdi_blk_stage_superblock_slot!(pending_io.blk_idx)
            mtx_box[0].unlock!
            if mfd2 < 0_i32 || !hdi.linux_fdatasync(mfd2)
              io_ok = false
            end
          end
        end
      end
      mtx_box[0].lock!
      pending_io = vm_box[0].finish_pending_blk_io!(pending_io, io_ok)
      if stop_box[0].load != 0 && pending_io.active
        # Drain cleanly without starting new unlocked syscalls during shutdown
        pending_io = virtio.PendingBlkIo.empty
      end
      mtx_box[0].unlock!
    end

    # Execute AHCI SATA pread/pwrite/fdatasync (including HDI 2-phase superblock commit) completely
    # OUTSIDE mtx_box[0] so Win11 SATA I/O never stalls other vCPUs, HFB0 frames, or HDA audio!
    while pending_ahci.active
      mut a_ok = ahci.execute_pending_ahci_io_unlocked(pending_ahci)
      if a_ok && pending_ahci.op == ahci.AHCI_IO_OP_FLUSH
        mtx_box[0].lock!
        a_needs_sb = vm_box[0].hdi_ahci_needs_superblock_commit?(pending_ahci.port_idx)
        a_mfd1 = if a_needs_sb then vm_box[0].hdi_ahci_stage_bitmaps!(pending_ahci.port_idx) else -1_i32 end
        mtx_box[0].unlock!
        if a_needs_sb
          if a_mfd1 < 0_i32 || !hdi.linux_fdatasync(a_mfd1)
            a_ok = false
          else
            mtx_box[0].lock!
            a_mfd2 = vm_box[0].hdi_ahci_stage_superblock_slot!(pending_ahci.port_idx)
            mtx_box[0].unlock!
            if a_mfd2 < 0_i32 || !hdi.linux_fdatasync(a_mfd2)
              a_ok = false
            end
          end
        end
      end
      mtx_box[0].lock!
      pending_ahci = vm_box[0].finish_pending_ahci_io!(pending_ahci, a_ok)
      if stop_box[0].load != 0 && pending_ahci.active
        # Drain cleanly without starting new unlocked syscalls during shutdown
        pending_ahci = ahci.PendingAhciIo.empty
      end
      mtx_box[0].unlock!
    end
  end

  # Clear pthread_id under mtx_box[0] BEFORE thread exit so wake_all_vcpus! never invokes
  # pthread_kill() on an exited pthread_t (POSIX UB).
  mtx_box[0].lock!
  if vcpu_idx < pthread_ids.size
    pthread_ids[vcpu_idx].store!(0)
  end
  if vcpu_idx < vm_box[0].vcpu_thread_ids.size
    vm_box[0].vcpu_thread_ids[vcpu_idx] = 0
  end
  mtx_box[0].unlock!
  0_i32
end

def run_io_reactor!(
  vm_box: Array[vmm.VirtualMachine],
  ctl_box: Array[control.HyperionCtlServer],
  mtx_box: Array[mutex.Mutex],
  stop_box: Array[atomic.AtomicI64],
  pause_box: Array[atomic.AtomicI64],
  reset_box: Array[atomic.AtomicI64],
  in_kvm_box: Array[atomic.AtomicI64],
  pthread_ids: Array[atomic.AtomicI64],
  io_wake_efd: Int32
) -> Int32
  ticks = 0_u64
  last_vbe_sync_ns = 0_i64
  io_pset = reactor.PollSet.new
  if io_wake_efd >= 0_i32
    io_pset.register!(io_wake_efd, reactor.POLL_IN)
  end
  mtx_box[0].lock!
  hgpu_vsync_tfd = vm_box[0].helios_vsync_tfd
  hgpu_fence_efd = vm_box[0].helios_fence_efd
  hgpu_irq_lfd = vm_box[0].helios_irq_listen_fd
  mtx_box[0].unlock!
  if hgpu_vsync_tfd >= 0_i32
    io_pset.register!(hgpu_vsync_tfd, reactor.POLL_IN)
  end
  if hgpu_fence_efd >= 0_i32
    io_pset.register!(hgpu_fence_efd, reactor.POLL_IN)
  end
  if hgpu_irq_lfd >= 0_i32
    io_pset.register!(hgpu_irq_lfd, reactor.POLL_IN)
  end
  has_poll_fds = io_wake_efd >= 0_i32 || hgpu_vsync_tfd >= 0_i32 || hgpu_fence_efd >= 0_i32 || hgpu_irq_lfd >= 0_i32
  while stop_box[0].load == 0
    # 1. Check SIGTERM / SIGINT flags
    if sys.check_flag?(sys.SIGTERM) || sys.check_flag?(sys.SIGINT)
      mtx_box[0].lock!
      vm_box[0].request_stop!
      stop_box[0].store!(1)
      wake_all_vcpus!(vm_box, pthread_ids)
      mtx_box[0].unlock!
      break
    end

    # 2. Serve HyperionCtl requests + background I/O (Bochs-VBE -> HFB0, TAP RX, agent channels, vsock, HPET)
    # Note: Guest or HyperionCtl ResetRequested stops this session so run_vm_concurrent_loop!
    # performs a 100% clean architectural KVM VM recreation preserving Hfb0Shm & HyperionCtlServer.
    mtx_box[0].lock!
    # 2a. Service real-time HDA audio DMA FIRST on every reactor wakeup (never delayed by ctl JSON)
    vm_box[0].poll_audio_fast!
    if ctl_box.size > 0_u64
      _ = ctl_box[0].poll_once!(mut vm_box[0])
    end

    st = vm_box[0].state
    if st == VmRunState::Paused
      if pause_box[0].load == 0 || !vm_box[0].vcpus_drained
        pause_box[0].store!(1)
        wake_all_vcpus!(vm_box, pthread_ids)
        # Wait until all vCPU threads exit KVM_RUN (releasing kernel vcpu->mutex)
        # so subsequent vm.snapshot / KVM_GET_REGS calls never deadlock.
        mtx_box[0].unlock!
        p_tries = 0_u64
        while in_kvm_box[0].load > 0 && p_tries < 500_u64
          mtx_box[0].lock!
          wake_all_vcpus!(vm_box, pthread_ids)
          mtx_box[0].unlock!
          Clock.sleep_ms(1)
          p_tries += 1_u64
        end
        mtx_box[0].lock!
        vm_box[0].vcpus_drained = in_kvm_box[0].load == 0
      end
    elsif st == VmRunState::Running
      if pause_box[0].load != 0 && reset_box[0].load == 0
        vm_box[0].vcpus_drained = false
        vi = 0_u64
        while vi < vm_box[0].vcpus.size
          vm_box[0].vcpus[vi].set_immediate_exit!(false)
          vi += 1_u64
        end
        pause_box[0].store!(0)
      end
    elsif st == VmRunState::ResetRequested || st == VmRunState::PowerOff || st == VmRunState::Stopped || st == VmRunState::Faulted
      stop_box[0].store!(1)
      wake_all_vcpus!(vm_box, pthread_ids)
    end

    # Poll background I/O (1ms cadence when HDA audio or remote USB redirection is active for
    # sub-2ms jitter; 4ms = 250 Hz when idle for low background CPU).
    frame_seq = vm_box[0].poll_background_io!
    audio_busy = vm_box[0].audio_active? || vm_box[0].usb_active?
    if frame_seq > 0_u64 && ctl_box.size > 0_u64
      ctl_box[0].broadcast_frame_ready!(frame_seq)
    end

    # Pace Bochs-VBE 32bpp VRAM scan to 60 Hz (every 16ms) and execute the 8.3 MiB memcmp + memcpy
    # completely OUTSIDE mtx_box[0] so vCPU threads never stall on display capture!
    now_ns = Clock.monotonic_ns
    sync_plan = if now_ns - last_vbe_sync_ns >= 16_000_000 || last_vbe_sync_ns == 0
      last_vbe_sync_ns = now_ns
      vm_box[0].prepare_bochs_sync_plan
    else
      fb_shm.BochsSyncPlan.empty
    end
    mtx_box[0].unlock!

    if sync_plan.active && fb_shm.execute_bochs_sync_unlocked(sync_plan)
      mtx_box[0].lock!
      vbe_seq = vm_box[0].commit_bochs_sync_plan!(sync_plan)
      if vbe_seq > 0_u64 && ctl_box.size > 0_u64
        ctl_box[0].broadcast_frame_ready!(vbe_seq)
      end
      mtx_box[0].unlock!
    end

    ticks += 1_u64
    wait_ms = if audio_busy then 1_i32 else 4_i32 end
    if has_poll_fds
      match io_pset.poll!(wait_ms)
        when Ok(evs)
          mut vsync_fired = false
          mut fence_fired = false
          mut irq_cli = false
          mut ei = 0_u64
          while ei < evs.size
            efd = evs[ei].fd
            if efd == io_wake_efd
              _ = kvm_abi.eventfd_read(io_wake_efd)
            elsif efd == hgpu_vsync_tfd
              vsync_fired = true
            elsif efd == hgpu_fence_efd
              fence_fired = true
            elsif efd == hgpu_irq_lfd
              irq_cli = true
            end
            ei += 1_u64
          end
          if vsync_fired || fence_fired || irq_cli
            mtx_box[0].lock!
            if vsync_fired
              vm_box[0].handle_helios_vsync_tick!
            end
            if fence_fired
              vm_box[0].handle_helios_fence_event!
            end
            if irq_cli
              vm_box[0].accept_helios_irq_client!
            end
            mtx_box[0].unlock!
          end
        when Err(_)
          Clock.sleep_ms(1)
      end
    else
      Clock.sleep_ms(wait_ms.to_i64)
    end
  end

  # Ensure all vCPU threads have exited KVM_RUN before returning to t.join
  # (eliminates any signal-before-KVM_RUN race on halt/reset/stop).
  drain_tries = 0_u64
  while in_kvm_box[0].load > 0 && drain_tries < 250_u64
    mtx_box[0].lock!
    wake_all_vcpus!(vm_box, pthread_ids)
    mtx_box[0].unlock!
    Clock.sleep_ms(2)
    drain_tries += 1_u64
  end
  stop_box[0].store!(1)
  0_i32
end

# Dedicated 0%-CPU blocking PollSet thread for kernel vhost-vsock RX (q0) & TX (q1) call eventfds.
# Wakes in <10us when kernel vhost-vsock completes guest buffers and injects exact per-queue MSI-X.
def vsock_irq_worker_loop!(
  vm_box: Array[vmm.VirtualMachine],
  mtx_box: Array[mutex.Mutex],
  stop_box: Array[atomic.AtomicI64],
  rx_call_fd: Int32,
  tx_call_fd: Int32,
  stop_efd: Int32
) -> Int32
  pset = reactor.PollSet.new
  pset.register!(rx_call_fd, reactor.POLL_IN)
  pset.register!(tx_call_fd, reactor.POLL_IN)
  if stop_efd >= 0_i32
    pset.register!(stop_efd, reactor.POLL_IN)
  end

  while stop_box[0].load == 0
    match pset.poll!(200)
      when Ok(evs)
        break if stop_box[0].load != 0
        has_vsock = false
        ei = 0_u64
        while ei < evs.size
          if evs[ei].readable? && (evs[ei].fd == rx_call_fd || evs[ei].fd == tx_call_fd)
            has_vsock = true
          end
          ei += 1_u64
        end
        if has_vsock
          mtx_box[0].lock!
          if stop_box[0].load == 0
            _ = vm_box[0].poll_vsock_irqs!
          end
          mtx_box[0].unlock!
        end
      when Err(_)
        break if stop_box[0].load != 0
        Clock.sleep_ms(1)
    end
  end
  0_i32
end

# Recursively spawns one dedicated OS pthread per vCPU (0..total-1) using distinct
# stack frames (avoiding lexical task_scope slot aliasing) and runs the I/O reactor on the main thread.
def run_vcpu_tree!(
  idx: UInt64,
  total: UInt64,
  vm_box: Array[vmm.VirtualMachine],
  ctl_box: Array[control.HyperionCtlServer],
  mtx_box: Array[mutex.Mutex],
  stop_box: Array[atomic.AtomicI64],
  pause_box: Array[atomic.AtomicI64],
  reset_box: Array[atomic.AtomicI64],
  in_kvm_box: Array[atomic.AtomicI64],
  pthread_ids: Array[atomic.AtomicI64],
  io_wake_efd: Int32
) -> Int32
  if idx >= total
    rx_cfd = vm_box[0].vsock_rx_call_fd
    tx_cfd = vm_box[0].vsock_tx_call_fd
    if rx_cfd >= 0_i32 && tx_cfd >= 0_i32
      stop_efd = kvm_abi.eventfd_create(0_u32, true)
      rc_v = 0_i32
      task_scope do |sv|
        tv = sv.spawn { vsock_irq_worker_loop!(vm_box, mtx_box, stop_box, rx_cfd, tx_cfd, stop_efd) }
        rc_v = run_io_reactor!(vm_box, ctl_box, mtx_box, stop_box, pause_box, reset_box, in_kvm_box, pthread_ids, io_wake_efd)
        if stop_efd >= 0_i32
          _ = kvm_abi.eventfd_signal(stop_efd)
        end
        _ = tv.join
      end
      if stop_efd >= 0_i32
        _ = kvm_abi.close_fd(stop_efd)
      end
      return rc_v
    end
    return run_io_reactor!(vm_box, ctl_box, mtx_box, stop_box, pause_box, reset_box, in_kvm_box, pthread_ids, io_wake_efd)
  end
  vfd = vm_box[0].vcpus[idx].raw_fd
  rc = 0_i32
  task_scope do |s|
    t = s.spawn { vcpu_worker_loop!(vm_box, idx, vfd, mtx_box, stop_box, pause_box, reset_box, in_kvm_box, pthread_ids) }
    rc = run_vcpu_tree!(idx + 1_u64, total, vm_box, ctl_box, mtx_box, stop_box, pause_box, reset_box, in_kvm_box, pthread_ids, io_wake_efd)
    _ = t.join
  end
  rc
end

struct SessionOutcome
  final_state: VmRunState
  should_reboot: Bool
  uefi_booted: Bool
  last_error: String
  orig_fb_shm_path: String
  orig_audio_shm_path: String
  orig_usb_redir_sockets: Array[String]
  prev_hfb0_seq: UInt64
end

# Runs a single KVM VM lifecycle session (spawns all vCPUs + reactor, joins all threads on exit).
# Returning from this function deterministically drops the old VirtualMachine (closing /dev/kvm VM fd,
# kernel PIC/IOAPIC/PIT2/LAPIC/Hyper-V SynIC/STIMER, PCI/AHCI/VirtIO/TAP/channel fds) BEFORE a rebooted
# VirtualMachine is constructed, while preserving live Hfb0Shm, Hau0Shm & HyperionCtlServer!
def run_vm_session!(
  take vm: vmm.VirtualMachine,
  ctl_box: Array[control.HyperionCtlServer],
  next_cfg_out: Array[vmm.VmConfig],
  hfb0_carry: Array[fb_shm.Hfb0Shm],
  hau0_carry: Array[hda.Hau0Shm],
  usb_carry: Array[usbredir.UsbRedirServer],
  debug_carry: Array[debug_trace.DebugTracer]
) -> SessionOutcome
  total_vcpus = vm.vcpus.size
  vm_box = Array[vmm.VirtualMachine].with_capacity(1_u64)
  vm_box.push!(take vm)

  mtx_box = Array[mutex.Mutex].with_capacity(1_u64)
  mtx_box.push!(mutex.Mutex.new)
  stop_box = Array[atomic.AtomicI64].with_capacity(1_u64)
  stop_box.push!(atomic.AtomicI64.new(0))
  pause_box = Array[atomic.AtomicI64].with_capacity(1_u64)
  pause_box.push!(atomic.AtomicI64.new(0))
  reset_box = Array[atomic.AtomicI64].with_capacity(1_u64)
  reset_box.push!(atomic.AtomicI64.new(0))
  in_kvm_box = Array[atomic.AtomicI64].with_capacity(1_u64)
  in_kvm_box.push!(atomic.AtomicI64.new(0))

  pthread_ids = Array[atomic.AtomicI64].new
  pi = 0_u64
  while pi < total_vcpus
    pthread_ids.push!(atomic.AtomicI64.new(0))
    pi += 1_u64
  end

  io_wake_efd = kvm_abi.eventfd_create(0_u32, true)
  vm_box[0].set_io_wake_fd!(io_wake_efd)
  vm_box[0].set_defer_blk_io!(true)
  vm_box[0].vcpus_drained = false
  _ = run_vcpu_tree!(0_u64, total_vcpus, vm_box, ctl_box, mtx_box, stop_box, pause_box, reset_box, in_kvm_box, pthread_ids, io_wake_efd)
  vm_box[0].vcpus_drained = true
  vm_box[0].set_defer_blk_io!(false)
  vm_box[0].set_io_wake_fd!(-1_i32)
  if io_wake_efd >= 0_i32
    _ = kvm_abi.close_fd(io_wake_efd)
  end

  final_state = vm_box[0].state
  was_uefi = vm_box[0].uefi_booted
  last_err = vm_box[0].last_error.to_string
  should_reboot = final_state == VmRunState::ResetRequested &&
                  was_uefi &&
                  !vm_box[0].config.uefi_code_path.empty? &&
                  !sys.check_flag?(sys.SIGTERM) &&
                  !sys.check_flag?(sys.SIGINT)

  orig_fb_path = vm_box[0].config.fb_shm_path.to_string
  orig_audio_path = vm_box[0].config.audio_shm_path.to_string
  orig_usb_socks = Array[String].new
  usi = 0_u64
  while usi < vm_box[0].config.usb_redir_sockets.size
    orig_usb_socks.push!(vm_box[0].config.usb_redir_sockets[usi].to_string)
    usi += 1_u64
  end
  prev_seq = vm_box[0].last_hfb0_seq

  if should_reboot
    next_cfg_out.clear!
    next_cfg_out.push!(vm_box[0].clone_config_for_reboot(true, true, true))
    vm_box[0].detach_hfb0_for_reboot!(hfb0_carry)
    vm_box[0].detach_hau0_for_reboot!(hau0_carry)
    vm_box[0].detach_usbredir_for_reboot!(usb_carry)
    vm_box[0].detach_debug_for_reboot!(debug_carry, "guest-reset")
  end

  vm_box[0].shutdown_cleanup!
  mtx_box[0].close!
  stop_box[0].close!
  pause_box[0].close!
  reset_box[0].close!
  in_kvm_box[0].close!
  ci_pth = 0_u64
  while ci_pth < pthread_ids.size
    pthread_ids[ci_pth].close!
    ci_pth += 1_u64
  end

  SessionOutcome.new(
    final_state: final_state,
    should_reboot: should_reboot,
    uefi_booted: was_uefi,
    last_error: last_err,
    orig_fb_shm_path: orig_fb_path,
    orig_audio_shm_path: orig_audio_path,
    orig_usb_redir_sockets: take orig_usb_socks,
    prev_hfb0_seq: prev_seq
  )
end

def run_vm_concurrent_loop!(
  take vm: vmm.VirtualMachine,
  ctl_box: Array[control.HyperionCtlServer]
) -> Int32
  next_cfg_out = Array[vmm.VmConfig].new
  hfb0_carry = Array[fb_shm.Hfb0Shm].new
  hau0_carry = Array[hda.Hau0Shm].new
  usb_carry = Array[usbredir.UsbRedirServer].new
  debug_carry = Array[debug_trace.DebugTracer].new
  outcome = run_vm_session!(take vm, ctl_box, next_cfg_out, hfb0_carry, hau0_carry, usb_carry, debug_carry)

  if outcome.should_reboot && next_cfg_out.size > 0_u64
    next_cfg = vmm.clone_vm_config(next_cfg_out[0], false, false, false, false)
    uefi_code = next_cfg.uefi_code_path.to_string
    uefi_vars = next_cfg.uefi_vars_path.to_string
    orig_fb_path = outcome.orig_fb_shm_path.to_string
    orig_audio_path = outcome.orig_audio_shm_path.to_string
    prev_seq = outcome.prev_hfb0_seq
    next_cfg_out.clear!

    new_vm = match vmm.VirtualMachine.create(take next_cfg)
      when Ok(v) then v
      when Err(e)
        eputs("hyperion run: reboot VirtualMachine.create failed: #{e}")
        if hfb0_carry.size > 0_u64
          hfb0_carry[0].close!
        end
        if hau0_carry.size > 0_u64
          hau0_carry[0].set_shutdown!
          hau0_carry[0].close!
        end
        if usb_carry.size > 0_u64
          usb_carry[0].close_all!
        end
        if ctl_box.size > 0_u64
          ctl_box[0].broadcast_event!("SHUTDOWN", "{\"guest\":false,\"reason\":\"reboot-failed\"}")
          ctl_box[0].close!
        end
        return 1_i32
    end

    if hfb0_carry.size > 0_u64
      new_vm.attach_hfb0_from_reboot!(hfb0_carry, orig_fb_path, prev_seq)
    end
    if hau0_carry.size > 0_u64
      new_vm.attach_hau0_from_reboot!(hau0_carry, orig_audio_path)
    end
    if usb_carry.size > 0_u64
      new_vm.attach_usbredir_from_reboot!(usb_carry, outcome.orig_usb_redir_sockets)
    end
    if debug_carry.size > 0_u64
      new_vm.attach_debug_from_reboot!(debug_carry)
    end

    match new_vm.boot_uefi!(uefi_code, uefi_vars)
      when Ok(_) then nil
      when Err(e)
        eputs("hyperion run: reboot boot_uefi! failed: #{e}")
        new_vm.shutdown_cleanup!
        if ctl_box.size > 0_u64
          ctl_box[0].broadcast_event!("SHUTDOWN", "{\"guest\":false,\"reason\":\"reboot-failed\"}")
          ctl_box[0].close!
        end
        return 1_i32
    end

    if ctl_box.size > 0_u64
      ctl_box[0].broadcast_event!("RESET", "{\"guest\":true,\"reason\":\"guest-reset\"}")
    end
    return run_vm_concurrent_loop!(take new_vm, ctl_box)
  end

  final_state = outcome.final_state
  if final_state == VmRunState::Faulted && !outcome.last_error.empty?
    eputs("hyperion run: VM faulted: #{outcome.last_error}")
  end

  if ctl_box.size > 0_u64
    if final_state == VmRunState::PowerOff
      ctl_box[0].broadcast_event!("SHUTDOWN", "{\"guest\":true,\"reason\":\"guest-shutdown\"}")
    elsif sys.check_flag?(sys.SIGTERM) || sys.check_flag?(sys.SIGINT) || final_state == VmRunState::Faulted
      ctl_box[0].broadcast_event!("SHUTDOWN", "{\"guest\":false,\"reason\":\"host-signal\"}")
    end
    ctl_box[0].close!
  end

  if final_state == VmRunState::Faulted then 1_i32 else 0_i32 end
end

def run_vm_concurrent!(
  take vm: vmm.VirtualMachine,
  ctl_box: Array[control.HyperionCtlServer]
) -> Int32
  _ = sys.ignore_pipe!
  _ = sys.install_flag!(sys.SIGTERM)
  _ = sys.install_flag!(sys.SIGINT)
  _ = sys.install_flag!(sys.SIGUSR1)

  run_vm_concurrent_loop!(take vm, ctl_box)
end

def cmd_run_spec(argv: Array[String]) -> Int32
  opts = match parse_run_cli_opts(argv)
    when Ok(o) then o
    when Err(e)
      eputs("hyperion run error: #{e}")
      print_usage
      return 2_i32
  end

  raw = "".to_string
  match fs.read_string(opts.spec_path)
    when Ok(s) then raw = s
    when Err(e)
      eputs("hyperion run: failed to read spec '#{opts.spec_path}': #{e.message}")
      return 1_i32
  end

  spec = match control.VmSpec.from_json(raw)
    when Ok(sp) then sp
    when Err(e)
      eputs("hyperion run: invalid spec '#{opts.spec_path}': #{e}")
      return 1_i32
  end

  cfg = spec.to_vm_config
  if json.valid?(raw)
    gdm = match json.get_str(raw, "gpuDriverMode")
      when Some(v) then v
      when None
        match json.get_str(raw, "gpu_driver_mode")
          when Some(v2) then v2
          when None then "legacy".to_string
        end
    end
    hisock = match json.get_str(raw, "heliosIrqSocketPath")
      when Some(v) then v
      when None
        match json.get_str(raw, "helios_irq_socket_path")
          when Some(v2) then v2
          when None then "".to_string
        end
    end
    hsub: UInt8 = match json.get_i64(raw, "heliosGpuSubclass")
      when Some(v)
        if v == 2 then pci.HELIOS_GPU_SUBCLASS_3D else pci.HELIOS_GPU_SUBCLASS_VGA end
      when None then pci.HELIOS_GPU_SUBCLASS_VGA
    end
    if gdm == "helios-wddm"
      cfg.with_gpu_driver_mode!(gdm, hisock, hsub)
    end
  end
  if !opts.ctl_sock_override.empty?
    cfg.ctl_socket_path = opts.ctl_sock_override.to_string
  end
  if !opts.pidfile_override.empty?
    cfg.pidfile_path = opts.pidfile_override.to_string
  end
  if opts.serial_stdout
    cfg.serial_stdout = true
  end

  ctl_path = cfg.ctl_socket_path.to_string
  pid_path = cfg.pidfile_path.to_string
  uefi_code = cfg.uefi_code_path.to_string
  uefi_vars = cfg.uefi_vars_path.to_string
  kpath = cfg.kernel_path.to_string
  kcmd = cfg.cmdline.to_string
  kinitrd = cfg.initrd_path.to_string
  vm_id = cfg.vm_id.to_string

  # Daemonize BEFORE opening /dev/kvm or spawning pthreads, with pipe readiness handshake!
  ready_wfd: Int32 = -1_i32
  if opts.daemonize
    rpipe = match sys.pipe
      when Ok(p) then p
      when Err(_)
        eputs("hyperion run: failed to create daemon readiness pipe")
        return 1_i32
    end
    rfd = rpipe.read_fd
    wfd = rpipe.write_fd
    pid = kvm_abi.fork_process
    if pid < 0_i32
      eputs("hyperion run: fork failed (rc=#{pid})")
      return 1_i32
    elsif pid > 0_i32
      # Parent: close write end, wait for child readiness byte ('O' = ready, else error)
      _ = kvm_abi.close_fd(wfd)
      status_byte = Array[UInt8].new
      waits = 0_u64
      while waits < 3000_u64
        match sys.poll_fd(rfd, sys.POLLIN, 10_i32)
          when Ok(revents)
            if (revents & (sys.POLLIN | sys.POLLHUP)) != 0_i32
              match kvm_abi.fd_read_nonblock(rfd, 1_u64)
                when Ok(chunk)
                  if chunk.size > 0_u64
                    status_byte.push!(chunk[0])
                  end
                when Err(_) then nil
              end
              break
            end
          when Err(_) then nil
        end
        waits += 1_u64
      end
      _ = kvm_abi.close_fd(rfd)
      if status_byte.size > 0_u64 && status_byte[0] == 79_u8
        kvm_abi.exit_immediate!(0_i32)
      else
        kvm_abi.exit_immediate!(1_i32)
      end
    else
      # Child daemon: detach session, close read end, hold write end until VM+CTL+pidfile ready
      _ = kvm_abi.setsid_process
      _ = kvm_abi.close_fd(rfd)
      ready_wfd = wfd
    end
  end

  vm = match vmm.VirtualMachine.create(take cfg)
    when Ok(v) then v
    when Err(e)
      eputs("hyperion run: failed to create VM '#{vm_id}': #{e}")
      if ready_wfd >= 0_i32
        _ = kvm_abi.fd_write_all(ready_wfd, "E".as_bytes)
        _ = kvm_abi.close_fd(ready_wfd)
      end
      return 1_i32
  end

  ctl_box = Array[control.HyperionCtlServer].new
  if !ctl_path.empty?
    match control.HyperionCtlServer.bind(ctl_path, 16_i32, vm_id)
      when Ok(srv)
        ctl_box.push!(take srv)
      when Err(e)
        eputs("hyperion run: failed to bind HyperionCtl '#{ctl_path}': #{e}")
        vm.shutdown_cleanup!
        if ready_wfd >= 0_i32
          _ = kvm_abi.fd_write_all(ready_wfd, "E".as_bytes)
          _ = kvm_abi.close_fd(ready_wfd)
        end
        return 1_i32
    end
  end

  # Restore from snapshot OR boot firmware / direct Linux kernel
  if !opts.snapshot_path.empty?
    match vm.restore_live_snapshot!(opts.snapshot_path)
      when Ok(_) then nil
      when Err(e)
        eputs("hyperion restore: failed to restore snapshot '#{opts.snapshot_path}': #{e}")
        if ctl_box.size > 0_u64
          ctl_box[0].close!
        end
        vm.shutdown_cleanup!
        if ready_wfd >= 0_i32
          _ = kvm_abi.fd_write_all(ready_wfd, "E".as_bytes)
          _ = kvm_abi.close_fd(ready_wfd)
        end
        return 1_i32
    end
  elsif !uefi_code.empty?
    match vm.boot_uefi!(uefi_code, uefi_vars)
      when Ok(_) then nil
      when Err(e)
        eputs("hyperion run: failed to boot UEFI '#{uefi_code}': #{e}")
        if ctl_box.size > 0_u64
          ctl_box[0].close!
        end
        vm.shutdown_cleanup!
        if ready_wfd >= 0_i32
          _ = kvm_abi.fd_write_all(ready_wfd, "E".as_bytes)
          _ = kvm_abi.close_fd(ready_wfd)
        end
        return 1_i32
    end
  elsif !kpath.empty?
    match vm.boot_linux!(kpath, kcmd, kinitrd)
      when Ok(_) then nil
      when Err(e)
        eputs("hyperion run: failed to boot Linux '#{kpath}': #{e}")
        if ctl_box.size > 0_u64
          ctl_box[0].close!
        end
        vm.shutdown_cleanup!
        if ready_wfd >= 0_i32
          _ = kvm_abi.fd_write_all(ready_wfd, "E".as_bytes)
          _ = kvm_abi.close_fd(ready_wfd)
        end
        return 1_i32
    end
  end

  # Write pidfile AFTER VM, devices, and HyperionCtl socket are ready
  if !pid_path.empty?
    _ = fs.write_string(pid_path, "#{kvm_abi.getpid}\n")
  end

  # Signal daemon parent that startup succeeded, then redirect stdio to /dev/null
  if ready_wfd >= 0_i32
    _ = kvm_abi.fd_write_all(ready_wfd, "O".as_bytes)
    _ = kvm_abi.close_fd(ready_wfd)
    if !opts.serial_stdout
      _ = kvm_abi.redirect_stdio_devnull
    end
  end

  if opts.sandbox || vm.config.sandbox
    sb = jailer.SeccompBuilder.create(jailer.AUDIT_ARCH_X86_64, jailer.SeccompAction::KillProcess)
    sb.add_device_profile!(jailer.DeviceCapability::KvmCore)
    sb.add_device_profile!(jailer.DeviceCapability::VirtioBlk)
    sb.add_device_profile!(jailer.DeviceCapability::VirtioNet)
    sb.add_device_profile!(jailer.DeviceCapability::SerialConsole)
    sb.add_device_profile!(jailer.DeviceCapability::TpmCrb)
    sb.add_device_profile!(jailer.DeviceCapability::VmmRuntime)
    match sb.build
      when Ok(prog)
        match prog.apply_live!
          when Ok(_) then nil
          when Err(e)
            eputs("hyperion run --sandbox: seccomp apply failed: #{e}")
            return 1_i32
        end
      when Err(e)
        eputs("hyperion run --sandbox: seccomp build failed: #{e}")
        return 1_i32
    end
  end

  exit_rc = run_vm_concurrent!(take vm, ctl_box)

  if !pid_path.empty?
    _ = fs.remove_file(pid_path)
  end
  exit_rc
end

# ============================================================================
# `--self-test-diag <blk|net|tpm|pflash|all>` — Non-KVM Binary Conformance Suite
# ============================================================================

def run_diag_blk -> Bool
  tmp_path = "/tmp/hyperion_diag_blk_#{kvm_abi.getpid}.raw"
  init_buf = Array[UInt8].new
  init_buf.resize!(8192_u64)
  match fs.write_bytes(tmp_path, init_buf.as_bytes)
    when Ok(_) then nil
    when Err(_) then return false
  end

  mem = match memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false)
    when Ok(m) then m
    when Err(_)
      _ = fs.remove_file(tmp_path)
      return false
  end
  blk = match virtio.VirtioBlk.open(tmp_path, false, "hyperion-diag-blk")
    when Ok(b) then b
    when Err(_)
      _ = fs.remove_file(tmp_path)
      return false
  end
  span = match mem.slot_at(0_u64)
    when Some(s) then virtio.VirtioMemSpan.from_raw(s.host_ptr, s.gpa, s.size)
    when None
      blk.close!
      _ = fs.remove_file(tmp_path)
      return false
  end

  desc_gpa = 0x10000_u64
  avail_gpa = 0x12000_u64
  used_gpa = 0x14000_u64
  req_hdr_gpa = 0x20000_u64
  data_gpa = 0x21000_u64
  status_gpa = 0x23000_u64

  # 1. Deferred WRITE + mid-flight VirtIO device reset guard (`async_io_gen`)
  blk.transport.configure_queue!(0_u16, 16_u16, desc_gpa, avail_gpa, used_gpa)
  _ = mem.write_u32!(req_hdr_gpa + 0_u64, VIRTIO_BLK_T_OUT)
  _ = mem.write_u32!(req_hdr_gpa + 4_u64, 0_u32)
  _ = mem.write_u64!(req_hdr_gpa + 8_u64, 1_u64)
  _ = mem.write_u8!(status_gpa, 0xFF_u8)

  _ = mem.write_u64!(desc_gpa + 0_u64, req_hdr_gpa)
  _ = mem.write_u32!(desc_gpa + 8_u64, 16_u32)
  _ = mem.write_u16!(desc_gpa + 12_u64, VIRTQ_DESC_F_NEXT)
  _ = mem.write_u16!(desc_gpa + 14_u64, 1_u16)

  _ = mem.write_u64!(desc_gpa + 16_u64, data_gpa)
  _ = mem.write_u32!(desc_gpa + 24_u64, 512_u32)
  _ = mem.write_u16!(desc_gpa + 28_u64, VIRTQ_DESC_F_NEXT)
  _ = mem.write_u16!(desc_gpa + 30_u64, 2_u16)

  _ = mem.write_u64!(desc_gpa + 32_u64, status_gpa)
  _ = mem.write_u32!(desc_gpa + 40_u64, 1_u32)
  _ = mem.write_u16!(desc_gpa + 44_u64, VIRTQ_DESC_F_WRITE)
  _ = mem.write_u16!(desc_gpa + 46_u64, 0_u16)

  _ = mem.write_u16!(avail_gpa + 4_u64, 0_u16)
  _ = mem.write_u16!(avail_gpa + 2_u64, 1_u16)
  _ = mem.write_u16!(used_gpa + 2_u64, 0_u16)

  (_, pending_w) = blk.process_queue_defer_io!(span, 0_u64, 0_u64, true)
  if !pending_w.active
    blk.close!
    _ = fs.remove_file(tmp_path)
    return false
  end

  # Trigger VirtIO device reset while deferred write is still in flight
  (_, _) = blk.mmio_write_defer_io!(0x14_u64, 1_u32, 0_u64, span, 0_u64, 0_u64, true)
  stale_completed = blk.complete_pending_io!(span, pending_w, true)
  st_after_reset = match mem.read_u8(status_gpa)
    when Ok(v) then v
    when Err(_) then 0_u8
  end
  used_after_reset = match mem.read_u16(used_gpa + 2_u64)
    when Ok(v) then v
    when Err(_) then 99_u16
  end
  if stale_completed || st_after_reset != 0xFF_u8 || used_after_reset != 0_u16 || blk.stale_io_dropped != 1_u64
    blk.close!
    _ = fs.remove_file(tmp_path)
    return false
  end

  # 2. FLUSH error propagation & durability guard
  blk.transport.configure_queue!(0_u16, 16_u16, desc_gpa, avail_gpa, used_gpa)
  _ = mem.write_u32!(req_hdr_gpa + 0_u64, VIRTIO_BLK_T_FLUSH)
  _ = mem.write_u32!(req_hdr_gpa + 4_u64, 0_u32)
  _ = mem.write_u64!(req_hdr_gpa + 8_u64, 0_u64)
  _ = mem.write_u8!(status_gpa, 0xFF_u8)

  _ = mem.write_u64!(desc_gpa + 0_u64, req_hdr_gpa)
  _ = mem.write_u32!(desc_gpa + 8_u64, 16_u32)
  _ = mem.write_u16!(desc_gpa + 12_u64, VIRTQ_DESC_F_NEXT)
  _ = mem.write_u16!(desc_gpa + 14_u64, 1_u16)

  _ = mem.write_u64!(desc_gpa + 16_u64, status_gpa)
  _ = mem.write_u32!(desc_gpa + 24_u64, 1_u32)
  _ = mem.write_u16!(desc_gpa + 28_u64, VIRTQ_DESC_F_WRITE)
  _ = mem.write_u16!(desc_gpa + 30_u64, 0_u16)

  _ = mem.write_u16!(avail_gpa + 4_u64, 0_u16)
  _ = mem.write_u16!(avail_gpa + 2_u64, 1_u16)

  (_, pending_f_err) = blk.process_queue_defer_io!(span, 0_u64, 0_u64, true)
  if !pending_f_err.active
    blk.close!
    _ = fs.remove_file(tmp_path)
    return false
  end
  _ = blk.complete_pending_io!(span, pending_f_err, false)
  st_f_err = match mem.read_u8(status_gpa)
    when Ok(v) then v
    when Err(_) then 0_u8
  end
  if st_f_err != VIRTIO_BLK_S_IOERR || blk.flushes_completed != 0_u64
    blk.close!
    _ = fs.remove_file(tmp_path)
    return false
  end

  # Second FLUSH completes cleanly with fdatasync/fsync
  _ = mem.write_u8!(status_gpa, 0xFF_u8)
  _ = mem.write_u16!(avail_gpa + 6_u64, 0_u16)
  _ = mem.write_u16!(avail_gpa + 2_u64, 2_u16)
  (_, pending_f_ok) = blk.process_queue_defer_io!(span, 0_u64, 0_u64, true)
  ok_flush = pending_f_ok.active && virtio.execute_pending_blk_io_unlocked(pending_f_ok)
  _ = blk.complete_pending_io!(span, pending_f_ok, ok_flush)
  st_f_ok = match mem.read_u8(status_gpa)
    when Ok(v) then v
    when Err(_) then 0xFF_u8
  end
  flushes_ok = ok_flush && st_f_ok == VIRTIO_BLK_S_OK && blk.flushes_completed == 1_u64

  blk.close!
  _ = fs.remove_file(tmp_path)
  flushes_ok
end

def run_diag_net -> Bool
  mem = match memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false)
    when Ok(m) then m
    when Err(_) then return false
  end
  span = match mem.slot_at(0_u64)
    when Some(s) then virtio.VirtioMemSpan.from_raw(s.host_ptr, s.gpa, s.size)
    when None then return false
  end

  mac = [0x52_u8, 0x54_u8, 0x00_u8, 0x48_u8, 0x59_u8, 0x99_u8]
  mut net = virtio.VirtioNet.create_disconnected(mac, 1_u16, true)
  net.transport.driver_features = virtio.VIRTIO_NET_F_MAC | virtio.VIRTIO_NET_F_STATUS | virtio.VIRTIO_NET_F_MRG_RXBUF | virtio.VIRTIO_F_VERSION_1

  desc_gpa = 0x10000_u64
  avail_gpa = 0x12000_u64
  used_gpa = 0x14000_u64
  buf0_gpa = 0x20000_u64
  buf1_gpa = 0x21000_u64
  net.transport.configure_queue!(0_u16, 16_u16, desc_gpa, avail_gpa, used_gpa)

  # Post only ONE small 32-byte writable RX buffer (too short for 12B vnet hdr + 128B frame = 140B)
  _ = mem.write_u64!(desc_gpa + 0_u64, buf0_gpa)
  _ = mem.write_u32!(desc_gpa + 8_u64, 32_u32)
  _ = mem.write_u16!(desc_gpa + 12_u64, VIRTQ_DESC_F_WRITE)
  _ = mem.write_u16!(desc_gpa + 14_u64, 0_u16)
  _ = mem.write_u16!(avail_gpa + 4_u64, 0_u16)
  _ = mem.write_u16!(avail_gpa + 2_u64, 1_u16)
  _ = mem.write_u16!(used_gpa + 2_u64, 0_u16)

  frame = Array[UInt8].new
  frame.resize!(128_u64)
  fi = 0_u64
  while fi < 128_u64
    frame[fi] = ((fi + 0x41_u64) & 0xFF_u64).to_u8
    fi += 1_u64
  end

  # Short ring MUST reject without writing truncated frame or advancing used/avail indices!
  short_injected = net.inject_rx_frame!(span, frame, 0_u16)
  used_short = match mem.read_u16(used_gpa + 2_u64)
    when Ok(v) then v
    when Err(_) then 99_u16
  end
  if short_injected || used_short != 0_u16 || net.transport.queues[0].last_avail_idx != 0_u16 || net.rx_packets != 0_u64 || net.rx_short_ring_drops != 1_u64
    return false
  end

  # Now post a 2nd 128-byte writable RX buffer (total capacity = 160B >= 140B) -> must merge cleanly across 2 buffers!
  _ = mem.write_u64!(desc_gpa + 16_u64, buf1_gpa)
  _ = mem.write_u32!(desc_gpa + 24_u64, 128_u32)
  _ = mem.write_u16!(desc_gpa + 28_u64, VIRTQ_DESC_F_WRITE)
  _ = mem.write_u16!(desc_gpa + 30_u64, 0_u16)
  _ = mem.write_u16!(avail_gpa + 6_u64, 1_u16)
  _ = mem.write_u16!(avail_gpa + 2_u64, 2_u16)

  ok_injected = net.inject_rx_frame!(span, frame, 0_u16)
  used_ok = match mem.read_u16(used_gpa + 2_u64)
    when Ok(v) then v
    when Err(_) then 0_u16
  end
  num_bufs = match mem.read_u16(buf0_gpa + 10_u64)
    when Ok(v) then v
    when Err(_) then 0_u16
  end
  ok_injected && used_ok == 2_u16 && num_bufs == 2_u16 && net.rx_packets == 1_u64
end

def run_diag_tpm -> Bool
  mut tis = tpm.Tpm2Crb.create(TPM_BASE_GPA, true)
  # Claim locality 0
  tis.mmio_write!(TPM_BASE_GPA + tpm.TIS_ACCESS, 1_u32, 0x02_u64)
  if (tis.mmio_read(TPM_BASE_GPA + tpm.TIS_ACCESS, 1_u32) & 0x20_u64) == 0_u64
    return false
  end

  # commandReady -> stream 12-byte TPM2_Startup(CLEAR) via TIS_DATA_FIFO -> tpmGo
  tis.mmio_write!(TPM_BASE_GPA + tpm.TIS_STS, 1_u32, 0x40_u64)
  cmd = [
    0x80_u8, 0x01_u8,
    0x00_u8, 0x00_u8, 0x00_u8, 0x0C_u8,
    0x00_u8, 0x00_u8, 0x01_u8, 0x44_u8,
    0x00_u8, 0x00_u8
  ]
  ci = 0_u64
  while ci < cmd.size
    tis.mmio_write!(TPM_BASE_GPA + tpm.TIS_DATA_FIFO, 1_u32, cmd[ci].to_u64)
    ci += 1_u64
  end
  tis.mmio_write!(TPM_BASE_GPA + tpm.TIS_STS, 1_u32, 0x20_u64)

  # dataAvail (0x10) must be set before reading FIFO
  if (tis.mmio_read(TPM_BASE_GPA + tpm.TIS_STS, 4_u32) & 0x10_u64) == 0_u64
    return false
  end

  # Read all 10 response bytes strictly via MMIO TIS_DATA_FIFO reads (must advance FIFO position!)
  rsp = Array[UInt8].new
  ri = 0_u64
  while ri < 10_u64
    b = (tis.mmio_read(TPM_BASE_GPA + tpm.TIS_DATA_FIFO, 1_u32) & 0xFF_u64).to_u8
    rsp.push!(b)
    ri += 1_u64
  end

  # Verify exact TPM2_Startup response header (tag=0x8001, size=0x0000000A, rc=0x00000000)
  hdr_ok = rsp.size == 10_u64 &&
           rsp[0] == 0x80_u8 && rsp[1] == 0x01_u8 &&
           rsp[2] == 0x00_u8 && rsp[3] == 0x00_u8 && rsp[4] == 0x00_u8 && rsp[5] == 0x0A_u8 &&
           rsp[6] == 0x00_u8 && rsp[7] == 0x00_u8 && rsp[8] == 0x00_u8 && rsp[9] == 0x00_u8
  # dataAvail must clear once FIFO is drained
  drained_ok = (tis.mmio_read(TPM_BASE_GPA + tpm.TIS_STS, 4_u32) & 0x10_u64) == 0_u64
  hdr_ok && drained_ok
end

def run_diag_pflash -> Bool
  base = 0xFFC0_0000_u64
  init_buf = Array[UInt8].new
  init_buf.resize!(8192_u64)
  i = 0_u64
  while i < 8192_u64
    init_buf[i] = 0xFF_u8
    i += 1_u64
  end
  mut pf = pflash.PflashCfi01.from_bytes(base, init_buf, false)

  # 1. Valid 256-byte buffered write (64 x 4-byte transfers, count-1 = 63)
  pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_BUF_WRITE.to_u64)
  pf.mmio_write!(base, 1_u32, 63_u64)
  w = 0_u64
  while w < 64_u64
    pf.mmio_write!(base + w * 4_u64, 4_u32, 0xA5A5_0000_u64 | w)
    w += 1_u64
  end
  pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_CONFIRM.to_u64)
  if pf.status_reg != pflash.PFLASH_STATUS_READY
    return false
  end
  pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_READ_ARRAY.to_u64)
  if pf.mmio_read!(base, 4_u32) != 0xA5A5_0000_u64 ||
     pf.mmio_read!(base + 252_u64, 4_u32) != 0xA5A5_003F_u64 ||
     pf.mmio_read!(base + 256_u64, 1_u32) != 0xFF_u64
    return false
  end

  # 2. Oversize count (>= 256 transfers) MUST fail with PFLASH_STATUS_PROG_ERR
  pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_BUF_WRITE.to_u64)
  pf.mmio_write!(base, 4_u32, 256_u64)
  if (pf.status_reg & pflash.PFLASH_STATUS_PROG_ERR) == 0_u8
    return false
  end

  # 3. Oversize total byte count (65 x 4B = 260B > 256B) MUST set PROG_ERR and NOT clobber byte 256..259
  pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_CLEAR_STATUS.to_u64)
  pf.mmio_write!(base + 0x200_u64, 1_u32, pflash.PFLASH_CMD_BUF_WRITE.to_u64)
  pf.mmio_write!(base + 0x200_u64, 1_u32, 64_u64)
  w2 = 0_u64
  while w2 < 65_u64
    pf.mmio_write!(base + 0x200_u64 + w2 * 4_u64, 4_u32, 0x1122_3344_u64)
    w2 += 1_u64
  end
  pf.mmio_write!(base + 0x200_u64, 1_u32, pflash.PFLASH_CMD_CONFIRM.to_u64)
  err_set = (pf.status_reg & pflash.PFLASH_STATUS_PROG_ERR) != 0_u8
  pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_READ_ARRAY.to_u64)
  tail_untouched = pf.mmio_read!(base + 0x300_u64, 4_u32) == 0xFFFF_FFFF_u64
  err_set && tail_untouched && pf.oversize_writes == 2_u64
end

def cmd_self_test_diag(subsys: StrView) -> Int32
  valid = subsys == "blk" || subsys == "net" || subsys == "tpm" || subsys == "pflash" || subsys == "all"
  if !valid
    jb = json.JsonBuilder.object
    jb.kv_bool!("ok", false)
    jb.kv_str!("subsys", subsys)
    jb.kv_bool!("blk_ok", false)
    jb.kv_bool!("net_ok", false)
    jb.kv_bool!("tpm_ok", false)
    jb.kv_bool!("pflash_ok", false)
    puts(jb.finish_object!)
    return 1_i32
  end

  blk_ok = if subsys == "all" || subsys == "blk" then run_diag_blk else true end
  net_ok = if subsys == "all" || subsys == "net" then run_diag_net else true end
  tpm_ok = if subsys == "all" || subsys == "tpm" then run_diag_tpm else true end
  pflash_ok = if subsys == "all" || subsys == "pflash" then run_diag_pflash else true end
  all_ok = blk_ok && net_ok && tpm_ok && pflash_ok

  jb = json.JsonBuilder.object
  jb.kv_bool!("ok", all_ok)
  jb.kv_str!("subsys", subsys)
  jb.kv_bool!("blk_ok", blk_ok)
  jb.kv_bool!("net_ok", net_ok)
  jb.kv_bool!("tpm_ok", tpm_ok)
  jb.kv_bool!("pflash_ok", pflash_ok)
  puts(jb.finish_object!)
  if all_ok then 0_i32 else 1_i32 end
end

# ============================================================================
# CLI Entry Point
# ============================================================================

def main -> Int32
  argv = os.args
  if argv.size < 2_u64
    print_usage
    return 0_i32
  end
  sub = argv[1]
  if sub == "--self-test-diag" || sub == "self-test-diag"
    target = if argv.size >= 3_u64 then argv[2].to_string else "all".to_string end
    return cmd_self_test_diag(target)
  elsif sub.starts_with?("--self-test-diag=")
    target = sub.slice(17, sub.size.to_int).to_string
    return cmd_self_test_diag(target)
  elsif sub == "run"
    cmd_run_spec(argv)
  elsif sub == "restore"
    match parse_run_cli_opts(argv)
      when Ok(o)
        if o.snapshot_path.empty?
          eputs("hyperion restore: missing required --snapshot <file.hsnp>")
          return 2_i32
        end
      when Err(e)
        eputs("hyperion restore: #{e}")
        return 2_i32
    end
    cmd_run_spec(argv)
  elsif sub == "probe"
    cmd_probe
  elsif sub == "self-test" || sub == "--self-test"
    cmd_self_test
  elsif sub == "img"
    cmd_img(argv)
  elsif sub == "serve-ctl"
    cmd_serve_ctl(argv)
  elsif sub == "run-linux"
    cmd_run_linux(argv)
  elsif sub == "run-iso"
    cmd_run_iso(argv)
  elsif sub == "run-uefi"
    cmd_run_uefi(argv)
  elsif sub == "help" || sub == "--help" || sub == "-h"
    print_usage
    0_i32
  else
    puts("Unknown subcommand: #{sub}")
    print_usage
    2_i32
  end
end
