# Hyperion RSpec Suite — Live Linux Boot, ISO-9660 Boot & Full VMM Lifecycle on `/dev/kvm`
#
# Executes real guest Linux boot flows and full VirtualMachine lifecycle operations on `/dev/kvm`:
#   - Live Linux Boot Protocol v2.15 bzImage boot with cmdline & initrd -> 64-bit guest execution + ACPI S5
#   - Live ISO-9660 + Rock Ridge direct boot (`vm.boot_iso!`) -> 64-bit guest execution + ACPI S5
#   - Live VirtualMachine HyperionCtl command matrix (pause, resume, balloon, block_list, media eject/insert, display resize, stats, input)
#   - Seamless HFB0 framebuffer + HAU0 audio reboot handoff across VM replacement + UEFI warm reset

module HyperionKvmE2eSpec

import std.test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.fb_shm as fb_shm
import src.hda as hda
import src.boot as boot
import src.vmm as vmm
import src.control as control
import hyperion_spec_helpers as helpers

def emit_pio_str!(mut code: Array[UInt8], text: StrView)
  bs = text.as_bytes
  i = 0_u64
  while i < bs.size
    code.push!(0xB0_u8)
    code.push!(bs[i])
    code.push!(0xEE_u8)
    i += 1_u64
  end
end

# Synthetic 64-bit Linux kernel payload whose 64-bit entry at +0x200:
#   - reads boot_params->type_of_loader ([rsi + 0x210]) into r12d
#   - reads boot_params->e820_entries   ([rsi + 0x1E8]) into r13d
#   - writes "LINUX-BOOT-OK\n" to COM1 (0x3F8)
#   - writes 0x3400 to ACPI PM1a_CNT (0x604) to trigger clean ACPI S5 poweroff
def build_executable_linux_payload -> Array[UInt8]
  payload = Array[UInt8].new
  payload.resize!(512_u64)

  # movzx r12d, byte ptr [rsi + 0x210]
  payload.push!(0x44_u8); payload.push!(0x0F_u8); payload.push!(0xB6_u8); payload.push!(0xA6_u8)
  payload.push!(0x10_u8); payload.push!(0x02_u8); payload.push!(0x00_u8); payload.push!(0x00_u8)

  # movzx r13d, byte ptr [rsi + 0x1E8]
  payload.push!(0x44_u8); payload.push!(0x0F_u8); payload.push!(0xB6_u8); payload.push!(0xAE_u8)
  payload.push!(0xE8_u8); payload.push!(0x01_u8); payload.push!(0x00_u8); payload.push!(0x00_u8)

  # mov dx, 0x03F8
  payload.push!(0x66_u8); payload.push!(0xBA_u8); payload.push!(0xF8_u8); payload.push!(0x03_u8)
  emit_pio_str!(mut payload, "LINUX-BOOT-OK\n")

  # mov dx, 0x0604; mov ax, 0x3400; out dx, ax; hlt
  payload.push!(0x66_u8); payload.push!(0xBA_u8); payload.push!(0x04_u8); payload.push!(0x06_u8)
  payload.push!(0x66_u8); payload.push!(0xB8_u8); payload.push!(0x00_u8); payload.push!(0x34_u8)
  payload.push!(0x66_u8); payload.push!(0xEF_u8)
  payload.push!(0xF4_u8)
  payload
end

#[cfg(test)]
describe "Live Linux bzImage & ISO-9660 Boot Loader Execution on /dev/kvm" do
  it "loads and executes a synthetic Linux Boot Protocol v2.15 bzImage with cmdline and initrd" do
    k_path = "/tmp/hyperion_e2e_vmlinuz"
    i_path = "/tmp/hyperion_e2e_initrd"
    bz = helpers.build_synthetic_bzimage(build_executable_linux_payload, 4_u8, 0x020F_u16)
    _ = fs.write_bytes(k_path, bz.as_bytes)
    initrd_text = "HYPERION-INITRD-E2E-PAYLOAD"
    _ = fs.write_bytes(i_path, initrd_text.as_bytes)

    cfg = vmm.VmConfig.new_default("kvm-linux-boot", 1_u32, 64_u64)
    cfg.serial_stdout = false
    vm = ok!(vmm.VirtualMachine.create(take cfg))

    cmdline = "console=ttyS0 quiet hyperion=1"
    boot_res = ok!(vm.boot_linux!(k_path, cmdline, i_path))
    expect(boot_res.boot_params_gpa).to_eq(boot.BOOT_PARAMS_GPA)
    expect(boot_res.cmdline_gpa).to_eq(boot.CMDLINE_GPA)
    expect(boot_res.protocol_version.to_u64).to_eq(0x020F_u64)
    expect(boot_res.initrd_size).to_eq(initrd_text.bytesize)
    expect(boot_res.initrd_gpa >= 0x0100_0000_u64).to_be_true

    cmd_ram = ok!(vm.mem.read_bytes(boot.CMDLINE_GPA, cmdline.bytesize))
    expect(helpers.arr_to_str(cmd_ram)).to_eq(cmdline)
    initrd_ram = ok!(vm.mem.read_bytes(boot_res.initrd_gpa, initrd_text.bytesize))
    expect(helpers.arr_to_str(initrd_ram)).to_eq(initrd_text)

    st = match vm.run_loop!(256_u64)
      when Ok(s) then s
      when Err(_) then vmm.VmRunState::Stopped
    end
    expect(st == vmm.VmRunState::PowerOff).to_be_true
    expect(vm.serial.output_string).to_eq("LINUX-BOOT-OK\n")

    regs = match vm.vcpus[0].get_regs
      when Ok(r) then r
      when Err(_) then kvm_abi.zero_regs
    end
    expect(regs.r12).to_eq(boot.LINUX_LOADER_HYPERION.to_u64)
    expect(regs.r13 >= 4_u64).to_be_true

    vm.shutdown_cleanup!
    _ = fs.remove_file(k_path)
    _ = fs.remove_file(i_path)
  end

  it "boots and executes a synthetic Linux kernel directly from an ISO-9660 + Rock Ridge image" do
    iso_path = "/tmp/hyperion_e2e_boot.iso"
    bz = helpers.build_synthetic_bzimage(build_executable_linux_payload, 4_u8, 0x020F_u16)
    initrd = helpers.str_to_arr("ISO-INITRD-E2E-DATA")
    helpers.ok_unit!(helpers.create_synthetic_iso!(iso_path, bz, initrd, "ISO-BOOT-README"))

    cfg = vmm.VmConfig.new_default("kvm-iso-boot", 1_u32, 64_u64)
    cfg.serial_stdout = false
    vm = match vmm.VirtualMachine.create(take cfg)
      when Ok(v) then v
      when Err(e)
        eputs("FAIL create VM: #{e}")
        expect(false).to_be_true
        return 0
    end

    boot_res = match vm.boot_iso!(iso_path, "console=ttyS0 root=/dev/sr0")
      when Ok(r) then r
      when Err(e)
        eputs("FAIL boot_iso!: #{e}")
        expect(false).to_be_true
        return 0
    end
    expect(boot_res.initrd_size).to_eq(initrd.size)

    st = match vm.run_loop!(256_u64)
      when Ok(s) then s
      when Err(_) then vmm.VmRunState::Stopped
    end
    expect(st == vmm.VmRunState::PowerOff).to_be_true
    expect(vm.serial.output_string).to_eq("LINUX-BOOT-OK\n")

    vm.shutdown_cleanup!
    _ = fs.remove_file(iso_path)
  end
end

#[cfg(test)]
describe "Live VirtualMachine Lifecycle, Media Hot-Swap, Reboot Handoff, and Warm UEFI Reset" do
  it "exercises HyperionCtl full command matrix, CD-ROM eject/insert, HFB0/HAU0 reboot handoff, and UEFI warm reset" do
    disk_path = "/tmp/hyperion_e2e_disk.raw"
    iso1_path = "/tmp/hyperion_e2e_cd1.iso"
    iso2_path = "/tmp/hyperion_e2e_cd2.iso"
    fb_path = "/tmp/hyperion_e2e_handoff.hfb0"
    au_path = "/tmp/hyperion_e2e_handoff.hau0"
    fw_path = "/tmp/hyperion_e2e_fw.fd"

    raw_zero = Array[UInt8].new
    raw_zero.resize!(65536_u64)
    _ = fs.write_bytes(disk_path, raw_zero.as_bytes)
    dummy_k = helpers.str_to_arr("K")
    dummy_i = helpers.str_to_arr("I")
    helpers.ok_unit!(helpers.create_synthetic_iso!(iso1_path, dummy_k, dummy_i, "CD1"))
    helpers.ok_unit!(helpers.create_synthetic_iso!(iso2_path, dummy_k, dummy_i, "CD2"))
    fw_img = Array[UInt8].new
    fw_img.resize!(4096_u64)
    fw_img[0xFF0] = 0xF4_u8 # HLT at reset vector F000:FFF0
    _ = fs.write_bytes(fw_path, fw_img.as_bytes)

    cfg = vmm.VmConfig.new_default("kvm-lifecycle", 2_u32, 64_u64)
    cfg.with_q35!(true)
    cfg.serial_stdout = false
    cfg.boot_once = "cdrom".to_string
    cfg.add_disk!(disk_path, "hd0", "writeback", "virtio")
    cfg.add_cdrom!(iso1_path, "cd0")
    cfg.with_display!(1024_u32, 768_u32, fb_path)
    cfg.with_audio!(true, au_path)
    cfg.with_vsock!(77_u32)

    vm = match vmm.VirtualMachine.create(take cfg)
      when Ok(v) then v
      when Err(e)
        eputs("FAIL create lifecycle VM: #{e}")
        expect(false).to_be_true
        return 0
    end

    # Pause / Resume / Balloon / Block List via HyperionCtl
    r_pause = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"1\",\"op\":\"vm.pause\"}")
    expect("\"state\":\"paused\"" in r_pause).to_be_true
    r_resume = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"2\",\"op\":\"vm.resume\"}")
    expect("\"state\":\"running\"" in r_resume).to_be_true

    r_bset = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"3\",\"op\":\"vm.balloon\",\"target_mib\":48}")
    expect("\"target_mib\":48" in r_bset).to_be_true
    r_binfo = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"4\",\"op\":\"vm.balloon_info\"}")
    expect("\"target_mib\":48" in r_binfo).to_be_true

    r_blks = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"5\",\"op\":\"vm.block_list\"}")
    expect("hd0" in r_blks && "cd0" in r_blks).to_be_true

    # Removable CD-ROM hot-eject & hot-insert (non-removable disk must fail!)
    r_ej_bad = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"6\",\"op\":\"vm.media_eject\",\"device\":\"hd0\"}")
    expect("\"ok\":false" in r_ej_bad).to_be_true
    r_ej_ok = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"7\",\"op\":\"vm.media_eject\",\"device\":\"cd0\"}")
    expect("\"ok\":true" in r_ej_ok).to_be_true
    r_ins_ok = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"8\",\"op\":\"vm.media_insert\",\"device\":\"cd0\",\"path\":\"#{iso2_path}\"}")
    expect("\"ok\":true" in r_ins_ok).to_be_true

    # Display resize valid + invalid out-of-bounds
    r_disp_ok = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"9\",\"op\":\"vm.set_display_size\",\"width\":1280,\"height\":720}")
    expect("\"ok\":true" in r_disp_ok && "\"width\":1280" in r_disp_ok).to_be_true
    r_disp_bad = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"10\",\"op\":\"vm.set_display_size\",\"width\":16,\"height\":16}")
    expect("\"ok\":false" in r_disp_bad).to_be_true

    # Framebuffer / Audio / Stats / Input injection matrix
    r_fb = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"11\",\"op\":\"vm.framebuffer_info\"}")
    expect("\"width\":1280" in r_fb && fb_path in r_fb).to_be_true
    r_au = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"12\",\"op\":\"vm.audio_info\"}")
    expect("\"ok\":true" in r_au && au_path in r_au).to_be_true
    r_st = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"13\",\"op\":\"vm.stats\"}")
    expect("\"exits_total\":" in r_st && "\"mem_slots\":" in r_st).to_be_true

    expect("\"ok\":true" in control.handle_hyperionctl_json!(mut vm, "{\"id\":\"14\",\"op\":\"vm.inject_input\",\"kind\":\"key\",\"scancode\":30,\"pressed\":true}")).to_be_true
    expect("\"ok\":true" in control.handle_hyperionctl_json!(mut vm, "{\"id\":\"15\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_move\",\"x\":100,\"y\":200,\"absolute\":true}")).to_be_true
    expect("\"ok\":true" in control.handle_hyperionctl_json!(mut vm, "{\"id\":\"16\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_button\",\"button\":1,\"pressed\":true}")).to_be_true
    expect("\"ok\":true" in control.handle_hyperionctl_json!(mut vm, "{\"id\":\"17\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_wheel\",\"dx\":0,\"dy\":1}")).to_be_true

    # Phase 2 Debug Mode: numeric & string ID preservation on success AND errors (L6-HYP-01 / L2-CTL-01)
    r_num_ok = control.handle_hyperionctl_json!(mut vm, "{\"id\":42,\"op\":\"vm.status\"}")
    expect("\"id\":42,\"ok\":true" in r_num_ok).to_be_true
    r_num_err = control.handle_hyperionctl_json!(mut vm, "{\"id\":42,\"op\":\"vm.nonexistent\"}")
    expect("\"id\":42,\"ok\":false" in r_num_err).to_be_true
    r_str_err = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"req-bad-99\",\"op\":\"vm.nonexistent\"}")
    expect("\"id\":\"req-bad-99\",\"ok\":false" in r_str_err).to_be_true

    # Phase 2 Debug Mode: vm.debug.set_trace + DEV_KIND_VIRTIO_VSOCK MMIO write tracing (L2-VSOCK-01/02)
    r_tr_on = control.handle_hyperionctl_json!(mut vm, "{\"id\":101,\"op\":\"vm.debug.set_trace\",\"enabled\":true,\"ttl_sec\":120}")
    expect("\"id\":101,\"ok\":true" in r_tr_on && "\"enabled\":true" in r_tr_on && "\"ttl_sec\":120" in r_tr_on).to_be_true

    # Exercise DEV_KIND_VIRTIO_VSOCK BAR4 status transitions 0x00 -> 0x01 -> 0x03 -> 0x0B -> 0x0F
    vs_bar4 = vm.vsock_bar4_gpa
    expect(vs_bar4 > 0_u64).to_be_true
    vm.handle_mmio_write!(vs_bar4 + 0x14_u64, 1_u32, 0x00_u64)
    vm.handle_mmio_write!(vs_bar4 + 0x14_u64, 1_u32, 0x01_u64)
    vm.handle_mmio_write!(vs_bar4 + 0x14_u64, 1_u32, 0x03_u64)
    # Negotiate VIRTIO_F_VERSION_1 (bit 32) so FEATURES_OK (0x0B) sticks before DRIVER_OK (0x0F)
    vm.handle_mmio_write!(vs_bar4 + 0x08_u64, 4_u32, 1_u64)
    vm.handle_mmio_write!(vs_bar4 + 0x0C_u64, 4_u32, 1_u64)
    vm.handle_mmio_write!(vs_bar4 + 0x14_u64, 1_u32, 0x0B_u64)
    vm.handle_mmio_write!(vs_bar4 + 0x14_u64, 1_u32, 0x0F_u64)

    r_devs = control.handle_hyperionctl_json!(mut vm, "{\"id\":102,\"op\":\"vm.debug.devices\"}")
    expect("\"id\":102,\"ok\":true" in r_devs && "\"name\":\"virtio-vsock\"" in r_devs && "\"writes\":7" in r_devs && "\"last_status\":15" in r_devs).to_be_true

    r_tail = control.handle_hyperionctl_json!(mut vm, "{\"id\":103,\"op\":\"vm.debug.trace_tail\",\"limit\":32}")
    expect("\"id\":103,\"ok\":true" in r_tail && "\"enabled\":true" in r_tail && "\"entries\":[" in r_tail && "\"device_kind\":\"virtio-vsock\"" in r_tail).to_be_true

    r_tr_off = control.handle_hyperionctl_json!(mut vm, "{\"id\":104,\"op\":\"vm.debug.set_trace\",\"enabled\":false}")
    expect("\"id\":104,\"ok\":true" in r_tr_off && "\"enabled\":false" in r_tr_off && "\"remaining_sec\":0" in r_tr_off).to_be_true

    # Boot tiny synthetic UEFI flash & verify perform_warm_reset! consumes boot_once
    uefi_res = match vm.boot_uefi!(fw_path, "")
      when Ok(u) then u
      when Err(e)
        eputs("FAIL boot_uefi!: #{e}")
        expect(false).to_be_true
        return 0
    end
    expect(uefi_res.reset_vector_linear).to_eq(0xFFFF_FFF0_u64)
    expect(vm.perform_warm_reset!).to_be_true
    expect(vm.config.boot_once).to_eq("")

    # Seamless HFB0 + HAU0 reboot handoff to a brand-new VirtualMachine!
    reboot_cfg = vm.clone_config_for_reboot(true, true)
    expect(reboot_cfg.fb_shm_path).to_eq("")
    expect(reboot_cfg.audio_shm_path).to_eq("")

    hfb_box = Array[fb_shm.Hfb0Shm].new
    hau_box = Array[hda.Hau0Shm].new
    vm.detach_hfb0_for_reboot!(hfb_box)
    vm.detach_hau0_for_reboot!(hau_box)
    expect(hfb_box.size).to_eq(1_u64)
    expect(hau_box.size).to_eq(1_u64)
    vm.shutdown_cleanup!

    vm2 = match vmm.VirtualMachine.create(take reboot_cfg)
      when Ok(v) then v
      when Err(e)
        eputs("FAIL create rebooted VM: #{e}")
        expect(false).to_be_true
        return 0
    end
    vm2.attach_hfb0_from_reboot!(hfb_box, fb_path, 0_u64)
    vm2.attach_hau0_from_reboot!(hau_box, au_path)
    expect(hfb_box.size).to_eq(0_u64)
    expect(hau_box.size).to_eq(0_u64)
    expect(vm2.hfb0_devices.size).to_eq(1_u64)
    expect(vm2.hfb0_devices[0].open?).to_be_true
    expect((vm2.hfb0_devices[0].flags & fb_shm.HFB0_FLAG_SHUTDOWN) == 0_u32).to_be_true
    expect(vm2.hda_devices.size).to_eq(1_u64)
    expect(vm2.hda_devices[0].shm_open?).to_be_true

    r_rst = control.handle_hyperionctl_json!(mut vm2, "{\"id\":\"18\",\"op\":\"vm.reset\"}")
    expect("\"state\":\"reset_requested\"" in r_rst).to_be_true
    vm2.shutdown_cleanup!

    _ = fs.remove_file(disk_path)
    _ = fs.remove_file(iso1_path)
    _ = fs.remove_file(iso2_path)
    _ = fs.remove_file(fb_path)
    _ = fs.remove_file(au_path)
    _ = fs.remove_file(fw_path)
  end
end
