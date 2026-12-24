# Hyperion RSpec Suite — Low-Level KVM, 64-bit Hardware Matrix & 4-vCPU SMP
#
# Executes real Linux KVM ioctls and live 64-bit guest workloads directly on `/dev/kvm`:
#   - KvmSystem / KvmVm / KvmVcpu: caps, memslot relocation/removal, irqfd, ioeventfd, MSI, MSRs, pinning, immediate_exit, closed guards
#   - Live 64-bit guest hardware matrix: HPET 64-bit CAP/counter, Q35 ECAM, TPM2 CRB, FwCfg, COM1, 0xCF9 ResetRequested, ACPI S5 PowerOff
#   - Live 4-vCPU concurrent SMP execution over real OS pthreads (`task_scope` + `cpuid(1)` + `lock add`)

module HyperionKvmLowlevelSpec

import std.test
import src.kvm_abi as kvm_abi
import src.memory as memory
import src.kvm as kvm
import src.pci as pci
import src.tpm as tpm
import src.vmm as vmm

# Builds a 4-vCPU-safe 64-bit SMP worker:
#   1. CPUID(EAX=1) -> EBX[31:24] = hardware APIC ID (0..3)
#   2. marker = 0x48590020 | apic_id -> [RSI + apic_id * 8]
#   3. LOCK ADD dword ptr [RSI + 0x40], 1
#   4. OUT 0xE9, AL -> clean single-exit return from KVM_RUN
def build_smp4_worker_64_code -> Array[UInt8]
  code = Array[UInt8].new
  # mov eax, 1; cpuid
  code.push!(0xB8_u8); code.push!(0x01_u8); code.push!(0x00_u8); code.push!(0x00_u8); code.push!(0x00_u8)
  code.push!(0x0F_u8); code.push!(0xA2_u8)
  # mov eax, ebx; shr eax, 24; mov ecx, eax
  code.push!(0x89_u8); code.push!(0xD8_u8)
  code.push!(0xC1_u8); code.push!(0xE8_u8); code.push!(0x18_u8)
  code.push!(0x89_u8); code.push!(0xC1_u8)
  # or eax, 0x48590020
  code.push!(0x0D_u8); code.push!(0x20_u8); code.push!(0x00_u8); code.push!(0x59_u8); code.push!(0x48_u8)
  # mov dword ptr [rsi + rcx*8], eax
  code.push!(0x89_u8); code.push!(0x04_u8); code.push!(0xCE_u8)
  # lock add dword ptr [rsi + 0x40], 1
  code.push!(0xF0_u8); code.push!(0x83_u8); code.push!(0x46_u8); code.push!(0x40_u8); code.push!(0x01_u8)
  # out 0xE9, al
  code.push!(0xE6_u8); code.push!(0xE9_u8)
  code
end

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

# Builds a 64-bit hardware matrix guest that exercises:
#   - HPET 64-bit CAP_ID (r8), enables HPET main counter, reads counter (r9)
#   - Q35 ECAM root complex VID/DID (r10d)
#   - TPM 2.0 CRB INTF_ID (r11d)
#   - FwCfg selector 0x0000 -> reads 'Q' into r14b
#   - COM1 0x3F8 -> emits "MAT-OK\n"
#   - ResetControl 0xCF9 = 0x06 (or ACPI S5 0x604 = 0x3400 when trigger_reset == false)
def build_hw_matrix_64_code(trigger_reset: Bool) -> Array[UInt8]
  code = Array[UInt8].new
  # mov eax, 0xFED00000; mov r8, qword ptr [rax]
  code.push!(0xB8_u8); code.push!(0x00_u8); code.push!(0x00_u8); code.push!(0xD0_u8); code.push!(0xFE_u8)
  code.push!(0x4C_u8); code.push!(0x8B_u8); code.push!(0x00_u8)
  # mov qword ptr [rax + 0x10], 1  (enable HPET) -> 48 C7 40 10 01 00 00 00
  code.push!(0x48_u8); code.push!(0xC7_u8); code.push!(0x40_u8); code.push!(0x10_u8)
  code.push!(0x01_u8); code.push!(0x00_u8); code.push!(0x00_u8); code.push!(0x00_u8)
  # mov r9, qword ptr [rax + 0xF0] (read HPET counter) -> 4C 8B 88 F0 00 00 00
  code.push!(0x4C_u8); code.push!(0x8B_u8); code.push!(0x88_u8)
  code.push!(0xF0_u8); code.push!(0x00_u8); code.push!(0x00_u8); code.push!(0x00_u8)

  # mov eax, 0xE0000000; mov r10d, dword ptr [rax] -> 44 8B 10
  code.push!(0xB8_u8); code.push!(0x00_u8); code.push!(0x00_u8); code.push!(0x00_u8); code.push!(0xE0_u8)
  code.push!(0x44_u8); code.push!(0x8B_u8); code.push!(0x10_u8)

  # mov eax, 0xFED40030; mov r11d, dword ptr [rax] -> 44 8B 18
  code.push!(0xB8_u8); code.push!(0x30_u8); code.push!(0x00_u8); code.push!(0xD4_u8); code.push!(0xFE_u8)
  code.push!(0x44_u8); code.push!(0x8B_u8); code.push!(0x18_u8)

  # FwCfg: mov dx, 0x0510; xor ax, ax; out dx, ax; mov dx, 0x0511; in al, dx; movzx r14d, al
  code.push!(0x66_u8); code.push!(0xBA_u8); code.push!(0x10_u8); code.push!(0x05_u8)
  code.push!(0x66_u8); code.push!(0x31_u8); code.push!(0xC0_u8)
  code.push!(0x66_u8); code.push!(0xEF_u8)
  code.push!(0x66_u8); code.push!(0xBA_u8); code.push!(0x11_u8); code.push!(0x05_u8)
  code.push!(0xEC_u8)
  code.push!(0x44_u8); code.push!(0x0F_u8); code.push!(0xB6_u8); code.push!(0xF0_u8)

  # COM1 0x3F8: "MAT-OK\n"
  code.push!(0x66_u8); code.push!(0xBA_u8); code.push!(0xF8_u8); code.push!(0x03_u8)
  emit_pio_str!(mut code, "MAT-OK\n")

  if trigger_reset
    # mov dx, 0x0CF9; mov al, 0x06; out dx, al; hlt
    code.push!(0x66_u8); code.push!(0xBA_u8); code.push!(0xF9_u8); code.push!(0x0C_u8)
    code.push!(0xB0_u8); code.push!(0x06_u8)
    code.push!(0xEE_u8)
  else
    # mov dx, 0x0604; mov ax, 0x3400; out dx, ax; hlt
    code.push!(0x66_u8); code.push!(0xBA_u8); code.push!(0x04_u8); code.push!(0x06_u8)
    code.push!(0x66_u8); code.push!(0xB8_u8); code.push!(0x00_u8); code.push!(0x34_u8)
    code.push!(0x66_u8); code.push!(0xEF_u8)
  end
  code.push!(0xF4_u8)
  code
end

#[cfg(test)]
describe "KvmSystem, KvmVm, and KvmVcpu low-level lifecycle" do
  it "exercises capabilities, memslot relocation, irqfd/ioeventfd, MSI, MSRs, pinning, immediate_exit, and closed guards" do
    sys = match kvm.KvmSystem.open
      when Ok(s) then s
      when Err(e)
        eputs("FAIL KvmSystem.open: #{e}")
        expect(false).to_be_true
        return 0
    end
    expect(sys.open?).to_be_true
    expect(sys.raw_fd >= 0_i32).to_be_true
    expect(sys.version).to_eq(kvm_abi.KVM_API_VERSION)
    expect(sys.vcpu_mmap_size_bytes >= 4096_u64).to_be_true

    caps = sys.probe_caps
    expect(caps.irqchip).to_be_true
    expect(caps.user_memory).to_be_true
    expect(caps.ext_cpuid).to_be_true
    expect(caps.max_vcpus >= 4_i32).to_be_true
    expect(caps.nr_memslots >= 32_i32).to_be_true
    expect(sys.supported_cpuid(256_u32).size > 0_u64).to_be_true

    kvm_vm = match sys.create_vm
      when Ok(v) then v
      when Err(e)
        eputs("FAIL create_vm: #{e}")
        expect(false).to_be_true
        return 0
    end
    expect(kvm_vm.open?).to_be_true
    r_plat = kvm_vm.setup_standard_x86_platform
    expect(r_plat.ok?).to_be_true

    mem = match memory.GuestMemory.allocate_ram(4_u64 * 1048576_u64, false)
      when Ok(m) then m
      when Err(e)
        eputs("FAIL allocate_ram: #{e}")
        expect(false).to_be_true
        return 0
    end
    r_mem = kvm_vm.register_guest_memory(mem)
    expect(r_mem.ok?).to_be_true

    # Allocate & relocate an extra 64 KiB memslot, then remove it
    extra_ptr = kvm_abi.mmap_anon(65536_u64, false)
    expect(!Ffi.null?(extra_ptr)).to_be_true
    extra_addr = kvm_abi.ptr_to_u64(extra_ptr)
    expect(kvm_vm.set_user_memory_region!(10_u32, 0_u32, 0xD000_0000_u64, 65536_u64, extra_addr).ok?).to_be_true
    expect(kvm_vm.relocate_memslot!(10_u32, 0_u32, 0xD100_0000_u64, 65536_u64, extra_addr, true).ok?).to_be_true
    expect(kvm_vm.remove_memslot(10_u32).ok?).to_be_true
    expect(kvm_abi.munmap_ptr(extra_ptr, 65536_u64)).to_eq(0_i32)

    # IRQ line, pulse, level, irqfd, ioeventfd
    expect(kvm_vm.irq_line(4_u32, 1_u32).ok?).to_be_true
    expect(kvm_vm.irq_line(4_u32, 0_u32).ok?).to_be_true
    expect(kvm_vm.pulse_irq(4_u32).ok?).to_be_true
    expect(kvm_vm.set_irq_level!(11_u32, true).ok?).to_be_true
    expect(kvm_vm.set_irq_level!(11_u32, false).ok?).to_be_true

    if caps.irqfd
      efd = kvm_abi.eventfd_create(0_u32, true)
      expect(efd >= 0_i32).to_be_true
      expect(kvm_vm.irqfd(efd.to_u32, 12_u32).ok?).to_be_true
      expect(kvm_vm.deassign_irqfd(efd.to_u32, 12_u32).ok?).to_be_true
      _ = kvm_abi.close_fd(efd)
    end
    if caps.ioeventfd
      iofd = kvm_abi.eventfd_create(0_u32, true)
      expect(iofd >= 0_i32).to_be_true
      expect(kvm_vm.ioeventfd(0_u64, 0xC100_0000_u64, 4_u32, iofd, 0_u32).ok?).to_be_true
      expect(kvm_vm.deassign_ioeventfd(0_u64, 0xC100_0000_u64, 4_u32, iofd, 0_u32).ok?).to_be_true
      _ = kvm_abi.close_fd(iofd)
    end

    # vCPU lifecycle: regs, sregs, MSRs, MP state, CPU pinning, MSI, immediate_exit
    vcpu = match kvm_vm.create_vcpu(0_u32)
      when Ok(c) then c
      when Err(e)
        eputs("FAIL create_vcpu: #{e}")
        expect(false).to_be_true
        return 0
    end
    expect(vcpu.open?).to_be_true
    expect(vcpu.vcpu_id).to_eq(0_u32)

    if caps.signal_msi
      expect(kvm_vm.signal_msi(0xFEE0_0000_u32, 0_u32, 0x0041_u32).ok?).to_be_true
    end

    regs = match vcpu.get_regs
      when Ok(r) then r
      when Err(_) then kvm_abi.zero_regs
    end
    regs.rax = 0x1122_3344_5566_7788_u64
    regs.rflags = 2_u64
    expect(vcpu.set_regs(regs).ok?).to_be_true
    regs2 = match vcpu.get_regs
      when Ok(r) then r
      when Err(_) then kvm_abi.zero_regs
    end
    expect(regs2.rax).to_eq(0x1122_3344_5566_7788_u64)

    sregs = match vcpu.get_sregs
      when Ok(sr) then sr
      when Err(_) then kvm_abi.zero_sregs
    end
    expect(vcpu.set_sregs(sregs).ok?).to_be_true

    expect(vcpu.set_msr(0x10_u32, 0x1234_5678_u64).ok?).to_be_true
    match vcpu.get_msr(0x10_u32)
      when Ok(tsc) then _ = expect(tsc >= 0x1234_5678_u64).to_be_true
      when Err(_) then _ = expect(false).to_be_true
    end

    expect(vcpu.set_mp_state(kvm_abi.KVM_MP_STATE_RUNNABLE).ok?).to_be_true
    match vcpu.get_mp_state
      when Ok(mp) then _ = expect(mp).to_eq(kvm_abi.KVM_MP_STATE_RUNNABLE)
      when Err(_) then _ = expect(false).to_be_true
    end

    vcpu.set_pin_cpu!(0_i32)
    expect(vcpu.pinned_cpu).to_eq(0_i32)
    r_pin = vcpu.apply_pin!
    expect(r_pin.ok?).to_be_true

    if caps.immediate_exit
      vcpu.set_immediate_exit!(true)
      match vcpu.run!
        when Ok(kvm.VcpuExit::Intr) then _ = expect(true).to_be_true
        when Ok(_) then _ = expect(false).to_be_true
        when Err(_) then _ = expect(false).to_be_true
      end
      vcpu.set_immediate_exit!(false)
    end

    vcpu.close!
    expect(vcpu.open?).to_be_false
    expect(vcpu.get_regs.err?).to_be_true
    expect(vcpu.get_msr(0x10_u32).err?).to_be_true

    kvm_vm.close!
    expect(kvm_vm.open?).to_be_false
    expect(kvm_vm.create_vcpu(1_u32).err?).to_be_true

    sys.close!
    expect(sys.open?).to_be_false
    expect(sys.create_vm.err?).to_be_true
  end
end

#[cfg(test)]
describe "Live 64-bit Guest Hardware Matrix on /dev/kvm" do
  it "verifies HPET 64-bit CAP/counter, ECAM Q35, TPM2 CRB, FwCfg, COM1, and 0xCF9 ResetRequested" do
    cfg = vmm.VmConfig.new_default("kvm-hw-reset", 1_u32, 32_u64)
    cfg.with_q35!(true)
    cfg.with_tpm!(true)
    cfg.serial_stdout = false
    vm = match vmm.VirtualMachine.create(take cfg)
      when Ok(v) then v
      when Err(e)
        eputs("FAIL create VM: #{e}")
        expect(false).to_be_true
        return 0
    end

    code = build_hw_matrix_64_code(true)
    expect(vm.mem.write_bytes!(0x0010_0000_u64, code).ok?).to_be_true
    expect(vm.setup_long_mode_64!(0x0010_0000_u64, 0x0020_0000_u64, 0x9000_u64, 0x0500_u64, 4_u64, 0_u64).ok?).to_be_true

    final_state = match vm.run_loop!(256_u64)
      when Ok(st) then st
      when Err(e)
        eputs("FAIL run_loop!: #{e}")
        expect(false).to_be_true
        return 0
    end
    expect(final_state == vmm.VmRunState::ResetRequested).to_be_true
    expect(vm.serial.output_string).to_eq("MAT-OK\n")

    regs = match vm.vcpus[0].get_regs
      when Ok(r) then r
      when Err(_) then kvm_abi.zero_regs
    end
    expect(regs.r8 >> 32_u64).to_eq(100_000_000_u64)
    expect(regs.r10 & 0xFFFF_FFFF_u64).to_eq((pci.Q35_MCH_DEVICE_ID.to_u64 << 16_u64) | pci.INTEL_VENDOR_ID.to_u64)
    expect(regs.r11 & 0xFFFF_FFFF_u64).to_eq(tpm.TPM_CRB_INTF_ID_VAL.to_u64)
    expect(regs.r14).to_eq(0x51_u64)
    expect(vm.stats.exits_io_out >= 8_u64).to_be_true
    expect(vm.stats.exits_mmio_read >= 4_u64).to_be_true
    vm.shutdown_cleanup!
  end

  it "transitions cleanly to PowerOff when a live 64-bit guest writes ACPI S5" do
    cfg = vmm.VmConfig.new_default("kvm-hw-s5", 1_u32, 32_u64)
    cfg.with_q35!(true)
    cfg.serial_stdout = false
    vm = match vmm.VirtualMachine.create(take cfg)
      when Ok(v) then v
      when Err(e)
        eputs("FAIL create VM: #{e}")
        expect(false).to_be_true
        return 0
    end

    code = build_hw_matrix_64_code(false)
    expect(vm.mem.write_bytes!(0x0010_0000_u64, code).ok?).to_be_true
    expect(vm.setup_long_mode_64!(0x0010_0000_u64, 0x0020_0000_u64, 0x9000_u64, 0x0500_u64, 4_u64, 0_u64).ok?).to_be_true

    final_state = match vm.run_loop!(256_u64)
      when Ok(st) then st
      when Err(_) then vmm.VmRunState::Stopped
    end
    expect(final_state == vmm.VmRunState::PowerOff).to_be_true
    expect(vm.serial.output_string).to_eq("MAT-OK\n")
    vm.shutdown_cleanup!
  end
end

#[cfg(test)]
describe "Live 4-vCPU SMP Concurrent Execution on /dev/kvm" do
  it "executes 4 vCPUs concurrently via task_scope with distinct APIC IDs and atomic counter == 4" do
    cfg = vmm.VmConfig.new_default("kvm-smp4", 4_u32, 32_u64)
    cfg.serial_stdout = false
    vm = match vmm.VirtualMachine.create_smp(take cfg)
      when Ok(v) then v
      when Err(e)
        eputs("FAIL create_smp(4): #{e}")
        expect(false).to_be_true
        return 0
    end
    expect(vm.vcpus.size).to_eq(4_u64)

    code_gpa = 0x0010_0000_u64
    shared_gpa = 0x0030_0000_u64
    expect(vm.mem.zero_range!(shared_gpa, 4096_u64).ok?).to_be_true
    expect(vm.mem.write_bytes!(code_gpa, build_smp4_worker_64_code).ok?).to_be_true

    vi = 0_u64
    while vi < 4_u64
      stack_gpa = 0x0020_0000_u64 + vi * 0x1_0000_u64
      expect(vm.setup_long_mode_64_vcpu!(vi, code_gpa, stack_gpa, 0x9000_u64, 0x0500_u64, 4_u64, shared_gpa).ok?).to_be_true
      vi += 1_u64
    end

    fd0 = vm.vcpus[0].raw_fd
    fd1 = vm.vcpus[1].raw_fd
    fd2 = vm.vcpus[2].raw_fd
    fd3 = vm.vcpus[3].raw_fd

    rc0: Int32 = -1_i32
    rc1: Int32 = -1_i32
    rc2: Int32 = -1_i32
    rc3: Int32 = -1_i32
    task_scope do |s|
      t0 = s.spawn { kvm_abi.kvm_run(fd0) }
      t1 = s.spawn { kvm_abi.kvm_run(fd1) }
      t2 = s.spawn { kvm_abi.kvm_run(fd2) }
      rc3 = kvm_abi.kvm_run(fd3)
      rc0 = t0.join
      rc1 = t1.join
      rc2 = t2.join
    end

    expect(rc0).to_eq(0_i32)
    expect(rc1).to_eq(0_i32)
    expect(rc2).to_eq(0_i32)
    expect(rc3).to_eq(0_i32)
    expect(vm.mem.read_u32(shared_gpa + 0_u64).unwrap).to_eq(0x4859_0020_u32)
    expect(vm.mem.read_u32(shared_gpa + 8_u64).unwrap).to_eq(0x4859_0021_u32)
    expect(vm.mem.read_u32(shared_gpa + 16_u64).unwrap).to_eq(0x4859_0022_u32)
    expect(vm.mem.read_u32(shared_gpa + 24_u64).unwrap).to_eq(0x4859_0023_u32)
    expect(vm.mem.read_u32(shared_gpa + 0x40_u64).unwrap).to_eq(4_u32)
    vm.shutdown_cleanup!
  end
end
