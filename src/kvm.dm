# Hyperion — Safe RAII Linux KVM Hypervisor Wrapper
#
# 100% pure Demantoid. Wraps `/dev/kvm`, VM instances, and vCPUs with
# deterministic RAII (`impl Drop`) cleanup, capability probing (including
# Hyper-V enlightenments for Windows 11), memslots, IRQCHIP/PIT2, irqfd,
# ioeventfd, MSI signaling, and zero-copy `kvm_run` exit decoding.

module HyperionKvm

import kvm_abi
import memory

# ============================================================================
# KVM Capability Summary & Decoded vCPU Exit Enum
# ============================================================================

pub struct KvmCaps
  irqchip: Bool
  pit2: Bool
  user_memory: Bool
  ext_cpuid: Bool
  irqfd: Bool
  ioeventfd: Bool
  signal_msi: Bool
  hyperv: Bool
  hyperv_time: Bool
  hyperv_vp_index: Bool
  hyperv_synic2: Bool
  hyperv_tlbflush: Bool
  hyperv_send_ipi: Bool
  x2apic: Bool
  immediate_exit: Bool
  max_vcpus: Int32
  nr_memslots: Int32
end

pub enum VcpuExit = IoIn(UInt16, UInt8, UInt32) | IoOut(UInt16, UInt8, UInt32, UInt32) | MmioRead(UInt64, UInt32) | MmioWrite(UInt64, UInt32, UInt64) | Hlt | Shutdown | FailEntry(UInt64) | InternalError(UInt32) | Intr | Hyperv | SystemEvent | Unknown(UInt32)

pub struct KvmExit
  reason: UInt32
  io_port: UInt16
  io_size: UInt8
  io_is_out: Bool
  io_count: UInt32
  io_data_offset: UInt64
end

impl KvmExit
  pub def empty -> KvmExit
    KvmExit.new(
      reason: 0_u32,
      io_port: 0_u16,
      io_size: 0_u8,
      io_is_out: false,
      io_count: 0_u32,
      io_data_offset: 0_u64
    )
  end
end

# ============================================================================
# KvmSystem — RAII `/dev/kvm` Handle
# ============================================================================

pub struct KvmSystem
  fd: Int32
  api_version: Int32
  vcpu_mmap_size: UInt64
end

impl Drop for KvmSystem
  def drop!
    close!
  end
end

impl KvmSystem
  pub def open -> Result[KvmSystem, String]
    fd = kvm_abi.open_rw("/dev/kvm")
    return Err("Failed to open /dev/kvm (rc=#{fd})") if fd < 0_i32

    ver = kvm_abi.kvm_get_api_version(fd)
    if ver != KVM_API_VERSION
      _ = kvm_abi.close_fd(fd)
      return Err("Unsupported KVM API version #{ver} (expected #{KVM_API_VERSION})")
    end

    mmap_sz = kvm_abi.kvm_get_vcpu_mmap_size(fd)
    if mmap_sz <= 0_i32
      _ = kvm_abi.close_fd(fd)
      return Err("KVM_GET_VCPU_MMAP_SIZE failed (rc=#{mmap_sz})")
    end

    Ok(KvmSystem.new(fd: fd, api_version: ver, vcpu_mmap_size: mmap_sz.to_u64))
  end

  pub def open? -> Bool = @fd >= 0_i32

  pub def raw_fd -> Int32 = @fd

  pub def version -> Int32 = @api_version

  pub def vcpu_mmap_size_bytes -> UInt64 = @vcpu_mmap_size

  pub def check_extension(cap: Int32) -> Int32
    return -9_i32 if @fd < 0_i32
    kvm_abi.kvm_check_extension(@fd, cap)
  end

  pub def probe_caps -> KvmCaps
    max_v = check_extension(KVM_CAP_MAX_VCPUS)
    max_vcpus = if max_v > 0_i32
      max_v
    else
      nr = check_extension(KVM_CAP_NR_VCPUS)
      if nr > 0_i32 then nr else 1_i32 end
    end
    memslots = check_extension(KVM_CAP_NR_MEMSLOTS)

    KvmCaps.new(
      irqchip: check_extension(KVM_CAP_IRQCHIP) > 0_i32,
      pit2: check_extension(KVM_CAP_PIT2) > 0_i32,
      user_memory: check_extension(KVM_CAP_USER_MEMORY) > 0_i32,
      ext_cpuid: check_extension(KVM_CAP_EXT_CPUID) > 0_i32,
      irqfd: check_extension(KVM_CAP_IRQFD) > 0_i32,
      ioeventfd: check_extension(KVM_CAP_IOEVENTFD) > 0_i32,
      signal_msi: check_extension(KVM_CAP_SIGNAL_MSI) > 0_i32,
      hyperv: check_extension(KVM_CAP_HYPERV) > 0_i32,
      hyperv_time: check_extension(KVM_CAP_HYPERV_TIME) > 0_i32,
      hyperv_vp_index: check_extension(KVM_CAP_HYPERV_VP_INDEX) > 0_i32,
      hyperv_synic2: check_extension(KVM_CAP_HYPERV_SYNIC2) > 0_i32,
      hyperv_tlbflush: check_extension(KVM_CAP_HYPERV_TLBFLUSH) > 0_i32,
      hyperv_send_ipi: check_extension(KVM_CAP_HYPERV_SEND_IPI) > 0_i32,
      x2apic: check_extension(KVM_CAP_X2APIC_API) > 0_i32,
      immediate_exit: check_extension(KVM_CAP_IMMEDIATE_EXIT) > 0_i32,
      max_vcpus: max_vcpus,
      nr_memslots: if memslots > 0_i32 then memslots else 32_i32 end
    )
  end

  pub def supported_cpuid(max_entries: UInt32 = 512_u32) -> Array[kvm_abi.KvmCpuidEntry2]
    return Array[kvm_abi.KvmCpuidEntry2].new if @fd < 0_i32
    kvm_abi.kvm_get_supported_cpuid(@fd, max_entries)
  end

  pub def create_vm(machine_type: UInt64 = 0_u64) -> Result[KvmVm, String]
    return Err("KvmSystem is closed") if @fd < 0_i32
    vm_fd = kvm_abi.kvm_create_vm(@fd, machine_type)
    return Err("KVM_CREATE_VM failed (rc=#{vm_fd})") if vm_fd < 0_i32
    Ok(KvmVm.new(fd: vm_fd, vcpu_mmap_size: @vcpu_mmap_size))
  end

  pub def close!
    if @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end
end

# ============================================================================
# KvmVm — RAII KVM Virtual Machine Handle
# ============================================================================

pub struct KvmVm
  fd: Int32
  vcpu_mmap_size: UInt64
end

impl Drop for KvmVm
  def drop!
    close!
  end
end

impl KvmVm
  pub def open? -> Bool = @fd >= 0_i32

  pub def raw_fd -> Int32 = @fd

  pub def check_extension(cap: Int32) -> Int32
    return -9_i32 if @fd < 0_i32
    kvm_abi.kvm_check_extension(@fd, cap)
  end

  pub def set_tss_addr(addr: UInt64 = KVM_TSS_ADDR) -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_set_tss_addr(@fd, addr)
    if rc < 0_i32 then Err("KVM_SET_TSS_ADDR failed (rc=#{rc})") else Ok(Unit) end
  end

  pub def set_identity_map_addr(addr: UInt64 = KVM_IDENTITY_MAP_ADDR) -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_set_identity_map_addr(@fd, addr)
    if rc < 0_i32 then Err("KVM_SET_IDENTITY_MAP_ADDR failed (rc=#{rc})") else Ok(Unit) end
  end

  pub def create_irqchip -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_create_irqchip(@fd)
    if rc < 0_i32 then Err("KVM_CREATE_IRQCHIP failed (rc=#{rc})") else Ok(Unit) end
  end

  pub def create_pit2(flags: UInt32 = KVM_PIT_SPEAKER_DUMMY) -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_create_pit2(@fd, flags)
    if rc < 0_i32 then Err("KVM_CREATE_PIT2 failed (rc=#{rc})") else Ok(Unit) end
  end

  pub def setup_standard_x86_platform -> Result[Unit, String]
    _ = try set_tss_addr(KVM_TSS_ADDR)
    _ = try set_identity_map_addr(KVM_IDENTITY_MAP_ADDR)
    _ = try create_irqchip
    _ = try create_pit2(KVM_PIT_SPEAKER_DUMMY)
    Ok(Unit)
  end

  pub def set_user_memory_region(slot: UInt32, gpa: UInt64, size: UInt64, userspace_addr: UInt64, flags: UInt32 = 0_u32) -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    reg = kvm_abi.KvmUserspaceMemoryRegion.new(
      slot: slot,
      flags: flags,
      guest_phys_addr: gpa,
      memory_size: size,
      userspace_addr: userspace_addr
    )
    rc = kvm_abi.kvm_set_user_memory_region(@fd, reg)
    if rc < 0_i32
      Err("KVM_SET_USER_MEMORY_REGION failed for slot #{slot} (rc=#{rc})")
    else
      Ok(Unit)
    end
  end

  # Creates, updates, relocates, or disables (`memory_size == 0`) a KVM userspace memslot
  # using exact Linux `struct kvm_userspace_memory_region` argument order.
  pub def set_user_memory_region!(
    slot: UInt32,
    flags: UInt32,
    guest_phys_addr: UInt64,
    memory_size: UInt64,
    userspace_addr: UInt64
  ) -> Result[Unit, String]
    set_user_memory_region(slot, guest_phys_addr, memory_size, userspace_addr, flags: flags)
  end

  # Safely relocates an existing active KVM memslot to a new GPA (disables first with memory_size=0
  # as required by Linux KVM when changing guest_phys_addr, then maps at new_gpa if enabled).
  pub def relocate_memslot!(
    slot: UInt32,
    flags: UInt32,
    new_gpa: UInt64,
    memory_size: UInt64,
    userspace_addr: UInt64,
    enabled: Bool = true
  ) -> Result[Unit, String]
    _ = try set_user_memory_region!(slot, 0_u32, 0_u64, 0_u64, userspace_addr)
    if enabled && memory_size > 0_u64
      set_user_memory_region!(slot, flags, new_gpa, memory_size, userspace_addr)
    else
      Ok(Unit)
    end
  end

  pub def register_memslot(slot: memory.MemSlot) -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    reg = slot.to_kvm_region
    rc = kvm_abi.kvm_set_user_memory_region(@fd, reg)
    if rc < 0_i32
      Err("KVM_SET_USER_MEMORY_REGION failed for slot #{slot.slot_id} (rc=#{rc})")
    else
      Ok(Unit)
    end
  end

  pub def register_guest_memory(mem: memory.GuestMemory) -> Result[Unit, String]
    i = 0_u64
    n = mem.slot_count
    while i < n
      match mem.slot_at(i)
        when Some(s) then _ = try register_memslot(s)
        when None    then nil
      end
      i += 1_u64
    end
    Ok(Unit)
  end

  pub def remove_memslot(slot: UInt32) -> Result[Unit, String]
    set_user_memory_region(slot, 0_u64, 0_u64, 0_u64, flags: 0_u32)
  end

  pub def irq_line(irq: UInt32, level: UInt32) -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_irq_line(@fd, irq, level)
    if rc < 0_i32 then Err("KVM_IRQ_LINE failed for IRQ #{irq} (rc=#{rc})") else Ok(Unit) end
  end

  pub def pulse_irq(irq: UInt32) -> Result[Unit, String]
    _ = try irq_line(irq, 1_u32)
    irq_line(irq, 0_u32)
  end

  # True level-triggered IRQ line control for PCI INTx (asserts when true, deasserts when false).
  pub def set_irq_level!(gsi: UInt32, asserted: Bool) -> Result[Unit, String]
    irq_line(gsi, if asserted then 1_u32 else 0_u32 end)
  end

  pub def irqfd(fd: UInt32, gsi: UInt32, flags: UInt32 = 0_u32, resamplefd: UInt32 = 0_u32) -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_irqfd(@fd, fd, gsi, flags, resamplefd)
    if rc < 0_i32 then Err("KVM_IRQFD failed for GSI #{gsi} (rc=#{rc})") else Ok(Unit) end
  end

  pub def deassign_irqfd(fd: UInt32, gsi: UInt32) -> Result[Unit, String]
    irqfd(fd, gsi, flags: KVM_IRQFD_FLAG_DEASSIGN, resamplefd: 0_u32)
  end

  pub def ioeventfd(datamatch: UInt64, addr: UInt64, len: UInt32, fd: Int32, flags: UInt32 = 0_u32) -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_ioeventfd(@fd, datamatch, addr, len, fd, flags)
    if rc < 0_i32 then Err("KVM_IOEVENTFD failed at addr #{addr} (rc=#{rc})") else Ok(Unit) end
  end

  pub def deassign_ioeventfd(datamatch: UInt64, addr: UInt64, len: UInt32, fd: Int32, flags: UInt32 = 0_u32) -> Result[Unit, String]
    ioeventfd(datamatch, addr, len, fd, flags: flags | KVM_IOEVENTFD_FLAG_DEASSIGN)
  end

  pub def signal_msi(address_lo: UInt32, address_hi: UInt32, data: UInt32, flags: UInt32 = 0_u32, devid: UInt32 = 0_u32) -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    msi = kvm_abi.KvmMsi.new(
      address_lo: address_lo,
      address_hi: address_hi,
      data: data,
      flags: flags,
      devid: devid,
      pad0: 0_u32, pad1: 0_u32, pad2: 0_u32
    )
    rc = kvm_abi.kvm_signal_msi(@fd, msi)
    if rc < 0_i32 then Err("KVM_SIGNAL_MSI failed (rc=#{rc})") else Ok(Unit) end
  end

  pub def enable_cap(cap: UInt32, arg0: UInt64 = 0_u64, arg1: UInt64 = 0_u64) -> Result[Unit, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_enable_cap(@fd, cap, arg0, arg1)
    if rc < 0_i32 then Err("KVM_ENABLE_CAP failed for cap #{cap} (rc=#{rc})") else Ok(Unit) end
  end

  pub def create_vcpu(vcpu_id: UInt32) -> Result[KvmVcpu, String]
    return Err("KvmVm is closed") if @fd < 0_i32
    vcpu_fd = kvm_abi.kvm_create_vcpu(@fd, vcpu_id)
    return Err("KVM_CREATE_VCPU #{vcpu_id} failed (rc=#{vcpu_fd})") if vcpu_fd < 0_i32

    run_ptr = kvm_abi.mmap_fd(vcpu_fd, @vcpu_mmap_size, 0_u64, true, true)
    if Ffi.null?(run_ptr)
      _ = kvm_abi.close_fd(vcpu_fd)
      return Err("mmap(kvm_run) failed for vCPU #{vcpu_id}")
    end

    Ok(KvmVcpu.new(
      id: vcpu_id,
      fd: vcpu_fd,
      run_ptr: run_ptr,
      mmap_size: @vcpu_mmap_size,
      pin_cpu: -1_i32,
      io_count: 0_u32,
      io_size: 0_u8,
      io_port: 0_u16,
      io_is_out: false,
      io_data_offset: 0_u64,
      last_exit_reason: 0_u32
    ))
  end

  pub def close!
    if @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end
end

# ============================================================================
# KvmVcpu — RAII KVM vCPU Handle & Zero-Copy `kvm_run` Loop
# ============================================================================

pub struct KvmVcpu
  id: UInt32
  fd: Int32
  run_ptr: RawPtr
  mmap_size: UInt64
  pin_cpu: Int32
  io_count: UInt32
  io_size: UInt8
  io_port: UInt16
  io_is_out: Bool
  io_data_offset: UInt64
  last_exit_reason: UInt32
end

impl Drop for KvmVcpu
  def drop!
    close!
  end
end

impl KvmVcpu
  pub def vcpu_id -> UInt32 = @id

  pub def raw_fd -> Int32 = @fd

  pub def open? -> Bool = @fd >= 0_i32 && !Ffi.null?(@run_ptr)

  pub def pinned_cpu -> Int32 = @pin_cpu

  pub def set_pin_cpu!(host_cpu: Int32)
    @pin_cpu = host_cpu
  end

  pub def apply_pin! -> Result[Unit, String]
    return Ok(Unit) if @pin_cpu < 0_i32
    rc = kvm_abi.pin_current_thread(@pin_cpu)
    if rc < 0_i32
      Err("sched_setaffinity failed for vCPU #{@id} -> host CPU #{@pin_cpu} (rc=#{rc})")
    else
      Ok(Unit)
    end
  end

  pub def get_regs -> Result[kvm_abi.KvmRegs, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32
    regs = kvm_abi.zero_regs
    rc = kvm_abi.kvm_get_regs(@fd, mut regs)
    if rc < 0_i32 then Err("KVM_GET_REGS failed (rc=#{rc})") else Ok(regs) end
  end

  pub def set_regs(regs: kvm_abi.KvmRegs) -> Result[Unit, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_set_regs(@fd, regs)
    if rc < 0_i32 then Err("KVM_SET_REGS failed (rc=#{rc})") else Ok(Unit) end
  end

  pub def get_sregs -> Result[kvm_abi.KvmSregs, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32
    sregs = kvm_abi.zero_sregs
    rc = kvm_abi.kvm_get_sregs(@fd, mut sregs)
    if rc < 0_i32 then Err("KVM_GET_SREGS failed (rc=#{rc})") else Ok(sregs) end
  end

  pub def set_sregs(sregs: kvm_abi.KvmSregs) -> Result[Unit, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_set_sregs(@fd, sregs)
    if rc < 0_i32 then Err("KVM_SET_SREGS failed (rc=#{rc})") else Ok(Unit) end
  end

  pub def set_cpuid2(entries: Array[kvm_abi.KvmCpuidEntry2]) -> Result[Unit, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_set_cpuid2(@fd, entries)
    if rc < 0_i32 then Err("KVM_SET_CPUID2 failed (rc=#{rc})") else Ok(Unit) end
  end

  pub def get_msr(index: UInt32) -> Result[UInt64, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32
    val = 0_u64
    rc = kvm_abi.kvm_get_msr(@fd, index, mut val)
    if rc < 0_i32 then Err("KVM_GET_MSRS failed for MSR #{index} (rc=#{rc})") else Ok(val) end
  end

  pub def set_msr(index: UInt32, val: UInt64) -> Result[Unit, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_set_msr(@fd, index, val)
    if rc < 0_i32 then Err("KVM_SET_MSRS failed for MSR #{index} (rc=#{rc})") else Ok(Unit) end
  end

  pub def get_mp_state -> Result[UInt32, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32
    st = 0_u32
    rc = kvm_abi.kvm_get_mp_state(@fd, mut st)
    if rc < 0_i32 then Err("KVM_GET_MP_STATE failed (rc=#{rc})") else Ok(st) end
  end

  pub def set_mp_state(state: UInt32) -> Result[Unit, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_set_mp_state(@fd, state)
    if rc < 0_i32 then Err("KVM_SET_MP_STATE failed (rc=#{rc})") else Ok(Unit) end
  end

  pub def enable_cap(cap: UInt32, arg0: UInt64 = 0_u64, arg1: UInt64 = 0_u64) -> Result[Unit, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32
    rc = kvm_abi.kvm_enable_cap(@fd, cap, arg0, arg1)
    if rc < 0_i32 then Err("vCPU KVM_ENABLE_CAP failed for cap #{cap} (rc=#{rc})") else Ok(Unit) end
  end

  pub def set_immediate_exit!(immediate: Bool)
    return if Ffi.null?(@run_ptr)
    kvm_abi.kvm_run_set_immediate_exit(@run_ptr, if immediate then 1_u8 else 0_u8 end)
  end

  pub def complete_io_in!(val: UInt32)
    return if Ffi.null?(@run_ptr)
    kvm_abi.kvm_run_io_write_val(@run_ptr, val)
  end

  pub def last_io_exit -> KvmExit
    KvmExit.new(
      reason: @last_exit_reason,
      io_port: @io_port,
      io_size: @io_size,
      io_is_out: @io_is_out,
      io_count: @io_count,
      io_data_offset: @io_data_offset
    )
  end

  # Reads element `idx` (0 <= idx < io_count) for string PIO OUT (`rep outs`).
  pub def read_io_elem(idx: UInt32) -> UInt32
    return 0_u32 if Ffi.null?(@run_ptr) || idx >= @io_count
    kvm_abi.kvm_run_io_read_elem(@run_ptr, idx)
  end

  # Writes element `idx` (0 <= idx < io_count) for string PIO IN (`rep ins`).
  pub def write_io_elem!(idx: UInt32, val: UInt32)
    return if Ffi.null?(@run_ptr) || idx >= @io_count
    kvm_abi.kvm_run_io_write_elem(@run_ptr, idx, val)
  end

  # Reads all `io_count * io_size` bytes of the current PIO OUT exit from `kvm_run`.
  pub def read_io_bytes -> Array[UInt8]
    return Array[UInt8].new if Ffi.null?(@run_ptr)
    kvm_abi.kvm_run_io_read_bytes(@run_ptr, @mmap_size)
  end

  # Writes `data` (up to `io_count * io_size` bytes) into `kvm_run` for the current PIO IN exit.
  pub def write_io_bytes!(data: Array[UInt8]) -> Bool
    return false if Ffi.null?(@run_ptr)
    kvm_abi.kvm_run_io_write_bytes(@run_ptr, @mmap_size, data)
  end

  pub def complete_mmio_read!(val: UInt64)
    return if Ffi.null?(@run_ptr)
    kvm_abi.kvm_run_mmio_write_data(@run_ptr, val)
  end

  pub def run! -> Result[VcpuExit, String]
    return Err("KvmVcpu is closed") if @fd < 0_i32 || Ffi.null?(@run_ptr)
    rc = kvm_abi.kvm_run(@fd)
    if rc < 0_i32
      # -EINTR (-4) and -EAGAIN (-11) are normal asynchronous interruptions
      return Ok(VcpuExit::Intr) if rc == -4_i32 || rc == -11_i32
      return Err("KVM_RUN failed on vCPU #{@id} (rc=#{rc})")
    end

    reason = kvm_abi.kvm_run_exit_reason(@run_ptr)
    @last_exit_reason = reason
    if reason == KVM_EXIT_IO
      info = kvm_abi.decode_io_exit(@run_ptr)
      @io_port = info.port
      @io_size = info.size
      @io_count = info.count
      @io_data_offset = info.data_offset
      @io_is_out = info.direction != KVM_EXIT_IO_IN
      if info.direction == KVM_EXIT_IO_IN
        Ok(VcpuExit::IoIn(info.port, info.size, info.count))
      else
        val = kvm_abi.kvm_run_io_read_val(@run_ptr)
        Ok(VcpuExit::IoOut(info.port, info.size, val, info.count))
      end
    elsif reason == KVM_EXIT_MMIO
      addr = kvm_abi.kvm_run_mmio_addr(@run_ptr)
      len = kvm_abi.kvm_run_mmio_len(@run_ptr)
      is_wr = kvm_abi.kvm_run_mmio_is_write(@run_ptr)
      if is_wr != 0_u8
        val = kvm_abi.kvm_run_mmio_read_data(@run_ptr)
        Ok(VcpuExit::MmioWrite(addr, len, val))
      else
        Ok(VcpuExit::MmioRead(addr, len))
      end
    elsif reason == KVM_EXIT_HLT
      Ok(VcpuExit::Hlt)
    elsif reason == KVM_EXIT_SHUTDOWN
      Ok(VcpuExit::Shutdown)
    elsif reason == KVM_EXIT_FAIL_ENTRY
      Ok(VcpuExit::FailEntry(kvm_abi.kvm_run_fail_entry_reason(@run_ptr)))
    elsif reason == KVM_EXIT_INTERNAL_ERROR
      Ok(VcpuExit::InternalError(kvm_abi.kvm_run_internal_suberror(@run_ptr)))
    elsif reason == KVM_EXIT_INTR
      Ok(VcpuExit::Intr)
    elsif reason == KVM_EXIT_HYPERV
      Ok(VcpuExit::Hyperv)
    elsif reason == KVM_EXIT_SYSTEM_EVENT
      Ok(VcpuExit::SystemEvent)
    else
      Ok(VcpuExit::Unknown(reason))
    end
  end

  pub def close!
    if !Ffi.null?(@run_ptr)
      _ = kvm_abi.munmap_ptr(@run_ptr, @mmap_size)
      @run_ptr = Ffi.null
    end
    if @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end
end
