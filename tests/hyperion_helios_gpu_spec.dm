# Hyperion RSpec Suite — Unified Helios WDDM 2.x Virtual GPU (`4859:0201`)
#
# Covers RFC-0003 Milestone M1 deliverables HYP-01..HYP-08:
#   - HYP-01: PCI 4859:0201 config space (SUBSYS 0001:4859, Rev 0x01, Class 0x03/0x00|0x02,
#             MSI-X 4 vectors, ZERO orphan PCIe cap 0x10 on Root Bus 0)
#   - HYP-02: Embedded UEFI PE32+ GOP PCI Option ROM (`HeliosGop.rom`) + Expansion ROM BAR 0x30
#   - HYP-03: Unified BAR0 (16 MiB), BAR2 (64 KiB page-isolated), BAR4+5 (64-bit SHM inside ACPI _CRS)
#   - HYP-04: Precision 60 Hz VSync `timerfd` in `PollSet` (< 0.5 ms std-dev jitter) + SHM CL3 mirror
#   - HYP-05: Live /dev/kvm `KVM_IOEVENTFD` zero-exit doorbells at BAR2+0x3100 and BAR2+0x3108
#   - HYP-06: `AF_UNIX` `SCM_RIGHTS` `.helios-irq.sock` ("HIRQ" v1 + 3 eventfds) & `kmd_irq_armed` coalescing
#   - HYP-07: Jailer seccomp allowlist for `eventfd2` (290), `timerfd_create` (283), `timerfd_settime` (286)
#   - HYP-08: Opt-in `'legacy'` vs `'helios-wddm'` VM coexistence (legacy 1AF4:1050 + 1AF4:1110 untouched)

module HyperionHeliosGpuSpec

import std.test
import std.io.fs as fs
import std.sync.reactor as reactor
import src.kvm_abi as kvm_abi
import src.pci as pci
import src.acpi as acpi
import src.helios_gpu as hgpu
import src.jailer as jailer
import src.vmm as vmm
import src.control as control
import src.fb_shm as fb_shm
import src.debug_trace as debug_trace

def create_temp_shm(path: StrView, size_bytes: Int64) -> Bool
  fd = kvm_abi.open_create_rw(path, 0x180_u32)
  return false if fd < 0_i32
  rc = kvm_abi.ftruncate_fd(fd, size_bytes)
  _ = kvm_abi.close_fd(fd)
  rc == 0_i32
end

def pci_bus_has_vid_did?(bus: pci.PciBus, vid: UInt16, did: UInt16) -> Bool
  mut i = 0_u64
  while i < bus.devices.size
    dev = bus.devices[i]
    if dev.read_u16(0x00_u16) == vid && dev.read_u16(0x02_u16) == did
      return true
    end
    i += 1_u64
  end
  false
end

def seccomp_has_syscall?(sb: jailer.SeccompBuilder, nr: UInt32) -> Bool
  mut i = 0_u64
  while i < sb.syscalls.size
    return true if sb.syscalls[i] == nr
    i += 1_u64
  end
  false
end

# 64-bit guest that writes 0x1111_2222 to [R8] (KMD doorbell) and 0x3333_4444 to [R9] (Present doorbell),
# then triggers clean ACPI S5 poweroff (outw 0x604, 0x3400).
def build_ioeventfd_doorbell_guest(kmd_db_gpa: UInt64, present_db_gpa: UInt64) -> Array[UInt8]
  mut code = Array[UInt8].new
  # mov rax, kmd_db_gpa (48 B8 <imm64>)
  code.push!(0x48_u8); code.push!(0xB8_u8)
  mut s = 0_u64
  while s < 8_u64
    code.push!(((kmd_db_gpa >> (s * 8_u64)) & 0xFF_u64).to_u8)
    s += 1_u64
  end
  # mov dword ptr [rax], 0x11112222 (C7 00 22 22 11 11)
  code.push!(0xC7_u8); code.push!(0x00_u8)
  code.push!(0x22_u8); code.push!(0x22_u8); code.push!(0x11_u8); code.push!(0x11_u8)

  # mov rax, present_db_gpa (48 B8 <imm64>)
  code.push!(0x48_u8); code.push!(0xB8_u8)
  s = 0_u64
  while s < 8_u64
    code.push!(((present_db_gpa >> (s * 8_u64)) & 0xFF_u64).to_u8)
    s += 1_u64
  end
  # mov dword ptr [rax], 0x33334444 (C7 00 44 44 33 33)
  code.push!(0xC7_u8); code.push!(0x00_u8)
  code.push!(0x44_u8); code.push!(0x44_u8); code.push!(0x33_u8); code.push!(0x33_u8)

  # ACPI S5 poweroff: outw 0x604, 0x3400
  code.push!(0x66_u8); code.push!(0xBA_u8); code.push!(0x04_u8); code.push!(0x06_u8)
  code.push!(0x66_u8); code.push!(0xB8_u8); code.push!(0x00_u8); code.push!(0x34_u8)
  code.push!(0x66_u8); code.push!(0xEF_u8)
  code.push!(0xF4_u8)
  code
end

#[cfg(test)]
describe "Hyperion Helios WDDM 2.x GPU (4859:0201)" do
  context "HYP-01 & HYP-02: PCI config space, MSI-X, no orphan PCIe cap, and UEFI GOP Expansion ROM" do
    it "exposes exact 4859:0201 identity, 4 MSI-X vectors, zero PCIe cap 0x10, and valid Expansion ROM BAR" do
      dev = pci.PciDeviceConfig.helios_gpu(
        4_u8,
        0xC000_0000_u64,
        pci.HELIOS_GPU_BAR0_SIZE,
        0xC200_0000_u64,
        0x40_0000_0000_u64,
        256_u64 * 1048576_u64,
        11_u8,
        0_u8,
        0_u8,
        pci.HELIOS_GPU_SUBCLASS_VGA,
        0xC201_0000_u64,
        8192_u64
      )

      expect(dev.read_u16(0x00_u16)).to_eq(0x4859_u16) # VID
      expect(dev.read_u16(0x02_u16)).to_eq(0x0201_u16) # DID
      expect(dev.read_u16(0x2C_u16)).to_eq(0x4859_u16) # SUBSYS VID
      expect(dev.read_u16(0x2E_u16)).to_eq(0x0001_u16) # SUBSYS DID
      expect(dev.read_u8(0x08_u16)).to_eq(0x01_u8)     # Revision 0x01
      expect(dev.read_u8(0x09_u16)).to_eq(0x00_u8)     # ProgIf 0x00
      expect(dev.read_u8(0x0A_u16)).to_eq(0x00_u8)     # Subclass VGA (0x00)
      expect(dev.read_u8(0x0B_u16)).to_eq(0x03_u8)     # Class Display (0x03)

      # MSI-X capability (0x11) present with 4 vectors (N-1 = 3), Table BAR2+0x1000, PBA BAR2+0x2000
      expect(dev.has_cap?(pci.PCI_CAP_ID_MSIX)).to_be_true
      expect(dev.msix_msg_ctrl & 0x07FF_u16).to_eq(3_u16)
      # CRITICAL: NO orphan PCIe Endpoint capability (0x10) on Root Bus 0!
      expect(dev.has_cap?(pci.PCI_CAP_ID_PCIE)).to_be_false

      # Expansion ROM BAR (0x30) sizing and enable bit
      expect(dev.read_rom_bar_dword).to_eq(0xC201_0000_u32) # initially disabled
      dev.write_rom_bar_dword!(0xFFFF_F800_u32)
      expect(dev.read_rom_bar_dword).to_eq(0xFFFF_E000_u32) # 8 KiB mask, enable=0
      dev.write_rom_bar_dword!(0xC202_0001_u32)
      expect(dev.read_rom_bar_dword).to_eq(0xC202_0001_u32) # relocated + enabled

      # Optional Stage D0 3D Controller subclass (0x03/0x02/0x00)
      dev_3d = pci.PciDeviceConfig.helios_gpu(
        5_u8, 0xC100_0000_u64, pci.HELIOS_GPU_BAR0_SIZE, 0xC202_0000_u64,
        0x40_1000_0000_u64, 256_u64 * 1048576_u64, 11_u8, 0_u8, 0_u8, pci.HELIOS_GPU_SUBCLASS_3D
      )
      expect(dev_3d.read_u8(0x0A_u16)).to_eq(0x02_u8)
      expect(dev_3d.has_cap?(pci.PCI_CAP_ID_PCIE)).to_be_false
    end

    it "embeds a valid PCI 3.0 UEFI x86_64 PE32+ GOP Option ROM matching 4859:0201" do
      rom = hgpu.build_embedded_helios_gop_rom
      expect(rom.size).to_eq(hgpu.HELIOS_GOP_ROM_BYTES)
      expect(hgpu.validate_helios_gop_rom?(rom)).to_be_true
      expect(rom[0]).to_eq(0x55_u8)
      expect(rom[1]).to_eq(0xAA_u8)
    end
  end

  context "HYP-03 & HYP-08: Unified BAR layout, KMD MMIO registers, ROM BAR MMIO & legacy coexistence" do
    it "keeps legacy mode 100% untouched (1AF4:1050 + 1AF4:1110, no 4859:0201) and isolates helios-wddm mode" do
      pid = kvm_abi.getpid
      shm_legacy = "/tmp/hyperion_test_legacy_#{pid}.shm"
      shm_wddm = "/tmp/hyperion_test_wddm_#{pid}.shm"
      expect(create_temp_shm(shm_legacy, 64 * 1048576)).to_be_true
      expect(create_temp_shm(shm_wddm, 64 * 1048576)).to_be_true

      # 1. Legacy VM (default)
      mut cfg_leg = vmm.VmConfig.new_default("test-legacy", 1_u32, 64_u64)
      cfg_leg.with_q35!(true)
      cfg_leg.add_shm_device!(shm_legacy, 64_u64, "shm0")
      match vmm.VirtualMachine.create(take cfg_leg)
        when Ok(vm_leg)
          expect(vm_leg.has_helios_gpu).to_be_false
          expect(pci_bus_has_vid_did?(vm_leg.pci_bus, 0x4859_u16, 0x0201_u16)).to_be_false
          expect(pci_bus_has_vid_did?(vm_leg.pci_bus, 0x1AF4_u16, 0x1050_u16)).to_be_true # virtio-vga
          expect(pci_bus_has_vid_did?(vm_leg.pci_bus, 0x1AF4_u16, 0x1110_u16)).to_be_true # ivshmem
          vm_leg.shutdown_cleanup!
        when Err(e)
          expect(e).to_eq("")
      end

      # 2. Helios WDDM 2.x VM (opt-in)
      mut cfg_w = vmm.VmConfig.new_default("test-wddm", 1_u32, 64_u64)
      cfg_w.with_q35!(true)
      cfg_w.with_display!(1920_u32, 1080_u32)
      cfg_w.add_shm_device!(shm_wddm, 64_u64, "shm0")
      cfg_w.with_gpu_driver_mode!("helios-wddm")
      match vmm.VirtualMachine.create(take cfg_w)
        when Ok(vm_w)
          expect(vm_w.has_helios_gpu).to_be_true
          expect(pci_bus_has_vid_did?(vm_w.pci_bus, 0x4859_u16, 0x0201_u16)).to_be_true
          expect(pci_bus_has_vid_did?(vm_w.pci_bus, 0x1AF4_u16, 0x1050_u16)).to_be_false
          expect(pci_bus_has_vid_did?(vm_w.pci_bus, 0x1AF4_u16, 0x1110_u16)).to_be_false

          # Verify BAR4+5 lies strictly inside ACPI 64-bit PCI _CRS window [0x40_0000_0000, 0x4F_FFFF_FFFF]
          bar4_gpa = vm_w.helios_gpu_devices[0].bar4_gpa
          bar4_sz = vm_w.helios_gpu_devices[0].bar4_size
          expect(bar4_gpa >= pci.PCI_MMIO64_APERTURE_BASE).to_be_true
          expect(bar4_gpa + bar4_sz <= 0x50_0000_0000_u64).to_be_true

          # Verify BAR2 KMD MMIO register block (0x3000..0x3110)
          bar2 = vm_w.helios_gpu_devices[0].bar2_gpa
          expect(vm_w.handle_mmio_read!(bar2 + hgpu.REG_MAGIC, 4_u32)).to_eq(hgpu.HELIOS_GPU_MAGIC.to_u64)
          expect(vm_w.handle_mmio_read!(bar2 + hgpu.REG_VERSION, 4_u32)).to_eq(hgpu.HELIOS_GPU_VERSION.to_u64)
          expect(vm_w.handle_mmio_read!(bar2 + hgpu.REG_DISPLAY_WIDTH, 4_u32)).to_eq(1920_u64)
          expect(vm_w.handle_mmio_read!(bar2 + hgpu.REG_DISPLAY_HEIGHT, 4_u32)).to_eq(1080_u64)
          expect(vm_w.handle_mmio_read!(bar2 + hgpu.REG_DISPLAY_HZ, 4_u32)).to_eq(60_u64)

          # Test set_display_size! -> updates BAR2 regs & latches Resize IRQ bit (bit 2), RW1C clears it
          res_sz = vm_w.set_display_size!(2560_u32, 1440_u32)
          expect(res_sz.ok?).to_be_true
          expect(vm_w.handle_mmio_read!(bar2 + hgpu.REG_DISPLAY_WIDTH, 4_u32)).to_eq(2560_u64)
          expect(vm_w.handle_mmio_read!(bar2 + hgpu.REG_DISPLAY_HEIGHT, 4_u32)).to_eq(1440_u64)
          expect((vm_w.handle_mmio_read!(bar2 + hgpu.REG_IRQ_STATUS, 4_u32) & hgpu.HELIOS_IRQ_RESIZE.to_u64) != 0_u64).to_be_true
          vm_w.handle_mmio_write!(bar2 + hgpu.REG_IRQ_STATUS, 4_u32, hgpu.HELIOS_IRQ_RESIZE.to_u64)
          expect((vm_w.handle_mmio_read!(bar2 + hgpu.REG_IRQ_STATUS, 4_u32) & hgpu.HELIOS_IRQ_RESIZE.to_u64) == 0_u64).to_be_true

          # Enable Expansion ROM BAR via PCIe ECAM write (0x30 |= 1) and verify guest reads 0x55 0xAA + "PCIR"
          hg_slot = vm_w.helios_gpu_devices[0].pci_slot
          rom_gpa = vm_w.helios_gpu_devices[0].rom_gpa
          ecam_rom = 0xE000_0000_u64 + pci.ecam_offset(0_u64, hg_slot.to_u64, 0_u64, 0x30_u64)
          vm_w.handle_mmio_write!(ecam_rom, 4_u32, rom_gpa | 1_u64)
          rom_dw0 = vm_w.handle_mmio_read!(rom_gpa, 4_u32)
          expect(rom_dw0 & 0xFFFF_u64).to_eq(0xAA55_u64)
          rom_pcir = vm_w.handle_mmio_read!(rom_gpa + 0x1C_u64, 4_u32)
          expect(rom_pcir).to_eq(0x52494350_u64) # "PCIR" little-endian

          # Verify REG_RESET_ENGINE increments reset_seq
          vm_w.handle_mmio_write!(bar2 + hgpu.REG_RESET_ENGINE, 4_u32, 1_u64)
          expect(vm_w.handle_mmio_read!(bar2 + hgpu.REG_RESET_ENGINE, 4_u32)).to_eq(1_u64)

          vm_w.shutdown_cleanup!
        when Err(e)
          expect(e).to_eq("")
      end
      _ = fs.remove_file(shm_legacy)
      _ = fs.remove_file(shm_wddm)
    end
  end

  context "HYP-04: Precision 60 Hz VSync timerfd jitter (< 0.5 ms std-dev) & SHM CL3 mirror" do
    it "delivers 60 Hz VSync ticks via PollSet with < 0.5 ms std-dev and updates SHM +0x10D0" do
      pid = kvm_abi.getpid
      shm_path = "/tmp/hyperion_test_vsync_#{pid}.shm"
      expect(create_temp_shm(shm_path, 4 * 1048576)).to_be_true

      mut cfg = vmm.VmConfig.new_default("test-vsync", 1_u32, 64_u64)
      cfg.with_q35!(true)
      cfg.add_shm_device!(shm_path, 4_u64, "shm0")
      cfg.with_gpu_driver_mode!("helios-wddm")
      match vmm.VirtualMachine.create(take cfg)
        when Ok(vm)
          tfd = vm.helios_vsync_tfd
          expect(tfd >= 0_i32).to_be_true
          bar2 = vm.helios_gpu_devices[0].bar2_gpa
          # Arm 60 Hz VSync timerfd via guest MMIO write
          vm.handle_mmio_write!(bar2 + hgpu.REG_VSYNC_ENABLE, 4_u32, 1_u64)

          pset = reactor.PollSet.new
          pset.register!(tfd, reactor.POLL_IN)

          mut intervals_us = Array[Int64].new
          mut prev_ns: Int64 = 0
          mut ticks = 0_u64
          while ticks < 16_u64
            match pset.poll!(100)
              when Ok(evs)
                if evs.size > 0_u64
                  now_ns = Clock.monotonic_ns
                  vm.handle_helios_vsync_tick!
                  if prev_ns > 0
                    intervals_us.push!((now_ns - prev_ns) / 1000)
                  end
                  prev_ns = now_ns
                  ticks += 1_u64
                end
              when Err(_) then break
            end
          end

          # Disarm VSync timerfd
          vm.handle_mmio_write!(bar2 + hgpu.REG_VSYNC_ENABLE, 4_u32, 0_u64)

          expect(intervals_us.size >= 14_u64).to_be_true
          # Compute mean and variance in microseconds
          mut sum: Int64 = 0
          mut i = 0_u64
          while i < intervals_us.size
            sum += intervals_us[i]
            i += 1_u64
          end
          mean_us = sum / intervals_us.size.to_int
          expect(mean_us >= 15500 && mean_us <= 17800).to_be_true

          mut sq_sum: Int64 = 0
          i = 0_u64
          while i < intervals_us.size
            diff = intervals_us[i] - mean_us
            sq_sum += diff * diff
            i += 1_u64
          end
          var_us2 = sq_sum / intervals_us.size.to_int
          # std-dev < 500 us <=> variance < 250,000 us^2
          expect(var_us2 < 250_000).to_be_true

          # Verify SHM CL3 kmd_vsync_seq (+0x10D0) matches REG_VSYNC_SEQ_LO
          vsync_seq_reg = vm.handle_mmio_read!(bar2 + hgpu.REG_VSYNC_SEQ_LO, 8_u32)
          expect(vsync_seq_reg >= 15_u64).to_be_true
          shm_seq = kvm_abi.mem_read_u64(vm.helios_gpu_devices[0].shm_host_ptr, hgpu.HOST_STATUS_OFF_KMD_VSYNC_SEQ)
          expect(shm_seq).to_eq(vsync_seq_reg)

          vm.shutdown_cleanup!
        when Err(e)
          expect(e).to_eq("")
      end
      _ = fs.remove_file(shm_path)
    end
  end

  context "HYP-05 & HYP-06: Live KVM_IOEVENTFD doorbells, SCM_RIGHTS HIRQ bridge, and kmd_irq_armed coalescing" do
    it "fires both KVM_IOEVENTFD doorbells from a live 64-bit guest with zero userspace MMIO exits and transfers fds over SCM_RIGHTS" do
      pid = kvm_abi.getpid
      shm_path = "/tmp/hyperion_test_hirq_#{pid}.shm"
      irq_sock = "/tmp/hyperion_test_#{pid}.helios-irq.sock"
      _ = fs.remove_file(irq_sock)
      expect(create_temp_shm(shm_path, 4 * 1048576)).to_be_true

      mut cfg = vmm.VmConfig.new_default("test-hirq", 1_u32, 64_u64)
      cfg.with_q35!(true)
      cfg.add_shm_device!(shm_path, 4_u64, "shm0")
      cfg.with_gpu_driver_mode!("helios-wddm", irq_sock)
      match vmm.VirtualMachine.create(take cfg)
        when Ok(vm)
          expect(vm.helios_gpu_devices[0].ioeventfd_bound).to_be_true
          expect(vm.helios_irq_listen_fd >= 0_i32).to_be_true

          # 1. Connect as helios-host to `.helios-irq.sock` and receive the 3 SCM_RIGHTS eventfds
          cfd = kvm_abi.unix_connect(irq_sock)
          expect(cfd >= 0_i32).to_be_true
          vm.accept_helios_irq_client!
          expect(vm.helios_gpu_devices[0].irq_clients_served).to_eq(1_u64)

          match hgpu.recv_hirq_fds(cfd)
            when Ok(rx)
              _ = kvm_abi.close_fd(cfd)
              expect(rx.magic).to_eq(hgpu.HIRQ_MAGIC)
              expect(rx.version).to_eq(hgpu.HIRQ_VERSION)
              expect(rx.fd_count).to_eq(hgpu.HIRQ_FD_COUNT)
              expect(rx.kmd_doorbell_efd >= 0_i32).to_be_true
              expect(rx.present_doorbell_efd >= 0_i32).to_be_true
              expect(rx.helios_fence_efd >= 0_i32).to_be_true

              # 2. Boot a live 64-bit guest that writes BAR2+0x3100 and BAR2+0x3108 directly!
              bar2 = vm.helios_gpu_devices[0].bar2_gpa
              guest_code = build_ioeventfd_doorbell_guest(bar2 + hgpu.REG_KMD_DOORBELL, bar2 + hgpu.REG_PRESENT_DOORBELL)
              entry_gpa = 0x0010_0000_u64
              stack_gpa = 0x0020_0000_u64
              _ = vm.mem.write_bytes!(entry_gpa, guest_code)
              _ = vm.setup_long_mode_64!(entry_gpa, stack_gpa, 0x9000_u64, 0x0500_u64, 4_u64, 0_u64)
              match vm.run_loop!(100_u64)
                when Ok(final_st)
                  expect(final_st == vmm.VmRunState::PowerOff).to_be_true
                  nil
                when Err(e)
                  expect(e).to_eq("")
                  nil
              end

              # Both received eventfds MUST have fired directly from the kernel KVM_IOEVENTFD path (0 MMIO exits)!
              expect(vm.stats.exits_mmio_write).to_eq(0_u64)
              kmd_cnt = kvm_abi.eventfd_read(rx.kmd_doorbell_efd)
              pres_cnt = kvm_abi.eventfd_read(rx.present_doorbell_efd)
              expect(kmd_cnt).to_eq(1)
              expect(pres_cnt).to_eq(1)

              # 3. Verify helios_fence_efd -> Hyperion Fence IRQ + kmd_irq_armed (+0x10D8) coalescing
              shm_ptr = vm.helios_gpu_devices[0].shm_host_ptr
              # Arm kmd_irq_armed = 1 in SHM CL3, burst 500 fence completions -> MUST fire exactly ONCE!
              kvm_abi.mem_write_u32(shm_ptr, hgpu.HOST_STATUS_OFF_KMD_IRQ_ARMED, 1_u32)
              mut fired = 0_u64
              mut bi = 0_u64
              while bi < 500_u64
                if vm.helios_gpu_devices[0].signal_fence_coalesced!
                  fired += 1_u64
                end
                bi += 1_u64
              end
              expect(fired).to_eq(1_u64)
              expect(kvm_abi.mem_read_u32(shm_ptr, hgpu.HOST_STATUS_OFF_KMD_IRQ_ARMED)).to_eq(0_u32)

              # Drain via Hyperion's handle_helios_fence_event! and check REG_IRQ_STATUS bit 1
              vm.handle_helios_fence_event!
              expect(vm.helios_gpu_devices[0].fence_irq_count).to_eq(1_u64)
              expect((vm.handle_mmio_read!(bar2 + hgpu.REG_IRQ_STATUS, 4_u32) & hgpu.HELIOS_IRQ_FENCE.to_u64) != 0_u64).to_be_true

              # Direct write to received helios_fence_efd from peer process also wakes Hyperion
              _ = kvm_abi.eventfd_signal(rx.helios_fence_efd)
              vm.handle_helios_fence_event!
              expect(vm.helios_gpu_devices[0].fence_irq_count).to_eq(2_u64)

              # 4. Regression test: enable PCI MSI-X via ECAM, configure ONLY MSI-X Vector 0
              # (leaving Vector 1 masked/unconfigured as Windows WDDM does with InterruptMessageNumber=0).
              # Fence IRQs (Vector 1) MUST fall back to Vector 0 and actually inject an MSI!
              hg_slot = vm.helios_gpu_devices[0].pci_slot
              cap_ptr = (vm.handle_mmio_read!(0xE000_0000_u64 + pci.ecam_offset(0_u64, hg_slot.to_u64, 0_u64, 0x34_u64), 4_u32) & 0xFF_u64)
              expect(cap_ptr > 0_u64).to_be_true
              ecam_msix_ctrl = 0xE000_0000_u64 + pci.ecam_offset(0_u64, hg_slot.to_u64, 0_u64, cap_ptr + 2_u64)
              vm.handle_mmio_write!(ecam_msix_ctrl, 2_u32, 0x8000_u64) # MSI-X Enable=1, Function Mask=0
              expect(vm.pci_bus.device_msix_enabled?(0_u8, hg_slot, 0_u8)).to_be_true
              expect(vm.pci_bus.device_msix_can_deliver?(0_u8, hg_slot, 0_u8)).to_be_true

              _ = vm.handle_mmio_write!(bar2 + 0x1000_u64, 4_u32, 0xFEE0_0000_u64) # vec 0 addr_lo
              _ = vm.handle_mmio_write!(bar2 + 0x1004_u64, 4_u32, 0_u64)           # vec 0 addr_hi
              _ = vm.handle_mmio_write!(bar2 + 0x1008_u64, 4_u32, 0x41_u64)        # vec 0 data
              _ = vm.handle_mmio_write!(bar2 + 0x100C_u64, 4_u32, 0_u64)           # vec 0 unmasked
              _ = vm.handle_mmio_write!(bar2 + 0x101C_u64, 4_u32, 1_u64)           # vec 1 masked
              irqs_before = vm.stats.irqs_injected
              _ = kvm_abi.eventfd_signal(rx.helios_fence_efd)
              vm.handle_helios_fence_event!
              expect(vm.helios_gpu_devices[0].fence_irq_count).to_eq(3_u64)
              expect(vm.stats.irqs_injected).to_eq(irqs_before + 1_u64)
              expect(vm.helios_gpu_devices[0].msix_table.pending?(1_u16)).to_be_false

              # 5. Regression test: if a Fence IRQ (Vector 1) arrives while Vector 0 is masked,
              # it is latched in PBA pending; unmasking Vector 0 MUST flush Vector 1 via Vector 0!
              _ = vm.handle_mmio_write!(bar2 + 0x100C_u64, 4_u32, 1_u64)           # mask vec 0
              irqs_masked = vm.stats.irqs_injected
              _ = kvm_abi.eventfd_signal(rx.helios_fence_efd)
              vm.handle_helios_fence_event!
              expect(vm.stats.irqs_injected).to_eq(irqs_masked)
              expect(vm.helios_gpu_devices[0].msix_table.pending?(1_u16)).to_be_true
              _ = vm.handle_mmio_write!(bar2 + 0x100C_u64, 4_u32, 0_u64)           # unmask vec 0 -> flushes vec 1!
              expect(vm.stats.irqs_injected).to_eq(irqs_masked + 1_u64)
              expect(vm.helios_gpu_devices[0].msix_table.pending?(1_u16)).to_be_false

              _ = kvm_abi.close_fd(rx.kmd_doorbell_efd)
              _ = kvm_abi.close_fd(rx.present_doorbell_efd)
              _ = kvm_abi.close_fd(rx.helios_fence_efd)
            when Err(e)
              _ = kvm_abi.close_fd(cfd)
              expect(e).to_eq("")
          end

          vm.shutdown_cleanup!
        when Err(e)
          expect(e).to_eq("")
      end
      _ = fs.remove_file(shm_path)
      _ = fs.remove_file(irq_sock)
    end
  end

  context "HYP-07: Jailer seccomp allowlist covers eventfd2, timerfd_create, timerfd_settime, sendmsg/recvmsg" do
    it "includes all Helios WDDM syscalls in VmmRuntime and VirtioGpu seccomp profiles" do
      sb_rt = jailer.SeccompBuilder.create(jailer.AUDIT_ARCH_X86_64, jailer.SeccompAction::KillProcess)
      sb_rt.add_device_profile!(jailer.DeviceCapability::VmmRuntime)
      expect(seccomp_has_syscall?(sb_rt, jailer.SYS_EVENTFD2)).to_be_true
      expect(seccomp_has_syscall?(sb_rt, jailer.SYS_TIMERFD_CREATE)).to_be_true
      expect(seccomp_has_syscall?(sb_rt, jailer.SYS_TIMERFD_SETTIME)).to_be_true
      expect(seccomp_has_syscall?(sb_rt, jailer.SYS_SENDMSG)).to_be_true
      expect(seccomp_has_syscall?(sb_rt, jailer.SYS_RECVMSG)).to_be_true

      sb_gpu = jailer.SeccompBuilder.create(jailer.AUDIT_ARCH_X86_64, jailer.SeccompAction::KillProcess)
      sb_gpu.add_device_profile!(jailer.DeviceCapability::VirtioGpu)
      expect(seccomp_has_syscall?(sb_gpu, jailer.SYS_EVENTFD2)).to_be_true
      expect(seccomp_has_syscall?(sb_gpu, jailer.SYS_TIMERFD_CREATE)).to_be_true
      expect(seccomp_has_syscall?(sb_gpu, jailer.SYS_TIMERFD_SETTIME)).to_be_true
      expect(seccomp_has_syscall?(sb_gpu, jailer.SYS_SENDMSG)).to_be_true
      expect(seccomp_has_syscall?(sb_gpu, jailer.SYS_RECVMSG)).to_be_true
    end
  end

  context "Audit Regressions: 64-bit VSync clamp, VmSpec/HyperionCtl Helios fields, HFB0 reboot sync, debug_trace & line limit" do
    it "clamps 64-bit REG_VSYNC_PERIOD_NS writes using full 64-bit value instead of wrapping low 32 bits" do
      pid = kvm_abi.getpid
      shm_path = "/tmp/hyperion_test_vsync64_#{pid}.shm"
      expect(create_temp_shm(shm_path, 4 * 1048576)).to_be_true

      mut cfg = vmm.VmConfig.new_default("test-vsync64", 1_u32, 64_u64)
      cfg.with_q35!(true)
      cfg.add_shm_device!(shm_path, 4_u64, "shm0")
      cfg.with_gpu_driver_mode!("helios-wddm")
      match vmm.VirtualMachine.create(take cfg)
        when Ok(vm)
          bar2 = vm.helios_gpu_devices[0].bar2_gpa
          # 0x1_0000_0000 ns (~4.29 s) has low 32 bits == 0! Must clamp to MAX (100 ms = 10 Hz), NOT MIN (4 ms = 250 Hz).
          vm.handle_mmio_write!(bar2 + hgpu.REG_VSYNC_PERIOD_NS, 8_u32, 0x1_0000_0000_u64)
          expect(vm.handle_mmio_read!(bar2 + hgpu.REG_VSYNC_PERIOD_NS, 8_u32)).to_eq(hgpu.HELIOS_VSYNC_MAX_NS)
          # 32-bit write still works normally (8_333_333 ns = 120 Hz)
          vm.handle_mmio_write!(bar2 + hgpu.REG_VSYNC_PERIOD_NS, 4_u32, 8_333_333_u64)
          expect(vm.handle_mmio_read!(bar2 + hgpu.REG_VSYNC_PERIOD_NS, 4_u32)).to_eq(8_333_333_u64)

          # Verify HyperionCtl vm.status and vm.shm_info expose Helios WDDM metadata & BAR4 SHM
          req_st = match control.parse_hyperionctl_request("{\"id\":\"s1\",\"op\":\"vm.status\"}")
            when Ok(r) then r
            when Err(e) then expect(e).to_eq(""); return 0
          end
          rsp_st = control.dispatch_hyperionctl!(mut vm, req_st)
          expect(rsp_st.ok).to_be_true
          expect(rsp_st.payload_json).to_contain("\"gpu_driver_mode\":\"helios-wddm\"")
          expect(rsp_st.payload_json).to_contain("\"helios_gpu\":true")

          req_shm = match control.parse_hyperionctl_request("{\"id\":\"s2\",\"op\":\"vm.shm_info\"}")
            when Ok(r) then r
            when Err(e) then expect(e).to_eq(""); return 0
          end
          rsp_shm = control.dispatch_hyperionctl!(mut vm, req_shm)
          expect(rsp_shm.ok).to_be_true
          expect(rsp_shm.payload_json).to_contain("\"gpu_driver_mode\":\"helios-wddm\"")
          expect(rsp_shm.payload_json).to_contain("\"id\":\"helios-gpu-bar4\"")
          expect(rsp_shm.payload_json).to_contain("\"helios_irq_sock_path\"")

          vm.shutdown_cleanup!
        when Err(e)
          expect(e).to_eq("")
      end
      _ = fs.remove_file(shm_path)
    end

    it "round-trips Helios GPU fields in VmSpec camelCase and snake_case JSON into VmConfig" do
      camel_json = "{\"name\":\"wddm-camel\",\"vcpus\":2,\"ramMb\":256,\"gpuDriverMode\":\"helios-wddm\",\"heliosIrqSocketPath\":\"/tmp/camel.hirq\",\"heliosGpuSubclass\":2}"
      spec_c = match control.VmSpec.from_json(camel_json)
        when Ok(s) then s
        when Err(e) then expect(e).to_eq(""); return 0
      end
      expect(spec_c.gpu_driver_mode).to_eq("helios-wddm")
      expect(spec_c.helios_irq_socket_path).to_eq("/tmp/camel.hirq")
      expect(spec_c.helios_gpu_subclass).to_eq(2_u8)

      cfg_c = spec_c.to_vm_config
      expect(cfg_c.gpu_driver_mode).to_eq("helios-wddm")
      expect(cfg_c.helios_irq_sock_path).to_eq("/tmp/camel.hirq")
      expect(cfg_c.helios_gpu_subclass).to_eq(2_u8)

      rt_json = spec_c.to_json
      spec_rt = match control.VmSpec.from_json(rt_json)
        when Ok(s) then s
        when Err(e) then expect(e).to_eq(""); return 0
      end
      expect(spec_rt.gpu_driver_mode).to_eq("helios-wddm")
      expect(spec_rt.helios_irq_socket_path).to_eq("/tmp/camel.hirq")
      expect(spec_rt.helios_gpu_subclass).to_eq(2_u8)

      snake_json = "{\"name\":\"wddm-snake\",\"vcpus\":2,\"ram_mb\":256,\"gpu_driver_mode\":\"helios-wddm\",\"helios_irq_socket_path\":\"/tmp/snake.hirq\",\"helios_gpu_subclass\":0}"
      spec_s = match control.VmSpec.from_json(snake_json)
        when Ok(s) then s
        when Err(e) then expect(e).to_eq(""); return 0
      end
      expect(spec_s.gpu_driver_mode).to_eq("helios-wddm")
      expect(spec_s.helios_irq_socket_path).to_eq("/tmp/snake.hirq")
      expect(spec_s.helios_gpu_subclass).to_eq(0_u8)
    end

    it "resets HFB0 dirty-rect history and forces 2 full syncs across warm reboot handoff" do
      pid = kvm_abi.getpid
      fb_path = "/tmp/hyperion_test_hfb0_reboot_#{pid}.fb"
      _ = fs.remove_file(fb_path)

      mut cfg1 = vmm.VmConfig.new_default("test-hfb0-rb1", 1_u32, 64_u64)
      cfg1.with_display!(640_u32, 480_u32, fb_path)
      mut cfg2 = vmm.VmConfig.new_default("test-hfb0-rb2", 1_u32, 64_u64)
      cfg2.with_display!(640_u32, 480_u32, "")

      match vmm.VirtualMachine.create(take cfg1)
        when Ok(vm1)
          # Simulate pre-reboot dirty history on vm1's live Hfb0Shm
          expect(vm1.hfb0_devices.size).to_eq(1_u64)
          vm1.hfb0_devices[0].prev_dirty_x = 10_u32
          vm1.hfb0_devices[0].prev_dirty_y = 20_u32
          vm1.hfb0_devices[0].prev_dirty_w = 100_u32
          vm1.hfb0_devices[0].prev_dirty_h = 80_u32
          vm1.hfb0_devices[0].full_sync_remaining = 0_u32

          mut hfb_box = Array[fb_shm.Hfb0Shm].new
          vm1.detach_hfb0_for_reboot!(hfb_box)
          expect(hfb_box.size).to_eq(1_u64)
          expect(hfb_box[0].full_sync_remaining).to_eq(2_u32)
          expect(hfb_box[0].prev_dirty_w).to_eq(0_u32)
          vm1.shutdown_cleanup!

          match vmm.VirtualMachine.create(take cfg2)
            when Ok(vm2)
              hfb_box[0].prev_dirty_w = 50_u32
              hfb_box[0].full_sync_remaining = 0_u32
              vm2.attach_hfb0_from_reboot!(hfb_box, fb_path, 42_u64)
              expect(vm2.hfb0_devices.size).to_eq(1_u64)
              expect(vm2.hfb0_devices[0].full_sync_remaining).to_eq(2_u32)
              expect(vm2.hfb0_devices[0].prev_dirty_x).to_eq(0_u32)
              expect(vm2.hfb0_devices[0].prev_dirty_y).to_eq(0_u32)
              expect(vm2.hfb0_devices[0].prev_dirty_w).to_eq(0_u32)
              expect(vm2.hfb0_devices[0].prev_dirty_h).to_eq(0_u32)
              vm2.shutdown_cleanup!
            when Err(e)
              expect(e).to_eq("")
          end
        when Err(e)
          expect(e).to_eq("")
      end
      _ = fs.remove_file(fb_path)
    end

    it "classifies helios-gpu and qemu-xhci devices in debug_trace and enforces HyperionCtl line size bound" do
      expect(debug_trace.trace_dev_name_to_id("helios-gpu")).to_eq(debug_trace.TRACE_DEV_HELIOS_GPU)
      expect(debug_trace.trace_dev_name_to_id("helios-kmd")).to_eq(debug_trace.TRACE_DEV_HELIOS_GPU)
      expect(debug_trace.trace_dev_name_to_id("qemu-xhci")).to_eq(debug_trace.TRACE_DEV_XHCI)
      expect(debug_trace.trace_dev_name_to_id("xhci-msix")).to_eq(debug_trace.TRACE_DEV_XHCI)
      expect(debug_trace.trace_dev_id_to_name(debug_trace.TRACE_DEV_HELIOS_GPU)).to_eq("helios-gpu")

      expect(control.hyperionctl_line_len_valid?(0_u64)).to_be_true
      expect(control.hyperionctl_line_len_valid?(control.HYPERIONCTL_MAX_LINE_BYTES)).to_be_true
      expect(control.hyperionctl_line_len_valid?(control.HYPERIONCTL_MAX_LINE_BYTES + 1_u64)).to_be_false
    end
  end
end
