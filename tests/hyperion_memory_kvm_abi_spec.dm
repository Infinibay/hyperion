# Hyperion RSpec Suite — `kvm_abi` and `memory`
#
# Idiomatic Demantoid RSpec BDD suite with typed factories & native mocks covering:
#   - kvm_abi ioctl encoding, zero constructors, raw pointer/mmap R/W, mem_copy, mem_zero, madvise
#   - kvm_abi POSIX file syscalls, memfd_create, eventfd, AF_UNIX sockets, synthetic kvm_run decoding
#   - memory verified math kernels (alignment, RAM split, disjointness, GPA offset, UEFI flash, reloc)
#   - GuestMemory all slot types, VRAM relocation, external SHM preservation, 4 GiB low/high split
#   - Native mock tests verifying GuestMemory fail-closed error handling on simulated syscall failures

module HyperionMemoryKvmAbiSpec

import std.test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.memory as memory
import hyperion_spec_helpers as h

struct SlotFixture
  gpa: UInt64
  size: UInt64
  label: String
end

#[cfg(test)]
factory SlotFixture do
  sequence(:gpa) { |n| 0x2000_0000_u64 + n.to_u64 * 0x10_0000_u64 }
  size  65536_u64
  sequence(:label) { |n| "slot-#{n}" }

  trait :vram do
    gpa   0xC000_0000_u64
    size  1048576_u64
    label "bochs-vbe-vram"
  end

  trait :firmware do
    gpa   0xFFE0_0000_u64
    size  65536_u64
    label "ovmf-code"
  end
end

#[cfg(test)]
describe "kvm_abi" do
  context "ioctl encoding and zero-initialized ABI structs" do
    it "matches all Linux KVM, VHOST, TUN, and VFIO ioctl constants" do
      expect(kvm_abi.ioc_encode(0_u64, 0xAE_u64, 0x00_u64, 0_u64)).to_eq(kvm_abi.KVM_GET_API_VERSION)
      expect(kvm_abi.ioc_encode(0_u64, 0xAE_u64, 0x01_u64, 0_u64)).to_eq(kvm_abi.KVM_CREATE_VM)
      expect(kvm_abi.ioc_encode(0_u64, 0xAE_u64, 0x03_u64, 0_u64)).to_eq(kvm_abi.KVM_CHECK_EXTENSION)
      expect(kvm_abi.ioc_encode(0_u64, 0xAE_u64, 0x04_u64, 0_u64)).to_eq(kvm_abi.KVM_GET_VCPU_MMAP_SIZE)
      expect(kvm_abi.ioc_encode(3_u64, 0xAE_u64, 0x05_u64, 8_u64)).to_eq(kvm_abi.KVM_GET_SUPPORTED_CPUID)
      expect(kvm_abi.ioc_encode(1_u64, 0xAE_u64, 0x46_u64, 32_u64)).to_eq(kvm_abi.KVM_SET_USER_MEMORY_REGION)
      expect(kvm_abi.ioc_encode(1_u64, 0xAE_u64, 0x48_u64, 8_u64)).to_eq(kvm_abi.KVM_SET_IDENTITY_MAP_ADDR)
      expect(kvm_abi.ioc_encode(1_u64, 0xAE_u64, 0x61_u64, 8_u64)).to_eq(kvm_abi.KVM_IRQ_LINE)
      expect(kvm_abi.ioc_encode(1_u64, 0xAE_u64, 0x76_u64, 32_u64)).to_eq(kvm_abi.KVM_IRQFD)
      expect(kvm_abi.ioc_encode(1_u64, 0xAE_u64, 0x77_u64, 64_u64)).to_eq(kvm_abi.KVM_CREATE_PIT2)
      expect(kvm_abi.ioc_encode(1_u64, 0xAE_u64, 0x79_u64, 64_u64)).to_eq(kvm_abi.KVM_IOEVENTFD)
      expect(kvm_abi.ioc_encode(2_u64, 0xAE_u64, 0x81_u64, 144_u64)).to_eq(kvm_abi.KVM_GET_REGS)
      expect(kvm_abi.ioc_encode(1_u64, 0xAE_u64, 0x82_u64, 144_u64)).to_eq(kvm_abi.KVM_SET_REGS)
      expect(kvm_abi.ioc_encode(2_u64, 0xAE_u64, 0x83_u64, 312_u64)).to_eq(kvm_abi.KVM_GET_SREGS)
      expect(kvm_abi.ioc_encode(1_u64, 0xAE_u64, 0x84_u64, 312_u64)).to_eq(kvm_abi.KVM_SET_SREGS)
      expect(kvm_abi.ioc_encode(2_u64, 0xAE_u64, 0x98_u64, 4_u64)).to_eq(kvm_abi.KVM_GET_MP_STATE)
      expect(kvm_abi.ioc_encode(1_u64, 0xAE_u64, 0x99_u64, 4_u64)).to_eq(kvm_abi.KVM_SET_MP_STATE)
      expect(kvm_abi.ioc_encode(1_u64, 0x54_u64, 0xCA_u64, 4_u64)).to_eq(kvm_abi.TUNSETIFF)
      expect(kvm_abi.ioc_encode(2_u64, 0xAF_u64, 0x00_u64, 8_u64)).to_eq(kvm_abi.VHOST_GET_FEATURES)
      expect(kvm_abi.ioc_encode(1_u64, 0xAF_u64, 0x00_u64, 8_u64)).to_eq(kvm_abi.VHOST_SET_FEATURES)
      expect(kvm_abi.ioc_encode(1_u64, 0xAF_u64, 0x11_u64, 40_u64)).to_eq(kvm_abi.VHOST_SET_VRING_ADDR)
      expect(kvm_abi.ioc_encode(1_u64, 0xAF_u64, 0x60_u64, 8_u64)).to_eq(kvm_abi.VHOST_VSOCK_SET_GUEST_CID)
      expect(kvm_abi.ioc_encode(1_u64, 0xAF_u64, 0x61_u64, 4_u64)).to_eq(kvm_abi.VHOST_VSOCK_SET_RUNNING)
    end

    it "initializes architectural zero_regs, zero_segment, zero_dtable, zero_sregs, and zero_cpuid_entry" do
      r = kvm_abi.zero_regs
      expect(r.rax).to_eq(0_u64)
      expect(r.rip).to_eq(0_u64)
      expect(r.rflags).to_eq(2_u64) # x86 mandatory bit 1

      seg = kvm_abi.zero_segment
      expect(seg.base).to_eq(0_u64)
      expect(seg.limit).to_eq(0_u32)
      expect(seg.selector.to_u64).to_eq(0_u64)

      dt = kvm_abi.zero_dtable
      expect(dt.base).to_eq(0_u64)
      expect(dt.limit.to_u64).to_eq(0_u64)

      sr = kvm_abi.zero_sregs
      expect(sr.cr0).to_eq(0_u64)
      expect(sr.efer).to_eq(0_u64)

      cp = kvm_abi.zero_cpuid_entry
      expect(cp.function).to_eq(0_u32)
      expect(cp.eax).to_eq(0_u32)
    end
  end

  context "pointers, mmap_anon, raw memory R/W, copy, zero, and madvise" do
    it "performs multi-width little-endian R/W, unaligned R/W, mem_copy, mem_zero, and madvise_dontneed" do
      expect(kvm_abi.mmap_failed?(kvm_abi.u64_to_ptr(0_u64))).to_be_true
      expect(kvm_abi.mmap_failed?(kvm_abi.u64_to_ptr(0xFFFF_FFFF_FFFF_FFFF_u64))).to_be_true
      sample = kvm_abi.u64_to_ptr(0x0000_7F12_3456_0000_u64)
      expect(kvm_abi.mmap_failed?(sample)).to_be_false
      expect(kvm_abi.ptr_to_u64(kvm_abi.ptr_offset(sample, 0x1234_u64))).to_eq(0x0000_7F12_3456_1234_u64)

      buf = kvm_abi.mmap_anon(8192_u64, false)
      expect(kvm_abi.mmap_failed?(buf)).to_be_false

      kvm_abi.mem_write_u8(buf, 0_u64, 0x5A_u8)
      kvm_abi.mem_write_u16(buf, 2_u64, 0xBEEF_u16)
      kvm_abi.mem_write_u32(buf, 4_u64, 0xCAFE_BABE_u32)
      kvm_abi.mem_write_u64(buf, 8_u64, 0x0123_4567_89AB_CDEF_u64)
      kvm_abi.mem_write_u64(buf, 33_u64, 0xDEAD_BEEF_1122_3344_u64)

      expect(kvm_abi.mem_read_u8(buf, 0_u64)).to_eq(0x5A_u8)
      expect(kvm_abi.mem_read_u16(buf, 2_u64).to_u64).to_eq(0xBEEF_u64)
      expect(kvm_abi.mem_read_u8(buf, 2_u64)).to_eq(0xEF_u8)
      expect(kvm_abi.mem_read_u8(buf, 3_u64)).to_eq(0xBE_u8)
      expect(kvm_abi.mem_read_u32(buf, 4_u64)).to_eq(0xCAFE_BABE_u32)
      expect(kvm_abi.mem_read_u64(buf, 8_u64)).to_eq(0x0123_4567_89AB_CDEF_u64)
      expect(kvm_abi.mem_read_u64(buf, 33_u64)).to_eq(0xDEAD_BEEF_1122_3344_u64)

      kvm_abi.mem_copy(buf, 4096_u64, buf, 0_u64, 64_u64)
      expect(kvm_abi.mem_read_u64(buf, 4096_u64 + 8_u64)).to_eq(0x0123_4567_89AB_CDEF_u64)
      expect(kvm_abi.mem_read_u64(buf, 4096_u64 + 33_u64)).to_eq(0xDEAD_BEEF_1122_3344_u64)

      kvm_abi.mem_zero(buf, 4096_u64 + 8_u64, 8_u64)
      expect(kvm_abi.mem_read_u64(buf, 4096_u64 + 8_u64)).to_eq(0_u64)
      expect(kvm_abi.mem_read_u32(buf, 4096_u64 + 4_u64)).to_eq(0xCAFE_BABE_u32)

      expect(kvm_abi.madvise_dontneed(buf, 4096_u64, 4096_u64)).to_eq(0_i32)
      expect(kvm_abi.mem_read_u32(buf, 4096_u64 + 4_u64)).to_eq(0_u32)
      expect(kvm_abi.munmap_ptr(buf, 8192_u64)).to_eq(0_i32)
    end
  end

  context "POSIX files, memfd, eventfd, AF_UNIX sockets, and thread affinity" do
    it "handles file lifecycle without truncating on open_existing_rw" do
      fpath = "/tmp/hyperion_spec_posix_file.bin"
      _ = kvm_abi.unlink_path(fpath)
      expect(kvm_abi.open_existing_rw(fpath)).to_be_lt(0_i32)
      expect(kvm_abi.open_ro(fpath)).to_be_lt(0_i32)
      expect(kvm_abi.close_fd(-1_i32)).to_eq(0_i32)

      fd = kvm_abi.open_create_rw(fpath, 0x180_i32)
      expect(fd).to_be_ge(0_i32)
      expect(kvm_abi.fd_write_bytes(fd, h.str_to_arr("HELLO-POSIX"))).to_eq(0_i32)
      expect(kvm_abi.ftruncate_fd(fd, 8192)).to_eq(0_i32)
      expect(kvm_abi.file_size(fd)).to_eq(8192)
      expect(kvm_abi.fsync_fd(fd)).to_eq(0_i32)

      wbuf = h.str_to_arr("PAGE1-DATA")
      expect(kvm_abi.pwrite_fd(fd, wbuf.as_ptr, wbuf.size, 4096_u64)).to_eq(wbuf.size.to_int)
      rbuf = Array[UInt8].new
      rbuf.resize!(wbuf.size)
      expect(kvm_abi.pread_fd(fd, rbuf.as_mut_ptr, rbuf.size, 4096_u64)).to_eq(wbuf.size.to_int)
      expect(h.arr_to_str(rbuf)).to_eq("PAGE1-DATA")

      ph_rc = kvm_abi.punch_hole(fd, 4096_u64, 4096_u64)
      if ph_rc == 0_i32
        expect(kvm_abi.pread_fd(fd, rbuf.as_mut_ptr, rbuf.size, 4096_u64)).to_eq(wbuf.size.to_int)
        expect(rbuf[0]).to_eq(0_u8)
      end
      expect(kvm_abi.chmod_path(fpath, 0x1A4_u32)).to_eq(0_i32)
      expect(kvm_abi.close_fd(fd)).to_eq(0_i32)

      fd2 = kvm_abi.open_existing_rw(fpath)
      expect(fd2).to_be_ge(0_i32)
      hdr = Array[UInt8].new
      hdr.resize!(11_u64)
      expect(kvm_abi.pread_fd(fd2, hdr.as_mut_ptr, 11_u64, 0_u64)).to_eq(11)
      expect(h.arr_to_str(hdr)).to_eq("HELLO-POSIX")
      _ = kvm_abi.close_fd(fd2)
      expect(kvm_abi.unlink_path(fpath)).to_eq(0_i32)
    end

    it "supports memfd_create, eventfd accumulation/EAGAIN, AF_UNIX nonblocking IPC, and thread helpers" do
      mfd = kvm_abi.memfd_create("hyperion-spec-mfd", 4096_u64)
      expect(mfd).to_be_ge(0_i32)
      mptr = kvm_abi.mmap_fd(mfd, 4096_u64, 0_u64, true, true)
      expect(kvm_abi.mmap_failed?(mptr)).to_be_false
      kvm_abi.mem_write_u32(mptr, 16_u64, 0x1357_2468_u32)
      rptr = kvm_abi.mmap_fd(mfd, 4096_u64, 0_u64, true, false)
      expect(kvm_abi.mem_read_u32(rptr, 16_u64)).to_eq(0x1357_2468_u32)
      _ = kvm_abi.munmap_ptr(rptr, 4096_u64)
      _ = kvm_abi.munmap_ptr(mptr, 4096_u64)
      _ = kvm_abi.close_fd(mfd)

      efd = kvm_abi.eventfd_create(3_u32, true)
      expect(efd).to_be_ge(0_i32)
      expect(kvm_abi.eventfd_signal(efd)).to_eq(0_i32)
      expect(kvm_abi.eventfd_signal(efd)).to_eq(0_i32)
      expect(kvm_abi.eventfd_read(efd)).to_eq(5)
      expect(kvm_abi.eventfd_read(efd)).to_eq(-kvm_abi.EAGAIN.to_int)
      _ = kvm_abi.close_fd(efd)

      spath = "/tmp/hyperion_spec_abi_unix.sock"
      lfd = kvm_abi.unix_listen(spath, 4_i32)
      expect(lfd).to_be_ge(0_i32)
      expect(kvm_abi.unix_accept(lfd)).to_eq(-kvm_abi.EAGAIN)
      cfd = kvm_abi.unix_connect(spath)
      expect(cfd).to_be_ge(0_i32)
      sfd = kvm_abi.unix_accept(lfd)
      expect(sfd).to_be_ge(0_i32)

      expect(kvm_abi.fd_read_nonblock(sfd, 64_u64).unwrap.size).to_eq(0_u64)
      expect(kvm_abi.fd_write_all(cfd, "PING-UNIX".as_bytes)).to_eq(0_i32)
      expect(h.arr_to_str(kvm_abi.fd_read_nonblock(sfd, 64_u64).unwrap)).to_eq("PING-UNIX")
      _ = kvm_abi.close_fd(cfd)
      match kvm_abi.fd_read_nonblock(sfd, 64_u64)
        when Err(code) then _ = expect(code).to_eq(0_i32)
        when Ok(_) then _ = expect(false).to_be_true
      end
      _ = kvm_abi.close_fd(sfd)
      _ = kvm_abi.close_fd(lfd)
      _ = kvm_abi.unlink_path(spath)

      expect(kvm_abi.getpid).to_be_gt(0_i32)
      expect(kvm_abi.gettid).to_be_gt(0_i32)
      expect(kvm_abi.pthread_self).to_be_gt(0_u64)
      expect(kvm_abi.pin_current_thread(0_i32)).to_eq(0_i32)
      expect(kvm_abi.pin_current_thread(-1_i32)).to_be_lt(0_i32)
      expect(kvm_abi.pin_current_thread(1024_i32)).to_be_lt(0_i32)
    end
  end

  context "synthetic struct kvm_run shared page decoding" do
    it "decodes single PIO, string rep outs/ins, MMIO 1/2/4/8B, fail_entry, and internal_error" do
      page = kvm_abi.mmap_anon(4096_u64, false)
      expect(kvm_abi.mmap_failed?(page)).to_be_false

      kvm_abi.kvm_run_set_immediate_exit(page, 1_u8)
      expect(kvm_abi.mem_read_u8(page, kvm_abi.KVM_RUN_OFF_IMMEDIATE_EXIT)).to_eq(1_u8)
      kvm_abi.kvm_run_set_immediate_exit(page, 0_u8)

      kvm_abi.mem_write_u32(page, kvm_abi.KVM_RUN_OFF_EXIT_REASON, kvm_abi.KVM_EXIT_IO)
      kvm_abi.mem_write_u8(page, kvm_abi.KVM_RUN_OFF_IO_DIRECTION, kvm_abi.KVM_EXIT_IO_OUT)
      kvm_abi.mem_write_u8(page, kvm_abi.KVM_RUN_OFF_IO_SIZE, 2_u8)
      kvm_abi.mem_write_u16(page, kvm_abi.KVM_RUN_OFF_IO_PORT, 0x0604_u16)
      kvm_abi.mem_write_u32(page, kvm_abi.KVM_RUN_OFF_IO_COUNT, 1_u32)
      kvm_abi.mem_write_u64(page, kvm_abi.KVM_RUN_OFF_IO_DATA_OFFSET, 1024_u64)
      kvm_abi.kvm_run_io_write_val(page, 0x3400_u32)

      expect(kvm_abi.kvm_run_exit_reason(page)).to_eq(kvm_abi.KVM_EXIT_IO)
      info = kvm_abi.decode_io_exit(page)
      expect(info.direction).to_eq(kvm_abi.KVM_EXIT_IO_OUT)
      expect(info.size).to_eq(2_u8)
      expect(info.port.to_u64).to_eq(0x0604_u64)
      expect(info.count).to_eq(1_u32)
      expect(kvm_abi.kvm_run_io_read_val(page)).to_eq(0x3400_u32)

      kvm_abi.mem_write_u8(page, kvm_abi.KVM_RUN_OFF_IO_SIZE, 4_u8)
      kvm_abi.mem_write_u32(page, kvm_abi.KVM_RUN_OFF_IO_COUNT, 4_u32)
      kvm_abi.kvm_run_io_write_elem(page, 0_u32, 0x1111_1111_u32)
      kvm_abi.kvm_run_io_write_elem(page, 3_u32, 0x4444_4444_u32)
      expect(kvm_abi.kvm_run_io_read_elem(page, 0_u32)).to_eq(0x1111_1111_u32)
      expect(kvm_abi.kvm_run_io_read_elem(page, 3_u32)).to_eq(0x4444_4444_u32)

      expect(kvm_abi.kvm_run_io_write_bytes(page, 4096_u64, h.str_to_arr("0123456789ABCDEF"))).to_be_true
      expect(h.arr_to_str(kvm_abi.kvm_run_io_read_bytes(page, 4096_u64))).to_eq("0123456789ABCDEF")
      kvm_abi.mem_write_u64(page, kvm_abi.KVM_RUN_OFF_IO_DATA_OFFSET, 4090_u64)
      expect(kvm_abi.kvm_run_io_read_bytes(page, 4096_u64).size).to_eq(0_u64)
      expect(kvm_abi.kvm_run_io_write_bytes(page, 4096_u64, h.str_to_arr("0123456789"))).to_be_false

      kvm_abi.mem_write_u32(page, kvm_abi.KVM_RUN_OFF_EXIT_REASON, kvm_abi.KVM_EXIT_MMIO)
      kvm_abi.mem_write_u64(page, kvm_abi.KVM_RUN_OFF_MMIO_PHYS_ADDR, 0xFED0_0000_u64)
      kvm_abi.mem_write_u8(page, kvm_abi.KVM_RUN_OFF_MMIO_IS_WRITE, 1_u8)
      expect(kvm_abi.kvm_run_mmio_addr(page)).to_eq(0xFED0_0000_u64)
      expect(kvm_abi.kvm_run_mmio_is_write(page)).to_eq(1_u8)

      kvm_abi.mem_write_u32(page, kvm_abi.KVM_RUN_OFF_MMIO_LEN, 1_u32)
      kvm_abi.kvm_run_mmio_write_data(page, 0xAB_u64)
      expect(kvm_abi.kvm_run_mmio_read_data(page)).to_eq(0xAB_u64)

      kvm_abi.mem_write_u32(page, kvm_abi.KVM_RUN_OFF_MMIO_LEN, 2_u32)
      kvm_abi.kvm_run_mmio_write_data(page, 0xBEEF_u64)
      expect(kvm_abi.kvm_run_mmio_read_data(page)).to_eq(0xBEEF_u64)

      kvm_abi.mem_write_u32(page, kvm_abi.KVM_RUN_OFF_MMIO_LEN, 4_u32)
      kvm_abi.kvm_run_mmio_write_data(page, 0x1234_5678_u64)
      expect(kvm_abi.kvm_run_mmio_read_data(page)).to_eq(0x1234_5678_u64)

      kvm_abi.mem_write_u32(page, kvm_abi.KVM_RUN_OFF_MMIO_LEN, 8_u32)
      kvm_abi.kvm_run_mmio_write_data(page, 0x0123_4567_89AB_CDEF_u64)
      expect(kvm_abi.kvm_run_mmio_read_data(page)).to_eq(0x0123_4567_89AB_CDEF_u64)

      kvm_abi.mem_write_u64(page, kvm_abi.KVM_RUN_OFF_FAIL_ENTRY_REASON, 0x8000_0021_u64)
      expect(kvm_abi.kvm_run_fail_entry_reason(page)).to_eq(0x8000_0021_u64)
      kvm_abi.mem_write_u32(page, kvm_abi.KVM_RUN_OFF_INTERNAL_SUBERROR, 3_u32)
      expect(kvm_abi.kvm_run_internal_suberror(page)).to_eq(3_u32)

      _ = kvm_abi.munmap_ptr(page, 4096_u64)
    end
  end
end

#[cfg(test)]
describe "memory" do
  context "verified alignment, RAM split, and bounds kernels" do
    it "verifies 4K/2M alignment, low/high RAM split boundaries, disjointness, GPA offset, and UEFI flash base" do
      expect(memory.aligned_4k?(0_u64)).to_be_true
      expect(memory.aligned_4k?(4096_u64)).to_be_true
      expect(memory.aligned_4k?(1_u64)).to_be_false
      expect(memory.align_down_4k(8191_u64)).to_eq(4096_u64)
      expect(memory.align_up_4k(4097_u64)).to_eq(8192_u64)
      expect(memory.aligned_2m?(0x20_0000_u64)).to_be_true
      expect(memory.aligned_2m?(0x10_0000_u64)).to_be_false
      expect(memory.align_up_2m(0x20_0001_u64)).to_eq(0x40_0000_u64)

      s0 = memory.compute_ram_split(0_u64)
      expect(s0.low_size).to_eq(0_u64)
      expect(s0.high_size).to_eq(0_u64)

      s_eq = memory.compute_ram_split(memory.LOW_RAM_MAX)
      expect(s_eq.low_size).to_eq(memory.LOW_RAM_MAX)
      expect(s_eq.high_size).to_eq(0_u64)

      s_16g = memory.compute_ram_split(16384_u64 * 1048576_u64)
      expect(s_16g.low_size).to_eq(memory.LOW_RAM_MAX)
      expect(s_16g.high_size).to_eq(13312_u64 * 1048576_u64)
      expect(s_16g.high_base).to_eq(memory.HIGH_RAM_BASE)
      expect(memory.compute_low_ram_size(16384_u64 * 1048576_u64)).to_eq(memory.LOW_RAM_MAX)
      expect(memory.compute_high_ram_size(16384_u64 * 1048576_u64)).to_eq(13312_u64 * 1048576_u64)

      expect(memory.slot_valid_range?(0x1000_u64, 0x2000_u64)).to_be_true
      expect(memory.slot_valid_range?(0x1000_u64, 0_u64)).to_be_false
      expect(memory.slot_valid_range?(0x1001_u64, 0x1000_u64)).to_be_false
      expect(memory.ranges_disjoint?(0_u64, 0x1000_u64, 0x1000_u64, 0x1000_u64)).to_be_true
      expect(memory.ranges_disjoint?(0x1000_u64, 0x2000_u64, 0x2FFF_u64, 0x1000_u64)).to_be_false
      expect(memory.gpa_in_slot?(0x1000_u64, 4096_u64, 0x1000_u64, 4096_u64)).to_be_true
      expect(memory.gpa_in_slot?(0x1000_u64, 4097_u64, 0x1000_u64, 4096_u64)).to_be_false
      expect(memory.gpa_to_offset(0x1FF8_u64, 8_u64, 0x1000_u64, 4096_u64)).to_be_some_eq(0xFF8_u64)
      expect(memory.gpa_to_offset(0x1FF9_u64, 8_u64, 0x1000_u64, 4096_u64)).to_be_none

      expect(memory.uefi_flash_base(4_u64 * 1048576_u64)).to_eq(0xFFC0_0000_u64)
      expect(memory.uefi_flash_base(2_u64 * 1048576_u64)).to_eq(0xFFE0_0000_u64)
      expect(memory.slot_relocation_valid?(0xC800_0000_u64, 0x100_0000_u64)).to_be_true
      expect(memory.slot_relocation_valid?(0xC800_0001_u64, 0x1000_u64)).to_be_false
    end
  end

  context "GuestMemory slots, VRAM relocation, external SHM preservation, and 4 GiB split" do
    it "manages all slot kinds, relocates VRAM live, preserves existing SHM, and loads files" do
      Factory.reset_sequences!
      empty = memory.GuestMemory.new_empty
      expect(empty.slot_count).to_eq(0_u64)
      expect(empty.slot_at(0_u64)).to_be_none
      expect(empty.slot_by_id(0_u32)).to_be_none

      shmem = match memory.GuestMemory.allocate_shared_ram(1048576_u64, "spec-shared-ram")
        when Ok(m) then m
        when Err(e)
          eputs("FAIL allocate_shared_ram: #{e}")
          assert(false)
          memory.GuestMemory.new_empty
      end
      expect(shmem.slot_count).to_eq(1_u64)
      h.ok_unit!(shmem.write_u64!(0x8000_u64, 0xAABB_CCDD_EEFF_0011_u64))
      expect(shmem.read_u64(0x8000_u64)).to_be_ok_eq(0xAABB_CCDD_EEFF_0011_u64)
      shmem.close!
      shmem.close! # idempotent

      mem = match memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false)
        when Ok(m) then m
        when Err(e)
          eputs("FAIL allocate_ram: #{e}")
          assert(false)
          memory.GuestMemory.new_empty
      end
      match mem.slot_at(0_u64)
        when Some(s0)
          expect(s0.ram?).to_be_true
          expect(s0.kvm_flags).to_eq(0_u32)
          expect(s0.end_gpa).to_eq(2_u64 * 1048576_u64)
        when None
          _ = expect(false).to_be_true
      end

      # Overlap & alignment guards
      expect(mem.add_anon_slot!(0x10_0000_u64, 0x1000_u64)).to_be_err
      expect(mem.add_anon_slot!(0x40_0001_u64, 0x1000_u64)).to_be_err
      expect(mem.add_anon_slot!(0x40_0000_u64, 0_u64)).to_be_err

      # Typed factory fixtures for slots
      fx_mfd = Factory.build(SlotFixture)
      fx_fw = Factory.build(SlotFixture, :firmware)
      fx_vram = Factory.build(SlotFixture, :vram)

      mfd_id = mem.add_memfd_slot!(fx_mfd.gpa, fx_mfd.size, fx_mfd.label, true).unwrap
      expect(test.some!(mem.slot_by_id(mfd_id)).kvm_flags).to_eq(kvm_abi.KVM_MEM_READONLY)

      fw_ro_id = mem.add_firmware_ro_slot!(fx_fw.gpa, fx_fw.size, fx_fw.label).unwrap
      fw_rw_id = mem.add_firmware_rw_slot!(0xFFDF_0000_u64, 65536_u64, "ovmf-vars").unwrap
      expect(test.some!(mem.slot_by_id(fw_ro_id)).kvm_flags).to_eq(kvm_abi.KVM_MEM_READONLY)
      expect(test.some!(mem.slot_by_id(fw_ro_id)).ram?).to_be_false
      expect(test.some!(mem.slot_by_id(fw_rw_id)).kvm_flags).to_eq(0_u32)

      # VRAM allocation & live relocation
      vram_res = mem.alloc_vram_slot!(fx_vram.gpa, fx_vram.size, fx_vram.label).unwrap
      h.ok_unit!(mem.write_u32!(fx_vram.gpa + 0x40_u64, 0x00FF_AA55_u32))
      reloc = mem.relocate_slot!(vram_res.slot_id, 0xD000_0000_u64).unwrap
      expect(reloc.gpa).to_eq(0xD000_0000_u64)
      expect(mem.read_u32(fx_vram.gpa + 0x40_u64)).to_be_err
      expect(mem.read_u32(0xD000_0040_u64)).to_be_ok_eq(0x00FF_AA55_u32)
      expect(mem.relocate_slot!(999_u32, 0xD200_0000_u64)).to_be_err
      expect(mem.relocate_slot!(vram_res.slot_id, 0xD200_0001_u64)).to_be_err
      expect(mem.relocate_slot!(vram_res.slot_id, 0_u64)).to_be_err

      # External SHM create & non-truncating reopen
      shm_path = "/tmp/hyperion_spec_mem_ext.shm"
      _ = kvm_abi.unlink_path(shm_path)
      expect(mem.map_external_shm!(shm_path, 0x40_0000_0000_u64, 65536_u64, false)).to_be_err
      ext1 = mem.map_external_shm!(shm_path, 0x40_0000_0000_u64, 65536_u64, true).unwrap
      expect(ext1.created_new).to_be_true
      h.ok_unit!(mem.write_bytes!(0x40_0000_0000_u64, h.str_to_arr("KEEP-ME-INTACT")))

      mem2 = memory.GuestMemory.new_empty
      ext2 = mem2.map_external_shm!(shm_path, 0x40_0000_0000_u64, 65536_u64, false).unwrap
      expect(ext2.created_new).to_be_false
      expect(h.arr_to_str(mem2.read_bytes(0x40_0000_0000_u64, 14_u64).unwrap)).to_eq("KEEP-ME-INTACT")
      expect(mem2.map_external_shm!(shm_path, 0x41_0000_0000_u64, 131072_u64, false)).to_be_err

      # Bulk copy, zero, reclaim, load_file_at!
      src_arr = h.str_to_arr("BULK-COPY-GUEST-MEM")
      h.ok_unit!(mem.copy_to_guest!(0x10_0000_u64, src_arr.as_ptr, src_arr.size))
      dst_arr = Array[UInt8].new
      dst_arr.resize!(src_arr.size)
      h.ok_unit!(mem.copy_from_guest!(0x10_0000_u64, dst_arr.as_mut_ptr, dst_arr.size))
      expect(h.arr_to_str(dst_arr)).to_eq("BULK-COPY-GUEST-MEM")
      h.ok_unit!(mem.zero_range!(0x10_0000_u64, 4_u64))
      expect(mem.read_u32(0x10_0000_u64)).to_be_ok_eq(0_u32)
      h.ok_unit!(mem.reclaim_pages!(0x10_0000_u64, 4096_u64))
      expect(mem.read_u8(0x10_0004_u64)).to_be_ok_eq(0_u8)
      expect(mem.reclaim_pages!(0x10_0001_u64, 4096_u64)).to_be_err

      load_path = "/tmp/hyperion_spec_load_blob.bin"
      lfd = kvm_abi.open_create_rw(load_path, 0x180_i32)
      expect(kvm_abi.fd_write_bytes(lfd, h.str_to_arr("FIRMWARE-PAYLOAD-1234"))).to_eq(0_i32)
      _ = kvm_abi.close_fd(lfd)
      expect(mem.load_file_at!(0x12_0000_u64, load_path)).to_be_ok_eq(21_u64)
      expect(h.arr_to_str(mem.read_bytes(0x12_0000_u64, 21_u64).unwrap)).to_eq("FIRMWARE-PAYLOAD-1234")
      expect(mem.load_file_at!(0x12_0000_u64, "/tmp/no_such_hyperion_file_999.bin")).to_be_err
      expect(mem.load_file_at!(0x1F_FFF8_u64, load_path)).to_be_err

      mem2.close!
      mem.close!
      _ = fs.remove_file(shm_path)
      _ = fs.remove_file(load_path)
    end

    it "splits 4 GiB RAM cleanly around the 3..4 GiB PCI MMIO hole" do
      mem4g = memory.GuestMemory.allocate_ram(4096_u64 * 1048576_u64, false).unwrap
      expect(mem4g.slot_count).to_eq(2_u64)
      expect(mem4g.low_ram_size).to_eq(memory.LOW_RAM_MAX)
      expect(mem4g.high_ram_size).to_eq(1024_u64 * 1048576_u64)
      expect(mem4g.read_u32(0xC000_0000_u64)).to_be_err
      expect(mem4g.read_u32(0xFFFF_FFF0_u64)).to_be_err
      h.ok_unit!(mem4g.write_u64!(memory.HIGH_RAM_BASE + 0x1000_u64, 0xFEED_FACE_CAFE_BEEF_u64))
      expect(mem4g.read_u64(memory.HIGH_RAM_BASE + 0x1000_u64)).to_be_ok_eq(0xFEED_FACE_CAFE_BEEF_u64)
      mem4g.close!
    end

    it "fails closed when mmap_anon or open_existing_rw fail (native syscall stubs)" do
      allow(kvm_abi.mmap_anon).to_return(kvm_abi.u64_to_ptr(0_u64))
      expect(memory.GuestMemory.allocate_ram(1048576_u64, false)).to_be_err

      mem = memory.GuestMemory.new_empty
      allow(kvm_abi.open_existing_rw).to_return(-13_i32) # -EACCES
      expect(mem.map_external_shm!("/dev/shm/denied.shm", 0x40_0000_0000_u64, 65536_u64, true)).to_be_err
    end
  end
end
