# Hyperion Stage 1 Storage RSpec Suite (`STO-01` .. `STO-06`)
#
# Run with: `dm test hyperion/spec/storage_spec.dm`
#
# Covers:
#   - STO-01: `io_uring` SQE/CQE ring layout, verified ring math, async scheduler
#             (NOP/READ/WRITE/FSYNC/FALLOCATE, IOSQE_IO_LINK cancellation, drain),
#             Packed Virtqueue (wrap-counter flip, avail/used flags), VirtIO-Blk MQ
#   - STO-02: `vhost-user` protocol header/frame encode/decode, SCM_RIGHTS FD table,
#             `VhostUserBlkClient` full handshake state machine + `mock(VhostUserTransport)`
#   - STO-03: `VirtioFs` device model, 36B FUSE tag config, hiprio+req queues,
#             DAX window GPA/size allocator with verified bounds, `vhost-user-fs` binding
#   - STO-04: Emulated PCIe NVMe 1.4/2.0 Controller (BAR0 CAP/VS/CC/CSTS/AQA/ASQ/ACQ,
#             doorbell offset math, Admin Identify/CreateIOQ/DeleteIOQ/Features,
#             I/O Read/Write/Flush/DSM-Deallocate, RO & LBA OOB guards)
#   - STO-05: `VirtioScsi` controller (CDB parsing: TUR, INQUIRY, READ_CAPACITY_10/16,
#             READ_10/16, WRITE_10/16, UNMAP), hotplug LUNs, live resize + Unit Attention,
#             and dual token-bucket IOPS/BW QoS throttler
#   - STO-06: Changed Block Tracking (CBT) Persistent Dirty Bitmap engine (verified
#             granularity/bit-index math, mark-dirty, clear, coalesced extent export,
#             merge, rotate, persistent binary round-trip)

module HyperionStorageSpec

import std.test
import src.io_uring as io_uring
import src.vhost_user as vhost_user
import src.nvme as nvme
import src.virtio_storage as vsto

# ============================================================================
# Typed RSpec Factories for Storage Fixtures
# ============================================================================

struct DiskFixtureSpec
  id: Int64
  name: String
  sectors: UInt64
  block_size: UInt64
  read_only: Bool
  iops_limit: UInt64
end

#[cfg(test)]
factory DiskFixtureSpec do
  sequence(:id) { |n| n }
  sequence(:name) { |n| "disk-#{n}" }
  sectors 64_u64
  block_size 512_u64
  read_only false
  iops_limit 0_u64

  trait :readonly do
    read_only true
  end

  trait :throttled do
    iops_limit 2_u64
  end

  trait :format_4k do
    block_size 4096_u64
  end
end

# ============================================================================
# Helper Constructors
# ============================================================================

def make_pattern_buf(len: UInt64, seed: UInt8) -> Array[UInt8]
  buf = Array[UInt8].new
  buf.resize!(len)
  i = 0_u64
  while i < len
    buf[i] = ((seed.to_u64 + i) & 0xFF_u64).to_u8
    i += 1_u64
  end
  buf
end

def make_cdb_read10(lba: UInt32, blocks: UInt16) -> Array[UInt8]
  cdb = Array[UInt8].new
  cdb.resize!(10_u64)
  cdb[0] = vsto.SCSI_OP_READ_10
  cdb[2] = ((lba >> 24_u32) & 0xFF_u32).to_u8
  cdb[3] = ((lba >> 16_u32) & 0xFF_u32).to_u8
  cdb[4] = ((lba >> 8_u32) & 0xFF_u32).to_u8
  cdb[5] = (lba & 0xFF_u32).to_u8
  cdb[7] = ((blocks >> 8_u16) & 0xFF_u16).to_u8
  cdb[8] = (blocks & 0xFF_u16).to_u8
  cdb
end

def make_cdb_write10(lba: UInt32, blocks: UInt16) -> Array[UInt8]
  mut cdb = make_cdb_read10(lba, blocks)
  cdb[0] = vsto.SCSI_OP_WRITE_10
  cdb
end

def make_cdb_read16(lba: UInt64, blocks: UInt32) -> Array[UInt8]
  cdb = Array[UInt8].new
  cdb.resize!(16_u64)
  cdb[0] = vsto.SCSI_OP_READ_16
  cdb[2] = ((lba >> 56_u64) & 0xFF_u64).to_u8
  cdb[3] = ((lba >> 48_u64) & 0xFF_u64).to_u8
  cdb[4] = ((lba >> 40_u64) & 0xFF_u64).to_u8
  cdb[5] = ((lba >> 32_u64) & 0xFF_u64).to_u8
  cdb[6] = ((lba >> 24_u64) & 0xFF_u64).to_u8
  cdb[7] = ((lba >> 16_u64) & 0xFF_u64).to_u8
  cdb[8] = ((lba >> 8_u64) & 0xFF_u64).to_u8
  cdb[9] = (lba & 0xFF_u64).to_u8
  cdb[10] = ((blocks >> 24_u32) & 0xFF_u32).to_u8
  cdb[11] = ((blocks >> 16_u32) & 0xFF_u32).to_u8
  cdb[12] = ((blocks >> 8_u32) & 0xFF_u32).to_u8
  cdb[13] = (blocks & 0xFF_u32).to_u8
  cdb
end

def make_cdb_write16(lba: UInt64, blocks: UInt32) -> Array[UInt8]
  mut cdb = make_cdb_read16(lba, blocks)
  cdb[0] = vsto.SCSI_OP_WRITE_16
  cdb
end

def make_unmap_param_list(lba: UInt64, blocks: UInt32) -> Array[UInt8]
  # 8-byte header + 16-byte descriptor = 24 bytes
  buf = Array[UInt8].new
  buf.resize!(24_u64)
  buf[1] = 22_u8 # UNMAP data length (24 - 2)
  buf[3] = 16_u8 # UNMAP block descriptor data length
  buf[8] = ((lba >> 56_u64) & 0xFF_u64).to_u8
  buf[9] = ((lba >> 48_u64) & 0xFF_u64).to_u8
  buf[10] = ((lba >> 40_u64) & 0xFF_u64).to_u8
  buf[11] = ((lba >> 32_u64) & 0xFF_u64).to_u8
  buf[12] = ((lba >> 24_u64) & 0xFF_u64).to_u8
  buf[13] = ((lba >> 16_u64) & 0xFF_u64).to_u8
  buf[14] = ((lba >> 8_u64) & 0xFF_u64).to_u8
  buf[15] = (lba & 0xFF_u64).to_u8
  buf[16] = ((blocks >> 24_u32) & 0xFF_u32).to_u8
  buf[17] = ((blocks >> 16_u32) & 0xFF_u32).to_u8
  buf[18] = ((blocks >> 8_u32) & 0xFF_u32).to_u8
  buf[19] = (blocks & 0xFF_u32).to_u8
  buf
end

# ============================================================================
# STO-01: Async I/O (`io_uring`) + Packed Virtqueue + VirtIO-Blk Multi-Queue
# ============================================================================

#[cfg(test)]
describe "STO-01: io_uring, Packed Virtqueues & VirtIO-Blk Multi-Queue" do
  context "io_uring verified ring math and ABI sizes" do
    it "verifies SQE=64B, CQE=16B, masks, slots, offsets, and I/O bounds" do
      expect(io_uring.uring_ring_mask(64_u32)).to_eq(63_u32)
      expect(io_uring.uring_ring_slot(67_u32, 64_u32)).to_eq(3_u32)
      expect(io_uring.uring_ring_pending(10_u32, 22_u32, 64_u32)).to_eq(12_u32)
      expect(io_uring.uring_ring_free_slots(10_u32, 22_u32, 64_u32)).to_eq(52_u32)
      expect(io_uring.uring_sqe_byte_offset(0x1000_u64, 5_u64)).to_eq(0x1000_u64 + 320_u64)
      expect(io_uring.uring_cqe_byte_offset(0x2000_u64, 5_u64)).to_eq(0x2000_u64 + 80_u64)
      expect(io_uring.uring_io_bounds_valid?(512_u64, 512_u64, 1024_u64)).to_be_true
      expect(io_uring.uring_io_bounds_valid?(512_u64, 513_u64, 1024_u64)).to_be_false
      expect(io_uring.uring_batch_count(10_u32, 4_u32)).to_eq(4_u32)
      expect(io_uring.uring_power_of_two?(128_u32)).to_be_true
      expect(io_uring.uring_power_of_two?(100_u32)).to_be_false
    end

    it "rejects non-power-of-2 ring sizes" do
      expect(io_uring.IoUringEngine.create(12_u32).err?).to_be_true
    end
  end

  context "IoUringEngine async scheduler" do
    it "executes NOP, WRITE, READ, FSYNC, and FALLOCATE (discard) batches" do
      mut eng = io_uring.IoUringEngine.create(16_u32).unwrap
      mut backend = io_uring.MemBlockBackend.create(4096_u64)

      payload = make_pattern_buf(512_u64, 0x30_u8)
      expect(eng.submit_nop!(1_u64).ok?).to_be_true
      expect(eng.submit_write!(0_i32, 512_u64, payload, 2_u64).ok?).to_be_true
      expect(eng.submit_fsync!(0_i32, 3_u64, true, io_uring.IOSQE_IO_DRAIN).ok?).to_be_true
      expect(eng.submit_read!(0_i32, 512_u64, 512_u32, 4_u64).ok?).to_be_true

      processed = eng.submit_and_process!(mut backend)
      expect(processed).to_eq(4_u32)
      expect(eng.stats.fsync_total).to_eq(1_u64)
      expect(eng.stats.drain_barriers).to_eq(1_u64)
      expect(eng.stats.bytes_written).to_eq(512_u64)
      expect(eng.stats.bytes_read).to_eq(512_u64)

      cqes = eng.reap_batch!(4_u32)
      expect(cqes.size).to_eq(4_u64)
      expect(cqes[0].user_data).to_eq(1_u64)
      expect(cqes[0].res).to_eq(0_i32)
      expect(cqes[1].res).to_eq(512_i32)
      expect(cqes[2].res).to_eq(0_i32)
      expect(cqes[3].res).to_eq(512_i32)

      read_back = eng.take_read_result!(4_u64).unwrap
      expect(read_back[0]).to_eq(0x30_u8)
      expect(read_back[511]).to_eq(0x2F_u8)
      # Verify zero payload leak after write & read consumption
      expect(eng.pending_payload_count).to_eq(0_u64)

      # Discard zeroes the range (via top-level generic submit_and_process_backend!)
      expect(eng.submit_fallocate!(0_i32, 0_u32, 512_u64, 512_u64, 5_u64).ok?).to_be_true
      expect(io_uring.submit_and_process_backend!(mut eng, mut backend)).to_eq(1_u32)
      expect(backend.byte_at(512_u64)).to_eq(0_u8)
      expect(backend.discard_count).to_eq(1_u64)
    end

    it "executes LIVE Linux kernel io_uring_setup + io_uring_enter (NOP, WRITE, FSYNC, READ) on a real /tmp file" do
      tmp_path = "/tmp/hyperion_live_uring_test.bin"
      fd = io_uring.live_open_rw_create(tmp_path)
      expect(fd >= 0_i32).to_be_true

      mut ring = io_uring.LiveIoUring.setup(16_u32).unwrap
      # 1. Real kernel IORING_OP_NOP
      expect(ring.submit_nop!(1001_u64).ok?).to_be_true
      expect(ring.enter_and_wait!(1_u32, 1_u32).ok?).to_be_true
      c_nop = ring.reap_cqe!.unwrap
      expect(c_nop.user_data).to_eq(1001_u64)
      expect(c_nop.res).to_eq(0_i32)

      # 2. Real kernel IORING_OP_WRITE + IORING_OP_FSYNC
      wbuf = make_pattern_buf(4096_u64, 0xA5_u8)
      expect(ring.submit_write_buf!(fd, 0_u64, wbuf, 1002_u64).ok?).to_be_true
      expect(ring.enter_and_wait!(1_u32, 1_u32).ok?).to_be_true
      c_wr = ring.reap_cqe!.unwrap
      expect(c_wr.user_data).to_eq(1002_u64)
      expect(c_wr.res).to_eq(4096_i32)

      expect(ring.submit_fsync!(fd, 1003_u64, true).ok?).to_be_true
      expect(ring.enter_and_wait!(1_u32, 1_u32).ok?).to_be_true
      c_fs = ring.reap_cqe!.unwrap
      expect(c_fs.user_data).to_eq(1003_u64)
      expect(c_fs.res).to_eq(0_i32)

      # 3. Real kernel IORING_OP_READ back into a fresh buffer and verify exact bytes
      mut rbuf = Array[UInt8].new
      rbuf.resize!(4096_u64)
      expect(ring.submit_read_buf!(fd, 0_u64, mut rbuf, 1004_u64).ok?).to_be_true
      expect(ring.enter_and_wait!(1_u32, 1_u32).ok?).to_be_true
      c_rd = ring.reap_cqe!.unwrap
      expect(c_rd.user_data).to_eq(1004_u64)
      expect(c_rd.res).to_eq(4096_i32)
      expect(rbuf[0]).to_eq(0xA5_u8)
      expect(rbuf[1]).to_eq(0xA6_u8)
      expect(rbuf[4095]).to_eq(0xA4_u8)

      ring.close!
      io_uring.live_close_fd(fd)
      io_uring.live_unlink_file(tmp_path)
    end

    it "cancels subsequent linked SQEs with -ECANCELED when an IOSQE_IO_LINK fails" do
      mut eng = io_uring.IoUringEngine.create(16_u32).unwrap
      mut ro_backend = io_uring.MemBlockBackend.create(1024_u64, true)

      # Linked write to RO backend fails with -EROFS -> linked fsync must be cancelled (-ECANCELED)
      expect(eng.submit_write!(0_i32, 0_u64, make_pattern_buf(64_u64, 1_u8), 10_u64, io_uring.IOSQE_IO_LINK).ok?).to_be_true
      expect(eng.submit_fsync!(0_i32, 11_u64).ok?).to_be_true
      expect(eng.submit_nop!(12_u64).ok?).to_be_true

      expect(eng.submit_and_process!(mut ro_backend)).to_eq(3_u32)
      c1 = eng.reap_cqe!.unwrap
      c2 = eng.reap_cqe!.unwrap
      c3 = eng.reap_cqe!.unwrap

      expect(c1.res).to_eq(io_uring.IORING_ERR_EROFS)
      expect(c2.res).to_eq(io_uring.IORING_ERR_ECANCELED)
      expect(c3.res).to_eq(0_i32)
      expect(eng.stats.linked_cancelled).to_eq(1_u64)
    end
  end

  context "Packed Virtqueue (VirtIO 1.1+) & VirtIO-Blk Multi-Queue Dispatcher" do
    it "verifies wrap-counter flipping and avail/used flag transitions across full ring wrap" do
      mut pvq = vsto.PackedVirtqueue.create(4_u32).unwrap
      expect(pvq.driver_wrap).to_be_true
      expect(pvq.device_wrap).to_be_true

      # Fill all 4 slots (wrap counter flips from true -> false after 4th slot)
      i = 0_u16
      while i < 4_u16
        slot = pvq.driver_submit!(0x1000_u64 + i.to_u64 * 512_u64, 512_u32, i)
        expect(slot).to_eq(i.to_u32)
        i += 1_u16
      end
      expect(pvq.driver_idx).to_eq(0_u32)
      expect(pvq.driver_wrap).to_be_false

      # Device polls all 4 available descriptors and marks them used
      j = 0_u16
      while j < 4_u16
        d = pvq.device_poll_avail!.unwrap
        expect(d.id).to_eq(j)
        pvq.device_mark_used!(d.id, 512_u32, true)
        j += 1_u16
      end
      expect(pvq.device_wrap).to_be_false
      expect(pvq.used_wrap).to_be_false
      expect(pvq.device_poll_avail!.none?).to_be_true

      # Second wrap generation (wrap_counter = false): submit & poll works seamlessly
      pvq.driver_submit!(0x9000_u64, 1024_u32, 42_u16, vsto.VIRTQ_PACKED_DESC_F_WRITE)
      d2 = pvq.device_poll_avail!.unwrap
      expect(d2.id).to_eq(42_u16)
      expect(vsto.packed_desc_is_avail?(d2.flags, false)).to_be_true
      expect(vsto.packed_desc_is_used?(d2.flags, false)).to_be_false
    end

    it "dispatches VirtIO-Blk multi-queue I/O across vCPUs via Packed VQ + io_uring" do
      mut disp = vsto.VirtioBlkMqDispatcher.create(4_u32, 16_u32).unwrap
      mut backend = io_uring.MemBlockBackend.create(8192_u64)

      q0 = disp.dispatch_write!(0_u32, 100_u16, 0_u64, make_pattern_buf(512_u64, 0xAA_u8)).unwrap
      q1 = disp.dispatch_write!(5_u32, 101_u16, 512_u64, make_pattern_buf(512_u64, 0x55_u8)).unwrap
      expect(q0).to_eq(0_u32)
      expect(q1).to_eq(1_u32) # 5 % 4 == 1

      completed = disp.process_all!(mut backend)
      expect(completed).to_eq(2_u32)
      expect(disp.total_completed).to_eq(2_u64)
      expect(backend.byte_at(0_u64)).to_eq(0xAA_u8)
      expect(backend.byte_at(512_u64)).to_eq(0x55_u8)

      q2 = disp.dispatch_read!(2_u32, 102_u16, 512_u64, 512_u32).unwrap
      expect(q2).to_eq(2_u32)
      expect(disp.process_all!(mut backend)).to_eq(1_u32)
    end
  end
end

# ============================================================================
# STO-02: `vhost-user` Protocol Core & `vhost-user-blk` Client
# ============================================================================

#[cfg(test)]
describe "STO-02: vhost-user Protocol Core & VhostUserBlkClient" do
  context "verified framing, wire codec, and SCM_RIGHTS FD table" do
    it "encodes and decodes vhost-user frames and enforces FD table limits" do
      expect(vhost_user.vhost_user_header_valid?(1_u32, 128_u32)).to_be_true
      expect(vhost_user.vhost_user_header_valid?(2_u32, 128_u32)).to_be_false
      expect(vhost_user.vhost_user_frame_total_bytes(40_u32)).to_eq(52_u64)
      expect(vhost_user.vhost_user_mem_table_bytes(2_u32)).to_eq(72_u64)

      mut fds = vhost_user.ScmRightsFdTable.empty
      for k in 10_i32..17_i32
        expect(fds.push_fd!(k).ok?).to_be_true
      end
      expect(fds.full?).to_be_true
      expect(fds.push_fd!(99_i32).err?).to_be_true
      expect(fds.get_fd(0_u32)).to_eq(Some(10_i32))

      payload = make_pattern_buf(16_u64, 7_u8)
      frame = vhost_user.VhostUserFrame.new_request(vhost_user.VHOST_USER_SET_FEATURES, payload, fds, true).unwrap
      raw = frame.encode_bytes
      expect(raw.size).to_eq(28_u64)

      decoded = vhost_user.VhostUserFrame.decode_bytes(raw, vhost_user.ScmRightsFdTable.empty).unwrap
      expect(decoded.header.request).to_eq(vhost_user.VHOST_USER_SET_FEATURES)
      expect(decoded.header.version).to_eq(1_u32)
      expect(decoded.header.need_reply?).to_be_true
      expect(decoded.payload.size).to_eq(16_u64)
      expect(decoded.payload[0]).to_eq(7_u8)
    end
  end

  context "VhostUserBlkClient full handshake state machine" do
    it "negotiates features, owner, config, mem_table, vrings, and activation against stub server" do
      mut server = vhost_user.VhostUserBlkServerStub.create(2097152_u64, 4_u16, 4096_u32)
      mut client = vhost_user.VhostUserBlkClient.create("/run/hyperion/spdk-blk0.sock")

      expect(client.connect!(mut server).ok?).to_be_true
      expect(client.max_queues).to_eq(4_u32)
      expect(client.set_owner!(mut server).ok?).to_be_true
      expect(server.owner_set).to_be_true

      expect(client.set_features!(mut server, client.backend_features).ok?).to_be_true
      cfg = client.fetch_blk_config!(mut server).unwrap
      expect(cfg.capacity_sectors).to_eq(2097152_u64)
      expect(cfg.blk_size).to_eq(4096_u32)
      expect(cfg.num_queues).to_eq(4_u16)

      regions = Array[vhost_user.VhostUserMemRegion].new
      regions.push!(vhost_user.VhostUserMemRegion.new(
        guest_phys_addr: 0_u64,
        memory_size: 1073741824_u64,
        userspace_addr: 0x7F00_0000_0000_u64,
        mmap_offset: 0_u64,
        fd: 15_i32
      ))
      expect(client.set_mem_table!(mut server, regions).ok?).to_be_true
      expect(server.mem_region_count).to_eq(1_u32)

      vring = vhost_user.VhostUserVringConfig.new(
        index: 0_u32,
        num: 256_u32,
        base: 0_u32,
        addr: vhost_user.VhostUserVringAddr.new(
          index: 0_u32, flags: 0_u32,
          desc_user_addr: 0x7F00_0001_0000_u64,
          used_user_addr: 0x7F00_0001_2000_u64,
          avail_user_addr: 0x7F00_0001_1000_u64,
          log_guest_addr: 0_u64
        ),
        kick_fd: 20_i32,
        call_fd: 21_i32,
        enabled: false
      )
      expect(client.configure_vring!(mut server, vring).ok?).to_be_true
      expect(client.activate!(mut server).ok?).to_be_true
      expect(server.enabled_vrings).to_eq(1_u32)

      expect(client.reset_owner!(mut server).ok?).to_be_true
      expect(server.owner_set).to_be_false
    end

    it "fails closed when mocked VhostUserTransport returns an error" do
      mut transport = mock(vhost_user.VhostUserTransport) do |m|
        m.expect(:exchange!).once.and_return(Err("ECONNRESET"))
      end
      res = vhost_user.vhost_user_probe_features(mut transport)
      expect(res.err?).to_be_true
    end

    it "transfers a live memfd FD + vhost-user frame across real AF_UNIX socketpair via SCM_RIGHTS" do
      mut pair = vhost_user.LiveVhostUserSocket.create_pair.unwrap
      secret = make_pattern_buf(64_u64, 0x5A_u8)
      memfd = vhost_user.live_create_memfd("hyperion-vu-ram", secret).unwrap

      # Build a VHOST_USER_SET_MEM_TABLE frame carrying the real memfd via SCM_RIGHTS
      mut fds = vhost_user.ScmRightsFdTable.single(memfd)
      payload = make_pattern_buf(40_u64, 1_u8)
      frame = vhost_user.VhostUserFrame.new_request(vhost_user.VHOST_USER_SET_MEM_TABLE, payload, fds, true).unwrap

      sent = pair.client.send_frame!(frame).unwrap
      expect(sent).to_eq(52_u64) # 12B header + 40B payload

      rx = pair.server.recv_frame!.unwrap
      expect(rx.header.request).to_eq(vhost_user.VHOST_USER_SET_MEM_TABLE)
      expect(rx.header.need_reply?).to_be_true
      expect(rx.payload.size).to_eq(40_u64)
      expect(rx.fds.count).to_eq(1_u32)

      rx_fd = rx.fds.get_fd(0_u32).unwrap
      expect(rx_fd >= 0_i32).to_be_true
      expect(rx_fd != memfd).to_be_true # kernel duplicated FD into new descriptor number

      # Reading from the received SCM_RIGHTS FD returns the exact shared RAM bytes!
      read_back = vhost_user.live_pread_fd(rx_fd, 64_u64, 0).unwrap
      expect(read_back.size).to_eq(64_u64)
      expect(read_back[0]).to_eq(0x5A_u8)
      expect(read_back[63]).to_eq(0x99_u8)

      vhost_user.live_close_fd(rx_fd)
      vhost_user.live_close_fd(memfd)
      pair.client.close!
      pair.server.close!
    end
  end
end

# ============================================================================
# STO-03: `VirtioFs` Device Model + DAX Window Allocator
# ============================================================================

#[cfg(test)]
describe "STO-03: VirtioFs Device Model & DAX Window" do
  it "validates 36-byte FUSE tag config, hiprio+req queues, and vhost-user-fs binding" do
    mut fsdev = vsto.VirtioFsDevice.create("workspace", 4_u32, 0x2_0000_0000_u64, 65536_u64, "/run/virtiofsd.sock").unwrap
    expect(fsdev.total_queues).to_eq(5_u32)

    cfg_bytes = fsdev.config.encode
    expect(cfg_bytes.size).to_eq(40_u64)
    expect(cfg_bytes[0]).to_eq(0x77_u8) # 'w'
    expect(cfg_bytes[9]).to_eq(0_u8)    # zero-padded
    expect(cfg_bytes[36]).to_eq(4_u8)   # num_request_queues = 4

    expect(fsdev.bind_vhost_user!.ok?).to_be_true
    expect(fsdev.vhost_bound).to_be_true

    expect(fsdev.dispatch_queue!(0_u32).ok?).to_be_true
    expect(fsdev.dispatch_queue!(1_u32).ok?).to_be_true
    expect(fsdev.dispatch_queue!(4_u32).ok?).to_be_true
    expect(fsdev.dispatch_queue!(5_u32).err?).to_be_true
    expect(fsdev.hiprio_requests).to_eq(1_u64)
    expect(fsdev.fuse_requests).to_eq(2_u64)
  end

  it "allocates page-aligned DAX GPA mappings with verified bounds and unmaps cleanly" do
    mut dax = vsto.DaxWindowAllocator.create(0x4_0000_0000_u64, 16384_u64).unwrap
    m1 = dax.map_region!(1001_u64, 100_u64).unwrap
    expect(m1.offset).to_eq(0_u64)
    expect(m1.len).to_eq(4096_u64)
    expect(m1.gpa).to_eq(0x4_0000_0000_u64)

    m2 = dax.map_region!(1002_u64, 8192_u64).unwrap
    expect(m2.offset).to_eq(4096_u64)
    expect(m2.gpa).to_eq(0x4_0000_1000_u64)
    expect(dax.used_bytes).to_eq(12288_u64)

    # Exceeding remaining 4 KiB fails cleanly
    expect(dax.map_region!(1003_u64, 8192_u64).err?).to_be_true

    expect(dax.unmap_by_gpa!(m1.gpa)).to_be_true
    expect(dax.active_count).to_eq(1_u64)
    expect(dax.used_bytes).to_eq(8192_u64)

    # Reclaimed 4 KiB slot at offset 0 is reused by free-list (no bump leak!)
    m3 = dax.map_region!(1004_u64, 4096_u64).unwrap
    expect(m3.offset).to_eq(0_u64)
    expect(m3.gpa).to_eq(0x4_0000_0000_u64)
    expect(dax.used_bytes).to_eq(12288_u64)

    # Unmapping both regions coalesces and reclaims the entire 16 KiB window
    expect(dax.unmap_by_gpa!(m3.gpa)).to_be_true
    expect(dax.unmap_by_gpa!(m2.gpa)).to_be_true
    expect(dax.used_bytes).to_eq(0_u64)
    m_full = dax.map_region!(1005_u64, 16384_u64).unwrap
    expect(m_full.offset).to_eq(0_u64)
    expect(m_full.len).to_eq(16384_u64)
  end
end

# ============================================================================
# STO-04: Emulated PCIe NVMe 1.4/2.0 Controller
# ============================================================================

#[cfg(test)]
describe "STO-04: Emulated PCIe NVMe 1.4/2.0 Controller" do
  context "verified doorbell, AQA, and BAR0 MMIO lifecycle" do
    it "verifies doorbell offsets across DSTRD values and BAR0 enable/reset flow" do
      expect(nvme.nvme_doorbell_offset(0_u32, false, 0_u32)).to_eq(0x1000_u64)
      expect(nvme.nvme_doorbell_offset(0_u32, true, 0_u32)).to_eq(0x1004_u64)
      expect(nvme.nvme_doorbell_offset(1_u32, false, 0_u32)).to_eq(0x1008_u64)
      expect(nvme.nvme_doorbell_offset(1_u32, true, 1_u32)).to_eq(0x1018_u64)
      expect(nvme.nvme_aqa_asqs(0x003F_001F_u32)).to_eq(32_u32)
      expect(nvme.nvme_aqa_acqs(0x003F_001F_u32)).to_eq(64_u32)

      mut ctrl = nvme.NvmeController.create("HYP-NVME-001")
      expect(ctrl.mmio_read32(nvme.NVME_REG_VS)).to_eq(nvme.NVME_VS_2_0)
      expect(ctrl.ready?).to_be_false

      # Configure AQA (ASQS=16, ACQS=16), ASQ, ACQ, then enable CC.EN
      ctrl.mmio_write32(nvme.NVME_REG_AQA, 0x000F_000F_u32)
      ctrl.mmio_write64(nvme.NVME_REG_ASQ, 0x0010_0000_u64)
      ctrl.mmio_write64(nvme.NVME_REG_ACQ, 0x0011_0000_u64)
      ctrl.mmio_write32(nvme.NVME_REG_CC, nvme.NVME_CC_EN | 0x0046_0000_u32)

      expect(ctrl.ready?).to_be_true
      expect(ctrl.active_sq_count).to_eq(1_u32)
      expect(ctrl.active_cq_count).to_eq(1_u32)
    end
  end

  context "Admin Queue & NVM I/O Queue end-to-end command execution" do
    it "handles Identify, CreateIOQ, Read/Write/Flush/DSM-Deallocate, and DeleteIOQ" do
      Factory.reset_sequences!
      spec = Factory.build(DiskFixtureSpec)

      mut ctrl = nvme.NvmeController.create("SN-HYPERION-42")
      ns1 = nvme.NvmeNamespace.create(1_u32, spec.sectors, spec.block_size, spec.read_only).unwrap
      expect(ctrl.attach_namespace!(ns1).ok?).to_be_true

      ctrl.mmio_write32(nvme.NVME_REG_AQA, 0x001F_001F_u32)
      ctrl.mmio_write64(nvme.NVME_REG_ASQ, 0x10000_u64)
      ctrl.mmio_write64(nvme.NVME_REG_ACQ, 0x20000_u64)
      ctrl.mmio_write32(nvme.NVME_REG_CC, nvme.NVME_CC_EN)

      # 1. Identify Controller & Namespace
      expect(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.identify(1_u16, nvme.NVME_CNS_CONTROLLER)).ok?).to_be_true
      cqe_id = ctrl.pop_cqe!(0_u16).unwrap
      expect(cqe_id.success?).to_be_true
      expect(ctrl.last_identify_buf.size).to_eq(4096_u64)
      expect(ctrl.last_identify_buf[4]).to_eq(0x53_u8) # 'S' from SN-HYPERION-42

      expect(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.identify(2_u16, nvme.NVME_CNS_NAMESPACE, 1_u32)).ok?).to_be_true
      expect(ctrl.pop_cqe!(0_u16).unwrap.success?).to_be_true
      expect(ctrl.last_identify_buf[0]).to_eq(64_u8) # NSZE = 64

      # 2. Create I/O CQ #1 and I/O SQ #1
      expect(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.create_io_cq(3_u16, 1_u16, 16_u16, 0x30000_u64)).ok?).to_be_true
      expect(ctrl.pop_cqe!(0_u16).unwrap.success?).to_be_true
      expect(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.create_io_sq(4_u16, 1_u16, 1_u16, 16_u16, 0x40000_u64)).ok?).to_be_true
      expect(ctrl.pop_cqe!(0_u16).unwrap.success?).to_be_true
      expect(ctrl.active_sq_count).to_eq(2_u32)

      # 3. NVM I/O Write 2 blocks at LBA 4 -> Read back -> Flush -> DSM Deallocate
      wbuf = make_pattern_buf(1024_u64, 0x71_u8)
      ctrl.set_pending_write_data!(wbuf)
      expect(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_write(10_u16, 1_u32, 4_u64, 2_u16)).ok?).to_be_true
      expect(ctrl.pop_cqe!(1_u16).unwrap.success?).to_be_true

      expect(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_read(11_u16, 1_u32, 4_u64, 2_u16)).ok?).to_be_true
      expect(ctrl.pop_cqe!(1_u16).unwrap.success?).to_be_true
      expect(ctrl.last_read_buf.size).to_eq(1024_u64)
      expect(ctrl.last_read_buf[0]).to_eq(0x71_u8)
      expect(ctrl.last_read_buf[1023]).to_eq(0x70_u8)

      expect(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_flush(12_u16, 1_u32)).ok?).to_be_true
      expect(ctrl.pop_cqe!(1_u16).unwrap.success?).to_be_true

      # DSM Deallocate zeroes LBA 4..5
      expect(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_dsm_deallocate(13_u16, 1_u32, 4_u64, 2_u32)).ok?).to_be_true
      expect(ctrl.pop_cqe!(1_u16).unwrap.success?).to_be_true

      expect(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_read(14_u16, 1_u32, 4_u64, 1_u16)).ok?).to_be_true
      expect(ctrl.pop_cqe!(1_u16).unwrap.success?).to_be_true
      expect(ctrl.last_read_buf[0]).to_eq(0_u8)

      # OOB LBA guard returns NVME_SC_LBA_RANGE
      expect(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_read(15_u16, 1_u32, 64_u64, 1_u16)).ok?).to_be_true
      cqe_oob = ctrl.pop_cqe!(1_u16).unwrap
      expect(cqe_oob.status_code).to_eq(nvme.NVME_SC_LBA_RANGE)

      # 4. Delete CQ while SQ still attached fails; Delete SQ then Delete CQ succeeds
      expect(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.delete_io_cq(5_u16, 1_u16)).ok?).to_be_true
      expect(ctrl.pop_cqe!(0_u16).unwrap.status_code).to_eq(nvme.NVME_SC_CQ_INVALID)

      expect(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.delete_io_sq(6_u16, 1_u16)).ok?).to_be_true
      expect(ctrl.pop_cqe!(0_u16).unwrap.success?).to_be_true
      expect(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.delete_io_cq(7_u16, 1_u16)).ok?).to_be_true
      expect(ctrl.pop_cqe!(0_u16).unwrap.success?).to_be_true
      expect(ctrl.active_sq_count).to_eq(1_u32)
      expect(ctrl.active_cq_count).to_eq(1_u32)
    end
  end
end

# ============================================================================
# STO-05: `VirtioScsi` Controller + Hotplug + Live Resize + Token-Bucket QoS
# ============================================================================

#[cfg(test)]
describe "STO-05: VirtioScsi Controller, Hotplug, Live Resize & QoS" do
  it "executes TUR, INQUIRY, READ_CAPACITY_10/16, READ/WRITE_10/16, UNMAP, hotplug & live resize" do
    mut scsi = vsto.VirtioScsiController.create(4_u32)
    lun0 = vsto.ScsiLun.create(0_u8, 0_u16, 32_u64, 512_u64)
    expect(scsi.attach_lun!(lun0).ok?).to_be_true
    expect(scsi.online_lun_count).to_eq(1_u64)

    empty = Array[UInt8].new

    # TEST_UNIT_READY
    tur = Array[UInt8].new
    tur.resize!(6_u64)
    tur[0] = vsto.SCSI_OP_TEST_UNIT_READY
    expect(scsi.execute_cdb!(0_u8, 0_u16, tur, empty).status).to_eq(vsto.SCSI_STATUS_GOOD)

    # INQUIRY
    inq_cdb = Array[UInt8].new
    inq_cdb.resize!(6_u64)
    inq_cdb[0] = vsto.SCSI_OP_INQUIRY
    inq_cdb[4] = 36_u8
    inq_res = scsi.execute_cdb!(0_u8, 0_u16, inq_cdb, empty)
    expect(inq_res.status).to_eq(vsto.SCSI_STATUS_GOOD)
    expect(inq_res.data_in.size).to_eq(36_u64)
    expect(inq_res.data_in[8]).to_eq(0x48_u8) # 'H' from HYPERION

    # READ_CAPACITY_10 & READ_CAPACITY_16
    rc10 = Array[UInt8].new
    rc10.resize!(10_u64)
    rc10[0] = vsto.SCSI_OP_READ_CAPACITY_10
    rc10_res = scsi.execute_cdb!(0_u8, 0_u16, rc10, empty)
    expect(rc10_res.status).to_eq(vsto.SCSI_STATUS_GOOD)
    expect(rc10_res.data_in[3]).to_eq(31_u8) # last_lba = 31

    rc16 = Array[UInt8].new
    rc16.resize!(16_u64)
    rc16[0] = vsto.SCSI_OP_SERVICE_ACTION_IN_16
    rc16[1] = vsto.SCSI_SAI_READ_CAPACITY_16
    rc16[13] = 32_u8
    rc16_res = scsi.execute_cdb!(0_u8, 0_u16, rc16, empty)
    expect(rc16_res.status).to_eq(vsto.SCSI_STATUS_GOOD)
    expect(rc16_res.data_in[7]).to_eq(31_u8)
    expect(rc16_res.data_in[14]).to_eq(0x80_u8) # LBPME=1

    # WRITE_10 + READ_16 + UNMAP
    wdata = make_pattern_buf(512_u64, 0x99_u8)
    expect(scsi.execute_cdb!(0_u8, 0_u16, make_cdb_write10(2_u32, 1_u16), wdata).status).to_eq(vsto.SCSI_STATUS_GOOD)
    r16_res = scsi.execute_cdb!(0_u8, 0_u16, make_cdb_read16(2_u64, 1_u32), empty)
    expect(r16_res.status).to_eq(vsto.SCSI_STATUS_GOOD)
    expect(r16_res.data_in[0]).to_eq(0x99_u8)

    unmap_cdb = Array[UInt8].new
    unmap_cdb.resize!(10_u64)
    unmap_cdb[0] = vsto.SCSI_OP_UNMAP
    unmap_cdb[8] = 24_u8
    expect(scsi.execute_cdb!(0_u8, 0_u16, unmap_cdb, make_unmap_param_list(2_u64, 1_u32)).status).to_eq(vsto.SCSI_STATUS_GOOD)
    r16_after = scsi.execute_cdb!(0_u8, 0_u16, make_cdb_read16(2_u64, 1_u32), empty)
    expect(r16_after.data_in[0]).to_eq(0_u8)

    # Online Live Resize -> arms Unit Attention (0x06 / 0x2A / 0x09) + PARAM_CHANGE event
    expect(scsi.live_resize_lun!(0_u8, 0_u16, 64_u64).ok?).to_be_true
    ua_res = scsi.execute_cdb!(0_u8, 0_u16, tur, empty)
    expect(ua_res.status).to_eq(vsto.SCSI_STATUS_CHECK_CONDITION)
    expect(ua_res.sense_key).to_eq(vsto.SCSI_SENSE_UNIT_ATTENTION)
    expect(ua_res.asc).to_eq(vsto.SCSI_ASC_CAPACITY_DATA_CHANGED)
    expect(ua_res.ascq).to_eq(vsto.SCSI_ASCQ_CAPACITY_DATA_CHANGED)

    # Next READ_CAPACITY_10 reports new size (63)
    rc10_new = scsi.execute_cdb!(0_u8, 0_u16, rc10, empty)
    expect(rc10_new.data_in[3]).to_eq(63_u8)

    # Hot-unplug LUN -> BAD_TARGET
    expect(scsi.detach_lun!(0_u8, 0_u16).ok?).to_be_true
    expect(scsi.online_lun_count).to_eq(0_u64)
    expect(scsi.execute_cdb!(0_u8, 0_u16, tur, empty).response_code).to_eq(vsto.VIRTIO_SCSI_S_BAD_TARGET)
  end

  it "enforces dual token-bucket IOPS and bandwidth QoS throttling with time refill" do
    # 2 IOPS/sec, burst=2, 1024 B/s, burst=1024 B
    qos = vsto.TokenBucketQos.create(2_u64, 2_u64, 1024_u64, 1024_u64, 0_u64)
    mut scsi = vsto.VirtioScsiController.create(2_u32)
    lun = vsto.ScsiLun.create(1_u8, 0_u16, 16_u64, 512_u64, false, qos)
    expect(scsi.attach_lun!(lun).ok?).to_be_true

    empty = Array[UInt8].new
    r1 = scsi.execute_cdb!(1_u8, 0_u16, make_cdb_read10(0_u32, 1_u16), empty, 0_u64)
    r2 = scsi.execute_cdb!(1_u8, 0_u16, make_cdb_read10(1_u32, 1_u16), empty, 0_u64)
    r3 = scsi.execute_cdb!(1_u8, 0_u16, make_cdb_read10(2_u32, 1_u16), empty, 0_u64)
    expect(r1.status).to_eq(vsto.SCSI_STATUS_GOOD)
    expect(r2.status).to_eq(vsto.SCSI_STATUS_GOOD)
    expect(r3.status).to_eq(vsto.SCSI_STATUS_BUSY) # throttled!

    # After 1 second (1_000_000_000 ns), tokens refill and I/O succeeds again
    r4 = scsi.execute_cdb!(1_u8, 0_u16, make_cdb_read10(2_u32, 1_u16), empty, 1_000_000_000_u64)
    expect(r4.status).to_eq(vsto.SCSI_STATUS_GOOD)

    # Overflow-safety check: huge dt_ns + high rate saturates cleanly to burst_cap without UInt64 wrap
    expect(vsto.qos_calc_added_tokens(10_000_000_000_000_000_u64, 5_000_000_000_u64, 1_048_576_u64)).to_eq(1_048_576_u64)
  end
end

# ============================================================================
# STO-06: Changed Block Tracking (CBT) Persistent Dirty Bitmap Engine
# ============================================================================

#[cfg(test)]
describe "STO-06: Changed Block Tracking (CBT) Persistent Dirty Bitmap" do
  it "tracks dirty blocks, coalesces extents, merges, rotates, and round-trips persistent binary format" do
    # 1 MiB disk at 64 KiB granularity => 16 bits
    expect(vsto.cbt_total_bits(1048576_u64, 65536_u64)).to_eq(16_u64)
    expect(vsto.cbt_bit_index(131072_u64, 65536_u64)).to_eq(2_u64)
    expect(vsto.cbt_word_count(16_u64)).to_eq(1_u64)

    mut bm = vsto.DirtyBitmap.create("cbt-root", 1048576_u64, 65536_u64).unwrap
    expect(bm.dirty_block_count).to_eq(0_u64)

    # Mark blocks 1..2 (contiguous) and block 10 (isolated)
    bm.mark_dirty!(65536_u64, 100000_u64)
    bm.mark_dirty!(655360_u64, 4096_u64)
    expect(bm.dirty_block_count).to_eq(3_u64)
    expect(bm.is_dirty?(65536_u64)).to_be_true
    expect(bm.is_dirty?(131072_u64)).to_be_true
    expect(bm.is_dirty?(196608_u64)).to_be_false
    expect(bm.is_dirty?(655360_u64)).to_be_true

    extents = bm.export_extents
    expect(extents.size).to_eq(2_u64)
    expect(extents[0].offset_bytes).to_eq(65536_u64)
    expect(extents[0].length_bytes).to_eq(131072_u64)
    expect(extents[1].offset_bytes).to_eq(655360_u64)
    expect(extents[1].length_bytes).to_eq(65536_u64)

    # Persistent binary encode/decode round-trip
    raw = bm.encode_persistent
    restored = vsto.DirtyBitmap.decode_persistent("cbt-restored", raw).unwrap
    expect(restored.dirty_block_count).to_eq(3_u64)
    expect(restored.generation).to_eq(1_u64)
    expect(restored.is_dirty?(655360_u64)).to_be_true

    # Rotate for incremental backup -> frozen keeps dirty bits, active is cleared & generation=2
    frozen = bm.rotate!("cbt-snap-1")
    expect(frozen.dirty_block_count).to_eq(3_u64)
    expect(frozen.enabled).to_be_false
    expect(bm.dirty_block_count).to_eq(0_u64)
    expect(bm.generation).to_eq(2_u64)

    # New write on active + merge_from!(frozen) produces union of dirty blocks
    bm.mark_dirty!(0_u64, 4096_u64)
    expect(bm.merge_from!(frozen).ok?).to_be_true
    expect(bm.dirty_block_count).to_eq(4_u64)

    bm.clear!
    expect(bm.dirty_block_count).to_eq(0_u64)
  end
end
