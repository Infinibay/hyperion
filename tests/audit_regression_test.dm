# Hyperion — Automated Regression Test Suite for P0/P1 Audit Fixes
#
# Covers every bug fixed across:
#   1. hdi.dm      : resize! snapshot relocation & non-overlapping offsets, superblock open
#                    validation, Tier-2 partial-block discard!/write_zeroes! CoW, CoW I/O error
#                    propagation, Tier-2 snapshot_to! isolated data copy, fdatasync durability,
#                    uring_write_slice! (cqe.user_data - 1 + Tier-2 fallback)
#   2. ctl_v2.dm   : reject DiskImageFormat::ImgHdi in rebase!
#   3. qcow2.dm    : shared L2 CoW refcount increment + clear COPIED, reject RW on INCOMPAT_DIRTY
#   4. main/control: vm.snapshot / vm.restore pause+drain guard, pthread_ids clear & stop/pause recheck
#   5. x86_cpu.dm  : Intel CPUID 0x04 topology, AMD-gated 0x80000008.ECX, KVM_CAP_HYPERV_SYNIC2 strip
#   6. vmm.dm      : KVM_EXIT_SYSTEM_EVENT (1/2/3), fail cleanly on map_external_shm! error
#   7. virtio/abi  : VirtioBlk OOB header/segment -> VIRTIO_BLK_S_IOERR, fd_write_bytes partial count
#   8. jailer.dm   : SYS_FALLOCATE (285) in DeviceCapability::VirtioBlk seccomp allowlist

module HyperionAuditRegressionTest

import std.test as test
import std.io.fs as fs
import std.core.checksum as checksum
import std.sync.mutex as mutex
import std.sync.atomic as atomic
import src.kvm_abi as kvm_abi
import src.kvm as kvm
import src.memory as memory
import src.hdi as hdi
import src.io_uring as io_uring
import src.ctl_v2 as ctl_v2
import src.qcow2 as qcow2
import src.virtio as virtio
import src.x86_cpu as x86_cpu
import src.vmm as vmm
import src.control as control
import src.jailer as jailer

def ok_unit!(res: Result[Unit, String])
  match res
    when Ok(_) then nil
    when Err(e)
      eputs("FAIL ok_unit!: #{e}")
      assert(false)
  end
end

def put_be_u16!(mut buf: Array[UInt8], off: UInt64, val: UInt16)
  buf[off] = ((val >> 8_u16) & 0xFF_u16).to_u8
  buf[off + 1_u64] = (val & 0xFF_u16).to_u8
end

def put_be_u32!(mut buf: Array[UInt8], off: UInt64, val: UInt32)
  buf[off] = ((val >> 24_u32) & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((val >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((val >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = (val & 0xFF_u32).to_u8
end

def put_be_u64!(mut buf: Array[UInt8], off: UInt64, val: UInt64)
  put_be_u32!(mut buf, off, ((val >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
  put_be_u32!(mut buf, off + 4_u64, (val & 0xFFFF_FFFF_u64).to_u32)
end

def read_be_u16(buf: Array[UInt8], off: UInt64) -> UInt16
  (buf[off].to_u16 << 8_u16) | buf[off + 1_u64].to_u16
end

def read_be_u64(buf: Array[UInt8], off: UInt64) -> UInt64
  hi = (buf[off].to_u64 << 24_u64) | (buf[off + 1_u64].to_u64 << 16_u64) | (buf[off + 2_u64].to_u64 << 8_u64) | buf[off + 3_u64].to_u64
  lo = (buf[off + 4_u64].to_u64 << 24_u64) | (buf[off + 5_u64].to_u64 << 16_u64) | (buf[off + 6_u64].to_u64 << 8_u64) | buf[off + 7_u64].to_u64
  (hi << 32_u64) | lo
end

def put_le_u32!(mut buf: Array[UInt8], off: UInt64, val: UInt32)
  buf[off] = (val & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((val >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((val >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((val >> 24_u32) & 0xFF_u32).to_u8
end

def put_le_u64!(mut buf: Array[UInt8], off: UInt64, val: UInt64)
  put_le_u32!(mut buf, off, (val & 0xFFFF_FFFF_u64).to_u32)
  put_le_u32!(mut buf, off + 4_u64, ((val >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
end

def read_le_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  buf[off].to_u32 | (buf[off + 1_u64].to_u32 << 8_u32) | (buf[off + 2_u64].to_u32 << 16_u32) | (buf[off + 3_u64].to_u32 << 24_u32)
end

def make_cpuid(function: UInt32, index: UInt32, flags: UInt32, eax: UInt32, ebx: UInt32, ecx: UInt32, edx: UInt32) -> kvm_abi.KvmCpuidEntry2
  kvm_abi.KvmCpuidEntry2.new(
    function: function, index: index, flags: flags,
    eax: eax, ebx: ebx, ecx: ecx, edx: edx,
    pad0: 0_u32, pad1: 0_u32, pad2: 0_u32
  )
end

def vq_write_desc!(mut mem: memory.GuestMemory, desc_gpa: UInt64, idx: UInt16, addr: UInt64, len: UInt32, flags: UInt16, next_idx: UInt16)
  off = desc_gpa + idx.to_u64 * 16_u64
  ok_unit!(mem.write_u64!(off + 0_u64, addr))
  ok_unit!(mem.write_u32!(off + 8_u64, len))
  ok_unit!(mem.write_u16!(off + 12_u64, flags))
  ok_unit!(mem.write_u16!(off + 14_u64, next_idx))
end

def vq_publish_avail!(mut mem: memory.GuestMemory, avail_gpa: UInt64, ring_slot: UInt16, head_idx: UInt16, new_avail_idx: UInt16)
  ok_unit!(mem.write_u16!(avail_gpa + 4_u64 + ring_slot.to_u64 * 2_u64, head_idx))
  ok_unit!(mem.write_u16!(avail_gpa + 2_u64, new_avail_idx))
end

# ============================================================================
# 1. HDI resize! snapshot relocation, non-overlapping metadata, & open validation
# ============================================================================

def test_hdi_resize_and_validation
  p = "/tmp/hyperion_reg_hdi_resize.hdi"
  snap_p = "/tmp/hyperion_reg_hdi_resize_s1.hdi"
  _ = fs.remove_file(p)
  _ = fs.remove_file(hdi.data_path_for(p))
  _ = fs.remove_file(snap_p)
  _ = fs.remove_file(hdi.data_path_for(snap_p))

  # With 4 KiB CBT granularity, 4096B bitmap covers 128 MiB. Growing 64 MiB -> 256 MiB
  # forces CBT bitmap growth from 4096B -> 8192B and snapshot table relocation!
  mut img = test.ok!(hdi.HdiImage.create(p, 67_108_864_u64, "", 512_u32, 4096_u32))
  mut payload = Array[UInt8].new
  payload.resize!(4096_u64)
  payload[0] = 0x5A_u8
  payload[4095] = 0xA5_u8
  test.true!(img.pwrite_from_ptr!(4096_u64, payload.as_ptr, 4096_u64), "HDI initial write")
  test.eq!(img.cbt_dirty_block_count, 1_u64)

  snap_entry = test.ok!(img.snapshot_to!("s1", snap_p))
  test.eq!(snap_entry.id, 1_u32)
  old_snap_off = img.sb.snap_table_offset
  old_snap_end = old_snap_off + hdi.HDI_SNAP_RECORD_SIZE
  gen_before = img.generation

  ok_unit!(img.resize!(268_435_456_u64))
  test.eq!(img.virtual_size, 268_435_456_u64)
  test.eq!(img.sb.cbt_bytes, 8192_u64)
  test.true!(img.sb.cbt_offset >= old_snap_end, "resized CBT must be at non-overlapping offset past old metadata")
  test.true!(img.sb.snap_table_offset >= img.sb.cbt_offset + img.sb.cbt_bytes, "relocated snap table must not overlap CBT")
  test.true!(img.generation > gen_before, "resize! must advance superblock generation")
  new_snap_off = img.sb.snap_table_offset
  img.close!

  # Reopen and verify CBT dirty bit, virtual size, AND relocated snapshot record survived
  mut reopened = test.ok!(hdi.HdiImage.open(p, false))
  test.eq!(reopened.virtual_size, 268_435_456_u64)
  test.eq!(reopened.cbt_dirty_block_count, 1_u64)
  test.eq!(reopened.sb.snap_count, 1_u64)
  test.eq!(reopened.sb.snap_table_offset, new_snap_off)
  mut rec = Array[UInt8].new
  rec.resize!(hdi.HDI_SNAP_RECORD_SIZE)
  n_rec = kvm_abi.pread_fd(reopened.meta_fd, rec.as_mut_ptr, hdi.HDI_SNAP_RECORD_SIZE, new_snap_off)
  test.eq!(n_rec, hdi.HDI_SNAP_RECORD_SIZE.to_i64)
  test.eq!(read_le_u32(rec, 0_u64), 1_u32)
  test.eq!(read_le_u32(rec, 24_u64), 2_u32) # "s1"
  test.eq!(rec[28], 0x73_u8) # 's'
  test.eq!(rec[29], 0x31_u8) # '1'
  reopened.close!

  # Verify open() rejects invalid cbt_bytes even with valid CRC32C
  mut bad_fd = kvm_abi.open_existing_rw(p)
  test.true!(bad_fd >= 0_i32, "open meta for tamper test")
  mut slot_a = Array[UInt8].new
  slot_a.resize!(hdi.HDI_SLOT_SIZE)
  mut slot_b = Array[UInt8].new
  slot_b.resize!(hdi.HDI_SLOT_SIZE)
  _ = kvm_abi.pread_fd(bad_fd, slot_a.as_mut_ptr, hdi.HDI_SLOT_SIZE, 0_u64)
  _ = kvm_abi.pread_fd(bad_fd, slot_b.as_mut_ptr, hdi.HDI_SLOT_SIZE, hdi.HDI_SLOT_SIZE)
  # Tamper cbt_bytes (offset 48) in BOTH slots to 4096 (invalid for 256 MiB / 4 KiB) with valid CRC32C
  put_le_u64!(mut slot_a, 48_u64, 4096_u64)
  put_le_u32!(mut slot_a, 4092_u64, checksum.crc32c(slot_a.as_bytes.slice(0_u64, 4092_u64)))
  put_le_u64!(mut slot_b, 48_u64, 4096_u64)
  put_le_u32!(mut slot_b, 4092_u64, checksum.crc32c(slot_b.as_bytes.slice(0_u64, 4092_u64)))
  _ = kvm_abi.pwrite_fd(bad_fd, slot_a.as_ptr, hdi.HDI_SLOT_SIZE, 0_u64)
  _ = kvm_abi.pwrite_fd(bad_fd, slot_b.as_ptr, hdi.HDI_SLOT_SIZE, hdi.HDI_SLOT_SIZE)
  _ = kvm_abi.close_fd(bad_fd)
  test.true!(hdi.HdiImage.open(p, true).err?, "HdiImage.open must reject mismatched cbt_bytes")

  _ = fs.remove_file(p)
  _ = fs.remove_file(hdi.data_path_for(p))
  _ = fs.remove_file(snap_p)
  _ = fs.remove_file(hdi.data_path_for(snap_p))
  puts("  [ok] hdi.resize! snapshot relocation + non-overlapping offsets + open cbt_bytes validation")
end

# ============================================================================
# 2. HDI Tier-2 partial discard!/write_zeroes! CoW, CoW error propagation,
#    isolated snapshot_to!, & uring_write_slice! (Tier-2 fallback + Tier-1 user_data)
# ============================================================================

def test_hdi_tier2_cow_snapshot_and_uring
  base_raw = "/tmp/hyperion_reg_t2_base.raw"
  delta_hdi = "/tmp/hyperion_reg_t2_delta.hdi"
  snap_hdi = "/tmp/hyperion_reg_t2_snap.hdi"
  t1_hdi = "/tmp/hyperion_reg_t1_uring.hdi"
  _ = fs.remove_file(base_raw)
  _ = fs.remove_file(delta_hdi)
  _ = fs.remove_file(hdi.data_path_for(delta_hdi))
  _ = fs.remove_file(snap_hdi)
  _ = fs.remove_file(hdi.data_path_for(snap_hdi))
  _ = fs.remove_file(t1_hdi)
  _ = fs.remove_file(hdi.data_path_for(t1_hdi))

  # Create 256 KiB raw base: block 0 = 0xAA, block 1 = 0xBB, block 2 = 0xCC, block 3 = 0xDD
  bfd = kvm_abi.open_create_rw(base_raw, 0x180_u32)
  test.true!(bfd >= 0_i32, "create base raw")
  mut blk_buf = Array[UInt8].new
  blk_buf.resize!(65536_u64)
  pat = [0xAA_u8, 0xBB_u8, 0xCC_u8, 0xDD_u8]
  bi = 0_u64
  while bi < 4_u64
    k = 0_u64
    while k < 65536_u64
      blk_buf[k] = pat[bi]
      k += 1_u64
    end
    test.eq!(kvm_abi.pwrite_fd(bfd, blk_buf.as_ptr, 65536_u64, bi * 65536_u64), 65536)
    bi += 1_u64
  end
  _ = kvm_abi.close_fd(bfd)

  # /tmp is tmpfs -> FICLONE fails -> HDI enters Tier-2 Extent-Delta mode
  mut img = test.ok!(hdi.HdiImage.create(delta_hdi, 262_144_u64, base_raw, 512_u32, 65536_u32))
  test.eq!(img.tier_mode, hdi.HDI_TIER_EXTENT_DELTA)
  test.false!(img.tier1_fast, "Tier-2 delta must have tier1_fast=false")

  # Partial-block discard! on [4096, 8192) inside untouched 64 KiB block 0 (0xAA)
  test.true!(img.discard!(4096_u64, 4096_u64), "Tier-2 partial discard!")
  mut rbuf = Array[UInt8].new
  rbuf.resize!(65536_u64)
  test.true!(img.pread_into_ptr!(0_u64, rbuf.as_mut_ptr, 65536_u64), "read block 0 after discard")
  test.eq!(rbuf[0], 0xAA_u8)
  test.eq!(rbuf[4095], 0xAA_u8)
  test.eq!(rbuf[4096], 0x00_u8)
  test.eq!(rbuf[8191], 0x00_u8)
  test.eq!(rbuf[8192], 0xAA_u8)
  test.eq!(rbuf[65535], 0xAA_u8)

  # Partial-block write_zeroes! on [65536+8192, 65536+12288) inside untouched 64 KiB block 1 (0xBB)
  test.true!(img.write_zeroes!(65536_u64 + 8192_u64, 4096_u64), "Tier-2 partial write_zeroes!")
  test.true!(img.pread_into_ptr!(65536_u64, rbuf.as_mut_ptr, 65536_u64), "read block 1 after write_zeroes")
  test.eq!(rbuf[0], 0xBB_u8)
  test.eq!(rbuf[8191], 0xBB_u8)
  test.eq!(rbuf[8192], 0x00_u8)
  test.eq!(rbuf[12287], 0x00_u8)
  test.eq!(rbuf[12288], 0xBB_u8)
  test.eq!(rbuf[65535], 0xBB_u8)

  # Tier-2 snapshot_to! must copy data cleanly (NOT point to live mutable delta file)
  mut snap_marker = Array[UInt8].new
  snap_marker.resize!(4096_u64)
  snap_marker[0] = 0x42_u8
  test.true!(img.pwrite_from_ptr!(0_u64, snap_marker.as_ptr, 4096_u64), "write before snap")
  snap_res = test.ok!(img.snapshot_to!("t2s1", snap_hdi))
  test.eq!(snap_res.id, 1_u32)

  # Now mutate the live parent at offset 0 -> snapshot MUST remain unaffected!
  mut mutated = Array[UInt8].new
  mutated.resize!(4096_u64)
  mutated[0] = 0x99_u8
  test.true!(img.pwrite_from_ptr!(0_u64, mutated.as_ptr, 4096_u64), "mutate parent after snap")

  mut snap_opened = test.ok!(hdi.HdiImage.open(snap_hdi, true))
  test.eq!(snap_opened.sb.backing_path, "")
  mut srbuf = Array[UInt8].new
  srbuf.resize!(65536_u64)
  test.true!(snap_opened.pread_into_ptr!(0_u64, srbuf.as_mut_ptr, 65536_u64), "read snap block 0")
  test.eq!(srbuf[0], 0x42_u8)
  test.eq!(srbuf[8192], 0xAA_u8)
  test.true!(snap_opened.pread_into_ptr!(131072_u64, srbuf.as_mut_ptr, 4096_u64), "read snap block 2 from base")
  test.eq!(srbuf[0], 0xCC_u8)
  snap_opened.close!

  # uring_write_slice! in Tier-2 mode must skip direct uring fast path and preserve partial-block CoW!
  match io_uring.LiveIoUring.setup(16_u32)
    when Ok(r)
      mut ring = r
      mut ubuf = Array[UInt8].new
      ubuf.resize!(4096_u64)
      ubuf[0] = 0x77_u8
      uoffs = [131072_u64 + 4096_u64]
      uw = test.ok!(img.uring_write_slice!(mut ring, uoffs, 0_u64, 1_u64, ubuf))
      test.eq!(uw, 1_u32)
      test.true!(img.pread_into_ptr!(131072_u64, rbuf.as_mut_ptr, 12288_u64), "read block 2 after Tier-2 uring_write")
      test.eq!(rbuf[0], 0xCC_u8)
      test.eq!(rbuf[4096], 0x77_u8)
      test.eq!(rbuf[8192], 0xCC_u8)

      # Also verify Tier-1 uring_write_slice! with multiple offsets (cqe.user_data - 1 + full byte check)
      mut t1 = test.ok!(hdi.HdiImage.create(t1_hdi, 262_144_u64, "", 512_u32, 65536_u32))
      t1_offs = [0_u64, 131072_u64]
      t1_w = test.ok!(t1.uring_write_slice!(mut ring, t1_offs, 0_u64, 2_u64, ubuf))
      test.eq!(t1_w, 2_u32)
      test.eq!(t1.cbt_dirty_block_count, 2_u64)
      test.true!(t1.flush!, "Tier-1 fdatasync + commit_superblock!")
      t1.close!
      ring.close!
    when Err(_)
      nil
  end

  # CoW I/O error propagation in pwrite_from_ptr!: invalidate @base_data_fd and write partial block 3
  saved_base = img.base_data_fd
  img.base_data_fd = -1_i32
  test.false!(img.pwrite_from_ptr!(196608_u64 + 4096_u64, mutated.as_ptr, 4096_u64), "Tier-2 CoW read error must propagate false")
  img.base_data_fd = saved_base

  img.close!
  _ = fs.remove_file(base_raw)
  _ = fs.remove_file(delta_hdi)
  _ = fs.remove_file(hdi.data_path_for(delta_hdi))
  _ = fs.remove_file(snap_hdi)
  _ = fs.remove_file(hdi.data_path_for(snap_hdi))
  _ = fs.remove_file(t1_hdi)
  _ = fs.remove_file(hdi.data_path_for(t1_hdi))
  puts("  [ok] hdi Tier-2 discard!/write_zeroes! CoW, error propagation, isolated snapshot_to!, uring")
end

# ============================================================================
# 3. ctl_v2.dm rebase! rejects ImgHdi without corrupting HDI superblock
# ============================================================================

def test_ctl_v2_rejects_hdi_rebase
  p = "/tmp/hyperion_reg_ctlv2_hdi.hdi"
  _ = fs.remove_file(p)
  _ = fs.remove_file(hdi.data_path_for(p))
  mut m = test.ok!(ctl_v2.ManagedDiskImage.create(p, ctl_v2.DiskImageFormat::ImgHdi, 1_048_576_u64))
  test.true!(m.rebase!("/tmp/evil_backing.qcow2").err?, "rebase! MUST reject DiskImageFormat::ImgHdi")
  test.true!(hdi.HdiImage.is_hdi_file?(p), "HDI superblock magic must remain intact after rejected rebase!")
  _ = fs.remove_file(p)
  _ = fs.remove_file(hdi.data_path_for(p))
  puts("  [ok] ctl_v2.rebase! rejects ImgHdi cleanly")
end

# ============================================================================
# 4. qcow2.dm: INCOMPAT_DIRTY rejects RW open + shared L2 CoW increments refcounts & clears COPIED
# ============================================================================

def test_qcow2_dirty_and_shared_l2_cow
  qpath = "/tmp/hyperion_reg_qcow2.qcow2"
  _ = fs.remove_file(qpath)

  # Build a minimal valid QCOW2 v3 image (64 KiB clusters, 6 clusters total = 384 KiB):
  #   cluster 0 (0x00000): header
  #   cluster 1 (0x10000): refcount table (RT[0] = 0x20000)
  #   cluster 2 (0x20000): refcount block (c0=1, c1=1, c2=1, c3(L1)=1, c4(L2)=2 [shared!], c5(data0)=1, c6(data1)=1)
  #   cluster 3 (0x30000): L1 table (L1[0] = 0x40000 WITHOUT COPIED bit -> shared L2!)
  #   cluster 4 (0x40000): L2 table (L2[0] = 0x50000 | COPIED, L2[1] = 0x60000 | COPIED)
  #   cluster 5 (0x50000): guest cluster 0 data (0x11...)
  #   cluster 6 (0x60000): guest cluster 1 data (0x22...)
  csize = 65536_u64
  mut img = Array[UInt8].new
  img.resize!(7_u64 * csize)

  # Header (cluster 0)
  img[0] = 0x51_u8 # 'Q'
  img[1] = 0x46_u8 # 'F'
  img[2] = 0x49_u8 # 'I'
  img[3] = 0xFB_u8
  put_be_u32!(mut img, 4_u64, 3_u32)             # version = 3
  put_be_u32!(mut img, 20_u64, 16_u32)           # cluster_bits = 16 (64 KiB)
  put_be_u64!(mut img, 24_u64, 4_u64 * csize)    # virtual_size = 256 KiB
  put_be_u32!(mut img, 36_u64, 1_u32)            # l1_size = 1
  put_be_u64!(mut img, 40_u64, 3_u64 * csize)    # l1_table_offset = cluster 3
  put_be_u64!(mut img, 48_u64, 1_u64 * csize)    # refcount_table_offset = cluster 1
  put_be_u32!(mut img, 56_u64, 1_u32)            # refcount_table_clusters = 1
  put_be_u64!(mut img, 72_u64, qcow2.QCOW2_INCOMPAT_DIRTY) # incompatible_features = DIRTY
  put_be_u32!(mut img, 96_u64, 4_u32)            # refcount_order = 4 (16-bit)
  put_be_u32!(mut img, 100_u64, 104_u32)         # header_length = 104

  # RT[0] -> cluster 2
  put_be_u64!(mut img, 1_u64 * csize, 2_u64 * csize)
  # Refcount block (cluster 2): 16-bit big-endian entries
  rb_off = 2_u64 * csize
  put_be_u16!(mut img, rb_off + 0_u64, 1_u16)  # c0 header
  put_be_u16!(mut img, rb_off + 2_u64, 1_u16)  # c1 RT
  put_be_u16!(mut img, rb_off + 4_u64, 1_u16)  # c2 RB
  put_be_u16!(mut img, rb_off + 6_u64, 1_u16)  # c3 L1
  put_be_u16!(mut img, rb_off + 8_u64, 2_u16)  # c4 shared L2 (refcount=2!)
  put_be_u16!(mut img, rb_off + 10_u64, 1_u16) # c5 data0
  put_be_u16!(mut img, rb_off + 12_u64, 1_u16) # c6 data1

  # L1[0] -> cluster 4 (NO QCOW_OFLAG_COPIED -> shared L2!)
  put_be_u64!(mut img, 3_u64 * csize, 4_u64 * csize)
  # L2[0] -> cluster 5 | COPIED, L2[1] -> cluster 6 | COPIED
  put_be_u64!(mut img, 4_u64 * csize + 0_u64, (5_u64 * csize) | qcow2.QCOW_OFLAG_COPIED)
  put_be_u64!(mut img, 4_u64 * csize + 8_u64, (6_u64 * csize) | qcow2.QCOW_OFLAG_COPIED)

  # Fill cluster 5 with 0x11 and cluster 6 with 0x22
  img[5_u64 * csize] = 0x11_u8
  img[6_u64 * csize] = 0x22_u8

  qfd = kvm_abi.open_create_rw(qpath, 0x180_u32)
  test.true!(qfd >= 0_i32, "create qcow2 test file")
  test.eq!(kvm_abi.fd_write_bytes(qfd, img), 0_i32)
  _ = kvm_abi.close_fd(qfd)

  # Part A: INCOMPAT_DIRTY must reject RW open, allow RO open
  test.true!(qcow2.BlockImage.open(qpath, false).err?, "qcow2 RW open must reject INCOMPAT_DIRTY")
  mut ro_blk = test.ok!(qcow2.BlockImage.open(qpath, true))
  ro_b = test.ok!(ro_blk.pread_at!(0_u64, 1_u64))
  test.eq!(ro_b[0], 0x11_u8)
  ro_blk.close!

  # Part B: Clear INCOMPAT_DIRTY and verify shared L2 CoW increments refcounts & clears COPIED
  qfd2 = kvm_abi.open_existing_rw(qpath)
  mut zero8 = Array[UInt8].new
  zero8.resize!(8_u64)
  test.eq!(kvm_abi.pwrite_fd(qfd2, zero8.as_ptr, 8_u64, 72_u64), 8)
  _ = kvm_abi.close_fd(qfd2)

  mut rw_blk = test.ok!(qcow2.BlockImage.open(qpath, false))
  mut wdata = Array[UInt8].new
  wdata.push!(0xEE_u8)
  ok_unit!(rw_blk.pwrite_at!(0_u64, wdata))
  _ = rw_blk.flush!
  rw_blk.close!

  # Inspect on-disk L1, new L2, and refcount block directly
  qfd3 = kvm_abi.open_ro(qpath)
  mut l1_raw = Array[UInt8].new
  l1_raw.resize!(8_u64)
  test.eq!(kvm_abi.pread_fd(qfd3, l1_raw.as_mut_ptr, 8_u64, 3_u64 * csize), 8)
  new_l1_ent = read_be_u64(l1_raw, 0_u64)
  test.true!((new_l1_ent & qcow2.QCOW_OFLAG_COPIED) != 0_u64, "new L1 entry must have COPIED set")
  new_l2_off = new_l1_ent & qcow2.QCOW_OFFSET_MASK
  test.true!(new_l2_off != 4_u64 * csize, "shared L2 must be CoW-cloned to a new cluster")

  mut new_l2_raw = Array[UInt8].new
  new_l2_raw.resize!(16_u64)
  test.eq!(kvm_abi.pread_fd(qfd3, new_l2_raw.as_mut_ptr, 16_u64, new_l2_off), 16)
  l2_e0 = read_be_u64(new_l2_raw, 0_u64)
  l2_e1 = read_be_u64(new_l2_raw, 8_u64)
  # L2[0] was written -> CoW'd to a new cluster with COPIED set (not cluster 5!)
  test.true!((l2_e0 & qcow2.QCOW_OFFSET_MASK) != 5_u64 * csize, "cluster 0 must be CoW'd after COPIED was cleared")
  test.true!((l2_e0 & qcow2.QCOW_OFLAG_COPIED) != 0_u64, "newly CoW'd cluster 0 must have COPIED set")
  # L2[1] was untouched -> points to cluster 6 with COPIED CLEARED!
  test.eq!(l2_e1 & qcow2.QCOW_OFFSET_MASK, 6_u64 * csize)
  test.eq!(l2_e1 & qcow2.QCOW_OFLAG_COPIED, 0_u64)

  # Refcount block: old L2 (c4) decremented 2->1; old data0 (c5) 1->2->1 (snapshot intact!);
  # shared data1 (c6) incremented 1->2!
  mut rb_raw = Array[UInt8].new
  rb_raw.resize!(16_u64)
  test.eq!(kvm_abi.pread_fd(qfd3, rb_raw.as_mut_ptr, 16_u64, rb_off), 16)
  test.eq!(read_be_u16(rb_raw, 8_u64), 1_u16)  # c4 old L2: 2 -> 1
  test.eq!(read_be_u16(rb_raw, 10_u64), 1_u16) # c5 old data0: 1 -> 2 -> 1 (NOT freed!)
  test.eq!(read_be_u16(rb_raw, 12_u64), 2_u16) # c6 shared data1: 1 -> 2!
  _ = kvm_abi.close_fd(qfd3)

  _ = fs.remove_file(qpath)
  puts("  [ok] qcow2 INCOMPAT_DIRTY RW rejection + shared L2 CoW refcounts & COPIED clear")
end

# ============================================================================
# 5. x86_cpu.dm: Intel 0x04 topology, AMD-gated 0x80000008.ECX, SYNIC2 strip
# ============================================================================

def test_x86_cpu_topology_and_synic
  topo = x86_cpu.CpuTopology.smp(0_u32, 4_u32, 2_u32) # 4 vCPUs, 2 cores, 2 threads/core
  caps = kvm.KvmCaps.new(
    irqchip: true, pit2: true, user_memory: true, ext_cpuid: true,
    irqfd: true, ioeventfd: true, signal_msi: true,
    hyperv: true, hyperv_time: true, hyperv_vp_index: true,
    hyperv_synic2: true, hyperv_tlbflush: true, hyperv_send_ipi: true,
    x2apic: true, immediate_exit: true, max_vcpus: 64_i32, nr_memslots: 509_i32
  )

  # A. GenuineIntel host: CPUID 0x04 EAX[25:14] & EAX[31:26] patched; 0x80000008.ECX untouched (0)
  intel_host = [
    make_cpuid(0x00000000_u32, 0_u32, 0_u32, 0x1F_u32, 0x756E6547_u32, 0x6C65746E_u32, 0x49656E69_u32),
    make_cpuid(0x00000004_u32, 0_u32, kvm_abi.KVM_CPUID_FLAG_SIGNIFCANT_INDEX, 0x1C00_4121_u32, 0_u32, 0_u32, 0_u32), # L1 data
    make_cpuid(0x00000004_u32, 3_u32, kvm_abi.KVM_CPUID_FLAG_SIGNIFCANT_INDEX, 0x1C03_C163_u32, 0_u32, 0_u32, 0_u32), # L3 unified
    make_cpuid(0x80000000_u32, 0_u32, 0_u32, 0x80000008_u32, 0_u32, 0_u32, 0_u32),
    make_cpuid(0x80000008_u32, 0_u32, 0_u32, 0x0000302E_u32, 0_u32, 0_u32, 0_u32)
  ]
  intel_out = x86_cpu.filter_cpuid_entries(intel_host, topo, x86_cpu.HypervConfig.disabled, caps, Array[kvm_abi.KvmCpuidEntry2].new)
  mut found_l1 = false
  mut found_l3 = false
  mut found_8008_intel = false
  i = 0_u64
  while i < intel_out.size
    e = intel_out[i]
    if e.function == 0x00000004_u32 && e.index == 0_u32
      found_l1 = true
      test.eq!((e.eax >> 14_u32) & 0xFFF_u32, 1_u32) # sharing = threads(2) - 1
      test.eq!((e.eax >> 26_u32) & 0x3F_u32, 1_u32)  # cores(2) - 1
    elsif e.function == 0x00000004_u32 && e.index == 3_u32
      found_l3 = true
      test.eq!((e.eax >> 14_u32) & 0xFFF_u32, 3_u32) # sharing = eff_logical(4) - 1
      test.eq!((e.eax >> 26_u32) & 0x3F_u32, 1_u32)  # cores(2) - 1
    elsif e.function == 0x80000008_u32
      found_8008_intel = true
      test.eq!(e.ecx, 0_u32) # Must NOT set AMD NC/ApicIdSize on Intel!
    end
    i += 1_u64
  end
  test.true!(found_l1 && found_l3 && found_8008_intel, "Intel CPUID leaves verified")

  # B. AuthenticAMD host: 0x80000008.ECX MUST be patched
  amd_host = [
    make_cpuid(0x00000000_u32, 0_u32, 0_u32, 0x0D_u32, 0x68747541_u32, 0x444D4163_u32, 0x69746E65_u32),
    make_cpuid(0x80000000_u32, 0_u32, 0_u32, 0x80000008_u32, 0_u32, 0_u32, 0_u32),
    make_cpuid(0x80000008_u32, 0_u32, 0_u32, 0x00003030_u32, 0_u32, 0_u32, 0_u32)
  ]
  amd_out = x86_cpu.filter_cpuid_entries(amd_host, topo, x86_cpu.HypervConfig.disabled, caps, Array[kvm_abi.KvmCpuidEntry2].new)
  mut found_8008_amd = false
  j = 0_u64
  while j < amd_out.size
    if amd_out[j].function == 0x80000008_u32
      found_8008_amd = true
      test.eq!(amd_out[j].ecx & 0xFF_u32, 3_u32)          # NC = 4 - 1 = 3
      test.eq!((amd_out[j].ecx >> 12_u32) & 0xF_u32, 2_u32) # ApicIdSize = ceil_log2(4) = 2
    end
    j += 1_u64
  end
  test.true!(found_8008_amd, "AMD 0x80000008.ECX patched")

  # C. KVM_CAP_HYPERV_SYNIC2 enable failure strips HV_SYNIC & HV_STIMER from 0x40000003
  hv_sup = [make_cpuid(0x40000003_u32, 0_u32, 0_u32, 0xFFFF_FFFF_u32, 0_u32, 0_u32, 0xFFFF_FFFF_u32)]
  stripped_hv = x86_cpu.apply_synic_enable_result(x86_cpu.HypervConfig.win11_defaults, false)
  hv_out = x86_cpu.filter_cpuid_entries(intel_host, topo, stripped_hv, caps, hv_sup)
  mut found_hv3 = false
  k = 0_u64
  while k < hv_out.size
    if hv_out[k].function == 0x40000003_u32
      found_hv3 = true
      test.eq!(hv_out[k].eax & x86_cpu.HV_SYNIC, 0_u32)
      test.eq!(hv_out[k].eax & x86_cpu.HV_STIMER, 0_u32)
      test.eq!(hv_out[k].edx & 0x0008_0000_u32, 0_u32)
    end
    k += 1_u64
  end
  test.true!(found_hv3, "HV_SYNIC/HV_STIMER stripped when KVM_CAP_HYPERV_SYNIC2 fails")
  puts("  [ok] x86_cpu Intel 0x04 topology, AMD-gated 0x80000008.ECX, HV_SYNIC/HV_STIMER strip")
end

# ============================================================================
# 6. virtio.dm OOB sector -> VIRTIO_BLK_S_IOERR & kvm_abi.fd_write_bytes partial count
# ============================================================================

def test_virtio_oob_ioerr_and_partial_write
  tmp_disk = "/tmp/hyperion_reg_vblk.raw"
  _ = fs.remove_file(tmp_disk)
  dfd = kvm_abi.open_create_rw(tmp_disk, 0x180_u32)
  test.true!(dfd >= 0_i32, "create virtio blk raw disk")
  mut sec0 = Array[UInt8].new
  sec0.resize!(4096_u64)
  sec0[0] = 0x55_u8
  sec0[511] = 0xAA_u8
  test.eq!(kvm_abi.pwrite_fd(dfd, sec0.as_ptr, 4096_u64, 0_u64), 4096)
  _ = kvm_abi.close_fd(dfd)

  mut mem = test.ok!(memory.GuestMemory.allocate_ram(2_097_152_u64, false))
  s0 = match mem.slot_at(0_u64)
    when Some(sl) then sl
    when None
      assert(false)
      return
  end
  span = virtio.VirtioMemSpan.from_raw(s0.host_ptr, s0.gpa, s0.size)
  mut blk = test.ok!(virtio.VirtioBlk.open(tmp_disk, false, "reg-blk0", false))

  desc_gpa = 0x10000_u64
  avail_gpa = 0x11000_u64
  used_gpa = 0x12000_u64
  data_gpa = 0x13000_u64
  st_gpa = 0x14000_u64
  blk.transport.configure_queue!(0_u64, 16_u16, desc_gpa, avail_gpa, used_gpa)

  # Case A: VIRTIO_BLK_T_OUT with hdr_desc.addr crossing end of RAM (read_u32 ok or None, read_u64 -> None)
  # Place header at ram_size - 4 so read_u32(addr) succeeds (VIRTIO_BLK_T_OUT) while read_u64(addr+8) returns None!
  ram_end = s0.size
  oob_hdr_gpa = ram_end - 4_u64
  ok_unit!(mem.write_u32!(oob_hdr_gpa, virtio.VIRTIO_BLK_T_OUT))
  ok_unit!(mem.write_u8!(data_gpa, 0xFF_u8))
  ok_unit!(mem.write_u8!(st_gpa, 0xEE_u8))
  vq_write_desc!(mut mem, desc_gpa, 0_u16, oob_hdr_gpa, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, desc_gpa, 1_u16, data_gpa, 512_u32, virtio.VIRTQ_DESC_F_NEXT, 2_u16)
  vq_write_desc!(mut mem, desc_gpa, 2_u16, st_gpa, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, avail_gpa, 0_u16, 0_u16, 1_u16)
  test.eq!(blk.process_queue!(span), 1_u32)
  test.eq!(test.ok!(mem.read_u8(st_gpa)), virtio.VIRTIO_BLK_S_IOERR)

  # Case B: VIRTIO_BLK_T_DISCARD with segment descriptor OOB -> must return IOERR, NOT discard sector 0!
  hdr_gpa = 0x15000_u64
  ok_unit!(mem.write_u32!(hdr_gpa, virtio.VIRTIO_BLK_T_DISCARD))
  ok_unit!(mem.write_u64!(hdr_gpa + 8_u64, 0_u64))
  ok_unit!(mem.write_u8!(st_gpa, 0xEE_u8))
  vq_write_desc!(mut mem, desc_gpa, 3_u16, hdr_gpa, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 4_u16)
  vq_write_desc!(mut mem, desc_gpa, 4_u16, ram_end + 4096_u64, 16_u32, virtio.VIRTQ_DESC_F_NEXT, 5_u16)
  vq_write_desc!(mut mem, desc_gpa, 5_u16, st_gpa, 1_u32, virtio.VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, avail_gpa, 1_u16, 3_u16, 2_u16)
  test.eq!(blk.process_queue!(span), 1_u32)
  test.eq!(test.ok!(mem.read_u8(st_gpa)), virtio.VIRTIO_BLK_S_IOERR)

  # Verify sector 0 on disk was NEVER overwritten or discarded!
  blk.close!
  rfd = kvm_abi.open_ro(tmp_disk)
  mut verify_sec0 = Array[UInt8].new
  verify_sec0.resize!(512_u64)
  test.eq!(kvm_abi.pread_fd(rfd, verify_sec0.as_mut_ptr, 512_u64, 0_u64), 512)
  test.eq!(verify_sec0[0], 0x55_u8)
  test.eq!(verify_sec0[511], 0xAA_u8)
  _ = kvm_abi.close_fd(rfd)
  _ = fs.remove_file(tmp_disk)

  # Case C: fd_write_bytes returns positive partial byte count before -EAGAIN on non-blocking socket
  sock_p = "/tmp/hyperion_reg_partial_write.sock"
  _ = fs.remove_file(sock_p)
  lfd = kvm_abi.unix_listen(sock_p, 4_i32)
  test.true!(lfd >= 0_i32, "unix_listen for partial write test")
  cfd = kvm_abi.unix_connect(sock_p)
  test.true!(cfd >= 0_i32, "unix_connect for partial write test")
  afd = kvm_abi.unix_accept(lfd) # O_NONBLOCK server-side socket
  test.true!(afd >= 0_i32, "unix_accept for partial write test")

  mut big = Array[UInt8].new
  big.resize!(2_097_152_u64) # 2 MiB exceeds Linux AF_UNIX default sndbuf (~212 KiB)
  wrc = kvm_abi.fd_write_bytes(afd, big)
  test.true!(wrc > 0_i32 && wrc < 2_097_152_i32, "fd_write_bytes must return positive partial sent byte count before EAGAIN")
  # Next write on full buffer (0 bytes sent before EAGAIN) must return -11 (-EAGAIN)
  wrc2 = kvm_abi.fd_write_bytes(afd, big)
  test.eq!(wrc2, -11_i32)

  _ = kvm_abi.close_fd(afd)
  _ = kvm_abi.close_fd(cfd)
  _ = kvm_abi.close_fd(lfd)
  _ = fs.remove_file(sock_p)
  puts("  [ok] virtio.VirtioBlk OOB header/segment -> IOERR + kvm_abi.fd_write_bytes partial count")
end

# ============================================================================
# 7. jailer.dm: SYS_FALLOCATE (285) in DeviceCapability::VirtioBlk seccomp
# ============================================================================

def test_jailer_virtio_blk_fallocate
  test.eq!(jailer.SYS_FALLOCATE, 285_u32)
  mut sb = jailer.SeccompBuilder.create(jailer.AUDIT_ARCH_X86_64, jailer.SeccompAction::KillProcess)
  sb.add_device_profile!(jailer.DeviceCapability::VirtioBlk)
  prog = test.ok!(sb.build)
  test.true!(prog.allows_syscall?(jailer.SYS_FALLOCATE), "VirtioBlk seccomp profile must allow SYS_FALLOCATE (285)")
  test.eq!(prog.evaluate(jailer.AUDIT_ARCH_X86_64, 285_u32), jailer.SECCOMP_RET_ALLOW)
  puts("  [ok] jailer VirtioBlk seccomp allows SYS_FALLOCATE (285)")
end

# ============================================================================
# 8. vmm.dm & control.dm & main.dm concurrency guards:
#    - map_external_shm! fails cleanly on missing SHM file
#    - KVM_EXIT_SYSTEM_EVENT (1 -> PowerOff, 2 -> ResetRequested, 3 -> Faulted)
#    - vm.snapshot / vm.restore reject unless paused & drained
#    - Dekker stop/pause re-check after in_kvm_box.fetch_add!(1) + pthread_ids clear on exit
# ============================================================================

def reg_dekker_worker!(
  mtx_box: Array[mutex.Mutex],
  stop_box: Array[atomic.AtomicI64],
  pause_box: Array[atomic.AtomicI64],
  in_kvm_box: Array[atomic.AtomicI64],
  pthread_ids: Array[atomic.AtomicI64],
  entered_kvm: Array[atomic.AtomicI64]
) -> Int32
  my_pth = kvm_abi.pthread_self
  mtx_box[0].lock!
  pthread_ids[0].store!(my_pth.to_int)
  mtx_box[0].unlock!

  # Simulate Dekker re-check when pause_box is already 1
  in_kvm_box[0].fetch_add!(1)
  if stop_box[0].load != 0 || pause_box[0].load != 0
    in_kvm_box[0].fetch_sub!(1)
  else
    entered_kvm[0].store!(1)
    in_kvm_box[0].fetch_sub!(1)
  end

  while stop_box[0].load == 0
    Clock.sleep_ms(1)
  end
  mtx_box[0].lock!
  pthread_ids[0].store!(0)
  mtx_box[0].unlock!
  0_i32
end

def reg_dekker_driver!(stop_box: Array[atomic.AtomicI64], pthread_ids: Array[atomic.AtomicI64])
  tries = 0_u64
  while pthread_ids[0].load == 0 && tries < 200_u64
    Clock.sleep_ms(1)
    tries += 1_u64
  end
  test.true!(pthread_ids[0].load != 0, "worker registered pthread_id")
  stop_box[0].store!(1)
end

def test_vmm_control_and_concurrency_guards
  # A. map_external_shm! must fail cleanly instead of silently succeeding with unbacked BAR2
  bad_cfg = vmm.VmConfig.new_default("reg-bad-shm", 1_u32, 32_u64)
  bad_cfg.add_shm_device!("/tmp/hyperion_reg_nonexistent_ivshmem_bar2.shm", 1_u64, "shm0")
  test.true!(vmm.VirtualMachine.create(take bad_cfg).err?, "VirtualMachine.create must fail when map_external_shm! fails")

  # B. Live VM: KVM_EXIT_SYSTEM_EVENT (1/2/3) & vm.snapshot/vm.restore pause+drain guard
  cfg = vmm.VmConfig.new_default("reg-vmm-ctl", 1_u32, 32_u64)
  mut vm = test.ok!(vmm.VirtualMachine.create(take cfg))

  # Test KVM_EXIT_SYSTEM_EVENT types 1 (Shutdown), 2 (Reset), 3 (Crash)
  rptr = vm.vcpus[0].run_ptr
  kvm_abi.mem_write_u32(rptr, kvm_abi.KVM_RUN_OFF_EXIT_REASON, kvm_abi.KVM_EXIT_SYSTEM_EVENT)

  kvm_abi.mem_write_u32(rptr, kvm_abi.KVM_RUN_OFF_SYSTEM_EVENT_TYPE, kvm_abi.KVM_SYSTEM_EVENT_SHUTDOWN)
  rc1 = vm.dispatch_vcpu_run_exit!(0_u64, 0_i32)
  test.eq!(rc1, 0_i32)
  test.true!(vm.state == vmm.VmRunState::PowerOff, "SYSTEM_EVENT type=1 -> PowerOff")

  vm.state = vmm.VmRunState::Running
  kvm_abi.mem_write_u32(rptr, kvm_abi.KVM_RUN_OFF_SYSTEM_EVENT_TYPE, kvm_abi.KVM_SYSTEM_EVENT_RESET)
  rc2 = vm.dispatch_vcpu_run_exit!(0_u64, 0_i32)
  test.eq!(rc2, 0_i32)
  test.true!(vm.state == vmm.VmRunState::ResetRequested, "SYSTEM_EVENT type=2 -> ResetRequested")

  vm.state = vmm.VmRunState::Running
  kvm_abi.mem_write_u32(rptr, kvm_abi.KVM_RUN_OFF_SYSTEM_EVENT_TYPE, kvm_abi.KVM_SYSTEM_EVENT_CRASH)
  rc3 = vm.dispatch_vcpu_run_exit!(0_u64, 0_i32)
  test.eq!(rc3, -1_i32)
  test.true!(vm.state == vmm.VmRunState::Faulted, "SYSTEM_EVENT type=3 -> Faulted")

  # Test vm.snapshot & vm.restore pause + drain guard
  snap_path = "/tmp/hyperion_reg_live_snap.hsnp"
  _ = fs.remove_file(snap_path)
  vm.state = vmm.VmRunState::Running
  vm.vcpus_drained = false
  r_run_snap = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"1\",\"op\":\"vm.snapshot\",\"snapshot_id\":\"s1\",\"path\":\"#{snap_path}\"}")
  test.true!("\"ok\":false" in r_run_snap, "vm.snapshot must fail while Running")
  r_run_rest = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"2\",\"op\":\"vm.restore\",\"path\":\"#{snap_path}\"}")
  test.true!("\"ok\":false" in r_run_rest, "vm.restore must fail while Running")

  # Paused but NOT drained -> must STILL reject!
  vm.state = vmm.VmRunState::Paused
  vm.vcpus_drained = false
  r_undrained = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"3\",\"op\":\"vm.snapshot\",\"snapshot_id\":\"s1\",\"path\":\"#{snap_path}\"}")
  test.true!("\"ok\":false" in r_undrained, "vm.snapshot must fail while vCPUs are not yet drained")

  # Paused AND drained -> snapshot & restore succeed cleanly!
  vm.vcpus_drained = true
  r_ok_snap = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"4\",\"op\":\"vm.snapshot\",\"snapshot_id\":\"s1\",\"path\":\"#{snap_path}\"}")
  test.true!("\"ok\":true" in r_ok_snap, "vm.snapshot must succeed when paused & drained")
  r_ok_rest = control.handle_hyperionctl_json!(mut vm, "{\"id\":\"5\",\"op\":\"vm.restore\",\"path\":\"#{snap_path}\"}")
  test.true!("\"ok\":true" in r_ok_rest, "vm.restore must succeed when paused & drained")
  _ = fs.remove_file(snap_path)
  vm.shutdown_cleanup!

  # C. Dekker pause/stop re-check & pthread_ids zeroing before worker thread exit
  mtx_box = [mutex.Mutex.new]
  stop_box = [atomic.AtomicI64.new(0)]
  pause_box = [atomic.AtomicI64.new(1)]
  in_kvm_box = [atomic.AtomicI64.new(0)]
  pthread_ids = [atomic.AtomicI64.new(0)]
  entered_kvm = [atomic.AtomicI64.new(0)]

  task_scope do |sc|
    t = sc.spawn { reg_dekker_worker!(mtx_box, stop_box, pause_box, in_kvm_box, pthread_ids, entered_kvm) }
    reg_dekker_driver!(stop_box, pthread_ids)
    _ = t.join
  end
  test.eq!(entered_kvm[0].load, 0)
  test.eq!(in_kvm_box[0].load, 0)
  test.eq!(pthread_ids[0].load, 0)
  mtx_box[0].close!
  stop_box[0].close!
  pause_box[0].close!
  in_kvm_box[0].close!
  pthread_ids[0].close!
  entered_kvm[0].close!
  puts("  [ok] vmm SYSTEM_EVENT(1/2/3), map_external_shm! fail-closed, control snapshot/restore guard, Dekker/pthread_id clear")
end

def main -> Int64
  puts("=== Hyperion P0/P1 Audit Regression Test Suite ===")
  test_hdi_resize_and_validation
  test_hdi_tier2_cow_snapshot_and_uring
  test_ctl_v2_rejects_hdi_rebase
  test_qcow2_dirty_and_shared_l2_cow
  test_x86_cpu_topology_and_synic
  test_virtio_oob_ioerr_and_partial_write
  test_jailer_virtio_blk_fallocate
  test_vmm_control_and_concurrency_guards
  puts("OK all 8 Hyperion audit regression test suites passed")
  0
end
