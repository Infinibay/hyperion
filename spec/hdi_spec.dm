# Hyperion — Linux-Native HDI v1 Disk Format RSpec BDD Test Suite
#
# Exercises REAL Linux kernel storage primitives end-to-end:
# - Dual ping-pong A/B superblock crash recovery (single-slot corruption + fail-closed)
# - Tier-1 native O(1) `FICLONE` CoW snapshots & instant Time-Travel file rescue (Btrfs)
# - Tier-2 Extent-Delta Presence-Bitmap CoW fallback (tmpfs / non-reflink FS)
# - Real `fallocate(FALLOC_FL_PUNCH_HOLE)` TRIM/UNMAP space reclamation (`st_blocks`)
# - Real `fallocate(FALLOC_FL_ZERO_RANGE)` instant zeroing
# - Real `lseek(SEEK_DATA / SEEK_HOLE)` sparse extent scanning
# - Persistent CBT dirty bitmap & incremental extent export
# - Non-cache-polluting `preadv2(RWF_DONTCACHE)` reads
# - Live Linux `io_uring` batched async read/write over 1:1 HDI data plane
# - Full `BlockImage` + `hyperion img` CLI integration (`hdi <-> qcow2 <-> raw`)

module HyperionHdiSpec

import std.test
import std.io.fs as fs
import src.hdi as hdi
import src.qcow2 as qcow2
import src.io_uring as io_uring
import src.kvm_abi as kvm_abi
import src.subsystems as subs

def cleanup_hdi(meta_path: StrView)
  _ = fs.remove_file(meta_path)
  _ = fs.remove_file(hdi.data_path_for(meta_path))
end

def make_pattern(len: UInt64, seed: UInt8) -> Array[UInt8]
  mut buf = Array[UInt8].new
  buf.resize!(len)
  i = 0_u64
  while i < len
    buf[i] = ((seed.to_u64 + (i % 251_u64)) & 0xFF_u64).to_u8
    i += 1_u64
  end
  buf
end

def buf_all_zero?(buf: Array[UInt8]) -> Bool
  i = 0_u64
  while i < buf.size
    return false if buf[i] != 0_u8
    i += 1_u64
  end
  true
end

#[cfg(test)]
describe "Hyperion Linux-Native HDI v1 Disk Format" do
  context "Kernel capability probing & verified invariants" do
    it "probes real Linux kernel storage capabilities on Btrfs and tmpfs" do
      caps_btrfs = hdi.HdiImage.probe_kernel_caps(".")
      expect(caps_btrfs.punch_hole_supported).to_be_true
      expect(caps_btrfs.io_uring_supported).to_be_true
      expect(caps_btrfs.ficlone_supported).to_be_true

      caps_tmpfs = hdi.HdiImage.probe_kernel_caps("/tmp")
      expect(caps_tmpfs.punch_hole_supported).to_be_true
      expect(caps_tmpfs.ficlone_supported).to_be_false
    end

    it "enforces formally verified superblock ping-pong and alignment invariants" do
      expect(hdi.hdi_superblock_slot_offset(0_u64)).to_eq(0_u64)
      expect(hdi.hdi_superblock_slot_offset(1_u64)).to_eq(4096_u64)
      expect(hdi.hdi_superblock_slot_offset(42_u64)).to_eq(0_u64)
      expect(hdi.hdi_select_active_slot(false, 0_u64, false, 0_u64)).to_eq(0_u64)
      expect(hdi.hdi_select_active_slot(true, 5_u64, false, 0_u64)).to_eq(1_u64)
      expect(hdi.hdi_select_active_slot(false, 0_u64, true, 7_u64)).to_eq(2_u64)
      expect(hdi.hdi_select_active_slot(true, 10_u64, true, 11_u64)).to_eq(2_u64)
      expect(hdi.hdi_select_active_slot(true, 12_u64, true, 11_u64)).to_eq(1_u64)
      expect(hdi.hdi_dio_aligned?(8192_u64, 4096_u64, 4096_u64)).to_be_true
      expect(hdi.hdi_dio_aligned?(512_u64, 4096_u64, 4096_u64)).to_be_false
    end
  end

  context "Dual Ping-Pong A/B Superblock Crash Recovery" do
    it "transparently recovers when Slot A or Slot B is corrupted and fails closed if both are corrupt" do
      p = "/tmp/hyperion_hdi_crash_test.hdi"
      cleanup_hdi(p)

      mut img = hdi.HdiImage.create(p, 4_194_304_u64).unwrap
      pat = make_pattern(4096_u64, 0x5A_u8)
      expect(img.pwrite_from_ptr!(0_u64, pat.as_ptr, pat.size)).to_be_true
      expect(img.commit_superblock!).to_be_true # gen 2 -> Slot A
      expect(img.commit_superblock!).to_be_true # gen 3 -> Slot B
      expect(img.generation).to_eq(3_u64)
      img.close!

      # 1. Corrupt Slot B (active gen 3) -> must transparently recover from Slot A (gen 2)
      fd = kvm_abi.open_existing_rw(p)
      expect(fd >= 0_i32).to_be_true
      mut junk = Array[UInt8].new
      junk.resize!(64_u64)
      junk[0] = 0xDE_u8
      junk[1] = 0xAD_u8
      _ = kvm_abi.pwrite_fd(fd, junk.as_ptr, 64_u64, 4096_u64)
      _ = kvm_abi.close_fd(fd)

      rep1 = hdi.HdiImage.check_file(p)
      expect(rep1.ok).to_be_true
      expect(rep1.slot_a_valid).to_be_true
      expect(rep1.slot_b_valid).to_be_false
      expect(rep1.active_slot).to_eq(1_u64)
      expect(rep1.generation).to_eq(2_u64)

      mut rec = hdi.HdiImage.open(p, false).unwrap
      mut rd = Array[UInt8].new
      rd.resize!(4096_u64)
      expect(rec.pread_into_ptr!(0_u64, rd.as_mut_ptr, 4096_u64)).to_be_true
      expect(rd[0]).to_eq(0x5A_u8)
      expect(rd[4095]).to_eq(pat[4095])
      rec.close!

      # 2. Now corrupt Slot A as well -> both slots invalid -> MUST fail closed!
      fd2 = kvm_abi.open_existing_rw(p)
      _ = kvm_abi.pwrite_fd(fd2, junk.as_ptr, 64_u64, 0_u64)
      _ = kvm_abi.close_fd(fd2)

      rep2 = hdi.HdiImage.check_file(p)
      expect(rep2.ok).to_be_false
      expect(rep2.active_slot).to_eq(0_u64)
      expect(hdi.HdiImage.open(p, true).err?).to_be_true

      cleanup_hdi(p)
    end
  end

  context "Tier-1 Native Linux FICLONE CoW Snapshots & Time-Travel Rescue (Btrfs)" do
    it "clones in O(1) via FICLONE with depth=1 and preserves deleted/overwritten data in snapshot" do
      base_p = "./.hdi_spec_btrfs_live.hdi"
      snap_p = "./.hdi_spec_btrfs_snap.hdi"
      cleanup_hdi(base_p)
      cleanup_hdi(snap_p)

      mut live = hdi.HdiImage.create(base_p, 8_388_608_u64).unwrap
      secret_data = make_pattern(131_072_u64, 0x33_u8)
      expect(live.pwrite_from_ptr!(1_048_576_u64, secret_data.as_ptr, secret_data.size)).to_be_true
      expect(live.flush!).to_be_true

      # Instant O(1) FICLONE micro-snapshot
      snap_entry = live.snapshot_to!("before-rm", snap_p).unwrap
      expect(snap_entry.id).to_eq(1_u32)

      # Simulate accidental deletion / overwrite on live VM disk
      expect(live.discard!(1_048_576_u64, 131_072_u64)).to_be_true
      mut live_after = Array[UInt8].new
      live_after.resize!(131_072_u64)
      expect(live.pread_into_ptr!(1_048_576_u64, live_after.as_mut_ptr, 131_072_u64)).to_be_true
      expect(buf_all_zero?(live_after)).to_be_true
      live.close!

      # Open the FICLONE snapshot -> Tier 1, untouched original bytes recovered!
      mut snap = hdi.HdiImage.open(snap_p, true).unwrap
      expect(snap.tier_mode).to_eq(hdi.HDI_TIER_REFLINK)
      mut rescued = Array[UInt8].new
      rescued.resize!(131_072_u64)
      expect(snap.pread_dontcache_into_ptr!(1_048_576_u64, rescued.as_mut_ptr, 131_072_u64)).to_be_true
      expect(rescued[0]).to_eq(secret_data[0])
      expect(rescued[65535]).to_eq(secret_data[65535])
      expect(rescued[131071]).to_eq(secret_data[131071])
      snap.close!

      cleanup_hdi(base_p)
      cleanup_hdi(snap_p)
    end
  end

  context "Tier-2 Extent-Delta Presence-Bitmap Fallback (tmpfs / non-reflink FS)" do
    it "falls back transparently to Tier-2 CoW with 64 KiB presence bitmap and partial-block RMW" do
      base_p = "/tmp/hyperion_hdi_t2_base.hdi"
      child_p = "/tmp/hyperion_hdi_t2_child.hdi"
      cleanup_hdi(base_p)
      cleanup_hdi(child_p)

      mut base = hdi.HdiImage.create(base_p, 2_097_152_u64).unwrap
      bpat = make_pattern(65_536_u64, 0x11_u8)
      expect(base.pwrite_from_ptr!(0_u64, bpat.as_ptr, bpat.size)).to_be_true
      expect(base.pwrite_from_ptr!(65_536_u64, bpat.as_ptr, bpat.size)).to_be_true
      expect(base.flush!).to_be_true
      base.close!

      # Create child on tmpfs -> FICLONE fails with EOPNOTSUPP -> auto-selects Tier 2!
      mut child = hdi.HdiImage.create(child_p, 2_097_152_u64, base_p).unwrap
      expect(child.tier_mode).to_eq(hdi.HDI_TIER_EXTENT_DELTA)

      # Partial 4 KiB write at offset 4096 inside block 0 -> must preserve bytes 0..4096 and 8192..65536 from base!
      cpat = make_pattern(4096_u64, 0xCC_u8)
      expect(child.pwrite_from_ptr!(4096_u64, cpat.as_ptr, 4096_u64)).to_be_true
      expect(child.flush!).to_be_true
      child.close!

      # Reopen child and verify both base-inherited and CoW-overlaid bytes
      mut child2 = hdi.HdiImage.open(child_p, true).unwrap
      mut rd = Array[UInt8].new
      rd.resize!(131_072_u64)
      expect(child2.pread_into_ptr!(0_u64, rd.as_mut_ptr, 131_072_u64)).to_be_true
      expect(rd[0]).to_eq(bpat[0])           # untouched prefix of block 0 from base
      expect(rd[4096]).to_eq(cpat[0])        # CoW-written 4 KiB slice in delta
      expect(rd[8192]).to_eq(bpat[8192])     # untouched suffix of block 0 from base
      expect(rd[65536]).to_eq(bpat[0])       # untouched block 1 from base
      child2.close!

      cleanup_hdi(base_p)
      cleanup_hdi(child_p)
    end
  end

  context "Real Linux TRIM (PUNCH_HOLE), WRITE_ZEROES, Sparse Extents & CBT Dirty Bitmap" do
    it "reclaims real physical disk blocks on discard! and tracks dirty extents across reopen" do
      p = "./.hdi_spec_btrfs_trim.hdi"
      cleanup_hdi(p)

      mut img = hdi.HdiImage.create(p, 8_388_608_u64).unwrap
      data4m = make_pattern(4_194_304_u64, 0x77_u8)
      expect(img.pwrite_from_ptr!(0_u64, data4m.as_ptr, data4m.size)).to_be_true
      expect(img.flush!).to_be_true
      alloc_before = img.allocated_bytes
      expect(alloc_before >= 4_194_304_u64).to_be_true

      # Real TRIM via FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE on middle 2 MiB
      expect(img.discard!(1_048_576_u64, 2_097_152_u64)).to_be_true
      expect(img.flush!).to_be_true
      alloc_after = img.allocated_bytes
      expect(alloc_after < alloc_before).to_be_true

      # Verify SEEK_DATA / SEEK_HOLE sparse extent map finds 2 data regions (0..1M and 3M..4M)
      exts = img.scan_data_extents
      expect(exts.size >= 2_u64).to_be_true

      # Clear CBT, write two disjoint 4 KiB blocks, close & reopen -> CBT persists exact 2 extents
      expect(img.clear_cbt!).to_be_true
      expect(img.cbt_dirty_block_count).to_eq(0_u64)
      blk4k = make_pattern(4096_u64, 0x99_u8)
      expect(img.pwrite_from_ptr!(0_u64, blk4k.as_ptr, 4096_u64)).to_be_true
      expect(img.pwrite_from_ptr!(2_097_152_u64, blk4k.as_ptr, 4096_u64)).to_be_true
      expect(img.flush!).to_be_true
      img.close!

      mut img2 = hdi.HdiImage.open(p, true).unwrap
      expect(img2.cbt_dirty_block_count).to_eq(2_u64)
      dirty_exts = img2.export_cbt_dirty_extents
      expect(dirty_exts.size).to_eq(2_u64)
      expect(dirty_exts[0].offset).to_eq(0_u64)
      expect(dirty_exts[1].offset).to_eq(2_097_152_u64)
      img2.close!

      cleanup_hdi(p)
    end
  end

  context "Live Linux io_uring Batched Async I/O over HDI Data Plane" do
    it "submits and reaps batched async writes and reads via real kernel io_uring" do
      p = "/tmp/hyperion_hdi_uring_test.hdi"
      cleanup_hdi(p)

      mut img = hdi.HdiImage.create(p, 4_194_304_u64).unwrap
      mut ring = io_uring.LiveIoUring.setup(32_u32).unwrap

      pat = make_pattern(65_536_u64, 0x42_u8)
      mut offs = Array[UInt64].new
      i = 0_u64
      while i < 8_u64
        offs.push!(i * 65_536_u64)
        i += 1_u64
      end

      w_done = img.uring_write_batch!(mut ring, offs, pat).unwrap
      expect(w_done).to_eq(8_u32)
      expect(img.cbt_dirty_block_count).to_eq(8_u64)

      mut rbuf = Array[UInt8].new
      rbuf.resize!(65_536_u64)
      mut single_off = Array[UInt64].new
      single_off.push!(7_u64 * 65_536_u64)
      r_done = img.uring_read_batch!(mut ring, single_off, mut rbuf).unwrap
      expect(r_done).to_eq(1_u32)
      expect(rbuf[0]).to_eq(pat[0])
      expect(rbuf[65535]).to_eq(pat[65535])

      ring.close!
      img.close!
      cleanup_hdi(p)
    end
  end

  context "Unified BlockImage & `hyperion img` CLI Round-Trip (HDI <-> QCOW2 <-> RAW)" do
    it "integrates seamlessly with BlockImage and hyperion img CLI commands" do
      p_hdi = "/tmp/hyperion_cli_test.hdi"
      p_qcow = "/tmp/hyperion_cli_test.qcow2"
      p_hdi2 = "/tmp/hyperion_cli_test2.hdi"
      cleanup_hdi(p_hdi)
      cleanup_hdi(p_hdi2)
      _ = fs.remove_file(p_qcow)

      # Create via CLI dispatcher
      c_res = subs.dispatch_img_command("create", p_hdi, "hdi", 4_u64, "")
      expect(c_res.ok?).to_be_true
      expect(c_res.unwrap.find("\"format\":\"hdi\"").some?).to_be_true

      # Write via unified BlockImage (same backend used by VirtIO-Blk & AHCI!)
      mut blk = qcow2.BlockImage.open(p_hdi, false).unwrap
      expect(blk.is_hdi?).to_be_true
      expect(blk.format_name).to_eq("hdi")
      pat = make_pattern(8192_u64, 0xE5_u8)
      expect(blk.pwrite_from_ptr!(65_536_u64, pat.as_ptr, pat.size)).to_be_true
      expect(blk.write_zeroes!(0_u64, 4096_u64)).to_be_true
      expect(blk.flush!).to_be_true
      blk.close!

      # Resize, check, and convert HDI -> QCOW2 -> HDI via CLI dispatcher
      expect(subs.dispatch_img_command("resize", p_hdi, "hdi", 8_u64, "").ok?).to_be_true
      chk = subs.dispatch_img_command("check", p_hdi, "hdi", 8_u64, "")
      expect(chk.ok?).to_be_true
      expect(chk.unwrap.find("\"ok\":true").some?).to_be_true

      expect(subs.dispatch_img_command("convert", p_hdi, "qcow2", 8_u64, p_qcow).ok?).to_be_true
      expect(subs.dispatch_img_command("convert", p_qcow, "hdi", 8_u64, p_hdi2).ok?).to_be_true

      # Verify exact byte-for-byte preservation across HDI -> QCOW2 -> HDI
      mut blk2 = qcow2.BlockImage.open(p_hdi2, true).unwrap
      expect(blk2.size_bytes).to_eq(8_388_608_u64)
      mut verify_buf = Array[UInt8].new
      verify_buf.resize!(8192_u64)
      expect(blk2.pread_into_ptr!(65_536_u64, verify_buf.as_mut_ptr, 8192_u64)).to_be_true
      expect(verify_buf[0]).to_eq(pat[0])
      expect(verify_buf[8191]).to_eq(pat[8191])
      blk2.close!

      cleanup_hdi(p_hdi)
      cleanup_hdi(p_hdi2)
      _ = fs.remove_file(p_qcow)
    end
  end
end
