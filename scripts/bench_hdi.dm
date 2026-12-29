# Hyperion — Head-to-Head Storage Benchmark: RAW vs HDI v1 (Direct & io_uring) vs QCOW2 v3
#
# Compile with `-O3` and run on real NVMe Btrfs to measure:
#   1. Sequential Write (64 MiB, 64 KiB blocks, fresh sparse allocation)
#   2. Sequential Read  (64 MiB, 64 KiB blocks)
#   3. Random 4K Write  (4,096 ops across 64 MiB — fresh CoW/alloc + overwrite)
#   4. Random 4K Read   (4,096 ops across 64 MiB)
#   5. Instant O(1) FICLONE Snapshot latency + Read-after-Snapshot
#   6. Real TRIM / PUNCH_HOLE space reclamation latency & reclaimed bytes

module HyperionHdiBench

import src.hdi as hdi
import src.qcow2 as qcow2
import src.ctl_v2 as ctl_v2
import src.io_uring as io_uring
import std.io.fs as fs

def cleanup(p: StrView)
  _ = fs.remove_file(p)
  _ = fs.remove_file(hdi.data_path_for(p))
end

def next_rand(seed: UInt64) -> UInt64
  # xorshift64*
  mut x = seed
  x = x ^ (x >> 12_u64)
  x = x ^ (x << 25_u64)
  x = x ^ (x >> 27_u64)
  x
end

def mb_per_sec(bytes: UInt64, elapsed_us: UInt64) -> UInt64
  us = if elapsed_us == 0_u64 then 1_u64 else elapsed_us end
  # (bytes / 1_048_576) / (us / 1_000_000) == (bytes * 1_000_000) / (us * 1_048_576)
  (bytes * 1_000_000_u64) / (us * 1_048_576_u64)
end

def iops(ops: UInt64, elapsed_us: UInt64) -> UInt64
  us = if elapsed_us == 0_u64 then 1_u64 else elapsed_us end
  (ops * 1_000_000_u64) / us
end

def main
  size_bytes = 67_108_864_u64 # 64 MiB
  seq_chunk = 65_536_u64      # 64 KiB
  seq_iters = size_bytes / seq_chunk # 1024 chunks
  rand_ops = 4096_u64         # 4096 x 4 KiB random ops

  p_raw = "./.bench_raw.img"
  p_qcow = "./.bench_qcow.qcow2"
  p_hdi = "./.bench_hdi.hdi"
  p_hdi_uring = "./.bench_hdi_uring.hdi"
  p_snap = "./.bench_hdi_snap.hdi"
  cleanup(p_raw)
  cleanup(p_qcow)
  cleanup(p_hdi)
  cleanup(p_hdi_uring)
  cleanup(p_snap)

  puts "=== Hyperion Storage Benchmark (64 MiB on host NVMe Btrfs, -O3) ==="

  # Kernel caps probe
  caps = hdi.HdiImage.probe_kernel_caps(".")
  puts "Kernel caps: ficlone=#{caps.ficlone_supported} punch_hole=#{caps.punch_hole_supported} zero_range=#{caps.zero_range_supported} rw_hints=#{caps.rw_hints_supported} rwf_dontcache=#{caps.rwf_dontcache_supported} rwf_atomic=#{caps.rwf_atomic_supported} o_direct=#{caps.o_direct_supported} io_uring=#{caps.io_uring_supported}"

  # Prepare reusable 64 KiB and 4 KiB buffers
  mut buf64k = Array[UInt8].new
  buf64k.resize!(seq_chunk)
  mut buf4k = Array[UInt8].new
  buf4k.resize!(4096_u64)
  bi = 0_u64
  while bi < seq_chunk
    buf64k[bi] = ((bi * 31_u64 + 7_u64) & 0xFF_u64).to_u8
    bi += 1_u64
  end
  bi = 0_u64
  while bi < 4096_u64
    buf4k[bi] = ((bi * 17_u64 + 3_u64) & 0xFF_u64).to_u8
    bi += 1_u64
  end

  # Pre-generate deterministic random 4 KiB offsets across 64 MiB
  mut rand_offs = Array[UInt64].new
  mut rng = 0x1234_5678_9ABC_DEF0_u64
  ri = 0_u64
  while ri < rand_ops
    rng = next_rand(rng)
    blk_idx = rng % (size_bytes / 4096_u64)
    rand_offs.push!(blk_idx * 4096_u64)
    ri += 1_u64
  end

  # --------------------------------------------------------------------------
  # 1. RAW Baseline
  # --------------------------------------------------------------------------
  match ctl_v2.ManagedDiskImage.create(p_raw, ctl_v2.DiskImageFormat::ImgRaw, size_bytes)
    when Ok(_)  then ()
    when Err(e) then puts "raw create failed: #{e}"; return 1_i32
  end
  mut raw_blk = match qcow2.BlockImage.open(p_raw, false)
    when Ok(b)  then b
    when Err(e) then puts "raw open failed: #{e}"; return 1_i32
  end

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < seq_iters
    _ = raw_blk.pwrite_from_ptr!(i * seq_chunk, buf64k.as_ptr, seq_chunk)
    i += 1_u64
  end
  raw_seq_w_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < seq_iters
    _ = raw_blk.pread_into_ptr!(i * seq_chunk, buf64k.as_mut_ptr, seq_chunk)
    i += 1_u64
  end
  raw_seq_r_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < rand_ops
    _ = raw_blk.pwrite_from_ptr!(rand_offs[i], buf4k.as_ptr, 4096_u64)
    i += 1_u64
  end
  raw_rand_w_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < rand_ops
    _ = raw_blk.pread_into_ptr!(rand_offs[i], buf4k.as_mut_ptr, 4096_u64)
    i += 1_u64
  end
  raw_rand_r_us = (Clock.monotonic_ns - t0) / 1000_u64
  raw_blk.close!

  # --------------------------------------------------------------------------
  # 2. QCOW2 v3 (Fresh Sparse Allocation + CoW)
  # --------------------------------------------------------------------------
  match ctl_v2.ManagedDiskImage.create(p_qcow, ctl_v2.DiskImageFormat::ImgQcow2, size_bytes)
    when Ok(_)  then ()
    when Err(e) then puts "qcow2 create failed: #{e}"; return 1_i32
  end
  mut qcow_blk = match qcow2.BlockImage.open(p_qcow, false)
    when Ok(b)  then b
    when Err(e) then puts "qcow2 open failed: #{e}"; return 1_i32
  end

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < seq_iters
    _ = qcow_blk.pwrite_from_ptr!(i * seq_chunk, buf64k.as_ptr, seq_chunk)
    i += 1_u64
  end
  qcow_seq_w_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < seq_iters
    _ = qcow_blk.pread_into_ptr!(i * seq_chunk, buf64k.as_mut_ptr, seq_chunk)
    i += 1_u64
  end
  qcow_seq_r_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < rand_ops
    _ = qcow_blk.pwrite_from_ptr!(rand_offs[i], buf4k.as_ptr, 4096_u64)
    i += 1_u64
  end
  qcow_rand_w_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < rand_ops
    _ = qcow_blk.pread_into_ptr!(rand_offs[i], buf4k.as_mut_ptr, 4096_u64)
    i += 1_u64
  end
  qcow_rand_r_us = (Clock.monotonic_ns - t0) / 1000_u64
  qcow_blk.close!

  # --------------------------------------------------------------------------
  # 3. HDI v1 (Direct 1:1 via BlockImage)
  # --------------------------------------------------------------------------
  mut hdi_img = match hdi.HdiImage.create(p_hdi, size_bytes)
    when Ok(img) then img
    when Err(e)  then puts "hdi create failed: #{e}"; return 1_i32
  end

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < seq_iters
    _ = hdi_img.pwrite_from_ptr!(i * seq_chunk, buf64k.as_ptr, seq_chunk)
    i += 1_u64
  end
  hdi_seq_w_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < seq_iters
    _ = hdi_img.pread_into_ptr!(i * seq_chunk, buf64k.as_mut_ptr, seq_chunk)
    i += 1_u64
  end
  hdi_seq_r_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < rand_ops
    _ = hdi_img.pwrite_from_ptr!(rand_offs[i], buf4k.as_ptr, 4096_u64)
    i += 1_u64
  end
  hdi_rand_w_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < rand_ops
    _ = hdi_img.pread_into_ptr!(rand_offs[i], buf4k.as_mut_ptr, 4096_u64)
    i += 1_u64
  end
  hdi_rand_r_us = (Clock.monotonic_ns - t0) / 1000_u64

  # --------------------------------------------------------------------------
  # 4. HDI v1 + Live Linux io_uring (SINGLE_ISSUER|DEFER_TASKRUN + FIXED_FILE + Zero-Alloc Batch=16)
  # --------------------------------------------------------------------------
  mut hdi_u = match hdi.HdiImage.create(p_hdi_uring, size_bytes)
    when Ok(img) then img
    when Err(e)  then puts "hdi_uring create failed: #{e}"; return 1_i32
  end
  mut ring = match io_uring.LiveIoUring.setup(64_u32)
    when Ok(r)  then r
    when Err(e) then puts "io_uring setup failed: #{e}"; return 1_i32
  end
  fixed_fd = match ring.register_fixed_fd!(hdi_u.data_fd_raw)
    when Ok(idx) then idx
    when Err(_)  then -1_i32
  end
  batch = 16_u64

  # Pre-build sequential offsets array once (zero heap allocs inside benchmark loop!)
  mut seq_offs = Array[UInt64].new
  si = 0_u64
  while si < seq_iters
    seq_offs.push!(si * seq_chunk)
    si += 1_u64
  end

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < seq_iters
    cnt = if (seq_iters - i) < batch then (seq_iters - i) else batch end
    match hdi_u.uring_write_slice!(mut ring, seq_offs, i, cnt, buf64k, fixed_fd)
      when Ok(_)  then ()
      when Err(e) then puts "uring seq write failed: #{e}"; return 1_i32
    end
    i += cnt
  end
  uring_seq_w_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < seq_iters
    cnt = if (seq_iters - i) < batch then (seq_iters - i) else batch end
    match hdi_u.uring_read_slice!(mut ring, seq_offs, i, cnt, mut buf64k, fixed_fd)
      when Ok(_)  then ()
      when Err(e) then puts "uring seq read failed: #{e}"; return 1_i32
    end
    i += cnt
  end
  uring_seq_r_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < rand_ops
    cnt = if (rand_ops - i) < batch then (rand_ops - i) else batch end
    match hdi_u.uring_write_slice!(mut ring, rand_offs, i, cnt, buf4k, fixed_fd)
      when Ok(_)  then ()
      when Err(e) then puts "uring rand write failed: #{e}"; return 1_i32
    end
    i += cnt
  end
  uring_rand_w_us = (Clock.monotonic_ns - t0) / 1000_u64

  t0 = Clock.monotonic_ns
  i = 0_u64
  while i < rand_ops
    cnt = if (rand_ops - i) < batch then (rand_ops - i) else batch end
    match hdi_u.uring_read_slice!(mut ring, rand_offs, i, cnt, mut buf4k, fixed_fd)
      when Ok(_)  then ()
      when Err(e) then puts "uring rand read failed: #{e}"; return 1_i32
    end
    i += cnt
  end
  uring_rand_r_us = (Clock.monotonic_ns - t0) / 1000_u64
  ring.close!
  hdi_u.close!

  # --------------------------------------------------------------------------
  # 5. HDI Instant O(1) FICLONE Snapshot & Real TRIM Space Reclamation
  # --------------------------------------------------------------------------
  _ = hdi_img.flush!
  t0 = Clock.monotonic_ns
  match hdi_img.snapshot_to!("bench-snap", p_snap)
    when Ok(_)  then ()
    when Err(e) then puts "snapshot_to failed: #{e}"; return 1_i32
  end
  snap_us = (Clock.monotonic_ns - t0) / 1000_u64

  alloc_before = hdi_img.allocated_bytes
  t0 = Clock.monotonic_ns
  _ = hdi_img.discard!(0_u64, 33_554_432_u64) # TRIM 32 MiB
  _ = hdi_img.flush!
  trim_us = (Clock.monotonic_ns - t0) / 1000_u64
  alloc_after = hdi_img.allocated_bytes
  reclaimed_mb = if alloc_before > alloc_after then (alloc_before - alloc_after) / 1_048_576_u64 else 0_u64 end
  hdi_img.close!

  puts ""
  puts "Workload               | RAW (Baseline)    | QCOW2 v3          | HDI v1 (Direct)   | HDI v1 (io_uring x16)"
  puts "-----------------------+-------------------+-------------------+-------------------+----------------------"
  puts "Seq Write 64MiB (64K)  | #{mb_per_sec(size_bytes, raw_seq_w_us)} MiB/s (#{raw_seq_w_us}us) | #{mb_per_sec(size_bytes, qcow_seq_w_us)} MiB/s (#{qcow_seq_w_us}us) | #{mb_per_sec(size_bytes, hdi_seq_w_us)} MiB/s (#{hdi_seq_w_us}us) | #{mb_per_sec(size_bytes, uring_seq_w_us)} MiB/s (#{uring_seq_w_us}us)"
  puts "Seq Read  64MiB (64K)  | #{mb_per_sec(size_bytes, raw_seq_r_us)} MiB/s (#{raw_seq_r_us}us) | #{mb_per_sec(size_bytes, qcow_seq_r_us)} MiB/s (#{qcow_seq_r_us}us) | #{mb_per_sec(size_bytes, hdi_seq_r_us)} MiB/s (#{hdi_seq_r_us}us) | #{mb_per_sec(size_bytes, uring_seq_r_us)} MiB/s (#{uring_seq_r_us}us)"
  puts "Rand 4K Write (4096)   | #{iops(rand_ops, raw_rand_w_us)} IOPS (#{raw_rand_w_us}us) | #{iops(rand_ops, qcow_rand_w_us)} IOPS (#{qcow_rand_w_us}us) | #{iops(rand_ops, hdi_rand_w_us)} IOPS (#{hdi_rand_w_us}us) | #{iops(rand_ops, uring_rand_w_us)} IOPS (#{uring_rand_w_us}us)"
  puts "Rand 4K Read  (4096)   | #{iops(rand_ops, raw_rand_r_us)} IOPS (#{raw_rand_r_us}us) | #{iops(rand_ops, qcow_rand_r_us)} IOPS (#{qcow_rand_r_us}us) | #{iops(rand_ops, hdi_rand_r_us)} IOPS (#{hdi_rand_r_us}us) | #{iops(rand_ops, uring_rand_r_us)} IOPS (#{uring_rand_r_us}us)"
  puts ""
  puts "HDI O(1) FICLONE Snapshot (64 MiB disk): #{snap_us} us"
  puts "HDI Real TRIM (PUNCH_HOLE 32 MiB):       #{trim_us} us (allocated #{alloc_before / 1_048_576_u64} MiB -> #{alloc_after / 1_048_576_u64} MiB, reclaimed #{reclaimed_mb} MiB)"

  cleanup(p_raw)
  cleanup(p_qcow)
  cleanup(p_hdi)
  cleanup(p_hdi_uring)
  cleanup(p_snap)
end
