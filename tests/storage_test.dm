# Hyperion — Storage & Boot Subsystem Comprehensive Test Suite
#
# Covers:
#   - src/disk_formats.dm : VMDK, VHDX, VDI parsers, allowlists, LBA/offset translation,
#                           fail-closed ForeignDiskImage, Raw/QCOW2 v3 conversion planning
#   - src/nvme.dm         : Verified doorbell/AQA/LBA math, BAR0 MMIO, Admin & NVM I/O queues,
#                           IDENTIFY, CREATE/DELETE queues, READ/WRITE/FLUSH/DSM, phase wrap
#   - src/virtio_storage.dm: PackedVirtqueue, VirtioBlkMqDispatcher, DaxWindowAllocator,
#                           VirtioFsDevice, TokenBucketQos, VirtioScsiController (CDBs, live
#                           resize UA, UNMAP, QoS), DirtyBitmap CBT + persistence
#   - src/io_uring.dm     : Verified ring math, IoUringSq/Cq, IoUringEngine (LINK/DRAIN/batch),
#                           generic submit_and_process_backend!, LiveIoUring kernel roundtrip
#   - src/hdi.dm          : Verified HDI kernels, HdiSuperblock, SIMD zero detect, full
#                           HdiImage lifecycle (create/open/I/O/CBT/compact/check/info_json)
#   - src/boot.dm         : Verified boot layout kernels, bzImage header parsing, E820/OVMF
#                           maps, install_platform_tables!, populate_fw_cfg!

module HyperionStorageTest

import std.test as test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.memory as memory
import src.acpi as acpi
import src.firmware as firmware
import src.disk_formats as df
import src.nvme as nvme
import src.virtio_storage as vs
import src.io_uring as uring
import src.hdi as hdi
import src.boot as boot

def put_be16!(mut buf: Array[UInt8], off: UInt64, v: UInt16)
  buf[off] = ((v >> 8_u16) & 0xFF_u16).to_u8
  buf[off + 1_u64] = (v & 0xFF_u16).to_u8
end

def put_be32!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  buf[off] = ((v >> 24_u32) & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = (v & 0xFF_u32).to_u8
end

def put_be64!(mut buf: Array[UInt8], off: UInt64, v: UInt64)
  put_be32!(mut buf, off, ((v >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
  put_be32!(mut buf, off + 4_u64, (v & 0xFFFF_FFFF_u64).to_u32)
end

def put_le16!(mut buf: Array[UInt8], off: UInt64, v: UInt16)
  buf[off] = (v & 0xFF_u16).to_u8
  buf[off + 1_u64] = ((v >> 8_u16) & 0xFF_u16).to_u8
end

def put_le32!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  buf[off] = (v & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((v >> 24_u32) & 0xFF_u32).to_u8
end

def put_le64!(mut buf: Array[UInt8], off: UInt64, v: UInt64)
  put_le32!(mut buf, off, (v & 0xFFFF_FFFF_u64).to_u32)
  put_le32!(mut buf, off + 4_u64, ((v >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
end

def get_le32(buf: Array[UInt8], off: UInt64) -> UInt32
  buf[off].to_u32 |
    (buf[off + 1_u64].to_u32 << 8_u32) |
    (buf[off + 2_u64].to_u32 << 16_u32) |
    (buf[off + 3_u64].to_u32 << 24_u32)
end

def get_be32(buf: Array[UInt8], off: UInt64) -> UInt32
  (buf[off].to_u32 << 24_u32) |
    (buf[off + 1_u64].to_u32 << 16_u32) |
    (buf[off + 2_u64].to_u32 << 8_u32) |
    buf[off + 3_u64].to_u32
end

# ============================================================================
# 1. disk_formats.dm
# ============================================================================

def test_disk_formats!
  # Verified kernels
  assert(df.disk_explicit_format_allowed?(df.FMT_ID_VMDK, df.FMT_ID_VMDK))
  assert(!df.disk_explicit_format_allowed?(df.FMT_ID_VMDK, df.FMT_ID_VHDX))
  assert(!df.disk_explicit_format_allowed?(0_u32, 0_u32))
  assert(df.disk_lba_range_valid?(0_u64, 16_u64, 16_u64))
  assert(!df.disk_lba_range_valid?(0_u64, 0_u64, 16_u64))
  assert(!df.disk_lba_range_valid?(15_u64, 2_u64, 16_u64))
  test.eq!(df.disk_sector_to_byte(10_u64, 512_u64), 5120_u64)
  test.eq!(df.disk_sector_to_byte(2_u64, 4096_u64), 8192_u64)

  test.eq!(df.vmdk_grain_index(259_u64, 128_u64), 2_u64)
  test.eq!(df.vmdk_grain_offset(259_u64, 128_u64), 3_u64)
  test.eq!(df.vmdk_l1_index(515_u64, 512_u64), 1_u64)
  test.eq!(df.vmdk_l2_index(515_u64, 512_u64), 3_u64)

  test.eq!(df.vhdx_block_index(3_145_728_u64, 1_048_576_u64), 3_u64)
  test.eq!(df.vhdx_block_offset(3_145_728_u64 + 4096_u64, 1_048_576_u64), 4096_u64)
  bat_e = (16_u64 << 20_u64) | df.VHDX_BAT_FULLY_PRESENT
  test.eq!(df.vhdx_bat_entry_state(bat_e), df.VHDX_BAT_FULLY_PRESENT)
  test.eq!(df.vhdx_bat_entry_file_offset_mb(bat_e), 16_u64)
  assert(df.vhdx_region_count_valid?(2_u32))
  assert(!df.vhdx_region_count_valid?(1_u32))

  test.eq!(df.vdi_block_index(131072_u64 + 512_u64, 65536_u64), 2_u64)
  test.eq!(df.vdi_block_offset(131072_u64 + 512_u64, 65536_u64), 512_u64)
  assert(df.vdi_block_allocated?(3_u32, 10_u32))
  assert(!df.vdi_block_allocated?(df.VDI_BLOCK_FREE, 10_u32))
  assert(!df.vdi_block_allocated?(df.VDI_BLOCK_ZERO, 10_u32))
  assert(!df.vdi_block_allocated?(10_u32, 10_u32))
  test.eq!(df.qcow2_cluster_count(65537_u64), 2_u64)

  # --- VMDK ---
  vmdk_hdr = df.VmdkSparseHeader.new(
    magic: df.VMDK_MAGIC,
    version: 1_u32,
    flags: 3_u32,
    capacity_sectors: 2048_u64,
    grain_size_sectors: 128_u64,
    descriptor_offset: 1_u64,
    descriptor_size: 20_u64,
    num_gtes_per_gt: 512_u32,
    rgd_offset: 21_u64,
    gd_offset: 25_u64,
    overhead_sectors: 128_u64,
    unclean_shutdown: false,
    compress_algorithm: 0_u16
  )
  vmdk_bytes = vmdk_hdr.encode
  test.eq!(vmdk_bytes.size, 512_u64)
  test.eq!(df.detect_magic_format(vmdk_bytes), df.FMT_ID_VMDK)
  match df.VmdkSparseHeader.parse(vmdk_bytes)
    when Ok(parsed)
      test.eq!(parsed.capacity_sectors, 2048_u64)
      test.eq!(parsed.grain_size_sectors, 128_u64)
      test.eq!(parsed.num_gtes_per_gt, 512_u32)
    when Err(e)
      eputs("VMDK parse failed: #{e}")
      assert(false)
  end

  # Truncated / bad magic VMDK must fail
  short_buf = Array[UInt8].new
  short_buf.resize!(64_u64)
  assert(df.VmdkSparseHeader.parse(short_buf).err?)
  mut bad_vmdk = vmdk_hdr.encode
  bad_vmdk[0] = 0_u8
  assert(df.VmdkSparseHeader.parse(bad_vmdk).err?)

  # VMDK grain translation + backing allowlist + path traversal defense
  gd = Array[UInt32].new
  gd.push!(1_u32)
  gt0 = Array[UInt32].new
  gt0.resize!(16_u64)
  gt0[0] = 256_u32 # grain 0 -> host sector 256
  gt0[2] = 0_u32   # grain 2 -> unallocated
  gts = Array[Array[UInt32]].new
  gts.push!(gt0)

  desc_traversal = Array[String].new
  desc_traversal.push!("parentFileNameHint=\"../escape.vmdk\"".to_string)
  allow_all = Array[String].new
  allow_all.push!("../escape.vmdk".to_string)
  assert(df.VmdkImage.open(vmdk_bytes, gd, gts, desc_traversal, allow_all).err?)

  desc_ok = Array[String].new
  desc_ok.push!("parentFileNameHint=\"base.vmdk\"".to_string)
  empty_allow = Array[String].new
  assert(df.VmdkImage.open(vmdk_bytes, gd, gts, desc_ok, empty_allow).err?)

  ok_allow = Array[String].new
  ok_allow.push!("base.vmdk".to_string)
  vmdk_img = match df.VmdkImage.open(vmdk_bytes, gd, gts, desc_ok, ok_allow)
    when Ok(img) then img
    when Err(e)
      eputs("VmdkImage.open failed: #{e}")
      assert(false)
      return
  end
  test.eq!(vmdk_img.virtual_size, 2048_u64 * 512_u64)
  match vmdk_img.translate_lba(5_u64)
    when Ok(df.BlockMapping::Mapped(off)) then test.eq!(off, (256_u64 + 5_u64) * 512_u64)
    when _ then assert(false)
  end
  match vmdk_img.translate_lba(256_u64)
    when Ok(df.BlockMapping::ZeroUnallocated) then nil
    when _ then assert(false)
  end
  assert(vmdk_img.translate_lba(2048_u64).err?)

  # ForeignDiskImage fail-closed explicit format gate (reject VMDK opened as VHDX)
  assert(df.verify_explicit_format(df.DiskFormat::Vhdx, vmdk_bytes).err?)
  assert(df.verify_explicit_format(df.DiskFormat::Vmdk, vmdk_bytes).ok?)
  f_vmdk = match df.ForeignDiskImage.from_vmdk(df.DiskFormat::Vmdk, vmdk_bytes, take vmdk_img)
    when Ok(f) then f
    when Err(_)
      assert(false)
      return
  end
  match f_vmdk.plan_conversion(df.ConversionTarget::Qcow2)
    when Ok(plan)
      test.eq!(plan.virtual_bytes, 1_048_576_u64)
      test.eq!(plan.qcow2_clusters, 16_u64)
      test.eq!(plan.qcow2_header.size, 104_u64)
      test.eq!(get_be32(plan.qcow2_header, 0_u64), df.QCOW2_MAGIC_BE)
      test.eq!(get_be32(plan.qcow2_header, 4_u64), df.QCOW2_VERSION_3)
    when Err(_) then assert(false)
  end
  match f_vmdk.plan_conversion(df.ConversionTarget::Raw)
    when Ok(plan) then test.eq!(plan.qcow2_header.size, 0_u64)
    when Err(_) then assert(false)
  end

  # --- VHDX ---
  vhdx_fhdr = df.VhdxImage.encode_file_header
  vhdx_rhdr = df.VhdxImage.encode_region_table_header(2_u32)
  test.eq!(df.detect_magic_format(vhdx_fhdr), df.FMT_ID_VHDX)
  regions = Array[df.VhdxRegionEntry].new
  regions.push!(df.VhdxRegionEntry.new(tag: df.VHDX_REGION_BAT_TAG, file_offset: 3_145_728_u64, length: 65536_u32, required: true))
  regions.push!(df.VhdxRegionEntry.new(tag: df.VHDX_REGION_METADATA_TAG, file_offset: 2_097_152_u64, length: 65536_u32, required: true))
  mut meta_sig = Array[UInt8].new
  meta_sig.resize!(8_u64)
  put_le64!(mut meta_sig, 0_u64, df.VHDX_METADATA_SIG)
  vhdx_meta = df.VhdxMetadata.new(
    block_size: 1_048_576_u64,
    virtual_disk_size: 4_194_304_u64,
    logical_sector_size: 512_u32,
    physical_sector_size: 4096_u32,
    leave_blocks_allocated: false,
    has_parent: false,
    parent_path: None
  )
  bat = Array[UInt64].new
  bat.push!((5_u64 << 20_u64) | df.VHDX_BAT_FULLY_PRESENT)
  bat.push!(df.VHDX_BAT_ZERO)
  bat.push!(df.VHDX_BAT_PARTIALLY_PRESENT)
  vhdx_img = match df.VhdxImage.open(vhdx_fhdr, vhdx_rhdr, regions, meta_sig, vhdx_meta, bat, Array[String].new)
    when Ok(img) then img
    when Err(e)
      eputs("VhdxImage.open failed: #{e}")
      assert(false)
      return
  end
  match vhdx_img.translate_offset(512_u64)
    when Ok(df.BlockMapping::Mapped(off)) then test.eq!(off, 5_u64 * 1_048_576_u64 + 512_u64)
    when _ then assert(false)
  end
  match vhdx_img.translate_offset(1_048_576_u64)
    when Ok(df.BlockMapping::ZeroUnallocated) then nil
    when _ then assert(false)
  end
  assert(vhdx_img.translate_offset(2_u64 * 1_048_576_u64).err?) # PARTIALLY_PRESENT rejected
  assert(vhdx_img.translate_offset(4_194_304_u64).err?)       # OOB

  # Unknown required VHDX region must fail closed
  bad_regions = Array[df.VhdxRegionEntry].new
  bad_regions.push!(df.VhdxRegionEntry.new(tag: df.VHDX_REGION_BAT_TAG, file_offset: 3_145_728_u64, length: 65536_u32, required: true))
  bad_regions.push!(df.VhdxRegionEntry.new(tag: df.VHDX_REGION_METADATA_TAG, file_offset: 2_097_152_u64, length: 65536_u32, required: true))
  bad_regions.push!(df.VhdxRegionEntry.new(tag: 99_u32, file_offset: 4_194_304_u64, length: 4096_u32, required: true))
  bad_rhdr = df.VhdxImage.encode_region_table_header(3_u32)
  assert(df.VhdxImage.open(vhdx_fhdr, bad_rhdr, bad_regions, meta_sig, vhdx_meta, bat, Array[String].new).err?)

  f_vhdx = match df.ForeignDiskImage.from_vhdx(df.DiskFormat::Vhdx, vhdx_fhdr, take vhdx_img)
    when Ok(f) then f
    when Err(_)
      assert(false)
      return
  end
  match f_vhdx.translate_lba(1_u64, 1_u64)
    when Ok(df.BlockMapping::Mapped(off)) then test.eq!(off, 5_u64 * 1_048_576_u64 + 512_u64)
    when _ then assert(false)
  end

  # --- VDI ---
  vdi_hdr = df.VdiHeader.new(
    signature: df.VDI_SIGNATURE,
    version: df.VDI_VERSION_1_1,
    header_size: 400_u32,
    image_type: df.VDI_TYPE_DYNAMIC,
    offset_blocks: 512_u32,
    offset_data: 4096_u32,
    sector_size: 512_u32,
    disk_size: 262_144_u64,
    block_size: 65536_u32,
    blocks_in_hdd: 4_u32,
    blocks_allocated: 1_u32
  )
  vdi_bytes = vdi_hdr.encode
  test.eq!(df.detect_magic_format(vdi_bytes), df.FMT_ID_VDI)
  bmap = Array[UInt32].new
  bmap.push!(0_u32)
  bmap.push!(df.VDI_BLOCK_FREE)
  bmap.push!(df.VDI_BLOCK_ZERO)
  bmap.push!(99_u32) # corrupt entry >= blocks_in_hdd
  vdi_img = match df.VdiImage.open(vdi_bytes, bmap)
    when Ok(img) then img
    when Err(e)
      eputs("VdiImage.open failed: #{e}")
      assert(false)
      return
  end
  match vdi_img.translate_offset(1024_u64)
    when Ok(df.BlockMapping::Mapped(off)) then test.eq!(off, 4096_u64 + 1024_u64)
    when _ then assert(false)
  end
  match vdi_img.translate_offset(65536_u64)
    when Ok(df.BlockMapping::ZeroUnallocated) then nil
    when _ then assert(false)
  end
  assert(vdi_img.translate_offset(3_u64 * 65536_u64).err?) # corrupt entry

  f_vdi = match df.ForeignDiskImage.from_vdi(df.DiskFormat::Vdi, vdi_bytes, take vdi_img)
    when Ok(f) then f
    when Err(_)
      assert(false)
      return
  end
  test.eq!(f_vdi.total_sectors, 512_u64)
  puts("  [ok] disk_formats (VMDK/VHDX/VDI parsers, allowlists, fail-closed ForeignDiskImage, QCOW2 plan)")
end

# ============================================================================
# 2. nvme.dm
# ============================================================================

def test_nvme!
  # Verified kernels
  test.eq!(nvme.nvme_doorbell_stride(0_u32), 4_u64)
  test.eq!(nvme.nvme_doorbell_stride(4_u32), 64_u64)
  test.eq!(nvme.nvme_doorbell_offset(0_u32, false, 0_u32), 0x1000_u64)
  test.eq!(nvme.nvme_doorbell_offset(0_u32, true, 0_u32), 0x1004_u64)
  test.eq!(nvme.nvme_doorbell_offset(1_u32, false, 0_u32), 0x1008_u64)
  test.eq!(nvme.nvme_queue_next_idx(3_u32, 4_u32), 0_u32)
  test.eq!(nvme.nvme_next_phase(true, 0_u32), false)
  test.eq!(nvme.nvme_next_phase(true, 1_u32), true)
  test.eq!(nvme.nvme_aqa_asqs(0x000F_001F_u32), 32_u32)
  test.eq!(nvme.nvme_aqa_acqs(0x000F_001F_u32), 16_u32)
  assert(nvme.nvme_lba_range_valid?(0_u64, 8_u64, 16_u64))
  assert(!nvme.nvme_lba_range_valid?(15_u64, 2_u64, 16_u64))
  match nvme.nvme_lba_byte_offset(2_u64, 512_u64, 4096_u64)
    when Some(off) then test.eq!(off, 1024_u64)
    when None then assert(false)
  end

  mut ctrl = nvme.NvmeController.create("HYP-SN-001", "Hyperion NVMe Test", true, 8_u16)
  test.eq!(ctrl.mmio_read32(nvme.NVME_REG_VS), nvme.NVME_VS_2_0)
  assert(!ctrl.ready?)

  # Attach RW namespace 1 (64 LBAs x 512B) and RO namespace 2 (16 LBAs x 4096B)
  ns1 = match nvme.NvmeNamespace.create(1_u32, 64_u64, 512_u64, false)
    when Ok(n) then n
    when Err(_)
      assert(false)
      return
  end
  ns2 = match nvme.NvmeNamespace.create(2_u32, 16_u64, 4096_u64, true)
    when Ok(n) then n
    when Err(_)
      assert(false)
      return
  end
  assert(ctrl.attach_namespace!(take ns1).ok?)
  assert(ctrl.attach_namespace!(take ns2).ok?)
  # Duplicate NSID rejected
  match nvme.NvmeNamespace.create(1_u32, 8_u64, 512_u64, false)
    when Ok(dup) then assert(ctrl.attach_namespace!(take dup).err?)
    when Err(_) then assert(false)
  end
  # Invalid NSID / block size rejected
  assert(nvme.NvmeNamespace.create(0_u32, 8_u64, 512_u64, false).err?)
  assert(nvme.NvmeNamespace.create(3_u32, 8_u64, 1024_u64, false).err?)

  # INTMS / INTMC
  ctrl.mmio_write32(nvme.NVME_REG_INTMS, 0x05_u32)
  test.eq!(ctrl.mmio_read32(nvme.NVME_REG_INTMS), 0x05_u32)
  ctrl.mmio_write32(nvme.NVME_REG_INTMC, 0x01_u32)
  test.eq!(ctrl.mmio_read32(nvme.NVME_REG_INTMS), 0x04_u32)

  # Configure AQA (4-entry Admin SQ/CQ to also test phase flip!) & ASQ/ACQ
  ctrl.mmio_write32(nvme.NVME_REG_AQA, 0x0003_0003_u32)
  ctrl.mmio_write64(nvme.NVME_REG_ASQ, 0x0010_0000_u64)
  ctrl.mmio_write64(nvme.NVME_REG_ACQ, 0x0020_0000_u64)
  test.eq!(ctrl.mmio_read64(nvme.NVME_REG_ASQ), 0x0010_0000_u64)
  test.eq!(ctrl.mmio_read64(nvme.NVME_REG_ACQ), 0x0020_0000_u64)
  ctrl.mmio_write32(nvme.NVME_REG_CC, nvme.NVME_CC_EN)
  assert(ctrl.ready?)
  test.eq!(ctrl.active_sq_count, 1_u32)
  test.eq!(ctrl.active_cq_count, 1_u32)

  # Admin IDENTIFY Controller, Namespace, Active NS list
  assert(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.identify(1_u16, nvme.NVME_CNS_CONTROLLER)).ok?)
  match ctrl.pop_cqe!(0_u16)
    when Some(cqe)
      assert(cqe.success?)
      test.eq!(cqe.cid, 1_u16)
      assert(cqe.phase)
    when None then assert(false)
  end
  test.eq!(ctrl.last_identify_buf.size, 4096_u64)
  test.eq!(ctrl.last_identify_buf[4], 72_u8) # 'H' from "HYP-SN-001"

  assert(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.identify(2_u16, nvme.NVME_CNS_NAMESPACE, 1_u32)).ok?)
  match ctrl.pop_cqe!(0_u16)
    when Some(cqe) then assert(cqe.success?)
    when None then assert(false)
  end
  test.eq!(ctrl.last_identify_buf[130], 9_u8) # 2^9 = 512B

  assert(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.identify(3_u16, nvme.NVME_CNS_ACTIVE_NS_LIST, 0_u32)).ok?)
  match ctrl.pop_cqe!(0_u16)
    when Some(cqe) then assert(cqe.success?)
    when None then assert(false)
  end
  test.eq!(get_le32(ctrl.last_identify_buf, 0_u64), 1_u32)
  test.eq!(get_le32(ctrl.last_identify_buf, 4_u64), 2_u32)

  # Create IO CQ=1 and IO SQ=1 (4th & 5th admin cmds wrap the 4-entry CQ and flip phase!)
  assert(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.create_io_cq(4_u16, 1_u16, 16_u16, 0x300000_u64, 1_u16)).ok?)
  match ctrl.pop_cqe!(0_u16)
    when Some(cqe)
      assert(cqe.success?)
      assert(cqe.phase)
    when None then assert(false)
  end
  assert(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.create_io_sq(5_u16, 1_u16, 1_u16, 16_u16, 0x310000_u64)).ok?)
  match ctrl.pop_cqe!(0_u16)
    when Some(cqe)
      assert(cqe.success?)
      assert(!cqe.phase) # Phase flipped after wrapping 4-entry CQ!
    when None then assert(false)
  end
  test.eq!(ctrl.active_sq_count, 2_u32)
  test.eq!(ctrl.active_cq_count, 2_u32)

  # NVM I/O: WRITE 2 sectors at LBA 4, READ back, FLUSH, DSM Deallocate, READ zeroes
  mut wbuf = Array[UInt8].new
  wbuf.resize!(1024_u64)
  wbuf[0] = 0xDE_u8
  wbuf[511] = 0xAD_u8
  wbuf[1023] = 0xBE_u8
  ctrl.set_pending_write_data!(wbuf)
  assert(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_write(10_u16, 1_u32, 4_u64, 2_u16)).ok?)
  match ctrl.pop_cqe!(1_u16)
    when Some(cqe) then assert(cqe.success?)
    when None then assert(false)
  end

  assert(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_read(11_u16, 1_u32, 4_u64, 2_u16)).ok?)
  match ctrl.pop_cqe!(1_u16)
    when Some(cqe) then assert(cqe.success?)
    when None then assert(false)
  end
  test.eq!(ctrl.last_read_buf.size, 1024_u64)
  test.eq!(ctrl.last_read_buf[0], 0xDE_u8)
  test.eq!(ctrl.last_read_buf[511], 0xAD_u8)
  test.eq!(ctrl.last_read_buf[1023], 0xBE_u8)

  assert(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_flush(12_u16, 1_u32)).ok?)
  match ctrl.pop_cqe!(1_u16)
    when Some(cqe) then assert(cqe.success?)
    when None then assert(false)
  end
  test.eq!(ctrl.namespaces[0].flush_count, 1_u64)

  assert(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_dsm_deallocate(13_u16, 1_u32, 4_u64, 2_u32)).ok?)
  match ctrl.pop_cqe!(1_u16)
    when Some(cqe) then assert(cqe.success?)
    when None then assert(false)
  end
  test.eq!(ctrl.namespaces[0].deallocated_lbas, 2_u64)
  assert(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_read(14_u16, 1_u32, 4_u64, 1_u16)).ok?)
  _ = ctrl.pop_cqe!(1_u16)
  test.eq!(ctrl.last_read_buf[0], 0_u8)

  # RO namespace write -> WRITE_FAULT; OOB -> LBA_RANGE; invalid NSID -> INVALID_NS
  assert(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_write(15_u16, 2_u32, 0_u64, 1_u16)).ok?)
  match ctrl.pop_cqe!(1_u16)
    when Some(cqe) then test.eq!(cqe.status_code, nvme.NVME_SC_WRITE_FAULT)
    when None then assert(false)
  end
  assert(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_read(16_u16, 1_u32, 60_u64, 10_u16)).ok?)
  match ctrl.pop_cqe!(1_u16)
    when Some(cqe) then test.eq!(cqe.status_code, nvme.NVME_SC_LBA_RANGE)
    when None then assert(false)
  end
  assert(ctrl.submit_cmd!(1_u16, nvme.NvmeSqe.io_read(17_u16, 99_u32, 0_u64, 1_u16)).ok?)
  match ctrl.pop_cqe!(1_u16)
    when Some(cqe) then test.eq!(cqe.status_code, nvme.NVME_SC_INVALID_NS)
    when None then assert(false)
  end

  # Deleting CQ while SQ still attached fails, deleting SQ then CQ succeeds
  assert(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.delete_io_cq(20_u16, 1_u16)).ok?)
  match ctrl.pop_cqe!(0_u16)
    when Some(cqe) then test.eq!(cqe.status_code, nvme.NVME_SC_CQ_INVALID)
    when None then assert(false)
  end
  assert(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.delete_io_sq(21_u16, 1_u16)).ok?)
  _ = ctrl.pop_cqe!(0_u16)
  assert(ctrl.submit_cmd!(0_u16, nvme.NvmeSqe.delete_io_cq(22_u16, 1_u16)).ok?)
  match ctrl.pop_cqe!(0_u16)
    when Some(cqe) then assert(cqe.success?)
    when None then assert(false)
  end
  test.eq!(ctrl.active_sq_count, 1_u32)
  test.eq!(ctrl.active_cq_count, 1_u32)

  # Shutdown & disable
  ctrl.mmio_write32(nvme.NVME_REG_CC, 0x0000_4000_u32)
  assert(!ctrl.ready?)
  puts("  [ok] nvme (BAR0 MMIO, Admin/IO queues, phase wrap, IDENTIFY, READ/WRITE/FLUSH/DSM, RO/OOB)")
end

# ============================================================================
# 3. virtio_storage.dm
# ============================================================================

def test_virtio_storage!
  # Verified kernels
  f_avail = vs.packed_make_avail_flags(0_u16, true)
  assert(vs.packed_desc_is_avail?(f_avail, true))
  assert(!vs.packed_desc_is_used?(f_avail, true))
  f_used = vs.packed_make_used_flags(0_u16, true)
  assert(vs.packed_desc_is_used?(f_used, true))
  test.eq!(vs.packed_advance_index(3_u32, 2_u32, 4_u32), 1_u32)
  assert(vs.packed_should_flip_wrap?(3_u32, 1_u32, 4_u32))
  test.eq!(vs.mq_select_queue(5_u32, 4_u32), 1_u32)
  test.eq!(vs.dax_align_up_page(5000_u64), 8192_u64)

  # PackedVirtqueue + VirtioBlkMqDispatcher
  mut mq = match vs.VirtioBlkMqDispatcher.create(4_u32, 8_u32)
    when Ok(d) then d
    when Err(_)
      assert(false)
      return
  end
  mut backend = uring.MemBlockBackend.create(4096_u64, false)
  mut wdata = Array[UInt8].new
  wdata.push!(0xCA_u8)
  wdata.push!(0xFE_u8)
  wdata.push!(0xBA_u8)
  wdata.push!(0xBE_u8)
  assert(mq.dispatch_write!(1_u32, 100_u16, 512_u64, wdata).ok?)
  assert(mq.dispatch_read!(1_u32, 101_u16, 512_u64, 4_u32).ok?)
  done = mq.process_all!(mut backend)
  test.eq!(done, 2_u32)
  test.eq!(mq.total_completed, 2_u64)
  test.eq!(backend.byte_at(512_u64), 0xCA_u8)
  test.eq!(backend.byte_at(515_u64), 0xBE_u8)

  # VirtioFsDevice + DaxWindowAllocator (map, unmap, coalesce, reuse, exhaustion)
  mut vfs = match vs.VirtioFsDevice.create("shared-root", 4_u32, 0x1_0000_0000_u64, 16384_u64, "/tmp/virtiofs.sock")
    when Ok(f) then f
    when Err(_)
      assert(false)
      return
  end
  test.eq!(vfs.total_queues, 5_u32)
  cfg_bytes = vfs.config.encode
  test.eq!(cfg_bytes.size, 40_u64)
  test.eq!(get_le32(cfg_bytes, 36_u64), 4_u32)
  assert(vfs.bind_vhost_user!.ok?)
  assert(vfs.dispatch_queue!(0_u32).ok?)
  assert(vfs.dispatch_queue!(2_u32).ok?)
  assert(vfs.dispatch_queue!(5_u32).err?)
  test.eq!(vfs.hiprio_requests, 1_u64)
  test.eq!(vfs.fuse_requests, 1_u64)

  m1 = match vfs.dax.map_region!(10_u64, 4096_u64)
    when Ok(m) then m
    when Err(_) then assert(false); return
  end
  m2 = match vfs.dax.map_region!(11_u64, 4096_u64)
    when Ok(m) then m
    when Err(_) then assert(false); return
  end
  m3 = match vfs.dax.map_region!(12_u64, 8192_u64)
    when Ok(m) then m
    when Err(_) then assert(false); return
  end
  # Window is now full (16 KiB)
  assert(vfs.dax.map_region!(13_u64, 4096_u64).err?)
  # Unmap m1 and m2 -> coalesced free range of 8192 bytes; re-allocate 8192 bytes!
  assert(vfs.dax.unmap_by_gpa!(m1.gpa))
  assert(vfs.dax.unmap_by_gpa!(m2.gpa))
  assert(vfs.dax.map_region!(14_u64, 8192_u64).ok?)
  assert(vfs.dax.unmap_by_gpa!(m3.gpa))
  test.eq!(vfs.dax.active_count, 1_u64)

  # VirtioScsiController: attach, INQUIRY, READ_CAPACITY_10/16, WRITE10/READ10, UNMAP,
  # live_resize_lun! Unit Attention, TokenBucketQos throttling, detach
  qos = vs.TokenBucketQos.create(2_u64, 2_u64, 0_u64, 0_u64, 1_000_000_000_u64)
  lun0 = vs.ScsiLun.create(0_u8, 0_u16, 16_u64, 512_u64, false, qos)
  mut scsi = vs.VirtioScsiController.create(2_u32)
  assert(scsi.attach_lun!(take lun0).ok?)
  test.eq!(scsi.online_lun_count, 1_u64)

  # INQUIRY
  mut cdb_inq = Array[UInt8].new
  cdb_inq.resize!(6_u64)
  cdb_inq[0] = vs.SCSI_OP_INQUIRY
  put_be16!(mut cdb_inq, 3_u64, 36_u16)
  r_inq = scsi.execute_cdb!(0_u8, 0_u16, cdb_inq, Array[UInt8].new, 1_000_000_000_u64)
  test.eq!(r_inq.status, vs.SCSI_STATUS_GOOD)
  test.eq!(r_inq.data_in.size, 36_u64)
  test.eq!(r_inq.data_in[8], 72_u8) # 'H' from HYPERION

  # WRITE_10 + READ_10 (consumes 2 burst IOPS tokens)
  mut cdb_w10 = Array[UInt8].new
  cdb_w10.resize!(10_u64)
  cdb_w10[0] = vs.SCSI_OP_WRITE_10
  put_be32!(mut cdb_w10, 2_u64, 3_u32)
  put_be16!(mut cdb_w10, 7_u64, 1_u16)
  mut sec = Array[UInt8].new
  sec.resize!(512_u64)
  sec[0] = 0x55_u8
  sec[511] = 0xAA_u8
  rw = scsi.execute_cdb!(0_u8, 0_u16, cdb_w10, sec, 1_000_000_000_u64)
  test.eq!(rw.status, vs.SCSI_STATUS_GOOD)

  mut cdb_r10 = Array[UInt8].new
  cdb_r10.resize!(10_u64)
  cdb_r10[0] = vs.SCSI_OP_READ_10
  put_be32!(mut cdb_r10, 2_u64, 3_u32)
  put_be16!(mut cdb_r10, 7_u64, 1_u16)
  rr = scsi.execute_cdb!(0_u8, 0_u16, cdb_r10, Array[UInt8].new, 1_000_000_000_u64)
  test.eq!(rr.status, vs.SCSI_STATUS_GOOD)
  test.eq!(rr.data_in[0], 0x55_u8)
  test.eq!(rr.data_in[511], 0xAA_u8)

  # 3rd I/O at same timestamp must be throttled (BUSY), then succeeds after 1s refill!
  rr_busy = scsi.execute_cdb!(0_u8, 0_u16, cdb_r10, Array[UInt8].new, 1_000_000_000_u64)
  test.eq!(rr_busy.status, vs.SCSI_STATUS_BUSY)
  rr_ok = scsi.execute_cdb!(0_u8, 0_u16, cdb_r10, Array[UInt8].new, 2_000_000_000_u64)
  test.eq!(rr_ok.status, vs.SCSI_STATUS_GOOD)

  # Live resize -> arms Unit Attention (INQUIRY bypasses UA, TEST_UNIT_READY consumes UA)
  assert(scsi.live_resize_lun!(0_u8, 0_u16, 32_u64).ok?)
  r_inq2 = scsi.execute_cdb!(0_u8, 0_u16, cdb_inq, Array[UInt8].new, 2_000_000_000_u64)
  test.eq!(r_inq2.status, vs.SCSI_STATUS_GOOD)
  mut cdb_tur = Array[UInt8].new
  cdb_tur.push!(vs.SCSI_OP_TEST_UNIT_READY)
  r_ua = scsi.execute_cdb!(0_u8, 0_u16, cdb_tur, Array[UInt8].new, 2_000_000_000_u64)
  test.eq!(r_ua.status, vs.SCSI_STATUS_CHECK_CONDITION)
  test.eq!(r_ua.sense_key, vs.SCSI_SENSE_UNIT_ATTENTION)
  test.eq!(r_ua.asc, vs.SCSI_ASC_CAPACITY_DATA_CHANGED)
  r_tur = scsi.execute_cdb!(0_u8, 0_u16, cdb_tur, Array[UInt8].new, 2_000_000_000_u64)
  test.eq!(r_tur.status, vs.SCSI_STATUS_GOOD)

  # READ_CAPACITY_16 reflects resized 32 blocks (last_lba = 31)
  mut cdb_rc16 = Array[UInt8].new
  cdb_rc16.resize!(16_u64)
  cdb_rc16[0] = vs.SCSI_OP_SERVICE_ACTION_IN_16
  cdb_rc16[1] = vs.SCSI_SAI_READ_CAPACITY_16
  put_be32!(mut cdb_rc16, 10_u64, 32_u32)
  r_rc16 = scsi.execute_cdb!(0_u8, 0_u16, cdb_rc16, Array[UInt8].new, 2_000_000_000_u64)
  test.eq!(r_rc16.status, vs.SCSI_STATUS_GOOD)
  test.eq!(get_be32(r_rc16.data_in, 4_u64), 31_u32)

  # UNMAP LBA 3 (1 block)
  mut cdb_unmap = Array[UInt8].new
  cdb_unmap.resize!(10_u64)
  cdb_unmap[0] = vs.SCSI_OP_UNMAP
  put_be16!(mut cdb_unmap, 7_u64, 24_u16)
  mut unmap_param = Array[UInt8].new
  unmap_param.resize!(24_u64)
  put_be16!(mut unmap_param, 2_u64, 16_u16)
  put_be64!(mut unmap_param, 8_u64, 3_u64)
  put_be32!(mut unmap_param, 16_u64, 1_u32)
  r_unmap = scsi.execute_cdb!(0_u8, 0_u16, cdb_unmap, unmap_param, 3_000_000_000_u64)
  test.eq!(r_unmap.status, vs.SCSI_STATUS_GOOD)
  rr_z = scsi.execute_cdb!(0_u8, 0_u16, cdb_r10, Array[UInt8].new, 3_000_000_000_u64)
  test.eq!(rr_z.data_in[0], 0_u8)

  assert(scsi.detach_lun!(0_u8, 0_u16).ok?)
  test.eq!(scsi.online_lun_count, 0_u64)

  # DirtyBitmap (CBT) + coalescing + rotate + persistent roundtrip
  mut bm = match vs.DirtyBitmap.create("cbt-main", 1_048_576_u64, 65536_u64)
    when Ok(b) then b
    when Err(_) then assert(false); return
  end
  bm.mark_dirty!(0_u64, 100_u64)
  bm.mark_dirty!(65536_u64, 100_u64)
  bm.mark_dirty!(262_144_u64, 100_u64)
  test.eq!(bm.dirty_block_count, 3_u64)
  assert(bm.is_dirty?(0_u64))
  assert(!bm.is_dirty?(131_072_u64))
  exts = bm.export_extents
  test.eq!(exts.size, 2_u64)
  test.eq!(exts[0].offset_bytes, 0_u64)
  test.eq!(exts[0].length_bytes, 131_072_u64)
  test.eq!(exts[1].offset_bytes, 262_144_u64)
  test.eq!(exts[1].length_bytes, 65536_u64)

  raw_cbt = bm.encode_persistent
  dec_bm = match vs.DirtyBitmap.decode_persistent("cbt-reloaded", raw_cbt)
    when Ok(b) then b
    when Err(_) then assert(false); return
  end
  test.eq!(dec_bm.dirty_block_count, 3_u64)
  frozen = bm.rotate!("snap-1")
  test.eq!(frozen.dirty_block_count, 3_u64)
  test.eq!(bm.dirty_block_count, 0_u64)
  test.eq!(bm.generation, 2_u64)
  assert(bm.merge_from!(frozen).ok?)
  test.eq!(bm.dirty_block_count, 3_u64)
  puts("  [ok] virtio_storage (PackedVQ, BlkMQ, VirtioFS+DAX, VirtioSCSI+QoS+UA+UNMAP, CBT)")
end

# ============================================================================
# 4. io_uring.dm
# ============================================================================

def test_io_uring!
  test.eq!(uring.uring_ring_mask(64_u32), 63_u32)
  test.eq!(uring.uring_ring_slot(67_u32, 64_u32), 3_u32)
  test.eq!(uring.uring_ring_pending(10_u32, 15_u32, 64_u32), 5_u32)
  test.eq!(uring.uring_ring_free_slots(10_u32, 15_u32, 64_u32), 59_u32)
  test.eq!(uring.uring_sqe_byte_offset(0x1000_u64, 2_u64), 0x1080_u64)
  test.eq!(uring.uring_cqe_byte_offset(0x2000_u64, 3_u64), 0x2030_u64)
  assert(uring.uring_power_of_two?(16_u32))
  assert(!uring.uring_power_of_two?(12_u32))

  # SQ/CQ ring full & overflow
  assert(uring.IoUringSq.create(3_u32).err?)
  mut sq = match uring.IoUringSq.create(2_u32)
    when Ok(r) then r
    when Err(_) then assert(false); return
  end
  assert(sq.push_sqe!(uring.IoUringSqe.nop(1_u64)).ok?)
  assert(sq.push_sqe!(uring.IoUringSqe.nop(2_u64)).ok?)
  assert(sq.full?)
  assert(sq.push_sqe!(uring.IoUringSqe.nop(3_u64)).err?)

  mut cq = match uring.IoUringCq.create(2_u32)
    when Ok(r) then r
    when Err(_) then assert(false); return
  end
  assert(cq.push_cqe!(uring.IoUringCqe.ok(1_u64, 0_i32)))
  assert(cq.push_cqe!(uring.IoUringCqe.ok(2_u64, 0_i32)))
  assert(!cq.push_cqe!(uring.IoUringCqe.ok(3_u64, 0_i32)))
  test.eq!(cq.overflow_count, 1_u64)

  # Engine: WRITE + FSYNC (DRAIN) + READ + FALLOCATE + LINK failure cancellation
  mut eng = match uring.IoUringEngine.create(16_u32)
    when Ok(e) then e
    when Err(_) then assert(false); return
  end
  mut mem_blk = uring.MemBlockBackend.create(4096_u64, false)
  mut payload = Array[UInt8].new
  payload.push!(0x11_u8)
  payload.push!(0x22_u8)
  payload.push!(0x33_u8)
  payload.push!(0x44_u8)
  assert(eng.submit_write!(0_i32, 128_u64, payload, 1_u64).ok?)
  assert(eng.submit_fsync!(0_i32, 2_u64, true, uring.IOSQE_IO_DRAIN).ok?)
  assert(eng.submit_read!(0_i32, 128_u64, 4_u32, 3_u64).ok?)
  assert(eng.submit_fallocate!(0_i32, 0_u32, 128_u64, 4_u64, 4_u64).ok?)
  # Linked chain: OOB read (fails EINVAL) linked to NOP -> NOP must be ECANCELED
  assert(eng.submit_read!(0_i32, 8192_u64, 4_u32, 5_u64, uring.IOSQE_IO_LINK).ok?)
  assert(eng.submit_nop!(6_u64).ok?)

  n_done = uring.submit_and_process_backend!(mut eng, mut mem_blk)
  test.eq!(n_done, 6_u32)
  test.eq!(eng.stats.drain_barriers, 1_u64)
  test.eq!(eng.stats.fsync_total, 1_u64)
  test.eq!(eng.stats.linked_cancelled, 1_u64)
  test.eq!(mem_blk.flush_count, 1_u64)
  test.eq!(mem_blk.discard_count, 1_u64)
  test.eq!(mem_blk.byte_at(128_u64), 0_u8) # discarded after read

  cqes = eng.reap_batch!(10_u32)
  test.eq!(cqes.size, 6_u64)
  test.eq!(cqes[0].res, 4_i32)
  test.eq!(cqes[1].res, 0_i32)
  test.eq!(cqes[2].res, 4_i32)
  test.eq!(cqes[3].res, 0_i32)
  test.eq!(cqes[4].res, uring.IORING_ERR_EINVAL)
  test.eq!(cqes[5].res, uring.IORING_ERR_ECANCELED)

  match eng.take_read_result!(3_u64)
    when Some(rb)
      test.eq!(rb[0], 0x11_u8)
      test.eq!(rb[3], 0x44_u8)
    when None then assert(false)
  end

  # Live Linux kernel io_uring roundtrip (NOP + WRITE + FSYNC + READ)
  match uring.LiveIoUring.setup(8_u32)
    when Ok(live_ring)
      mut live = live_ring
      tmp_path = "/tmp/hyperion_storage_test_uring.bin"
      fd = uring.live_open_rw_create(tmp_path)
      assert(fd >= 0_i32)
      mut w = Array[UInt8].new
      w.push!(0x48_u8)
      w.push!(0x59_u8)
      w.push!(0x50_u8)
      w.push!(0x31_u8)
      assert(live.submit_nop!(77_u64).ok?)
      assert(live.submit_write_buf!(fd, 0_u64, w, 78_u64).ok?)
      assert(live.enter_and_wait!(2_u32, 2_u32).ok?)
      _ = live.reap_cqe!
      _ = live.reap_cqe!
      mut r = Array[UInt8].new
      r.resize!(4_u64)
      assert(live.submit_read_buf!(fd, 0_u64, mut r, 79_u64).ok?)
      assert(live.enter_and_wait!(1_u32, 1_u32).ok?)
      match live.reap_cqe!
        when Some(cqe)
          test.eq!(cqe.user_data, 79_u64)
          test.eq!(cqe.res, 4_i32)
        when None then assert(false)
      end
      test.eq!(r[0], 0x48_u8)
      test.eq!(r[3], 0x31_u8)
      uring.live_close_fd(fd)
      uring.live_unlink_file(tmp_path)
      live.close!
    when Err(_) then nil
  end
  puts("  [ok] io_uring (verified ring math, Sq/Cq, Engine LINK/DRAIN/generic backend, LiveIoUring)")
end

# ============================================================================
# 5. hdi.dm (comprehensive beyond audit)
# ============================================================================

def test_hdi_comprehensive!
  # Verified kernels
  test.eq!(hdi.hdi_granularity_shift(4096_u64), 12_u64)
  test.eq!(hdi.hdi_granularity_shift(65536_u64), 16_u64)
  test.eq!(hdi.hdi_superblock_slot_offset(0_u64), 0_u64)
  test.eq!(hdi.hdi_superblock_slot_offset(1_u64), 4096_u64)
  test.eq!(hdi.hdi_select_active_slot(true, 5_u64, true, 7_u64), 2_u64)
  test.eq!(hdi.hdi_select_active_slot(true, 9_u64, false, 99_u64), 1_u64)
  test.eq!(hdi.hdi_select_active_slot(false, 0_u64, false, 0_u64), 0_u64)
  assert(hdi.hdi_io_in_bounds?(0_u64, 4096_u64, 8192_u64))
  assert(!hdi.hdi_io_in_bounds?(4096_u64, 8192_u64, 8192_u64))
  test.eq!(hdi.hdi_align_up_4k(1_u64), 4096_u64)
  assert(hdi.hdi_sector_size_valid?(512_u64))
  assert(hdi.hdi_sector_size_valid?(4096_u64))
  assert(!hdi.hdi_sector_size_valid?(1024_u64))
  assert(hdi.hdi_tier_valid?(1_u64))
  assert(hdi.hdi_tier_valid?(2_u64))
  assert(hdi.hdi_tier_valid?(3_u64))
  assert(!hdi.hdi_tier_valid?(4_u64))
  assert(hdi.hdi_dio_aligned?(4096_u64, 4096_u64, 4096_u64))

  # SIMD zero buffer detection
  mut zbuf = Array[UInt8].new
  zbuf.resize!(4096_u64)
  assert(hdi.buffer_all_zero_simd?(zbuf.as_ptr, 4096_u64))
  zbuf[2047] = 1_u8
  assert(!hdi.buffer_all_zero_simd?(zbuf.as_ptr, 4096_u64))

  # Full HdiImage lifecycle
  meta_path = "/tmp/hyperion_storage_test_hdi.hdi"
  data_path = hdi.data_path_for(meta_path)
  _ = fs.remove_file(meta_path)
  _ = fs.remove_file(data_path)

  mut img = match hdi.HdiImage.create(meta_path, 524_288_u64, "", 4096_u32, 65536_u32)
    when Ok(i) then i
    when Err(e)
      eputs("HdiImage.create failed: #{e}")
      assert(false)
      return
  end
  assert(img.open?)
  assert(hdi.HdiImage.is_hdi_file?(meta_path))
  test.eq!(img.virtual_size, 524_288_u64)
  assert(hdi.hdi_tier_valid?(img.tier_mode.to_u64))

  # Write non-zero block + zero block -> verify CBT & compact_zero_blocks!
  mut blk = Array[UInt8].new
  blk.resize!(4096_u64)
  blk[0] = 0x77_u8
  blk[4095] = 0x88_u8
  assert(img.pwrite_from_ptr!(0_u64, blk.as_ptr, 4096_u64))
  assert(img.flush!)
  assert(img.cbt_dirty_block_count >= 1_u64)
  dirty_exts = img.export_cbt_dirty_extents
  assert(dirty_exts.size >= 1_u64)

  mut rd = Array[UInt8].new
  rd.resize!(4096_u64)
  assert(img.pread_into_ptr!(0_u64, rd.as_mut_ptr, 4096_u64))
  test.eq!(rd[0], 0x77_u8)
  test.eq!(rd[4095], 0x88_u8)

  mut rd2 = Array[UInt8].new
  rd2.resize!(4096_u64)
  assert(img.pread_dontcache_into_ptr!(0_u64, rd2.as_mut_ptr, 4096_u64))
  test.eq!(rd2[0], 0x77_u8)

  assert(img.clear_cbt!)
  test.eq!(img.cbt_dirty_block_count, 0_u64)
  _ = img.compact_zero_blocks!
  _ = img.scan_data_extents
  info = img.info_json
  assert(info.contains?("virtual_size"))
  img.close!

  rep = hdi.HdiImage.check_file(meta_path)
  assert(rep.ok)
  test.eq!(rep.logical_size, 524_288_u64)

  _ = fs.remove_file(meta_path)
  _ = fs.remove_file(data_path)
  puts("  [ok] hdi (verified kernels, SIMD zero detect, full lifecycle I/O/CBT/compact/check/info_json)")
end

# ============================================================================
# 6. boot.dm
# ============================================================================

def test_boot!
  # Verified kernels
  test.eq!(boot.bzimage_setup_bytes(0_u64), 2560_u64) # 0 -> 4 + 1 = 5 sectors
  test.eq!(boot.bzimage_setup_bytes(8_u64), 4608_u64)
  test.eq!(boot.e820_entry_offset(0_u64), 720_u64)
  test.eq!(boot.e820_entry_offset(10_u64), 920_u64)
  test.eq!(boot.linux_entry64_rip(0x0100_0000_u64), 0x0100_0200_u64)
  test.eq!(boot.uefi_vars_base(3_670_016_u64, 524_288_u64), 0xFFC0_0000_u64)
  match boot.compute_initrd_gpa(0x1000_0000_u64, 0x7FFF_FFFF_u64, 0x0200_0000_u64, 0x0010_0000_u64)
    when Some(gpa)
      test.eq!(gpa, 0x0FF0_0000_u64)
      test.eq!(gpa % 4096_u64, 0_u64)
    when None then assert(false)
  end
  # Initrd too large returns None
  assert(boot.compute_initrd_gpa(0x0100_0000_u64, 0x0100_0000_u64, 0x00F0_0000_u64, 0x0020_0000_u64).none?)

  # Synthetic bzImage parsing (valid + invalid cases)
  mut bz = Array[UInt8].new
  bz.resize!(4096_u64)
  bz[boot.BP_OFF_SETUP_HDR] = 2_u8 # (2+1)*512 = 1536 bytes setup
  put_le16!(mut bz, boot.BP_OFF_BOOT_FLAG, boot.BZIMAGE_BOOT_FLAG)
  put_le32!(mut bz, boot.BP_OFF_HDR_MAGIC, boot.BZIMAGE_HDR_MAGIC)
  put_le16!(mut bz, boot.BP_OFF_VERSION, 0x020F_u16)
  put_le32!(mut bz, boot.BP_OFF_KERNEL_ALIGNMENT, 0x200000_u32)
  bz[boot.BP_OFF_RELOCATABLE] = 1_u8
  put_le32!(mut bz, boot.BP_OFF_INITRD_ADDR_MAX, 0x7FFF_FFFF_u32)
  put_le64!(mut bz, boot.BP_OFF_PREF_ADDRESS, 0x1000000_u64)
  put_le32!(mut bz, boot.BP_OFF_INIT_SIZE, 0x1000000_u32)

  match boot.parse_bzimage_header(bz)
    when Ok(info)
      test.eq!(info.setup_sects, 2_u8)
      test.eq!(info.setup_bytes, 1536_u64)
      test.eq!(info.payload_size, 4096_u64 - 1536_u64)
      test.eq!(info.protocol_version, 0x020F_u16)
      assert(info.relocatable)
    when Err(e)
      eputs("parse_bzimage_header failed: #{e}")
      assert(false)
  end
  # Bad magic rejected
  bz[boot.BP_OFF_HDR_MAGIC] = 0_u8
  assert(boot.parse_bzimage_header(bz).err?)

  # E820 maps & fw_cfg population & install_platform_tables!
  e820 = boot.build_e820_map(512_u64 * 1024_u64 * 1024_u64, 1024_u64 * 1024_u64 * 1024_u64, true)
  test.eq!(e820.size, 6_u64)
  ovmf_e820 = boot.build_ovmf_e820_map(512_u64 * 1024_u64 * 1024_u64, 1024_u64 * 1024_u64 * 1024_u64)
  test.eq!(ovmf_e820.size, 2_u64)
  enc_e820 = boot.encode_e820_fw_cfg(ovmf_e820)
  test.eq!(enc_e820.size, 40_u64)

  acpi_cfg = acpi.AcpiConfig.standard(2_u32, true)
  acpi_tbl = acpi.AcpiTables.generate(acpi_cfg)
  smbios_cfg = acpi.SmbiosConfig.standard("00000000-0000-4000-8000-000000000001", "HyperionTest", 2_u32, 64_u64)
  smbios_tbl = acpi.SmbiosTables.generate(smbios_cfg)

  mut gm = match memory.GuestMemory.allocate_ram(16_u64 * 1024_u64 * 1024_u64)
    when Ok(m) then m
    when Err(e)
      eputs("GuestMemory failed: #{e}")
      assert(false)
      return
  end
  assert(boot.install_platform_tables!(mut gm, acpi_tbl, smbios_tbl).ok?)
  mut fw = firmware.FwCfg.create
  boot.populate_fw_cfg!(mut fw, 64_u64 * 1024_u64 * 1024_u64, 0_u64, acpi_cfg, smbios_tbl, 4096_u64, "/pci@i0cf8/scsi@3")
  _ = boot.find_ovmf_paths
  _ = boot.find_ovmf_secboot_paths
  puts("  [ok] boot (verified layout kernels, bzImage parser, E820/OVMF, install_platform_tables!, populate_fw_cfg!)")
end

def main
  puts("=== Hyperion Storage & Boot Test Suite ===")
  test_disk_formats!
  test_nvme!
  test_virtio_storage!
  test_io_uring!
  test_hdi_comprehensive!
  test_boot!
  puts("OK all 6 storage & boot test groups passed")
end
