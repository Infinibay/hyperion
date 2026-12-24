# Hyperion — Stage 2 TRAP-04 Disk Formats (VMDK, VHDX, VDI) RSpec BDD Suite
#
# Run with: `dm test hyperion/spec/disk_formats_spec.dm`

module HyperionDiskFormatsSpec

import std.test
import src.disk_formats as df

# ============================================================================
# Helpers, RSpec Factory & Mock Trait Double
# ============================================================================

struct DiskConvertJob
  job_id: Int64
  source_name: String
  target: df.ConversionTarget
  allow_backing: Bool
end

#[cfg(test)]
factory DiskConvertJob do
  sequence(:job_id) { |n| n }
  source_name   "ubuntu-24.04.vmdk"
  target        df.ConversionTarget::Qcow2
  allow_backing false

  trait :to_raw do
    target df.ConversionTarget::Raw
  end

  trait :with_backing do
    allow_backing true
  end
end

trait ConversionSink
  def write_header!(magic_be: UInt32, virtual_bytes: UInt64) -> Bool
end

def emit_plan_to_sink[S: ConversionSink](plan: df.ConversionPlan, sink: S) -> Bool
  magic = if plan.qcow2_header.size >= 4_u64
    (plan.qcow2_header[0].to_u32 << 24_u32) |
    (plan.qcow2_header[1].to_u32 << 16_u32) |
    (plan.qcow2_header[2].to_u32 << 8_u32) |
    plan.qcow2_header[3].to_u32
  else
    0_u32
  end
  sink.write_header!(magic, plan.virtual_bytes)
end

def make_valid_vmdk_header(cap_sectors: UInt64, grain_sectors: UInt64) -> Array[UInt8]
  hdr = df.VmdkSparseHeader.new(
    magic: df.VMDK_MAGIC,
    version: 1_u32,
    flags: 3_u32,
    capacity_sectors: cap_sectors,
    grain_size_sectors: grain_sectors,
    descriptor_offset: 1_u64,
    descriptor_size: 20_u64,
    num_gtes_per_gt: 512_u32,
    rgd_offset: 21_u64,
    gd_offset: 25_u64,
    overhead_sectors: 128_u64,
    unclean_shutdown: false,
    compress_algorithm: 0_u16
  )
  out = hdr.encode
  out
end

def make_meta_sig -> Array[UInt8]
  b = Array[UInt8].new
  b.push!(0x6D_u8) # 'm'
  b.push!(0x65_u8) # 'e'
  b.push!(0x74_u8) # 't'
  b.push!(0x61_u8) # 'a'
  b.push!(0x64_u8) # 'd'
  b.push!(0x61_u8) # 'a'
  b.push!(0x74_u8) # 't'
  b.push!(0x61_u8) # 'a'
  b
end

def make_vhdx_regions(extra_required: Bool = false) -> Array[df.VhdxRegionEntry]
  rs = Array[df.VhdxRegionEntry].new
  rs.push!(df.VhdxRegionEntry.new(tag: df.VHDX_REGION_BAT_TAG, file_offset: 3_145_728_u64, length: 1_048_576_u32, required: true))
  rs.push!(df.VhdxRegionEntry.new(tag: df.VHDX_REGION_METADATA_TAG, file_offset: 2_097_152_u64, length: 1_048_576_u32, required: true))
  if extra_required
    rs.push!(df.VhdxRegionEntry.new(tag: 99_u32, file_offset: 4_194_304_u64, length: 65536_u32, required: true))
  end
  rs
end

def make_valid_vdi_header(disk_bytes: UInt64, blocks: UInt32) -> Array[UInt8]
  hdr = df.VdiHeader.new(
    signature: df.VDI_SIGNATURE,
    version: df.VDI_VERSION_1_1,
    header_size: 400_u32,
    image_type: df.VDI_TYPE_DYNAMIC,
    offset_blocks: 4096_u32,
    offset_data: 8192_u32,
    sector_size: 512_u32,
    disk_size: disk_bytes,
    block_size: 1_048_576_u32,
    blocks_in_hdd: blocks,
    blocks_allocated: 1_u32
  )
  out = hdr.encode
  out
end

# ============================================================================
# VMDK Specs
# ============================================================================

#[cfg(test)]
describe "TRAP-04: VMDK Sparse Extent Parser & L1/L2 Translator" do
  it "parses KDMV header and translates mapped vs sparse-zero LBAs via L1/L2 tables" do
    hdr_bytes = df.VmdkSparseHeader.new(
      magic: df.VMDK_MAGIC,
      version: 1_u32,
      flags: 3_u32,
      capacity_sectors: 16384_u64,
      grain_size_sectors: 128_u64,
      descriptor_offset: 1_u64,
      descriptor_size: 20_u64,
      num_gtes_per_gt: 512_u32,
      rgd_offset: 21_u64,
      gd_offset: 25_u64,
      overhead_sectors: 128_u64,
      unclean_shutdown: false,
      compress_algorithm: 0_u16
    ).encode
    gd = Array[UInt32].new
    gd.push!(25_u32)
    gt0 = Array[UInt32].new
    gt0.push!(256_u32) # grain 0 -> host sector 256
    gt0.push!(0_u32)   # grain 1 -> unallocated (sparse zero)
    gts = Array[Array[UInt32]].new
    gts.push!(gt0)

    img = df.VmdkImage.open(hdr_bytes, gd, gts, Array[String].new, Array[String].new).unwrap
    expect(img.virtual_size).to_eq(16384_u64 * 512_u64)

    # LBA 5 is inside grain 0 -> host sector 256 + 5 = 261 -> byte 261 * 512
    match img.translate_lba(5_u64).unwrap
      when df.BlockMapping::Mapped(off) then expect(off).to_eq(261_u64 * 512_u64)
      when df.BlockMapping::ZeroUnallocated then expect(0_u64).to_eq(1_u64)
    end

    # LBA 130 is inside grain 1 (unallocated) -> ZeroUnallocated
    match img.translate_lba(130_u64).unwrap
      when df.BlockMapping::ZeroUnallocated then expect(true).to_eq(true)
      when df.BlockMapping::Mapped(_) then expect(true).to_eq(false)
    end

    # Out-of-bounds LBA fails closed
    expect(img.translate_lba(16384_u64).err?).to_eq(true)
  end

  it "enforces explicit backing-file allowlist and rejects traversal or invalid magic" do
    hdr_bytes = df.VmdkSparseHeader.new(
      magic: df.VMDK_MAGIC,
      version: 1_u32,
      flags: 3_u32,
      capacity_sectors: 16384_u64,
      grain_size_sectors: 128_u64,
      descriptor_offset: 1_u64,
      descriptor_size: 20_u64,
      num_gtes_per_gt: 512_u32,
      rgd_offset: 21_u64,
      gd_offset: 25_u64,
      overhead_sectors: 128_u64,
      unclean_shutdown: false,
      compress_algorithm: 0_u16
    ).encode
    desc = Array[String].new
    desc.push!("parentFileNameHint=\"base-os.vmdk\"".to_string)

    # Empty allowlist rejects backing file
    r1 = df.VmdkImage.open(hdr_bytes, Array[UInt32].new, Array[Array[UInt32]].new, desc, Array[String].new)
    expect(r1.err?).to_eq(true)

    # Path traversal rejected even if listed
    evil_desc = Array[String].new
    evil_desc.push!("parentFileNameHint=\"../etc/passwd\"".to_string)
    evil_allow = Array[String].new
    evil_allow.push!("../etc/passwd".to_string)
    r2 = df.VmdkImage.open(hdr_bytes, Array[UInt32].new, Array[Array[UInt32]].new, evil_desc, evil_allow)
    expect(r2.err?).to_eq(true)

    # Explicit allowlist permits clean relative parent
    allow = Array[String].new
    allow.push!("base-os.vmdk".to_string)
    img = df.VmdkImage.open(hdr_bytes, Array[UInt32].new, Array[Array[UInt32]].new, desc, allow).unwrap
    expect(img.backing_file).to_eq(Some("base-os.vmdk".to_string))

    # Corrupt magic fails closed
    mut bad_hdr = make_valid_vmdk_header(16384_u64, 128_u64)
    bad_hdr[0] = 0x00_u8
    expect(df.VmdkSparseHeader.parse(bad_hdr).err?).to_eq(true)
  end
end

# ============================================================================
# VHDX Specs
# ============================================================================

#[cfg(test)]
describe "TRAP-04: VHDX Parser, Region/Metadata Validation & BAT Translator" do
  it "parses vhdxfile, validates regions/metadata, and translates BAT payload blocks" do
    fh = df.VhdxImage.encode_file_header
    rh = df.VhdxImage.encode_region_table_header(2_u32)
    rs = make_vhdx_regions(false)
    ms = make_meta_sig

    meta = df.VhdxMetadata.new(
      block_size: 2_097_152_u64, # 2 MiB
      virtual_disk_size: 8_388_608_u64, # 8 MiB
      logical_sector_size: 512_u32,
      physical_sector_size: 4096_u32,
      leave_blocks_allocated: false,
      has_parent: false,
      parent_path: None
    )
    bat = Array[UInt64].new
    # Block 0: FULLY_PRESENT (6) at FileOffsetMB = 4 (4 MiB)
    bat.push!((4_u64 << 20_u64) | df.VHDX_BAT_FULLY_PRESENT)
    # Block 1: NOT_PRESENT (0)
    bat.push!(df.VHDX_BAT_NOT_PRESENT)

    img = df.VhdxImage.open(fh, rh, rs, ms, meta, bat, Array[String].new).unwrap

    match img.translate_offset(4096_u64).unwrap
      when df.BlockMapping::Mapped(off) then expect(off).to_eq(4_u64 * 1_048_576_u64 + 4096_u64)
      when df.BlockMapping::ZeroUnallocated then expect(0_u64).to_eq(1_u64)
    end

    match img.translate_offset(2_097_152_u64 + 512_u64).unwrap
      when df.BlockMapping::ZeroUnallocated then expect(true).to_eq(true)
      when df.BlockMapping::Mapped(_) then expect(true).to_eq(false)
    end

    expect(img.translate_offset(8_388_608_u64).err?).to_eq(true)
  end

  it "fails closed on unknown required regions and unallowlisted differencing parents" do
    fh = df.VhdxImage.encode_file_header
    rh3 = df.VhdxImage.encode_region_table_header(3_u32)
    rs_bad = make_vhdx_regions(true)
    ms = make_meta_sig
    meta = df.VhdxMetadata.new(
      block_size: 1_048_576_u64,
      virtual_disk_size: 4_194_304_u64,
      logical_sector_size: 512_u32,
      physical_sector_size: 512_u32,
      leave_blocks_allocated: false,
      has_parent: false,
      parent_path: None
    )
    expect(df.VhdxImage.open(fh, rh3, rs_bad, ms, meta, Array[UInt64].new, Array[String].new).err?).to_eq(true)

    # Differencing disk with unallowlisted parent rejected
    rh2 = df.VhdxImage.encode_region_table_header(2_u32)
    rs_ok = make_vhdx_regions(false)
    diff_meta = df.VhdxMetadata.new(
      block_size: 1_048_576_u64,
      virtual_disk_size: 4_194_304_u64,
      logical_sector_size: 512_u32,
      physical_sector_size: 512_u32,
      leave_blocks_allocated: false,
      has_parent: true,
      parent_path: Some("win11-base.vhdx".to_string)
    )
    expect(df.VhdxImage.open(fh, rh2, rs_ok, ms, diff_meta, Array[UInt64].new, Array[String].new).err?).to_eq(true)

    allow = Array[String].new
    allow.push!("win11-base.vhdx".to_string)
    expect(df.VhdxImage.open(fh, rh2, rs_ok, ms, diff_meta, Array[UInt64].new, allow).ok?).to_eq(true)
  end
end

# ============================================================================
# VDI Specs
# ============================================================================

#[cfg(test)]
describe "TRAP-04: VDI Parser & Block Map Translator" do
  it "parses VirtualBox 0xBEDA107F header and translates mapped, free, and zero blocks" do
    hdr_bytes = make_valid_vdi_header(4_194_304_u64, 4_u32)
    bmap = Array[UInt32].new
    bmap.push!(0_u32)              # block 0 -> allocated at data slot 0
    bmap.push!(df.VDI_BLOCK_FREE)  # block 1 -> free (unallocated)
    bmap.push!(df.VDI_BLOCK_ZERO)  # block 2 -> zero
    bmap.push!(99_u32)             # block 3 -> corrupt OOB entry

    img = df.VdiImage.open(hdr_bytes, bmap).unwrap

    match img.translate_offset(1024_u64).unwrap
      when df.BlockMapping::Mapped(off) then expect(off).to_eq(8192_u64 + 1024_u64)
      when df.BlockMapping::ZeroUnallocated then expect(0_u64).to_eq(1_u64)
    end

    match img.translate_offset(1_048_576_u64).unwrap
      when df.BlockMapping::ZeroUnallocated then expect(true).to_eq(true)
      when df.BlockMapping::Mapped(_) then expect(true).to_eq(false)
    end

    match img.translate_offset(2_097_152_u64).unwrap
      when df.BlockMapping::ZeroUnallocated then expect(true).to_eq(true)
      when df.BlockMapping::Mapped(_) then expect(true).to_eq(false)
    end

    # Corrupt block map entry (>= blocks_in_hdd) fails closed
    expect(img.translate_offset(3_145_728_u64).err?).to_eq(true)
  end
end

# ============================================================================
# Unified ForeignDiskImage (No-Auto-Probe) & RAW/QCOW2 Conversion Specs
# ============================================================================

#[cfg(test)]
describe "TRAP-04: Unified ForeignDiskImage & RAW/QCOW2 Conversion" do
  it "forbids unsafe auto-probing by rejecting explicit format mismatches" do
    vmdk_hdr = make_valid_vmdk_header(16384_u64, 128_u64)
    vdi_hdr = make_valid_vdi_header(4_194_304_u64, 4_u32)
    vhdx_hdr = df.VhdxImage.encode_file_header

    expect(df.verify_explicit_format(df.DiskFormat::Vmdk, vmdk_hdr).ok?).to_eq(true)
    expect(df.verify_explicit_format(df.DiskFormat::Vhdx, vmdk_hdr).err?).to_eq(true)
    expect(df.verify_explicit_format(df.DiskFormat::Vdi, vhdx_hdr).err?).to_eq(true)
    expect(df.verify_explicit_format(df.DiskFormat::Vmdk, vdi_hdr).err?).to_eq(true)
  end

  it "plans RAW and QCOW2 v3 conversions and emits valid QFI header to sink" do
    Factory.reset_sequences!
    job = Factory.build(DiskConvertJob)
    expect(job.job_id).to_eq(1)

    vdi_hdr = make_valid_vdi_header(4_194_304_u64, 4_u32)
    bmap = Array[UInt32].new
    bmap.push!(0_u32)
    bmap.push!(df.VDI_BLOCK_FREE)
    bmap.push!(df.VDI_BLOCK_FREE)
    bmap.push!(df.VDI_BLOCK_FREE)
    vdi = df.VdiImage.open(vdi_hdr, bmap).unwrap

    # Format mismatch on unified open fails closed
    expect(df.ForeignDiskImage.from_vdi(df.DiskFormat::Vmdk, vdi_hdr, df.VdiImage.open(vdi_hdr, bmap).unwrap).err?).to_eq(true)

    unified = df.ForeignDiskImage.from_vdi(df.DiskFormat::Vdi, vdi_hdr, take vdi).unwrap
    expect(unified.virtual_bytes).to_eq(4_194_304_u64)
    expect(unified.total_sectors).to_eq(8192_u64)
    expect(unified.translate_lba(8192_u64, 1_u64).err?).to_eq(true)

    q_plan = unified.plan_conversion(job.target).unwrap
    expect(q_plan.qcow2_clusters).to_eq(64_u64)
    expect(q_plan.qcow2_header.size).to_eq(104_u64)

    sink = mock(ConversionSink) do |m|
      m.expect(:write_header!).with(df.QCOW2_MAGIC_BE, 4_194_304_u64).once.and_return(true)
    end
    expect(emit_plan_to_sink(q_plan, sink)).to_eq(true)

    raw_job = DiskConvertJob.factory(:to_raw)
    r_plan = unified.plan_conversion(raw_job.target).unwrap
    expect(r_plan.qcow2_header.size).to_eq(0_u64)
  end
end
