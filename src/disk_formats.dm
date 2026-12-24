# Hyperion — Stage 2 TRAP-04: Popular Additional Disk Formats (VMDK, VHDX, VDI)
#
# Strict, fail-closed parsers, extent/block translators, and RAW/QCOW2 conversion
# helpers for the three most popular foreign virtual disk formats:
#   - VMDK (VMware Sparse Extent `KDMV`, L1/L2 Grain Directory/Table, descriptor allowlist)
#   - VHDX (Microsoft Hyper-V v2 `vhdxfile`, Region/Metadata tables, BAT translation)
#   - VDI  (VirtualBox `0xBEDA107F`, Block Allocation Map translation, fixed/dynamic)
#
# Security policy:
#   - NO unsafe format auto-probing: callers MUST specify an explicit `DiskFormat`.
#   - Any mismatch between requested format and on-disk magic fails closed.
#   - Backing/parent file references require an explicit allowlist and pass traversal checks.
#   - All LBA/offset/index/BAT/cluster bounds are formally verified (`dm verify`).

module HyperionDiskFormats

# ============================================================================
# Format Magic & Specification Constants
# ============================================================================

pub const FMT_ID_VMDK: UInt32 = 1_u32
pub const FMT_ID_VHDX: UInt32 = 2_u32
pub const FMT_ID_VDI: UInt32  = 3_u32

# VMDK Sparse Extent Header (`KDMV` = 0x564D444B LE)
pub const VMDK_MAGIC: UInt32              = 0x564D444B_u32
pub const VMDK_SECTOR_SIZE: UInt64        = 512_u64
pub const VMDK_MIN_GRAIN_SECTORS: UInt64  = 8_u64
pub const VMDK_MAX_GRAIN_SECTORS: UInt64  = 65536_u64
pub const VMDK_DEFAULT_GTES_PER_GT: UInt32 = 512_u32

# VHDX (`vhdxfile` LE = 0x656C696678646876, `regi` = 0x69676572, `metadata` = 0x617461646174656D)
pub const VHDX_FILE_SIG: UInt64           = 0x656C696678646876_u64
pub const VHDX_REGION_SIG: UInt32         = 0x69676572_u32
pub const VHDX_METADATA_SIG: UInt64       = 0x617461646174656D_u64
pub const VHDX_MAX_REGION_ENTRIES: UInt32 = 2047_u32
pub const VHDX_MIN_BLOCK_SIZE: UInt64     = 1_048_576_u64       # 1 MiB
pub const VHDX_MAX_BLOCK_SIZE: UInt64     = 268_435_456_u64     # 256 MiB

pub const VHDX_BAT_NOT_PRESENT: UInt64       = 0_u64
pub const VHDX_BAT_UNDEFINED: UInt64         = 1_u64
pub const VHDX_BAT_ZERO: UInt64              = 2_u64
pub const VHDX_BAT_UNMAPPED: UInt64          = 3_u64
pub const VHDX_BAT_FULLY_PRESENT: UInt64     = 6_u64
pub const VHDX_BAT_PARTIALLY_PRESENT: UInt64 = 7_u64

# VHDX Region GUID Tag IDs (compact canonical tags for region table entries)
pub const VHDX_REGION_BAT_TAG: UInt32      = 1_u32
pub const VHDX_REGION_METADATA_TAG: UInt32 = 2_u32

# VDI (Oracle VM VirtualBox Disk Image)
pub const VDI_SIGNATURE: UInt32           = 0xBEDA107F_u32
pub const VDI_VERSION_1_1: UInt32         = 0x00010001_u32
pub const VDI_TYPE_DYNAMIC: UInt32        = 1_u32
pub const VDI_TYPE_FIXED: UInt32          = 2_u32
pub const VDI_BLOCK_FREE: UInt32          = 0xFFFFFFFF_u32
pub const VDI_BLOCK_ZERO: UInt32          = 0xFFFFFFFE_u32
pub const VDI_MIN_BLOCK_SIZE: UInt64      = 65536_u64
pub const VDI_MAX_BLOCK_SIZE: UInt64      = 67_108_864_u64

# QCOW2 v3 Conversion Target Constants
pub const QCOW2_MAGIC_BE: UInt32          = 0x514649FB_u32
pub const QCOW2_VERSION_3: UInt32         = 3_u32
pub const QCOW2_DEFAULT_CLUSTER: UInt64   = 65536_u64

# ============================================================================
# Formally Verified Geometry, Translation & Fail-Closed Kernels (`dm verify`)
# ============================================================================

pub verified total def disk_explicit_format_allowed?(requested_fmt: UInt32, detected_magic_fmt: UInt32) -> res: Bool
  ensures res == (requested_fmt >= 1_u32 && requested_fmt <= 3_u32 && requested_fmt == detected_magic_fmt)

  requested_fmt >= 1_u32 && requested_fmt <= 3_u32 && requested_fmt == detected_magic_fmt
end

pub verified total def disk_lba_range_valid?(lba: UInt64, sector_count: UInt64, total_sectors: UInt64) -> res: Bool
  ensures res == (sector_count > 0_u64 && lba <= total_sectors && sector_count <= total_sectors - lba)

  sector_count > 0_u64 && lba <= total_sectors && sector_count <= total_sectors - lba
end

pub verified total def disk_sector_to_byte(lba: UInt64, sector_size: UInt64) -> res: UInt64
  requires sector_size == 512_u64 || sector_size == 4096_u64
  requires lba <= 0x0000_000F_FFFF_FFFF_u64
  ensures  res == lba * sector_size

  lba * sector_size
end

pub verified total def vmdk_grain_index(lba: UInt64, grain_sectors: UInt64) -> res: UInt64
  requires grain_sectors >= 8_u64 && grain_sectors <= 65536_u64
  ensures  res == lba / grain_sectors

  lba / grain_sectors
end

pub verified total def vmdk_grain_offset(lba: UInt64, grain_sectors: UInt64) -> res: UInt64
  requires grain_sectors >= 8_u64 && grain_sectors <= 65536_u64
  ensures  res < grain_sectors && res == lba % grain_sectors

  lba % grain_sectors
end

pub verified total def vmdk_l1_index(grain_idx: UInt64, num_gtes_per_gt: UInt64) -> res: UInt64
  requires num_gtes_per_gt >= 1_u64 && num_gtes_per_gt <= 4096_u64
  ensures  res == grain_idx / num_gtes_per_gt

  grain_idx / num_gtes_per_gt
end

pub verified total def vmdk_l2_index(grain_idx: UInt64, num_gtes_per_gt: UInt64) -> res: UInt64
  requires num_gtes_per_gt >= 1_u64 && num_gtes_per_gt <= 4096_u64
  ensures  res < num_gtes_per_gt && res == grain_idx % num_gtes_per_gt

  grain_idx % num_gtes_per_gt
end

pub verified total def vhdx_block_index(guest_offset: UInt64, block_size: UInt64) -> res: UInt64
  requires block_size >= 1_048_576_u64 && block_size <= 268_435_456_u64
  ensures  res == guest_offset / block_size

  guest_offset / block_size
end

pub verified total def vhdx_block_offset(guest_offset: UInt64, block_size: UInt64) -> res: UInt64
  requires block_size >= 1_048_576_u64 && block_size <= 268_435_456_u64
  ensures  res < block_size && res == guest_offset % block_size

  guest_offset % block_size
end

pub verified total def vhdx_bat_entry_state(entry: UInt64) -> res: UInt64
  ensures res < 8_u64 && res == (entry & 7_u64)

  entry & 7_u64
end

pub verified total def vhdx_bat_entry_file_offset_mb(entry: UInt64) -> res: UInt64
  ensures res == (entry >> 20_u64)

  entry >> 20_u64
end

pub verified total def vhdx_region_count_valid?(count: UInt32) -> res: Bool
  ensures res == (count >= 2_u32 && count <= 2047_u32)

  count >= 2_u32 && count <= 2047_u32
end

pub verified total def vdi_block_index(guest_offset: UInt64, block_size: UInt64) -> res: UInt64
  requires block_size >= 65536_u64 && block_size <= 67_108_864_u64
  ensures  res == guest_offset / block_size

  guest_offset / block_size
end

pub verified total def vdi_block_offset(guest_offset: UInt64, block_size: UInt64) -> res: UInt64
  requires block_size >= 65536_u64 && block_size <= 67_108_864_u64
  ensures  res < block_size && res == guest_offset % block_size

  guest_offset % block_size
end

pub verified total def vdi_block_allocated?(map_entry: UInt32, blocks_in_hdd: UInt32) -> res: Bool
  ensures res == (map_entry != 0xFFFFFFFF_u32 && map_entry != 0xFFFFFFFE_u32 && map_entry < blocks_in_hdd)

  map_entry != 0xFFFFFFFF_u32 && map_entry != 0xFFFFFFFE_u32 && map_entry < blocks_in_hdd
end

pub verified total def qcow2_cluster_count(virtual_bytes: UInt64) -> res: UInt64
  requires virtual_bytes <= 0x0000_FFFF_FFFF_0000_u64
  ensures  res * 65536_u64 >= virtual_bytes

  (virtual_bytes + 65535_u64) / 65536_u64
end

# ============================================================================
# Byte Packing & Security Helpers
# ============================================================================

def is_pow2?(v: UInt64) -> Bool
  v > 0_u64 && (v & (v - 1_u64)) == 0_u64
end

def read_u16_le(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if off + 2_u64 > buf.size
  buf[off].to_u16 | (buf[off + 1_u64].to_u16 << 8_u16)
end

def read_u32_le(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  buf[off].to_u32 |
    (buf[off + 1_u64].to_u32 << 8_u32) |
    (buf[off + 2_u64].to_u32 << 16_u32) |
    (buf[off + 3_u64].to_u32 << 24_u32)
end

def read_u64_le(buf: Array[UInt8], off: UInt64) -> UInt64
  return 0_u64 if off + 8_u64 > buf.size
  lo = read_u32_le(buf, off).to_u64
  hi = read_u32_le(buf, off + 4_u64).to_u64
  lo | (hi << 32_u64)
end

def write_u16_le!(mut buf: Array[UInt8], off: UInt64, v: UInt16)
  return if off + 2_u64 > buf.size
  buf[off] = (v & 0xFF_u16).to_u8
  buf[off + 1_u64] = ((v >> 8_u16) & 0xFF_u16).to_u8
end

def write_u32_le!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  return if off + 4_u64 > buf.size
  buf[off] = (v & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((v >> 24_u32) & 0xFF_u32).to_u8
end

def write_u64_le!(mut buf: Array[UInt8], off: UInt64, v: UInt64)
  return if off + 8_u64 > buf.size
  write_u32_le!(mut buf, off, (v & 0xFFFFFFFF_u64).to_u32)
  write_u32_le!(mut buf, off + 4_u64, ((v >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
end

def write_u32_be!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  return if off + 4_u64 > buf.size
  buf[off] = ((v >> 24_u32) & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = (v & 0xFF_u32).to_u8
end

def write_u64_be!(mut buf: Array[UInt8], off: UInt64, v: UInt64)
  return if off + 8_u64 > buf.size
  write_u32_be!(mut buf, off, ((v >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
  write_u32_be!(mut buf, off + 4_u64, (v & 0xFFFFFFFF_u64).to_u32)
end

def backing_path_unsafe?(path: StrView) -> Bool
  return true if path.size == 0
  return true if path[0] == 47_u8 # reject absolute paths unless explicitly resolved
  i = 0
  while i < path.size
    return true if path[i] == 0_u8
    if path[i] == 46_u8 && i + 1 < path.size && path[i + 1] == 46_u8
      return true
    end
    i += 1
  end
  false
end

def backing_file_allowlisted?(candidate: StrView, allowlist: Array[String]) -> Bool
  return false if backing_path_unsafe?(candidate)
  i = 0_u64
  while i < allowlist.size
    return true if allowlist[i] == candidate
    i += 1_u64
  end
  false
end

# ============================================================================
# Unified Enums & Block Mapping Types
# ============================================================================

pub enum DiskFormat = Vmdk | Vhdx | Vdi
pub enum ConversionTarget = Raw | Qcow2
pub enum BlockMapping = Mapped(UInt64) | ZeroUnallocated

pub def format_id(fmt: DiskFormat) -> UInt32
  match fmt
    when DiskFormat::Vmdk then FMT_ID_VMDK
    when DiskFormat::Vhdx then FMT_ID_VHDX
    when DiskFormat::Vdi  then FMT_ID_VDI
  end
end

# ============================================================================
# 1. VMDK (VMware Sparse Extent `KDMV` + Descriptor + L1/L2 Grain Translator)
# ============================================================================

pub struct VmdkSparseHeader
  magic: UInt32
  version: UInt32
  flags: UInt32
  capacity_sectors: UInt64
  grain_size_sectors: UInt64
  descriptor_offset: UInt64
  descriptor_size: UInt64
  num_gtes_per_gt: UInt32
  rgd_offset: UInt64
  gd_offset: UInt64
  overhead_sectors: UInt64
  unclean_shutdown: Bool
  compress_algorithm: UInt16
end

impl VmdkSparseHeader
  pub def parse(buf: Array[UInt8]) -> Result[VmdkSparseHeader, String]
    return Err("VMDK header truncated (< 512 bytes)") if buf.size < 512_u64
    magic = read_u32_le(buf, 0_u64)
    return Err("VMDK invalid magic (expected KDMV)") if magic != VMDK_MAGIC

    version = read_u32_le(buf, 4_u64)
    return Err("VMDK unsupported version (must be 1..=3)") if version < 1_u32 || version > 3_u32

    flags = read_u32_le(buf, 8_u64)
    cap_sec = read_u64_le(buf, 12_u64)
    grain_sec = read_u64_le(buf, 20_u64)
    desc_off = read_u64_le(buf, 28_u64)
    desc_sz = read_u64_le(buf, 36_u64)
    gtes = read_u32_le(buf, 44_u64)
    rgd_off = read_u64_le(buf, 48_u64)
    gd_off = read_u64_le(buf, 56_u64)
    overhead = read_u64_le(buf, 64_u64)
    unclean = buf[72] != 0_u8
    comp_alg = read_u16_le(buf, 77_u64)

    return Err("VMDK capacity must be > 0") if cap_sec == 0_u64
    if grain_sec < VMDK_MIN_GRAIN_SECTORS || grain_sec > VMDK_MAX_GRAIN_SECTORS || !is_pow2?(grain_sec)
      return Err("VMDK grain_size must be power-of-2 in 8..=65536 sectors")
    end
    if gtes < 1_u32 || gtes > 4096_u32
      return Err("VMDK numGTEsPerGT out of safe bounds (1..=4096)")
    end
    return Err("VMDK unsupported compression algorithm") if comp_alg > 1_u16

    Ok(VmdkSparseHeader.new(
      magic: magic,
      version: version,
      flags: flags,
      capacity_sectors: cap_sec,
      grain_size_sectors: grain_sec,
      descriptor_offset: desc_off,
      descriptor_size: desc_sz,
      num_gtes_per_gt: gtes,
      rgd_offset: rgd_off,
      gd_offset: gd_off,
      overhead_sectors: overhead,
      unclean_shutdown: unclean,
      compress_algorithm: comp_alg
    ))
  end

  pub def encode -> Array[UInt8]
    buf = Array[UInt8].new
    buf.resize!(512_u64)
    write_u32_le!(mut buf, 0_u64, @magic)
    write_u32_le!(mut buf, 4_u64, @version)
    write_u32_le!(mut buf, 8_u64, @flags)
    write_u64_le!(mut buf, 12_u64, @capacity_sectors)
    write_u64_le!(mut buf, 20_u64, @grain_size_sectors)
    write_u64_le!(mut buf, 28_u64, @descriptor_offset)
    write_u64_le!(mut buf, 36_u64, @descriptor_size)
    write_u32_le!(mut buf, 44_u64, @num_gtes_per_gt)
    write_u64_le!(mut buf, 48_u64, @rgd_offset)
    write_u64_le!(mut buf, 56_u64, @gd_offset)
    write_u64_le!(mut buf, 64_u64, @overhead_sectors)
    buf[72] = if @unclean_shutdown then 1_u8 else 0_u8 end
    buf[73] = 0x0A_u8 # '\n'
    buf[74] = 0x20_u8 # ' '
    buf[75] = 0x0D_u8 # '\r'
    buf[76] = 0x0A_u8 # '\n'
    write_u16_le!(mut buf, 77_u64, @compress_algorithm)
    buf
  end
end

pub struct VmdkImage
  header: VmdkSparseHeader
  grain_directory: Array[UInt32]
  grain_tables: Array[Array[UInt32]]
  backing_file: Option[String]
end

def extract_quoted_value(line: StrView, key: StrView) -> Option[String]
  return None if line.size <= key.size + 2
  # Check prefix match
  i = 0
  while i < key.size
    return None if line[i] != key[i]
    i += 1
  end
  # Find first '"' and closing '"'
  start = -1
  stop = -1
  j = key.size
  while j < line.size
    if line[j] == 34_u8 # '"'
      if start < 0
        start = j + 1
      else
        stop = j
        break
      end
    end
    j += 1
  end
  return None if start < 0 || stop < start
  mut out = String.new
  k = start
  while k < stop
    out.push_byte!(line[k])
    k += 1
  end
  Some(out)
end

impl VmdkImage
  pub def open(
    header_bytes: Array[UInt8],
    grain_directory: Array[UInt32],
    grain_tables: Array[Array[UInt32]],
    descriptor_lines: Array[String],
    allowed_backing_files: Array[String]
  ) -> Result[VmdkImage, String]
    hdr = try VmdkSparseHeader.parse(header_bytes)
    return Err("VMDK grain_tables count mismatch with grain_directory") if grain_tables.size != grain_directory.size

    # Parse descriptor for optional parentFileNameHint and enforce explicit backing-file allowlist
    backing: Option[String] = None
    i = 0_u64
    while i < descriptor_lines.size
      match extract_quoted_value(descriptor_lines[i], "parentFileNameHint=")
        when Some(parent)
          return Err("VMDK backing file rejected by explicit allowlist: #{parent}") unless backing_file_allowlisted?(parent, allowed_backing_files)
          backing = Some(parent)
        when None then nil
      end
      i += 1_u64
    end

    Ok(VmdkImage.new(
      header: hdr,
      grain_directory: grain_directory,
      grain_tables: grain_tables,
      backing_file: backing
    ))
  end

  pub def virtual_size -> UInt64
    disk_sector_to_byte(@header.capacity_sectors, VMDK_SECTOR_SIZE)
  end

  pub def translate_lba(lba: UInt64) -> Result[BlockMapping, String]
    return Err("VMDK LBA out of bounds") unless disk_lba_range_valid?(lba, 1_u64, @header.capacity_sectors)
    gidx = vmdk_grain_index(lba, @header.grain_size_sectors)
    goff = vmdk_grain_offset(lba, @header.grain_size_sectors)
    l1 = vmdk_l1_index(gidx, @header.num_gtes_per_gt.to_u64)
    l2 = vmdk_l2_index(gidx, @header.num_gtes_per_gt.to_u64)

    return Ok(BlockMapping::ZeroUnallocated) if l1 >= @grain_directory.size
    return Ok(BlockMapping::ZeroUnallocated) if @grain_directory[l1] == 0_u32
    gt = @grain_tables[l1]
    return Ok(BlockMapping::ZeroUnallocated) if l2 >= gt.size

    grain_sector = gt[l2].to_u64
    return Ok(BlockMapping::ZeroUnallocated) if grain_sector == 0_u64
    host_sector = grain_sector + goff
    Ok(BlockMapping::Mapped(disk_sector_to_byte(host_sector, VMDK_SECTOR_SIZE)))
  end
end

# ============================================================================
# 2. VHDX (Microsoft Hyper-V v2: File Header, Region/Metadata Tables, BAT)
# ============================================================================

pub enum VhdxDiskKind = Fixed | Dynamic | Differencing

pub struct VhdxRegionEntry
  tag: UInt32
  file_offset: UInt64
  length: UInt32
  required: Bool
end

pub struct VhdxMetadata
  block_size: UInt64
  virtual_disk_size: UInt64
  logical_sector_size: UInt32
  physical_sector_size: UInt32
  leave_blocks_allocated: Bool
  has_parent: Bool
  parent_path: Option[String]
end

pub struct VhdxImage
  kind: VhdxDiskKind
  metadata: VhdxMetadata
  bat_entries: Array[UInt64]
  region_count: UInt32
end

impl VhdxImage
  pub def encode_file_header -> Array[UInt8]
    buf = Array[UInt8].new
    buf.resize!(64_u64)
    write_u64_le!(mut buf, 0_u64, VHDX_FILE_SIG)
    buf
  end

  pub def encode_region_table_header(entry_count: UInt32) -> Array[UInt8]
    buf = Array[UInt8].new
    buf.resize!(16_u64)
    write_u32_le!(mut buf, 0_u64, VHDX_REGION_SIG)
    write_u32_le!(mut buf, 4_u64, 0_u32) # checksum placeholder
    write_u32_le!(mut buf, 8_u64, entry_count)
    write_u32_le!(mut buf, 12_u64, 0_u32)
    buf
  end

  pub def open(
    file_hdr: Array[UInt8],
    region_hdr: Array[UInt8],
    regions: Array[VhdxRegionEntry],
    meta_sig_bytes: Array[UInt8],
    metadata: VhdxMetadata,
    bat_entries: Array[UInt64],
    allowed_parents: Array[String]
  ) -> Result[VhdxImage, String]
    return Err("VHDX file header truncated (< 64 bytes)") if file_hdr.size < 64_u64
    return Err("VHDX invalid file signature (expected vhdxfile)") if read_u64_le(file_hdr, 0_u64) != VHDX_FILE_SIG

    return Err("VHDX region table header truncated (< 16 bytes)") if region_hdr.size < 16_u64
    return Err("VHDX invalid region table signature (expected regi)") if read_u32_le(region_hdr, 0_u64) != VHDX_REGION_SIG

    rcnt = read_u32_le(region_hdr, 8_u64)
    return Err("VHDX region entry_count out of bounds (2..=2047)") unless vhdx_region_count_valid?(rcnt)
    return Err("VHDX region array count mismatch") if regions.size != rcnt.to_u64

    # Validate required regions: must include BAT and Metadata; unknown required regions fail closed
    has_bat = false
    has_meta = false
    i = 0_u64
    while i < regions.size
      r = regions[i]
      if r.tag == VHDX_REGION_BAT_TAG
        has_bat = true
      elsif r.tag == VHDX_REGION_METADATA_TAG
        has_meta = true
      elsif r.required
        return Err("VHDX unsupported required region tag #{r.tag}")
      end
      i += 1_u64
    end
    return Err("VHDX missing mandatory BAT or Metadata region") unless has_bat && has_meta

    return Err("VHDX metadata signature truncated") if meta_sig_bytes.size < 8_u64
    return Err("VHDX invalid metadata table signature") if read_u64_le(meta_sig_bytes, 0_u64) != VHDX_METADATA_SIG

    # Validate geometry & sector sizes
    if metadata.block_size < VHDX_MIN_BLOCK_SIZE || metadata.block_size > VHDX_MAX_BLOCK_SIZE || !is_pow2?(metadata.block_size)
      return Err("VHDX block_size must be power-of-2 in 1MiB..=256MiB")
    end
    if metadata.logical_sector_size != 512_u32 && metadata.logical_sector_size != 4096_u32
      return Err("VHDX logical_sector_size must be 512 or 4096")
    end
    return Err("VHDX virtual_disk_size must be > 0 and sector-aligned") if metadata.virtual_disk_size == 0_u64 || (metadata.virtual_disk_size % metadata.logical_sector_size.to_u64) != 0_u64

    # Determine Fixed vs Dynamic vs Differencing and enforce parent allowlist
    kind = if metadata.has_parent
      match metadata.parent_path
        when Some(p)
          return Err("VHDX differencing parent rejected by allowlist: #{p}") unless backing_file_allowlisted?(p, allowed_parents)
        when None
          return Err("VHDX has_parent set without parent_path")
      end
      VhdxDiskKind::Differencing
    elsif metadata.leave_blocks_allocated
      VhdxDiskKind::Fixed
    else
      VhdxDiskKind::Dynamic
    end

    Ok(VhdxImage.new(
      kind: kind,
      metadata: metadata,
      bat_entries: bat_entries,
      region_count: rcnt
    ))
  end

  pub def translate_offset(guest_offset: UInt64) -> Result[BlockMapping, String]
    return Err("VHDX guest_offset out of bounds") if guest_offset >= @metadata.virtual_disk_size
    bidx = vhdx_block_index(guest_offset, @metadata.block_size)
    boff = vhdx_block_offset(guest_offset, @metadata.block_size)

    return Ok(BlockMapping::ZeroUnallocated) if bidx >= @bat_entries.size
    entry = @bat_entries[bidx]
    st = vhdx_bat_entry_state(entry)

    if st == VHDX_BAT_FULLY_PRESENT
      file_mb = vhdx_bat_entry_file_offset_mb(entry)
      Ok(BlockMapping::Mapped(file_mb * 1_048_576_u64 + boff))
    elsif st == VHDX_BAT_NOT_PRESENT || st == VHDX_BAT_ZERO || st == VHDX_BAT_UNMAPPED
      Ok(BlockMapping::ZeroUnallocated)
    else
      Err("VHDX unsupported or partially-present BAT state #{st}")
    end
  end
end

# ============================================================================
# 3. VDI (Oracle VM VirtualBox Disk Image — `0xBEDA107F` + Block Map)
# ============================================================================

pub struct VdiHeader
  signature: UInt32
  version: UInt32
  header_size: UInt32
  image_type: UInt32
  offset_blocks: UInt32
  offset_data: UInt32
  sector_size: UInt32
  disk_size: UInt64
  block_size: UInt32
  blocks_in_hdd: UInt32
  blocks_allocated: UInt32
end

impl VdiHeader
  pub def parse(buf: Array[UInt8]) -> Result[VdiHeader, String]
    return Err("VDI header truncated (< 512 bytes)") if buf.size < 512_u64
    sig = read_u32_le(buf, 0x40_u64)
    return Err("VDI invalid signature (expected 0xBEDA107F)") if sig != VDI_SIGNATURE

    ver = read_u32_le(buf, 0x44_u64)
    return Err("VDI unsupported version (expected 1.1)") if ver != VDI_VERSION_1_1

    hdr_sz = read_u32_le(buf, 0x48_u64)
    img_type = read_u32_le(buf, 0x4C_u64)
    off_blocks = read_u32_le(buf, 0x154_u64)
    off_data = read_u32_le(buf, 0x158_u64)
    sec_sz = read_u32_le(buf, 0x168_u64)
    disk_sz = read_u64_le(buf, 0x170_u64)
    blk_sz = read_u32_le(buf, 0x178_u64)
    blks_hdd = read_u32_le(buf, 0x180_u64)
    blks_alloc = read_u32_le(buf, 0x184_u64)

    return Err("VDI unsupported image_type (must be 1=Dynamic or 2=Fixed)") if img_type != VDI_TYPE_DYNAMIC && img_type != VDI_TYPE_FIXED
    return Err("VDI sector_size must be 512") if sec_sz != 512_u32
    if blk_sz.to_u64 < VDI_MIN_BLOCK_SIZE || blk_sz.to_u64 > VDI_MAX_BLOCK_SIZE || !is_pow2?(blk_sz.to_u64)
      return Err("VDI block_size must be power-of-2 in 64KiB..=64MiB")
    end
    return Err("VDI disk_size must be > 0") if disk_sz == 0_u64
    return Err("VDI blocks_allocated exceeds blocks_in_hdd") if blks_alloc > blks_hdd
    if off_blocks.to_u64 + blks_hdd.to_u64 * 4_u64 > off_data.to_u64
      return Err("VDI block map overlaps data region")
    end

    Ok(VdiHeader.new(
      signature: sig,
      version: ver,
      header_size: hdr_sz,
      image_type: img_type,
      offset_blocks: off_blocks,
      offset_data: off_data,
      sector_size: sec_sz,
      disk_size: disk_sz,
      block_size: blk_sz,
      blocks_in_hdd: blks_hdd,
      blocks_allocated: blks_alloc
    ))
  end

  pub def encode -> Array[UInt8]
    buf = Array[UInt8].new
    buf.resize!(512_u64)
    banner = "<<< Oracle VM VirtualBox Disk Image >>>\n"
    i = 0
    while i < banner.size
      buf[i.to_u64] = banner[i]
      i += 1
    end
    write_u32_le!(mut buf, 0x40_u64, @signature)
    write_u32_le!(mut buf, 0x44_u64, @version)
    write_u32_le!(mut buf, 0x48_u64, @header_size)
    write_u32_le!(mut buf, 0x4C_u64, @image_type)
    write_u32_le!(mut buf, 0x154_u64, @offset_blocks)
    write_u32_le!(mut buf, 0x158_u64, @offset_data)
    write_u32_le!(mut buf, 0x168_u64, @sector_size)
    write_u64_le!(mut buf, 0x170_u64, @disk_size)
    write_u32_le!(mut buf, 0x178_u64, @block_size)
    write_u32_le!(mut buf, 0x180_u64, @blocks_in_hdd)
    write_u32_le!(mut buf, 0x184_u64, @blocks_allocated)
    buf
  end
end

pub struct VdiImage
  header: VdiHeader
  block_map: Array[UInt32]
end

impl VdiImage
  pub def open(header_bytes: Array[UInt8], block_map: Array[UInt32]) -> Result[VdiImage, String]
    hdr = try VdiHeader.parse(header_bytes)
    return Err("VDI block_map length mismatch with blocks_in_hdd") if block_map.size != hdr.blocks_in_hdd.to_u64
    Ok(VdiImage.new(header: hdr, block_map: block_map))
  end

  pub def translate_offset(guest_offset: UInt64) -> Result[BlockMapping, String]
    return Err("VDI guest_offset out of bounds") if guest_offset >= @header.disk_size
    bidx = vdi_block_index(guest_offset, @header.block_size.to_u64)
    boff = vdi_block_offset(guest_offset, @header.block_size.to_u64)
    return Err("VDI block index out of map bounds") if bidx >= @block_map.size

    entry = @block_map[bidx]
    if vdi_block_allocated?(entry, @header.blocks_in_hdd)
      host_off = @header.offset_data.to_u64 + entry.to_u64 * @header.block_size.to_u64 + boff
      Ok(BlockMapping::Mapped(host_off))
    elsif entry == VDI_BLOCK_FREE || entry == VDI_BLOCK_ZERO
      Ok(BlockMapping::ZeroUnallocated)
    else
      Err("VDI corrupt block_map entry #{entry} >= blocks_in_hdd")
    end
  end
end

# ============================================================================
# 4. Unified `ForeignDiskImage` Abstraction (Strict No-Auto-Probe) & Conversion
# ============================================================================

pub enum ForeignDiskBackend =
  Vmdk(VmdkImage) |
  Vhdx(VhdxImage) |
  Vdi(VdiImage)

pub struct ForeignDiskImage
  format: DiskFormat
  virtual_bytes: UInt64
  sector_size: UInt64
  total_sectors: UInt64
  backend: ForeignDiskBackend
end

pub struct ConversionPlan
  source_format: DiskFormat
  target: ConversionTarget
  virtual_bytes: UInt64
  total_sectors: UInt64
  qcow2_clusters: UInt64
  qcow2_header: Array[UInt8]
end

pub def detect_magic_format(buf: Array[UInt8]) -> UInt32
  if buf.size >= 4_u64 && read_u32_le(buf, 0_u64) == VMDK_MAGIC
    return FMT_ID_VMDK
  end
  if buf.size >= 8_u64 && read_u64_le(buf, 0_u64) == VHDX_FILE_SIG
    return FMT_ID_VHDX
  end
  if buf.size >= 0x44_u64 && read_u32_le(buf, 0x40_u64) == VDI_SIGNATURE
    return FMT_ID_VDI
  end
  0_u32
end

# Strict fail-closed format gate: caller MUST explicitly specify expected format; no auto-probing.
pub def verify_explicit_format(requested: DiskFormat, header_bytes: Array[UInt8]) -> Result[Unit, String]
  req_id = format_id(requested)
  det_id = detect_magic_format(header_bytes)
  return Err("Explicit disk format mismatch (auto-probing forbidden): requested=#{req_id}, magic=#{det_id}") unless disk_explicit_format_allowed?(req_id, det_id)
  Ok(Unit)
end

pub def build_qcow2_v3_header(virtual_bytes: UInt64) -> Array[UInt8]
  hdr = Array[UInt8].new
  hdr.resize!(104_u64)
  write_u32_be!(mut hdr, 0_u64, QCOW2_MAGIC_BE)
  write_u32_be!(mut hdr, 4_u64, QCOW2_VERSION_3)
  write_u32_be!(mut hdr, 20_u64, 16_u32) # cluster_bits = 16 (64 KiB)
  write_u64_be!(mut hdr, 24_u64, virtual_bytes)
  write_u32_be!(mut hdr, 96_u64, 4_u32)  # refcount_order = 4 (16-bit)
  write_u32_be!(mut hdr, 100_u64, 104_u32) # header_length = 104
  hdr
end

impl ForeignDiskImage
  pub def from_vmdk(requested: DiskFormat, header_bytes: Array[UInt8], img: VmdkImage) -> Result[ForeignDiskImage, String]
    _ = try verify_explicit_format(requested, header_bytes)
    vbytes = img.virtual_size
    tsec = img.header.capacity_sectors
    Ok(ForeignDiskImage.new(
      format: DiskFormat::Vmdk,
      virtual_bytes: vbytes,
      sector_size: VMDK_SECTOR_SIZE,
      total_sectors: tsec,
      backend: ForeignDiskBackend::Vmdk(take img)
    ))
  end

  pub def from_vhdx(requested: DiskFormat, file_hdr: Array[UInt8], img: VhdxImage) -> Result[ForeignDiskImage, String]
    _ = try verify_explicit_format(requested, file_hdr)
    vbytes = img.metadata.virtual_disk_size
    sec = img.metadata.logical_sector_size.to_u64
    tsec = vbytes / sec
    Ok(ForeignDiskImage.new(
      format: DiskFormat::Vhdx,
      virtual_bytes: vbytes,
      sector_size: sec,
      total_sectors: tsec,
      backend: ForeignDiskBackend::Vhdx(take img)
    ))
  end

  pub def from_vdi(requested: DiskFormat, header_bytes: Array[UInt8], img: VdiImage) -> Result[ForeignDiskImage, String]
    _ = try verify_explicit_format(requested, header_bytes)
    vbytes = img.header.disk_size
    sec = img.header.sector_size.to_u64
    tsec = vbytes / sec
    Ok(ForeignDiskImage.new(
      format: DiskFormat::Vdi,
      virtual_bytes: vbytes,
      sector_size: sec,
      total_sectors: tsec,
      backend: ForeignDiskBackend::Vdi(take img)
    ))
  end

  pub def translate_lba(lba: UInt64, sector_count: UInt64 = 1_u64) -> Result[BlockMapping, String]
    return Err("ForeignDiskImage LBA range out of bounds") unless disk_lba_range_valid?(lba, sector_count, @total_sectors)
    guest_off = disk_sector_to_byte(lba, @sector_size)
    match @backend
      when ForeignDiskBackend::Vmdk(v) then v.translate_lba(lba)
      when ForeignDiskBackend::Vhdx(x) then x.translate_offset(guest_off)
      when ForeignDiskBackend::Vdi(d)  then d.translate_offset(guest_off)
    end
  end

  pub def plan_conversion(target: ConversionTarget) -> Result[ConversionPlan, String]
    return Err("virtual_bytes exceeds safe QCOW2 cluster limit") if @virtual_bytes > 0x0000_FFFF_FFFF_0000_u64
    clusters = qcow2_cluster_count(@virtual_bytes)
    qhdr = match target
      when ConversionTarget::Qcow2 then build_qcow2_v3_header(@virtual_bytes)
      when ConversionTarget::Raw   then Array[UInt8].new
    end
    Ok(ConversionPlan.new(
      source_format: @format,
      target: target,
      virtual_bytes: @virtual_bytes,
      total_sectors: @total_sectors,
      qcow2_clusters: clusters,
      qcow2_header: qhdr
    ))
  end
end
