# Hyperion — Pure-Demantoid ISO-9660 / Rock Ridge Filesystem Reader
#
# 100% pure Demantoid. ZERO C files, ZERO QEMU compatibility.
# Parses ECMA-119 (ISO-9660) Primary Volume Descriptor (sector 16, "CD001"),
# directory records, Rock Ridge (RRIP/SUSP "NM" & "CE") long filenames,
# `;1` version suffixes, and streams files directly from an ISO image fd into
# host buffers or Hyperion `GuestMemory` (e.g. Ubuntu `/casper/vmlinuz` & `/casper/initrd`).

module HyperionIso9660

import kvm_abi
import memory

# ============================================================================
# ISO-9660 / ECMA-119 & Rock Ridge Constants
# ============================================================================

pub const ISO_SECTOR_SIZE: UInt64 = 2048_u64
pub const ISO_PVD_SECTOR: UInt64 = 16_u64
pub const ISO_VD_TYPE_PRIMARY: UInt8 = 1_u8
pub const ISO_VD_TYPE_SUPPLEMENTARY: UInt8 = 2_u8
pub const ISO_VD_TYPE_TERMINATOR: UInt8 = 255_u8
pub const ISO_DIR_FLAG_DIRECTORY: UInt8 = 0x02_u8
pub const ISO_DIR_FLAG_MULTI_EXTENT: UInt8 = 0x80_u8
pub const ISO_MIN_DIR_RECORD_LEN: UInt64 = 34_u64
pub const ISO_MAX_VD_SCAN: UInt64 = 64_u64
pub const ISO_MAX_DIR_BYTES: UInt64 = 33_554_432_u64 # 32 MiB directory ceiling

# ============================================================================
# Formally Verified ISO-9660 Offset & Directory Bounds Kernels (`dm verify`)
# ============================================================================

pub verified total def iso_sector_size_valid?(sector_size: UInt64) -> res: Bool
  ensures res == (sector_size == 2048 || sector_size == 4096 || sector_size == 512 || sector_size == 1024)

  sector_size == 2048 || sector_size == 4096 || sector_size == 512 || sector_size == 1024
end

pub verified total def iso_lba_to_offset(lba: UInt64, sector_size: UInt64) -> res: UInt64
  requires sector_size == 2048 || sector_size == 4096 || sector_size == 512 || sector_size == 1024
  requires lba <= 0x0000_FFFF_FFFF_u64
  ensures  res == lba * sector_size
  ensures  (res % 512) == 0
  ensures  (sector_size == 2048 ==> (res % 2048) == 0)
  ensures  (sector_size == 4096 ==> (res % 4096) == 0)

  if sector_size == 2048
    lba * 2048
  elsif sector_size == 4096
    lba * 4096
  elsif sector_size == 1024
    lba * 1024
  else
    lba * 512
  end
end

pub verified total def iso_extent_in_image?(
  lba: UInt64,
  data_len: UInt64,
  sector_size: UInt64,
  image_size: UInt64
) -> res: Bool
  requires sector_size == 2048 || sector_size == 4096 || sector_size == 512 || sector_size == 1024
  requires lba <= 0x0000_FFFF_FFFF_u64
  ensures  res == (iso_lba_to_offset(lba, sector_size) <= image_size && data_len <= image_size - iso_lba_to_offset(lba, sector_size))

  off = iso_lba_to_offset(lba, sector_size)
  off <= image_size && data_len <= image_size - off
end

pub verified total def iso_dir_record_in_bounds?(pos: UInt64, rec_len: UInt64, dir_len: UInt64) -> res: Bool
  ensures res == (rec_len >= 34 && pos <= dir_len && rec_len <= dir_len - pos)

  rec_len >= 34 && pos <= dir_len && rec_len <= dir_len - pos
end

pub verified total def iso_name_in_record?(rec_len: UInt64, name_len: UInt64) -> res: Bool
  requires rec_len <= 255 && name_len <= 255
  ensures  res == (rec_len >= 34 && 33 + name_len <= rec_len)

  rec_len >= 34 && 33 + name_len <= rec_len
end

# ECMA-119 section 9.1.12: padding field (1 byte) is present iff name_len is even,
# so System Use Area (SUSP / Rock Ridge) always starts on an even offset >= 34.
pub verified total def iso_susp_offset(name_len: UInt64) -> res: UInt64
  requires name_len <= 255
  ensures  res >= 34 && res <= 289
  ensures  (res % 2) == 0
  ensures  res >= 33 + name_len
  ensures  res <= 34 + name_len

  pad = if (name_len % 2) == 0 then 1_u64 else 0_u64 end
  33 + name_len + pad
end

pub verified total def iso_susp_entry_in_bounds?(susp_pos: UInt64, entry_len: UInt64, rec_end: UInt64) -> res: Bool
  ensures res == (entry_len >= 4 && susp_pos <= rec_end && entry_len <= rec_end - susp_pos)

  entry_len >= 4 && susp_pos <= rec_end && entry_len <= rec_end - susp_pos
end

# When a directory record starts with length == 0, ECMA-119 pads to the next
# logical sector boundary. Always makes strictly positive progress.
pub verified total def iso_next_sector_boundary(pos: UInt64, sector_size: UInt64) -> res: UInt64
  requires sector_size == 2048 || sector_size == 4096 || sector_size == 512 || sector_size == 1024
  requires pos <= 0x0000_FFFF_FFFF_u64
  ensures  res > pos
  ensures  res <= pos + sector_size
  ensures  (res % 512) == 0
  ensures  (sector_size == 2048 ==> (res % 2048) == 0)
  ensures  (sector_size == 4096 ==> (res % 4096) == 0)

  if sector_size == 2048
    ((pos / 2048) + 1) * 2048
  elsif sector_size == 4096
    ((pos / 4096) + 1) * 4096
  elsif sector_size == 1024
    ((pos / 1024) + 1) * 1024
  else
    ((pos / 512) + 1) * 512
  end
end

# ============================================================================
# Data Types
# ============================================================================

pub struct IsoDirEntry
  name: String
  iso_name: String
  extent_lba: UInt64
  size_bytes: UInt64
  is_dir: Bool
  flags: UInt8
end

pub struct IsoBootFiles
  kernel: IsoDirEntry
  initrd: IsoDirEntry
  kernel_path: String
  initrd_path: String
end

pub struct Iso9660Image
  fd: Int32
  path: String
  image_size: UInt64
  sector_size: UInt64
  volume_blocks: UInt64
  volume_id: String
  root_lba: UInt64
  root_size: UInt64
end

impl Drop for Iso9660Image
  def drop!
    close!
  end
end

# ============================================================================
# Internal Little-Endian & ASCII String Helpers
# ============================================================================

def iso_read_le16(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if off + 2_u64 > buf.size
  buf[off].to_u16 | (buf[off + 1_u64].to_u16 << 8_u16)
end

def iso_read_le32(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  b0 = buf[off].to_u32
  b1 = buf[off + 1_u64].to_u32
  b2 = buf[off + 2_u64].to_u32
  b3 = buf[off + 3_u64].to_u32
  b0 | (b1 << 8_u32) | (b2 << 16_u32) | (b3 << 24_u32)
end

def ascii_lower_byte(b: UInt8) -> UInt8
  if b >= 65_u8 && b <= 90_u8
    b + 32_u8
  else
    b
  end
end

def ascii_eq_ignore_case?(a: StrView, b: StrView) -> Bool
  ab = a.as_bytes
  bb = b.as_bytes
  return false if ab.size != bb.size
  i = 0_u64
  while i < ab.size
    return false if ascii_lower_byte(ab[i]) != ascii_lower_byte(bb[i])
    i += 1_u64
  end
  true
end

def slice_to_string(buf: Array[UInt8], start: UInt64, len: UInt64) -> String
  return "".to_string if len == 0_u64 || start >= buf.size
  avail = buf.size - start
  n = if len < avail then len else avail end
  mut sb = String.with_capacity(n)
  i = 0_u64
  while i < n
    sb.push_byte!(buf[start + i])
    i += 1_u64
  end
  sb
end

def trim_right_spaces(buf: Array[UInt8], start: UInt64, len: UInt64) -> String
  return "".to_string if len == 0_u64 || start >= buf.size
  avail = buf.size - start
  end_len = if len < avail then len else avail end
  while end_len > 0_u64
    ch = buf[start + end_len - 1_u64]
    break unless ch == 32_u8 || ch == 0_u8
    end_len -= 1_u64
  end
  slice_to_string(buf, start, end_len)
end

# Normalize raw ECMA-119 identifier: strip `;1` version suffix and trailing `.`
pub def normalize_iso_name(raw: StrView) -> String
  b = raw.as_bytes
  return "".to_string if b.size == 0_u64
  # Special ISO-9660 directory identifiers: 0x00 -> ".", 0x01 -> ".."
  if b.size == 1_u64 && b[0] == 0_u8
    return ".".to_string
  end
  if b.size == 1_u64 && b[0] == 1_u8
    return "..".to_string
  end

  # Truncate at ';' version separator
  limit = b.size
  i = 0_u64
  while i < b.size
    if b[i] == 59_u8 # ';'
      limit = i
      break
    end
    i += 1_u64
  end

  # Strip trailing '.' if ISO-9660 appended an empty extension dot (e.g. "VMLINUZ.;1")
  if limit > 0_u64 && b[limit - 1_u64] == 46_u8 # '.'
    limit -= 1_u64
  end

  mut sb = String.with_capacity(limit)
  j = 0_u64
  while j < limit
    sb.push_byte!(b[j])
    j += 1_u64
  end
  sb
end

def split_iso_path(path: StrView) -> Array[String]
  out = Array[String].new
  b = path.as_bytes
  i = 0_u64
  while i < b.size
    while i < b.size && b[i] == 47_u8 # '/'
      i += 1_u64
    end
    break if i >= b.size
    mut sb = String.new
    while i < b.size && b[i] != 47_u8
      sb.push_byte!(b[i])
      i += 1_u64
    end
    seg = sb
    if seg != "." && !seg.empty?
      out.push!(take seg)
    end
  end
  out
end

def check_cd001_magic?(sector: Array[UInt8]) -> Bool
  return false if sector.size < 7_u64
  sector[1] == 67_u8 && # 'C'
  sector[2] == 68_u8 && # 'D'
  sector[3] == 48_u8 && # '0'
  sector[4] == 48_u8 && # '0'
  sector[5] == 49_u8 && # '1'
  sector[6] == 1_u8
end

def pread_exact_into_buf(fd: Int32, offset: UInt64, len: UInt64) -> Result[Array[UInt8], String]
  out = Array[UInt8].new
  return Ok(out) if len == 0_u64
  out.resize!(len)
  got = 0_u64
  while got < len
    n = kvm_abi.pread_fd(fd, kvm_abi.ptr_offset(out.as_mut_ptr, got), len - got, offset + got)
    if n <= 0
      return Err("ISO pread failed at offset #{offset + got} (rc=#{n})")
    end
    got += n.to_u64
  end
  Ok(out)
end

# Extract Rock Ridge alternate name ("NM") from a SUSP byte slice, also
# returning any Continuation Area ("CE") pointer (lba, off, len) if present.
struct SuspScanResult
  nm_name: String
  has_nm: Bool
  ce_lba: UInt64
  ce_off: UInt64
  ce_len: UInt64
  has_ce: Bool
end

def scan_susp_area(buf: Array[UInt8], start: UInt64, end_pos: UInt64) -> SuspScanResult
  mut nm = String.new
  has_nm = false
  ce_lba = 0_u64
  ce_off = 0_u64
  ce_len = 0_u64
  has_ce = false

  p = start
  while p + 4_u64 <= end_pos
    sig0 = buf[p]
    sig1 = buf[p + 1_u64]
    elen = buf[p + 2_u64].to_u64
    break unless iso_susp_entry_in_bounds?(p, elen, end_pos)

    # "NM" (0x4E, 0x4D): Rock Ridge Alternate Name
    if sig0 == 78_u8 && sig1 == 77_u8 && elen >= 5_u64
      flags = buf[p + 4_u64]
      if (flags & 0x02_u8) != 0_u8
        nm << "."
        has_nm = true
      elsif (flags & 0x04_u8) != 0_u8
        nm << ".."
        has_nm = true
      else
        k = p + 5_u64
        while k < p + elen
          nm.push_byte!(buf[k])
          k += 1_u64
        end
        has_nm = true
      end
    # "CE" (0x43, 0x45): SUSP Continuation Area (28 bytes)
    elsif sig0 == 67_u8 && sig1 == 69_u8 && elen >= 28_u64
      ce_lba = iso_read_le32(buf, p + 4_u64).to_u64
      ce_off = iso_read_le32(buf, p + 12_u64).to_u64
      ce_len = iso_read_le32(buf, p + 20_u64).to_u64
      has_ce = ce_len > 0_u64 && ce_len <= 4096_u64
    # "ST" (0x53, 0x54): SUSP Terminator
    elsif sig0 == 83_u8 && sig1 == 84_u8
      break
    end

    p += elen
  end

  SuspScanResult.new(
    nm_name: nm,
    has_nm: has_nm,
    ce_lba: ce_lba,
    ce_off: ce_off,
    ce_len: ce_len,
    has_ce: has_ce
  )
end

# ============================================================================
# Iso9660Image Implementation
# ============================================================================

impl Iso9660Image
  pub def open(path: StrView) -> Result[Iso9660Image, String]
    fd = kvm_abi.open_ro(path)
    if fd < 0_i32
      return Err("failed to open ISO image '#{path}' (rc=#{fd})")
    end
    fsize = kvm_abi.file_size(fd)
    if fsize < 34816 # At least 17 sectors (0..16)
      _ = kvm_abi.close_fd(fd)
      return Err("ISO image '#{path}' too small (#{fsize} bytes)")
    end
    img_size = fsize.to_u64

    # Scan Volume Descriptors starting at sector 16 until PVD (type=1)
    vd_idx = 0_u64
    while vd_idx < ISO_MAX_VD_SCAN
      sec_lba = ISO_PVD_SECTOR + vd_idx
      if !iso_extent_in_image?(sec_lba, ISO_SECTOR_SIZE, ISO_SECTOR_SIZE, img_size)
        break
      end
      sec_off = iso_lba_to_offset(sec_lba, ISO_SECTOR_SIZE)
      sec = match pread_exact_into_buf(fd, sec_off, ISO_SECTOR_SIZE)
        when Ok(b) then b
        when Err(e)
          _ = kvm_abi.close_fd(fd)
          return Err(e)
      end

      if !check_cd001_magic?(sec)
        _ = kvm_abi.close_fd(fd)
        return Err("ISO image '#{path}' missing 'CD001' volume descriptor magic at sector #{sec_lba}")
      end

      vd_type = sec[0]
      if vd_type == ISO_VD_TYPE_PRIMARY
        vol_id = trim_right_spaces(sec, 40_u64, 32_u64)
        vol_blocks = iso_read_le32(sec, 80_u64).to_u64
        blk_size = iso_read_le16(sec, 128_u64).to_u64
        if !iso_sector_size_valid?(blk_size)
          _ = kvm_abi.close_fd(fd)
          return Err("ISO image '#{path}' has unsupported logical block size #{blk_size}")
        end

        # Root directory record sits at bytes 156..190 (34 bytes)
        root_rec_len = sec[156].to_u64
        if root_rec_len < ISO_MIN_DIR_RECORD_LEN
          _ = kvm_abi.close_fd(fd)
          return Err("ISO image '#{path}' has invalid root directory record length #{root_rec_len}")
        end
        root_lba = iso_read_le32(sec, 156_u64 + 2_u64).to_u64
        root_size = iso_read_le32(sec, 156_u64 + 10_u64).to_u64
        if !iso_extent_in_image?(root_lba, root_size, blk_size, img_size)
          _ = kvm_abi.close_fd(fd)
          return Err("ISO root directory extent out of bounds (lba=#{root_lba}, size=#{root_size})")
        end

        return Ok(Iso9660Image.new(
          fd: fd,
          path: path.to_string,
          image_size: img_size,
          sector_size: blk_size,
          volume_blocks: vol_blocks,
          volume_id: take vol_id,
          root_lba: root_lba,
          root_size: root_size
        ))
      elsif vd_type == ISO_VD_TYPE_TERMINATOR
        break
      end

      vd_idx += 1_u64
    end

    _ = kvm_abi.close_fd(fd)
    Err("ISO image '#{path}' does not contain a Primary Volume Descriptor")
  end

  pub def close!
    if @fd >= 0_i32
      _ = kvm_abi.close_fd(@fd)
      @fd = -1_i32
    end
  end

  pub def read_extent_bytes(lba: UInt64, data_len: UInt64) -> Result[Array[UInt8], String]
    return Err("ISO image is closed") if @fd < 0_i32
    return Ok(Array[UInt8].new) if data_len == 0_u64
    if lba > 0x0000_FFFF_FFFF_u64 || !iso_sector_size_valid?(@sector_size)
      return Err("ISO extent LBA or sector size out of range")
    end
    if !iso_extent_in_image?(lba, data_len, @sector_size, @image_size)
      return Err("ISO extent out of image bounds (lba=#{lba}, len=#{data_len}, img=#{@image_size})")
    end
    off = iso_lba_to_offset(lba, @sector_size)
    pread_exact_into_buf(@fd, off, data_len)
  end

  # Parse all entries in a directory extent (handling sector-boundary zero padding
  # and Rock Ridge NM + CE alternate long filenames).
  pub def read_dir_entries(dir_lba: UInt64, dir_size: UInt64) -> Result[Array[IsoDirEntry], String]
    if dir_size > ISO_MAX_DIR_BYTES
      return Err("ISO directory too large (#{dir_size} bytes)")
    end
    raw = try read_extent_bytes(dir_lba, dir_size)
    entries = Array[IsoDirEntry].new
    pos = 0_u64
    while pos < raw.size
      rec_len = raw[pos].to_u64
      if rec_len == 0_u64
        # Zero byte pads to next logical block boundary
        if pos > 0x0000_FFFF_FFFF_u64 || !iso_sector_size_valid?(@sector_size)
          break
        end
        pos = iso_next_sector_boundary(pos, @sector_size)
        next
      end

      if !iso_dir_record_in_bounds?(pos, rec_len, raw.size)
        break
      end

      rec_end = pos + rec_len
      ext_lba = iso_read_le32(raw, pos + 2_u64).to_u64
      ext_size = iso_read_le32(raw, pos + 10_u64).to_u64
      flags = raw[pos + 25_u64]
      name_len = raw[pos + 32_u64].to_u64

      if rec_len <= 255_u64 && iso_name_in_record?(rec_len, name_len)
        raw_ident = slice_to_string(raw, pos + 33_u64, name_len)
        iso_name = normalize_iso_name(raw_ident)

        # Parse System Use Area (SUSP / Rock Ridge "NM" + optional "CE" continuation)
        best_name = iso_name.to_string
        susp_rel = iso_susp_offset(name_len)
        susp_start = pos + susp_rel
        if susp_start + 4_u64 <= rec_end && iso_name != "." && iso_name != ".."
          scan = scan_susp_area(raw, susp_start, rec_end)
          mut nm_sb = String.new
          got_nm = false
          if scan.has_nm
            nm_sb << scan.nm_name
            got_nm = true
          end
          # Follow up to 4 Continuation Area ("CE") hops for long Rock Ridge names
          ce_hops = 0_u64
          has_ce = scan.has_ce
          ce_lba = scan.ce_lba
          ce_off = scan.ce_off
          ce_len = scan.ce_len
          while has_ce && ce_hops < 4_u64
            ce_hops += 1_u64
            if ce_lba <= 0x0000_FFFF_FFFF_u64 && iso_sector_size_valid?(@sector_size)
              base_off = iso_lba_to_offset(ce_lba, @sector_size)
              if base_off <= @image_size && ce_off <= @image_size - base_off && ce_len <= @image_size - base_off - ce_off
                match pread_exact_into_buf(@fd, base_off + ce_off, ce_len)
                  when Ok(ce_buf)
                    ce_scan = scan_susp_area(ce_buf, 0_u64, ce_buf.size)
                    if ce_scan.has_nm
                      nm_sb << ce_scan.nm_name
                      got_nm = true
                    end
                    has_ce = ce_scan.has_ce
                    ce_lba = ce_scan.ce_lba
                    ce_off = ce_scan.ce_off
                    ce_len = ce_scan.ce_len
                  when Err(_)
                    has_ce = false
                end
              else
                has_ce = false
              end
            else
              has_ce = false
            end
          end
          if got_nm
            rr_name = nm_sb
            if !rr_name.empty?
              best_name = take rr_name
            end
          end
        end

        entries.push!(IsoDirEntry.new(
          name: take best_name,
          iso_name: take iso_name,
          extent_lba: ext_lba,
          size_bytes: ext_size,
          is_dir: (flags & ISO_DIR_FLAG_DIRECTORY) != 0_u8,
          flags: flags
        ))
      end

      pos = rec_end
    end
    Ok(entries)
  end

  pub def lookup(path: StrView) -> Result[IsoDirEntry, String]
    segs = split_iso_path(path)
    if segs.size == 0_u64
      return Ok(IsoDirEntry.new(
        name: "/".to_string,
        iso_name: "/".to_string,
        extent_lba: @root_lba,
        size_bytes: @root_size,
        is_dir: true,
        flags: ISO_DIR_FLAG_DIRECTORY
      ))
    end

    cur_lba = @root_lba
    cur_size = @root_size
    i = 0_u64
    while i < segs.size
      target = segs[i]
      entries = try read_dir_entries(cur_lba, cur_size)
      found_idx = -1
      # Pass 1: exact match on Rock Ridge / display name
      j = 0_u64
      while j < entries.size
        if entries[j].name == target
          found_idx = j.to_int
          break
        end
        j += 1_u64
      end
      # Pass 2: case-insensitive match on Rock Ridge name or normalized ISO-9660 name
      if found_idx < 0
        j = 0_u64
        while j < entries.size
          if ascii_eq_ignore_case?(entries[j].name, target) || ascii_eq_ignore_case?(entries[j].iso_name, target)
            found_idx = j.to_int
            break
          end
          j += 1_u64
        end
      end

      if found_idx < 0
        return Err("ISO path '#{path}' not found (missing segment '#{target}')")
      end

      ent = entries[found_idx.to_u64]
      if i + 1_u64 == segs.size
        return Ok(ent)
      end
      if !ent.is_dir
        return Err("ISO path '#{path}': segment '#{target}' is not a directory")
      end
      cur_lba = ent.extent_lba
      cur_size = ent.size_bytes
      i += 1_u64
    end

    Err("ISO path '#{path}' not found")
  end

  pub def list_dir(path: StrView) -> Result[Array[IsoDirEntry], String]
    ent = try lookup(path)
    if !ent.is_dir
      return Err("ISO path '#{path}' is not a directory")
    end
    read_dir_entries(ent.extent_lba, ent.size_bytes)
  end

  pub def read_entry_bytes(entry: IsoDirEntry) -> Result[Array[UInt8], String]
    if entry.is_dir
      return Err("ISO entry '#{entry.name}' is a directory, not a regular file")
    end
    read_extent_bytes(entry.extent_lba, entry.size_bytes)
  end

  pub def read_file(path: StrView) -> Result[Array[UInt8], String]
    ent = try lookup(path)
    read_entry_bytes(ent)
  end

  # Stream an ISO file directly from the ISO fd into `GuestMemory` at `dst_gpa`
  # with ZERO intermediate heap copies (critical for 50-150 MiB Ubuntu initrds!).
  pub def stream_entry_to_guest_mem!(
    entry: IsoDirEntry,
    mut mem: memory.GuestMemory,
    dst_gpa: UInt64
  ) -> Result[UInt64, String]
    return Err("ISO image is closed") if @fd < 0_i32
    if entry.is_dir
      return Err("ISO entry '#{entry.name}' is a directory")
    end
    len = entry.size_bytes
    return Ok(0_u64) if len == 0_u64
    if entry.extent_lba > 0x0000_FFFF_FFFF_u64 || !iso_sector_size_valid?(@sector_size)
      return Err("ISO extent LBA or sector size invalid")
    end
    if !iso_extent_in_image?(entry.extent_lba, len, @sector_size, @image_size)
      return Err("ISO file '#{entry.name}' extent exceeds image bounds")
    end

    dst_ptr = match mem.host_ptr_for_gpa(dst_gpa, len)
      when Some(p) then p
      when None then return Err("ISO file '#{entry.name}' (#{len} bytes) does not fit in GuestMemory at GPA #{dst_gpa}")
    end

    iso_off = iso_lba_to_offset(entry.extent_lba, @sector_size)
    loaded = 0_u64
    while loaded < len
      chunk = len - loaded
      n = kvm_abi.pread_fd(@fd, kvm_abi.ptr_offset(dst_ptr, loaded), chunk, iso_off + loaded)
      if n <= 0
        return Err("ISO pread into GuestMemory failed for '#{entry.name}' at +#{loaded} (rc=#{n})")
      end
      loaded += n.to_u64
    end
    Ok(loaded)
  end

  pub def extract_to_guest_mem!(
    path: StrView,
    mut mem: memory.GuestMemory,
    dst_gpa: UInt64
  ) -> Result[UInt64, String]
    ent = try lookup(path)
    stream_entry_to_guest_mem!(ent, mut mem, dst_gpa)
  end

  # Stream an ISO file directly to a host file path (in 1 MiB chunks).
  pub def extract_to_file(path: StrView, dst_path: StrView) -> Result[UInt64, String]
    ent = try lookup(path)
    return Err("ISO entry '#{path}' is a directory") if ent.is_dir
    return Err("ISO image is closed") if @fd < 0_i32
    if ent.extent_lba > 0x0000_FFFF_FFFF_u64 || !iso_sector_size_valid?(@sector_size)
      return Err("ISO extent invalid")
    end
    if !iso_extent_in_image?(ent.extent_lba, ent.size_bytes, @sector_size, @image_size)
      return Err("ISO file '#{path}' exceeds image bounds")
    end

    out_fd = kvm_abi.open_create_rw(dst_path, 420_i32) # 0o644
    if out_fd < 0_i32
      return Err("failed to create output file '#{dst_path}' (rc=#{out_fd})")
    end
    _ = kvm_abi.ftruncate_fd(out_fd, 0)

    chunk_cap = 1_048_576_u64 # 1 MiB streaming buffer
    buf = Array[UInt8].new
    buf.resize!(chunk_cap)

    iso_base = iso_lba_to_offset(ent.extent_lba, @sector_size)
    copied = 0_u64
    while copied < ent.size_bytes
      rem = ent.size_bytes - copied
      want = if rem < chunk_cap then rem else chunk_cap end
      n = kvm_abi.pread_fd(@fd, buf.as_mut_ptr, want, iso_base + copied)
      if n <= 0
        _ = kvm_abi.close_fd(out_fd)
        return Err("ISO read error extracting '#{path}' at +#{copied} (rc=#{n})")
      end
      written = 0_u64
      n_u64 = n.to_u64
      while written < n_u64
        w = kvm_abi.pwrite_fd(out_fd, kvm_abi.ptr_offset(buf.as_ptr, written), n_u64 - written, copied + written)
        if w <= 0
          _ = kvm_abi.close_fd(out_fd)
          return Err("write error extracting '#{dst_path}' at +#{copied + written} (rc=#{w})")
        end
        written += w.to_u64
      end
      copied += n_u64
    end

    _ = kvm_abi.close_fd(out_fd)
    Ok(copied)
  end

  # Locate standard Ubuntu / Debian / Linux live ISO kernel & initrd entries.
  pub def find_linux_boot_files -> Result[IsoBootFiles, String]
    # 1. Ubuntu 20.04 / 22.04 / 24.04 Live Server & Desktop: /casper/vmlinuz + /casper/initrd
    match lookup("/casper/vmlinuz")
      when Ok(k)
        match lookup("/casper/initrd")
          when Ok(i)
            return Ok(IsoBootFiles.new(
              kernel: k, initrd: i,
              kernel_path: "/casper/vmlinuz".to_string,
              initrd_path: "/casper/initrd".to_string
            ))
          when Err(_)
            match lookup("/casper/initrd.lz")
              when Ok(i2)
                return Ok(IsoBootFiles.new(
                  kernel: k, initrd: i2,
                  kernel_path: "/casper/vmlinuz".to_string,
                  initrd_path: "/casper/initrd.lz".to_string
                ))
              when Err(_) then nil
            end
        end
      when Err(_) then nil
    end

    # 2. /boot/vmlinuz + /boot/initrd
    match lookup("/boot/vmlinuz")
      when Ok(k)
        match lookup("/boot/initrd")
          when Ok(i)
            return Ok(IsoBootFiles.new(
              kernel: k, initrd: i,
              kernel_path: "/boot/vmlinuz".to_string,
              initrd_path: "/boot/initrd".to_string
            ))
          when Err(_) then nil
        end
      when Err(_) then nil
    end

    Err("could not locate Linux kernel/initrd in ISO '#{@path}' (checked /casper/vmlinuz and /boot/vmlinuz)")
  end
end
