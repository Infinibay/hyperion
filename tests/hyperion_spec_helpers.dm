# Hyperion Spec Helpers — Pure-Demantoid Binary Fixture Builders for RSpec Suites
#
# Provides reusable low-level guest memory & binary format builders:
#   - Byte/string & big/little-endian array helpers
#   - Split VirtQueue descriptor & avail-ring publisher
#   - QCOW2 v3 image builder (standalone & backing-file CoW overlay)
#   - ISO-9660 + Rock Ridge NM filesystem image builder
#   - Linux x86-64 Boot Protocol v2.15 bzImage builder
#   - TPM 2.0 big-endian command builder
#   - AHCI Command Header / H2D FIS / PRDT builder

module HyperionSpecHelpers

import src.kvm_abi as kvm_abi
import src.memory as memory

pub def ok_unit!(res: Result[Unit, String])
  match res
    when Ok(_) then nil
    when Err(e)
      eputs("FAIL ok_unit!: #{e}")
      assert(false)
  end
end

pub def arr_to_str(arr: Array[UInt8]) -> String
  mut s = String.with_capacity(arr.size)
  i = 0_u64
  while i < arr.size
    s.push_byte!(arr[i])
    i += 1_u64
  end
  s
end

pub def str_to_arr(text: StrView) -> Array[UInt8]
  b = text.as_bytes
  out = Array[UInt8].new
  i = 0_u64
  while i < b.size
    out.push!(b[i])
    i += 1_u64
  end
  out
end

pub def push_be_u16!(mut buf: Array[UInt8], v: UInt16)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
  buf.push!((v & 0xFF_u16).to_u8)
end

pub def push_be_u32!(mut buf: Array[UInt8], v: UInt32)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!((v & 0xFF_u32).to_u8)
end

pub def be_u16(buf: Array[UInt8], off: UInt64) -> UInt16
  (buf[off].to_u16 << 8_u16) | buf[off + 1_u64].to_u16
end

pub def be_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  (buf[off].to_u32 << 24_u32) |
  (buf[off + 1_u64].to_u32 << 16_u32) |
  (buf[off + 2_u64].to_u32 << 8_u32) |
  buf[off + 3_u64].to_u32
end

pub def le_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  buf[off].to_u32 |
  (buf[off + 1_u64].to_u32 << 8_u32) |
  (buf[off + 2_u64].to_u32 << 16_u32) |
  (buf[off + 3_u64].to_u32 << 24_u32)
end

pub def put_be_u16!(mut buf: Array[UInt8], off: UInt64, v: UInt16)
  buf[off] = ((v >> 8_u16) & 0xFF_u16).to_u8
  buf[off + 1_u64] = (v & 0xFF_u16).to_u8
end

pub def put_be_u32!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  buf[off] = ((v >> 24_u32) & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = (v & 0xFF_u32).to_u8
end

pub def put_be_u64!(mut buf: Array[UInt8], off: UInt64, v: UInt64)
  put_be_u32!(mut buf, off, ((v >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
  put_be_u32!(mut buf, off + 4_u64, (v & 0xFFFF_FFFF_u64).to_u32)
end

pub def put_le_u16!(mut buf: Array[UInt8], off: UInt64, v: UInt16)
  buf[off] = (v & 0xFF_u16).to_u8
  buf[off + 1_u64] = ((v >> 8_u16) & 0xFF_u16).to_u8
end

pub def put_le_u32!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  buf[off] = (v & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((v >> 24_u32) & 0xFF_u32).to_u8
end

pub def put_both_u16!(mut buf: Array[UInt8], off: UInt64, v: UInt16)
  put_le_u16!(mut buf, off, v)
  put_be_u16!(mut buf, off + 2_u64, v)
end

pub def put_both_u32!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  put_le_u32!(mut buf, off, v)
  put_be_u32!(mut buf, off + 4_u64, v)
end

# ============================================================================
# Split VirtQueue Guest RAM Helpers
# ============================================================================

pub def vq_write_desc!(
  mut mem: memory.GuestMemory,
  desc_gpa: UInt64,
  idx: UInt16,
  addr: UInt64,
  len: UInt32,
  flags: UInt16,
  next_idx: UInt16
)
  off = desc_gpa + idx.to_u64 * 16_u64
  ok_unit!(mem.write_u64!(off + 0_u64, addr))
  ok_unit!(mem.write_u32!(off + 8_u64, len))
  ok_unit!(mem.write_u16!(off + 12_u64, flags))
  ok_unit!(mem.write_u16!(off + 14_u64, next_idx))
end

pub def vq_publish_avail!(
  mut mem: memory.GuestMemory,
  avail_gpa: UInt64,
  ring_slot: UInt16,
  head_idx: UInt16,
  new_avail_idx: UInt16
)
  ok_unit!(mem.write_u16!(avail_gpa + 4_u64 + ring_slot.to_u64 * 2_u64, head_idx))
  ok_unit!(mem.write_u16!(avail_gpa + 2_u64, new_avail_idx))
end

# ============================================================================
# QCOW2 v3 Image Builder (Standalone & Backing-File CoW Overlay)
# ============================================================================

pub def create_qcow2_v3_file!(
  path: StrView,
  virtual_size_bytes: UInt64 = 1048576_u64,
  backing_path: StrView = ""
) -> Result[Unit, String]
  qimg = Array[UInt8].new
  qimg.resize!(262144_u64)
  qimg[0] = 0x51_u8; qimg[1] = 0x46_u8; qimg[2] = 0x49_u8; qimg[3] = 0xFB_u8
  put_be_u32!(mut qimg, 4_u64, 3_u32)
  if !backing_path.empty?
    bp = backing_path.as_bytes
    put_be_u64!(mut qimg, 8_u64, 128_u64)
    put_be_u32!(mut qimg, 16_u64, bp.size.to_u32)
    bi = 0_u64
    while bi < bp.size
      qimg[128_u64 + bi] = bp[bi]
      bi += 1_u64
    end
  end
  put_be_u32!(mut qimg, 20_u64, 16_u32)
  put_be_u64!(mut qimg, 24_u64, virtual_size_bytes)
  put_be_u32!(mut qimg, 36_u64, 1_u32)
  put_be_u64!(mut qimg, 40_u64, 0x30000_u64)
  put_be_u64!(mut qimg, 48_u64, 0x10000_u64)
  put_be_u32!(mut qimg, 56_u64, 1_u32)
  put_be_u32!(mut qimg, 96_u64, 4_u32)
  put_be_u32!(mut qimg, 100_u64, 104_u32)
  put_be_u64!(mut qimg, 0x10000_u64, 0x20000_u64)
  put_be_u16!(mut qimg, 0x20000_u64, 1_u16)
  put_be_u16!(mut qimg, 0x20002_u64, 1_u16)
  put_be_u16!(mut qimg, 0x20004_u64, 1_u16)
  put_be_u16!(mut qimg, 0x20006_u64, 1_u16)

  _ = kvm_abi.unlink_path(path)
  fd = kvm_abi.open_create_rw(path, 0x1A4_i32)
  return Err("Failed to create QCOW2 file #{path}") if fd < 0_i32
  rc = kvm_abi.fd_write_bytes(fd, qimg)
  _ = kvm_abi.close_fd(fd)
  if rc != 0_i32 then Err("Failed to write QCOW2 file #{path}") else Ok(nil) end
end

# ============================================================================
# ISO-9660 + Rock Ridge NM Synthetic Image Builder
# ============================================================================

def iso_make_dir_record(
  lba: UInt32,
  data_len: UInt32,
  flags: UInt8,
  name_bytes: Array[UInt8],
  rr_name: StrView = ""
) -> Array[UInt8]
  name_len = name_bytes.size
  pad_len = if (name_len % 2_u64) == 0_u64 then 1_u64 else 0_u64 end
  susp = Array[UInt8].new
  if !rr_name.empty?
    rb = rr_name.as_bytes
    susp.push!(0x4E_u8) # 'N'
    susp.push!(0x4D_u8) # 'M'
    susp.push!((5_u64 + rb.size).to_u8)
    susp.push!(1_u8)
    susp.push!(0_u8)
    ri = 0_u64
    while ri < rb.size
      susp.push!(rb[ri])
      ri += 1_u64
    end
  end
  rec_len = 33_u64 + name_len + pad_len + susp.size
  if (rec_len % 2_u64) != 0_u64
    susp.push!(0_u8)
    rec_len += 1_u64
  end
  rec = Array[UInt8].new
  rec.resize!(rec_len)
  rec[0] = rec_len.to_u8
  put_both_u32!(mut rec, 2_u64, lba)
  put_both_u32!(mut rec, 10_u64, data_len)
  rec[25] = flags
  put_both_u16!(mut rec, 28_u64, 1_u16)
  rec[32] = name_len.to_u8
  ni = 0_u64
  while ni < name_len
    rec[33_u64 + ni] = name_bytes[ni]
    ni += 1_u64
  end
  si = 0_u64
  susp_off = 33_u64 + name_len + pad_len
  while si < susp.size
    rec[susp_off + si] = susp[si]
    si += 1_u64
  end
  rec
end

def iso_append_rec!(mut img: Array[UInt8], sector: UInt64, cursor: UInt64, rec: Array[UInt8]) -> UInt64
  base = sector * 2048_u64 + cursor
  i = 0_u64
  while i < rec.size
    img[base + i] = rec[i]
    i += 1_u64
  end
  cursor + rec.size
end

pub def create_synthetic_iso!(
  path: StrView,
  kernel_bytes: Array[UInt8],
  initrd_bytes: Array[UInt8],
  readme_text: StrView = "HYPERION-ISO-OK"
) -> Result[Unit, String]
  img = Array[UInt8].new
  img.resize!(32_u64 * 2048_u64)

  # LBA 16: Primary Volume Descriptor
  pvd = 16_u64 * 2048_u64
  img[pvd + 0_u64] = 1_u8
  img[pvd + 1_u64] = 0x43_u8; img[pvd + 2_u64] = 0x44_u8
  img[pvd + 3_u64] = 0x30_u8; img[pvd + 4_u64] = 0x30_u8; img[pvd + 5_u64] = 0x31_u8
  img[pvd + 6_u64] = 1_u8
  vid = "HYPERION_TEST_ISO".as_bytes
  vi = 0_u64
  while vi < vid.size
    img[pvd + 40_u64 + vi] = vid[vi]
    vi += 1_u64
  end
  put_both_u32!(mut img, pvd + 80_u64, 32_u32)
  put_both_u16!(mut img, pvd + 128_u64, 2048_u16)
  dot_name = Array[UInt8].new
  dot_name.push!(0_u8)
  root_rec = iso_make_dir_record(18_u32, 2048_u32, 0x02_u8, dot_name)
  ri = 0_u64
  while ri < root_rec.size
    img[pvd + 156_u64 + ri] = root_rec[ri]
    ri += 1_u64
  end

  # LBA 17: Volume Descriptor Set Terminator
  term = 17_u64 * 2048_u64
  img[term + 0_u64] = 255_u8
  img[term + 1_u64] = 0x43_u8; img[term + 2_u64] = 0x44_u8
  img[term + 3_u64] = 0x30_u8; img[term + 4_u64] = 0x30_u8; img[term + 5_u64] = 0x31_u8
  img[term + 6_u64] = 1_u8

  # LBA 18: Root dir (., .., README.TXT;1, CASPER)
  dotdot = Array[UInt8].new
  dotdot.push!(1_u8)
  rcur = 0_u64
  rcur = iso_append_rec!(mut img, 18_u64, rcur, iso_make_dir_record(18_u32, 2048_u32, 0x02_u8, dot_name))
  rcur = iso_append_rec!(mut img, 18_u64, rcur, iso_make_dir_record(18_u32, 2048_u32, 0x02_u8, dotdot))
  rm_bytes = str_to_arr(readme_text)
  rcur = iso_append_rec!(mut img, 18_u64, rcur, iso_make_dir_record(20_u32, rm_bytes.size.to_u32, 0x00_u8, str_to_arr("README.TXT;1")))
  rcur = iso_append_rec!(mut img, 18_u64, rcur, iso_make_dir_record(19_u32, 2048_u32, 0x02_u8, str_to_arr("CASPER"), "casper"))

  # LBA 19: /casper dir (., .., vmlinuz, initrd via Rock Ridge NM)
  ccur = 0_u64
  ccur = iso_append_rec!(mut img, 19_u64, ccur, iso_make_dir_record(19_u32, 2048_u32, 0x02_u8, dot_name))
  ccur = iso_append_rec!(mut img, 19_u64, ccur, iso_make_dir_record(18_u32, 2048_u32, 0x02_u8, dotdot))
  ccur = iso_append_rec!(mut img, 19_u64, ccur, iso_make_dir_record(21_u32, kernel_bytes.size.to_u32, 0x00_u8, str_to_arr("VMLINUZ.;1"), "vmlinuz"))
  ccur = iso_append_rec!(mut img, 19_u64, ccur, iso_make_dir_record(25_u32, initrd_bytes.size.to_u32, 0x00_u8, str_to_arr("INITRD.;1"), "initrd"))

  i = 0_u64
  while i < rm_bytes.size
    img[20_u64 * 2048_u64 + i] = rm_bytes[i]
    i += 1_u64
  end
  i = 0_u64
  while i < kernel_bytes.size && i < 8192_u64
    img[21_u64 * 2048_u64 + i] = kernel_bytes[i]
    i += 1_u64
  end
  i = 0_u64
  while i < initrd_bytes.size && i < 8192_u64
    img[25_u64 * 2048_u64 + i] = initrd_bytes[i]
    i += 1_u64
  end

  _ = kvm_abi.unlink_path(path)
  fd = kvm_abi.open_create_rw(path, 0x1A4_i32)
  return Err("Failed to create ISO #{path}") if fd < 0_i32
  rc = kvm_abi.fd_write_bytes(fd, img)
  _ = kvm_abi.close_fd(fd)
  if rc != 0_i32 then Err("Failed to write ISO #{path}") else Ok(nil) end
end

# ============================================================================
# Linux x86-64 bzImage (Boot Protocol v2.15) Builder
# ============================================================================

pub def build_synthetic_bzimage(
  payload: Array[UInt8],
  setup_sects: UInt8 = 4_u8,
  proto_version: UInt16 = 0x020F_u16
) -> Array[UInt8]
  eff_sects = if setup_sects == 0_u8 then 4_u64 else setup_sects.to_u64 end
  setup_bytes = (eff_sects + 1_u64) * 512_u64
  total = setup_bytes + payload.size
  img = Array[UInt8].new
  img.resize!(total)
  img[0x1F1] = setup_sects
  put_le_u16!(mut img, 0x1FE_u64, 0xAA55_u16)
  put_le_u32!(mut img, 0x202_u64, 0x5372_6448_u32) # "HdrS"
  put_le_u16!(mut img, 0x206_u64, proto_version)
  img[0x211] = 0x01_u8                            # LOADED_HIGH
  put_le_u32!(mut img, 0x22C_u64, 0x7FFF_FFFF_u32) # initrd_addr_max
  put_le_u32!(mut img, 0x230_u64, 0x0020_0000_u32) # kernel_alignment = 2M
  img[0x234] = 1_u8                               # relocatable_kernel
  i = 0_u64
  while i < payload.size
    img[setup_bytes + i] = payload[i]
    i += 1_u64
  end
  img
end

# ============================================================================
# TPM 2.0 Big-Endian Command Builder
# ============================================================================

pub def tpm_cmd_begin(tag: UInt16, cc: UInt32) -> Array[UInt8]
  buf = Array[UInt8].new
  push_be_u16!(mut buf, tag)
  push_be_u32!(mut buf, 10_u32)
  push_be_u32!(mut buf, cc)
  buf
end

pub def tpm_cmd_finalize!(mut buf: Array[UInt8])
  sz = buf.size.to_u32
  put_be_u32!(mut buf, 2_u64, sz)
end
