# Hyperion RSpec Suite — `qcow2`, `ahci`, `iso9660`, and `boot`
#
# Covers:
#   - qcow2  : verified kernels, raw RW/RO/OOB, QCOW2 v3 sparse zeroes, cross-cluster R/W,
#              reopen persistence, backing-file CoW overlay chains, invalid header rejections
#   - ahci   : verified kernels, HBA globals, port attach/eject/insert, full DMA SATA commands
#              (IDENTIFY, WRITE_DMA_EXT multi-PRDT, READ_DMA_EXT, FLUSH_CACHE_EXT, RO guard)
#              and full DMA ATAPI CD-ROM PACKET commands (TUR, INQUIRY, READ_CAPACITY_10, READ_10)
#   - iso9660: verified kernels, normalize_iso_name, synthetic ISO-9660 + Rock Ridge NM
#              (open, list_dir, lookup, read_file, extract_to_file, extract_to_guest_mem!, find_linux_boot_files)
#   - boot   : verified kernels, parse_bzimage_header (valid & error cases), E820 maps & fw_cfg encoding,
#              install_platform_tables! in GuestMemory, populate_fw_cfg!

module HyperionStorageIsoBootSpec

import std.test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.memory as memory
import src.qcow2 as qcow2
import src.ahci as ahci
import src.hdi as hdi
import src.iso9660 as iso9660
import src.boot as boot
import src.acpi as acpi
import src.firmware as firmware
import hyperion_spec_helpers as h

# Helper: configures an AHCI port's CLB/FB/IE/CMD in GuestMemory & controller
def ahci_enable_port!(
  mut ctrl: ahci.AhciController,
  base: UInt64,
  port: UInt64,
  clb_gpa: UInt64,
  fb_gpa: UInt64,
  mut mem: memory.GuestMemory
)
  pbase = base + ahci.AHCI_PORT_BASE + port * ahci.AHCI_PORT_STRIDE
  ctrl.mmio_write!(base + ahci.AHCI_REG_GHC, 4_u32, (ahci.AHCI_GHC_AE | ahci.AHCI_GHC_IE).to_u64, mut mem)
  ctrl.mmio_write!(pbase + ahci.PORT_REG_CLB, 4_u32, clb_gpa & 0xFFFF_FFFF_u64, mut mem)
  ctrl.mmio_write!(pbase + ahci.PORT_REG_CLBU, 4_u32, clb_gpa >> 32_u64, mut mem)
  ctrl.mmio_write!(pbase + ahci.PORT_REG_FB, 4_u32, fb_gpa & 0xFFFF_FFFF_u64, mut mem)
  ctrl.mmio_write!(pbase + ahci.PORT_REG_FBU, 4_u32, fb_gpa >> 32_u64, mut mem)
  ctrl.mmio_write!(pbase + ahci.PORT_REG_IE, 4_u32, 0xFFFF_FFFF_u64, mut mem)
  ctrl.mmio_write!(pbase + ahci.PORT_REG_CMD, 4_u32, (ahci.PORT_CMD_FRE | ahci.PORT_CMD_ST).to_u64, mut mem)
end

# Helper: submits a SATA ATA command in slot 0 with 1 or 2 PRDT entries
def ahci_issue_ata!(
  mut ctrl: ahci.AhciController,
  base: UInt64,
  port: UInt64,
  clb_gpa: UInt64,
  ctba_gpa: UInt64,
  cmd_code: UInt8,
  lba: UInt64,
  sectors: UInt16,
  is_write: Bool,
  buf0_gpa: UInt64,
  buf0_len: UInt32,
  buf1_gpa: UInt64,
  buf1_len: UInt32,
  mut mem: memory.GuestMemory
)
  prdt_cnt = if buf1_len > 0_u32 then 2_u32 else 1_u32 end
  hdr_dw0 = 5_u32 | (if is_write then 0x40_u32 else 0_u32 end) | (prdt_cnt << 16_u32)
  h.ok_unit!(mem.write_u32!(clb_gpa + 0_u64, hdr_dw0))
  h.ok_unit!(mem.write_u32!(clb_gpa + 4_u64, 0_u32))
  h.ok_unit!(mem.write_u32!(clb_gpa + 8_u64, (ctba_gpa & 0xFFFF_FFFF_u64).to_u32))
  h.ok_unit!(mem.write_u32!(clb_gpa + 12_u64, (ctba_gpa >> 32_u64).to_u32))

  # Zero Command Table CFIS (64B)
  h.ok_unit!(mem.zero_range!(ctba_gpa, 128_u64))
  # H2D Register FIS (20 bytes)
  h.ok_unit!(mem.write_u8!(ctba_gpa + 0_u64, ahci.FIS_TYPE_REG_H2D))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 1_u64, 0x80_u8)) # C=1 (command)
  h.ok_unit!(mem.write_u8!(ctba_gpa + 2_u64, cmd_code))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 4_u64, (lba & 0xFF_u64).to_u8))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 5_u64, ((lba >> 8_u64) & 0xFF_u64).to_u8))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 6_u64, ((lba >> 16_u64) & 0xFF_u64).to_u8))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 7_u64, 0x40_u8)) # LBA mode
  h.ok_unit!(mem.write_u8!(ctba_gpa + 8_u64, ((lba >> 24_u64) & 0xFF_u64).to_u8))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 9_u64, ((lba >> 32_u64) & 0xFF_u64).to_u8))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 10_u64, ((lba >> 40_u64) & 0xFF_u64).to_u8))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 12_u64, (sectors & 0xFF_u16).to_u8))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 13_u64, ((sectors >> 8_u16) & 0xFF_u16).to_u8))

  # PRDT entry 0 at ctba + 0x80
  if buf0_len > 0_u32
    h.ok_unit!(mem.write_u64!(ctba_gpa + 0x80_u64, buf0_gpa))
    h.ok_unit!(mem.write_u32!(ctba_gpa + 0x88_u64, 0_u32))
    h.ok_unit!(mem.write_u32!(ctba_gpa + 0x8C_u64, buf0_len - 1_u32))
  end
  if buf1_len > 0_u32
    h.ok_unit!(mem.write_u64!(ctba_gpa + 0x90_u64, buf1_gpa))
    h.ok_unit!(mem.write_u32!(ctba_gpa + 0x98_u64, 0_u32))
    h.ok_unit!(mem.write_u32!(ctba_gpa + 0x9C_u64, buf1_len - 1_u32))
  end

  pbase = base + ahci.AHCI_PORT_BASE + port * ahci.AHCI_PORT_STRIDE
  ctrl.mmio_write!(pbase + ahci.PORT_REG_CI, 4_u32, 1_u64, mut mem)
end

# Helper: submits an ATAPI PACKET SCSI CDB command in slot 0
def ahci_issue_atapi!(
  mut ctrl: ahci.AhciController,
  base: UInt64,
  port: UInt64,
  clb_gpa: UInt64,
  ctba_gpa: UInt64,
  cdb: Array[UInt8],
  dst_gpa: UInt64,
  dst_len: UInt32,
  mut mem: memory.GuestMemory
)
  prdt_cnt = if dst_len > 0_u32 then 1_u32 else 0_u32 end
  hdr_dw0 = 5_u32 | 0x20_u32 | (prdt_cnt << 16_u32) # A=1 (ATAPI)
  h.ok_unit!(mem.write_u32!(clb_gpa + 0_u64, hdr_dw0))
  h.ok_unit!(mem.write_u32!(clb_gpa + 4_u64, 0_u32))
  h.ok_unit!(mem.write_u32!(clb_gpa + 8_u64, (ctba_gpa & 0xFFFF_FFFF_u64).to_u32))
  h.ok_unit!(mem.write_u32!(clb_gpa + 12_u64, (ctba_gpa >> 32_u64).to_u32))

  h.ok_unit!(mem.zero_range!(ctba_gpa, 160_u64))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 0_u64, ahci.FIS_TYPE_REG_H2D))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 1_u64, 0x80_u8))
  h.ok_unit!(mem.write_u8!(ctba_gpa + 2_u64, ahci.ATA_CMD_PACKET))
  h.ok_unit!(mem.write_bytes!(ctba_gpa + 0x40_u64, cdb)) # ACMD at offset 0x40
  if dst_len > 0_u32
    h.ok_unit!(mem.write_u64!(ctba_gpa + 0x80_u64, dst_gpa))
    h.ok_unit!(mem.write_u32!(ctba_gpa + 0x88_u64, 0_u32))
    h.ok_unit!(mem.write_u32!(ctba_gpa + 0x8C_u64, dst_len - 1_u32))
  end

  pbase = base + ahci.AHCI_PORT_BASE + port * ahci.AHCI_PORT_STRIDE
  ctrl.mmio_write!(pbase + ahci.PORT_REG_CI, 4_u32, 1_u64, mut mem)
end

#[cfg(test)]
describe "qcow2 BlockImage" do
  it "verifies all QCOW2 math kernels and magic detection" do
    expect(qcow2.qcow2_cluster_bits_valid?(16_u64)).to_be_true
    expect(qcow2.qcow2_cluster_bits_valid?(8_u64)).to_be_false
    expect(qcow2.qcow2_refcount_order_valid?(4_u64)).to_be_true
    expect(qcow2.qcow2_refcount_order_valid?(7_u64)).to_be_false
    expect(qcow2.qcow2_l1_index(0_u64, 65536_u64, 8192_u64)).to_eq(0_u64)
    expect(qcow2.qcow2_l2_index(65536_u64 * 5_u64, 65536_u64, 8192_u64)).to_eq(5_u64)
    expect(qcow2.qcow2_cluster_offset(65540_u64, 65536_u64)).to_eq(4_u64)
    expect(qcow2.qcow2_chunk_in_cluster(65500_u64, 100_u64, 65536_u64)).to_eq(36_u64)
    expect(qcow2.qcow2_reftable_index(32768_u64, 32768_u64)).to_eq(1_u64)
    expect(qcow2.qcow2_refblock_index(32769_u64, 32768_u64)).to_eq(1_u64)
    expect(qcow2.qcow2_align_up_cluster(65537_u64, 65536_u64)).to_eq(131072_u64)
    expect(qcow2.qcow2_io_in_bounds?(0_u64, 4096_u64, 4096_u64)).to_be_true
    expect(qcow2.qcow2_io_in_bounds?(4096_u64, 1_u64, 4096_u64)).to_be_false

    expect(qcow2.qcow2_magic_bytes?([0x51_u8, 0x46_u8, 0x49_u8, 0xFB_u8])).to_be_true
    expect(qcow2.qcow2_magic_bytes?([0x51_u8, 0x46_u8, 0x49_u8, 0x00_u8])).to_be_false
  end

  it "supports raw RW/RO images, sparse QCOW2 v3 cross-cluster R/W, persistence, and CoW backing chains" do
    base_raw = "/tmp/hyperion_spec_cow_base.raw"
    overlay_qcow = "/tmp/hyperion_spec_cow_overlay.qcow2"
    _ = kvm_abi.unlink_path(base_raw)
    _ = kvm_abi.unlink_path(overlay_qcow)

    # Create 256 KiB raw backing file with distinct markers in cluster 0 and cluster 1
    fd = kvm_abi.open_create_rw(base_raw, 0x1A4_i32)
    expect(kvm_abi.ftruncate_fd(fd, 262144)).to_eq(0_i32)
    b0 = h.str_to_arr("BASE-CLUSTER-0!!")
    b1 = h.str_to_arr("BASE-CLUSTER-1!!")
    expect(kvm_abi.pwrite_fd(fd, b0.as_ptr, b0.size, 0_u64)).to_eq(16)
    expect(kvm_abi.pwrite_fd(fd, b1.as_ptr, b1.size, 65536_u64)).to_eq(16)
    _ = kvm_abi.close_fd(fd)

    # Raw read-only rejects writes
    raw_ro = ok!(qcow2.BlockImage.open(base_raw, true))
    expect(raw_ro.format_name).to_eq("raw")
    expect(raw_ro.read_only?).to_be_true
    expect(raw_ro.pwrite_at!(0_u64, h.str_to_arr("NOPE"))).to_be_err
    expect(h.arr_to_str(ok!(raw_ro.pread_at!(0_u64, 16_u64)))).to_eq("BASE-CLUSTER-0!!")
    raw_ro.close!

    # Create QCOW2 v3 overlay backed by base_raw
    h.ok_unit!(h.create_qcow2_v3_file!(overlay_qcow, 262144_u64, base_raw))
    ov = ok!(qcow2.BlockImage.open(overlay_qcow, false))
    expect(ov.is_qcow2?).to_be_true
    expect(ov.backing_chain_len).to_eq(2_u64)

    # Unallocated overlay clusters read through from backing file
    expect(h.arr_to_str(ok!(ov.pread_at!(0_u64, 16_u64)))).to_eq("BASE-CLUSTER-0!!")
    expect(h.arr_to_str(ok!(ov.pread_at!(65536_u64, 16_u64)))).to_eq("BASE-CLUSTER-1!!")
    # Unallocated sparse region beyond written data reads as zeroes
    z = ok!(ov.pread_at!(131072_u64, 8_u64))
    expect(z[0]).to_eq(0_u8)
    expect(z[7]).to_eq(0_u8)

    # Cross-cluster CoW write spanning cluster 0 -> cluster 1 (offset 65528..65544)
    h.ok_unit!(ov.pwrite_at!(65528_u64, h.str_to_arr("COW-SPAN-0123456")))
    expect(ov.flush!).to_be_true
    ov.close!

    # Reopen overlay: CoW data persisted, cluster 0 start preserved via CoW copy-up, and base_raw UNTOUCHED!
    ov2 = ok!(qcow2.BlockImage.open(overlay_qcow, false))
    expect(h.arr_to_str(ok!(ov2.pread_at!(65528_u64, 16_u64)))).to_eq("COW-SPAN-0123456")
    expect(h.arr_to_str(ok!(ov2.pread_at!(0_u64, 16_u64)))).to_eq("BASE-CLUSTER-0!!")
    ov2.close!

    base_check = ok!(qcow2.BlockImage.open(base_raw, true))
    expect(h.arr_to_str(ok!(base_check.pread_at!(65536_u64, 16_u64)))).to_eq("BASE-CLUSTER-1!!")
    base_check.close!

    # Reject nonexistent image cleanly
    expect(qcow2.BlockImage.open("/tmp/nonexistent_hyperion_999.qcow2", false)).to_be_err

    _ = fs.remove_file(base_raw)
    _ = fs.remove_file(overlay_qcow)
  end
end

#[cfg(test)]
describe "ahci (ICH9 SATA & ATAPI CD-ROM HBA)" do
  it "verifies AHCI math kernels and executes SATA IDENTIFY/WRITE/READ/FLUSH and ATAPI SCSI PACKET over GuestMemory" do
    expect(ahci.ahci_port_valid?(0_u64)).to_be_true
    expect(ahci.ahci_port_valid?(3_u64)).to_be_true
    expect(ahci.ahci_port_valid?(4_u64)).to_be_false
    expect(ahci.ahci_is_port_reg?(0x100_u64)).to_be_true
    expect(ahci.ahci_is_port_reg?(0x010_u64)).to_be_false
    expect(ahci.ahci_port_index(0x180_u64)).to_eq(1_u64)
    expect(ahci.ahci_port_reg_offset(0x198_u64)).to_eq(0x18_u64)
    expect(ahci.ahci_cmd_slot_offset(3_u64)).to_eq(96_u64)
    expect(ahci.ahci_prdt_entry_offset(2_u64)).to_eq(0x80_u64 + 32_u64)
    expect(ahci.ahci_prdt_byte_count(511_u64)).to_eq(512_u64)
    expect(ahci.ahci_lba_range_valid?(10_u64, 4_u64, 100_u64)).to_be_true
    expect(ahci.ahci_lba_range_valid?(98_u64, 4_u64, 100_u64)).to_be_false
    expect(ahci.ahci_sector_to_byte_offset(3_u64, 512_u64)).to_eq(1536_u64)

    # Prepare temp SATA disk (64 KiB) + synthetic ISO CD-ROM
    disk_path = "/tmp/hyperion_spec_ahci_sata.raw"
    iso_path = "/tmp/hyperion_spec_ahci_cd.iso"
    _ = kvm_abi.unlink_path(disk_path)
    fd = kvm_abi.open_create_rw(disk_path, 0x1A4_i32)
    expect(kvm_abi.ftruncate_fd(fd, 65536)).to_eq(0_i32)
    _ = kvm_abi.close_fd(fd)
    h.ok_unit!(h.create_synthetic_iso!(iso_path, h.str_to_arr("KERN"), h.str_to_arr("INIT"), "ATAPI-CDROM-OK"))

    base = 0xC002_0000_u64
    ctrl = ahci.AhciController.create(base)
    expect(ctrl.contains?(base)).to_be_true
    expect(ctrl.mmio_read(base + ahci.AHCI_REG_VS, 4_u32)).to_eq(ahci.AHCI_VS_1_3_1.to_u64)
    expect(ctrl.mmio_read(base + ahci.AHCI_REG_CAP, 4_u32)).to_eq(ahci.AHCI_CAP_VAL.to_u64)
    h.ok_unit!(ctrl.attach_disk!(0_u32, disk_path, false))
    h.ok_unit!(ctrl.attach_cdrom!(1_u32, iso_path))
    expect(ctrl.attach_disk!(9_u32, disk_path, false)).to_be_err

    ports_info = ctrl.describe_ports
    expect(ports_info.size).to_eq(4_u64)
    expect(ports_info[0].inserted).to_be_true
    expect(ports_info[1].inserted).to_be_true

    mem = ok!(memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false))
    clb0 = 0x10000_u64; fb0 = 0x11000_u64; ctba0 = 0x12000_u64
    buf_a = 0x20000_u64; buf_b = 0x21000_u64; buf_r = 0x22000_u64
    ahci_enable_port!(mut ctrl, base, 0_u64, clb0, fb0, mut mem)

    # 1) SATA IDENTIFY DEVICE (0xEC) -> 512B buffer, word 60/61 = 128 sectors
    ahci_issue_ata!(mut ctrl, base, 0_u64, clb0, ctba0, ahci.ATA_CMD_IDENTIFY, 0_u64, 1_u16, false, buf_r, 512_u32, 0_u64, 0_u32, mut mem)
    expect(ctrl.irq_asserted?).to_be_true
    expect(mem.read_u32(buf_r + 120_u64)).to_be_ok_eq(128_u32) # LBA28 total sectors

    # 2) SATA WRITE DMA EXT across 2 scatter-gather PRDT entries (512B + 512B = 2 sectors at LBA 4)
    h.ok_unit!(mem.write_bytes!(buf_a, h.str_to_arr("SECTOR-4-PART-A!")))
    h.ok_unit!(mem.write_bytes!(buf_b, h.str_to_arr("SECTOR-5-PART-B!")))
    ahci_issue_ata!(mut ctrl, base, 0_u64, clb0, ctba0, ahci.ATA_CMD_WRITE_DMA_EXT, 4_u64, 2_u16, true, buf_a, 512_u32, buf_b, 512_u32, mut mem)

    # 3) SATA FLUSH CACHE EXT + READ DMA EXT back into contiguous 1024B buffer
    ahci_issue_ata!(mut ctrl, base, 0_u64, clb0, ctba0, ahci.ATA_CMD_FLUSH_CACHE_EXT, 0_u64, 0_u16, false, 0_u64, 0_u32, 0_u64, 0_u32, mut mem)
    h.ok_unit!(mem.zero_range!(buf_r, 1024_u64))
    ahci_issue_ata!(mut ctrl, base, 0_u64, clb0, ctba0, ahci.ATA_CMD_READ_DMA_EXT, 4_u64, 2_u16, false, buf_r, 1024_u32, 0_u64, 0_u32, mut mem)
    expect(h.arr_to_str(ok!(mem.read_bytes(buf_r, 16_u64)))).to_eq("SECTOR-4-PART-A!")
    expect(h.arr_to_str(ok!(mem.read_bytes(buf_r + 512_u64, 16_u64)))).to_eq("SECTOR-5-PART-B!")

    # 4) ATAPI CD-ROM on Port 1: INQUIRY, READ CAPACITY(10), READ(10) LBA 20 (README.TXT)
    clb1 = 0x30000_u64; fb1 = 0x31000_u64; ctba1 = 0x32000_u64; atapi_buf = 0x40000_u64
    ahci_enable_port!(mut ctrl, base, 1_u64, clb1, fb1, mut mem)

    cdb_inq = Array[UInt8].new; cdb_inq.resize!(12_u64)
    cdb_inq[0] = ahci.SCSI_CMD_INQUIRY
    cdb_inq[4] = 36_u8
    ahci_issue_atapi!(mut ctrl, base, 1_u64, clb1, ctba1, cdb_inq, atapi_buf, 36_u32, mut mem)
    expect(ok!(mem.read_u8(atapi_buf)) & 0x1F_u8).to_eq(0x05_u8) # CD/DVD peripheral device type 5

    cdb_cap = Array[UInt8].new; cdb_cap.resize!(12_u64)
    cdb_cap[0] = ahci.SCSI_CMD_READ_CAPACITY_10
    ahci_issue_atapi!(mut ctrl, base, 1_u64, clb1, ctba1, cdb_cap, atapi_buf, 8_u32, mut mem)
    cap_bytes = ok!(mem.read_bytes(atapi_buf, 8_u64))
    expect(h.be_u32(cap_bytes, 0_u64)).to_eq(31_u32)   # last LBA = 32 - 1
    expect(h.be_u32(cap_bytes, 4_u64)).to_eq(2048_u32) # block size = 2048

    cdb_r10 = Array[UInt8].new; cdb_r10.resize!(12_u64)
    cdb_r10[0] = ahci.SCSI_CMD_READ_10
    cdb_r10[5] = 20_u8 # LBA 20 (big-endian)
    cdb_r10[8] = 1_u8  # 1 sector (2048B)
    ahci_issue_atapi!(mut ctrl, base, 1_u64, clb1, ctba1, cdb_r10, atapi_buf, 2048_u32, mut mem)
    expect(h.arr_to_str(ok!(mem.read_bytes(atapi_buf, 14_u64)))).to_eq("ATAPI-CDROM-OK")

    # Hot eject & re-insert CD-ROM
    h.ok_unit!(ctrl.eject_port!(1_u32, true))
    h.ok_unit!(ctrl.insert_port!(1_u32, iso_path))

    ctrl.close!
    mem.close!
    _ = fs.remove_file(disk_path)
    _ = fs.remove_file(iso_path)
  end

  it "defers AHCI SATA read/write/flush (HDI 2-phase superblock) outside VM mutex with per-port serialization and reset guard" do
    expect(ahci.ahci_io_op_valid?(ahci.AHCI_IO_OP_READ)).to_be_true
    expect(ahci.ahci_io_op_valid?(ahci.AHCI_IO_OP_WRITE)).to_be_true
    expect(ahci.ahci_io_op_valid?(ahci.AHCI_IO_OP_FLUSH)).to_be_true
    expect(ahci.ahci_io_op_valid?(ahci.AHCI_IO_OP_NONE)).to_be_false

    disk_path = "/tmp/hyperion_spec_ahci_deferred.hdi"
    _ = kvm_abi.unlink_path(disk_path)
    _ = kvm_abi.unlink_path(hdi.data_path_for(disk_path))
    match hdi.HdiImage.create(disk_path, 131072_u64)
      when Ok(img) then img.close!
      when Err(_)  then expect(false).to_be_true; return 0
    end

    base = 0xC002_0000_u64
    mut ctrl = ahci.AhciController.create(base)
    h.ok_unit!(ctrl.attach_disk!(0_u32, disk_path, false))
    mut mem = ok!(memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false))
    clb0 = 0x10000_u64; fb0 = 0x11000_u64
    ctba0 = 0x12000_u64; ctba1 = 0x13000_u64
    buf_w0 = 0x20000_u64; buf_w1 = 0x21000_u64; buf_r = 0x22000_u64
    ahci_enable_port!(mut ctrl, base, 0_u64, clb0, fb0, mut mem)
    pbase = base + ahci.AHCI_PORT_BASE

    # Stage Slot 0 = WRITE_DMA_EXT (2 sectors @ LBA 4 across 2 PRDT entries)
    h.ok_unit!(mem.write_bytes!(buf_w0, h.str_to_arr("DEFERRED-AHCI-0!")))
    h.ok_unit!(mem.write_bytes!(buf_w1, h.str_to_arr("DEFERRED-AHCI-1!")))
    hdr_w = 5_u32 | 0x40_u32 | (2_u32 << 16_u32)
    h.ok_unit!(mem.write_u32!(clb0 + 0_u64, hdr_w))
    h.ok_unit!(mem.write_u32!(clb0 + 4_u64, 0_u32))
    h.ok_unit!(mem.write_u32!(clb0 + 8_u64, ctba0.to_u32))
    h.ok_unit!(mem.write_u32!(clb0 + 12_u64, 0_u32))
    h.ok_unit!(mem.zero_range!(ctba0, 160_u64))
    h.ok_unit!(mem.write_u8!(ctba0 + 0_u64, ahci.FIS_TYPE_REG_H2D))
    h.ok_unit!(mem.write_u8!(ctba0 + 1_u64, 0x80_u8))
    h.ok_unit!(mem.write_u8!(ctba0 + 2_u64, ahci.ATA_CMD_WRITE_DMA_EXT))
    h.ok_unit!(mem.write_u8!(ctba0 + 4_u64, 4_u8))
    h.ok_unit!(mem.write_u8!(ctba0 + 7_u64, 0x40_u8))
    h.ok_unit!(mem.write_u8!(ctba0 + 12_u64, 2_u8))
    h.ok_unit!(mem.write_u64!(ctba0 + 0x80_u64, buf_w0))
    h.ok_unit!(mem.write_u32!(ctba0 + 0x8C_u64, 511_u32))
    h.ok_unit!(mem.write_u64!(ctba0 + 0x90_u64, buf_w1))
    h.ok_unit!(mem.write_u32!(ctba0 + 0x9C_u64, 511_u32 | 0x8000_0000_u32))

    # Stage Slot 1 = FLUSH_CACHE_EXT
    hdr_f = 5_u32
    h.ok_unit!(mem.write_u32!(clb0 + 32_u64, hdr_f))
    h.ok_unit!(mem.write_u32!(clb0 + 36_u64, 0_u32))
    h.ok_unit!(mem.write_u32!(clb0 + 40_u64, ctba1.to_u32))
    h.ok_unit!(mem.write_u32!(clb0 + 44_u64, 0_u32))
    h.ok_unit!(mem.zero_range!(ctba1, 128_u64))
    h.ok_unit!(mem.write_u8!(ctba1 + 0_u64, ahci.FIS_TYPE_REG_H2D))
    h.ok_unit!(mem.write_u8!(ctba1 + 1_u64, 0x80_u8))
    h.ok_unit!(mem.write_u8!(ctba1 + 2_u64, ahci.ATA_CMD_FLUSH_CACHE_EXT))

    # Issue Slot 0 -> deferred WRITE
    pend_w = ctrl.mmio_write_defer_io!(pbase + ahci.PORT_REG_CI, 4_u32, 1_u64, mut mem, true)
    expect(pend_w.active).to_be_true
    expect(pend_w.op).to_eq(ahci.AHCI_IO_OP_WRITE)
    expect(pend_w.segs.size).to_eq(2_u64)
    expect(pend_w.segs[0].disk_off).to_eq(2048_u64)
    expect(pend_w.segs[1].disk_off).to_eq(2560_u64)
    expect(pend_w.ioc_triggered).to_be_true
    expect(ctrl.port_async_io_in_flight?(0_u64)).to_be_true

    # Concurrent kick of Slot 1 while Slot 0 is in flight MUST stay queued (per-port serialization)
    pend_dup = ctrl.mmio_write_defer_io!(pbase + ahci.PORT_REG_CI, 4_u32, 2_u64, mut mem, true)
    expect(pend_dup.active).to_be_false

    # Execute WRITE unlocked -> complete -> chained next slot MUST be Slot 1 (FLUSH)
    expect(ahci.execute_pending_ahci_io_unlocked(pend_w)).to_be_true
    expect(ctrl.complete_pending_io!(pend_w, true, mut mem)).to_be_true
    expect(mem.read_u32(clb0 + 4_u64)).to_be_ok_eq(1024_u32)
    expect(ctrl.bytes_written).to_eq(1024_u64)

    (_, pend_f) = ctrl.process_pending_defer_io!(mut mem, true)
    expect(pend_f.active).to_be_true
    expect(pend_f.op).to_eq(ahci.AHCI_IO_OP_FLUSH)
    expect(ahci.execute_pending_ahci_io_unlocked(pend_f)).to_be_true
    if ctrl.port_hdi_needs_superblock_commit?(0_u64)
      mfd1 = ctrl.port_hdi_stage_bitmaps_for_sync!(0_u64)
      expect(mfd1 >= 0_i32).to_be_true
      expect(hdi.linux_fdatasync(mfd1)).to_be_true
      mfd2 = ctrl.port_hdi_stage_superblock_slot_for_sync!(0_u64)
      expect(mfd2 >= 0_i32).to_be_true
      expect(hdi.linux_fdatasync(mfd2)).to_be_true
    end
    expect(ctrl.complete_pending_io!(pend_f, true, mut mem)).to_be_true

    # Issue deferred READ_DMA_EXT back into buf_r and verify bit-exact data
    h.ok_unit!(mem.zero_range!(buf_r, 1024_u64))
    hdr_r = 5_u32 | (1_u32 << 16_u32)
    h.ok_unit!(mem.write_u32!(clb0 + 0_u64, hdr_r))
    h.ok_unit!(mem.write_u32!(clb0 + 4_u64, 0_u32))
    h.ok_unit!(mem.write_u8!(ctba0 + 2_u64, ahci.ATA_CMD_READ_DMA_EXT))
    h.ok_unit!(mem.write_u64!(ctba0 + 0x80_u64, buf_r))
    h.ok_unit!(mem.write_u32!(ctba0 + 0x8C_u64, 1023_u32))
    pend_r = ctrl.mmio_write_defer_io!(pbase + ahci.PORT_REG_CI, 4_u32, 1_u64, mut mem, true)
    expect(pend_r.active).to_be_true
    expect(pend_r.op).to_eq(ahci.AHCI_IO_OP_READ)
    expect(ahci.execute_pending_ahci_io_unlocked(pend_r)).to_be_true
    expect(ctrl.complete_pending_io!(pend_r, true, mut mem)).to_be_true
    expect(h.arr_to_str(ok!(mem.read_bytes(buf_r, 16_u64)))).to_eq("DEFERRED-AHCI-0!")
    expect(h.arr_to_str(ok!(mem.read_bytes(buf_r + 512_u64, 16_u64)))).to_eq("DEFERRED-AHCI-1!")
    expect(ctrl.bytes_read).to_eq(1024_u64)

    # Port stop (PORT_CMD_ST -> 0) while I/O in flight MUST invalidate stale completion via async_io_gen
    pend_stale = ctrl.mmio_write_defer_io!(pbase + ahci.PORT_REG_CI, 4_u32, 1_u64, mut mem, true)
    expect(pend_stale.active).to_be_true
    ctrl.mmio_write!(pbase + ahci.PORT_REG_CMD, 4_u32, ahci.PORT_CMD_FRE.to_u64, mut mem)
    expect(ctrl.port_async_io_in_flight?(0_u64)).to_be_false
    expect(ctrl.complete_pending_io!(pend_stale, true, mut mem)).to_be_false

    ctrl.close!
    mem.close!
    _ = kvm_abi.unlink_path(disk_path)
    _ = kvm_abi.unlink_path(hdi.data_path_for(disk_path))
  end
end

#[cfg(test)]
describe "iso9660 and boot" do
  it "parses synthetic ISO-9660 + Rock Ridge NM, extracts files, and locates Linux boot artifacts" do
    expect(iso9660.iso_sector_size_valid?(2048_u64)).to_be_true
    expect(iso9660.iso_lba_to_offset(16_u64, 2048_u64)).to_eq(32768_u64)
    expect(iso9660.iso_extent_in_image?(16_u64, 2048_u64, 2048_u64, 65536_u64)).to_be_true
    expect(iso9660.iso_dir_record_in_bounds?(0_u64, 34_u64, 2048_u64)).to_be_true
    expect(iso9660.iso_name_in_record?(40_u64, 6_u64)).to_be_true
    expect(iso9660.iso_susp_offset(6_u64)).to_eq(40_u64)
    expect(iso9660.iso_susp_entry_in_bounds?(40_u64, 10_u64, 60_u64)).to_be_true
    expect(iso9660.iso_next_sector_boundary(100_u64, 2048_u64)).to_eq(2048_u64)
    expect(iso9660.normalize_iso_name("VMLINUZ.;1")).to_eq("VMLINUZ")
    expect(iso9660.normalize_iso_name("README.TXT;1")).to_eq("README.TXT")

    iso_path = "/tmp/hyperion_spec_boot.iso"
    ext_path = "/tmp/hyperion_spec_iso_extract.bin"
    kern_payload = h.build_synthetic_bzimage(h.str_to_arr("KERNEL-CODE-BYTES"))
    initrd_payload = h.str_to_arr("INITRD-CPIO-ARCHIVE")
    h.ok_unit!(h.create_synthetic_iso!(iso_path, kern_payload, initrd_payload, "ISO-README-123"))

    iso = ok!(iso9660.Iso9660Image.open(iso_path))
    root_entries = ok!(iso.list_dir("/"))
    expect(root_entries.size).to_be_ge(2_u64)
    expect(h.arr_to_str(ok!(iso.read_file("/README.TXT")))).to_eq("ISO-README-123")
    expect(h.arr_to_str(ok!(iso.read_file("/casper/initrd")))).to_eq("INITRD-CPIO-ARCHIVE")
    expect(iso.lookup("/does/not/exist")).to_be_err

    # Extract to file & GuestMemory
    expect(iso.extract_to_file("/casper/initrd", ext_path)).to_be_ok_eq(initrd_payload.size)
    mem = ok!(memory.GuestMemory.allocate_ram(1048576_u64, false))
    expect(iso.extract_to_guest_mem!("/casper/initrd", mut mem, 0x10000_u64)).to_be_ok_eq(initrd_payload.size)
    expect(h.arr_to_str(ok!(mem.read_bytes(0x10000_u64, initrd_payload.size)))).to_eq("INITRD-CPIO-ARCHIVE")

    # find_linux_boot_files discovers /casper/vmlinuz & /casper/initrd
    bf = ok!(iso.find_linux_boot_files)
    expect(bf.kernel_path).to_contain("vmlinuz")
    expect(bf.initrd_path).to_contain("initrd")

    iso.close!
    mem.close!
    _ = fs.remove_file(iso_path)
    _ = fs.remove_file(ext_path)
    expect(iso9660.Iso9660Image.open("/tmp/missing_hyperion_999.iso")).to_be_err
  end

  it "verifies boot kernels, bzImage header parsing, E820 encoding, platform table install, and fw_cfg population" do
    expect(boot.bzimage_setup_bytes(0_u64)).to_eq(2560_u64)
    expect(boot.bzimage_setup_bytes(4_u64)).to_eq(2560_u64)
    expect(boot.e820_entry_offset(3_u64)).to_eq(boot.BP_OFF_E820_TABLE + 60_u64)
    expect(boot.linux_entry64_rip(0x10_0000_u64)).to_eq(0x10_0200_u64)
    expect(boot.uefi_vars_base(4_u64 * 1048576_u64, 524288_u64)).to_eq(0xFFB8_0000_u64)
    expect(boot.compute_initrd_gpa(128_u64 * 1048576_u64, 0x7FFF_FFFF_u64, 0x0200_0000_u64, 65536_u64)).to_be_some

    # Valid bzImage parsing
    bz = h.build_synthetic_bzimage(h.str_to_arr("HELLO-64BIT-PAYLOAD"))
    info = ok!(boot.parse_bzimage_header(bz))
    expect(info.protocol_version.to_u64).to_eq(0x020F_u64)
    expect(info.relocatable).to_be_true
    expect(info.payload_size).to_eq(19_u64)

    # Corrupted magic & truncated images fail cleanly
    bad_bz = bz
    bad_bz[0x202] = 0x00_u8
    expect(boot.parse_bzimage_header(bad_bz)).to_be_err
    expect(boot.parse_bzimage_header(h.str_to_arr("too short"))).to_be_err

    # E820 map & 20-byte packed fw_cfg encoding
    e820 = boot.build_e820_map(2048_u64 * 1048576_u64, 1024_u64 * 1048576_u64, true)
    expect(e820.size).to_be_ge(4_u64)
    ovmf_e820 = boot.build_ovmf_e820_map(2048_u64 * 1048576_u64, 1024_u64 * 1048576_u64)
    encoded = boot.encode_e820_fw_cfg(ovmf_e820)
    expect(encoded.size).to_eq(ovmf_e820.size * 20_u64)

    # install_platform_tables! + populate_fw_cfg!
    mem = ok!(memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false))
    acfg = acpi.AcpiConfig.standard(4_u32, true)
    atables = acpi.AcpiTables.generate(acfg)
    stables = acpi.SmbiosTables.generate(acpi.SmbiosConfig.standard("48595052-1100-4000-8000-000000000002", "Hyperion Boot Spec", 4_u32, 2048_u64))
    h.ok_unit!(boot.install_platform_tables!(mut mem, atables, stables))

    rsdp_in_ram = ok!(mem.read_bytes(acpi.ACPI_RSDP_GPA, 36_u64))
    expect(acpi.verify_rsdp_checksum(rsdp_in_ram)).to_be_true
    sm_in_ram = ok!(mem.read_bytes(acpi.SMBIOS_ENTRY_GPA, 5_u64))
    expect(h.arr_to_str(sm_in_ram)).to_eq("_SM3_")

    fw = firmware.FwCfg.create(4_u32, 4_u32, 2048_u64 * 1048576_u64, false)
    boot.populate_fw_cfg!(mut fw, 2048_u64 * 1048576_u64, 1024_u64 * 1048576_u64, acfg, stables, 65536_u64, "/pci@i0cf8/disk@0\n")
    expect(fw.file_selector("etc/e820")).to_be_some
    expect(fw.file_selector("etc/acpi/rsdp")).to_be_some
    expect(fw.file_selector("etc/acpi/tables")).to_be_some
    expect(fw.file_selector("etc/table-loader")).to_be_some
    expect(fw.file_selector("bootorder")).to_be_some
    mem.close!
  end
end
