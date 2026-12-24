# Hyperion RSpec Suite — `firmware` (OVMF fw_cfg PIO/DMA + DebugCon) and `pflash` (CFI PFlash01)
#
# Covers:
#   - firmware: verified kernels, FwCfg PIO selectors, in-place file update, full 64-bit DMA engine
#               (SELECT+READ, SKIP+READ, WRITE rw/ro-ignore, OOB error), DebugCon 0x402 ring buffer
#   - pflash  : verified kernels, full CFI PFlash01 state machine (Read Array, Read ID 0x89/0x18,
#               CFI Query QRY, Status, Single Write, Buffered Write, Block Erase, disk persistence, RO guard)

module HyperionFirmwarePflashSpec

import std.test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.memory as memory
import src.firmware as firmware
import src.pflash as pflash
import hyperion_spec_helpers as h

def dma_exec_ok!(mut fw: firmware.FwCfg, gpa: UInt64, mut mem: memory.GuestMemory) -> firmware.FwCfgDmaResult
  match fw.dma_execute!(gpa, mut mem)
    when Ok(r) then r
    when Err(e)
      eputs("FAIL dma_execute!: #{e}")
      assert(false)
      firmware.FwCfgDmaResult.new(control: 0_u32, length: 0_u32, address: 0_u64, bytes_transferred: 0_u64, error: true)
  end
end

#[cfg(test)]
describe "firmware (fw_cfg & DebugCon)" do
  it "verifies fw_cfg kernels, PIO selectors, 64-bit DMA READ/SKIP/WRITE/RO/OOB, and DebugCon 0x402" do
    expect(firmware.fw_cfg_file_selector(0_u64)).to_eq(32_u64)
    expect(firmware.fw_cfg_selector_index(35_u64)).to_be_some_eq(3_u64)
    expect(firmware.fw_cfg_selector_index(31_u64)).to_be_none
    expect(firmware.fw_cfg_dir_size(3_u64)).to_eq(4_u64 + 3_u64 * 64_u64)
    expect(firmware.fw_cfg_dma_copy_len(10_u64, 50_u64, 30_u64)).to_eq(20_u64)
    expect(firmware.fw_cfg_dma_copy_len(40_u64, 50_u64, 30_u64)).to_eq(0_u64)
    expect(firmware.fw_cfg_dma_next_offset(10_u64, 20_u64)).to_eq(30_u64)
    expect(firmware.fw_cfg_dma_span_in_bounds?(0x1000_u64, 0x1000_u64)).to_be_true
    expect(firmware.fw_cfg_debugcon_next_pos(65535_u64, 65536_u64)).to_eq(0_u64)

    fw = firmware.FwCfg.create(4_u32, 8_u32, 2048_u64 * 1048576_u64, false)
    expect(fw.handles_port?(firmware.FW_CFG_PORT_SEL)).to_be_true
    expect(fw.handles_port?(firmware.FW_CFG_PORT_DATA)).to_be_true
    expect(fw.handles_port?(firmware.FW_CFG_PORT_DMA_HI)).to_be_true
    expect(fw.handles_port?(firmware.FW_CFG_PORT_DMA_LO)).to_be_true
    expect(fw.handles_port?(firmware.DEBUGCON_PORT)).to_be_true
    expect(fw.handles_port?(0x3F8_u16)).to_be_false

    expect(fw.pio_read!(firmware.FW_CFG_PORT_DMA_HI, 4_u8)).to_eq(firmware.FW_CFG_DMA_SIG_HI_LE)
    expect(fw.pio_read!(firmware.FW_CFG_PORT_DMA_LO, 4_u8)).to_eq(firmware.FW_CFG_DMA_SIG_LO_LE)
    expect(fw.pio_read!(firmware.DEBUGCON_PORT, 1_u8)).to_eq(firmware.DEBUGCON_READBACK.to_u32)

    fw.select!(firmware.FW_CFG_ID)
    expect(fw.pio_read!(firmware.FW_CFG_PORT_DATA, 1_u8)).to_eq(firmware.FW_CFG_VERSION_TRADITIONAL | firmware.FW_CFG_VERSION_DMA)
    fw.select!(firmware.FW_CFG_NB_CPUS)
    c0 = fw.pio_read!(firmware.FW_CFG_PORT_DATA, 1_u8)
    c1 = fw.pio_read!(firmware.FW_CFG_PORT_DATA, 1_u8)
    expect(c0 | (c1 << 8_u32)).to_eq(4_u32)

    sel_ro = fw.set_file_str!("etc/greeting", "HELLO-FW-CFG", false)
    sel_ro2 = fw.set_file_str!("etc/greeting", "HELLO-FW-CFG-V2", false)
    expect(sel_ro.to_u64).to_eq(sel_ro2.to_u64)
    sel_rw = fw.set_file_str!("etc/scratch", "00000000", true)
    _ = fw.set_pci_mmio64_mb!(65536_u64)
    expect(fw.file_selector("etc/greeting").unwrap.to_u64).to_eq(sel_ro.to_u64)
    expect(fw.file_selector("etc/missing")).to_be_none

    mem = match memory.GuestMemory.allocate_ram(1048576_u64, false)
      when Ok(m) then m
      when Err(_) then memory.GuestMemory.new_empty
    end
    dma_desc_gpa = 0x10000_u64
    dma_dst_gpa = 0x20000_u64
    desc_buf = Array[UInt8].new
    desc_buf.resize!(16_u64)

    # SELECT + READ via 0x514/0x518 big-endian PIO trigger
    ctl_read = (sel_ro.to_u32 << 16_u32) | firmware.FW_CFG_DMA_CTL_SELECT | firmware.FW_CFG_DMA_CTL_READ
    h.put_be_u32!(mut desc_buf, 0_u64, ctl_read)
    h.put_be_u32!(mut desc_buf, 4_u64, 15_u32)
    h.put_be_u64!(mut desc_buf, 8_u64, dma_dst_gpa)
    h.ok_unit!(mem.write_bytes!(dma_desc_gpa, desc_buf))

    lo_be = ((dma_desc_gpa & 0xFF_u64) << 24_u64) |
            (((dma_desc_gpa >> 8_u64) & 0xFF_u64) << 16_u64) |
            (((dma_desc_gpa >> 16_u64) & 0xFF_u64) << 8_u64) |
            ((dma_desc_gpa >> 24_u64) & 0xFF_u64)
    _ = fw.pio_write_with_mem!(firmware.FW_CFG_PORT_DMA_HI, 4_u8, 0_u32, mut mem).unwrap
    expect(fw.pio_write_with_mem!(firmware.FW_CFG_PORT_DMA_LO, 4_u8, lo_be.to_u32, mut mem)).to_be_ok_eq(true)
    expect(fw.dma_op_count).to_eq(1_u64)
    expect(mem.read_u32(dma_desc_gpa)).to_be_ok_eq(0_u32)
    expect(h.arr_to_str(mem.read_bytes(dma_dst_gpa, 15_u64).unwrap)).to_eq("HELLO-FW-CFG-V2")

    # SKIP(6) + READ(6) -> "FW-CFG"
    fw.select!(sel_ro)
    h.put_be_u32!(mut desc_buf, 0_u64, firmware.FW_CFG_DMA_CTL_SKIP)
    h.put_be_u32!(mut desc_buf, 4_u64, 6_u32)
    h.put_be_u64!(mut desc_buf, 8_u64, 0_u64)
    h.ok_unit!(mem.write_bytes!(dma_desc_gpa, desc_buf))
    _ = dma_exec_ok!(mut fw, dma_desc_gpa, mut mem)
    h.put_be_u32!(mut desc_buf, 0_u64, firmware.FW_CFG_DMA_CTL_READ)
    h.put_be_u32!(mut desc_buf, 4_u64, 6_u32)
    h.put_be_u64!(mut desc_buf, 8_u64, dma_dst_gpa + 64_u64)
    h.ok_unit!(mem.write_bytes!(dma_desc_gpa, desc_buf))
    _ = dma_exec_ok!(mut fw, dma_desc_gpa, mut mem)
    expect(h.arr_to_str(mem.read_bytes(dma_dst_gpa + 64_u64, 6_u64).unwrap)).to_eq("FW-CFG")

    # WRITE to writable file succeeds & reads back
    h.ok_unit!(mem.write_bytes!(dma_dst_gpa + 128_u64, h.str_to_arr("WRITTEN!")))
    h.put_be_u32!(mut desc_buf, 0_u64, (sel_rw.to_u32 << 16_u32) | firmware.FW_CFG_DMA_CTL_SELECT | firmware.FW_CFG_DMA_CTL_WRITE)
    h.put_be_u32!(mut desc_buf, 4_u64, 8_u32)
    h.put_be_u64!(mut desc_buf, 8_u64, dma_dst_gpa + 128_u64)
    h.ok_unit!(mem.write_bytes!(dma_desc_gpa, desc_buf))
    expect(dma_exec_ok!(mut fw, dma_desc_gpa, mut mem).error).to_be_false

    h.put_be_u32!(mut desc_buf, 0_u64, (sel_rw.to_u32 << 16_u32) | firmware.FW_CFG_DMA_CTL_SELECT | firmware.FW_CFG_DMA_CTL_READ)
    h.put_be_u64!(mut desc_buf, 8_u64, dma_dst_gpa + 192_u64)
    h.ok_unit!(mem.write_bytes!(dma_desc_gpa, desc_buf))
    _ = dma_exec_ok!(mut fw, dma_desc_gpa, mut mem)
    expect(h.arr_to_str(mem.read_bytes(dma_dst_gpa + 192_u64, 8_u64).unwrap)).to_eq("WRITTEN!")

    # WRITE to RO file leaves contents untouched; OOB guest address sets error=true
    h.put_be_u32!(mut desc_buf, 0_u64, (sel_ro.to_u32 << 16_u32) | firmware.FW_CFG_DMA_CTL_SELECT | firmware.FW_CFG_DMA_CTL_WRITE)
    h.put_be_u32!(mut desc_buf, 4_u64, 4_u32)
    h.put_be_u64!(mut desc_buf, 8_u64, dma_dst_gpa + 128_u64)
    h.ok_unit!(mem.write_bytes!(dma_desc_gpa, desc_buf))
    _ = dma_exec_ok!(mut fw, dma_desc_gpa, mut mem)
    h.put_be_u32!(mut desc_buf, 0_u64, (sel_ro.to_u32 << 16_u32) | firmware.FW_CFG_DMA_CTL_SELECT | firmware.FW_CFG_DMA_CTL_READ)
    h.put_be_u32!(mut desc_buf, 4_u64, 5_u32)
    h.put_be_u64!(mut desc_buf, 8_u64, dma_dst_gpa + 256_u64)
    h.ok_unit!(mem.write_bytes!(dma_desc_gpa, desc_buf))
    _ = dma_exec_ok!(mut fw, dma_desc_gpa, mut mem)
    expect(h.arr_to_str(mem.read_bytes(dma_dst_gpa + 256_u64, 5_u64).unwrap)).to_eq("HELLO")

    h.put_be_u32!(mut desc_buf, 0_u64, (sel_ro.to_u32 << 16_u32) | firmware.FW_CFG_DMA_CTL_SELECT | firmware.FW_CFG_DMA_CTL_READ)
    h.put_be_u32!(mut desc_buf, 4_u64, 4_u32)
    h.put_be_u64!(mut desc_buf, 8_u64, 0x5000_0000_u64)
    h.ok_unit!(mem.write_bytes!(dma_desc_gpa, desc_buf))
    expect(dma_exec_ok!(mut fw, dma_desc_gpa, mut mem).error).to_be_true

    # DebugCon 0x402
    _ = fw.pio_write!(firmware.DEBUGCON_PORT, 1_u8, 0x4F_u32)
    _ = fw.pio_write!(firmware.DEBUGCON_PORT, 1_u8, 0x56_u32)
    _ = fw.pio_write!(firmware.DEBUGCON_PORT, 1_u8, 0x4D_u32)
    _ = fw.pio_write!(firmware.DEBUGCON_PORT, 1_u8, 0x46_u32)
    expect(fw.debugcon_len).to_eq(4_u64)
    expect(fw.debugcon_log).to_eq("OVMF")
    mem.close!
  end
end

#[cfg(test)]
describe "pflash (CFI PFlash01)" do
  it "executes Read ID, CFI QRY, single/buffered writes, block erase, disk persistence, and RO guard" do
    expect(pflash.pflash_range_valid?(0_u64, 4096_u64, 8192_u64)).to_be_true
    expect(pflash.pflash_range_valid?(4096_u64, 4097_u64, 8192_u64)).to_be_false
    expect(pflash.pflash_sector_base_4k(4097_u64)).to_eq(4096_u64)
    expect(pflash.pflash_sector_base(8195_u64, 4096_u64)).to_eq(8192_u64)
    expect(pflash.pflash_sector_count(131072_u64, 4096_u64)).to_eq(32_u64)
    expect(pflash.pflash_addr_to_offset(0xFFC0_0100_u64, 4_u64, 0xFFC0_0000_u64, 8192_u64)).to_be_some_eq(0x100_u64)
    expect(pflash.pflash_addr_to_offset(0xFFC0_2000_u64, 4_u64, 0xFFC0_0000_u64, 8192_u64)).to_be_none

    pf_path = "/tmp/hyperion_spec_nvram.fd"
    _ = kvm_abi.unlink_path(pf_path)
    fd = kvm_abi.open_create_rw(pf_path, 0x1A4_i32)
    init_buf = Array[UInt8].new
    init_buf.resize!(16384_u64)
    for i in 0_u64...16384_u64
      init_buf[i] = 0xFF_u8
    end
    expect(kvm_abi.fd_write_bytes(fd, init_buf)).to_eq(0_i32)
    _ = kvm_abi.close_fd(fd)

    base = 0xFFFC_0000_u64
    pf = match pflash.PflashCfi01.open(base, pf_path, false)
      when Ok(p) then p
      when Err(_) then pflash.PflashCfi01.from_bytes(base, init_buf, false)
    end
    expect(pf.gpa).to_eq(base)
    expect(pf.size).to_eq(16384_u64)
    expect(pf.end_gpa).to_eq(base + 16384_u64)
    expect(pf.read_only?).to_be_false

    # Read ID (0x90) & CFI Query (0x98)
    pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_READ_ID.to_u64)
    expect(pf.mmio_read!(base + 0_u64, 1_u32)).to_eq(pflash.PFLASH_MFR_INTEL.to_u64)
    expect(pf.mmio_read!(base + 1_u64, 1_u32)).to_eq(pflash.PFLASH_DEV_ID.to_u64)

    pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_CFI_QUERY.to_u64)
    expect(pf.mmio_read!(base + 0x10_u64, 1_u32)).to_eq(0x51_u64) # 'Q'
    expect(pf.mmio_read!(base + 0x11_u64, 1_u32)).to_eq(0x52_u64) # 'R'
    expect(pf.mmio_read!(base + 0x12_u64, 1_u32)).to_eq(0x59_u64) # 'Y'

    # Single-word write (0x40)
    pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_SINGLE_WRITE.to_u64)
    pf.mmio_write!(base + 0x20_u64, 4_u32, 0xCAFE_BABE_u64)
    pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_READ_ARRAY.to_u64)
    expect(pf.mmio_read!(base + 0x20_u64, 4_u32)).to_eq(0xCAFE_BABE_u64)

    # Buffered write (0xE8 -> count-1=3 -> 4 bytes -> 0xD0)
    pf.mmio_write!(base + 0x100_u64, 1_u32, pflash.PFLASH_CMD_BUF_WRITE.to_u64)
    pf.mmio_write!(base + 0x100_u64, 1_u32, 3_u64)
    pf.mmio_write!(base + 0x100_u64, 1_u32, 0x48_u64)
    pf.mmio_write!(base + 0x101_u64, 1_u32, 0x59_u64)
    pf.mmio_write!(base + 0x102_u64, 1_u32, 0x50_u64)
    pf.mmio_write!(base + 0x103_u64, 1_u32, 0x52_u64)
    pf.mmio_write!(base + 0x100_u64, 1_u32, pflash.PFLASH_CMD_CONFIRM.to_u64)
    pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_READ_ARRAY.to_u64)
    expect(pf.mmio_read!(base + 0x100_u64, 4_u32)).to_eq(0x5250_5948_u64)

    # Block erase sector 1 (0x1000..0x1FFF) without touching sector 0
    pf.mmio_write!(base + 0x1000_u64, 1_u32, pflash.PFLASH_CMD_SINGLE_WRITE.to_u64)
    pf.mmio_write!(base + 0x1004_u64, 4_u32, 0x1234_5678_u64)
    pf.mmio_write!(base + 0x1000_u64, 1_u32, pflash.PFLASH_CMD_BLOCK_ERASE.to_u64)
    pf.mmio_write!(base + 0x1000_u64, 1_u32, pflash.PFLASH_CMD_CONFIRM.to_u64)
    pf.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_READ_ARRAY.to_u64)
    expect(pf.mmio_read!(base + 0x1004_u64, 4_u32)).to_eq(0xFFFF_FFFF_u64)
    expect(pf.mmio_read!(base + 0x20_u64, 4_u32)).to_eq(0xCAFE_BABE_u64)

    expect(pf.flush_all!).to_be_true
    pf.close!

    # Reopen RO and confirm persistence & write protection
    pf_ro = match pflash.PflashCfi01.open(base, pf_path, true)
      when Ok(p) then p
      when Err(_) then pflash.PflashCfi01.from_bytes(base, init_buf, true)
    end
    expect(pf_ro.read_only?).to_be_true
    expect(pf_ro.mmio_read!(base + 0x20_u64, 4_u32)).to_eq(0xCAFE_BABE_u64)
    expect(pf_ro.mmio_read!(base + 0x100_u64, 4_u32)).to_eq(0x5250_5948_u64)
    pf_ro.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_SINGLE_WRITE.to_u64)
    pf_ro.mmio_write!(base + 0x20_u64, 4_u32, 0_u64)
    pf_ro.mmio_write!(base, 1_u32, pflash.PFLASH_CMD_READ_ARRAY.to_u64)
    expect(pf_ro.mmio_read!(base + 0x20_u64, 4_u32)).to_eq(0xCAFE_BABE_u64)
    pf_ro.close!
    _ = fs.remove_file(pf_path)
  end
end
