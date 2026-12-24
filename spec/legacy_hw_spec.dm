# Hyperion Stage 2 RSpec Suite — TRAP-01 Legacy 90s Hardware Emulation (`legacy_hw`)
#
# Covers i440FX + PIIX3 + SeaBIOS, VENOM-immune 82077AA FDC, IDE/PIIX3 ATA,
# Intel e1000 NIC, Intel AC97 Audio, and cycle-safe Intel UHCI USB 1.1.

module HyperionLegacyHwSpec

import std.test
import src.legacy_hw as leg

#[cfg(test)]
describe "TRAP-01: i440FX + PIIX3 Chipset & SeaBIOS Legacy ROM Loader" do
  it "manages PAM0..PAM6 shadow RAM permissions and loads top-aligned SeaBIOS ROMs" do
    mut cs = leg.I440fxChipset.create
    expect(cs.vendor_id).to_eq(0x8086_u16)
    expect(cs.host_bridge_dev_id).to_eq(0x1237_u16)
    expect(cs.piix3_isa_dev_id).to_eq(0x7000_u16)

    expect(cs.write_pam!(0_u64, 0x31_u8).ok?).to_be_true
    expect(cs.shadow_readable?(0_u64, false)).to_be_true
    expect(cs.shadow_writable?(0_u64, false)).to_be_false
    expect(cs.shadow_readable?(0_u64, true)).to_be_true
    expect(cs.shadow_writable?(0_u64, true)).to_be_true
    expect(cs.write_pam!(7_u64, 0_u8).err?).to_be_true

    raw = Array[UInt8].new
    raw.resize!(131072_u64) # 128 KiB -> loaded at 0xE0000..0xFFFFF
    raw[131072_u64 - 16_u64] = 0xEA_u8 # Far jump at reset vector 0xFFFF0
    bios = leg.SeaBiosImage.load(raw).unwrap
    expect(bios.load_base).to_eq(0x000E_0000_u64)
    expect(bios.has_reset_jump).to_be_true
    expect(bios.read_byte(0x000F_FFF0_u64).unwrap).to_eq(0xEA_u8)

    bad = Array[UInt8].new
    bad.resize!(1024_u64)
    expect(leg.SeaBiosImage.load(bad).err?).to_be_true
  end
end

#[cfg(test)]
describe "TRAP-01: 82077AA Floppy Disk Controller (VENOM-Immune)" do
  it "handles FDC VERSION/RECALIBRATE/SENSE_INT, CHS->LBA math, and blocks VENOM FIFO overflows" do
    mut fdc = leg.FloppyController.create_144m
    expect(fdc.chs_to_lba(0_u64, 0_u64, 1_u64).unwrap).to_eq(0_u64)
    expect(fdc.chs_to_lba(1_u64, 1_u64, 18_u64).unwrap).to_eq(71_u64)
    expect(fdc.chs_to_lba(80_u64, 0_u64, 1_u64).err?).to_be_true

    # VERSION command -> 0x90 (82077AA)
    expect(fdc.pio_write!(leg.FDC_PORT_FIFO, leg.FDC_CMD_VERSION).ok?).to_be_true
    expect(fdc.pio_read(leg.FDC_PORT_FIFO)).to_eq(0x90_u8)

    # RECALIBRATE + SENSE_INT
    expect(fdc.pio_write!(leg.FDC_PORT_FIFO, leg.FDC_CMD_RECALIBRATE).ok?).to_be_true
    expect(fdc.pio_write!(leg.FDC_PORT_FIFO, 0_u8).ok?).to_be_true
    expect(fdc.irq_pending).to_be_true
    expect(fdc.pio_write!(leg.FDC_PORT_FIFO, leg.FDC_CMD_SENSE_INT).ok?).to_be_true
    expect(fdc.pio_read(leg.FDC_PORT_FIFO)).to_eq(0x20_u8)
    expect(fdc.pio_read(leg.FDC_PORT_FIFO)).to_eq(0_u8)
    expect(fdc.irq_pending).to_be_false

    # VENOM-class FIFO flood (>16 bytes) must be cleanly rejected
    i = 0_u64
    while i < 16_u64
      expect(fdc.pio_write!(leg.FDC_PORT_FIFO, 0x1F_u8).ok?).to_be_true
      i += 1_u64
    end
    expect(fdc.pio_write!(leg.FDC_PORT_FIFO, 0x1F_u8).err?).to_be_true
    expect(fdc.overflow_rejects).to_eq(1_u64)
  end
end

#[cfg(test)]
describe "TRAP-01: IDE / PIIX3 ATA Primary/Secondary PIO Controller" do
  it "executes IDENTIFY DEVICE and LBA28 sector write + readback" do
    mut ide = leg.IdeAtaController.create(16_u64, true)
    ide.write_reg!(7_u16, leg.ATA_CMD_IDENTIFY)
    w0 = ide.read_data_u16!
    expect(w0).to_eq(0x0040_u16)

    # Write 1 sector at LBA 3
    ide.write_reg!(2_u16, 1_u8)
    ide.write_reg!(3_u16, 3_u8)
    ide.write_reg!(4_u16, 0_u8)
    ide.write_reg!(5_u16, 0_u8)
    ide.write_reg!(6_u16, 0xE0_u8)
    ide.write_reg!(7_u16, leg.ATA_CMD_WRITE_SECTORS)
    w = 0_u64
    while w < 256_u64
      ide.write_data_u16!((0xA500_u64 + w).to_u16)
      w += 1_u64
    end

    # Read back LBA 3
    ide.write_reg!(7_u16, leg.ATA_CMD_READ_SECTORS)
    expect(ide.read_data_u16!).to_eq(0xA500_u16)
    expect(ide.read_data_u16!).to_eq(0xA501_u16)

    # Out-of-bounds LBA sets ERR
    ide.write_reg!(3_u16, 99_u8)
    ide.write_reg!(7_u16, leg.ATA_CMD_READ_SECTORS)
    expect((ide.status & leg.ATA_SR_ERR) != 0_u8).to_be_true
  end
end

#[cfg(test)]
describe "TRAP-01: Intel e1000 NIC, AC97 Audio & UHCI USB 1.1" do
  it "drives e1000 MMIO TX/RX descriptor rings and ICR read-to-clear interrupts" do
    mut nic = leg.E1000Nic.create
    nic.mmio_write32!(leg.E1000_REG_IMS, leg.E1000_ICR_TXDW | leg.E1000_ICR_RXT0)
    nic.mmio_write32!(leg.E1000_REG_TDLEN, 256_u32) # 16 descriptors
    nic.mmio_write32!(leg.E1000_REG_TCTL, 0x02_u32)
    nic.mmio_write32!(leg.E1000_REG_TDT, 3_u32)
    expect(nic.tx_packets).to_eq(3_u64)
    expect(nic.irq_asserted?).to_be_true
    expect((nic.mmio_read32!(leg.E1000_REG_ICR) & leg.E1000_ICR_TXDW) != 0_u32).to_be_true
    expect(nic.irq_asserted?).to_be_false

    nic.mmio_write32!(leg.E1000_REG_RDLEN, 256_u32)
    nic.mmio_write32!(leg.E1000_REG_RCTL, 0x02_u32)
    nic.mmio_write32!(leg.E1000_REG_RDT, 2_u32)
    expect(nic.deliver_rx_packet!).to_be_true
    expect(nic.rx_packets).to_eq(1_u64)
    expect(nic.irq_asserted?).to_be_true
  end

  it "steps AC97 32-entry BDL audio playback ring and raises BCIS/LVBCI" do
    mut ac = leg.Ac97Controller.create
    expect(ac.set_bdl_entry!(0_u8, 0x1000_0000_u32, 1024_u16, true).ok?).to_be_true
    expect(ac.set_bdl_entry!(1_u8, 0x1000_1000_u32, 1024_u16, true).ok?).to_be_true
    expect(ac.set_bdl_entry!(32_u8, 0_u32, 0_u16, false).err?).to_be_true

    ac.start_playback!(1_u8)
    expect(ac.step_playback!).to_be_true
    expect(ac.po_civ).to_eq(1_u8)
    expect(ac.step_playback!).to_be_true
    expect(ac.buffers_played).to_eq(2_u64)
    expect((ac.po_sr & 0x0008_u16) != 0_u16).to_be_true # BCIS
    expect((ac.po_sr & 0x0001_u16) != 0_u16).to_be_true # DCH halted after LVI
  end

  it "executes UHCI TD chains and aborts malicious cyclic TD graphs within verified step limit" do
    mut uhci = leg.UhciController.create
    uhci.run!
    tds = [
      leg.UhciTd.new(link_idx: 1_i32, active: true, pid: 0x2D_u8, max_len: 8_u16),
      leg.UhciTd.new(link_idx: -1_i32, active: true, pid: 0x69_u8, max_len: 64_u16)
    ]
    expect(uhci.execute_frame_chain!(tds, 0_i32).unwrap).to_eq(2_u64)
    expect(uhci.tds_executed).to_eq(2_u64)
    expect(uhci.frnum).to_eq(1_u16)

    # Cyclic TD chain (0 -> 1 -> 0) must be aborted cleanly
    cyclic = [
      leg.UhciTd.new(link_idx: 1_i32, active: true, pid: 0x69_u8, max_len: 8_u16),
      leg.UhciTd.new(link_idx: 0_i32, active: true, pid: 0x69_u8, max_len: 8_u16)
    ]
    expect(uhci.execute_frame_chain!(cyclic, 0_i32, 16_u64).err?).to_be_true
    expect(uhci.cycle_aborts).to_eq(1_u64)
  end
end
