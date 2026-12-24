# Hyperion RSpec Suite — `devices` and `hpet`
#
# Uses Demantoid RSpec BDD DSL + deterministic Clock.monotonic_ns stubs:
#   - devices: BCD 0..99, Serial16550 (8 regs, DLAB, THRE/RDA IRQs), CmosRtc (UTC/NMI/low+high RAM),
#              Ps2Controller, FastA20, ResetControl (0xCF9), AcpiPm (SCI W1C, S5, PM timer),
#              HyperionBootInfoPort (all keys + blob stream), HyperionFramebuffer, HyperionDeviceBus
#   - hpet   : verified kernels, 32/64-bit CAP_ID, deterministic Clock.monotonic_ns periodic/one-shot IRQs

module HyperionDevicesHpetSpec

import std.test
import src.devices as devices
import src.hpet as hpet
import src.acpi as acpi

#[cfg(test)]
describe "devices" do
  context "verified math kernels" do
    it "round-trips BCD 0..99 and checks S5 sleep, FB geometry, and PIO/MMIO bounds" do
      for n in 0_u64..99_u64
        expect(devices.from_bcd(devices.to_bcd(n))).to_eq(n)
      end

      expect(devices.acpi_pm_is_s5_sleep?(0x3400_u64)).to_be_true
      expect(devices.acpi_pm_is_s5_sleep?(0x1400_u64)).to_be_false
      expect(devices.acpi_pm_is_s5_sleep?(0x2000_u64)).to_be_false

      expect(devices.fb_stride_bytes(1920_u64)).to_eq(7680_u64)
      expect(devices.fb_buffer_bytes(1920_u64, 1080_u64)).to_eq(8_294_400_u64)
      expect(devices.fb_pixel_offset(10_u64, 2_u64, 100_u64, 50_u64)).to_eq(840_u64)
      expect(devices.fb_offset_in_bounds?(840_u64, 20000_u64)).to_be_true

      expect(devices.pio_region_valid?(0x3F8_u64, 8_u64)).to_be_true
      expect(devices.pio_contains_port?(0x3F8_u64, 8_u64, 0x3FF_u64)).to_be_true
      expect(devices.pio_contains_port?(0x3F8_u64, 8_u64, 0x400_u64)).to_be_false
      expect(devices.mmio_region_valid?(0xFED0_0000_u64, 0x400_u64)).to_be_true
      expect(devices.mmio_contains_addr?(0xFED0_0000_u64, 0x400_u64, 0xFED0_03FF_u64)).to_be_true
      expect(devices.regions_disjoint?(0x1000_u64, 0x1000_u64, 0x2000_u64, 0x1000_u64)).to_be_true
      expect(devices.regions_disjoint?(0x1000_u64, 0x1001_u64, 0x2000_u64, 0x1000_u64)).to_be_false
    end
  end

  context "Serial16550 UART" do
    it "handles all 8 registers, DLAB, THRE/RDA interrupts, RX FIFO, and FCR clear" do
      ser = devices.Serial16550.create(false, false)
      ser.io_write!(7_u16, 0xA5_u8)
      expect(ser.io_read!(7_u16)).to_eq(0xA5_u8)

      ser.io_write!(3_u16, 0x83_u8) # DLAB=1
      ser.io_write!(0_u16, 0x0C_u8)
      ser.io_write!(1_u16, 0x00_u8)
      expect(ser.io_read!(0_u16)).to_eq(0x0C_u8)
      expect(ser.io_read!(1_u16)).to_eq(0x00_u8)
      ser.io_write!(3_u16, 0x03_u8) # DLAB=0
      expect(ser.io_read!(3_u16)).to_eq(0x03_u8)

      ser.io_write!(4_u16, 0x0B_u8)
      expect(ser.io_read!(4_u16)).to_eq(0x0B_u8)
      expect((ser.io_read!(6_u16) & 0x30_u8) != 0_u8).to_be_true

      ser.io_write!(1_u16, 0x02_u8) # THRE enable
      ser.io_write!(0_u16, 0x41_u8) # 'A'
      expect(ser.irq_pending?).to_be_true
      expect(ser.io_read!(2_u16) & 0x0F_u8).to_eq(0x02_u8)
      ser.io_write!(0_u16, 0x42_u8) # 'B'
      expect(ser.output_string).to_eq("AB")
      expect(ser.output_bytes.size).to_eq(2_u64)
      ser.clear_output!
      expect(ser.output_string).to_eq("")

      ser.io_write!(1_u16, 0x01_u8) # RDA enable
      ser.push_input!("XYZ".as_bytes)
      expect(ser.rx_count).to_eq(3_u64)
      expect(ser.irq_pending?).to_be_true
      expect(ser.io_read!(2_u16) & 0x0F_u8).to_eq(0x04_u8)
      expect(ser.io_read!(0_u16)).to_eq(0x58_u8) # 'X'
      ser.io_write!(2_u16, 0x03_u8) # FCR reset RX FIFO
      expect(ser.rx_count).to_eq(0_u64)
      expect(ser.io_read!(0_u16)).to_eq(0_u8)
    end
  end

  context "CmosRtc, Ps2Controller, FastA20, ResetControl, AcpiPm, BootInfo, FB, and DeviceBus" do
    it "reports UTC CMOS RTC registers, NMI mask, and low/high >4 GiB extended RAM sizes" do
      cmos = devices.CmosRtc.create(2048_u64 * 1048576_u64, 4096_u64 * 1048576_u64)
      cmos.io_write!(devices.CMOS_ADDR_PORT, 0x8D_u8)
      expect(cmos.io_read!(devices.CMOS_DATA_PORT)).to_eq(0x80_u8)

      cmos.io_write!(devices.CMOS_ADDR_PORT, 0x34_u8)
      ext_lo = cmos.io_read!(devices.CMOS_DATA_PORT).to_u64
      cmos.io_write!(devices.CMOS_ADDR_PORT, 0x35_u8)
      ext_hi = cmos.io_read!(devices.CMOS_DATA_PORT).to_u64
      expect(ext_lo | (ext_hi << 8_u64)).to_eq((2048_u64 - 16_u64) * 16_u64)

      cmos.io_write!(devices.CMOS_ADDR_PORT, 0x5B_u8)
      hi0 = cmos.io_read!(devices.CMOS_DATA_PORT).to_u64
      cmos.io_write!(devices.CMOS_ADDR_PORT, 0x5C_u8)
      hi1 = cmos.io_read!(devices.CMOS_DATA_PORT).to_u64
      cmos.io_write!(devices.CMOS_ADDR_PORT, 0x5D_u8)
      hi2 = cmos.io_read!(devices.CMOS_DATA_PORT).to_u64
      expect(hi0 | (hi1 << 8_u64) | (hi2 << 16_u64)).to_eq(4096_u64 * 16_u64)
    end

    it "emulates PS/2 i8042 commands, XT make/break/0xE0 scancodes, FastA20, and 0xCF9 ResetControl" do
      ps2 = devices.Ps2Controller.create
      ps2.io_write!(devices.PS2_CMD_PORT, 0xAA_u8)
      expect(ps2.out_ready?).to_be_true
      expect(ps2.io_read!(devices.PS2_DATA_PORT)).to_eq(0x55_u8)
      ps2.io_write!(devices.PS2_CMD_PORT, 0xAB_u8)
      expect(ps2.io_read!(devices.PS2_DATA_PORT)).to_eq(0x00_u8)
      ps2.io_write!(devices.PS2_CMD_PORT, 0x60_u8)
      ps2.io_write!(devices.PS2_DATA_PORT, 0x45_u8)
      ps2.io_write!(devices.PS2_CMD_PORT, 0x20_u8)
      expect(ps2.io_read!(devices.PS2_DATA_PORT)).to_eq(0x45_u8)
      ps2.io_write!(devices.PS2_DATA_PORT, 0xFF_u8)
      expect(ps2.io_read!(devices.PS2_DATA_PORT)).to_eq(0xFA_u8)
      expect(ps2.io_read!(devices.PS2_DATA_PORT)).to_eq(0xAA_u8)

      ps2.clear_irq1!
      ps2.push_xt_scancode!(0xC8_u32, true)
      expect(ps2.irq1_pending?).to_be_true
      expect(ps2.io_read!(devices.PS2_DATA_PORT)).to_eq(0xE0_u8)
      expect(ps2.io_read!(devices.PS2_DATA_PORT)).to_eq(0x48_u8)
      ps2.push_xt_scancode!(0xC8_u32, false)
      expect(ps2.io_read!(devices.PS2_DATA_PORT)).to_eq(0xE0_u8)
      expect(ps2.io_read!(devices.PS2_DATA_PORT)).to_eq(0xC8_u8)

      expect(ps2.reset_requested).to_be_false
      ps2.io_write!(devices.PS2_CMD_PORT, 0xFE_u8)
      expect(ps2.reset_requested).to_be_true

      a20 = devices.FastA20.create
      a20.io_write!(0x02_u8)
      expect(a20.io_read).to_eq(0x02_u8)
      expect(a20.reset_requested).to_be_false
      a20.io_write!(0x03_u8)
      expect(a20.reset_requested).to_be_true

      rst = devices.ResetControl.create
      rst.io_write!(0x02_u8)
      expect(rst.reset_requested).to_be_false
      rst.io_write!(0x06_u8)
      expect(rst.reset_requested).to_be_true
      expect(rst.io_read).to_eq(0x06_u8)
    end

    it "handles AcpiPm SCI W1C, S5 poweroff, and deterministic 3.579545 MHz PM timer via Clock mock" do
      allow(Clock.monotonic_ns).to_return_sequence([1_000_000_000, 1_001_000_000, 2_000_000_000])
      pm = devices.AcpiPm.create
      pm.io_write!(acpi.ACPI_PM1A_EVT_BLK.to_u16 + 2_u16, 2_u8, 0x0100_u32)
      expect(pm.sci_pending?).to_be_false
      pm.trigger_power_button!
      expect(pm.sci_pending?).to_be_true
      pm.io_write!(acpi.ACPI_PM1A_EVT_BLK.to_u16, 2_u8, 0x0100_u32)
      expect(pm.sci_pending?).to_be_false

      t1 = pm.pm_timer_ticks
      t2 = pm.pm_timer_ticks
      expect(t2).to_be_gt(t1)
      expect(t2).to_be_le(0x00FF_FFFF_u32)

      pm.io_write!(acpi.ACPI_PM1A_CNT_BLK.to_u16, 2_u8, 0x2000_u32)
      expect(pm.poweroff_requested).to_be_false
      pm.io_write!(acpi.ACPI_PM1A_CNT_BLK.to_u16, 2_u8, 0x3400_u32)
      expect(pm.poweroff_requested).to_be_true
    end

    it "serves HyperionBootInfoPort selectors, HyperionFramebuffer MMIO, and HyperionDeviceBus routing/relocation" do
      bi = devices.HyperionBootInfoPort.create(8_u32, 3072_u64 * 1048576_u64, 5120_u64 * 1048576_u64, acpi.ACPI_RSDP_GPA, acpi.SMBIOS_ENTRY_GPA)
      bi.set_shm_device!(0x40_0000_0000_u64, 512_u64 * 1048576_u64, 77_u32)
      bi.set_boot_blob!("ABC")
      bi.io_write!(devices.HYPERION_INFO_PORT_SELECT, 4_u8, devices.HYPERION_KEY_ABI_VERSION)
      expect(bi.io_read!(devices.HYPERION_INFO_PORT_DATA, 4_u8)).to_eq(devices.HYPERION_BOOT_INFO_ABI_VER)
      bi.io_write!(devices.HYPERION_INFO_PORT_SELECT, 4_u8, devices.HYPERION_KEY_HIGH_RAM_HI)
      expect(bi.io_read!(devices.HYPERION_INFO_PORT_DATA, 4_u8)).to_eq(1_u32)
      bi.io_write!(devices.HYPERION_INFO_PORT_SELECT, 4_u8, devices.HYPERION_KEY_SHM_GPA_HI)
      expect(bi.io_read!(devices.HYPERION_INFO_PORT_DATA, 4_u8)).to_eq(0x40_u32)
      bi.io_write!(devices.HYPERION_INFO_PORT_SELECT, 4_u8, devices.HYPERION_KEY_BLOB_LEN)
      expect(bi.io_read!(devices.HYPERION_INFO_PORT_DATA, 4_u8)).to_eq(3_u32)
      expect(bi.io_read!(devices.HYPERION_INFO_PORT_BLOB, 1_u8)).to_eq(0x41_u32)
      expect(bi.io_read!(devices.HYPERION_INFO_PORT_BLOB, 1_u8)).to_eq(0x42_u32)
      expect(bi.io_read!(devices.HYPERION_INFO_PORT_BLOB, 1_u8)).to_eq(0x43_u32)
      expect(bi.io_read!(devices.HYPERION_INFO_PORT_BLOB, 1_u8)).to_eq(0_u32)

      fb = devices.HyperionFramebuffer.create(32_u32, 16_u32, devices.HYPERION_FB_CTRL_GPA, devices.HYPERION_FB_MEM_GPA)
      expect(fb.fb_size).to_eq(64_u64 * 64_u64 * 4_u64)
      expect(fb.ctrl_contains?(devices.HYPERION_FB_CTRL_GPA)).to_be_true
      expect(fb.fb_contains?(devices.HYPERION_FB_MEM_GPA)).to_be_true
      expect(fb.mmio_read(devices.HYPERION_FB_CTRL_GPA + 4_u64, 4_u32)).to_eq(devices.HYPERION_FB_VERSION.to_u64)
      expect(fb.mmio_read(devices.HYPERION_FB_CTRL_GPA + 8_u64, 4_u32)).to_eq(64_u64)
      expect(fb.pixel_at(999_u32, 999_u32)).to_eq(0_u32)
      fb.put_pixel!(999_u32, 999_u32, 0xFFFF_FFFF_u32)

      bus = devices.HyperionDeviceBus.standard_x86
      expect(bus.register_pio!("dup-com1", 0x3F8_u16, 4_u16, devices.DEV_KIND_CUSTOM, 1_u32)).to_be_err
      expect(bus.register_pio!("custom-pio", 0x700_u16, 4_u16, devices.DEV_KIND_CUSTOM, 7_u32)).to_be_ok
      match bus.lookup_pio(0x702_u16)
        when Some(r) then _ = expect(r.device_id).to_eq(7_u32)
        when None then _ = expect(false).to_be_true
      end
      expect(bus.lookup_pio(0x704_u16).none?).to_be_true

      expect(bus.register_mmio_disabled("reloc-dev", 0x1000_u64, devices.DEV_KIND_AHCI, 0_u32, 5_u8)).to_be_ok
      expect(bus.lookup_mmio(0xC400_0000_u64).none?).to_be_true
      expect(bus.relocate_mmio_u32!(devices.DEV_KIND_AHCI, 0_u32, 5_u8, 0xC400_0000_u64, true)).to_be_true
      expect(bus.lookup_mmio(0xC400_0010_u64).some?).to_be_true
      expect(bus.set_mmio_enabled!(devices.DEV_KIND_AHCI, 0_u32, 5_u8, false)).to_be_true
      expect(bus.lookup_mmio(0xC400_0010_u64).none?).to_be_true
      expect(bus.relocate_mmio_u32!(devices.DEV_KIND_AHCI, 0_u32, 5_u8, 0xC500_0000_u64, true)).to_be_true
      expect(bus.lookup_mmio(0xC500_0010_u64).some?).to_be_true
    end
  end
end

#[cfg(test)]
describe "hpet" do
  it "verifies HPET math kernels and 32/64-bit CAP_ID reads" do
    expect(hpet.hpet_ns_to_ticks(0_u64)).to_eq(0_u64)
    expect(hpet.hpet_ns_to_ticks(1000_u64)).to_eq(10_u64)
    expect(hpet.hpet_offset_valid?(0_u64, 8_u64)).to_be_true
    expect(hpet.hpet_offset_valid?(0x400_u64, 4_u64)).to_be_false
    expect(hpet.hpet_timer_index(0x100_u64)).to_be_some_eq(0_u64)
    expect(hpet.hpet_timer_index(0x120_u64)).to_be_some_eq(1_u64)
    expect(hpet.hpet_timer_index(0x140_u64)).to_be_some_eq(2_u64)
    expect(hpet.hpet_timer_index(0x0F0_u64)).to_be_none
    expect(hpet.hpet_timer_index(0x160_u64)).to_be_none
    expect(hpet.hpet_timer_reg_offset(0x128_u64)).to_eq(8_u64)

    hp = hpet.HpetDevice.create(hpet.HPET_MMIO_BASE)
    expect(hp.contains?(hpet.HPET_MMIO_BASE, 8_u64)).to_be_true
    expect(hp.contains?(hpet.HPET_MMIO_BASE + hpet.HPET_MMIO_SIZE, 4_u64)).to_be_false
    expect(hp.mmio_read(hpet.HPET_MMIO_BASE, 8_u32)).to_eq(hpet.HPET_CAP_ID_REG)
    expect(hp.mmio_read(hpet.HPET_MMIO_BASE, 4_u32)).to_eq(hpet.HPET_CAP_ID_LO)
    expect(hp.mmio_read(hpet.HPET_MMIO_BASE + 4_u64, 4_u32)).to_eq(hpet.HPET_CLK_PERIOD_FS)
  end

  it "fires deterministic periodic legacy IRQ 2 and clears W1C INT_STATUS using Clock.monotonic_ns sequence" do
    allow(Clock.monotonic_ns).to_return_sequence([1_000_000, 1_000_000, 1_050_000, 1_200_000])

    hp = hpet.HpetDevice.create(hpet.HPET_MMIO_BASE)
    hp.mmio_write!(hpet.HPET_MMIO_BASE + hpet.HPET_REG_MAIN_COUNTER, 8_u32, 5000_u64)
    expect(hp.main_counter).to_eq(5000_u64)

    t0_cfg = hpet.HPET_MMIO_BASE + 0x100_u64
    t0_cmp = hpet.HPET_MMIO_BASE + 0x108_u64
    hp.mmio_write!(t0_cfg, 8_u32, 0x4C_u64) # INT_ENB | PERIODIC | VAL_SET
    hp.mmio_write!(t0_cmp, 8_u32, 5200_u64)
    hp.mmio_write!(t0_cmp, 8_u32, 1000_u64)

    hp.mmio_write!(hpet.HPET_MMIO_BASE + hpet.HPET_REG_CONFIG, 8_u32, hpet.HPET_CFG_ENABLE | hpet.HPET_CFG_LEGACY_RT)
    expect(hp.enabled?).to_be_true
    expect(hp.legacy_replacement?).to_be_true

    irqs = hp.poll_pending_irqs!
    expect(irqs).to_have_len(1)
    expect(irqs[0]).to_eq(2_u32)

    hp.mmio_write!(hpet.HPET_MMIO_BASE + hpet.HPET_REG_INT_STATUS, 8_u32, 1_u64)
    expect(hp.mmio_read(hpet.HPET_MMIO_BASE + hpet.HPET_REG_INT_STATUS, 8_u32)).to_eq(0_u64)
    hp.mmio_write!(hpet.HPET_MMIO_BASE + hpet.HPET_REG_CONFIG, 8_u32, 0_u64)
    expect(hp.enabled?).to_be_false
  end
end
