# Hyperion — Pure Demantoid Platform Devices & Hyperion Native Protocols
#
# Zero QEMU, zero custom C files.
# Standard x86-64 platform hardware + Hyperion's OWN clean native protocols:
# - Serial16550 (COM1 0x3F8..0x3FF, IRQ 4)
# - CmosRtc (0x70..0x71, IRQ 8, host UTC via kvm_abi.utc_now + CMOS RAM size regs)
# - Ps2Controller (0x60/0x64), FastA20 (0x92), ResetControl (0xCF9)
# - AcpiPm (0x600..0x60F: PM1a S5 clean poweroff + 3.579545 MHz PM timer)
# - HyperionBootInfoPort (0x520..0x52F: Hyperion native firmware/guest metadata protocol, zero QEMU fw_cfg!)
# - HyperionFramebuffer (clean native linear RGBX framebuffer MMIO + control registers)

module HyperionDevices

import kvm_abi

# ============================================================================
# Port & MMIO Constants
# ============================================================================

pub const COM1_BASE_PORT: UInt16 = 0x03F8_u16
pub const COM1_END_PORT: UInt16 = 0x03FF_u16
pub const COM1_IRQ: UInt32 = 4_u32

pub const CMOS_ADDR_PORT: UInt16 = 0x0070_u16
pub const CMOS_DATA_PORT: UInt16 = 0x0071_u16
pub const CMOS_RTC_IRQ: UInt32 = 8_u32

pub const PS2_DATA_PORT: UInt16 = 0x0060_u16
pub const PS2_CMD_PORT: UInt16 = 0x0064_u16
pub const FAST_A20_PORT: UInt16 = 0x0092_u16
pub const RESET_CTRL_PORT: UInt16 = 0x0CF9_u16

pub const ACPI_PM_BASE_PORT: UInt16 = 0x0600_u16
pub const ACPI_PM_END_PORT: UInt16 = 0x060F_u16

# Hyperion Native Boot Info & Hypervisor Discovery Port (0x520..0x52F, ZERO QEMU fw_cfg!)
pub const HYPERION_BOOT_INFO_BASE: UInt16 = 0x0520_u16
pub const HYPERION_BOOT_INFO_END: UInt16 = 0x052F_u16
pub const HYPERION_BOOT_INFO_MAGIC: UInt32 = 0x48595052_u32   # "HYPR" little-endian
pub const HYPERION_BOOT_INFO_ABI_VER: UInt32 = 0x00010000_u32 # v1.0

pub const HYPERION_INFO_PORT_MAGIC: UInt16 = 0x0520_u16
pub const HYPERION_INFO_PORT_SELECT: UInt16 = 0x0524_u16
pub const HYPERION_INFO_PORT_DATA: UInt16 = 0x0528_u16
pub const HYPERION_INFO_PORT_DEBUGCON: UInt16 = 0x052C_u16
pub const HYPERION_INFO_PORT_BLOB: UInt16 = 0x052D_u16

# Hyperion Boot Info Selector Keys
pub const HYPERION_KEY_ABI_VERSION: UInt32 = 0_u32
pub const HYPERION_KEY_VCPU_COUNT: UInt32 = 1_u32
pub const HYPERION_KEY_LOW_RAM_LO: UInt32 = 2_u32
pub const HYPERION_KEY_LOW_RAM_HI: UInt32 = 3_u32
pub const HYPERION_KEY_HIGH_RAM_LO: UInt32 = 4_u32
pub const HYPERION_KEY_HIGH_RAM_HI: UInt32 = 5_u32
pub const HYPERION_KEY_ACPI_RSDP_LO: UInt32 = 6_u32
pub const HYPERION_KEY_ACPI_RSDP_HI: UInt32 = 7_u32
pub const HYPERION_KEY_SMBIOS_LO: UInt32 = 8_u32
pub const HYPERION_KEY_SMBIOS_HI: UInt32 = 9_u32
pub const HYPERION_KEY_ECAM_LO: UInt32 = 10_u32
pub const HYPERION_KEY_ECAM_HI: UInt32 = 11_u32
pub const HYPERION_KEY_FB_GPA_LO: UInt32 = 12_u32
pub const HYPERION_KEY_FB_GPA_HI: UInt32 = 13_u32
pub const HYPERION_KEY_FB_WIDTH: UInt32 = 14_u32
pub const HYPERION_KEY_FB_HEIGHT: UInt32 = 15_u32
pub const HYPERION_KEY_FEATURES: UInt32 = 16_u32
pub const HYPERION_KEY_SHM_GPA_LO: UInt32 = 17_u32
pub const HYPERION_KEY_SHM_GPA_HI: UInt32 = 18_u32
pub const HYPERION_KEY_SHM_SIZE_LO: UInt32 = 19_u32
pub const HYPERION_KEY_SHM_SIZE_HI: UInt32 = 20_u32
pub const HYPERION_KEY_VSOCK_CID: UInt32 = 21_u32
pub const HYPERION_KEY_BLOB_LEN: UInt32 = 22_u32

# Hyperion Feature Flags
pub const HYPERION_FEAT_ACPI: UInt32 = 1_u32
pub const HYPERION_FEAT_SMBIOS: UInt32 = 2_u32
pub const HYPERION_FEAT_TPM2: UInt32 = 4_u32
pub const HYPERION_FEAT_UEFI: UInt32 = 8_u32
pub const HYPERION_FEAT_IVSHMEM: UInt32 = 16_u32
pub const HYPERION_FEAT_HYPERV: UInt32 = 32_u32

# Hyperion Native Framebuffer Default Addresses & Magic (above 3 GiB LOW_RAM_MAX 0xC000_0000)
pub const HYPERION_FB_CTRL_GPA: UInt64 = 0xD800_0000_u64
pub const HYPERION_FB_MEM_GPA: UInt64 = 0xD810_0000_u64
pub const HYPERION_FB_MAGIC: UInt32 = 0x48464230_u32 # "HFB0"
pub const HYPERION_FB_VERSION: UInt32 = 0x00010000_u32

# Extensible Modular HyperionDeviceBus Handler Kind IDs
pub const DEV_KIND_SERIAL: UInt32 = 1_u32
pub const DEV_KIND_CMOS_RTC: UInt32 = 2_u32
pub const DEV_KIND_PS2: UInt32 = 3_u32
pub const DEV_KIND_FAST_A20: UInt32 = 4_u32
pub const DEV_KIND_RESET_CTRL: UInt32 = 5_u32
pub const DEV_KIND_ACPI_PM: UInt32 = 6_u32
pub const DEV_KIND_BOOT_INFO: UInt32 = 7_u32
pub const DEV_KIND_PCI_LEGACY: UInt32 = 8_u32
pub const DEV_KIND_PCI_ECAM: UInt32 = 9_u32
pub const DEV_KIND_TPM_CRB: UInt32 = 10_u32
pub const DEV_KIND_FRAMEBUFFER: UInt32 = 11_u32
pub const DEV_KIND_IVSHMEM: UInt32 = 12_u32
pub const DEV_KIND_VIRTIO_MMIO: UInt32 = 13_u32
pub const DEV_KIND_MSIX_TABLE: UInt32 = 14_u32
pub const DEV_KIND_BOCHS_VBE: UInt32 = 15_u32
pub const DEV_KIND_FW_CFG: UInt32 = 16_u32
pub const DEV_KIND_PFLASH: UInt32 = 17_u32
pub const DEV_KIND_HPET: UInt32 = 18_u32
pub const DEV_KIND_AHCI: UInt32 = 19_u32
pub const DEV_KIND_VIRTIO_VSOCK: UInt32 = 20_u32
pub const DEV_KIND_HDA: UInt32 = 21_u32
pub const DEV_KIND_XHCI: UInt32 = 22_u32
pub const DEV_KIND_CUSTOM_GPU: UInt32 = 0x1000_u32
pub const DEV_KIND_CUSTOM: UInt32 = 0x2000_u32

# ============================================================================
# Formally Verified Platform Device Kernels
# ============================================================================

pub verified total def to_bcd(val: UInt64) -> res: UInt64
  requires val <= 99
  ensures  res <= 153
  ensures  (res / 16) == (val / 10)
  ensures  (res % 16) == (val % 10)

  (val / 10) * 16 + (val % 10)
end

pub verified total def from_bcd(bcd: UInt64) -> res: UInt64
  requires (bcd / 16) <= 9 && (bcd % 16) <= 9
  ensures  res <= 99
  ensures  res == (bcd / 16) * 10 + (bcd % 16)

  (bcd / 16) * 10 + (bcd % 16)
end

pub verified total def acpi_pm_is_s5_sleep?(pm1_cnt: UInt64) -> res: Bool
  requires pm1_cnt <= 65535
  ensures  res == ((((pm1_cnt / 8192) % 2) == 1) && (((pm1_cnt / 1024) % 8) == 5))

  slp_en = (pm1_cnt / 8192) % 2
  slp_typ = (pm1_cnt / 1024) % 8
  slp_en == 1 && slp_typ == 5
end

pub verified total def fb_stride_bytes(width: UInt64) -> res: UInt64
  requires width >= 1 && width <= 7680
  ensures  res == width * 4 && res <= 30720

  width * 4
end

pub verified total def fb_buffer_bytes(width: UInt64, height: UInt64) -> res: UInt64
  requires width >= 1 && width <= 7680 && height >= 1 && height <= 4320
  ensures  res == width * height * 4 && (res % 4) == 0

  width * height * 4
end

pub verified total def fb_pixel_offset(x: UInt64, y: UInt64, width: UInt64, height: UInt64) -> res: UInt64
  requires width >= 1 && width <= 7680 && height >= 1 && height <= 4320
  requires x < width && y < height
  ensures  res == (y * width + x) * 4 && (res % 4) == 0

  (y * width + x) * 4
end

pub verified total def fb_offset_in_bounds?(off: UInt64, total: UInt64) -> res: Bool
  requires total <= 132710400
  ensures  res == (off <= total && total - off >= 4)

  off <= total && total - off >= 4
end

pub verified total def pio_region_valid?(base: UInt64, len: UInt64) -> res: Bool
  requires base <= 65535 && len <= 65536
  ensures  res == (len > 0 && base + len <= 65536)

  len > 0 && base + len <= 65536
end

pub verified total def pio_contains_port?(base: UInt64, len: UInt64, port: UInt64) -> res: Bool
  requires len > 0 && base <= 65535 && len <= 65536 && base + len <= 65536
  ensures  res == (port >= base && port < base + len)

  port >= base && port < base + len
end

pub verified total def mmio_region_valid?(base: UInt64, size: UInt64) -> res: Bool
  ensures res == (size > 0 && base <= UInt64::MAX - size)

  size > 0 && base <= UInt64::MAX - size
end

pub verified total def mmio_contains_addr?(base: UInt64, size: UInt64, addr: UInt64) -> res: Bool
  requires size > 0 && base <= UInt64::MAX - size
  ensures  res == (addr >= base && addr < base + size)

  addr >= base && addr < base + size
end

pub verified total def regions_disjoint?(a_base: UInt64, a_size: UInt64, b_base: UInt64, b_size: UInt64) -> res: Bool
  requires a_size > 0 && b_size > 0
  requires a_base <= UInt64::MAX - a_size && b_base <= UInt64::MAX - b_size
  ensures  res == (a_base + a_size <= b_base || b_base + b_size <= a_base)

  a_base + a_size <= b_base || b_base + b_size <= a_base
end

# ============================================================================
# 1. Serial16550 (COM1 0x3F8..0x3FF, IRQ 4)
# ============================================================================

pub struct Serial16550
  rx_fifo: Array[UInt8]
  rx_head: UInt64
  tx_output: Array[UInt8]
  mirror_line: Array[UInt8]
  ier: UInt8
  fcr: UInt8
  lcr: UInt8
  mcr: UInt8
  scr: UInt8
  dll: UInt8
  dlh: UInt8
  thre_pending: Bool
  mirror_stdout: Bool
  live_stdout: Bool
end

impl Serial16550
  pub def create(mirror_stdout: Bool = false, live_stdout: Bool = false) -> Serial16550
    Serial16550.new(
      rx_fifo: Array[UInt8].new,
      rx_head: 0_u64,
      tx_output: Array[UInt8].new,
      mirror_line: Array[UInt8].new,
      ier: 0_u8,
      fcr: 0_u8,
      lcr: 0x03_u8, # 8N1
      mcr: 0_u8,
      scr: 0_u8,
      dll: 0x0C_u8, # 9600 baud divisor
      dlh: 0x00_u8,
      thre_pending: false,
      mirror_stdout: mirror_stdout,
      live_stdout: live_stdout
    )
  end

  pub def set_live_stdout!(enabled: Bool)
    @live_stdout = enabled
  end

  pub def rx_available? -> Bool
    @rx_head < @rx_fifo.size
  end

  pub def rx_count -> UInt64
    if @rx_head < @rx_fifo.size then @rx_fifo.size - @rx_head else 0_u64 end
  end

  pub def push_input_byte!(b: UInt8)
    @rx_fifo.push!(b)
  end

  pub def push_input!(data: Bytes)
    i = 0_u64
    while i < data.size
      @rx_fifo.push!(data[i])
      i += 1_u64
    end
  end

  # Push host interactive terminal keystrokes into COM1 RX FIFO; returns true if IRQ 4 should fire
  pub def push_rx_bytes!(data: Array[UInt8]) -> Bool
    i = 0_u64
    while i < data.size
      @rx_fifo.push!(data[i])
      i += 1_u64
    end
    irq_pending?
  end

  # Unbuffered single-byte live write directly to stdout fd 1 (for interactive TUI / shell)
  pub def write_tx_raw!(b: UInt8)
    one = Array[UInt8].new
    one.push!(b)
    _ = kvm_abi.fd_write_bytes(1_i32, one)
  end

  pub def irq_pending? -> Bool
    rx_irq = rx_available? && ((@ier & 0x01_u8) != 0_u8)
    tx_irq = @thre_pending && ((@ier & 0x02_u8) != 0_u8)
    rx_irq || tx_irq
  end

  pub def io_read!(offset: UInt16) -> UInt8
    dlab = (@lcr & 0x80_u8) != 0_u8
    off = offset & 7_u16
    if off == 0_u16
      if dlab
        @dll
      elsif rx_available?
        b = @rx_fifo[@rx_head]
        @rx_head += 1_u64
        if @rx_head >= @rx_fifo.size
          @rx_fifo.resize!(0_u64)
          @rx_head = 0_u64
        end
        b
      else
        0_u8
      end
    elsif off == 1_u16
      if dlab then @dlh else @ier end
    elsif off == 2_u16
      # IIR: bits 7:6 = FIFO enabled, bits 3:0 = interrupt ID
      fifo_bits: UInt8 = if (@fcr & 0x01_u8) != 0_u8 then 0xC0_u8 else 0x00_u8 end
      if rx_available? && ((@ier & 0x01_u8) != 0_u8)
        fifo_bits | 0x04_u8
      elsif @thre_pending && ((@ier & 0x02_u8) != 0_u8)
        @thre_pending = false
        fifo_bits | 0x02_u8
      else
        fifo_bits | 0x01_u8
      end
    elsif off == 3_u16
      @lcr
    elsif off == 4_u16
      @mcr
    elsif off == 5_u16
      # LSR: THRE (0x20) | TEMT (0x40) | optional DR (0x01)
      dr: UInt8 = if rx_available? then 0x01_u8 else 0x00_u8 end
      0x60_u8 | dr
    elsif off == 6_u16
      # MSR: DCD | DSR | CTS
      0xB0_u8
    else
      @scr
    end
  end

  pub def io_write!(offset: UInt16, val: UInt8)
    dlab = (@lcr & 0x80_u8) != 0_u8
    off = offset & 7_u16
    if off == 0_u16
      if dlab
        @dll = val
      elsif (@mcr & 0x10_u8) != 0_u8
        # Loopback mode
        @rx_fifo.push!(val)
      else
        @tx_output.push!(val)
        @thre_pending = true
        if @live_stdout
          write_tx_raw!(val)
        elsif @mirror_stdout
          if val == 10_u8
            flush_mirror!
          elsif val != 13_u8
            @mirror_line.push!(val)
          end
        end
      end
    elsif off == 1_u16
      if dlab
        @dlh = val
      else
        @ier = val & 0x0F_u8
        if (@ier & 0x02_u8) != 0_u8
          @thre_pending = true
        end
      end
    elsif off == 2_u16
      @fcr = val
      if (val & 0x02_u8) != 0_u8
        @rx_fifo.resize!(0_u64)
        @rx_head = 0_u64
      end
    elsif off == 3_u16
      @lcr = val
    elsif off == 4_u16
      @mcr = val & 0x1F_u8
    elsif off == 7_u16
      @scr = val
    end
  end

  pub def output_bytes -> Array[UInt8]
    out = Array[UInt8].new
    i = 0_u64
    while i < @tx_output.size
      out.push!(@tx_output[i])
      i += 1_u64
    end
    out
  end

  pub def output_string -> String
    mut sb = String.new
    i = 0_u64
    while i < @tx_output.size
      sb.push_byte!(@tx_output[i])
      i += 1_u64
    end
    sb
  end

  pub def flush_mirror!
    return if @mirror_line.size == 0_u64
    mut sb = String.new
    i = 0_u64
    while i < @mirror_line.size
      sb.push_byte!(@mirror_line[i])
      i += 1_u64
    end
    puts sb
    @mirror_line.resize!(0_u64)
  end

  pub def clear_output!
    @tx_output.resize!(0_u64)
    @mirror_line.resize!(0_u64)
  end
end

# ============================================================================
# 2. CmosRtc (MC146818 0x70..0x71, IRQ 8, Host UTC Time + CMOS RAM Sizing)
# ============================================================================

pub struct CmosRtc
  index: UInt8
  nmi_disabled: Bool
  cmos: Array[UInt8]
end

impl CmosRtc
  pub def create(low_ram_bytes: UInt64, high_ram_bytes: UInt64 = 0_u64) -> CmosRtc
    ram = Array[UInt8].new
    ram.resize!(128_u64)

    # Status A (0x0A): 32.768 kHz timebase, UIP=0
    ram[0x0A] = 0x26_u8
    # Status B (0x0B): 24-hour mode (bit 1), BCD mode (bit 2 = 0)
    ram[0x0B] = 0x02_u8
    # Status C (0x0C): no pending IRQ flags
    ram[0x0C] = 0x00_u8
    # Status D (0x0D): VRT=1 (battery / valid RAM & time)
    ram[0x0D] = 0x80_u8
    # Equipment byte (0x14): FPU + display
    ram[0x14] = 0x02_u8

    # Base memory (0x15..0x16): 640 KiB = 0x0280
    ram[0x15] = 0x80_u8
    ram[0x16] = 0x02_u8

    # Extended memory above 1 MiB in KiB (0x17..0x18 & 0x30..0x31), capped at 65535 KiB
    ext_kib = if low_ram_bytes > 1048576_u64
      k = (low_ram_bytes - 1048576_u64) / 1024_u64
      if k > 65535_u64 then 65535_u64 else k end
    else
      0_u64
    end
    ram[0x17] = (ext_kib & 0xFF_u64).to_u8
    ram[0x18] = ((ext_kib >> 8_u64) & 0xFF_u64).to_u8
    ram[0x30] = ram[0x17]
    ram[0x31] = ram[0x18]

    # Memory above 16 MiB in 64 KiB blocks (0x34..0x35)
    above16 = if low_ram_bytes > 16777216_u64
      b = (low_ram_bytes - 16777216_u64) / 65536_u64
      if b > 65535_u64 then 65535_u64 else b end
    else
      0_u64
    end
    ram[0x34] = (above16 & 0xFF_u64).to_u8
    ram[0x35] = ((above16 >> 8_u64) & 0xFF_u64).to_u8

    # High memory above 4 GiB in 64 KiB blocks (0x5B..0x5D)
    hi_blocks = high_ram_bytes / 65536_u64
    ram[0x5B] = (hi_blocks & 0xFF_u64).to_u8
    ram[0x5C] = ((hi_blocks >> 8_u64) & 0xFF_u64).to_u8
    ram[0x5D] = ((hi_blocks >> 16_u64) & 0xFF_u64).to_u8

    CmosRtc.new(index: 0_u8, nmi_disabled: false, cmos: ram)
  end

  def encode_rtc_val(v: Int32) -> UInt8
    clamped = if v < 0_i32 then 0_u64 elsif v > 99_i32 then 99_u64 else v.to_u64 end
    binary_mode = (@cmos[0x0B] & 0x04_u8) != 0_u8
    if binary_mode
      clamped.to_u8
    else
      to_bcd(clamped).to_u8
    end
  end

  pub def io_write!(port: UInt16, val: UInt8)
    if port == CMOS_ADDR_PORT
      @nmi_disabled = (val & 0x80_u8) != 0_u8
      @index = val & 0x7F_u8
    elsif port == CMOS_DATA_PORT
      # Status C and D are read-only
      if @index != 0x0C_u8 && @index != 0x0D_u8
        @cmos[@index.to_u64] = val
      end
    end
  end

  pub def io_read!(port: UInt16) -> UInt8
    return 0xFF_u8 if port != CMOS_DATA_PORT
    idx = @index
    if idx == 0x00_u8 || idx == 0x02_u8 || idx == 0x04_u8 || idx == 0x06_u8 ||
       idx == 0x07_u8 || idx == 0x08_u8 || idx == 0x09_u8 || idx == 0x32_u8
      now = kvm_abi.utc_now
      return match idx
        when 0x00_u8 then encode_rtc_val(now.sec)
        when 0x02_u8 then encode_rtc_val(now.min)
        when 0x04_u8 then encode_rtc_val(now.hour)
        when 0x06_u8 then encode_rtc_val(now.wday)
        when 0x07_u8 then encode_rtc_val(now.mday)
        when 0x08_u8 then encode_rtc_val(now.mon)
        when 0x09_u8 then encode_rtc_val(now.year % 100_i32)
        when 0x32_u8 then encode_rtc_val(now.year / 100_i32)
        when _ then 0_u8
      end
    end
    if idx == 0x0C_u8
      v = @cmos[0x0C]
      @cmos[0x0C] = 0_u8
      return v
    end
    @cmos[idx.to_u64]
  end
end

# ============================================================================
# 3. Ps2Controller (0x60/0x64) + FastA20 (0x92) + ResetControl (0xCF9)
# ============================================================================

pub struct Ps2Controller
  out_buf: Array[UInt8]
  out_head: UInt64
  config_byte: UInt8
  output_port: UInt8
  pending_cmd: UInt8
  pending_kbd_cmd: UInt8
  scancode_set: UInt8
  scanning_enabled: Bool
  reset_requested: Bool
  irq1_pending: Bool
end

impl Ps2Controller
  pub def create -> Ps2Controller
    Ps2Controller.new(
      out_buf: Array[UInt8].new,
      out_head: 0_u64,
      config_byte: 0x05_u8,
      output_port: 0x03_u8, # A20 enabled | Reset high
      pending_cmd: 0_u8,
      pending_kbd_cmd: 0_u8,
      scancode_set: 2_u8,
      scanning_enabled: true,
      reset_requested: false,
      irq1_pending: false
    )
  end

  def push_out!(b: UInt8)
    # Guard against unbounded growth if firmware/OS stops draining port 0x60
    if @out_buf.size - @out_head >= 128_u64
      return
    end
    @out_buf.push!(b)
    if (@config_byte & 0x01_u8) != 0_u8
      @irq1_pending = true
    end
  end

  pub def out_ready? -> Bool
    @out_head < @out_buf.size
  end

  pub def irq1_pending? -> Bool
    @irq1_pending
  end

  pub def clear_irq1!
    @irq1_pending = false
  end

  pub def take_irq1_pending! -> Bool
    p = @irq1_pending
    @irq1_pending = false
    p
  end

  # Injects an XT Set 1 scancode (bit 7 = 0xE0 extended prefix)
  # into the i8042 keyboard output buffer and raises IRQ 1 when enabled.
  pub def push_xt_scancode!(scancode: UInt32, pressed: Bool)
    return if scancode == 0_u32 || scancode > 0xFF_u32
    ext = (scancode & 0x80_u32) != 0_u32
    base = (scancode & 0x7F_u32).to_u8
    return if base == 0_u8
    if ext
      push_out!(0xE0_u8)
    end
    if pressed
      push_out!(base)
    else
      push_out!(base | 0x80_u8)
    end
  end

  pub def io_read!(port: UInt16) -> UInt8
    if port == PS2_CMD_PORT
      # Status register: bit 0 = OBF, bit 2 = SYS flag
      obf: UInt8 = if out_ready? then 0x01_u8 else 0x00_u8 end
      0x14_u8 | obf
    elsif port == PS2_DATA_PORT
      if out_ready?
        b = @out_buf[@out_head]
        @out_head += 1_u64
        if @out_head >= @out_buf.size
          @out_buf.resize!(0_u64)
          @out_head = 0_u64
          @irq1_pending = false
        else
          @irq1_pending = (@config_byte & 0x01_u8) != 0_u8
        end
        b
      else
        @irq1_pending = false
        0_u8
      end
    else
      0xFF_u8
    end
  end

  pub def io_write!(port: UInt16, val: UInt8)
    if port == PS2_CMD_PORT
      @pending_cmd = 0_u8
      if val == 0xAA_u8
        push_out!(0x55_u8) # Self-test pass
      elsif val == 0xAB_u8 || val == 0xA9_u8
        push_out!(0x00_u8) # Port 1/2 test pass
      elsif val == 0x20_u8
        push_out!(@config_byte)
      elsif val == 0xD0_u8
        push_out!(@output_port)
      elsif val == 0x60_u8 || val == 0xD1_u8 || val == 0xD2_u8
        @pending_cmd = val
      elsif val == 0xAD_u8
        @config_byte = @config_byte | 0x10_u8
      elsif val == 0xAE_u8
        @config_byte = @config_byte & 0xEF_u8
      elsif val == 0xFE_u8
        @reset_requested = true
      end
    elsif port == PS2_DATA_PORT
      if @pending_cmd == 0x60_u8
        @config_byte = val
        @pending_cmd = 0_u8
      elsif @pending_cmd == 0xD1_u8
        @output_port = val
        if (val & 0x01_u8) == 0_u8
          @reset_requested = true
        end
        @pending_cmd = 0_u8
      elsif @pending_cmd == 0xD2_u8
        push_out!(val)
        @pending_cmd = 0_u8
      elsif @pending_kbd_cmd != 0_u8
        cmd = @pending_kbd_cmd
        @pending_kbd_cmd = 0_u8
        if cmd == 0xF0_u8
          push_out!(0xFA_u8)
          if val == 0x00_u8
            # Query current scancode set (translated to Set 1 byte when XLATE bit 6 is set)
            xlate = (@config_byte & 0x40_u8) != 0_u8
            if xlate
              rep_byte = if @scancode_set == 1_u8 then 0x43_u8 elsif @scancode_set == 3_u8 then 0x3F_u8 else 0x41_u8 end
              push_out!(rep_byte)
            else
              push_out!(@scancode_set)
            end
          elsif val >= 1_u8 && val <= 3_u8
            @scancode_set = val
          end
        else
          # Parameter byte for 0xED (Set LEDs) or 0xF3 (Set Typematic Rate/Delay)
          push_out!(0xFA_u8)
        end
      else
        # Keyboard command
        if val == 0xFF_u8
          @pending_kbd_cmd = 0_u8
          @scancode_set = 2_u8
          @scanning_enabled = true
          push_out!(0xFA_u8)
          push_out!(0xAA_u8)
        elsif val == 0xEE_u8
          push_out!(0xEE_u8)
        elsif val == 0xF2_u8
          push_out!(0xFA_u8)
          push_out!(0xAB_u8)
          push_out!(0x83_u8)
        elsif val == 0xED_u8 || val == 0xF0_u8 || val == 0xF3_u8
          @pending_kbd_cmd = val
          push_out!(0xFA_u8)
        elsif val == 0xF4_u8
          @scanning_enabled = true
          push_out!(0xFA_u8)
        elsif val == 0xF5_u8
          @scanning_enabled = false
          push_out!(0xFA_u8)
        elsif val == 0xF6_u8
          @scancode_set = 2_u8
          push_out!(0xFA_u8)
        else
          push_out!(0xFA_u8) # ACK
        end
      end
    end
  end
end

pub struct FastA20
  reg: UInt8
  reset_requested: Bool
end

impl FastA20
  pub def create -> FastA20
    FastA20.new(reg: 0x02_u8, reset_requested: false)
  end

  pub def io_read -> UInt8 = @reg

  pub def io_write!(val: UInt8)
    @reg = val & 0x02_u8
    if (val & 0x01_u8) != 0_u8
      @reset_requested = true
    end
  end
end

pub struct ResetControl
  reg: UInt8
  reset_requested: Bool
  cold_reset: Bool
end

impl ResetControl
  pub def create -> ResetControl
    ResetControl.new(reg: 0_u8, reset_requested: false, cold_reset: false)
  end

  pub def io_read -> UInt8 = @reg

  pub def io_write!(val: UInt8)
    @reg = val
    if (val & 0x04_u8) != 0_u8 && (val & 0x02_u8) != 0_u8
      @reset_requested = true
      @cold_reset = (val & 0x08_u8) != 0_u8
    end
  end
end

# ============================================================================
# 4. AcpiPm (0x600..0x60F: PM1a Status/Enable/Control S5 + 3.579545 MHz Timer)
# ============================================================================

pub struct AcpiPm
  pm1_sts: UInt16
  pm1_en: UInt16
  pm1_cnt: UInt16
  start_ns: Int64
  poweroff_requested: Bool
end

impl AcpiPm
  pub def create -> AcpiPm
    AcpiPm.new(
      pm1_sts: 0_u16,
      pm1_en: 0_u16,
      pm1_cnt: 0x0001_u16, # SCI_EN=1 (native ACPI mode active)
      start_ns: Clock.monotonic_ns,
      poweroff_requested: false
    )
  end

  pub def trigger_power_button!
    @pm1_sts = @pm1_sts | 0x0100_u16
  end

  pub def sci_pending? -> Bool
    (@pm1_sts & @pm1_en) != 0_u16
  end

  pub def pm_timer_ticks -> UInt32
    now = Clock.monotonic_ns
    elapsed = if now >= @start_ns then (now - @start_ns).to_u64 else 0_u64 end
    # 3.579545 MHz ACPI PM Timer: split seconds + sub-second ns to avoid u64 overflow
    secs = elapsed / 1_000_000_000_u64
    rem_ns = elapsed % 1_000_000_000_u64
    ticks = secs * 3_579_545_u64 + (rem_ns * 3_579_545_u64) / 1_000_000_000_u64
    (ticks & 0xFFFFFFFF_u64).to_u32
  end

  pub def io_read(port: UInt16, size: UInt8) -> UInt32
    off = port - ACPI_PM_BASE_PORT
    if off == 0_u16
      if size == 4_u8
        @pm1_sts.to_u32 | (@pm1_en.to_u32 << 16_u32)
      else
        @pm1_sts.to_u32
      end
    elsif off == 2_u16
      @pm1_en.to_u32
    elsif off == 4_u16
      @pm1_cnt.to_u32
    elsif off == 8_u16
      pm_timer_ticks
    else
      0_u32
    end
  end

  pub def io_write!(port: UInt16, size: UInt8, val: UInt32)
    off = port - ACPI_PM_BASE_PORT
    if off == 0_u16
      # PM1a_STS is write-1-to-clear
      w1c = (val & 0xFFFF_u32).to_u16
      @pm1_sts = @pm1_sts & (w1c ^ 0xFFFF_u16)
      if size == 4_u8
        @pm1_en = ((val >> 16_u32) & 0xFFFF_u32).to_u16
      end
    elsif off == 2_u16
      @pm1_en = (val & 0xFFFF_u32).to_u16
    elsif off == 4_u16
      cnt = (val & 0xFFFF_u32).to_u16
      @pm1_cnt = cnt
      if acpi_pm_is_s5_sleep?(cnt.to_u64)
        @poweroff_requested = true
      end
    end
  end
end

# ============================================================================
# 5. HyperionBootInfoPort (0x520..0x52F — Hyperion's OWN Native Metadata Protocol!)
# ============================================================================
# Clean replacement for legacy firmware config ports (ZERO QEMU fw_cfg!).

pub struct HyperionBootInfoPort
  selector: UInt32
  vcpu_count: UInt32
  low_ram_bytes: UInt64
  high_ram_bytes: UInt64
  acpi_rsdp_gpa: UInt64
  smbios_gpa: UInt64
  ecam_base: UInt64
  fb_gpa: UInt64
  fb_width: UInt32
  fb_height: UInt32
  features: UInt32
  shm_gpa: UInt64
  shm_size: UInt64
  vsock_cid: UInt32
  blob: Array[UInt8]
  blob_cursor: UInt64
  debug_log: Array[UInt8]
end

impl HyperionBootInfoPort
  pub def create(
    vcpu_count: UInt32,
    low_ram_bytes: UInt64,
    high_ram_bytes: UInt64,
    acpi_rsdp_gpa: UInt64,
    smbios_gpa: UInt64,
    ecam_base: UInt64 = 0xE000_0000_u64,
    fb_gpa: UInt64 = HYPERION_FB_MEM_GPA,
    fb_width: UInt32 = 1280_u32,
    fb_height: UInt32 = 720_u32,
    features: UInt32 = HYPERION_FEAT_ACPI | HYPERION_FEAT_SMBIOS | HYPERION_FEAT_TPM2
  ) -> HyperionBootInfoPort
    HyperionBootInfoPort.new(
      selector: 0_u32,
      vcpu_count: vcpu_count,
      low_ram_bytes: low_ram_bytes,
      high_ram_bytes: high_ram_bytes,
      acpi_rsdp_gpa: acpi_rsdp_gpa,
      smbios_gpa: smbios_gpa,
      ecam_base: ecam_base,
      fb_gpa: fb_gpa,
      fb_width: fb_width,
      fb_height: fb_height,
      features: features,
      shm_gpa: 0_u64,
      shm_size: 0_u64,
      vsock_cid: 0_u32,
      blob: Array[UInt8].new,
      blob_cursor: 0_u64,
      debug_log: Array[UInt8].new
    )
  end

  pub def set_shm_device!(shm_gpa: UInt64, shm_size: UInt64, vsock_cid: UInt32)
    @shm_gpa = shm_gpa
    @shm_size = shm_size
    @vsock_cid = vsock_cid
    @features = @features | HYPERION_FEAT_IVSHMEM
  end

  pub def set_boot_blob!(text: StrView)
    @blob.resize!(0_u64)
    b = text.as_bytes
    i = 0_u64
    while i < b.size
      @blob.push!(b[i])
      i += 1_u64
    end
    @blob_cursor = 0_u64
  end

  def read_selected_data -> UInt32
    if @selector == HYPERION_KEY_ABI_VERSION
      HYPERION_BOOT_INFO_ABI_VER
    elsif @selector == HYPERION_KEY_VCPU_COUNT
      @vcpu_count
    elsif @selector == HYPERION_KEY_LOW_RAM_LO
      (@low_ram_bytes & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_LOW_RAM_HI
      ((@low_ram_bytes >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_HIGH_RAM_LO
      (@high_ram_bytes & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_HIGH_RAM_HI
      ((@high_ram_bytes >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_ACPI_RSDP_LO
      (@acpi_rsdp_gpa & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_ACPI_RSDP_HI
      ((@acpi_rsdp_gpa >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_SMBIOS_LO
      (@smbios_gpa & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_SMBIOS_HI
      ((@smbios_gpa >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_ECAM_LO
      (@ecam_base & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_ECAM_HI
      ((@ecam_base >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_FB_GPA_LO
      (@fb_gpa & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_FB_GPA_HI
      ((@fb_gpa >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_FB_WIDTH
      @fb_width
    elsif @selector == HYPERION_KEY_FB_HEIGHT
      @fb_height
    elsif @selector == HYPERION_KEY_FEATURES
      @features
    elsif @selector == HYPERION_KEY_SHM_GPA_LO
      (@shm_gpa & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_SHM_GPA_HI
      ((@shm_gpa >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_SHM_SIZE_LO
      (@shm_size & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_SHM_SIZE_HI
      ((@shm_size >> 32_u64) & 0xFFFFFFFF_u64).to_u32
    elsif @selector == HYPERION_KEY_VSOCK_CID
      @vsock_cid
    elsif @selector == HYPERION_KEY_BLOB_LEN
      @blob.size.to_u32
    else
      0_u32
    end
  end

  pub def io_read!(port: UInt16, size: UInt8) -> UInt32
    _ = size
    if port == HYPERION_INFO_PORT_MAGIC
      HYPERION_BOOT_INFO_MAGIC
    elsif port == HYPERION_INFO_PORT_SELECT
      @selector
    elsif port == HYPERION_INFO_PORT_DATA
      read_selected_data
    elsif port == HYPERION_INFO_PORT_DEBUGCON
      0x48_u32 # 'H' ready signature
    elsif port == HYPERION_INFO_PORT_BLOB
      if @blob_cursor < @blob.size
        b = @blob[@blob_cursor].to_u32
        @blob_cursor += 1_u64
        b
      else
        0_u32
      end
    else
      0_u32
    end
  end

  pub def io_write!(port: UInt16, size: UInt8, val: UInt32)
    _ = size
    if port == HYPERION_INFO_PORT_SELECT
      @selector = val
      if val == HYPERION_KEY_BLOB_LEN
        @blob_cursor = 0_u64
      end
    elsif port == HYPERION_INFO_PORT_DEBUGCON
      @debug_log.push!((val & 0xFF_u32).to_u8)
    end
  end

  pub def debug_log_string -> String
    mut sb = String.new
    i = 0_u64
    while i < @debug_log.size
      sb.push_byte!(@debug_log[i])
      i += 1_u64
    end
    sb
  end
end

# ============================================================================
# 6. HyperionFramebuffer (Native Linear RGBX Framebuffer MMIO + Control Regs)
# ============================================================================

pub struct HyperionFramebuffer
  ctrl_gpa: UInt64
  fb_gpa: UInt64
  width: UInt32
  height: UInt32
  stride: UInt32
  enabled: Bool
  dirty_seq: UInt64
  frame_ready: Bool
  pixels: Array[UInt8]
end

impl HyperionFramebuffer
  pub def create(
    width: UInt32 = 1280_u32,
    height: UInt32 = 720_u32,
    ctrl_gpa: UInt64 = HYPERION_FB_CTRL_GPA,
    fb_gpa: UInt64 = HYPERION_FB_MEM_GPA
  ) -> HyperionFramebuffer
    w = if width < 64_u32 then 64_u32 elsif width > 7680_u32 then 7680_u32 else width end
    h = if height < 64_u32 then 64_u32 elsif height > 4320_u32 then 4320_u32 else height end
    s = fb_stride_bytes(w.to_u64).to_u32
    total = fb_buffer_bytes(w.to_u64, h.to_u64)
    buf = Array[UInt8].new
    buf.resize!(total)
    HyperionFramebuffer.new(
      ctrl_gpa: ctrl_gpa,
      fb_gpa: fb_gpa,
      width: w,
      height: h,
      stride: s,
      enabled: true,
      dirty_seq: 0_u64,
      frame_ready: false,
      pixels: buf
    )
  end

  pub def fb_size -> UInt64 = @pixels.size

  pub def ctrl_contains?(addr: UInt64) -> Bool
    addr >= @ctrl_gpa && (addr - @ctrl_gpa) < 4096_u64
  end

  pub def fb_contains?(addr: UInt64) -> Bool
    addr >= @fb_gpa && (addr - @fb_gpa) < @pixels.size
  end

  pub def contains?(addr: UInt64) -> Bool
    ctrl_contains?(addr) || fb_contains?(addr)
  end

  pub def mmio_read(addr: UInt64, len: UInt32) -> UInt64
    if ctrl_contains?(addr)
      off = addr - @ctrl_gpa
      v: UInt32 = match off
        when 0x00_u64 then HYPERION_FB_MAGIC
        when 0x04_u64 then HYPERION_FB_VERSION
        when 0x08_u64 then @width
        when 0x0C_u64 then @height
        when 0x10_u64 then @stride
        when 0x14_u64 then 1_u32 # Format 1 = RGBX8888
        when 0x18_u64 then (@fb_gpa & 0xFFFFFFFF_u64).to_u32
        when 0x1C_u64 then ((@fb_gpa >> 32_u64) & 0xFFFFFFFF_u64).to_u32
        when 0x20_u64 then (@pixels.size & 0xFFFFFFFF_u64).to_u32
        when 0x24_u64 then if @enabled then 1_u32 else 0_u32 end
        when 0x28_u64 then (@dirty_seq & 0xFFFFFFFF_u64).to_u32
        when _ then 0_u32
      end
      return v.to_u64
    end

    if fb_contains?(addr)
      off = addr - @fb_gpa
      n = if len > 8_u32 then 8_u64 else len.to_u64 end
      acc = 0_u64
      i = 0_u64
      while i < n && (off + i) < @pixels.size
        acc = acc | (@pixels[off + i].to_u64 << (i * 8_u64))
        i += 1_u64
      end
      return acc
    end
    0_u64
  end

  pub def mmio_write!(addr: UInt64, len: UInt32, val: UInt64)
    if ctrl_contains?(addr)
      off = addr - @ctrl_gpa
      v32 = (val & 0xFFFFFFFF_u64).to_u32
      if off == 0x08_u64 && v32 >= 64_u32 && v32 <= 7680_u32
        @width = v32
        @stride = fb_stride_bytes(@width.to_u64).to_u32
        @pixels.resize!(fb_buffer_bytes(@width.to_u64, @height.to_u64))
      elsif off == 0x0C_u64 && v32 >= 64_u32 && v32 <= 4320_u32
        @height = v32
        @pixels.resize!(fb_buffer_bytes(@width.to_u64, @height.to_u64))
      elsif off == 0x24_u64
        @enabled = (v32 & 1_u32) != 0_u32
      elsif off == 0x2C_u64
        @dirty_seq += 1_u64
        @frame_ready = true
      end
      return
    end

    if fb_contains?(addr)
      off = addr - @fb_gpa
      n = if len > 8_u32 then 8_u64 else len.to_u64 end
      i = 0_u64
      while i < n && (off + i) < @pixels.size
        @pixels[off + i] = ((val >> (i * 8_u64)) & 0xFF_u64).to_u8
        i += 1_u64
      end
      @dirty_seq += 1_u64
    end
  end

  pub def put_pixel!(x: UInt32, y: UInt32, rgbx: UInt32)
    return if x >= @width || y >= @height
    off = fb_pixel_offset(x.to_u64, y.to_u64, @width.to_u64, @height.to_u64)
    @pixels[off] = (rgbx & 0xFF_u32).to_u8
    @pixels[off + 1_u64] = ((rgbx >> 8_u32) & 0xFF_u32).to_u8
    @pixels[off + 2_u64] = ((rgbx >> 16_u32) & 0xFF_u32).to_u8
    @pixels[off + 3_u64] = ((rgbx >> 24_u32) & 0xFF_u32).to_u8
    @dirty_seq += 1_u64
  end

  pub def pixel_at(x: UInt32, y: UInt32) -> UInt32
    return 0_u32 if x >= @width || y >= @height
    off = fb_pixel_offset(x.to_u64, y.to_u64, @width.to_u64, @height.to_u64)
    b0 = @pixels[off].to_u32
    b1 = @pixels[off + 1_u64].to_u32
    b2 = @pixels[off + 2_u64].to_u32
    b3 = @pixels[off + 3_u64].to_u32
    b0 | (b1 << 8_u32) | (b2 << 16_u32) | (b3 << 24_u32)
  end
end

# ============================================================================
# 7. Modular Pluggable HyperionDeviceBus (PIO / MMIO / IRQ & Custom GPU Registry)
# ============================================================================
# Allows future devices (display controllers, PCI accelerators, custom VirtIO devices)
# to register PIO/MMIO ranges, IRQ/MSI-X routes, and register banks cleanly
# without modifying core VMM dispatch loops.

pub struct PioRegion
  name: String
  base_port: UInt16
  length: UInt16
  kind: UInt32
  device_id: UInt32
end

impl PioRegion
  pub def create(name: StrView, base_port: UInt16, length: UInt16, kind: UInt32, device_id: UInt32 = 0_u32) -> PioRegion
    PioRegion.new(
      name: name.to_string,
      base_port: base_port,
      length: length,
      kind: kind,
      device_id: device_id
    )
  end

  pub def contains?(port: UInt16) -> Bool
    return false unless pio_region_valid?(@base_port.to_u64, @length.to_u64)
    pio_contains_port?(@base_port.to_u64, @length.to_u64, port.to_u64)
  end
end

pub struct MmioRegion
  name: String
  base_gpa: UInt64
  size: UInt64
  kind: UInt32
  device_id: UInt32
  bar_index: UInt8
  writable: Bool
  enabled: Bool
end

impl MmioRegion
  pub def create(
    name: StrView,
    base_gpa: UInt64,
    size: UInt64,
    kind: UInt32,
    device_id: UInt32 = 0_u32,
    bar_index: UInt8 = 0_u8,
    writable: Bool = true,
    enabled: Bool = true
  ) -> MmioRegion
    MmioRegion.new(
      name: name.to_string,
      base_gpa: base_gpa,
      size: size,
      kind: kind,
      device_id: device_id,
      bar_index: bar_index,
      writable: writable,
      enabled: enabled
    )
  end

  pub def contains?(addr: UInt64) -> Bool
    return false unless @enabled
    return false unless mmio_region_valid?(@base_gpa, @size)
    mmio_contains_addr?(@base_gpa, @size, addr)
  end
end

pub struct IrqRoute
  device_name: String
  device_id: UInt32
  gsi: UInt32
  msix_vectors: UInt16
  pci_bdf: UInt16
end

impl IrqRoute
  pub def create(
    device_name: StrView,
    device_id: UInt32,
    gsi: UInt32,
    msix_vectors: UInt16 = 0_u16,
    pci_bdf: UInt16 = 0_u16
  ) -> IrqRoute
    IrqRoute.new(
      device_name: device_name.to_string,
      device_id: device_id,
      gsi: gsi,
      msix_vectors: msix_vectors,
      pci_bdf: pci_bdf
    )
  end
end

# Backing MMIO register bank for pluggable custom devices (e.g., accelerator control BAR)
pub struct CustomMmioDevice
  device_id: UInt32
  name: String
  magic: UInt32
  version: UInt32
  doorbell_count: UInt64
  regs: Array[UInt32]
end

impl CustomMmioDevice
  pub def create(device_id: UInt32, name: StrView, magic: UInt32, version: UInt32) -> CustomMmioDevice
    r = Array[UInt32].new
    r.resize!(64_u64)
    r[0] = magic
    r[1] = version
    CustomMmioDevice.new(
      device_id: device_id,
      name: name.to_string,
      magic: magic,
      version: version,
      doorbell_count: 0_u64,
      regs: r
    )
  end

  pub def mmio_read(offset: UInt64, len: UInt32) -> UInt64
    _ = len
    idx = offset / 4_u64
    return 0_u64 if idx >= @regs.size
    @regs[idx].to_u64
  end

  # Returns true when guest rings doorbell register (+0x18)
  pub def mmio_write!(offset: UInt64, len: UInt32, val: UInt64) -> Bool
    _ = len
    idx = offset / 4_u64
    return false if idx < 2_u64 || idx >= @regs.size # +0x00 Magic & +0x04 Version are RO
    @regs[idx] = (val & 0xFFFFFFFF_u64).to_u32
    if offset == 0x18_u64
      @doorbell_count += 1_u64
      return true
    end
    false
  end
end

pub struct HyperionDeviceBus
  pio_regions: Array[PioRegion]
  mmio_regions: Array[MmioRegion]
  irq_routes: Array[IrqRoute]
  custom_devices: Array[CustomMmioDevice]
end

impl HyperionDeviceBus
  pub def create -> HyperionDeviceBus
    HyperionDeviceBus.new(
      pio_regions: Array[PioRegion].new,
      mmio_regions: Array[MmioRegion].new,
      irq_routes: Array[IrqRoute].new,
      custom_devices: Array[CustomMmioDevice].new
    )
  end

  pub def standard_x86(
    ecam_base: UInt64 = 0xE000_0000_u64,
    ecam_size: UInt64 = 0x1000_0000_u64,
    tpm_gpa: UInt64 = 0xFED4_0000_u64,
    tpm_size: UInt64 = 0x0000_5000_u64,
    fb_ctrl_gpa: UInt64 = HYPERION_FB_CTRL_GPA,
    fb_mem_gpa: UInt64 = HYPERION_FB_MEM_GPA,
    fb_mem_size: UInt64 = 3686400_u64
  ) -> HyperionDeviceBus
    bus = HyperionDeviceBus.create
    # Standard x86-64 PIO regions (all strictly disjoint!)
    _ = bus.register_pio!("ps2-data", PS2_DATA_PORT, 1_u16, DEV_KIND_PS2, 0_u32)
    _ = bus.register_pio!("ps2-cmd", PS2_CMD_PORT, 1_u16, DEV_KIND_PS2, 0_u32)
    _ = bus.register_pio!("cmos-rtc", CMOS_ADDR_PORT, 2_u16, DEV_KIND_CMOS_RTC, 0_u32)
    _ = bus.register_pio!("fast-a20", FAST_A20_PORT, 1_u16, DEV_KIND_FAST_A20, 0_u32)
    _ = bus.register_pio!("com1-uart", COM1_BASE_PORT, 8_u16, DEV_KIND_SERIAL, 0_u32)
    _ = bus.register_pio!("hyperion-boot-info", HYPERION_BOOT_INFO_BASE, 16_u16, DEV_KIND_BOOT_INFO, 0_u32)
    _ = bus.register_pio!("acpi-pm", ACPI_PM_BASE_PORT, 16_u16, DEV_KIND_ACPI_PM, 0_u32)
    _ = bus.register_pio!("pci-cfg-addr", 0x0CF8_u16, 1_u16, DEV_KIND_PCI_LEGACY, 0_u32)
    _ = bus.register_pio!("reset-ctrl", RESET_CTRL_PORT, 1_u16, DEV_KIND_RESET_CTRL, 0_u32)
    _ = bus.register_pio!("pci-cfg-data", 0x0CFC_u16, 4_u16, DEV_KIND_PCI_LEGACY, 0_u32)

    # Standard x86-64 MMIO regions
    _ = bus.register_mmio!("pcie-ecam", ecam_base, ecam_size, DEV_KIND_PCI_ECAM, 0_u32, 0_u8, true)
    _ = bus.register_mmio!("tpm2-crb", tpm_gpa, tpm_size, DEV_KIND_TPM_CRB, 0_u32, 0_u8, true)
    _ = bus.register_mmio!("hyperion-fb-ctrl", fb_ctrl_gpa, 4096_u64, DEV_KIND_FRAMEBUFFER, 0_u32, 0_u8, true)
    if fb_mem_size > 0_u64
      _ = bus.register_mmio!("hyperion-fb-mem", fb_mem_gpa, fb_mem_size, DEV_KIND_FRAMEBUFFER, 0_u32, 2_u8, true)
    end

    # Standard Platform IRQ routes
    bus.register_irq_route!("com1-uart", 0_u32, COM1_IRQ, 0_u16, 0_u16)
    bus.register_irq_route!("cmos-rtc", 0_u32, CMOS_RTC_IRQ, 0_u16, 0_u16)
    bus.register_irq_route!("acpi-sci", 0_u32, 9_u32, 0_u16, 0_u16)
    bus
  end

  pub def pio_count -> UInt64 = @pio_regions.size
  pub def mmio_count -> UInt64 = @mmio_regions.size
  pub def irq_route_count -> UInt64 = @irq_routes.size
  pub def custom_device_count -> UInt64 = @custom_devices.size

  pub def register_pio!(name: StrView, base_port: UInt16, length: UInt16, kind: UInt32, device_id: UInt32 = 0_u32) -> Result[UInt64, String]
    if !pio_region_valid?(base_port.to_u64, length.to_u64)
      return Err("invalid PIO region for #{name}")
    end
    i = 0_u64
    while i < @pio_regions.size
      r = @pio_regions[i]
      if pio_region_valid?(r.base_port.to_u64, r.length.to_u64)
        if !regions_disjoint?(base_port.to_u64, length.to_u64, r.base_port.to_u64, r.length.to_u64)
          return Err("PIO region #{name} overlaps existing region #{r.name}")
        end
      end
      i += 1_u64
    end
    idx = @pio_regions.size
    @pio_regions.push!(PioRegion.create(name, base_port, length, kind, device_id))
    Ok(idx)
  end

  pub def register_mmio!(
    name: StrView,
    base_gpa: UInt64,
    size: UInt64,
    kind: UInt32,
    device_id: UInt32 = 0_u32,
    bar_index: UInt8 = 0_u8,
    writable: Bool = true
  ) -> Result[UInt64, String]
    if !mmio_region_valid?(base_gpa, size)
      return Err("invalid MMIO region for #{name}")
    end
    i = 0_u64
    while i < @mmio_regions.size
      r = @mmio_regions[i]
      if r.enabled && mmio_region_valid?(r.base_gpa, r.size)
        if !regions_disjoint?(base_gpa, size, r.base_gpa, r.size)
          return Err("MMIO region #{name} overlaps existing region #{r.name}")
        end
      end
      i += 1_u64
    end
    idx = @mmio_regions.size
    @mmio_regions.push!(MmioRegion.create(name, base_gpa, size, kind, device_id, bar_index, writable, true))
    Ok(idx)
  end

  # Registers an MMIO BAR region initially disabled (awaiting guest PCI BAR assignment + MSE enable).
  pub def register_mmio_disabled(
    name: StrView,
    size: UInt64,
    kind: UInt32,
    device_id: UInt32 = 0_u32,
    bar_index: UInt8 = 0_u8,
    writable: Bool = true
  ) -> Result[UInt64, String]
    if size == 0_u64
      return Err("invalid disabled MMIO region size 0 for #{name}")
    end
    idx = @mmio_regions.size
    @mmio_regions.push!(MmioRegion.create(name, 0_u64, size, kind, device_id, bar_index, writable, false))
    Ok(idx)
  end

  # Dynamically relocates a PCIe BAR MMIO region (matching kind, device index, bar_idx)
  # and toggles whether it responds to guest MMIO accesses.
  pub def relocate_mmio!(kind: UInt8, index: UInt32, bar_idx: UInt8, new_base: UInt64, enabled: Bool) -> Bool
    relocate_mmio_u32!(kind.to_u32, index, bar_idx, new_base, enabled)
  end

  pub def relocate_mmio_u32!(kind: UInt32, index: UInt32, bar_idx: UInt8, new_base: UInt64, enabled: Bool) -> Bool
    i = 0_u64
    while i < @mmio_regions.size
      if @mmio_regions[i].kind == kind && @mmio_regions[i].device_id == index && @mmio_regions[i].bar_index == bar_idx
        @mmio_regions[i].base_gpa = new_base
        @mmio_regions[i].enabled = enabled && new_base != 0_u64 && mmio_region_valid?(new_base, @mmio_regions[i].size)
        return true
      end
      i += 1_u64
    end
    false
  end

  pub def set_mmio_enabled!(kind: UInt32, index: UInt32, bar_idx: UInt8, enabled: Bool) -> Bool
    i = 0_u64
    while i < @mmio_regions.size
      if @mmio_regions[i].kind == kind && @mmio_regions[i].device_id == index && @mmio_regions[i].bar_index == bar_idx
        @mmio_regions[i].enabled = enabled && @mmio_regions[i].base_gpa != 0_u64 && mmio_region_valid?(@mmio_regions[i].base_gpa, @mmio_regions[i].size)
        return true
      end
      i += 1_u64
    end
    false
  end

  pub def register_irq_route!(device_name: StrView, device_id: UInt32, gsi: UInt32, msix_vectors: UInt16 = 0_u16, pci_bdf: UInt16 = 0_u16)
    @irq_routes.push!(IrqRoute.create(device_name, device_id, gsi, msix_vectors, pci_bdf))
  end

  # Register a pluggable custom MMIO device (e.g. display / accelerator control BAR)
  pub def register_custom_mmio_device!(
    name: StrView,
    base_gpa: UInt64,
    size: UInt64,
    magic: UInt32,
    version: UInt32,
    kind: UInt32 = DEV_KIND_CUSTOM_GPU,
    gsi: UInt32 = 11_u32,
    msix_vectors: UInt16 = 0_u16,
    pci_bdf: UInt16 = 0_u16
  ) -> Result[UInt32, String]
    dev_id = @custom_devices.size.to_u32
    reg_res = register_mmio!(name, base_gpa, size, kind, dev_id, 0_u8, true)
    if reg_res.err?
      return Err("failed to register custom MMIO device #{name}: region conflict")
    end
    @custom_devices.push!(CustomMmioDevice.create(dev_id, name, magic, version))
    register_irq_route!(name, dev_id, gsi, msix_vectors, pci_bdf)
    Ok(dev_id)
  end

  pub def lookup_pio(port: UInt16) -> Option[PioRegion]
    i = 0_u64
    while i < @pio_regions.size
      if @pio_regions[i].contains?(port)
        r = @pio_regions[i]
        return Some(PioRegion.create(r.name, r.base_port, r.length, r.kind, r.device_id))
      end
      i += 1_u64
    end
    None
  end

  pub def lookup_mmio(addr: UInt64) -> Option[MmioRegion]
    i = 0_u64
    while i < @mmio_regions.size
      if @mmio_regions[i].contains?(addr)
        r = @mmio_regions[i]
        return Some(MmioRegion.create(r.name, r.base_gpa, r.size, r.kind, r.device_id, r.bar_index, r.writable, r.enabled))
      end
      i += 1_u64
    end
    None
  end

  pub def custom_mmio_read(device_id: UInt32, offset: UInt64, len: UInt32) -> UInt64
    idx = device_id.to_u64
    return 0_u64 if idx >= @custom_devices.size
    @custom_devices[idx].mmio_read(offset, len)
  end

  pub def custom_mmio_write!(device_id: UInt32, offset: UInt64, len: UInt32, val: UInt64) -> Bool
    idx = device_id.to_u64
    return false if idx >= @custom_devices.size
    @custom_devices[idx].mmio_write!(offset, len, val)
  end

  pub def custom_doorbell_count(device_id: UInt32) -> UInt64
    idx = device_id.to_u64
    return 0_u64 if idx >= @custom_devices.size
    @custom_devices[idx].doorbell_count
  end
end
