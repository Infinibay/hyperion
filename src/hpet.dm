# Hyperion — IA-PC High Precision Event Timer (HPET 1.0a) MMIO Device
#
# 100% pure Demantoid. Implements the standard x86-64 HPET register block at
# 0xFED0_0000 (1 KiB MMIO window) advertised by the ACPI `HPET` table:
# - General Capabilities & ID (0x00): 64-bit main counter, 3 timers, 100 ns tick
#   period (`100_000_000` femtoseconds = 10 MHz), LegacyReplacement capable (`0x8086A201`).
# - General Configuration (0x10): ENABLE_CNF (bit 0) + LEG_RT_CNF (bit 1).
# - General Interrupt Status (0x20): R/WC bits for Timers 0..2.
# - Main Counter Value (0xF0): 64-bit monotonic counter backed by `Clock.monotonic_ns`.
# - Timers 0..2 (0x100..0x15F): Config/Capabilities, Comparator, and FSB Interrupt Route.

module HyperionHpet

import std.os.time

# ============================================================================
# HPET MMIO Layout & Register Constants
# ============================================================================

pub const HPET_MMIO_BASE: UInt64 = 0xFED0_0000_u64
pub const HPET_MMIO_SIZE: UInt64 = 0x0400_u64
pub const HPET_NUM_TIMERS: UInt64 = 3_u64

# 100 ns per tick = 100_000_000 femtoseconds (10 MHz counter frequency)
pub const HPET_CLK_PERIOD_NS: UInt64 = 100_u64
pub const HPET_CLK_PERIOD_FS: UInt64 = 100_000_000_u64

# Lower 32 bits of General Capabilities & ID (matches ACPI HPET table 0x8086A201):
# REV_ID=0x01, NUM_TIM_CAP=2 (3 timers), COUNT_SIZE_CAP=1 (64-bit), LEG_RT_CAP=1, VENDOR=0x8086
pub const HPET_CAP_ID_LO: UInt64 = 0x8086_A201_u64
pub const HPET_CAP_ID_REG: UInt64 = (HPET_CLK_PERIOD_FS << 32_u64) | HPET_CAP_ID_LO

# Global register offsets
pub const HPET_REG_CAP_ID: UInt64 = 0x000_u64
pub const HPET_REG_CONFIG: UInt64 = 0x010_u64
pub const HPET_REG_INT_STATUS: UInt64 = 0x020_u64
pub const HPET_REG_MAIN_COUNTER: UInt64 = 0x0F0_u64

# General Configuration bits
pub const HPET_CFG_ENABLE: UInt64 = 0x01_u64
pub const HPET_CFG_LEGACY_RT: UInt64 = 0x02_u64

# Timer register block offsets (0x100 + n * 0x20)
pub const HPET_TIMER_BASE: UInt64 = 0x100_u64
pub const HPET_TIMER_STRIDE: UInt64 = 0x020_u64
pub const HPET_TIMER_OFF_CFG: UInt64 = 0x00_u64
pub const HPET_TIMER_OFF_CMP: UInt64 = 0x08_u64
pub const HPET_TIMER_OFF_FSB: UInt64 = 0x10_u64

# Timer Config/Capability bits
pub const HPET_TN_INT_TYPE_LEVEL: UInt64 = 0x0002_u64
pub const HPET_TN_INT_ENB: UInt64 = 0x0004_u64
pub const HPET_TN_PERIODIC: UInt64 = 0x0008_u64
pub const HPET_TN_PER_CAP: UInt64 = 0x0010_u64
pub const HPET_TN_SIZE_64_CAP: UInt64 = 0x0020_u64
pub const HPET_TN_VAL_SET: UInt64 = 0x0040_u64
pub const HPET_TN_32MODE: UInt64 = 0x0100_u64
pub const HPET_TN_ROUTE_MASK: UInt64 = 0x3E00_u64
pub const HPET_TN_ROUTE_SHIFT: UInt64 = 9_u64
pub const HPET_TN_FSB_EN: UInt64 = 0x4000_u64

# Routable IOAPIC GSIs advertised in Tn_INT_ROUTE_CAP (bits 32..63): GSIs 0..23
pub const HPET_TN_INT_ROUTE_CAP: UInt64 = 0x00FF_FFFF_0000_0000_u64
# Writable bits in lower 32 bits of Timer Config
pub const HPET_TN_WRITABLE_MASK: UInt64 = 0x0000_7F4E_u64

# ============================================================================
# Formally Verified HPET Offset & Counter Arithmetic Kernels
# ============================================================================

pub verified total def hpet_ns_to_ticks(elapsed_ns: UInt64) -> res: UInt64
  ensures res == elapsed_ns / 100
  ensures res <= elapsed_ns

  elapsed_ns / 100
end

pub verified total def hpet_offset_valid?(offset: UInt64, len: UInt64) -> res: Bool
  ensures res == (len > 0 && len <= 8 && offset <= 1024 && len <= 1024 - offset)

  len > 0 && len <= 8 && offset <= 1024 && len <= 1024 - offset
end

pub verified total def hpet_timer_index(offset: UInt64) -> res: Option[UInt64]
  ensures match res
    when Some(idx) then offset >= 0x100 && offset < 0x160 && idx < 3 && idx == (offset - 0x100) / 0x20
    when None      then offset < 0x100 || offset >= 0x160
  end

  if offset >= 0x100 && offset < 0x160
    Some((offset - 0x100) / 0x20)
  else
    None
  end
end

pub verified total def hpet_timer_reg_offset(offset: UInt64) -> res: UInt64
  requires offset >= 0x100 && offset < 0x160
  ensures  res < 0x20
  ensures  res == (offset - 0x100) % 0x20

  (offset - 0x100) % 0x20
end

# ============================================================================
# HPET Timer & Main Device Structs
# ============================================================================

pub struct HpetTimer
  index: UInt64
  config: UInt64
  comparator: UInt64
  period: UInt64
  fsb_route: UInt64
  armed: Bool
end

impl HpetTimer
  pub def create(index: UInt64) -> HpetTimer
    # Timer 0 supports periodic + 64-bit mode; Timers 1..2 support 64-bit one-shot mode
    ro_caps = HPET_TN_INT_ROUTE_CAP | HPET_TN_SIZE_64_CAP |
      (if index == 0_u64 then HPET_TN_PER_CAP else 0_u64 end)
    HpetTimer.new(
      index: index,
      config: ro_caps,
      comparator: 0xFFFF_FFFF_FFFF_FFFF_u64,
      period: 0_u64,
      fsb_route: 0_u64,
      armed: false
    )
  end

  pub def int_enabled? -> Bool = (@config & HPET_TN_INT_ENB) != 0_u64

  pub def periodic? -> Bool = (@config & HPET_TN_PERIODIC) != 0_u64

  pub def mode32? -> Bool = (@config & HPET_TN_32MODE) != 0_u64

  pub def irq_route(legacy_rt: Bool) -> UInt32
    if legacy_rt && @index == 0_u64
      2_u32
    elsif legacy_rt && @index == 1_u64
      8_u32
    else
      ((@config & HPET_TN_ROUTE_MASK) >> HPET_TN_ROUTE_SHIFT).to_u32
    end
  end
end

pub struct HpetDevice
  base_gpa: UInt64
  config: UInt64
  int_status: UInt64
  counter_base: UInt64
  start_ns: Int64
  timers: Array[HpetTimer]
end

impl HpetDevice
  pub def create(base_gpa: UInt64 = HPET_MMIO_BASE) -> HpetDevice
    timers = Array[HpetTimer].new
    timers.push!(HpetTimer.create(0_u64))
    timers.push!(HpetTimer.create(1_u64))
    timers.push!(HpetTimer.create(2_u64))

    HpetDevice.new(
      base_gpa: base_gpa,
      config: 0_u64,
      int_status: 0_u64,
      counter_base: 0_u64,
      start_ns: Clock.monotonic_ns,
      timers: timers
    )
  end

  pub def gpa -> UInt64 = @base_gpa

  pub def size -> UInt64 = HPET_MMIO_SIZE

  pub def enabled? -> Bool = (@config & HPET_CFG_ENABLE) != 0_u64

  pub def legacy_replacement? -> Bool = (@config & HPET_CFG_LEGACY_RT) != 0_u64

  pub def contains?(addr: UInt64, len: UInt64 = 4_u64) -> Bool
    return false if addr < @base_gpa
    off = addr - @base_gpa
    hpet_offset_valid?(off, len)
  end

  # Current 64-bit main counter value (10 MHz / 100 ns resolution)
  pub def main_counter -> UInt64
    if !enabled?
      return @counter_base
    end
    now = Clock.monotonic_ns
    elapsed = if now >= @start_ns then (now - @start_ns).to_u64 else 0_u64 end
    @counter_base + hpet_ns_to_ticks(elapsed)
  end

  def read_reg64(reg_off: UInt64) -> UInt64
    if reg_off == HPET_REG_CAP_ID
      HPET_CAP_ID_REG
    elsif reg_off == HPET_REG_CONFIG
      @config
    elsif reg_off == HPET_REG_INT_STATUS
      @int_status
    elsif reg_off == HPET_REG_MAIN_COUNTER
      main_counter
    else
      match hpet_timer_index(reg_off)
        when Some(idx)
          sub = hpet_timer_reg_offset(reg_off)
          if sub == HPET_TIMER_OFF_CFG
            @timers[idx].config
          elsif sub == HPET_TIMER_OFF_CMP
            @timers[idx].comparator
          elsif sub == HPET_TIMER_OFF_FSB
            @timers[idx].fsb_route
          else
            0_u64
          end
        when None
          0_u64
      end
    end
  end

  def write_reg64!(reg_off: UInt64, val: UInt64)
    if reg_off == HPET_REG_CONFIG
      was_enabled = enabled?
      new_cfg = val & (HPET_CFG_ENABLE | HPET_CFG_LEGACY_RT)
      now_enabled = (new_cfg & HPET_CFG_ENABLE) != 0_u64
      if was_enabled && !now_enabled
        # Freeze main counter at current value
        @counter_base = main_counter
      elsif !was_enabled && now_enabled
        # Resume counting from current counter_base
        @start_ns = Clock.monotonic_ns
      end
      @config = new_cfg
    elsif reg_off == HPET_REG_INT_STATUS
      # R/WC: writing 1 clears the corresponding timer status bit
      clear_mask = val & 0x07_u64
      @int_status = @int_status & (clear_mask ^ 0xFFFF_FFFF_FFFF_FFFF_u64)
    elsif reg_off == HPET_REG_MAIN_COUNTER
      @counter_base = val
      @start_ns = Clock.monotonic_ns
    else
      match hpet_timer_index(reg_off)
        when Some(idx)
          sub = hpet_timer_reg_offset(reg_off)
          if sub == HPET_TIMER_OFF_CFG
            ro_mask = HPET_TN_INT_ROUTE_CAP | HPET_TN_SIZE_64_CAP |
              (if idx == 0_u64 then HPET_TN_PER_CAP else 0_u64 end)
            w_mask = if idx == 0_u64
              HPET_TN_WRITABLE_MASK
            else
              HPET_TN_WRITABLE_MASK & ((HPET_TN_PERIODIC | HPET_TN_VAL_SET) ^ 0xFFFF_FFFF_FFFF_FFFF_u64)
            end
            new_tn_cfg = (@timers[idx].config & ro_mask) | (val & w_mask)
            @timers[idx].config = new_tn_cfg
          elsif sub == HPET_TIMER_OFF_CMP
            cmp_val = if @timers[idx].mode32? then val & 0xFFFF_FFFF_u64 else val end
            if (@timers[idx].config & HPET_TN_PERIODIC) != 0_u64
              if (@timers[idx].config & HPET_TN_VAL_SET) != 0_u64
                @timers[idx].comparator = cmp_val
                @timers[idx].config = @timers[idx].config & (HPET_TN_VAL_SET ^ 0xFFFF_FFFF_FFFF_FFFF_u64)
              else
                @timers[idx].period = cmp_val
                @timers[idx].comparator = main_counter + cmp_val
              end
            else
              @timers[idx].comparator = cmp_val
            end
            @timers[idx].armed = true
          elsif sub == HPET_TIMER_OFF_FSB
            @timers[idx].fsb_route = val
          end
        when None
          nil
      end
    end
  end

  # MMIO read (supports 32-bit lo/hi and 64-bit aligned accesses, plus sub-word extraction)
  pub def mmio_read(addr: UInt64, len: UInt32) -> UInt64
    n = if len == 0_u32 then 4_u64 elsif len > 8_u32 then 8_u64 else len.to_u64 end
    return 0_u64 if addr < @base_gpa
    off = addr - @base_gpa
    return 0_u64 unless hpet_offset_valid?(off, n)

    reg_base = (off / 8_u64) * 8_u64
    byte_shift = (off - reg_base) * 8_u64
    full = read_reg64(reg_base)
    shifted = full >> byte_shift
    if n >= 8_u64
      shifted
    elsif n == 4_u64
      shifted & 0xFFFF_FFFF_u64
    elsif n == 2_u64
      shifted & 0xFFFF_u64
    else
      shifted & 0xFF_u64
    end
  end

  # MMIO write (supports 32-bit lo/hi read-modify-write and full 64-bit writes)
  pub def mmio_write!(addr: UInt64, len: UInt32, val: UInt64)
    n = if len == 0_u32 then 4_u64 elsif len > 8_u32 then 8_u64 else len.to_u64 end
    return if addr < @base_gpa
    off = addr - @base_gpa
    return unless hpet_offset_valid?(off, n)

    reg_base = (off / 8_u64) * 8_u64
    byte_off = off - reg_base
    if n == 8_u64 && byte_off == 0_u64
      write_reg64!(reg_base, val)
    elsif n == 4_u64 && byte_off == 0_u64
      cur = read_reg64(reg_base)
      merged = (cur & 0xFFFF_FFFF_0000_0000_u64) | (val & 0xFFFF_FFFF_u64)
      write_reg64!(reg_base, merged)
    elsif n == 4_u64 && byte_off == 4_u64
      cur = read_reg64(reg_base)
      merged = (cur & 0x0000_0000_FFFF_FFFF_u64) | ((val & 0xFFFF_FFFF_u64) << 32_u64)
      write_reg64!(reg_base, merged)
    else
      cur = read_reg64(reg_base)
      shift = byte_off * 8_u64
      mask = if n == 1_u64
        0xFF_u64 << shift
      elsif n == 2_u64
        0xFFFF_u64 << shift
      else
        0xFFFF_FFFF_u64 << shift
      end
      merged = (cur & (mask ^ 0xFFFF_FFFF_FFFF_FFFF_u64)) | ((val << shift) & mask)
      write_reg64!(reg_base, merged)
    end
  end

  # Check all 3 timers against current main counter; returns due IOAPIC GSI numbers
  pub def poll_pending_irqs! -> Array[UInt32]
    irqs = Array[UInt32].new
    return irqs unless enabled?

    now = main_counter
    leg = legacy_replacement?
    i = 0_u64
    while i < @timers.size
      if @timers[i].armed && @timers[i].int_enabled?
        cmp = @timers[i].comparator
        now_cmp = if @timers[i].mode32? then now & 0xFFFF_FFFF_u64 else now end
        if now_cmp >= cmp
          if (@timers[i].config & HPET_TN_INT_TYPE_LEVEL) != 0_u64
            @int_status = @int_status | (1_u64 << i)
          end
          irqs.push!(@timers[i].irq_route(leg))
          if @timers[i].periodic? && @timers[i].period > 0_u64
            @timers[i].comparator = now + @timers[i].period
          else
            @timers[i].armed = false
          end
        end
      end
      i += 1_u64
    end
    irqs
  end
end
