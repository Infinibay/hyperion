# Hyperion — Pure Demantoid ACPI 6.x & SMBIOS 3.0 Binary Table Generator
#
# Zero QEMU, zero custom C files.
# Generates spec-compliant binary tables for unmodified Ubuntu & Windows 11 kernels/UEFI:
# - Formally verified 8-bit modular ACPI checksum & alignment kernels
# - RSDP 2.0, XSDT, FADT (PM1a_CNT=0x604, PM_TMR=0x608, RESET_REG=0xCF9),
#   MADT/APIC (all SMP vCPUs + IOAPIC 0xFEC0_0000 + IRQ0->GSI2 ISO),
#   MCFG (PCIe ECAM 0xE000_0000), HPET (0xFED0_0000), TPM2 (CRB 0xFED4_0040, start method 7),
#   and valid DSDT AML (\_SB.PCI0, \_SB.COM1, \_SB.TPM MSFT0101, \_S5 soft poweroff)
# - SMBIOS 3.0 Entry Point + Type 0 Firmware + Type 1 System (UUID) + Type 4 CPU + Type 17 RAM

module HyperionAcpi

# ============================================================================
# Standard x86-64 Platform Physical Addresses & I/O Constants
# ============================================================================

pub const ACPI_RSDP_GPA: UInt64 = 0x000E_0000_u64
pub const ACPI_TABLES_GPA: UInt64 = 0x000E_1000_u64
pub const SMBIOS_ENTRY_GPA: UInt64 = 0x000F_0000_u64
pub const SMBIOS_TABLES_GPA: UInt64 = 0x000F_0100_u64

pub const ACPI_PM1A_EVT_BLK: UInt32 = 0x0600_u32
pub const ACPI_PM1A_CNT_BLK: UInt32 = 0x0604_u32
pub const ACPI_PM_TMR_BLK: UInt32 = 0x0608_u32
pub const ACPI_RESET_REG: UInt64 = 0x0CF9_u64
pub const ACPI_RESET_VALUE: UInt8 = 0x06_u8

pub const ACPI_IOAPIC_BASE: UInt32 = 0xFEC0_0000_u32
pub const ACPI_LAPIC_BASE: UInt32 = 0xFEE0_0000_u32
pub const ACPI_PCIE_ECAM_BASE: UInt64 = 0xE000_0000_u64
pub const ACPI_HPET_BASE: UInt64 = 0xFED0_0000_u64
pub const ACPI_TPM2_CRB_CTRL: UInt64 = 0xFED4_0040_u64
pub const ACPI_TPM2_START_CRB: UInt32 = 7_u32

# 64-bit PCIe MMIO aperture advertised in DSDT PCI0._CRS (64 GiB at 256 GiB)
# Accommodates large 64-bit prefetchable PCI BARs (e.g., 1-2 GiB IVSHMEM BAR2) without Code 12.
pub const ACPI_PCI_MMIO64_BASE: UInt64 = 0x0000_0040_0000_0000_u64
pub const ACPI_PCI_MMIO64_LEN: UInt64 = 0x0000_0010_0000_0000_u64
pub const ACPI_PCI_MMIO64_END: UInt64 = 0x0000_004F_FFFF_FFFF_u64

# QEMU/OVMF ACPI table-loader command constants (128-byte fixed command records)
pub const BIOS_LINKER_CMD_SIZE: UInt64 = 128_u64
pub const BIOS_LINKER_CMD_ALLOCATE: UInt32 = 1_u32
pub const BIOS_LINKER_CMD_ADD_POINTER: UInt32 = 2_u32
pub const BIOS_LINKER_CMD_ADD_CHECKSUM: UInt32 = 3_u32
pub const BIOS_LINKER_ZONE_HIGH: UInt8 = 1_u8
pub const BIOS_LINKER_ZONE_FSEG: UInt8 = 2_u8

# ============================================================================
# Formally Verified ACPI Checksum & Table Alignment Kernels
# ============================================================================

pub verified total def checksum_byte(sum: UInt64) -> res: UInt64
  ensures res < 256
  ensures ((sum + res) % 256) == 0

  (256 - (sum % 256)) % 256
end

pub verified total def acpi_checksum_valid?(sum: UInt64, check: UInt64) -> res: Bool
  requires check < 256
  ensures  res == (((sum + check) % 256) == 0)

  (((sum % 256) + check) % 256) == 0
end

pub verified total def acpi_align16(offset: UInt64) -> res: UInt64
  requires offset <= UInt64::MAX - 16
  ensures  res >= offset && res < offset + 16 && (res % 16) == 0

  rem = offset % 16
  if rem == 0
    offset
  else
    offset + (16 - rem)
  end
end

pub verified total def acpi_align64(offset: UInt64) -> res: UInt64
  requires offset <= UInt64::MAX - 64
  ensures  res >= offset && res < offset + 64 && (res % 64) == 0

  rem = offset % 64
  if rem == 0
    offset
  else
    offset + (64 - rem)
  end
end

pub verified total def acpi_header_len_valid?(length: UInt64) -> res: Bool
  ensures res == (length >= 36)

  length >= 36
end

# Verified PCI _PRT routing: maps PCI slots 1..31, pins INTA(0)..INTD(3) to IOAPIC GSIs 16..23
pub verified total def pci_prt_gsi(slot: UInt64, pin: UInt64) -> res: UInt64
  requires slot >= 1 && slot <= 31 && pin <= 3
  ensures  res >= 16 && res <= 23
  ensures  res == 16 + ((slot - 1 + pin) % 8)

  16 + ((slot - 1 + pin) % 8)
end

pub verified total def linker_cmd_offset(cmd_index: UInt64) -> res: UInt64
  requires cmd_index <= 1024
  ensures  res == cmd_index * 128
  ensures  (res % 128) == 0

  cmd_index * 128
end

pub verified total def acpi_mmio64_range_valid?(base: UInt64, len: UInt64) -> res: Bool
  ensures res == (base >= 0x1_0000_0000 && len > 0 && base <= UInt64::MAX - len)

  base >= 0x1_0000_0000 && len > 0 && base <= UInt64::MAX - len
end

# ============================================================================
# Binary Byte Packing Helpers
# ============================================================================

def push_u8!(mut buf: Array[UInt8], v: UInt8)
  buf.push!(v)
end

def push_u16!(mut buf: Array[UInt8], v: UInt16)
  buf.push!((v & 0xFF_u16).to_u8)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
end

def push_u32!(mut buf: Array[UInt8], v: UInt32)
  buf.push!((v & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
end

def push_u64!(mut buf: Array[UInt8], v: UInt64)
  push_u32!(mut buf, (v & 0xFFFFFFFF_u64).to_u32)
  push_u32!(mut buf, ((v >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
end

def push_str_fixed!(mut buf: Array[UInt8], s: StrView, width: UInt64, pad: UInt8 = 0x20_u8)
  b = s.as_bytes
  i = 0_u64
  while i < width
    if i < b.size
      buf.push!(b[i])
    else
      buf.push!(pad)
    end
    i += 1_u64
  end
end

def push_cstr!(mut buf: Array[UInt8], s: StrView)
  b = s.as_bytes
  i = 0_u64
  while i < b.size
    buf.push!(b[i])
    i += 1_u64
  end
  buf.push!(0_u8)
end

def push_bytes!(mut dst: Array[UInt8], src: Array[UInt8])
  i = 0_u64
  while i < src.size
    dst.push!(src[i])
    i += 1_u64
  end
end

def push_zeros!(mut buf: Array[UInt8], count: UInt64)
  i = 0_u64
  while i < count
    buf.push!(0_u8)
    i += 1_u64
  end
end

def write_u32_at!(mut buf: Array[UInt8], off: UInt64, v: UInt32)
  buf[off] = (v & 0xFF_u32).to_u8
  buf[off + 1_u64] = ((v >> 8_u32) & 0xFF_u32).to_u8
  buf[off + 2_u64] = ((v >> 16_u32) & 0xFF_u32).to_u8
  buf[off + 3_u64] = ((v >> 24_u32) & 0xFF_u32).to_u8
end

def sum_bytes(buf: Array[UInt8], start_idx: UInt64, count: UInt64) -> UInt64
  total = 0_u64
  i = 0_u64
  while i < count && (start_idx + i) < buf.size
    total += buf[start_idx + i].to_u64
    i += 1_u64
  end
  total
end

pub def verify_table_checksum(buf: Array[UInt8]) -> Bool
  return false if buf.size == 0_u64
  (sum_bytes(buf, 0_u64, buf.size) % 256_u64) == 0_u64
end

pub def verify_rsdp_checksum(rsdp: Array[UInt8]) -> Bool
  return false if rsdp.size < 36_u64
  v1_ok = (sum_bytes(rsdp, 0_u64, 20_u64) % 256_u64) == 0_u64
  v2_ok = (sum_bytes(rsdp, 0_u64, 36_u64) % 256_u64) == 0_u64
  v1_ok && v2_ok
end

# Generic Address Structure (ACPI 6.x GAS, 12 bytes)
def push_gas!(mut buf: Array[UInt8], space_id: UInt8, bit_width: UInt8, bit_offset: UInt8, access_size: UInt8, addr: UInt64)
  push_u8!(mut buf, space_id)
  push_u8!(mut buf, bit_width)
  push_u8!(mut buf, bit_offset)
  push_u8!(mut buf, access_size)
  push_u64!(mut buf, addr)
end

def begin_acpi_header(sig: StrView, rev: UInt8) -> Array[UInt8]
  t = Array[UInt8].new
  push_str_fixed!(mut t, sig, 4_u64, 0x20_u8)
  push_u32!(mut t, 0_u32)                      # Length (patched on finalize)
  push_u8!(mut t, rev)                         # Revision
  push_u8!(mut t, 0_u8)                        # Checksum (patched on finalize)
  push_str_fixed!(mut t, "HYPR  ", 6_u64)      # OEM ID
  push_str_fixed!(mut t, "HYPERION", 8_u64)    # OEM Table ID
  push_u32!(mut t, 1_u32)                      # OEM Revision
  push_str_fixed!(mut t, "HYPR", 4_u64)        # Creator ID
  push_u32!(mut t, 1_u32)                      # Creator Revision
  t
end

def finalize_acpi_table!(mut t: Array[UInt8])
  len32 = t.size.to_u32
  write_u32_at!(mut t, 4_u64, len32)
  t[9] = 0_u8
  s = sum_bytes(t, 0_u64, t.size)
  t[9] = checksum_byte(s).to_u8
end

# ============================================================================
# Minimal Spec-Valid AML Encoder for DSDT (\_SB.PCI0, COM1, TPM, \_S5)
# ============================================================================

def aml_push_pkg_len!(mut out: Array[UInt8], payload_len: UInt64)
  if payload_len + 1_u64 < 64_u64
    out.push!((payload_len + 1_u64).to_u8)
  elsif payload_len + 2_u64 < 4096_u64
    total = payload_len + 2_u64
    out.push!((0x40_u64 | (total & 0x0F_u64)).to_u8)
    out.push!(((total >> 4_u64) & 0xFF_u64).to_u8)
  else
    total = payload_len + 3_u64
    out.push!((0x80_u64 | (total & 0x0F_u64)).to_u8)
    out.push!(((total >> 4_u64) & 0xFF_u64).to_u8)
    out.push!(((total >> 12_u64) & 0xFF_u64).to_u8)
  end
end

def aml_wrap_op(op: UInt8, payload: Array[UInt8]) -> Array[UInt8]
  out = Array[UInt8].new
  out.push!(op)
  aml_push_pkg_len!(mut out, payload.size)
  push_bytes!(mut out, payload)
  out
end

def aml_wrap_ext_op(ext_op: UInt8, payload: Array[UInt8]) -> Array[UInt8]
  out = Array[UInt8].new
  out.push!(0x5B_u8)
  out.push!(ext_op)
  aml_push_pkg_len!(mut out, payload.size)
  push_bytes!(mut out, payload)
  out
end

def aml_name_seg!(mut out: Array[UInt8], seg: StrView)
  push_str_fixed!(mut out, seg, 4_u64, 0x5F_u8)
end

def aml_name_int!(mut out: Array[UInt8], name: StrView, val: UInt32)
  out.push!(0x08_u8) # NameOp
  aml_name_seg!(mut out, name)
  if val == 0_u32
    out.push!(0x00_u8)
  elsif val == 1_u32
    out.push!(0x01_u8)
  elsif val <= 0xFF_u32
    out.push!(0x0A_u8)
    out.push!(val.to_u8)
  elsif val <= 0xFFFF_u32
    out.push!(0x0B_u8)
    push_u16!(mut out, val.to_u16)
  else
    out.push!(0x0C_u8)
    push_u32!(mut out, val)
  end
end

def aml_name_str!(mut out: Array[UInt8], name: StrView, s: StrView)
  out.push!(0x08_u8) # NameOp
  aml_name_seg!(mut out, name)
  out.push!(0x0D_u8) # StringPrefix
  push_cstr!(mut out, s)
end

def aml_buffer(data: Array[UInt8]) -> Array[UInt8]
  inner = Array[UInt8].new
  # BufferSize integer
  if data.size <= 0xFF_u64
    inner.push!(0x0A_u8)
    inner.push!(data.size.to_u8)
  else
    inner.push!(0x0B_u8)
    push_u16!(mut inner, data.size.to_u16)
  end
  push_bytes!(mut inner, data)
  aml_wrap_op(0x11_u8, inner) # BufferOp
end

def aml_name_crs!(mut out: Array[UInt8], res_bytes: Array[UInt8])
  out.push!(0x08_u8) # NameOp
  aml_name_seg!(mut out, "_CRS")
  buf = aml_buffer(res_bytes)
  push_bytes!(mut out, buf)
end

# Encodes EISAID("PNP0A08") = 0x080AD041, ("PNP0A03") = 0x030AD041, ("PNP0501") = 0x0105D041, ("PNP0103") = 0x0301D041
def hex_upper_char(n: UInt32) -> UInt8
  v = n & 0x0F_u32
  if v < 10_u32
    (48_u32 + v).to_u8
  else
    (55_u32 + v).to_u8
  end
end

def push_cpu_name_seg!(mut out: Array[UInt8], idx: UInt32)
  out.push!(0x43_u8) # 'C'
  out.push!(0x50_u8) # 'P'
  out.push!(hex_upper_char((idx >> 4_u32) & 0x0F_u32))
  out.push!(hex_upper_char(idx & 0x0F_u32))
end

def build_dsdt_table(vcpu_count: UInt32, enable_tpm: Bool) -> Array[UInt8]
  dsdt = begin_acpi_header("DSDT", 2_u8)

  # Root-scope Name(\PICM, Zero) & Method(\_PIC, 1, NotSerialized) { Store(Arg0, \PICM) }
  dsdt.push!(0x08_u8) # NameOp
  dsdt.push!(0x5C_u8) # '\'
  aml_name_seg!(mut dsdt, "PICM")
  dsdt.push!(0x00_u8) # ZeroOp

  pic_method = Array[UInt8].new
  pic_method.push!(0x5C_u8) # '\'
  aml_name_seg!(mut pic_method, "_PIC")
  pic_method.push!(0x01_u8) # MethodFlags: 1 arg, NotSerialized
  pic_method.push!(0x70_u8) # StoreOp
  pic_method.push!(0x68_u8) # Arg0Op
  pic_method.push!(0x5C_u8) # '\'
  aml_name_seg!(mut pic_method, "PICM")
  push_bytes!(mut dsdt, aml_wrap_op(0x14_u8, pic_method)) # MethodOp

  sb_body = Array[UInt8].new
  sb_body.push!(0x5C_u8) # RootChar '\'
  aml_name_seg!(mut sb_body, "_SB_")

  # 0. Processor Devices CP00..CPNN (_HID "ACPI0007", _UID i, _STA 0x0F) matching MADT
  cpus = if vcpu_count == 0_u32 then 1_u32 elsif vcpu_count > 255_u32 then 255_u32 else vcpu_count end
  ci = 0_u32
  while ci < cpus
    cpu_dev = Array[UInt8].new
    push_cpu_name_seg!(mut cpu_dev, ci)
    aml_name_str!(mut cpu_dev, "_HID", "ACPI0007")
    aml_name_int!(mut cpu_dev, "_UID", ci)
    aml_name_int!(mut cpu_dev, "_STA", 0x0F_u32)
    push_bytes!(mut sb_body, aml_wrap_ext_op(0x82_u8, cpu_dev))
    ci += 1_u32
  end

  # 1. Device(PCI0): PCI Express Root Bridge
  pci0 = Array[UInt8].new
  aml_name_seg!(mut pci0, "PCI0")
  aml_name_int!(mut pci0, "_HID", 0x080AD041_u32) # EISAID("PNP0A08")
  aml_name_int!(mut pci0, "_CID", 0x030AD041_u32) # EISAID("PNP0A03")
  aml_name_int!(mut pci0, "_ADR", 0_u32)
  aml_name_int!(mut pci0, "_UID", 0_u32)
  aml_name_int!(mut pci0, "_BBN", 0_u32)
  aml_name_int!(mut pci0, "_SEG", 0_u32)

  # PCI0 _CRS: Bus 0..255 + IO 0x0000..0x0CF7 + IO 0x0D00..0xFFFF + Mem32 0xC0000000..0xDFFFFFFF + Mem64 0x40_0000_0000..0x4F_FFFF_FFFF
  pci_crs = Array[UInt8].new
  # 1. WordBusNumber (Resource Type 2, Min=0, Max=0xFF, Len=0x100)
  push_u8!(mut pci_crs, 0x88_u8)
  push_u16!(mut pci_crs, 13_u16)
  push_u8!(mut pci_crs, 0x02_u8) # Bus number range
  push_u8!(mut pci_crs, 0x0C_u8) # MinFixed | MaxFixed
  push_u8!(mut pci_crs, 0x00_u8)
  push_u16!(mut pci_crs, 0x0000_u16) # Granularity
  push_u16!(mut pci_crs, 0x0000_u16) # Min
  push_u16!(mut pci_crs, 0x00FF_u16) # Max
  push_u16!(mut pci_crs, 0x0000_u16) # Translation
  push_u16!(mut pci_crs, 0x0100_u16) # Length

  # 2. WordIO window 0x0000..0x0CF7 (len 0x0CF8, below PCI config ports 0xCF8..0xCFF)
  push_u8!(mut pci_crs, 0x88_u8)
  push_u16!(mut pci_crs, 13_u16)
  push_u8!(mut pci_crs, 0x01_u8) # I/O range
  push_u8!(mut pci_crs, 0x0C_u8) # MinFixed | MaxFixed
  push_u8!(mut pci_crs, 0x03_u8) # EntireRange (ISA + Non-ISA)
  push_u16!(mut pci_crs, 0x0000_u16) # Granularity
  push_u16!(mut pci_crs, 0x0000_u16) # Min
  push_u16!(mut pci_crs, 0x0CF7_u16) # Max
  push_u16!(mut pci_crs, 0x0000_u16) # Translation
  push_u16!(mut pci_crs, 0x0CF8_u16) # Length

  # 3. WordIO window 0x0D00..0xFFFF (len 0xF300, above PCI config ports 0xCF8..0xCFF)
  push_u8!(mut pci_crs, 0x88_u8)
  push_u16!(mut pci_crs, 13_u16)
  push_u8!(mut pci_crs, 0x01_u8) # I/O range
  push_u8!(mut pci_crs, 0x0C_u8) # MinFixed | MaxFixed
  push_u8!(mut pci_crs, 0x03_u8) # EntireRange (ISA + Non-ISA)
  push_u16!(mut pci_crs, 0x0000_u16) # Granularity
  push_u16!(mut pci_crs, 0x0D00_u16) # Min
  push_u16!(mut pci_crs, 0xFFFF_u16) # Max
  push_u16!(mut pci_crs, 0x0000_u16) # Translation
  push_u16!(mut pci_crs, 0xF300_u16) # Length

  # 4. DWordMemory 32-bit PCI MMIO window (0xC000_0000..0xDFFF_FFFF, len 0x2000_0000 = 512 MiB above LOW_RAM_MAX)
  push_u8!(mut pci_crs, 0x87_u8)
  push_u16!(mut pci_crs, 23_u16)
  push_u8!(mut pci_crs, 0x00_u8) # Memory range
  push_u8!(mut pci_crs, 0x0C_u8) # MinFixed | MaxFixed
  push_u8!(mut pci_crs, 0x01_u8) # ReadWrite
  push_u32!(mut pci_crs, 0_u32)
  push_u32!(mut pci_crs, 0xC000_0000_u32)
  push_u32!(mut pci_crs, 0xDFFF_FFFF_u32)
  push_u32!(mut pci_crs, 0_u32)
  push_u32!(mut pci_crs, 0x2000_0000_u32)

  # 5. QWordMemory 64-bit PCI MMIO aperture (0x40_0000_0000..0x4F_FFFF_FFFF, len 64 GiB)
  push_u8!(mut pci_crs, 0x8A_u8)
  push_u16!(mut pci_crs, 43_u16)
  push_u8!(mut pci_crs, 0x00_u8) # Memory range
  push_u8!(mut pci_crs, 0x0C_u8) # MinFixed | MaxFixed
  push_u8!(mut pci_crs, 0x01_u8) # ReadWrite
  push_u64!(mut pci_crs, 0_u64)  # Granularity
  push_u64!(mut pci_crs, ACPI_PCI_MMIO64_BASE) # Min
  push_u64!(mut pci_crs, ACPI_PCI_MMIO64_END)  # Max
  push_u64!(mut pci_crs, 0_u64)                # Translation
  push_u64!(mut pci_crs, ACPI_PCI_MMIO64_LEN)  # Length

  # EndTag
  push_u8!(mut pci_crs, 0x79_u8)
  push_u8!(mut pci_crs, 0x00_u8)
  aml_name_crs!(mut pci0, pci_crs)

  # PCI0 _PRT: Route PCI slots 1..31 pins INTA(0)..INTD(3) -> IOAPIC GSIs 16..23
  prt_entries = Array[UInt8].new
  prt_entries.push!(124_u8) # NumElements = 31 slots * 4 pins
  slot = 1_u64
  while slot <= 31_u64
    pin = 0_u64
    while pin < 4_u64
      ent = Array[UInt8].new
      ent.push!(4_u8) # Package(4) { Address, Pin, Source=0, SourceIndex=GSI }
      # 1. Address = (slot << 16) | 0xFFFF
      ent.push!(0x0C_u8) # DWordPrefix
      push_u32!(mut ent, ((slot << 16_u64) | 0xFFFF_u64).to_u32)
      # 2. Pin = 0..3
      if pin == 0_u64
        ent.push!(0x00_u8)
      elsif pin == 1_u64
        ent.push!(0x01_u8)
      else
        ent.push!(0x0A_u8)
        ent.push!(pin.to_u8)
      end
      # 3. Source = 0 (static GSI, no PCI link device)
      ent.push!(0x00_u8)
      # 4. Source Index = IOAPIC GSI 16..23
      gsi = pci_prt_gsi(slot, pin)
      ent.push!(0x0A_u8) # BytePrefix
      ent.push!(gsi.to_u8)
      push_bytes!(mut prt_entries, aml_wrap_op(0x12_u8, ent))
      pin += 1_u64
    end
    slot += 1_u64
  end
  pci0.push!(0x08_u8) # NameOp
  aml_name_seg!(mut pci0, "_PRT")
  push_bytes!(mut pci0, aml_wrap_op(0x12_u8, prt_entries))

  # PCI0 _OSC: Method(_OSC, 4, NotSerialized) { Return(Arg3) } granting native PCIe control
  osc_method = Array[UInt8].new
  aml_name_seg!(mut osc_method, "_OSC")
  osc_method.push!(0x04_u8) # 4 args, NotSerialized
  osc_method.push!(0xA4_u8) # ReturnOp
  osc_method.push!(0x6B_u8) # Arg3Op
  push_bytes!(mut pci0, aml_wrap_op(0x14_u8, osc_method))

  push_bytes!(mut sb_body, aml_wrap_ext_op(0x82_u8, pci0))

  # 1b. Device(HPET): IA-PC High Precision Event Timer at 0xFED0_0000..0xFED0_03FF
  hpet_dev = Array[UInt8].new
  aml_name_seg!(mut hpet_dev, "HPET")
  aml_name_int!(mut hpet_dev, "_HID", 0x0301D041_u32) # EISAID("PNP0103")
  aml_name_int!(mut hpet_dev, "_UID", 0_u32)
  aml_name_int!(mut hpet_dev, "_STA", 0x0F_u32)
  hpet_crs = Array[UInt8].new
  # Memory32Fixed (0x86): RW=1, Base=0xFED0_0000, Len=0x0400
  push_u8!(mut hpet_crs, 0x86_u8)
  push_u16!(mut hpet_crs, 9_u16)
  push_u8!(mut hpet_crs, 0x01_u8)
  push_u32!(mut hpet_crs, 0xFED0_0000_u32)
  push_u32!(mut hpet_crs, 0x0000_0400_u32)
  # EndTag
  push_u8!(mut hpet_crs, 0x79_u8)
  push_u8!(mut hpet_crs, 0x00_u8)
  aml_name_crs!(mut hpet_dev, hpet_crs)
  push_bytes!(mut sb_body, aml_wrap_ext_op(0x82_u8, hpet_dev))

  # 2. Device(COM1): 16550A UART at 0x3F8, IRQ 4
  com1 = Array[UInt8].new
  aml_name_seg!(mut com1, "COM1")
  aml_name_int!(mut com1, "_HID", 0x0105D041_u32) # EISAID("PNP0501")
  aml_name_int!(mut com1, "_UID", 1_u32)
  aml_name_int!(mut com1, "_STA", 0x0F_u32)
  com_crs = Array[UInt8].new
  # IO Port Descriptor (0x47): Decode16=1, Min=0x3F8, Max=0x3F8, Align=1, Len=8
  push_u8!(mut com_crs, 0x47_u8)
  push_u8!(mut com_crs, 0x01_u8)
  push_u16!(mut com_crs, 0x03F8_u16)
  push_u16!(mut com_crs, 0x03F8_u16)
  push_u8!(mut com_crs, 0x01_u8)
  push_u8!(mut com_crs, 0x08_u8)
  # IRQNoFlags (0x22): IRQ 4 (bit 4 = 0x0010)
  push_u8!(mut com_crs, 0x22_u8)
  push_u16!(mut com_crs, 0x0010_u16)
  # EndTag
  push_u8!(mut com_crs, 0x79_u8)
  push_u8!(mut com_crs, 0x00_u8)
  aml_name_crs!(mut com1, com_crs)
  push_bytes!(mut sb_body, aml_wrap_ext_op(0x82_u8, com1))

  # 3. Device(TPM): Windows 11 & Linux TPM 2.0 CRB Device (MSFT0101 at 0xFED4_0000..0xFED4_4FFF)
  if enable_tpm
    tpm = Array[UInt8].new
    aml_name_seg!(mut tpm, "TPM_")
    aml_name_str!(mut tpm, "_HID", "MSFT0101")
    aml_name_int!(mut tpm, "_UID", 1_u32)
    aml_name_int!(mut tpm, "_STA", 0x0F_u32)
    tpm_crs = Array[UInt8].new
    # Memory32Fixed (0x86): RW=1, Base=0xFED4_0000, Len=0x5000
    push_u8!(mut tpm_crs, 0x86_u8)
    push_u16!(mut tpm_crs, 9_u16)
    push_u8!(mut tpm_crs, 0x01_u8)
    push_u32!(mut tpm_crs, 0xFED4_0000_u32)
    push_u32!(mut tpm_crs, 0x0000_5000_u32)
    # EndTag
    push_u8!(mut tpm_crs, 0x79_u8)
    push_u8!(mut tpm_crs, 0x00_u8)
    aml_name_crs!(mut tpm, tpm_crs)
    push_bytes!(mut sb_body, aml_wrap_ext_op(0x82_u8, tpm))
  end

  # Emit Scope(\_SB)
  push_bytes!(mut dsdt, aml_wrap_op(0x10_u8, sb_body))

  # 4. Name(\_S5_, Package(4) { 0x05, 0x05, 0x00, 0x00 }) for clean ACPI S5 poweroff
  dsdt.push!(0x08_u8) # NameOp
  dsdt.push!(0x5C_u8) # '\'
  aml_name_seg!(mut dsdt, "_S5_")
  s5_pkg = Array[UInt8].new
  s5_pkg.push!(4_u8)    # NumElements
  s5_pkg.push!(0x0A_u8) # BytePrefix
  s5_pkg.push!(0x05_u8) # SLP_TYPa = 5
  s5_pkg.push!(0x0A_u8) # BytePrefix
  s5_pkg.push!(0x05_u8) # SLP_TYPb = 5
  s5_pkg.push!(0x00_u8) # Reserved
  s5_pkg.push!(0x00_u8) # Reserved
  push_bytes!(mut dsdt, aml_wrap_op(0x12_u8, s5_pkg)) # PackageOp

  finalize_acpi_table!(mut dsdt)
  dsdt
end

# ============================================================================
# Individual ACPI 6.x Table Builders
# ============================================================================

# 64-byte Firmware ACPI Control Structure (FACS, ACPI 6.x Section 5.2.10, 64-byte aligned, no checksum)
def build_facs_table -> Array[UInt8]
  t = Array[UInt8].new
  push_str_fixed!(mut t, "FACS", 4_u64, 0x20_u8) # Offset 0: Signature
  push_u32!(mut t, 64_u32)                       # Offset 4: Length = 64
  push_u32!(mut t, 0_u32)                        # Offset 8: Hardware Signature
  push_u32!(mut t, 0_u32)                        # Offset 12: Firmware Waking Vector
  push_u32!(mut t, 0_u32)                        # Offset 16: Global Lock
  push_u32!(mut t, 0_u32)                        # Offset 20: Flags
  push_u64!(mut t, 0_u64)                        # Offset 24: X_Firmware Waking Vector
  push_u8!(mut t, 2_u8)                          # Offset 32: Version = 2
  push_zeros!(mut t, 31_u64)                     # Offset 33..63: Reserved + OSPM Flags
  t
end

def build_fadt_table(dsdt_gpa: UInt64, facs_gpa: UInt64 = 0_u64) -> Array[UInt8]
  t = begin_acpi_header("FACP", 6_u8)
  # Offset 36: FIRMWARE_CTRL (32-bit FACS), DSDT (32-bit)
  push_u32!(mut t, (facs_gpa & 0xFFFFFFFF_u64).to_u32)
  push_u32!(mut t, (dsdt_gpa & 0xFFFFFFFF_u64).to_u32)
  # Offset 44: Reserved(1), Preferred_PM_Profile(1=Desktop), SCI_INT(2=9), SMI_CMD(4=0)
  push_u8!(mut t, 0_u8)
  push_u8!(mut t, 1_u8)
  push_u16!(mut t, 9_u16)
  push_u32!(mut t, 0_u32)
  # Offset 52: ACPI_ENABLE(1), ACPI_DISABLE(1), S4BIOS_REQ(1), PSTATE_CNT(1)
  push_zeros!(mut t, 4_u64)
  # Offset 56: PM1a_EVT_BLK, PM1b_EVT_BLK, PM1a_CNT_BLK, PM1b_CNT_BLK
  push_u32!(mut t, ACPI_PM1A_EVT_BLK)
  push_u32!(mut t, 0_u32)
  push_u32!(mut t, ACPI_PM1A_CNT_BLK)
  push_u32!(mut t, 0_u32)
  # Offset 72: PM2_CNT_BLK(4), PM_TMR_BLK(4), GPE0_BLK(4), GPE1_BLK(4)
  push_u32!(mut t, 0_u32)
  push_u32!(mut t, ACPI_PM_TMR_BLK)
  push_u32!(mut t, 0_u32)
  push_u32!(mut t, 0_u32)
  # Offset 88: PM1_EVT_LEN(1=4), PM1_CNT_LEN(1=2), PM2_CNT_LEN(1=0), PM_TMR_LEN(1=4)
  push_u8!(mut t, 4_u8)
  push_u8!(mut t, 2_u8)
  push_u8!(mut t, 0_u8)
  push_u8!(mut t, 4_u8)
  # Offset 92: GPE0_BLK_LEN(1), GPE1_BLK_LEN(1), GPE1_BASE(1), CST_CNT(1)
  push_zeros!(mut t, 4_u64)
  # Offset 96: P_LVL2_LAT(2), P_LVL3_LAT(2), FLUSH_SIZE(2), FLUSH_STRIDE(2)
  push_u16!(mut t, 0x0065_u16)
  push_u16!(mut t, 0x03E9_u16)
  push_u16!(mut t, 0_u16)
  push_u16!(mut t, 0_u16)
  # Offset 104: DUTY_OFFSET(1), DUTY_WIDTH(1), DAY_ALRM(1), MON_ALRM(1), CENTURY(1=0x32)
  push_u8!(mut t, 0_u8)
  push_u8!(mut t, 0_u8)
  push_u8!(mut t, 0_u8)
  push_u8!(mut t, 0_u8)
  push_u8!(mut t, 0x32_u8)
  # Offset 109: IAPC_BOOT_ARCH (2): Legacy devices + 8042 present (0x0003)
  push_u16!(mut t, 0x0003_u16)
  # Offset 111: Reserved(1)
  push_u8!(mut t, 0_u8)
  # Offset 112: FLAGS (4): WBINVD(0) | SLP_BUTTON(5) | FIX_RTC(6) | TMR_VAL_EXT(8) | RESET_REG_SUP(10)
  # Note: PWR_BUTTON (bit 4) is 0 so fixed-feature PM1a power button is active (matches AcpiPm).
  push_u32!(mut t, 0x0000_0561_u32)
  # Offset 116: RESET_REG (GAS 12B: System I/O=1, width=8, offset=0, access=1, addr=0xCF9)
  push_gas!(mut t, 1_u8, 8_u8, 0_u8, 1_u8, ACPI_RESET_REG)
  # Offset 128: RESET_VALUE(1), ARM_BOOT_ARCH(2), FADT_MINOR_VER(1=3)
  push_u8!(mut t, ACPI_RESET_VALUE)
  push_u16!(mut t, 0_u16)
  push_u8!(mut t, 3_u8)
  # Offset 132: X_FIRMWARE_CTRL(8), X_DSDT(8)
  push_u64!(mut t, facs_gpa)
  push_u64!(mut t, dsdt_gpa)
  # Offset 148: X_PM1a_EVT_BLK (12B), X_PM1b_EVT_BLK (12B)
  push_gas!(mut t, 1_u8, 32_u8, 0_u8, 2_u8, ACPI_PM1A_EVT_BLK.to_u64)
  push_gas!(mut t, 0_u8, 0_u8, 0_u8, 0_u8, 0_u64)
  # Offset 172: X_PM1a_CNT_BLK (12B), X_PM1b_CNT_BLK (12B)
  push_gas!(mut t, 1_u8, 16_u8, 0_u8, 2_u8, ACPI_PM1A_CNT_BLK.to_u64)
  push_gas!(mut t, 0_u8, 0_u8, 0_u8, 0_u8, 0_u64)
  # Offset 196: X_PM2_CNT_BLK (12B), X_PM_TMR_BLK (12B)
  push_gas!(mut t, 0_u8, 0_u8, 0_u8, 0_u8, 0_u64)
  push_gas!(mut t, 1_u8, 32_u8, 0_u8, 3_u8, ACPI_PM_TMR_BLK.to_u64)
  # Offset 220: X_GPE0_BLK (12B), X_GPE1_BLK (12B), SLEEP_CONTROL_REG (12B), SLEEP_STATUS_REG (12B)
  push_zeros!(mut t, 48_u64)
  # Offset 268: Hypervisor Vendor Identity (8B = "HYPERION")
  push_str_fixed!(mut t, "HYPERION", 8_u64)

  finalize_acpi_table!(mut t)
  t
end

def build_madt_table(vcpu_count: UInt32) -> Array[UInt8]
  t = begin_acpi_header("APIC", 4_u8)
  # Local APIC Address (4) + Flags (4: PCAT_COMPAT = 1)
  push_u32!(mut t, ACPI_LAPIC_BASE)
  push_u32!(mut t, 1_u32)

  cpus = if vcpu_count == 0_u32 then 1_u32 else vcpu_count end
  i = 0_u32
  while i < cpus
    # Type 0: Processor Local APIC (8 bytes)
    push_u8!(mut t, 0_u8)         # Type
    push_u8!(mut t, 8_u8)         # Length
    push_u8!(mut t, i.to_u8)      # ACPI Processor UID
    push_u8!(mut t, i.to_u8)      # APIC ID
    push_u32!(mut t, 1_u32)       # Flags: Enabled
    i += 1_u32
  end

  # Type 1: I/O APIC (12 bytes) at 0xFEC0_0000
  push_u8!(mut t, 1_u8)
  push_u8!(mut t, 12_u8)
  push_u8!(mut t, 0_u8)                # IOAPIC ID
  push_u8!(mut t, 0_u8)                # Reserved
  push_u32!(mut t, ACPI_IOAPIC_BASE)   # IOAPIC Physical Address
  push_u32!(mut t, 0_u32)              # Global System Interrupt Base

  # Type 2: Interrupt Source Override (IRQ0 -> GSI 2, standard PIT routing)
  push_u8!(mut t, 2_u8)
  push_u8!(mut t, 10_u8)
  push_u8!(mut t, 0_u8)                # Bus = ISA
  push_u8!(mut t, 0_u8)                # Source = IRQ 0
  push_u32!(mut t, 2_u32)              # Global System Interrupt = 2
  push_u16!(mut t, 0_u16)              # Flags = Conforms to bus

  # Type 2: Interrupt Source Override (ACPI SCI IRQ9 -> GSI 9, Active High Level)
  push_u8!(mut t, 2_u8)
  push_u8!(mut t, 10_u8)
  push_u8!(mut t, 0_u8)                # Bus = ISA
  push_u8!(mut t, 9_u8)                # Source = IRQ 9
  push_u32!(mut t, 9_u32)              # GSI = 9
  push_u16!(mut t, 0x000D_u16)         # Active High | Level Triggered

  # Type 4: Local APIC NMI (LINT#1 on all CPUs)
  push_u8!(mut t, 4_u8)
  push_u8!(mut t, 6_u8)
  push_u8!(mut t, 0xFF_u8)             # All processors
  push_u16!(mut t, 0_u16)
  push_u8!(mut t, 1_u8)                # LINT#1

  finalize_acpi_table!(mut t)
  t
end

def build_mcfg_table(ecam_base: UInt64) -> Array[UInt8]
  t = begin_acpi_header("MCFG", 1_u8)
  push_zeros!(mut t, 8_u64)            # Reserved
  # Single PCIe ECAM allocation entry (16 bytes)
  push_u64!(mut t, ecam_base)          # Base Address
  push_u16!(mut t, 0_u16)              # Segment Group 0
  push_u8!(mut t, 0_u8)                # Start Bus 0
  push_u8!(mut t, 255_u8)              # End Bus 255
  push_u32!(mut t, 0_u32)              # Reserved
  finalize_acpi_table!(mut t)
  t
end

def build_hpet_table -> Array[UInt8]
  t = begin_acpi_header("HPET", 1_u8)
  push_u32!(mut t, 0x8086A201_u32)     # Event Timer Block ID (32-bit, 3 timers, LegacyReplacement)
  push_gas!(mut t, 0_u8, 64_u8, 0_u8, 0_u8, ACPI_HPET_BASE)
  push_u8!(mut t, 0_u8)                # HPET Number
  push_u16!(mut t, 128_u16)            # Min Clock Tick
  push_u8!(mut t, 0_u8)                # Page Protection
  finalize_acpi_table!(mut t)
  t
end

# TCG ACPI TPM2 Table (rev 4, 52 bytes): Control Area 0xFED4_0040, Start Method 7 (CRB for Windows 11!)
def build_tpm2_table -> Array[UInt8]
  t = begin_acpi_header("TPM2", 4_u8)
  push_u16!(mut t, 0_u16)              # Platform Class: 0 = Client
  push_u16!(mut t, 0_u16)              # Reserved
  push_u64!(mut t, ACPI_TPM2_CRB_CTRL) # Control Area Physical Address (0xFED4_0040)
  push_u32!(mut t, ACPI_TPM2_START_CRB)# Start Method = 7 (CRB)
  finalize_acpi_table!(mut t)
  t
end

def build_xsdt_table(entry_gpas: Array[UInt64]) -> Array[UInt8]
  t = begin_acpi_header("XSDT", 1_u8)
  i = 0_u64
  while i < entry_gpas.size
    push_u64!(mut t, entry_gpas[i])
    i += 1_u64
  end
  finalize_acpi_table!(mut t)
  t
end

def build_rsdp20(xsdt_gpa: UInt64) -> Array[UInt8]
  r = Array[UInt8].new
  push_str_fixed!(mut r, "RSD PTR ", 8_u64)
  push_u8!(mut r, 0_u8)                # Offset 8: v1 Checksum
  push_str_fixed!(mut r, "HYPR  ", 6_u64)
  push_u8!(mut r, 2_u8)                # Offset 15: Revision 2 (ACPI 2.0+)
  push_u32!(mut r, 0_u32)              # Offset 16: RsdtAddress (unused in 2.0)
  push_u32!(mut r, 36_u32)             # Offset 20: Length = 36
  push_u64!(mut r, xsdt_gpa)           # Offset 24: XsdtAddress
  push_u8!(mut r, 0_u8)                # Offset 32: Extended Checksum
  push_zeros!(mut r, 3_u64)            # Offset 33..35: Reserved

  s1 = sum_bytes(r, 0_u64, 20_u64)
  r[8] = checksum_byte(s1).to_u8
  s2 = sum_bytes(r, 0_u64, 36_u64)
  r[32] = checksum_byte(s2).to_u8
  r
end

# ============================================================================
# AcpiConfig & AcpiTables
# ============================================================================

pub struct AcpiConfig
  vcpu_count: UInt32
  enable_tpm: Bool
  rsdp_gpa: UInt64
  tables_gpa: UInt64
  ecam_base: UInt64
end

impl AcpiConfig
  pub def standard(vcpu_count: UInt32, enable_tpm: Bool = true) -> AcpiConfig
    AcpiConfig.new(
      vcpu_count: vcpu_count,
      enable_tpm: enable_tpm,
      rsdp_gpa: ACPI_RSDP_GPA,
      tables_gpa: ACPI_TABLES_GPA,
      ecam_base: ACPI_PCIE_ECAM_BASE
    )
  end
end

pub struct AcpiFwCfgBlobs
  rsdp: Array[UInt8]
  tables: Array[UInt8]
  table_loader: Array[UInt8]
end

def push_linker_name!(mut buf: Array[UInt8], name: StrView)
  b = name.as_bytes
  i = 0_u64
  while i < 56_u64
    if i < b.size && i + 1_u64 < 56_u64
      buf.push!(b[i])
    else
      buf.push!(0_u8)
    end
    i += 1_u64
  end
end

def push_linker_allocate!(mut loader: Array[UInt8], file: StrView, align: UInt32, zone: UInt8)
  push_u32!(mut loader, BIOS_LINKER_CMD_ALLOCATE)
  push_linker_name!(mut loader, file)
  push_u32!(mut loader, align)
  push_u8!(mut loader, zone)
  push_zeros!(mut loader, 63_u64)
end

def push_linker_add_pointer!(mut loader: Array[UInt8], dest_file: StrView, src_file: StrView, offset: UInt32, size: UInt8)
  push_u32!(mut loader, BIOS_LINKER_CMD_ADD_POINTER)
  push_linker_name!(mut loader, dest_file)
  push_linker_name!(mut loader, src_file)
  push_u32!(mut loader, offset)
  push_u8!(mut loader, size)
  push_zeros!(mut loader, 7_u64)
end

def push_linker_add_checksum!(mut loader: Array[UInt8], file: StrView, offset: UInt32, start: UInt32, length: UInt32)
  push_u32!(mut loader, BIOS_LINKER_CMD_ADD_CHECKSUM)
  push_linker_name!(mut loader, file)
  push_u32!(mut loader, offset)
  push_u32!(mut loader, start)
  push_u32!(mut loader, length)
  push_zeros!(mut loader, 56_u64)
end

def build_fw_cfg_blobs_from_parts(
  dsdt: Array[UInt8],
  madt: Array[UInt8],
  mcfg: Array[UInt8],
  hpet: Array[UInt8],
  tpm2: Array[UInt8]
) -> AcpiFwCfgBlobs
  blob = Array[UInt8].new

  # 0. FACS (64-byte aligned, 0-based relative offset inside etc/acpi/tables)
  facs_off = acpi_align64(blob.size)
  push_zeros!(mut blob, facs_off - blob.size)
  facs = build_facs_table
  push_bytes!(mut blob, facs)

  # 1. DSDT (0-based relative offset inside etc/acpi/tables)
  dsdt_off = acpi_align16(blob.size)
  push_zeros!(mut blob, dsdt_off - blob.size)
  push_bytes!(mut blob, dsdt)

  # 2. FADT with 0-based FACS/DSDT offsets and zeroed checksum (patched by table-loader)
  fadt_off = acpi_align16(blob.size)
  push_zeros!(mut blob, fadt_off - blob.size)
  fadt = build_fadt_table(dsdt_off, facs_off)
  fadt[9] = 0_u8
  push_bytes!(mut blob, fadt)

  # 3. MADT
  madt_off = acpi_align16(blob.size)
  push_zeros!(mut blob, madt_off - blob.size)
  push_bytes!(mut blob, madt)

  # 4. MCFG
  mcfg_off = acpi_align16(blob.size)
  push_zeros!(mut blob, mcfg_off - blob.size)
  push_bytes!(mut blob, mcfg)

  # 5. HPET
  hpet_off = acpi_align16(blob.size)
  push_zeros!(mut blob, hpet_off - blob.size)
  push_bytes!(mut blob, hpet)

  entries = Array[UInt64].new
  entries.push!(fadt_off)
  entries.push!(madt_off)
  entries.push!(mcfg_off)
  entries.push!(hpet_off)

  # 6. Optional TPM2
  if tpm2.size > 0_u64
    tpm2_off = acpi_align16(blob.size)
    push_zeros!(mut blob, tpm2_off - blob.size)
    push_bytes!(mut blob, tpm2)
    entries.push!(tpm2_off)
  end

  # 7. XSDT with 0-based entry offsets and zeroed checksum (patched by table-loader)
  xsdt_off = acpi_align16(blob.size)
  push_zeros!(mut blob, xsdt_off - blob.size)
  xsdt = build_xsdt_table(entries)
  xsdt[9] = 0_u8
  push_bytes!(mut blob, xsdt)

  # 8. RSDP 2.0 with 0-based XSDT offset and zeroed v1/v2 checksums
  rsdp = build_rsdp20(xsdt_off)
  rsdp[8] = 0_u8
  rsdp[32] = 0_u8

  # 9. Build OVMF AcpiPlatformDxe etc/table-loader command script
  loader = Array[UInt8].new
  push_linker_allocate!(mut loader, "etc/acpi/rsdp", 16_u32, BIOS_LINKER_ZONE_FSEG)
  push_linker_allocate!(mut loader, "etc/acpi/tables", 64_u32, BIOS_LINKER_ZONE_HIGH)

  # Patch FADT.FIRMWARE_CTRL (offset 36, 4B), FADT.X_FIRMWARE_CTRL (offset 132, 8B),
  # FADT.DSDT (offset 40, 4B), and FADT.X_DSDT (offset 140, 8B), then FADT checksum
  push_linker_add_pointer!(mut loader, "etc/acpi/tables", "etc/acpi/tables", (fadt_off + 36_u64).to_u32, 4_u8)
  push_linker_add_pointer!(mut loader, "etc/acpi/tables", "etc/acpi/tables", (fadt_off + 132_u64).to_u32, 8_u8)
  push_linker_add_pointer!(mut loader, "etc/acpi/tables", "etc/acpi/tables", (fadt_off + 40_u64).to_u32, 4_u8)
  push_linker_add_pointer!(mut loader, "etc/acpi/tables", "etc/acpi/tables", (fadt_off + 140_u64).to_u32, 8_u8)
  push_linker_add_checksum!(mut loader, "etc/acpi/tables", (fadt_off + 9_u64).to_u32, fadt_off.to_u32, fadt.size.to_u32)

  # Patch each XSDT 64-bit table pointer, then XSDT checksum
  k = 0_u64
  while k < entries.size
    push_linker_add_pointer!(mut loader, "etc/acpi/tables", "etc/acpi/tables", (xsdt_off + 36_u64 + k * 8_u64).to_u32, 8_u8)
    k += 1_u64
  end
  push_linker_add_checksum!(mut loader, "etc/acpi/tables", (xsdt_off + 9_u64).to_u32, xsdt_off.to_u32, xsdt.size.to_u32)

  # Patch RSDP.XsdtAddress (offset 24, 8B), then v1 (offset 8, len 20) & v2 (offset 32, len 36) checksums
  push_linker_add_pointer!(mut loader, "etc/acpi/rsdp", "etc/acpi/tables", 24_u32, 8_u8)
  push_linker_add_checksum!(mut loader, "etc/acpi/rsdp", 8_u32, 0_u32, 20_u32)
  push_linker_add_checksum!(mut loader, "etc/acpi/rsdp", 32_u32, 0_u32, 36_u32)

  AcpiFwCfgBlobs.new(rsdp: rsdp, tables: blob, table_loader: loader)
end

pub struct AcpiTables
  rsdp_gpa: UInt64
  rsdp: Array[UInt8]
  tables_gpa: UInt64
  tables_blob: Array[UInt8]
  facs_gpa: UInt64
  dsdt_gpa: UInt64
  fadt_gpa: UInt64
  madt_gpa: UInt64
  mcfg_gpa: UInt64
  hpet_gpa: UInt64
  tpm2_gpa: UInt64
  xsdt_gpa: UInt64
  facs: Array[UInt8]
  dsdt: Array[UInt8]
  fadt: Array[UInt8]
  madt: Array[UInt8]
  mcfg: Array[UInt8]
  hpet: Array[UInt8]
  tpm2: Array[UInt8]
  xsdt: Array[UInt8]
end

impl AcpiTables
  pub def generate(cfg: AcpiConfig) -> AcpiTables
    blob = Array[UInt8].new

    # 0. FACS (64-byte aligned, required by Windows ACPI when HW_REDUCED_ACPI == 0)
    facs_off = acpi_align64(blob.size)
    push_zeros!(mut blob, facs_off - blob.size)
    facs_gpa = cfg.tables_gpa + facs_off
    facs = build_facs_table
    push_bytes!(mut blob, facs)

    # 1. DSDT
    dsdt_off = acpi_align16(blob.size)
    push_zeros!(mut blob, dsdt_off - blob.size)
    dsdt_gpa = cfg.tables_gpa + dsdt_off
    dsdt = build_dsdt_table(cfg.vcpu_count, cfg.enable_tpm)
    push_bytes!(mut blob, dsdt)

    # 2. FADT
    fadt_off = acpi_align16(blob.size)
    push_zeros!(mut blob, fadt_off - blob.size)
    fadt_gpa = cfg.tables_gpa + fadt_off
    fadt = build_fadt_table(dsdt_gpa, facs_gpa)
    push_bytes!(mut blob, fadt)

    # 3. MADT
    madt_off = acpi_align16(blob.size)
    push_zeros!(mut blob, madt_off - blob.size)
    madt_gpa = cfg.tables_gpa + madt_off
    madt = build_madt_table(cfg.vcpu_count)
    push_bytes!(mut blob, madt)

    # 4. MCFG
    mcfg_off = acpi_align16(blob.size)
    push_zeros!(mut blob, mcfg_off - blob.size)
    mcfg_gpa = cfg.tables_gpa + mcfg_off
    mcfg = build_mcfg_table(cfg.ecam_base)
    push_bytes!(mut blob, mcfg)

    # 5. HPET
    hpet_off = acpi_align16(blob.size)
    push_zeros!(mut blob, hpet_off - blob.size)
    hpet_gpa = cfg.tables_gpa + hpet_off
    hpet = build_hpet_table
    push_bytes!(mut blob, hpet)

    # 6. TPM2 (optional, enabled by default for Windows 11)
    tpm2 = Array[UInt8].new
    tpm2_gpa = 0_u64
    entries = Array[UInt64].new
    entries.push!(fadt_gpa)
    entries.push!(madt_gpa)
    entries.push!(mcfg_gpa)
    entries.push!(hpet_gpa)
    if cfg.enable_tpm
      tpm2_off = acpi_align16(blob.size)
      push_zeros!(mut blob, tpm2_off - blob.size)
      tpm2_gpa = cfg.tables_gpa + tpm2_off
      tpm2 = build_tpm2_table
      push_bytes!(mut blob, tpm2)
      entries.push!(tpm2_gpa)
    end

    # 7. XSDT
    xsdt_off = acpi_align16(blob.size)
    push_zeros!(mut blob, xsdt_off - blob.size)
    xsdt_gpa = cfg.tables_gpa + xsdt_off
    xsdt = build_xsdt_table(entries)
    push_bytes!(mut blob, xsdt)

    # 8. RSDP 2.0
    rsdp = build_rsdp20(xsdt_gpa)

    AcpiTables.new(
      rsdp_gpa: cfg.rsdp_gpa,
      rsdp: rsdp,
      tables_gpa: cfg.tables_gpa,
      tables_blob: blob,
      facs_gpa: facs_gpa,
      dsdt_gpa: dsdt_gpa,
      fadt_gpa: fadt_gpa,
      madt_gpa: madt_gpa,
      mcfg_gpa: mcfg_gpa,
      hpet_gpa: hpet_gpa,
      tpm2_gpa: tpm2_gpa,
      xsdt_gpa: xsdt_gpa,
      facs: facs,
      dsdt: dsdt,
      fadt: fadt,
      madt: madt,
      mcfg: mcfg,
      hpet: hpet,
      tpm2: tpm2,
      xsdt: xsdt
    )
  end

  pub def build_fw_cfg_blobs(cfg: AcpiConfig) -> AcpiFwCfgBlobs
    dsdt = build_dsdt_table(cfg.vcpu_count, cfg.enable_tpm)
    madt = build_madt_table(cfg.vcpu_count)
    mcfg = build_mcfg_table(cfg.ecam_base)
    hpet = build_hpet_table
    tpm2 = if cfg.enable_tpm then build_tpm2_table else Array[UInt8].new end
    build_fw_cfg_blobs_from_parts(dsdt, madt, mcfg, hpet, tpm2)
  end

  pub def to_fw_cfg_blobs -> AcpiFwCfgBlobs
    build_fw_cfg_blobs_from_parts(@dsdt, @madt, @mcfg, @hpet, @tpm2)
  end

  pub def all_checksums_valid? -> Bool
    ok = verify_rsdp_checksum(@rsdp) &&
      verify_table_checksum(@xsdt) &&
      verify_table_checksum(@fadt) &&
      verify_table_checksum(@madt) &&
      verify_table_checksum(@mcfg) &&
      verify_table_checksum(@hpet) &&
      verify_table_checksum(@dsdt)
    if @tpm2.size > 0_u64
      ok && verify_table_checksum(@tpm2)
    else
      ok
    end
  end
end

# ============================================================================
# SMBIOS 3.0 Generator (Entry Point + Type 0, Type 1, Type 4, Type 17, Type 127)
# ============================================================================

def hex_nibble(ch: UInt8) -> Int32
  if ch >= 48_u8 && ch <= 57_u8
    (ch - 48_u8).to_i32
  elsif ch >= 65_u8 && ch <= 70_u8
    (ch - 55_u8).to_i32
  elsif ch >= 97_u8 && ch <= 102_u8
    (ch - 87_u8).to_i32
  else
    -1_i32
  end
end

def parse_uuid_bytes(uuid_str: StrView) -> Array[UInt8]
  out = Array[UInt8].new
  out.resize!(16_u64)
  b = uuid_str.as_bytes
  nibbles = Array[UInt8].new
  i = 0_u64
  while i < b.size && nibbles.size < 32_u64
    v = hex_nibble(b[i])
    if v >= 0_i32
      nibbles.push!(v.to_u8)
    end
    i += 1_u64
  end
  if nibbles.size == 32_u64
    j = 0_u64
    while j < 16_u64
      out[j] = ((nibbles[j * 2_u64] << 4_u8) | nibbles[j * 2_u64 + 1_u64])
      j += 1_u64
    end
  else
    # Deterministic default UUID (RFC 4122 v4 layout)
    out[0] = 0x48_u8
    out[1] = 0x59_u8
    out[2] = 0x50_u8
    out[3] = 0x52_u8
    out[6] = 0x40_u8
    out[8] = 0x80_u8
    out[15] = 0x01_u8
  end
  out
end

pub struct SmbiosConfig
  vm_uuid: String
  product_name: String
  vcpu_count: UInt32
  ram_mib: UInt64
  entry_gpa: UInt64
  tables_gpa: UInt64
end

impl SmbiosConfig
  pub def standard(vm_uuid: StrView, product_name: StrView, vcpu_count: UInt32, ram_mib: UInt64) -> SmbiosConfig
    SmbiosConfig.new(
      vm_uuid: vm_uuid.to_string,
      product_name: product_name.to_string,
      vcpu_count: vcpu_count,
      ram_mib: ram_mib,
      entry_gpa: SMBIOS_ENTRY_GPA,
      tables_gpa: SMBIOS_TABLES_GPA
    )
  end
end

pub struct SmbiosTables
  entry_gpa: UInt64
  entry_point: Array[UInt8]
  tables_gpa: UInt64
  structure_table: Array[UInt8]
end

impl SmbiosTables
  pub def generate(cfg: SmbiosConfig) -> SmbiosTables
    tbl = Array[UInt8].new

    # Type 0: BIOS / Firmware Information (formatted len = 24)
    push_u8!(mut tbl, 0_u8)         # Type 0
    push_u8!(mut tbl, 24_u8)        # Length
    push_u16!(mut tbl, 0x0000_u16)  # Handle 0
    push_u8!(mut tbl, 1_u8)         # Vendor string #1
    push_u8!(mut tbl, 2_u8)         # Version string #2
    push_u16!(mut tbl, 0xE800_u16)  # BIOS Starting Address Segment
    push_u8!(mut tbl, 3_u8)         # Release Date string #3
    push_u8!(mut tbl, 0_u8)         # ROM Size
    push_u64!(mut tbl, 0x0000_0008_u64) # Characteristics
    push_u8!(mut tbl, 0x01_u8)      # Ext byte 1: ACPI supported
    push_u8!(mut tbl, 0x18_u8)      # Ext byte 2: UEFI supported (bit3) | Virtual Machine (bit4)
    push_u8!(mut tbl, 0_u8)         # System BIOS Major Release
    push_u8!(mut tbl, 1_u8)         # System BIOS Minor Release
    push_u8!(mut tbl, 0xFF_u8)      # EC Major
    push_u8!(mut tbl, 0xFF_u8)      # EC Minor
    push_cstr!(mut tbl, "Hyperion")
    push_cstr!(mut tbl, "0.2.0")
    push_cstr!(mut tbl, "12/23/2026")
    push_u8!(mut tbl, 0_u8)         # End of string-set

    # Type 1: System Information (formatted len = 27)
    prod_name = if cfg.product_name.empty? then "Hyperion Virtual Machine" else cfg.product_name end
    push_u8!(mut tbl, 1_u8)         # Type 1
    push_u8!(mut tbl, 27_u8)        # Length
    push_u16!(mut tbl, 0x0100_u16)  # Handle
    push_u8!(mut tbl, 1_u8)         # Manufacturer #1
    push_u8!(mut tbl, 2_u8)         # Product Name #2
    push_u8!(mut tbl, 3_u8)         # Version #3
    push_u8!(mut tbl, 4_u8)         # Serial Number #4
    uuid_bytes = parse_uuid_bytes(cfg.vm_uuid)
    push_bytes!(mut tbl, uuid_bytes)# 16-byte UUID
    push_u8!(mut tbl, 0x06_u8)      # Wake-up Type: Power Switch
    push_u8!(mut tbl, 5_u8)         # SKU #5
    push_u8!(mut tbl, 6_u8)         # Family #6
    push_cstr!(mut tbl, "Hyperion")
    push_cstr!(mut tbl, prod_name)
    push_cstr!(mut tbl, "1.0")
    push_cstr!(mut tbl, cfg.vm_uuid)
    push_cstr!(mut tbl, "HYPERION-VM")
    push_cstr!(mut tbl, "Hyperion Virtual Machine")
    push_u8!(mut tbl, 0_u8)

    # Type 2: Baseboard / Module Information (formatted len = 15 for SMBIOS 3.0)
    push_u8!(mut tbl, 2_u8)         # Type 2
    push_u8!(mut tbl, 15_u8)        # Length
    push_u16!(mut tbl, 0x0200_u16)  # Handle
    push_u8!(mut tbl, 1_u8)         # Manufacturer #1
    push_u8!(mut tbl, 2_u8)         # Product #2
    push_u8!(mut tbl, 3_u8)         # Version #3
    push_u8!(mut tbl, 0_u8)         # Serial Number
    push_u8!(mut tbl, 0_u8)         # Asset Tag
    push_u8!(mut tbl, 0x09_u8)      # Feature Flags: Hosting Board (bit0) | Replaceable (bit3)
    push_u8!(mut tbl, 0_u8)         # Location in Chassis
    push_u16!(mut tbl, 0x0300_u16)  # Chassis Handle (Type 3)
    push_u8!(mut tbl, 0x0A_u8)      # Board Type: Motherboard
    push_u8!(mut tbl, 0_u8)         # Number of Contained Object Handles
    push_cstr!(mut tbl, "Hyperion")
    push_cstr!(mut tbl, "Hyperion Virtual Machine")
    push_cstr!(mut tbl, "1.0")
    push_u8!(mut tbl, 0_u8)

    # Type 3: System Enclosure or Chassis (formatted len = 21 for SMBIOS 3.0)
    push_u8!(mut tbl, 3_u8)         # Type 3
    push_u8!(mut tbl, 21_u8)        # Length
    push_u16!(mut tbl, 0x0300_u16)  # Handle
    push_u8!(mut tbl, 1_u8)         # Manufacturer #1
    push_u8!(mut tbl, 0x01_u8)      # Type: Other
    push_u8!(mut tbl, 2_u8)         # Version #2
    push_u8!(mut tbl, 0_u8)         # Serial Number
    push_u8!(mut tbl, 0_u8)         # Asset Tag
    push_u8!(mut tbl, 0x03_u8)      # Boot-up State: Safe
    push_u8!(mut tbl, 0x03_u8)      # Power Supply State: Safe
    push_u8!(mut tbl, 0x03_u8)      # Thermal State: Safe
    push_u8!(mut tbl, 0x02_u8)      # Security Status: Unknown
    push_u32!(mut tbl, 0_u32)       # OEM-defined
    push_u8!(mut tbl, 0_u8)         # Height
    push_u8!(mut tbl, 0_u8)         # Number of Power Cords
    push_u8!(mut tbl, 0_u8)         # Contained Element Count
    push_u8!(mut tbl, 0_u8)         # Contained Element Record Length
    push_cstr!(mut tbl, "Hyperion")
    push_cstr!(mut tbl, "1.0")
    push_u8!(mut tbl, 0_u8)

    # Type 4: Processor Information (formatted len = 48 for SMBIOS 3.0)
    cpus8 = if cfg.vcpu_count > 255_u32 then 255_u8 else cfg.vcpu_count.to_u8 end
    cpus16 = if cfg.vcpu_count > 65535_u32 then 65535_u16 else cfg.vcpu_count.to_u16 end
    push_u8!(mut tbl, 4_u8)         # Type 4
    push_u8!(mut tbl, 48_u8)        # Length
    push_u16!(mut tbl, 0x0400_u16)  # Handle
    push_u8!(mut tbl, 1_u8)         # Socket Designation #1
    push_u8!(mut tbl, 0x03_u8)      # Processor Type: Central Processor
    push_u8!(mut tbl, 0x01_u8)      # Family: Other
    push_u8!(mut tbl, 2_u8)         # Manufacturer #2
    push_u64!(mut tbl, 0_u64)       # Processor ID
    push_u8!(mut tbl, 3_u8)         # Version #3
    push_u8!(mut tbl, 0_u8)         # Voltage
    push_u16!(mut tbl, 100_u16)     # External Clock (MHz)
    push_u16!(mut tbl, 3000_u16)    # Max Speed (MHz)
    push_u16!(mut tbl, 3000_u16)    # Current Speed (MHz)
    push_u8!(mut tbl, 0x41_u8)      # Status: Populated | Enabled
    push_u8!(mut tbl, 0x01_u8)      # Upgrade: Other
    push_u16!(mut tbl, 0xFFFF_u16)  # L1 Cache Handle
    push_u16!(mut tbl, 0xFFFF_u16)  # L2 Cache Handle
    push_u16!(mut tbl, 0xFFFF_u16)  # L3 Cache Handle
    push_u8!(mut tbl, 0_u8)         # Serial #
    push_u8!(mut tbl, 0_u8)         # Asset Tag
    push_u8!(mut tbl, 0_u8)         # Part Number
    push_u8!(mut tbl, cpus8)        # Core Count
    push_u8!(mut tbl, cpus8)        # Core Enabled
    push_u8!(mut tbl, cpus8)        # Thread Count
    push_u16!(mut tbl, 0x0004_u16)  # Characteristics: 64-bit capable
    push_u16!(mut tbl, 0x0001_u16)  # Processor Family 2
    push_u16!(mut tbl, cpus16)      # Core Count 2
    push_u16!(mut tbl, cpus16)      # Core Enabled 2
    push_u16!(mut tbl, cpus16)      # Thread Count 2
    push_cstr!(mut tbl, "CPU0")
    push_cstr!(mut tbl, "Hyperion")
    push_cstr!(mut tbl, "Hyperion Virtual CPU")
    push_u8!(mut tbl, 0_u8)

    # Type 16: Physical Memory Array (formatted len = 23 for SMBIOS 3.0, handle 0x1000)
    ram_mib_eff = if cfg.ram_mib == 0_u64 then 1_u64 else cfg.ram_mib end
    ram_kib = ram_mib_eff * 1024_u64
    ram_bytes = ram_mib_eff * 1048576_u64
    max_cap32: UInt32 = if ram_kib < 0x8000_0000_u64 then ram_kib.to_u32 else 0x8000_0000_u32 end
    ext_max_cap64: UInt64 = if ram_kib < 0x8000_0000_u64 then 0_u64 else ram_bytes end
    push_u8!(mut tbl, 16_u8)        # Type 16
    push_u8!(mut tbl, 23_u8)        # Length
    push_u16!(mut tbl, 0x1000_u16)  # Handle (referenced by Type 17 & Type 19)
    push_u8!(mut tbl, 0x01_u8)      # Location: Other
    push_u8!(mut tbl, 0x03_u8)      # Use: System Memory
    push_u8!(mut tbl, 0x06_u8)      # Memory Error Correction: Multi-bit ECC
    push_u32!(mut tbl, max_cap32)   # Maximum Capacity (KiB, or 0x80000000 for extended)
    push_u16!(mut tbl, 0xFFFE_u16)  # Memory Error Information Handle: Not Provided
    push_u16!(mut tbl, 1_u16)       # Number of Memory Devices
    push_u64!(mut tbl, ext_max_cap64) # Extended Maximum Capacity (bytes)
    push_u8!(mut tbl, 0_u8)         # End of unformatted section (no strings)
    push_u8!(mut tbl, 0_u8)

    # Type 17: Memory Device (formatted len = 40 for SMBIOS 3.0)
    size16: UInt16 = if cfg.ram_mib >= 32767_u64 then 0x7FFF_u16 else cfg.ram_mib.to_u16 end
    ext_size: UInt32 = if cfg.ram_mib >= 32767_u64 then (cfg.ram_mib & 0x7FFFFFFF_u64).to_u32 else 0_u32 end
    push_u8!(mut tbl, 17_u8)        # Type 17
    push_u8!(mut tbl, 40_u8)        # Length
    push_u16!(mut tbl, 0x1100_u16)  # Handle
    push_u16!(mut tbl, 0x1000_u16)  # Physical Memory Array Handle
    push_u16!(mut tbl, 0xFFFE_u16)  # Memory Error Info Handle
    push_u16!(mut tbl, 64_u16)      # Total Width (bits)
    push_u16!(mut tbl, 64_u16)      # Data Width (bits)
    push_u16!(mut tbl, size16)      # Size (MiB or 0x7FFF if >= 32 GiB)
    push_u8!(mut tbl, 0x09_u8)      # Form Factor: DIMM
    push_u8!(mut tbl, 0_u8)         # Device Set
    push_u8!(mut tbl, 1_u8)         # Device Locator #1
    push_u8!(mut tbl, 2_u8)         # Bank Locator #2
    push_u8!(mut tbl, 0x1A_u8)      # Memory Type: DDR4
    push_u16!(mut tbl, 0x0080_u16)  # Type Detail: Synchronous
    push_u16!(mut tbl, 3200_u16)    # Speed (MT/s)
    push_u8!(mut tbl, 3_u8)         # Manufacturer #3
    push_u8!(mut tbl, 0_u8)         # Serial
    push_u8!(mut tbl, 0_u8)         # Asset Tag
    push_u8!(mut tbl, 0_u8)         # Part Number
    push_u8!(mut tbl, 0_u8)         # Attributes
    push_u32!(mut tbl, ext_size)    # Extended Size (MiB)
    push_u16!(mut tbl, 3200_u16)    # Configured Memory Speed
    push_u16!(mut tbl, 1200_u16)    # Min Voltage (mV)
    push_u16!(mut tbl, 1200_u16)    # Max Voltage (mV)
    push_u16!(mut tbl, 1200_u16)    # Configured Voltage (mV)
    push_cstr!(mut tbl, "DIMM0")
    push_cstr!(mut tbl, "BANK0")
    push_cstr!(mut tbl, "Hyperion")
    push_u8!(mut tbl, 0_u8)

    # Type 19: Memory Array Mapped Address (formatted len = 31 for SMBIOS 3.0)
    use_ext_19 = ram_kib > 0xFFFF_FFFF_u64
    start_kib32: UInt32 = if use_ext_19 then 0xFFFF_FFFF_u32 else 0_u32 end
    end_kib32: UInt32 = if use_ext_19 then 0xFFFF_FFFF_u32 else (ram_kib - 1_u64).to_u32 end
    ext_start64: UInt64 = 0_u64
    ext_end64: UInt64 = if use_ext_19 then ram_bytes - 1_u64 else 0_u64 end
    push_u8!(mut tbl, 19_u8)        # Type 19
    push_u8!(mut tbl, 31_u8)        # Length
    push_u16!(mut tbl, 0x1300_u16)  # Handle
    push_u32!(mut tbl, start_kib32) # Starting Address (KiB)
    push_u32!(mut tbl, end_kib32)   # Ending Address (KiB)
    push_u16!(mut tbl, 0x1000_u16)  # Memory Array Handle (Type 16)
    push_u8!(mut tbl, 1_u8)         # Partition Width
    push_u64!(mut tbl, ext_start64) # Extended Starting Address (bytes)
    push_u64!(mut tbl, ext_end64)   # Extended Ending Address (bytes)
    push_u8!(mut tbl, 0_u8)         # End of unformatted section (no strings)
    push_u8!(mut tbl, 0_u8)

    # Type 127: End-of-Table
    push_u8!(mut tbl, 127_u8)
    push_u8!(mut tbl, 4_u8)
    push_u16!(mut tbl, 0x7F00_u16)
    push_u8!(mut tbl, 0_u8)
    push_u8!(mut tbl, 0_u8)

    # SMBIOS 3.0 64-bit Entry Point Structure (24 bytes, "_SM3_")
    ep = Array[UInt8].new
    push_str_fixed!(mut ep, "_SM3_", 5_u64)
    push_u8!(mut ep, 0_u8)                # Offset 5: Checksum
    push_u8!(mut ep, 24_u8)               # Offset 6: Entry Point Length = 24
    push_u8!(mut ep, 3_u8)                # Offset 7: SMBIOS Major Version = 3
    push_u8!(mut ep, 0_u8)                # Offset 8: SMBIOS Minor Version = 0
    push_u8!(mut ep, 0_u8)                # Offset 9: Docrev
    push_u8!(mut ep, 1_u8)                # Offset 10: Entry Point Revision = 1
    push_u8!(mut ep, 0_u8)                # Offset 11: Reserved
    push_u32!(mut ep, tbl.size.to_u32)    # Offset 12: Structure Table Max Size
    push_u64!(mut ep, cfg.tables_gpa)     # Offset 16: Structure Table 64-bit Address

    s = sum_bytes(ep, 0_u64, ep.size)
    ep[5] = checksum_byte(s).to_u8

    SmbiosTables.new(
      entry_gpa: cfg.entry_gpa,
      entry_point: ep,
      tables_gpa: cfg.tables_gpa,
      structure_table: tbl
    )
  end

  pub def verify_entry_checksum -> Bool
    @entry_point.size == 24_u64 && verify_table_checksum(@entry_point)
  end
end
