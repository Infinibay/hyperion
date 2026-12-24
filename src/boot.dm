# Hyperion — Direct Linux x86-64 Boot Protocol (v2.15) & Native UEFI Flash Loader
#
# 100% pure Demantoid. ZERO QEMU compatibility (no fw_cfg!).
# Supports:
# 1. Direct Linux x86-64 bzImage boot (v2.15 boot_params zero-page, E820, cmdline,
#    initrd, ACPI RSDP pointer, 64-bit long mode page tables & GDT).
# 2. Native UEFI / OVMF flash loader (RO CODE memslot at top of 4 GiB + RW VARS
#    memslot directly below CODE, ACPI 6.x & SMBIOS 3.0 installation, HyperionBootInfoPort
#    metadata population, BSP reset vector at F000:FFF0 — ready for Ubuntu & Windows 11).

module HyperionBoot

import kvm_abi
import memory
import kvm
import x86_cpu
import acpi
import devices
import iso9660
import firmware
import pflash
import std.io.fs

# ============================================================================
# Linux x86-64 Boot Protocol v2.15 & Firmware Constants
# ============================================================================

pub const BOOT_PARAMS_GPA: UInt64 = 0x0000_7000_u64
pub const BOOT_STACK_GPA: UInt64 = 0x0000_8F00_u64
pub const BOOT_PML4_GPA: UInt64 = 0x0000_9000_u64
pub const BOOT_GDT_GPA: UInt64 = 0x0000_0500_u64
pub const CMDLINE_GPA: UInt64 = 0x0002_0000_u64
pub const CMDLINE_MAX_LEN: UInt64 = 0x0001_0000_u64
pub const KERNEL_LOAD_GPA: UInt64 = 0x0010_0000_u64
pub const KERNEL_LOAD_HIGH_GPA: UInt64 = 0x0100_0000_u64
pub const INITRD_DEFAULT_GPA: UInt64 = 0x0400_0000_u64

pub const BZIMAGE_BOOT_FLAG: UInt16 = 0xAA55_u16
pub const BZIMAGE_HDR_MAGIC: UInt32 = 0x53726448_u32  # "HdrS" little-endian
pub const LINUX_LOADER_HYPERION: UInt8 = 0xFF_u8
pub const LINUX_LOADFLAG_LOADED_HIGH: UInt8 = 0x01_u8
pub const LINUX_LOADFLAG_CAN_USE_HEAP: UInt8 = 0x80_u8

# Offsets inside Linux `struct boot_params` (zero page, 4096 bytes)
pub const BP_OFF_ACPI_RSDP_ADDR: UInt64 = 0x070_u64
pub const BP_OFF_EXT_RAMDISK_IMAGE: UInt64 = 0x0C0_u64
pub const BP_OFF_EXT_RAMDISK_SIZE: UInt64 = 0x0C4_u64
pub const BP_OFF_EXT_CMD_LINE_PTR: UInt64 = 0x0C8_u64
pub const BP_OFF_E820_ENTRIES: UInt64 = 0x1E8_u64
pub const BP_OFF_SETUP_HDR: UInt64 = 0x1F1_u64
pub const BP_OFF_BOOT_FLAG: UInt64 = 0x1FE_u64
pub const BP_OFF_HDR_MAGIC: UInt64 = 0x202_u64
pub const BP_OFF_VERSION: UInt64 = 0x206_u64
pub const BP_OFF_TYPE_OF_LOADER: UInt64 = 0x210_u64
pub const BP_OFF_LOADFLAGS: UInt64 = 0x211_u64
pub const BP_OFF_RAMDISK_IMAGE: UInt64 = 0x218_u64
pub const BP_OFF_RAMDISK_SIZE: UInt64 = 0x21C_u64
pub const BP_OFF_HEAP_END_PTR: UInt64 = 0x224_u64
pub const BP_OFF_CMD_LINE_PTR: UInt64 = 0x228_u64
pub const BP_OFF_INITRD_ADDR_MAX: UInt64 = 0x22C_u64
pub const BP_OFF_KERNEL_ALIGNMENT: UInt64 = 0x230_u64
pub const BP_OFF_RELOCATABLE: UInt64 = 0x234_u64
pub const BP_OFF_PREF_ADDRESS: UInt64 = 0x258_u64
pub const BP_OFF_INIT_SIZE: UInt64 = 0x260_u64
pub const BP_OFF_E820_TABLE: UInt64 = 0x2D0_u64

pub const E820_RAM: UInt32 = 1_u32
pub const E820_RESERVED: UInt32 = 2_u32
pub const E820_ACPI: UInt32 = 3_u32
pub const E820_MAX_ENTRIES: UInt64 = 128_u64

# ============================================================================
# Formally Verified Boot Layout Kernels (Proved by `dm verify`)
# ============================================================================

pub verified total def bzimage_setup_bytes(setup_sects: UInt64) -> res: UInt64
  requires setup_sects <= 255
  ensures  res >= 1024 && res <= 131072
  ensures  (res % 512) == 0

  sects = if setup_sects == 0 then 4 else setup_sects end
  (sects + 1) * 512
end

pub verified total def e820_entry_offset(index: UInt64) -> res: UInt64
  requires index < 128
  ensures  res >= 720 && res + 20 <= 4096
  ensures  res == 720 + index * 20

  720 + index * 20
end

pub verified total def linux_entry64_rip(load_addr: UInt64) -> res: UInt64
  requires load_addr <= 0xFFFF_F000
  ensures  res == load_addr + 512

  load_addr + 512
end

pub verified total def uefi_vars_base(code_size: UInt64, vars_size: UInt64) -> res: UInt64
  requires code_size >= 4096 && vars_size >= 4096
  requires (code_size % 4096) == 0 && (vars_size % 4096) == 0
  requires code_size + vars_size <= 67108864
  ensures  res + vars_size + code_size == 4294967296
  ensures  (res % 4096) == 0

  4294967296 - code_size - vars_size
end

pub verified total def compute_initrd_gpa(
  low_ram: UInt64,
  initrd_ceiling: UInt64,
  min_safe_gpa: UInt64,
  initrd_size: UInt64
) -> res: Option[UInt64]
  requires initrd_size >= 1 && initrd_size <= 0x8000_0000
  requires low_ram <= 0xC000_0000 && initrd_ceiling <= 0xC000_0000
  requires min_safe_gpa <= 0xC000_0000
  ensures  match res
    when Some(gpa) then gpa >= min_safe_gpa && (gpa % 4096) == 0 && gpa + initrd_size <= low_ram && gpa + initrd_size <= initrd_ceiling
    when None      then true
  end

  top = if low_ram < initrd_ceiling then low_ram else initrd_ceiling end
  return nil if initrd_size > top
  raw_base = top - initrd_size
  aligned = (raw_base / 4096) * 4096
  return nil if aligned < min_safe_gpa
  Some(aligned)
end

# ============================================================================
# E820 Memory Map & bzImage Header Parsing
# ============================================================================

pub struct E820Entry
  addr: UInt64
  size: UInt64
  kind: UInt32
end

pub struct BzImageInfo
  setup_sects: UInt8
  protocol_version: UInt16
  setup_bytes: UInt64
  payload_size: UInt64
  kernel_alignment: UInt32
  relocatable: Bool
  initrd_addr_max: UInt32
  pref_address: UInt64
  init_size: UInt32
end

pub struct LinuxBootResult
  entry_rip: UInt64
  boot_params_gpa: UInt64
  cmdline_gpa: UInt64
  initrd_gpa: UInt64
  initrd_size: UInt64
  protocol_version: UInt16
end

pub struct UefiLoadResult
  code_gpa: UInt64
  code_size: UInt64
  vars_gpa: UInt64
  vars_size: UInt64
  reset_vector_linear: UInt64
end

pub struct OvmfPaths
  found: Bool
  code_path: String
  vars_path: String
end

pub def find_ovmf_paths -> OvmfPaths
  if fs.exists?("/usr/share/edk2/x64/OVMF_CODE.4m.fd")
    vars = if fs.exists?("/usr/share/edk2/x64/OVMF_VARS.4m.fd")
      "/usr/share/edk2/x64/OVMF_VARS.4m.fd".to_string
    else
      "".to_string
    end
    return OvmfPaths.new(found: true, code_path: "/usr/share/edk2/x64/OVMF_CODE.4m.fd".to_string, vars_path: vars)
  end
  if fs.exists?("/usr/share/OVMF/OVMF_CODE_4M.fd")
    vars = if fs.exists?("/usr/share/OVMF/OVMF_VARS_4M.fd")
      "/usr/share/OVMF/OVMF_VARS_4M.fd".to_string
    else
      "".to_string
    end
    return OvmfPaths.new(found: true, code_path: "/usr/share/OVMF/OVMF_CODE_4M.fd".to_string, vars_path: vars)
  end
  if fs.exists?("/usr/share/OVMF/OVMF_CODE.fd")
    vars = if fs.exists?("/usr/share/OVMF/OVMF_VARS.fd")
      "/usr/share/OVMF/OVMF_VARS.fd".to_string
    else
      "".to_string
    end
    return OvmfPaths.new(found: true, code_path: "/usr/share/OVMF/OVMF_CODE.fd".to_string, vars_path: vars)
  end
  OvmfPaths.new(found: false, code_path: "".to_string, vars_path: "".to_string)
end

pub def find_ovmf_secboot_paths -> OvmfPaths
  if fs.exists?("/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd")
    vars = if fs.exists?("/usr/share/edk2/x64/OVMF_VARS.4m.fd")
      "/usr/share/edk2/x64/OVMF_VARS.4m.fd".to_string
    else
      "".to_string
    end
    return OvmfPaths.new(found: true, code_path: "/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd".to_string, vars_path: vars)
  end
  if fs.exists?("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")
    vars = if fs.exists?("/usr/share/OVMF/OVMF_VARS_4M.fd")
      "/usr/share/OVMF/OVMF_VARS_4M.fd".to_string
    else
      "".to_string
    end
    return OvmfPaths.new(found: true, code_path: "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd".to_string, vars_path: vars)
  end
  find_ovmf_paths
end

def read_le16(buf: Array[UInt8], off: UInt64) -> UInt16
  return 0_u16 if off + 2_u64 > buf.size
  buf[off].to_u16 | (buf[off + 1_u64].to_u16 << 8_u16)
end

def read_le32(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  b0 = buf[off].to_u32
  b1 = buf[off + 1_u64].to_u32
  b2 = buf[off + 2_u64].to_u32
  b3 = buf[off + 3_u64].to_u32
  b0 | (b1 << 8_u32) | (b2 << 16_u32) | (b3 << 24_u32)
end

def read_le64(buf: Array[UInt8], off: UInt64) -> UInt64
  return 0_u64 if off + 8_u64 > buf.size
  lo = read_le32(buf, off).to_u64
  hi = read_le32(buf, off + 4_u64).to_u64
  lo | (hi << 32_u64)
end

pub def parse_bzimage_header_with_size(data: Array[UInt8], total_file_size: UInt64) -> Result[BzImageInfo, String]
  if data.size < 0x268_u64
    return Err("bzImage too small (< 0x268 bytes)")
  end
  boot_flag = read_le16(data, BP_OFF_BOOT_FLAG)
  if boot_flag != BZIMAGE_BOOT_FLAG
    return Err("invalid bzImage boot_flag (expected 0xAA55)")
  end
  magic = read_le32(data, BP_OFF_HDR_MAGIC)
  if magic != BZIMAGE_HDR_MAGIC
    return Err("invalid bzImage header magic (expected 'HdrS')")
  end
  setup_sects = data[BP_OFF_SETUP_HDR]
  setup_bytes = bzimage_setup_bytes(setup_sects.to_u64)
  if setup_bytes >= total_file_size
    return Err("bzImage setup_bytes exceeds image size")
  end
  proto_ver = read_le16(data, BP_OFF_VERSION)
  kalign = read_le32(data, BP_OFF_KERNEL_ALIGNMENT)
  reloc = data[BP_OFF_RELOCATABLE] != 0_u8
  initrd_max = read_le32(data, BP_OFF_INITRD_ADDR_MAX)
  pref_addr = read_le64(data, BP_OFF_PREF_ADDRESS)
  init_sz = read_le32(data, BP_OFF_INIT_SIZE)

  Ok(BzImageInfo.new(
    setup_sects: setup_sects,
    protocol_version: proto_ver,
    setup_bytes: setup_bytes,
    payload_size: total_file_size - setup_bytes,
    kernel_alignment: kalign,
    relocatable: reloc,
    initrd_addr_max: initrd_max,
    pref_address: pref_addr,
    init_size: init_sz
  ))
end

pub def parse_bzimage_header(data: Array[UInt8]) -> Result[BzImageInfo, String]
  parse_bzimage_header_with_size(data, data.size)
end

def query_file_size(path: StrView) -> Result[UInt64, String]
  fd = kvm_abi.open_ro(path)
  return Err("failed to open #{path} (rc=#{fd})") if fd < 0_i32
  sz = kvm_abi.file_size(fd)
  _ = kvm_abi.close_fd(fd)
  return Err("failed to query size of #{path} (rc=#{sz})") if sz < 0
  Ok(sz.to_u64)
end

def read_file_prefix(path: StrView, max_bytes: UInt64) -> Result[Array[UInt8], String]
  fd = kvm_abi.open_ro(path)
  return Err("failed to open #{path} (rc=#{fd})") if fd < 0_i32
  sz = kvm_abi.file_size(fd)
  if sz < 0
    _ = kvm_abi.close_fd(fd)
    return Err("failed to query size of #{path} (rc=#{sz})")
  end
  to_read = if sz.to_u64 < max_bytes then sz.to_u64 else max_bytes end
  mut out = Array[UInt8].new
  out.resize!(to_read)
  loaded = 0_u64
  while loaded < to_read
    n = kvm_abi.pread_fd(fd, kvm_abi.ptr_offset(out.as_mut_ptr, loaded), to_read - loaded, loaded)
    if n <= 0
      _ = kvm_abi.close_fd(fd)
      return Err("pread failed on #{path} at offset #{loaded} (rc=#{n})")
    end
    loaded += n.to_u64
  end
  _ = kvm_abi.close_fd(fd)
  Ok(out)
end

pub def build_e820_map(low_ram: UInt64, high_ram: UInt64, has_tpm: Bool = true) -> Array[E820Entry]
  entries = Array[E820Entry].new
  # Conventional low memory: 0..640 KiB (0x00000..0x9FC00)
  entries.push!(E820Entry.new(addr: 0_u64, size: 0x0009_FC00_u64, kind: E820_RAM))
  # EBDA + VGA + ACPI/SMBIOS BIOS ROM area (0x9FC00..0x100000)
  entries.push!(E820Entry.new(addr: 0x0009_FC00_u64, size: 0x0006_0400_u64, kind: E820_RESERVED))
  # Main RAM above 1 MiB up to low_ram ceiling (< 3 GiB)
  if low_ram > KERNEL_LOAD_GPA
    entries.push!(E820Entry.new(addr: KERNEL_LOAD_GPA, size: low_ram - KERNEL_LOAD_GPA, kind: E820_RAM))
  end
  # PCIe ECAM MMIO window (256 MiB at 0xE000_0000)
  entries.push!(E820Entry.new(addr: PCIE_ECAM_BASE, size: 0x1000_0000_u64, kind: E820_RESERVED))
  # IOAPIC / HPET / TPM / LAPIC system MMIO
  if has_tpm
    entries.push!(E820Entry.new(addr: IOAPIC_BASE, size: 0x0040_0000_u64, kind: E820_RESERVED))
  end
  # High RAM above 4 GiB
  if high_ram > 0_u64
    entries.push!(E820Entry.new(addr: HIGH_RAM_BASE, size: high_ram, kind: E820_RAM))
  end
  entries
end

# ============================================================================
# ACPI 6.x & SMBIOS 3.0 Table Installation
# ============================================================================

pub def install_platform_tables!(
  mut mem: memory.GuestMemory,
  acpi_tables: acpi.AcpiTables,
  smbios_tables: acpi.SmbiosTables
) -> Result[Unit, String]
  _ = try mem.write_bytes!(acpi_tables.rsdp_gpa, acpi_tables.rsdp)
  _ = try mem.write_bytes!(acpi_tables.tables_gpa, acpi_tables.tables_blob)
  _ = try mem.write_bytes!(smbios_tables.entry_gpa, smbios_tables.entry_point)
  _ = try mem.write_bytes!(smbios_tables.tables_gpa, smbios_tables.structure_table)
  Ok(Unit)
end

# ============================================================================
# Direct Linux x86-64 Boot Protocol (v2.15) Loader
# ============================================================================

def choose_kernel_load_gpa(info: BzImageInfo, low_ram: UInt64) -> UInt64
  if info.relocatable && low_ram >= 134_217_728_u64
    KERNEL_LOAD_HIGH_GPA # 0x0100_0000 (16 MiB) — Ubuntu/modern Linux preferred address
  else
    KERNEL_LOAD_GPA
  end
end

def compute_min_initrd_gpa(kernel_gpa: UInt64, info: BzImageInfo) -> UInt64
  fallback_span = info.payload_size + 16_777_216_u64
  init_span = info.init_size.to_u64
  span = if init_span > fallback_span then init_span else fallback_span end
  memory.align_up_4k(kernel_gpa + span + 0x0020_0000_u64)
end

def compute_initrd_ceiling(info: BzImageInfo, low_ram: UInt64) -> UInt64
  raw_max = if info.initrd_addr_max == 0_u32 then 0x7FFF_FFFF_u64 else info.initrd_addr_max.to_u64 end
  ceil = if raw_max < 0xBFFF_FFFF_u64 then raw_max + 1_u64 else 0xC000_0000_u64 end
  if low_ram < ceil then low_ram else ceil end
end

def populate_boot_params_header_and_e820!(
  mut mem: memory.GuestMemory,
  hdr_bytes: Array[UInt8],
  cmdline: StrView,
  initrd_gpa: UInt64,
  initrd_size: UInt64,
  acpi_rsdp_gpa: UInt64
) -> Result[Unit, String]
  # 1. Zero out 4 KiB boot_params zero-page at 0x7000
  _ = try mem.zero_range!(BOOT_PARAMS_GPA, 4096_u64)

  # 2. Copy setup_header (0x1F1..0x290) from bzImage header into boot_params
  hdr_end = if hdr_bytes.size < 0x290_u64 then hdr_bytes.size else 0x290_u64 end
  off = BP_OFF_SETUP_HDR
  while off < hdr_end
    _ = try mem.write_u8!(BOOT_PARAMS_GPA + off, hdr_bytes[off])
    off += 1_u64
  end

  # 3. Populate Hyperion native loader fields in boot_params
  _ = try mem.write_u8!(BOOT_PARAMS_GPA + BP_OFF_TYPE_OF_LOADER, LINUX_LOADER_HYPERION)
  loadflags = LINUX_LOADFLAG_LOADED_HIGH | LINUX_LOADFLAG_CAN_USE_HEAP
  _ = try mem.write_u8!(BOOT_PARAMS_GPA + BP_OFF_LOADFLAGS, loadflags)
  _ = try mem.write_u16!(BOOT_PARAMS_GPA + BP_OFF_HEAP_END_PTR, 0xFE00_u16)
  _ = try mem.write_u32!(BOOT_PARAMS_GPA + BP_OFF_CMD_LINE_PTR, CMDLINE_GPA.to_u32)
  _ = try mem.write_u32!(BOOT_PARAMS_GPA + BP_OFF_EXT_CMD_LINE_PTR, 0_u32)
  _ = try mem.write_u64!(BOOT_PARAMS_GPA + BP_OFF_ACPI_RSDP_ADDR, acpi_rsdp_gpa)

  if initrd_size > 0_u64
    _ = try mem.write_u32!(BOOT_PARAMS_GPA + BP_OFF_RAMDISK_IMAGE, (initrd_gpa & 0xFFFFFFFF_u64).to_u32)
    _ = try mem.write_u32!(BOOT_PARAMS_GPA + BP_OFF_RAMDISK_SIZE, (initrd_size & 0xFFFFFFFF_u64).to_u32)
    _ = try mem.write_u32!(BOOT_PARAMS_GPA + BP_OFF_EXT_RAMDISK_IMAGE, ((initrd_gpa >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
    _ = try mem.write_u32!(BOOT_PARAMS_GPA + BP_OFF_EXT_RAMDISK_SIZE, ((initrd_size >> 32_u64) & 0xFFFFFFFF_u64).to_u32)
  end

  # 4. Write NUL-terminated kernel command line at 0x20000
  cmd_bytes = cmdline.as_bytes
  cmd_len = if cmd_bytes.size + 1_u64 < CMDLINE_MAX_LEN then cmd_bytes.size else CMDLINE_MAX_LEN - 1_u64 end
  _ = try mem.zero_range!(CMDLINE_GPA, cmd_len + 1_u64)
  ci = 0_u64
  while ci < cmd_len
    _ = try mem.write_u8!(CMDLINE_GPA + ci, cmd_bytes[ci])
    ci += 1_u64
  end
  _ = try mem.write_u8!(CMDLINE_GPA + cmd_len, 0_u8)

  # 5. Populate E820 memory map inside boot_params
  e820 = build_e820_map(mem.low_ram_size, mem.high_ram_size, true)
  count = if e820.size < E820_MAX_ENTRIES then e820.size else E820_MAX_ENTRIES end
  _ = try mem.write_u8!(BOOT_PARAMS_GPA + BP_OFF_E820_ENTRIES, count.to_u8)
  ei = 0_u64
  while ei < count
    ent = e820[ei]
    eoff = e820_entry_offset(ei)
    _ = try mem.write_u64!(BOOT_PARAMS_GPA + eoff, ent.addr)
    _ = try mem.write_u64!(BOOT_PARAMS_GPA + eoff + 8_u64, ent.size)
    _ = try mem.write_u32!(BOOT_PARAMS_GPA + eoff + 16_u64, ent.kind)
    ei += 1_u64
  end
  Ok(Unit)
end

def populate_boot_params_common!(
  mut mem: memory.GuestMemory,
  kbytes: Array[UInt8],
  info: BzImageInfo,
  cmdline: StrView,
  kernel_gpa: UInt64,
  initrd_gpa: UInt64,
  initrd_size: UInt64,
  acpi_rsdp_gpa: UInt64
) -> Result[Unit, String]
  _ = try populate_boot_params_header_and_e820!(mut mem, kbytes, cmdline, initrd_gpa, initrd_size, acpi_rsdp_gpa)
  # Copy protected-mode / 64-bit kernel payload to kernel_gpa via single bulk copy
  _ = try mem.copy_to_guest!(kernel_gpa, kvm_abi.ptr_offset(kbytes.as_ptr, info.setup_bytes), info.payload_size)
  Ok(Unit)
end

pub def load_linux_bzimage!(
  mut mem: memory.GuestMemory,
  mut vcpu: kvm.KvmVcpu,
  kernel_path: StrView,
  cmdline: StrView,
  initrd_path: StrView = "",
  acpi_rsdp_gpa: UInt64 = ACPI_RSDP_GPA
) -> Result[LinuxBootResult, String]
  # Zero-copy cold-boot: read ONLY first 4 KiB setup header, then pread kernel & initrd straight into GuestMemory!
  kernel_file_size = try query_file_size(kernel_path)
  hdr_bytes = try read_file_prefix(kernel_path, 4096_u64)
  info = try parse_bzimage_header_with_size(hdr_bytes, kernel_file_size)
  kernel_gpa = choose_kernel_load_gpa(info, mem.low_ram_size)

  # Stream protected-mode / 64-bit kernel payload directly into GuestMemory via pread
  _ = try mem.load_file_slice_at!(kernel_gpa, kernel_path, info.setup_bytes, info.payload_size)

  # Optional initrd streamed directly into GuestMemory via pread
  initrd_gpa = 0_u64
  initrd_size = 0_u64
  if !initrd_path.empty?
    initrd_size = try query_file_size(initrd_path)
    if initrd_size > 0_u64
      min_safe = compute_min_initrd_gpa(kernel_gpa, info)
      ceil = compute_initrd_ceiling(info, mem.low_ram_size)
      gpa_opt = compute_initrd_gpa(mem.low_ram_size, ceil, min_safe, initrd_size)
      if gpa_opt.none?
        return Err("initrd (#{initrd_size} bytes) does not fit safely above kernel init_size (min=#{min_safe}, low_ram=#{mem.low_ram_size})")
      end
      initrd_gpa = gpa_opt.unwrap
      _ = try mem.load_file_slice_at!(initrd_gpa, initrd_path, 0_u64, initrd_size)
    end
  end

  _ = try populate_boot_params_header_and_e820!(mut mem, hdr_bytes, cmdline, initrd_gpa, initrd_size, acpi_rsdp_gpa)

  entry_rip = linux_entry64_rip(kernel_gpa)
  _ = try x86_cpu.setup_long_mode_64!(
    mut vcpu,
    mut mem,
    entry_rip,
    BOOT_STACK_GPA,
    BOOT_PML4_GPA,
    BOOT_GDT_GPA,
    4_u64,
    BOOT_PARAMS_GPA
  )

  Ok(LinuxBootResult.new(
    entry_rip: entry_rip,
    boot_params_gpa: BOOT_PARAMS_GPA,
    cmdline_gpa: CMDLINE_GPA,
    initrd_gpa: initrd_gpa,
    initrd_size: initrd_size,
    protocol_version: info.protocol_version
  ))
end

# Direct Linux x86-64 boot straight from a live Ubuntu/Debian ISO-9660 image!
# Streams the large initrd directly into GuestMemory via zero-copy pread.
pub def load_linux_from_iso!(
  mut mem: memory.GuestMemory,
  mut vcpu: kvm.KvmVcpu,
  iso_path: StrView,
  cmdline: StrView,
  acpi_rsdp_gpa: UInt64 = ACPI_RSDP_GPA
) -> Result[LinuxBootResult, String]
  iso = try iso9660.Iso9660Image.open(iso_path)
  bf = try iso.find_linux_boot_files
  kbytes = try iso.read_entry_bytes(bf.kernel)
  info = try parse_bzimage_header(kbytes)
  kernel_gpa = choose_kernel_load_gpa(info, mem.low_ram_size)

  initrd_size = bf.initrd.size_bytes
  initrd_gpa = 0_u64
  if initrd_size > 0_u64
    min_safe = compute_min_initrd_gpa(kernel_gpa, info)
    ceil = compute_initrd_ceiling(info, mem.low_ram_size)
    gpa_opt = compute_initrd_gpa(mem.low_ram_size, ceil, min_safe, initrd_size)
    if gpa_opt.none?
      return Err("ISO initrd (#{initrd_size} bytes) does not fit safely above kernel init_size (min=#{min_safe}, low_ram=#{mem.low_ram_size})")
    end
    initrd_gpa = gpa_opt.unwrap
    _ = try iso.stream_entry_to_guest_mem!(bf.initrd, mut mem, initrd_gpa)
  end

  _ = try populate_boot_params_common!(mut mem, kbytes, info, cmdline, kernel_gpa, initrd_gpa, initrd_size, acpi_rsdp_gpa)

  entry_rip = linux_entry64_rip(kernel_gpa)
  _ = try x86_cpu.setup_long_mode_64!(
    mut vcpu,
    mut mem,
    entry_rip,
    BOOT_STACK_GPA,
    BOOT_PML4_GPA,
    BOOT_GDT_GPA,
    4_u64,
    BOOT_PARAMS_GPA
  )

  Ok(LinuxBootResult.new(
    entry_rip: entry_rip,
    boot_params_gpa: BOOT_PARAMS_GPA,
    cmdline_gpa: CMDLINE_GPA,
    initrd_gpa: initrd_gpa,
    initrd_size: initrd_size,
    protocol_version: info.protocol_version
  ))
end

# ============================================================================
# Native UEFI / OVMF Flash Loader (Ubuntu UEFI & Windows 11 Secure Boot + TPM)
# ============================================================================

pub def load_uefi_firmware!(
  mut vm: kvm.KvmVm,
  mut mem: memory.GuestMemory,
  mut vcpu: kvm.KvmVcpu,
  code_path: StrView,
  vars_path: StrView,
  acpi_tables: acpi.AcpiTables,
  smbios_tables: acpi.SmbiosTables,
  mut boot_info: devices.HyperionBootInfoPort
) -> Result[UefiLoadResult, String]
  raw_code_len = try query_file_size(code_path)
  if raw_code_len == 0_u64
    return Err("UEFI CODE image is empty")
  end
  code_size = memory.align_up_4k(raw_code_len)
  if code_size > 33_554_432_u64
    return Err("UEFI CODE image exceeds 32 MiB ceiling")
  end
  code_gpa = memory.uefi_flash_base(code_size)

  # 1. Allocate RO firmware CODE memslot at top of 4 GiB, stream directly via pread, register with KVM
  code_slot_idx = try mem.add_firmware_ro_slot!(code_gpa, code_size, "uefi-code")
  _ = try mem.load_file_slice_at!(code_gpa, code_path, 0_u64, raw_code_len)
  match mem.slot_at(code_slot_idx)
    when Some(slot) then _ = try vm.register_memslot(slot)
    when None then return Err("internal error: missing UEFI CODE memslot")
  end

  # 2. Optional per-VM RW firmware VARS memslot directly below CODE (zero-copy pread)
  vars_gpa = 0_u64
  vars_size = 0_u64
  if !vars_path.empty?
    raw_vars_len = try query_file_size(vars_path)
    if raw_vars_len > 0_u64
      vars_size = memory.align_up_4k(raw_vars_len)
      if code_size + vars_size > 67_108_864_u64
        return Err("UEFI CODE + VARS exceeds 64 MiB ceiling")
      end
      vars_gpa = uefi_vars_base(code_size, vars_size)
      vars_slot_idx = try mem.add_firmware_rw_slot!(vars_gpa, vars_size, "uefi-vars")
      _ = try mem.load_file_slice_at!(vars_gpa, vars_path, 0_u64, raw_vars_len)
      match mem.slot_at(vars_slot_idx)
        when Some(vslot) then _ = try vm.register_memslot(vslot)
        when None then return Err("internal error: missing UEFI VARS memslot")
      end
    end
  end

  # 3. Install ACPI 6.x & SMBIOS 3.0 tables into guest memory
  _ = try install_platform_tables!(mut mem, acpi_tables, smbios_tables)

  # 4. Populate Hyperion's native boot metadata port (zero QEMU fw_cfg!)
  boot_info.set_boot_blob!(
    "hyperion.boot=uefi;code_gpa=#{code_gpa};code_size=#{code_size};vars_gpa=#{vars_gpa};vars_size=#{vars_size};rsdp=#{acpi_tables.rsdp_gpa};smbios=#{smbios_tables.entry_gpa}"
  )

  # 5. Initialize BSP at x86 architectural reset vector F000:FFF0 (linear 0xFFFF_FFF0)
  _ = try x86_cpu.setup_real_mode_uefi_reset!(mut vcpu)

  Ok(UefiLoadResult.new(
    code_gpa: code_gpa,
    code_size: code_size,
    vars_gpa: vars_gpa,
    vars_size: vars_size,
    reset_vector_linear: 0xFFFF_FFF0_u64
  ))
end

# ============================================================================
# OVMF fw_cfg Population & CFI PFlash Placement Helpers
# ============================================================================

def push_le32_boot!(mut buf: Array[UInt8], v: UInt32)
  buf.push!((v & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
end

def push_le64_boot!(mut buf: Array[UInt8], v: UInt64)
  push_le32_boot!(mut buf, (v & 0xFFFF_FFFF_u64).to_u32)
  push_le32_boot!(mut buf, ((v >> 32_u64) & 0xFFFF_FFFF_u64).to_u32)
end

# Encodes E820 entries into QEMU/OVMF `etc/e820` binary layout (20 bytes per entry).
pub def encode_e820_fw_cfg(entries: Array[E820Entry]) -> Array[UInt8]
  out = Array[UInt8].with_capacity(entries.size * 20_u64)
  i = 0_u64
  while i < entries.size
    e = entries[i]
    push_le64_boot!(mut out, e.addr)
    push_le64_boot!(mut out, e.size)
    push_le32_boot!(mut out, e.kind)
    i += 1_u64
  end
  out
end

# Builds the QEMU/OVMF `etc/e820` memory map: contiguous RAM regions starting at 0
# (OVMF PlatformScanE820 reads LowerMemorySize from the Base==0 E820_RAM entry and
# reserves 0xA0000..0x100000, ECAM, IOAPIC/TPM, and flash itself).
pub def build_ovmf_e820_map(low_ram: UInt64, high_ram: UInt64) -> Array[E820Entry]
  entries = Array[E820Entry].new
  if low_ram > 0_u64
    entries.push!(E820Entry.new(addr: 0_u64, size: low_ram, kind: E820_RAM))
  end
  if high_ram > 0_u64
    entries.push!(E820Entry.new(addr: HIGH_RAM_BASE, size: high_ram, kind: E820_RAM))
  end
  entries
end

# Populates all OVMF-required fw_cfg items (`etc/e820`, `etc/acpi/*`, `etc/table-loader`,
# `etc/smbios/*`, `opt/ovmf/X-PciMmio64Mb`, optional `bootorder`, and CPU/RAM selectors).
pub def populate_fw_cfg!(
  mut fw: firmware.FwCfg,
  low_ram: UInt64,
  high_ram: UInt64,
  acpi_cfg: acpi.AcpiConfig,
  smbios_tables: acpi.SmbiosTables,
  pci_mmio64_mb: UInt64 = 65536_u64,
  bootorder: StrView = ""
)
  fw.set_cpus!(acpi_cfg.vcpu_count, acpi_cfg.vcpu_count)
  fw.set_ram_size!(low_ram)

  e820_entries = build_ovmf_e820_map(low_ram, high_ram)
  _ = fw.add_file!("etc/e820", encode_e820_fw_cfg(e820_entries))

  blobs = acpi.AcpiTables.build_fw_cfg_blobs(acpi_cfg)
  fw.set_acpi_files!(blobs.rsdp, blobs.tables, blobs.table_loader)
  fw.set_smbios_files!(smbios_tables.entry_point, smbios_tables.structure_table)

  if pci_mmio64_mb > 0_u64
    _ = fw.set_pci_mmio64_mb!(pci_mmio64_mb)
  end
  if !bootorder.empty?
    _ = fw.set_bootorder!(bootorder)
  end
end

pub struct UefiPflashLoadResult
  code_gpa: UInt64
  code_size: UInt64
  vars_gpa: UInt64
  vars_size: UInt64
  reset_vector_linear: UInt64
  pflash_vars: Option[pflash.PflashCfi01]
end

# Load stock OVMF RO CODE memslot at top of 4 GiB and RW VARS directly below CODE
# backed by a CFI PFlash01 MMIO device (NOT registered as a KVM RW memslot so guest
# CFI flash commands trap cleanly and persist UEFI BootOrder & Secure Boot variables).
pub def load_uefi_with_pflash!(
  mut vm: kvm.KvmVm,
  mut mem: memory.GuestMemory,
  mut vcpu: kvm.KvmVcpu,
  code_path: StrView,
  vars_path: StrView,
  acpi_cfg: acpi.AcpiConfig,
  acpi_tables: acpi.AcpiTables,
  smbios_tables: acpi.SmbiosTables,
  mut fw_cfg: firmware.FwCfg,
  mut boot_info: devices.HyperionBootInfoPort,
  pci_mmio64_mb: UInt64 = 65536_u64,
  bootorder: StrView = "",
  vars_read_only: Bool = false
) -> Result[UefiPflashLoadResult, String]
  raw_code_len = try query_file_size(code_path)
  if raw_code_len == 0_u64
    return Err("UEFI CODE image is empty")
  end
  code_size = memory.align_up_4k(raw_code_len)
  if code_size > 33_554_432_u64
    return Err("UEFI CODE image exceeds 32 MiB ceiling")
  end
  code_gpa = memory.uefi_flash_base(code_size)

  # 1. Register RO firmware CODE memslot at top of 4 GiB (zero-copy pread)
  code_slot_idx = try mem.add_firmware_ro_slot!(code_gpa, code_size, "uefi-code")
  _ = try mem.load_file_slice_at!(code_gpa, code_path, 0_u64, raw_code_len)
  match mem.slot_at(code_slot_idx)
    when Some(slot) then _ = try vm.register_memslot(slot)
    when None then return Err("internal error: missing UEFI CODE memslot")
  end

  # 2. Optional RW VARS backed by CFI PFlash01 MMIO directly below CODE
  vars_gpa = 0_u64
  vars_size = 0_u64
  pf_opt: Option[pflash.PflashCfi01] = None
  if !vars_path.empty?
    pf_raw = try pflash.PflashCfi01.open(0_u64, vars_path, vars_read_only)
    raw_size = pf_raw.size
    vars_size = memory.align_up_4k(raw_size)
    if code_size + vars_size > 67_108_864_u64
      return Err("UEFI CODE + VARS exceeds 64 MiB ceiling")
    end
    vars_gpa = uefi_vars_base(code_size, vars_size)
    pf_raw.base_gpa = vars_gpa
    pf_opt = Some(take pf_raw)
  end

  # 3. Install ACPI/SMBIOS in guest RAM and populate OVMF fw_cfg tables/DMA
  _ = try install_platform_tables!(mut mem, acpi_tables, smbios_tables)
  populate_fw_cfg!(
    mut fw_cfg,
    mem.low_ram_size,
    mem.high_ram_size,
    acpi_cfg,
    smbios_tables,
    pci_mmio64_mb: pci_mmio64_mb,
    bootorder: bootorder
  )

  # 4. Update Hyperion native boot metadata port & BSP UEFI reset vector
  boot_info.set_boot_blob!(
    "hyperion.boot=uefi;code_gpa=#{code_gpa};code_size=#{code_size};vars_gpa=#{vars_gpa};vars_size=#{vars_size};rsdp=#{acpi_tables.rsdp_gpa};smbios=#{smbios_tables.entry_gpa}"
  )
  _ = try x86_cpu.setup_real_mode_uefi_reset!(mut vcpu)

  Ok(UefiPflashLoadResult.new(
    code_gpa: code_gpa,
    code_size: code_size,
    vars_gpa: vars_gpa,
    vars_size: vars_size,
    reset_vector_linear: 0xFFFF_FFF0_u64,
    pflash_vars: take pf_opt
  ))
end
