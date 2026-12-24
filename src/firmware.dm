# Hyperion — Minimal OVMF Firmware Configuration (fw_cfg) & DebugCon Device
#
# 100% pure Demantoid. Implements the minimal x86 PIO + 64-bit DMA fw_cfg interface
# (ports 0x510 selector, 0x511 data, 0x514/0x518 big-endian 64-bit DMA address) and
# ISA debug console (port 0x402, readback 0xE9) required for unmodified stock
# `OVMF_CODE.4m.fd` and `OVMF_CODE.secboot.4m.fd` to discover RAM (E820), ACPI
# tables (`etc/table-loader`), SMBIOS 3.0, PCIe 64-bit MMIO window, and boot order.

module HyperionFirmware

import kvm_abi
import memory

# ============================================================================
# fw_cfg & DebugCon Port / Selector / DMA Constants
# ============================================================================

pub const DEBUGCON_PORT: UInt16 = 0x0402_u16
pub const DEBUGCON_READBACK: UInt8 = 0xE9_u8
pub const DEBUGCON_DEFAULT_CAP: UInt64 = 65536_u64

pub const FW_CFG_PORT_SEL: UInt16 = 0x0510_u16
pub const FW_CFG_PORT_DATA: UInt16 = 0x0511_u16
pub const FW_CFG_PORT_DMA_HI: UInt16 = 0x0514_u16
pub const FW_CFG_PORT_DMA_LO: UInt16 = 0x0518_u16

# Fixed fw_cfg selectors
pub const FW_CFG_SIGNATURE: UInt16 = 0x0000_u16
pub const FW_CFG_ID: UInt16 = 0x0001_u16
pub const FW_CFG_UUID: UInt16 = 0x0002_u16
pub const FW_CFG_RAM_SIZE: UInt16 = 0x0003_u16
pub const FW_CFG_NOGRAPHIC: UInt16 = 0x0004_u16
pub const FW_CFG_NB_CPUS: UInt16 = 0x0005_u16
pub const FW_CFG_MACHINE_ID: UInt16 = 0x0006_u16
pub const FW_CFG_NUMA: UInt16 = 0x000D_u16
pub const FW_CFG_BOOT_MENU: UInt16 = 0x000E_u16
pub const FW_CFG_MAX_CPUS: UInt16 = 0x000F_u16
pub const FW_CFG_FILE_DIR: UInt16 = 0x0019_u16
pub const FW_CFG_FILE_FIRST: UInt16 = 0x0020_u16

# Selector mask bits
pub const FW_CFG_WRITE_CHANNEL: UInt16 = 0x4000_u16
pub const FW_CFG_ARCH_LOCAL: UInt16 = 0x8000_u16
pub const FW_CFG_ENTRY_MASK: UInt16 = 0x3FFF_u16

# Feature bits returned in FW_CFG_ID
pub const FW_CFG_VERSION_TRADITIONAL: UInt32 = 0x0000_0001_u32
pub const FW_CFG_VERSION_DMA: UInt32 = 0x0000_0002_u32

# DMA signature ("QEMU CFG" big-endian read via 32-bit x86 PIO at 0x514/0x518)
pub const FW_CFG_DMA_SIG_HI_LE: UInt32 = 0x554D_4551_u32 # bytes 'Q','E','M','U'
pub const FW_CFG_DMA_SIG_LO_LE: UInt32 = 0x4746_4320_u32 # bytes ' ','C','F','G'

# DMA control flags (big-endian in guest memory)
pub const FW_CFG_DMA_CTL_ERROR: UInt32 = 0x01_u32
pub const FW_CFG_DMA_CTL_READ: UInt32 = 0x02_u32
pub const FW_CFG_DMA_CTL_SKIP: UInt32 = 0x04_u32
pub const FW_CFG_DMA_CTL_SELECT: UInt32 = 0x08_u32
pub const FW_CFG_DMA_CTL_WRITE: UInt32 = 0x10_u32

pub const FW_CFG_FILE_NAME_MAX: UInt64 = 56_u64
pub const FW_CFG_DIR_ENTRY_SIZE: UInt64 = 64_u64
pub const FW_CFG_DMA_DESC_SIZE: UInt64 = 16_u64

# ============================================================================
# Formally Verified fw_cfg Selector, Directory & DMA Bounds Kernels
# ============================================================================

pub verified total def fw_cfg_file_selector(file_index: UInt64) -> res: UInt64
  requires file_index < 16000
  ensures  res >= 32 && res < 16384
  ensures  res == 32 + file_index

  32 + file_index
end

pub verified total def fw_cfg_selector_index(selector: UInt64) -> res: Option[UInt64]
  requires selector <= 0xFFFF
  ensures  match res
    when Some(idx) then selector >= 32 && selector < 16384 && idx == selector - 32
    when None      then selector < 32 || selector >= 16384
  end

  if selector >= 32 && selector < 16384
    Some(selector - 32)
  else
    None
  end
end

pub verified total def fw_cfg_dir_size(file_count: UInt64) -> res: UInt64
  requires file_count <= 4096
  ensures  res == 4 + file_count * 64
  ensures  res <= 262148

  4 + file_count * 64
end

pub verified total def fw_cfg_dma_copy_len(offset: UInt64, length: UInt64, item_size: UInt64) -> res: UInt64
  ensures res <= length
  ensures (offset >= item_size ==> res == 0)
  ensures (offset < item_size ==> res <= item_size - offset)
  ensures (offset < item_size && length <= item_size - offset ==> res == length)

  if offset >= item_size
    0
  else
    avail = item_size - offset
    if length <= avail
      length
    else
      avail
    end
  end
end

pub verified total def fw_cfg_dma_next_offset(offset: UInt64, length: UInt64) -> res: UInt64
  ensures res >= offset
  ensures (offset <= UInt64::MAX - length ==> res == offset + length)
  ensures (offset > UInt64::MAX - length ==> res == UInt64::MAX)

  if offset <= UInt64::MAX - length
    offset + length
  else
    UInt64::MAX
  end
end

pub verified total def fw_cfg_dma_span_in_bounds?(gpa: UInt64, length: UInt64) -> res: Bool
  ensures res == (gpa <= UInt64::MAX - length)

  gpa <= UInt64::MAX - length
end

pub verified total def fw_cfg_debugcon_next_pos(pos: UInt64, cap: UInt64) -> res: UInt64
  requires cap > 0
  requires pos < cap
  ensures  res < cap

  if pos + 1 == cap
    0
  else
    pos + 1
  end
end

# ============================================================================
# Endianness & Byte Packing Helpers
# ============================================================================

def bswap16(v: UInt16) -> UInt16
  ((v & 0x00FF_u16) << 8_u16) | ((v >> 8_u16) & 0x00FF_u16)
end

def bswap32(v: UInt32) -> UInt32
  b0 = (v & 0x0000_00FF_u32) << 24_u32
  b1 = (v & 0x0000_FF00_u32) << 8_u32
  b2 = (v & 0x00FF_0000_u32) >> 8_u32
  b3 = (v >> 24_u32) & 0x0000_00FF_u32
  b0 | b1 | b2 | b3
end

def read_be32(buf: Array[UInt8], off: UInt64) -> UInt32
  return 0_u32 if off + 4_u64 > buf.size
  b0 = buf[off].to_u32 << 24_u32
  b1 = buf[off + 1_u64].to_u32 << 16_u32
  b2 = buf[off + 2_u64].to_u32 << 8_u32
  b3 = buf[off + 3_u64].to_u32
  b0 | b1 | b2 | b3
end

def read_be64(buf: Array[UInt8], off: UInt64) -> UInt64
  return 0_u64 if off + 8_u64 > buf.size
  hi = read_be32(buf, off).to_u64
  lo = read_be32(buf, off + 4_u64).to_u64
  (hi << 32_u64) | lo
end

def push_be16!(mut buf: Array[UInt8], v: UInt16)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
  buf.push!((v & 0xFF_u16).to_u8)
end

def push_be32!(mut buf: Array[UInt8], v: UInt32)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!((v & 0xFF_u32).to_u8)
end

def encode_le16(v: UInt16) -> Array[UInt8]
  out = Array[UInt8].new
  out.push!((v & 0xFF_u16).to_u8)
  out.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
  out
end

def encode_le32(v: UInt32) -> Array[UInt8]
  out = Array[UInt8].new
  out.push!((v & 0xFF_u32).to_u8)
  out.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  out.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  out.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
  out
end

def encode_le64(v: UInt64) -> Array[UInt8]
  out = Array[UInt8].new
  i = 0_u64
  while i < 8_u64
    out.push!(((v >> (i * 8_u64)) & 0xFF_u64).to_u8)
    i += 1_u64
  end
  out
end

def str_to_bytes_array(s: StrView) -> Array[UInt8]
  b = s.as_bytes
  out = Array[UInt8].with_capacity(b.size)
  i = 0_u64
  while i < b.size
    out.push!(b[i])
    i += 1_u64
  end
  out
end

def clone_u8_array(src: Array[UInt8]) -> Array[UInt8]
  out = Array[UInt8].with_capacity(src.size)
  i = 0_u64
  while i < src.size
    out.push!(src[i])
    i += 1_u64
  end
  out
end

# ============================================================================
# FwCfgFile Entry & FwCfg Device
# ============================================================================

pub struct FwCfgFile
  name: String
  selector: UInt16
  data: Array[UInt8]
  writable: Bool
end

pub struct FwCfgDmaResult
  control: UInt32
  length: UInt32
  address: UInt64
  bytes_transferred: UInt64
  error: Bool
end

pub struct FwCfg
  selector: UInt16
  offset: UInt64
  dma_addr: UInt64
  vcpu_count: UInt16
  max_cpus: UInt16
  ram_size: UInt64
  uuid: Array[UInt8]
  files: Array[FwCfgFile]
  dir_cache: Array[UInt8]
  dir_dirty: Bool
  debugcon_ring: Array[UInt8]
  debugcon_cap: UInt64
  debugcon_head: UInt64
  debugcon_count: UInt64
  debugcon_stdout: Bool
  dma_ops: UInt64
end

impl FwCfg
  pub def create(
    vcpu_count: UInt32 = 1_u32,
    max_cpus: UInt32 = 0_u32,
    ram_size: UInt64 = 0_u64,
    debugcon_stdout: Bool = false
  ) -> FwCfg
    vc = if vcpu_count == 0_u32 then 1_u16 elsif vcpu_count > 65535_u32 then 65535_u16 else vcpu_count.to_u16 end
    mc_raw = if max_cpus < vcpu_count then vcpu_count else max_cpus end
    mc = if mc_raw == 0_u32 then 1_u16 elsif mc_raw > 65535_u32 then 65535_u16 else mc_raw.to_u16 end
    uid = Array[UInt8].new
    uid.resize!(16_u64)
    uid[0] = 0x48_u8
    uid[1] = 0x59_u8
    uid[2] = 0x50_u8
    uid[3] = 0x52_u8
    uid[6] = 0x40_u8
    uid[8] = 0x80_u8
    uid[15] = 0x01_u8

    ring = Array[UInt8].new
    ring.resize!(DEBUGCON_DEFAULT_CAP)

    FwCfg.new(
      selector: 0_u16,
      offset: 0_u64,
      dma_addr: 0_u64,
      vcpu_count: vc,
      max_cpus: mc,
      ram_size: ram_size,
      uuid: uid,
      files: Array[FwCfgFile].new,
      dir_cache: Array[UInt8].new,
      dir_dirty: true,
      debugcon_ring: ring,
      debugcon_cap: DEBUGCON_DEFAULT_CAP,
      debugcon_head: 0_u64,
      debugcon_count: 0_u64,
      debugcon_stdout: debugcon_stdout,
      dma_ops: 0_u64
    )
  end

  pub def handles_port?(port: UInt16) -> Bool
    port == DEBUGCON_PORT ||
      port == FW_CFG_PORT_SEL ||
      port == FW_CFG_PORT_DATA ||
      port == FW_CFG_PORT_DMA_HI ||
      port == FW_CFG_PORT_DMA_LO
  end

  pub def set_debugcon_stdout!(enabled: Bool)
    @debugcon_stdout = enabled
  end

  pub def set_cpus!(vcpu_count: UInt32, max_cpus: UInt32 = 0_u32)
    vc = if vcpu_count == 0_u32 then 1_u16 elsif vcpu_count > 65535_u32 then 65535_u16 else vcpu_count.to_u16 end
    mc_raw = if max_cpus < vcpu_count then vcpu_count else max_cpus end
    mc = if mc_raw == 0_u32 then 1_u16 elsif mc_raw > 65535_u32 then 65535_u16 else mc_raw.to_u16 end
    @vcpu_count = vc
    @max_cpus = mc
  end

  pub def set_ram_size!(ram_bytes: UInt64)
    @ram_size = ram_bytes
  end

  pub def set_uuid!(uuid_bytes: Array[UInt8])
    @uuid.resize!(16_u64)
    i = 0_u64
    while i < 16_u64
      @uuid[i] = if i < uuid_bytes.size then uuid_bytes[i] else 0_u8 end
      i += 1_u64
    end
  end

  # Add or replace a named fw_cfg file (returns its assigned selector >= 0x0020)
  pub def add_file!(name: StrView, data: Array[UInt8], writable: Bool = false) -> UInt16
    owned_data = clone_u8_array(data)
    i = 0_u64
    while i < @files.size
      if @files[i].name == name
        sel = @files[i].selector
        @files[i] = FwCfgFile.new(
          name: name.to_string,
          selector: sel,
          data: take owned_data,
          writable: writable
        )
        @dir_dirty = true
        return sel
      end
      i += 1_u64
    end
    idx = @files.size
    sel = if idx < 16000_u64 then fw_cfg_file_selector(idx).to_u16 else 0x3FFF_u16 end
    @files.push!(FwCfgFile.new(
      name: name.to_string,
      selector: sel,
      data: take owned_data,
      writable: writable
    ))
    @dir_dirty = true
    sel
  end

  pub def set_file_str!(name: StrView, content: StrView, writable: Bool = false) -> UInt16
    add_file!(name, str_to_bytes_array(content), writable: writable)
  end

  pub def set_pci_mmio64_mb!(size_mb: UInt64) -> UInt16
    set_file_str!("opt/ovmf/X-PciMmio64Mb", "#{size_mb}")
  end

  pub def set_bootorder!(bootorder: StrView) -> UInt16
    set_file_str!("bootorder", bootorder)
  end

  pub def set_acpi_files!(rsdp: Array[UInt8], tables: Array[UInt8], table_loader: Array[UInt8])
    _ = add_file!("etc/acpi/rsdp", rsdp)
    _ = add_file!("etc/acpi/tables", tables)
    _ = add_file!("etc/table-loader", table_loader)
  end

  pub def set_smbios_files!(anchor: Array[UInt8], tables: Array[UInt8])
    _ = add_file!("etc/smbios/smbios-anchor", anchor)
    _ = add_file!("etc/smbios/smbios-tables", tables)
  end

  pub def file_count -> UInt64 = @files.size

  pub def file_selector(name: StrView) -> Option[UInt16]
    i = 0_u64
    while i < @files.size
      return Some(@files[i].selector) if @files[i].name == name
      i += 1_u64
    end
    None
  end

  pub def dma_op_count -> UInt64 = @dma_ops

  # Rebuild big-endian FW_CFG_FILE_DIR payload: u32 count + N * 64-byte FWCfgFile
  def rebuild_dir_cache!
    return unless @dir_dirty
    out = Array[UInt8].new
    cnt = if @files.size <= 4096_u64 then @files.size else 4096_u64 end
    push_be32!(mut out, cnt.to_u32)
    i = 0_u64
    while i < cnt
      f = @files[i]
      push_be32!(mut out, f.data.size.to_u32)
      push_be16!(mut out, f.selector)
      push_be16!(mut out, 0_u16)
      nb = f.name.as_bytes
      j = 0_u64
      while j < FW_CFG_FILE_NAME_MAX
        if j < nb.size && j + 1_u64 < FW_CFG_FILE_NAME_MAX
          out.push!(nb[j])
        else
          out.push!(0_u8)
        end
        j += 1_u64
      end
      i += 1_u64
    end
    @dir_cache = out
    @dir_dirty = false
  end

  # Copy a slice `[offset .. offset + len)` of the selected item into a newly allocated
  # zero-padded `Array[UInt8]` of exact length `len` without aliasing internal fields.
  def read_item_slice!(sel: UInt16, offset: UInt64, len: UInt64) -> Array[UInt8]
    buf = Array[UInt8].new
    return buf if len == 0_u64
    buf.resize!(len)
    key = sel & FW_CFG_ENTRY_MASK

    if key == FW_CFG_SIGNATURE
      sig = Array[UInt8].new
      sig.push!(0x51_u8) # 'Q'
      sig.push!(0x45_u8) # 'E'
      sig.push!(0x4D_u8) # 'M'
      sig.push!(0x55_u8) # 'U'
      n = fw_cfg_dma_copy_len(offset, len, sig.size)
      i = 0_u64
      while i < n
        buf[i] = sig[offset + i]
        i += 1_u64
      end
      buf
    elsif key == FW_CFG_ID
      tmp = encode_le32(FW_CFG_VERSION_TRADITIONAL | FW_CFG_VERSION_DMA)
      n = fw_cfg_dma_copy_len(offset, len, tmp.size)
      i = 0_u64
      while i < n
        buf[i] = tmp[offset + i]
        i += 1_u64
      end
      buf
    elsif key == FW_CFG_UUID
      n = fw_cfg_dma_copy_len(offset, len, @uuid.size)
      i = 0_u64
      while i < n
        buf[i] = @uuid[offset + i]
        i += 1_u64
      end
      buf
    elsif key == FW_CFG_RAM_SIZE
      tmp = encode_le64(@ram_size)
      n = fw_cfg_dma_copy_len(offset, len, tmp.size)
      i = 0_u64
      while i < n
        buf[i] = tmp[offset + i]
        i += 1_u64
      end
      buf
    elsif key == FW_CFG_NOGRAPHIC || key == FW_CFG_MACHINE_ID || key == FW_CFG_BOOT_MENU
      buf
    elsif key == FW_CFG_NB_CPUS
      tmp = encode_le16(@vcpu_count)
      n = fw_cfg_dma_copy_len(offset, len, tmp.size)
      i = 0_u64
      while i < n
        buf[i] = tmp[offset + i]
        i += 1_u64
      end
      buf
    elsif key == FW_CFG_NUMA
      buf
    elsif key == FW_CFG_MAX_CPUS
      tmp = encode_le16(@max_cpus)
      n = fw_cfg_dma_copy_len(offset, len, tmp.size)
      i = 0_u64
      while i < n
        buf[i] = tmp[offset + i]
        i += 1_u64
      end
      buf
    elsif key == FW_CFG_FILE_DIR
      rebuild_dir_cache!
      n = fw_cfg_dma_copy_len(offset, len, @dir_cache.size)
      i = 0_u64
      while i < n
        buf[i] = @dir_cache[offset + i]
        i += 1_u64
      end
      buf
    else
      match fw_cfg_selector_index(key.to_u64)
        when Some(idx)
          if idx < @files.size
            n = fw_cfg_dma_copy_len(offset, len, @files[idx].data.size)
            i = 0_u64
            while i < n
              buf[i] = @files[idx].data[offset + i]
              i += 1_u64
            end
          end
        when None
          nil
      end
      buf
    end
  end

  pub def select!(sel: UInt16)
    @selector = sel
    @offset = 0_u64
  end

  def read_data_byte! -> UInt8
    one = read_item_slice!(@selector, @offset, 1_u64)
    b = if one.size > 0_u64 then one[0] else 0_u8 end
    @offset = fw_cfg_dma_next_offset(@offset, 1_u64)
    b
  end

  # Append byte to 0x402 debugcon ring buffer and optionally mirror to host stdout
  pub def debugcon_write_byte!(b: UInt8)
    if @debugcon_cap > 0_u64 && @debugcon_ring.size == @debugcon_cap
      @debugcon_ring[@debugcon_head] = b
      @debugcon_head = fw_cfg_debugcon_next_pos(@debugcon_head, @debugcon_cap)
      if @debugcon_count < @debugcon_cap
        @debugcon_count += 1_u64
      end
    end
    if @debugcon_stdout
      one = Array[UInt8].new
      one.push!(b)
      _ = kvm_abi.fd_write_bytes(1_i32, one)
    end
  end

  # Drain or inspect captured OVMF debugcon output as UTF-8 String
  pub def debugcon_log -> String
    return "".to_string if @debugcon_count == 0_u64 || @debugcon_cap == 0_u64
    mut sb = String.with_capacity(@debugcon_count)
    start = if @debugcon_count < @debugcon_cap
      0_u64
    else
      @debugcon_head
    end
    i = 0_u64
    while i < @debugcon_count
      idx = (start + i) % @debugcon_cap
      sb.push_byte!(@debugcon_ring[idx])
      i += 1_u64
    end
    sb
  end

  pub def debugcon_len -> UInt64 = @debugcon_count

  # Execute an fw_cfg 64-bit DMA descriptor at `dma_gpa` in `GuestMemory`.
  # Descriptor layout (16 bytes, big-endian):
  #   [0..4)  control (ERROR=0x01, READ=0x02, SKIP=0x04, SELECT=0x08 | sel<<16, WRITE=0x10)
  #   [4..8)  length
  #   [8..16) address (guest physical address)
  pub def dma_execute!(dma_gpa: UInt64, mut mem: memory.GuestMemory) -> Result[FwCfgDmaResult, String]
    desc = try mem.read_bytes(dma_gpa, FW_CFG_DMA_DESC_SIZE)
    control = read_be32(desc, 0_u64)
    length = read_be32(desc, 4_u64)
    address = read_be64(desc, 8_u64)

    if (control & FW_CFG_DMA_CTL_SELECT) != 0_u32
      sel = ((control >> 16_u32) & 0xFFFF_u32).to_u16
      select!(sel)
    end

    len64 = length.to_u64
    is_read = (control & FW_CFG_DMA_CTL_READ) != 0_u32
    is_write = (control & FW_CFG_DMA_CTL_WRITE) != 0_u32
    is_skip = (control & FW_CFG_DMA_CTL_SKIP) != 0_u32
    err = false
    transferred = 0_u64

    if is_read
      if len64 > 0_u64
        if !fw_cfg_dma_span_in_bounds?(address, len64)
          err = true
        else
          buf = read_item_slice!(@selector, @offset, len64)
          match mem.write_bytes!(address, buf)
            when Ok(_)
              transferred = len64
            when Err(_)
              err = true
          end
          @offset = fw_cfg_dma_next_offset(@offset, len64)
        end
      end
    elsif is_write
      if len64 > 0_u64
        if !fw_cfg_dma_span_in_bounds?(address, len64)
          err = true
        else
          match mem.read_bytes(address, len64)
            when Ok(in_bytes)
              key = @selector & FW_CFG_ENTRY_MASK
              match fw_cfg_selector_index(key.to_u64)
                when Some(idx)
                  if idx < @files.size && @files[idx].writable
                    copy_len = fw_cfg_dma_copy_len(@offset, len64, @files[idx].data.size)
                    j = 0_u64
                    while j < copy_len
                      @files[idx].data[@offset + j] = in_bytes[j]
                      j += 1_u64
                    end
                  end
                when None
                  nil
              end
              transferred = len64
            when Err(_)
              err = true
          end
          @offset = fw_cfg_dma_next_offset(@offset, len64)
        end
      end
    elsif is_skip
      @offset = fw_cfg_dma_next_offset(@offset, len64)
    end

    # Write big-endian completion status back into descriptor control field
    status_be = Array[UInt8].new
    push_be32!(mut status_be, if err then FW_CFG_DMA_CTL_ERROR else 0_u32 end)
    _ = try mem.write_bytes!(dma_gpa, status_be)

    @dma_addr = 0_u64
    @dma_ops += 1_u64

    Ok(FwCfgDmaResult.new(
      control: control,
      length: length,
      address: address,
      bytes_transferred: transferred,
      error: err
    ))
  end

  # PIO read handler for 0x402, 0x510, 0x511, 0x514, 0x518
  pub def pio_read!(port: UInt16, size: UInt8) -> UInt32
    if port == DEBUGCON_PORT
      DEBUGCON_READBACK.to_u32
    elsif port == FW_CFG_PORT_SEL
      @selector.to_u32
    elsif port == FW_CFG_PORT_DATA
      if size == 1_u8
        read_data_byte!.to_u32
      elsif size == 2_u8
        b0 = read_data_byte!.to_u32
        b1 = read_data_byte!.to_u32
        b0 | (b1 << 8_u32)
      else
        b0 = read_data_byte!.to_u32
        b1 = read_data_byte!.to_u32
        b2 = read_data_byte!.to_u32
        b3 = read_data_byte!.to_u32
        b0 | (b1 << 8_u32) | (b2 << 16_u32) | (b3 << 24_u32)
      end
    elsif port == FW_CFG_PORT_DMA_HI
      FW_CFG_DMA_SIG_HI_LE
    elsif port == FW_CFG_PORT_DMA_LO
      FW_CFG_DMA_SIG_LO_LE
    else
      0xFFFFFFFF_u32
    end
  end

  # PIO write handler for 0x402, 0x510, 0x511, 0x514, 0x518.
  # Returns `Some(dma_gpa)` when guest triggers DMA via port 0x518.
  pub def pio_write!(port: UInt16, size: UInt8, val: UInt32) -> Option[UInt64]
    if port == DEBUGCON_PORT
      debugcon_write_byte!((val & 0xFF_u32).to_u8)
      None
    elsif port == FW_CFG_PORT_SEL
      select!((val & 0xFFFF_u32).to_u16)
      None
    elsif port == FW_CFG_PORT_DATA
      # Traditional data port writes are ignored (DMA WRITE handles writable files)
      _ = size
      None
    elsif port == FW_CFG_PORT_DMA_HI
      hi = bswap32(val).to_u64
      @dma_addr = hi << 32_u64
      None
    elsif port == FW_CFG_PORT_DMA_LO
      lo = bswap32(val).to_u64
      gpa = @dma_addr | lo
      @dma_addr = 0_u64
      Some(gpa)
    else
      None
    end
  end

  # Convenience PIO write that immediately executes DMA against `GuestMemory`
  pub def pio_write_with_mem!(port: UInt16, size: UInt8, val: UInt32, mut mem: memory.GuestMemory) -> Result[Bool, String]
    match pio_write!(port, size, val)
      when Some(dma_gpa)
        _ = try dma_execute!(dma_gpa, mut mem)
        Ok(true)
      when None
        Ok(false)
    end
  end
end
