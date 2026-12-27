# Hyperion — Pure Unit Test Suite (Zero C, Zero QEMU)
#
# Covers all core Hyperion subsystems:
#   1. kvm_abi   : ioc_encode, utc_now, ptr_to_u64 / u64_to_ptr
#   2. memory    : RAM low/high split, 4K/2M alignment, GuestMemory R/W/copy
#   3. pci       : ECAM BDF addressing, Root Complex, LPC Bridge, IvshmemPci BAR2
#   4. acpi      : RSDP/XSDT/FADT/MADT/MCFG/HPET/TPM2/DSDT checksums=0 & SMBIOS 3.0
#   5. devices   : Serial16550 FIFO, CmosRtc UTC, AcpiPm S5, HyperionBootInfoPort, HyperionFramebuffer
#   6. tpm       : TPM 2.0 CRB Startup/SelfTest/GetCapability/GetRandom + MMIO CRB flow
#   7. virtio    : Split Virtqueue DMA chains, VirtioBlk, VirtioChannel, VirtioRng, VirtioInput, VirtioGpu2d
#   8. control   : HyperionCtl native JSON protocol & generic VmSpec Schema v1

module HyperionUnitTest

import std.test as test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.memory as memory
import src.pci as pci
import src.acpi as acpi
import src.devices as devices
import src.tpm as tpm
import src.virtio as virtio
import src.iso9660 as iso9660
import src.firmware as firmware
import src.pflash as pflash
import src.hpet as hpet
import src.qcow2 as qcow2
import src.ahci as ahci
import src.hda as hda
import src.vhost as vhost
import src.fb_shm as fb_shm
import src.vmm as vmm
import src.control as control

def array_to_string(arr: Array[UInt8]) -> String
  mut sb = String.new
  i = 0_u64
  while i < arr.size
    sb.push_byte!(arr[i])
    i += 1_u64
  end
  sb
end

def be_u32(buf: Array[UInt8], off: UInt64) -> UInt32
  (buf[off].to_u32 << 24_u32) |
  (buf[off + 1_u64].to_u32 << 16_u32) |
  (buf[off + 2_u64].to_u32 << 8_u32) |
  buf[off + 3_u64].to_u32
end

def push_be_u16!(mut buf: Array[UInt8], v: UInt16)
  buf.push!(((v >> 8_u16) & 0xFF_u16).to_u8)
  buf.push!((v & 0xFF_u16).to_u8)
end

def push_be_u32!(mut buf: Array[UInt8], v: UInt32)
  buf.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  buf.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  buf.push!((v & 0xFF_u32).to_u8)
end

def ok_unit!(res: Result[Unit, String])
  match res
    when Ok(_) then nil
    when Err(e)
      eputs("FAIL ok_unit!: #{e}")
      assert(false)
  end
end

# Helper to publish a single descriptor into a split virtqueue in guest RAM
def vq_write_desc!(mut mem: memory.GuestMemory, desc_gpa: UInt64, idx: UInt16, addr: UInt64, len: UInt32, flags: UInt16, next_idx: UInt16)
  off = desc_gpa + idx.to_u64 * 16_u64
  ok_unit!(mem.write_u64!(off + 0_u64, addr))
  ok_unit!(mem.write_u32!(off + 8_u64, len))
  ok_unit!(mem.write_u16!(off + 12_u64, flags))
  ok_unit!(mem.write_u16!(off + 14_u64, next_idx))
end

def vq_publish_avail!(mut mem: memory.GuestMemory, avail_gpa: UInt64, ring_slot: UInt16, head_idx: UInt16, new_avail_idx: UInt16)
  ok_unit!(mem.write_u16!(avail_gpa + 4_u64 + ring_slot.to_u64 * 2_u64, head_idx))
  ok_unit!(mem.write_u16!(avail_gpa + 2_u64, new_avail_idx))
end

# ============================================================================
# 1. kvm_abi Unit Tests
# ============================================================================

def test_kvm_abi
  # Linux _IO/_IOW/_IOR/_IOWR ioctl encoding verification
  test.eq!(kvm_abi.ioc_encode(0_u64, 0xAE_u64, 0x00_u64, 0_u64), KVM_GET_API_VERSION)
  test.eq!(kvm_abi.ioc_encode(1_u64, 0xAE_u64, 0x46_u64, 32_u64), KVM_SET_USER_MEMORY_REGION)
  test.eq!(kvm_abi.ioc_encode(2_u64, 0xAE_u64, 0x81_u64, 144_u64), KVM_GET_REGS)
  test.eq!(kvm_abi.ioc_encode(3_u64, 0xAE_u64, 0x05_u64, 8_u64), KVM_GET_SUPPORTED_CPUID)

  # Real host UTC time sanity check
  now = kvm_abi.utc_now
  test.true!(now.year >= 2024_i32 && now.year <= 2100_i32, "utc_now year in range")
  test.true!(now.mon >= 1_i32 && now.mon <= 12_i32, "utc_now mon in range")
  test.true!(now.mday >= 1_i32 && now.mday <= 31_i32, "utc_now mday in range")
  test.true!(now.hour >= 0_i32 && now.hour <= 23_i32, "utc_now hour in range")
  test.true!(now.min >= 0_i32 && now.min <= 59_i32, "utc_now min in range")
  test.true!(now.sec >= 0_i32 && now.sec <= 60_i32, "utc_now sec in range")

  # Pointer <-> u64 roundtrip
  sample_addr = 0x0000_7FFF_1234_5000_u64
  p = kvm_abi.u64_to_ptr(sample_addr)
  test.eq!(kvm_abi.ptr_to_u64(p), sample_addr)

  # Monotonic clock must return real non-zero advancing nanoseconds (guards firewall TokenBucketShaper refill)
  t0 = kvm_abi.clock_monotonic_ns
  t1 = kvm_abi.clock_monotonic_ns
  test.true!(t0 > 0_u64, "clock_monotonic_ns non-zero")
  test.true!(t1 >= t0, "clock_monotonic_ns monotonic")
  puts("  [ok] kvm_abi (ioc_encode, utc_now, clock_monotonic_ns, ptr_to_u64/u64_to_ptr)")
end

# ============================================================================
# 2. memory Unit Tests
# ============================================================================

def test_memory
  # Alignment kernels
  test.true!(memory.aligned_4k?(0x1000_u64), "4K aligned")
  test.false!(memory.aligned_4k?(0x1001_u64), "4K unaligned")
  test.eq!(memory.align_down_4k(0x1234_u64), 0x1000_u64)
  test.eq!(memory.align_up_4k(0x1001_u64), 0x2000_u64)
  test.true!(memory.aligned_2m?(0x20_0000_u64), "2M aligned")
  test.eq!(memory.align_up_2m(0x20_0001_u64), 0x40_0000_u64)

  # Low/high RAM split around 3 GiB PCI MMIO hole
  s_small = memory.compute_ram_split(512_u64 * 1048576_u64)
  test.eq!(s_small.low_size, 512_u64 * 1048576_u64)
  test.eq!(s_small.high_size, 0_u64)

  s_exact = memory.compute_ram_split(LOW_RAM_MAX)
  test.eq!(s_exact.low_size, LOW_RAM_MAX)
  test.eq!(s_exact.high_size, 0_u64)

  s_8g = memory.compute_ram_split(8192_u64 * 1048576_u64)
  test.eq!(s_8g.low_size, LOW_RAM_MAX)
  test.eq!(s_8g.high_size, 5120_u64 * 1048576_u64)
  test.eq!(s_8g.high_base, HIGH_RAM_BASE)

  # Disjointness & GPA translation
  test.true!(memory.ranges_disjoint?(0_u64, 0x1000_u64, 0x1000_u64, 0x2000_u64), "adjacent disjoint")
  test.false!(memory.ranges_disjoint?(0_u64, 0x2000_u64, 0x1000_u64, 0x2000_u64), "overlapping")
  off_ok = memory.gpa_to_offset(0x10_1000_u64, 16_u64, 0x10_0000_u64, 0x2000_u64)
  test.eq!(test.some!(off_ok), 0x1000_u64)
  test.none!(memory.gpa_to_offset(0x10_1FF8_u64, 16_u64, 0x10_0000_u64, 0x2000_u64))

  # Live GuestMemory allocation, integer R/W, byte copy, bounds checks
  mem = test.ok!(memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false))
  test.eq!(mem.slot_count, 1_u64)
  ok_unit!(mem.write_u8!(0x100_u64, 0xAB_u8))
  ok_unit!(mem.write_u16!(0x102_u64, 0xBEEF_u16))
  ok_unit!(mem.write_u32!(0x104_u64, 0xDEADBEEF_u32))
  ok_unit!(mem.write_u64!(0x108_u64, 0x0123456789ABCDEF_u64))

  test.eq!(test.ok!(mem.read_u8(0x100_u64)), 0xAB_u8)
  test.eq!(test.ok!(mem.read_u16(0x102_u64)).to_u64, 0xBEEF_u64)
  test.eq!(test.ok!(mem.read_u32(0x104_u64)), 0xDEADBEEF_u32)
  test.eq!(test.ok!(mem.read_u64(0x108_u64)), 0x0123456789ABCDEF_u64)

  # write_bytes! / read_bytes
  msg = "HYPERION-MEM-OK".as_bytes
  arr = Array[UInt8].new
  i = 0_u64
  while i < msg.size
    arr.push!(msg[i])
    i += 1_u64
  end
  ok_unit!(mem.write_bytes!(0x2000_u64, arr))
  got = test.ok!(mem.read_bytes(0x2000_u64, arr.size))
  test.eq!(array_to_string(got), "HYPERION-MEM-OK")

  # Out-of-bounds read must fail
  oob = mem.read_u32(0x5000_0000_u64)
  test.true!(oob.err?, "OOB GPA read returns Err")
  puts("  [ok] memory (ram split, alignment, GuestMemory R/W/copy/OOB)")
end

# ============================================================================
# 3. pci Unit Tests
# ============================================================================

def test_pci
  # Verified ECAM BDF packing & decoding roundtrip
  bdf = pci.pci_bdf(1_u64, 15_u64, 3_u64)
  off = pci.ecam_offset(1_u64, 15_u64, 3_u64, 0x24_u64)
  test.eq!(bdf, (1_u64 << 8_u64) | (15_u64 << 3_u64) | 3_u64)
  test.eq!(pci.ecam_decode_bus(off), 1_u64)
  test.eq!(pci.ecam_decode_dev(off), 15_u64)
  test.eq!(pci.ecam_decode_fn(off), 3_u64)
  test.eq!(pci.ecam_decode_reg(off), 0x24_u64)

  # Standard PCIe bus with Root Complex (00:00.0) and LPC Bridge (00:1F.0)
  bus = pci.PciBus.new_standard
  test.true!(bus.device_count >= 2_u64, "standard bus has root complex + lpc")
  rc_vid_did = bus.ecam_read(0xE000_0000_u64, 4_u32)
  expected_rc = (HYPERION_DEV_HOST_BRIDGE.to_u64 << 16_u64) | HYPERION_VENDOR_ID.to_u64
  test.eq!(rc_vid_did, expected_rc)

  # Legacy Config Mechanism #1 (0xCF8/0xCFC) read of LPC Bridge (00:1F.0)
  lpc_cf8 = 0x8000_0000_u32 | (0x1F_u32 << 11_u32)
  bus.io_write!(PCI_CONFIG_ADDR_PORT, 4_u32, lpc_cf8)
  lpc_vid_did = bus.io_read(PCI_CONFIG_DATA_PORT, 4_u32)
  expected_lpc = (HYPERION_DEV_LPC_BRIDGE.to_u32 << 16_u32) | HYPERION_VENDOR_ID.to_u32
  test.eq!(lpc_vid_did, expected_lpc)

  # Generic IvshmemPci (1AF4:1110 Rev 0x01, BAR0 256B stub + 64-bit BAR2 SHM)
  shm_gpa = 0x40_0000_0000_u64
  shm_size = 256_u64 * 1048576_u64
  ctrl_gpa = 0xC002_0000_u64
  shm_dev = pci.IvshmemPci.create(4_u8, "/dev/shm/hyperion/unit.shm", ctrl_gpa, shm_gpa, shm_size, 77_u32, 11_u8, "shm0")
  hcfg = shm_dev.to_pci_config
  test.eq!(hcfg.bar_base(0_u8), ctrl_gpa)
  test.eq!(hcfg.bar_base(2_u8), shm_gpa)
  bus.add_device!(take hcfg)

  # Read IVSHMEM config via ECAM at 00:04.0 (1AF4:1110 Rev 0x01)
  h_ecam_addr = 0xE000_0000_u64 + pci.ecam_offset(0_u64, 4_u64, 0_u64, 0_u64)
  h_vid_did = bus.ecam_read(h_ecam_addr, 4_u32)
  test.eq!(h_vid_did, (pci.IVSHMEM_DEVICE_ID.to_u64 << 16_u64) | pci.IVSHMEM_VENDOR_ID.to_u64)

  # IVSHMEM BAR0 256B stub returns 0 on reads and ignores writes cleanly
  test.eq!(shm_dev.mmio_read(ctrl_gpa + 0_u64, 4_u32), 0_u64)
  rang = shm_dev.mmio_write!(ctrl_gpa + 0x0C_u64, 4_u32, 1_u64)
  test.false!(rang, "IVSHMEM BAR0 stub ignores writes")
  puts("  [ok] pci (ECAM BDF, Root Complex, LPC Bridge, IvshmemPci 1AF4:1110 BAR2)")
end

# ============================================================================
# 4. acpi & SMBIOS 3.0 Unit Tests
# ============================================================================

def test_acpi_smbios
  acfg = acpi.AcpiConfig.standard(4_u32, true)
  tables = acpi.AcpiTables.generate(acfg)

  # Every individual ACPI table checksum + RSDP v1/v2 checksum must equal 0
  test.true!(tables.all_checksums_valid?, "all ACPI tables checksums == 0")
  test.true!(acpi.verify_rsdp_checksum(tables.rsdp), "RSDP 2.0 checksum == 0")
  test.true!(acpi.verify_table_checksum(tables.xsdt), "XSDT checksum == 0")
  test.true!(acpi.verify_table_checksum(tables.fadt), "FADT checksum == 0")
  test.true!(acpi.verify_table_checksum(tables.madt), "MADT checksum == 0")
  test.true!(acpi.verify_table_checksum(tables.mcfg), "MCFG checksum == 0")
  test.true!(acpi.verify_table_checksum(tables.hpet), "HPET checksum == 0")
  test.true!(acpi.verify_table_checksum(tables.tpm2), "TPM2 checksum == 0")
  test.true!(acpi.verify_table_checksum(tables.dsdt), "DSDT checksum == 0")

  # Check RSDP signature "RSD PTR "
  test.eq!(tables.rsdp[0], 0x52_u8) # 'R'
  test.eq!(tables.rsdp[1], 0x53_u8) # 'S'
  test.eq!(tables.rsdp[2], 0x44_u8) # 'D'
  test.eq!(tables.rsdp[15], 2_u8)   # ACPI 2.0+ revision

  # SMBIOS 3.0 Entry Point "_SM3_" & checksum == 0
  scfg = acpi.SmbiosConfig.standard("48595052-1100-4000-8000-000000000201", "Hyperion Win11 VDI", 4_u32, 8192_u64)
  sm = acpi.SmbiosTables.generate(scfg)
  test.true!(sm.verify_entry_checksum, "SMBIOS 3.0 entry checksum == 0")
  test.eq!(sm.entry_point[0], 0x5F_u8) # '_'
  test.eq!(sm.entry_point[1], 0x53_u8) # 'S'
  test.eq!(sm.entry_point[2], 0x4D_u8) # 'M'
  test.eq!(sm.entry_point[3], 0x33_u8) # '3'
  test.eq!(sm.entry_point[4], 0x5F_u8) # '_'
  test.true!(sm.structure_table.size > 64_u64, "SMBIOS structure table populated")
  puts("  [ok] acpi & smbios (RSDP/XSDT/FADT/MADT/MCFG/HPET/TPM2/DSDT + _SM3_)")
end

# ============================================================================
# 5. devices Unit Tests
# ============================================================================

def test_devices
  # 16550A UART TX/RX FIFO & DLAB
  ser = devices.Serial16550.create(false)
  ser.io_write!(3_u16, 0x80_u8) # enable DLAB
  ser.io_write!(0_u16, 0x01_u8) # DLL = 1 (115200 baud)
  ser.io_write!(1_u16, 0x00_u8) # DLH = 0
  ser.io_write!(3_u16, 0x03_u8) # 8N1, DLAB=0
  ser.io_write!(0_u16, 0x48_u8) # 'H'
  ser.io_write!(0_u16, 0x49_u8) # 'I'
  test.eq!(ser.output_string, "HI")
  ser.push_input_byte!(0x5A_u8) # 'Z'
  test.true!(ser.rx_available?, "UART RX byte available")
  lsr = ser.io_read!(5_u16)
  test.true!((lsr & 0x01_u8) != 0_u8, "LSR DR bit set")
  test.eq!(ser.io_read!(0_u16), 0x5A_u8)
  test.false!(ser.rx_available?, "UART RX FIFO drained")

  # Interactive RX batch push + IRQ pending (IRQ 4)
  ser.io_write!(1_u16, 0x01_u8) # enable RDA interrupt in IER
  rx_batch = Array[UInt8].new
  rx_batch.push!(0x41_u8) # 'A'
  rx_batch.push!(0x42_u8) # 'B'
  test.true!(ser.push_rx_bytes!(rx_batch), "push_rx_bytes! raises IRQ pending when RDA enabled")
  test.eq!(ser.rx_count, 2_u64)
  test.eq!(ser.io_read!(0_u16), 0x41_u8)
  test.eq!(ser.io_read!(0_u16), 0x42_u8)

  # CMOS UTC RTC (real host UTC time in BCD)
  cmos = devices.CmosRtc.create(256_u64 * 1048576_u64, 0_u64)
  cmos.io_write!(CMOS_ADDR_PORT, 0x04_u8) # Hours register
  hr_bcd = cmos.io_read!(CMOS_DATA_PORT)
  hr = devices.from_bcd(hr_bcd)
  test.true!(hr <= 23_u8, "CMOS UTC hour valid")
  cmos.io_write!(CMOS_ADDR_PORT, 0x09_u8) # Year register (00..99)
  yr_bcd = cmos.io_read!(CMOS_DATA_PORT)
  yr = devices.from_bcd(yr_bcd)
  test.true!(yr >= 24_u8 && yr <= 99_u8, "CMOS UTC year valid")

  # ACPI PM1a S5 poweroff & PM timer
  pm = devices.AcpiPm.create
  test.false!(pm.poweroff_requested, "not powered off initially")
  pm.io_write!(ACPI_PM1A_CNT_BLK, 2_u32, 0x3400_u32) # SLP_EN | SLP_TYP=5 (S5)
  test.true!(pm.poweroff_requested, "ACPI S5 sleep triggers poweroff")
  t0 = pm.io_read(ACPI_PM_TMR_BLK, 4_u32)
  test.true!(t0 <= 0x00FF_FFFF_u32, "24-bit PM timer masked")

  # HyperionBootInfoPort (0x520..0x52F)
  bi = devices.HyperionBootInfoPort.create(
    4_u32,
    2048_u64 * 1048576_u64,
    1024_u64 * 1048576_u64,
    ACPI_RSDP_GPA,
    SMBIOS_ENTRY_GPA
  )
  bi.set_shm_device!(0x40_0000_0000_u64, 512_u64 * 1048576_u64, 19_u32)
  bi.set_boot_blob!("hyperion-cmdline")
  test.eq!(bi.io_read!(HYPERION_INFO_PORT_MAGIC, 4_u32), HYPERION_BOOT_INFO_MAGIC)
  bi.io_write!(HYPERION_INFO_PORT_SELECT, 4_u32, HYPERION_KEY_VCPU_COUNT)
  test.eq!(bi.io_read!(HYPERION_INFO_PORT_DATA, 4_u32), 4_u32)
  bi.io_write!(HYPERION_INFO_PORT_SELECT, 4_u32, HYPERION_KEY_VSOCK_CID)
  test.eq!(bi.io_read!(HYPERION_INFO_PORT_DATA, 4_u32), 19_u32)
  bi.io_write!(HYPERION_INFO_PORT_DEBUGCON, 1_u32, 0x4F_u32) # 'O'
  bi.io_write!(HYPERION_INFO_PORT_DEBUGCON, 1_u32, 0x4B_u32) # 'K'
  test.eq!(bi.debug_log_string, "OK")

  # HyperionFramebuffer control registers & linear pixel MMIO
  fb = devices.HyperionFramebuffer.create(64_u32, 32_u32, HYPERION_FB_CTRL_GPA, HYPERION_FB_MEM_GPA)
  test.eq!(fb.mmio_read(HYPERION_FB_CTRL_GPA, 4_u32), HYPERION_FB_MAGIC.to_u64)
  fb.put_pixel!(3_u32, 2_u32, 0x00FF8844_u32)
  test.eq!(fb.pixel_at(3_u32, 2_u32), 0x00FF8844_u32)
  fb.mmio_write!(HYPERION_FB_MEM_GPA + 4_u64, 4_u32, 0x00112233_u64)
  test.eq!(fb.pixel_at(1_u32, 0_u32), 0x00112233_u32)
  puts("  [ok] devices (16550 UART, UTC CMOS RTC, ACPI S5, HyperionBootInfoPort, HyperionFramebuffer)")
end

# ============================================================================
# 6. tpm Unit Tests
# ============================================================================

def test_tpm
  dev = tpm.Tpm2Crb.create(TPM_BASE_GPA, false)
  test.eq!(dev.mmio_read(TPM_BASE_GPA + CRB_INTF_ID, 4_u32), TPM_CRB_INTF_ID_VAL.to_u64)

  # TPM2_Startup(TPM_SU_CLEAR)
  cmd_startup = Array[UInt8].new
  push_be_u16!(mut cmd_startup, 0x8001_u16)
  push_be_u32!(mut cmd_startup, 12_u32)
  push_be_u32!(mut cmd_startup, TPM_CC_STARTUP)
  push_be_u16!(mut cmd_startup, 0x0000_u16)
  rsp1 = dev.execute_command!(cmd_startup)
  test.eq!(rsp1.size, 10_u64)
  test.eq!(be_u32(rsp1, 6_u64), TPM_RC_SUCCESS)

  # TPM2_SelfTest(fullTest=1)
  cmd_st = Array[UInt8].new
  push_be_u16!(mut cmd_st, 0x8001_u16)
  push_be_u32!(mut cmd_st, 11_u32)
  push_be_u32!(mut cmd_st, TPM_CC_SELF_TEST)
  cmd_st.push!(1_u8)
  rsp2 = dev.execute_command!(cmd_st)
  test.eq!(be_u32(rsp2, 6_u64), TPM_RC_SUCCESS)

  # TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, prop=0x100, count=8)
  cmd_cap = Array[UInt8].new
  push_be_u16!(mut cmd_cap, 0x8001_u16)
  push_be_u32!(mut cmd_cap, 22_u32)
  push_be_u32!(mut cmd_cap, TPM_CC_GET_CAPABILITY)
  push_be_u32!(mut cmd_cap, TPM_CAP_TPM_PROPERTIES)
  push_be_u32!(mut cmd_cap, 0x0000_0100_u32)
  push_be_u32!(mut cmd_cap, 8_u32)
  rsp3 = dev.execute_command!(cmd_cap)
  test.eq!(be_u32(rsp3, 6_u64), TPM_RC_SUCCESS)
  test.true!(rsp3.size > 19_u64, "GetCapability returned TPM properties")

  # TPM2_GetRandom(16 bytes) via CRB MMIO data buffer + CRB_CTRL_START!
  cmd_rng = Array[UInt8].new
  push_be_u16!(mut cmd_rng, 0x8001_u16)
  push_be_u32!(mut cmd_rng, 12_u32)
  push_be_u32!(mut cmd_rng, TPM_CC_GET_RANDOM)
  push_be_u16!(mut cmd_rng, 16_u16)
  i = 0_u64
  while i < cmd_rng.size
    dev.mmio_write!(TPM_CRB_DATA_GPA + i, 1_u32, cmd_rng[i].to_u64)
    i += 1_u64
  end
  dev.mmio_write!(TPM_BASE_GPA + CRB_CTRL_START, 4_u32, 1_u64)
  test.eq!(dev.mmio_read(TPM_BASE_GPA + CRB_CTRL_START, 4_u32), 0_u64)
  rc_hi = dev.mmio_read(TPM_CRB_DATA_GPA + 6_u64, 1_u32)
  rc_lo = dev.mmio_read(TPM_CRB_DATA_GPA + 9_u64, 1_u32)
  test.eq!(rc_hi, 0_u64)
  test.eq!(rc_lo, 0_u64)
  rand_len_lo = dev.mmio_read(TPM_CRB_DATA_GPA + 11_u64, 1_u32)
  test.eq!(rand_len_lo, 16_u64)

  # TPM2_PCR_Extend on PCR[10] with real SHA-256 chaining (Linux IMA / Win11 BitLocker)
  cmd_ext = Array[UInt8].new
  push_be_u16!(mut cmd_ext, 0x8002_u16)           # TPM_ST_SESSIONS
  push_be_u32!(mut cmd_ext, 61_u32)               # 10 hdr + 4 pcr + 4 auth_sz + 9 auth + 4 cnt + 2 alg + 32 digest? wait: 10+4+4+0+4+2+32 = 56
  cmd_ext[5] = 56_u8
  push_be_u32!(mut cmd_ext, TPM_CC_PCR_EXTEND)
  push_be_u32!(mut cmd_ext, 10_u32)               # PCR 10 (IMA)
  push_be_u32!(mut cmd_ext, 0_u32)                # auth_size = 0
  push_be_u32!(mut cmd_ext, 1_u32)                # digest count = 1
  push_be_u16!(mut cmd_ext, TPM_ALG_SHA256)
  di = 0_u64
  while di < 32_u64
    cmd_ext.push!(0x5A_u8)
    di += 1_u64
  end
  rsp_ext = dev.execute_command!(cmd_ext)
  test.eq!(be_u32(rsp_ext, 6_u64), TPM_RC_SUCCESS)
  pcr10 = dev.pcr_sha256_at(10_u64)
  test.eq!(pcr10.size, 32_u64)
  nz = 0_u64
  pj = 0_u64
  while pj < pcr10.size
    if pcr10[pj] != 0_u8
      nz += 1_u64
    end
    pj += 1_u64
  end
  test.true!(nz > 0_u64, "PCR[10] extended with non-zero SHA-256 digest")
  puts("  [ok] tpm (CRB Startup, SelfTest, GetCapability, GetRandom MMIO, SHA-256 PCR_Extend)")
end

# ============================================================================
# 7. virtio Unit Tests (Split VQ, Blk, Channel, Rng, Input, Gpu2d)
# ============================================================================

def test_virtio
  # Verified Split Virtqueue math
  test.eq!(virtio.vq_ring_mask(256_u64), 255_u64)
  test.eq!(virtio.vq_slot_index(259_u64, 256_u64), 3_u64)
  test.eq!(virtio.vq_desc_offset(0x1000_u64, 2_u64), 0x1020_u64)

  # Allocate 4 MiB guest RAM + VirtioMemSpan
  mem = test.ok!(memory.GuestMemory.allocate_ram(4_u64 * 1048576_u64, false))
  span = match mem.slot_at(0_u64)
    when Some(s0) then virtio.VirtioMemSpan.from_raw(s0.host_ptr, s0.gpa, s0.size)
    when None then virtio.VirtioMemSpan.empty
  end
  test.true!(span.valid?, "VirtioMemSpan valid")

  # (a) VirtioBlk write + read + flush + get_id on temporary raw file
  tmp_path = "/tmp/hyperion_unit_blk_test.raw"
  fd = kvm_abi.open_create_rw(tmp_path, 0x180_u32)
  test.true!(fd >= 0_i32, "create temp raw disk")
  test.eq!(kvm_abi.ftruncate_fd(fd, 65536), 0_i32)
  _ = kvm_abi.close_fd(fd)

  blk = test.ok!(virtio.VirtioBlk.open(tmp_path, false, "unit-blk0"))
  test.eq!(blk.capacity_sectors, 128_u64)
  desc_gpa = 0x10000_u64
  avail_gpa = 0x11000_u64
  used_gpa = 0x12000_u64
  hdr_gpa = 0x13000_u64
  wbuf_gpa = 0x14000_u64
  rbuf_gpa = 0x15000_u64
  st_gpa = 0x16000_u64

  blk.transport.configure_queue!(0_u64, 16_u16, desc_gpa, avail_gpa, used_gpa)
  blk.transport.device_status = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK

  payload = "HYPERION-UNIT-BLK-OK"
  pb = payload.as_bytes
  pi = 0_u64
  while pi < pb.size
    ok_unit!(mem.write_u8!(wbuf_gpa + pi, pb[pi]))
    pi += 1_u64
  end

  # WRITE sector 3
  ok_unit!(mem.write_u32!(hdr_gpa + 0_u64, VIRTIO_BLK_T_OUT))
  ok_unit!(mem.write_u64!(hdr_gpa + 8_u64, 3_u64))
  ok_unit!(mem.write_u8!(st_gpa, 0xFF_u8))
  vq_write_desc!(mut mem, desc_gpa, 0_u16, hdr_gpa, 16_u32, VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, desc_gpa, 1_u16, wbuf_gpa, 512_u32, VIRTQ_DESC_F_NEXT, 2_u16)
  vq_write_desc!(mut mem, desc_gpa, 2_u16, st_gpa, 1_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, avail_gpa, 0_u16, 0_u16, 1_u16)
  test.eq!(blk.process_queue!(span), 1_u32)
  test.eq!(test.ok!(mem.read_u8(st_gpa)), VIRTIO_BLK_S_OK)

  # READ sector 3
  ok_unit!(mem.write_u32!(hdr_gpa + 0_u64, VIRTIO_BLK_T_IN))
  ok_unit!(mem.write_u64!(hdr_gpa + 8_u64, 3_u64))
  ok_unit!(mem.write_u8!(st_gpa, 0xFF_u8))
  vq_write_desc!(mut mem, desc_gpa, 1_u16, rbuf_gpa, 512_u32, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE, 2_u16)
  vq_publish_avail!(mut mem, avail_gpa, 1_u16, 0_u16, 2_u16)
  test.eq!(blk.process_queue!(span), 1_u32)
  test.eq!(test.ok!(mem.read_u8(st_gpa)), VIRTIO_BLK_S_OK)
  read_arr = test.ok!(mem.read_bytes(rbuf_gpa, pb.size))
  test.eq!(array_to_string(read_arr), payload)
  blk.close!
  _ = fs.remove_file(tmp_path)

  # (b) VirtioChannel (generic guest-agent TX & RX DMA)
  ch_ports = Array[String].new
  ch_ports.push!("org.hyperion.agent".to_string)
  ch_ports.push!("org.hyperion.telemetry".to_string)
  ch = virtio.VirtioChannel.create(ch_ports, 4_u32)
  agent_pid = test.some!(ch.find_port_by_name("org.hyperion.agent"))
  test.eq!(agent_pid, 0_u32)
  ch_rx_desc = 0x20000_u64; ch_rx_avail = 0x21000_u64; ch_rx_used = 0x22000_u64
  ch_tx_desc = 0x23000_u64; ch_tx_avail = 0x24000_u64; ch_tx_used = 0x25000_u64
  ch_rx_buf = 0x26000_u64; ch_tx_buf = 0x27000_u64
  ch.transport.configure_queue!(0_u64, 16_u16, ch_rx_desc, ch_rx_avail, ch_rx_used)
  ch.transport.configure_queue!(1_u64, 16_u16, ch_tx_desc, ch_tx_avail, ch_tx_used)
  test.true!(ch.host_send_str!(0_u32, "PING-AGENT"), "host_send_str queued")
  vq_write_desc!(mut mem, ch_rx_desc, 0_u16, ch_rx_buf, 64_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, ch_rx_avail, 0_u16, 0_u16, 1_u16)
  test.eq!(ch.flush_port_rx!(span, 0_u32), 1_u32)
  rx_got = test.ok!(mem.read_bytes(ch_rx_buf, 10_u64))
  test.eq!(array_to_string(rx_got), "PING-AGENT")

  pong = "PONG-GUEST".as_bytes
  gi = 0_u64
  while gi < pong.size
    ok_unit!(mem.write_u8!(ch_tx_buf + gi, pong[gi]))
    gi += 1_u64
  end
  vq_write_desc!(mut mem, ch_tx_desc, 0_u16, ch_tx_buf, pong.size.to_u32, 0_u16, 0_u16)
  vq_publish_avail!(mut mem, ch_tx_avail, 0_u16, 0_u16, 1_u16)
  test.eq!(ch.process_port_tx!(span, 0_u32), 1_u32)
  test.eq!(ch.host_recv_str!(0_u32), "PONG-GUEST")

  # (c) VirtioRng (/dev/urandom DMA fill)
  rng = test.ok!(virtio.VirtioRng.open)
  rng_desc = 0x30000_u64; rng_avail = 0x31000_u64; rng_used = 0x32000_u64; rng_buf = 0x33000_u64
  rng.transport.configure_queue!(0_u64, 16_u16, rng_desc, rng_avail, rng_used)
  vq_write_desc!(mut mem, rng_desc, 0_u16, rng_buf, 32_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, rng_avail, 0_u16, 0_u16, 1_u16)
  test.eq!(rng.process_queue!(span), 1_u32)
  entropy = test.ok!(mem.read_bytes(rng_buf, 32_u64))
  nonzero = 0_u64
  ei = 0_u64
  while ei < entropy.size
    if entropy[ei] != 0_u8
      nonzero += 1_u64
    end
    ei += 1_u64
  end
  test.true!(nonzero > 0_u64, "VirtioRng produced non-zero entropy")
  rng.close!

  # (d) VirtioInput (tablet abs pointer + DMA event flush)
  inp = virtio.VirtioInput.combo
  inp_desc = 0x40000_u64; inp_avail = 0x41000_u64; inp_used = 0x42000_u64; inp_buf = 0x43000_u64
  inp.transport.configure_queue!(0_u64, 16_u16, inp_desc, inp_avail, inp_used)
  inp.inject_abs_pointer!(12345_u32, 23456_u32) # emits ABS_X, ABS_Y, SYN_REPORT (3 events)
  test.eq!(inp.pending_count, 3_u64)
  ev_i = 0_u16
  while ev_i < 3_u16
    vq_write_desc!(mut mem, inp_desc, ev_i, inp_buf + ev_i.to_u64 * 8_u64, 8_u32, VIRTQ_DESC_F_WRITE, 0_u16)
    vq_publish_avail!(mut mem, inp_avail, ev_i, ev_i, ev_i + 1_u16)
    ev_i += 1_u16
  end
  test.eq!(inp.flush_events!(span), 3_u32)
  test.eq!(inp.pending_count, 0_u64)
  test.eq!(test.ok!(mem.read_u16(inp_buf + 0_u64)).to_u64, EV_ABS.to_u64)
  test.eq!(test.ok!(mem.read_u16(inp_buf + 2_u64)).to_u64, ABS_X.to_u64)
  test.eq!(test.ok!(mem.read_u32(inp_buf + 4_u64)), 12345_u32)

  # (e) VirtioGpu2d (GET_DISPLAY_INFO + RESOURCE_CREATE_2D via controlq DMA)
  gpu = virtio.VirtioGpu2d.create(1280_u32, 720_u32)
  gpu_desc = 0x50000_u64; gpu_avail = 0x51000_u64; gpu_used = 0x52000_u64
  gpu_req = 0x53000_u64; gpu_rsp = 0x54000_u64
  gpu.transport.configure_queue!(0_u64, 16_u16, gpu_desc, gpu_avail, gpu_used)

  # GET_DISPLAY_INFO (24B req -> 408B resp)
  ok_unit!(mem.write_u32!(gpu_req + 0_u64, VIRTIO_GPU_CMD_GET_DISPLAY_INFO))
  vq_write_desc!(mut mem, gpu_desc, 0_u16, gpu_req, 24_u32, VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, gpu_desc, 1_u16, gpu_rsp, 408_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, gpu_avail, 0_u16, 0_u16, 1_u16)
  test.eq!(gpu.process_controlq!(span), 1_u32)
  test.eq!(test.ok!(mem.read_u32(gpu_rsp + 0_u64)), VIRTIO_GPU_RESP_OK_DISPLAY_INFO)
  test.eq!(test.ok!(mem.read_u32(gpu_rsp + 32_u64)), 1280_u32)
  test.eq!(test.ok!(mem.read_u32(gpu_rsp + 36_u64)), 720_u32)

  # RESOURCE_CREATE_2D (40B req -> 24B resp)
  ok_unit!(mem.write_u32!(gpu_req + 0_u64, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D))
  ok_unit!(mem.write_u32!(gpu_req + 24_u64, 7_u32))  # resource_id = 7
  ok_unit!(mem.write_u32!(gpu_req + 28_u64, 1_u32))  # format B8G8R8A8_UNORM
  ok_unit!(mem.write_u32!(gpu_req + 32_u64, 64_u32)) # width
  ok_unit!(mem.write_u32!(gpu_req + 36_u64, 32_u32)) # height
  vq_write_desc!(mut mem, gpu_desc, 0_u16, gpu_req, 40_u32, VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, gpu_desc, 1_u16, gpu_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, gpu_avail, 1_u16, 0_u16, 2_u16)
  test.eq!(gpu.process_controlq!(span), 1_u32)
  test.eq!(test.ok!(mem.read_u32(gpu_rsp + 0_u64)), VIRTIO_GPU_RESP_OK_NODATA)
  test.eq!(gpu.resource_count, 1_u64)
  puts("  [ok] virtio (Split VQ, VirtioBlk, VirtioChannel, VirtioRng, VirtioInput, VirtioGpu2d)")
end

# ============================================================================
# 8. control Unit Tests (HyperionCtl & Generic VmSpec Schema v1)
# ============================================================================

def test_control
  # Verified sizing & clamping kernels
  test.eq!(control.clamp_shm_mib(0_u64), 1_u64)
  test.eq!(control.clamp_shm_mib(1024_u64), 1024_u64)
  test.eq!(control.clamp_shm_mib(99999_u64), 16384_u64)
  test.eq!(control.clamp_net_queues(1_u64), 1_u64)
  test.eq!(control.clamp_net_queues(3_u64), 3_u64)
  test.eq!(control.clamp_net_queues(8_u64), 4_u64)

  # HyperionCtl native request parser
  req_ok = test.ok!(control.parse_hyperionctl_request("{\"id\":\"req-1\",\"op\":\"vm.balloon\",\"target_mib\":2048}"))
  test.eq!(req_ok.id, "req-1")
  req_bad = control.parse_hyperionctl_request("{\"id\":\"bad\",\"op\":\"qmp_capabilities\"}")
  test.true!(req_bad.err?, "unknown commands are rejected by native HyperionCtl")
  rsp = control.HyperionCtlResponse.success("req-1", "{\"ok\":1}")
  test.true!("hyperionctl/1.0" in rsp.to_json, "HyperionCtl response carries native protocol tag")

  # Generic VmSpec -> JSON roundtrip -> VmConfig
  base_spec = control.VmSpec.new_default("generic-vm", 4_u32, 4096_u64)
  base_json = base_spec.to_json
  base_parsed = test.ok!(control.VmSpec.from_json(base_json))
  test.eq!(base_parsed.name, "generic-vm")
  test.eq!(base_parsed.ram_mb, 4096_u64)
  base_cfg = base_parsed.to_vm_config
  test.true!(base_cfg.use_q35, "VmSpec defaults to Q35 chipset")
  test.eq!(base_cfg.vcpus, 4_u32)

  # Schema v1 full nested JSON spec parsing with generic shmDevices[] + vsock{}
  schema_v1 = "{\"schemaVersion\":1,\"vmId\":\"vm-s1\",\"name\":\"Schema V1 VM\",\"internalName\":\"vm-s1\",\"uuid\":\"48595052-1100-4000-8000-000000000999\",\"os\":\"windows11\",\"cpuCores\":4,\"ramMB\":6144,\"hugepages\":false,\"memoryBalloon\":true,\"cpuPinning\":[0,1,2,3],\"hyperv\":true,\"uefiFirmware\":\"/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd\",\"uefiVarsPath\":\"/tmp/s1-vars.fd\",\"secureBoot\":true,\"bootOrder\":[\"disk\"],\"bootOnce\":\"cdrom\",\"disks\":[{\"id\":\"disk0\",\"path\":\"/tmp/s1.raw\",\"format\":\"raw\",\"cache\":\"none\",\"discard\":true,\"readonly\":false}],\"cdroms\":[{\"id\":\"cdrom0\",\"path\":\"/tmp/install.iso\",\"readonly\":true},{\"id\":\"cdrom1\",\"path\":\"/tmp/drivers.iso\",\"readonly\":true}],\"network\":{\"tapDevice\":\"tap-s1\",\"macAddress\":\"52:54:00:48:59:99\",\"queues\":2,\"vhost\":true},\"tpm\":{\"enabled\":true,\"socketPath\":\"/tmp/s1-tpm.sock\"},\"serialChannels\":[{\"name\":\"org.qemu.guest_agent.0\",\"socketPath\":\"/tmp/s1-ga.sock\"},{\"name\":\"org.hyperion.agent\",\"socketPath\":\"/tmp/s1.socket\"}],\"enableTablet\":true,\"enableAudio\":true,\"display\":{\"width\":1600,\"height\":900,\"fbShmPath\":\"/dev/shm/hyperion/vm-s1.fb\"},\"shmDevices\":[{\"id\":\"shm0\",\"path\":\"/dev/shm/hyperion/vm-s1.shm\",\"sizeMB\":1024}],\"vsock\":{\"enabled\":true,\"cid\":420},\"ctlSocketPath\":\"/run/hyperion/s1.ctl\",\"pidfilePath\":\"/run/hyperion/s1.pid\"}"
  s1 = test.ok!(control.VmSpec.from_json(schema_v1))
  test.eq!(s1.ram_mb, 6144_u64)
  test.eq!(s1.cpu_pinning.size, 4_u64)
  test.eq!(s1.disks.size, 1_u64)
  test.eq!(s1.cdroms.size, 2_u64)
  test.eq!(s1.serial_channels.size, 2_u64)
  test.eq!(s1.fb_width, 1600_u32)
  test.eq!(s1.fb_height, 900_u32)
  test.eq!(s1.fb_shm_path, "/dev/shm/hyperion/vm-s1.fb")
  test.eq!(s1.shm_devices.size, 1_u64)
  test.eq!(s1.shm_devices[0].size_mib, 1024_u64)
  test.eq!(s1.vsock_cid, 420_u32)
  test.eq!(s1.boot_once, "cdrom")
  s1_cfg = s1.to_vm_config
  test.eq!(s1_cfg.ram_mib, 6144_u64)
  test.eq!(s1_cfg.disks.size, 3_u64)
  test.eq!(s1_cfg.shm_devices.size, 1_u64)
  test.eq!(s1_cfg.vsock_cid, 420_u32)
  test.eq!(s1_cfg.agent_channels.size, 2_u64)
  test.eq!(s1_cfg.agent_channel_sockets.size, 2_u64)
  test.eq!(s1_cfg.ctl_socket_path, "/run/hyperion/s1.ctl")
  test.true!(s1_cfg.secure_boot && s1_cfg.enable_tpm && s1_cfg.hyperv.enabled, "UEFI Secure Boot + TPM + Hyper-V mapped")

  # Extended HyperionCtl request parsing (pause, resume, balloon, media, display, shm_info, input)
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p1\",\"op\":\"vm.pause\"}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p2\",\"op\":\"vm.resume\"}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p3\",\"op\":\"vm.balloon\",\"target_bytes\":1073741824}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p4\",\"op\":\"vm.balloon_info\"}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p5\",\"op\":\"vm.block_list\"}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p6\",\"op\":\"vm.media_eject\",\"device\":\"cdrom0\",\"force\":true}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p7\",\"op\":\"vm.media_insert\",\"device\":\"cdrom0\",\"path\":\"/tmp/test.iso\"}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p8\",\"op\":\"vm.set_display_size\",\"width\":1280,\"height\":720}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p8a\",\"op\":\"vm.audio_info\"}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p8b\",\"op\":\"vm.shm_info\"}"))
  # Audio spec parsing + fbShmPath-derived .audio fallback
  aud_spec_json = "{\"schemaVersion\":1,\"vmId\":\"vm-aud\",\"name\":\"Audio VM\",\"cpuCores\":2,\"ramMB\":1024,\"enableAudio\":true,\"display\":{\"width\":1280,\"height\":720,\"fbShmPath\":\"/dev/shm/hyperion/vm-aud.fb\"},\"audio\":{\"enabled\":true,\"shmPath\":\"/dev/shm/hyperion/vm-aud.audio\"}}"
  aud_s = test.ok!(control.VmSpec.from_json(aud_spec_json))
  aud_cfg = aud_s.to_vm_config
  test.true!(aud_cfg.enable_audio, "audio enabled mapped")
  test.eq!(aud_cfg.audio_shm_path, "/dev/shm/hyperion/vm-aud.audio")
  # Verify derived fallback when audio.shmPath is omitted
  aud_fb_json = "{\"schemaVersion\":1,\"vmId\":\"vm-aud2\",\"name\":\"Audio VM 2\",\"cpuCores\":2,\"ramMB\":1024,\"enableAudio\":true,\"display\":{\"width\":1280,\"height\":720,\"fbShmPath\":\"/dev/shm/hyperion/vm-aud2.fb\"}}"
  aud_s2 = test.ok!(control.VmSpec.from_json(aud_fb_json))
  aud_cfg2 = aud_s2.to_vm_config
  test.eq!(aud_cfg2.audio_shm_path, "/dev/shm/hyperion/vm-aud2.audio")
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p9\",\"op\":\"vm.inject_input\",\"kind\":\"key\",\"scancode\":30,\"pressed\":true}"))
  req_rel = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p9r\",\"op\":\"vm.inject_input\",\"kind\":\"key\",\"scancode\":30,\"pressed\":false}"))
  match req_rel.cmd
    when HyperionCtlCommand::VmInjectInput(ip)
      test.eq!(ip.code, 30_u32)
      test.eq!(ip.pressed, false)
    when _
      test.true!(false, "expected VmInjectInput for key release")
  end
  req_px = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p10px\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_move\",\"x\":960,\"y\":540,\"absolute\":true}"))
  match req_px.cmd
    when HyperionCtlCommand::VmInjectInput(ip)
      test.eq!(ip.has_abs, false)
      test.eq!(ip.x, 960_i32)
      test.eq!(ip.y, 540_i32)
    when _
      test.true!(false, "expected VmInjectInput for pixel mouse_move")
  end
  req_abs0 = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p10a0\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_move\",\"x\":0,\"y\":0,\"absolute\":true,\"abs_x\":0,\"abs_y\":0}"))
  match req_abs0.cmd
    when HyperionCtlCommand::VmInjectInput(ip)
      test.eq!(ip.has_abs, true)
      test.eq!(ip.abs_x, 0_u32)
      test.eq!(ip.abs_y, 0_u32)
    when _
      test.true!(false, "expected VmInjectInput for abs(0,0) mouse_move")
  end
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p10\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_move\",\"x\":640,\"y\":360,\"absolute\":true,\"abs_x\":16384,\"abs_y\":16384}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p11\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_button\",\"button\":1,\"pressed\":true}"))
  _ = test.ok!(control.parse_hyperionctl_request("{\"id\":\"p12\",\"op\":\"vm.inject_input\",\"kind\":\"mouse_wheel\",\"dx\":0,\"dy\":120}"))
  hello_ev = control.format_hello_event("vm-s1")
  test.true!("\"event\":\"HELLO\"" in hello_ev && "\"vm_id\":\"vm-s1\"" in hello_ev, "HELLO greeting formatted")

  # Backpressure test: slow synchronous client must survive droppable frame_ready flood,
  # while a closed client must be cleanly reaped via POLLHUP/POLLERR.
  bp_sock = "/tmp/hyperion_unit_ctl_bp.sock"
  srv = test.ok!(control.HyperionCtlServer.bind(bp_sock, 4_i32, "vm-bp"))
  cfd = kvm_abi.unix_connect(bp_sock)
  test.true!(cfd >= 0_i32, "unit backpressure client connected")
  srv.accept_pending!("vm-bp")
  test.eq!(srv.active_client_count, 1_u64)
  fi = 1_u64
  while fi <= 8000_u64
    srv.broadcast_frame_ready!(fi)
    fi += 1_u64
  end
  test.eq!(srv.active_client_count, 1_u64)
  _ = kvm_abi.close_fd(cfd)
  srv.broadcast_frame_ready!(8001_u64)
  test.eq!(srv.active_client_count, 0_u64)
  srv.close!

  puts("  [ok] control (HyperionCtl 1.0 full command set, generic VmSpec Schema v1, frame_ready backpressure)")
end

# ============================================================================
# 9. Phase 2: Modular HyperionDeviceBus, PCIe BAR Size Probing, PciAccel & ISO9660
# ============================================================================

def test_phase2_modular_bus_bar_probe_and_iso9660
  # Verify module-qualified pub consts emit exact values
  test.eq!(pci.PCI_ACCEL_MAGIC, 0x48594143_u32)
  test.eq!(devices.HYPERION_BOOT_INFO_MAGIC, 0x48595052_u32)
  test.eq!(devices.DEV_KIND_CUSTOM_GPU, 0x1000_u32)

  # Register a pluggable PCI accelerator device via PciAccelDevice on PciBus
  bus = pci.PciBus.new_standard
  prof = pci.PciAccelDevice.accel_device("unit-accel", 256_u64, "/dev/shm/hyperion/unit-accel.shm", 99_u32, 8_u16, 11_u8)
  reg = bus.register_accel_device!(prof)
  test.true!(reg.bar0_gpa >= 0xC000_0000_u64, "PciAccel BAR0 allocated in MMIO32 >= 3 GiB")
  test.eq!(reg.bar0_size, 0x4000_u64)
  test.true!(reg.bar2_gpa >= 0x2_0000_0000_u64, "PciAccel BAR2 allocated in 64-bit MMIO")
  test.eq!(reg.bar2_size, 256_u64 * 1048576_u64)

  # Verify ECAM Vendor/Device ID for PciAccelDevice
  accel_ecam = 0xE000_0000_u64 + pci.ecam_offset(reg.bus.to_u64, reg.dev_slot.to_u64, reg.fn_num.to_u64, 0_u64)
  vid_did = bus.ecam_read(accel_ecam, 4_u32)
  test.eq!(vid_did, (pci.HYPERION_DEV_ACCEL.to_u64 << 16_u64) | pci.HYPERION_VENDOR_ID.to_u64)

  # Real PCIe 32-bit BAR0 sizing probe via ECAM: write 0xFFFF_FFFF -> read ~(size-1) | flags -> restore
  bar0_cfg = accel_ecam + 0x10_u64
  orig_bar0 = bus.ecam_read(bar0_cfg, 4_u32)
  bus.ecam_write!(bar0_cfg, 4_u32, 0xFFFF_FFFF_u64)
  probe_bar0 = bus.ecam_read(bar0_cfg, 4_u32)
  test.eq!(probe_bar0, pci.bar_probe_value32(reg.bar0_size, 0_u64))
  bus.ecam_write!(bar0_cfg, 4_u32, orig_bar0)
  test.eq!(bus.ecam_read(bar0_cfg, 4_u32), orig_bar0)

  # Real PCIe 64-bit BAR2 sizing probe (lo32 + hi32) via ECAM
  bar2_lo_cfg = accel_ecam + 0x18_u64
  bar2_hi_cfg = accel_ecam + 0x1C_u64
  orig_lo = bus.ecam_read(bar2_lo_cfg, 4_u32)
  orig_hi = bus.ecam_read(bar2_hi_cfg, 4_u32)
  bus.ecam_write!(bar2_lo_cfg, 4_u32, 0xFFFF_FFFF_u64)
  bus.ecam_write!(bar2_hi_cfg, 4_u32, 0xFFFF_FFFF_u64)
  probe_lo = bus.ecam_read(bar2_lo_cfg, 4_u32)
  probe_hi = bus.ecam_read(bar2_hi_cfg, 4_u32)
  test.eq!(probe_lo, pci.bar_probe_value32(reg.bar2_size, 0x0C_u64))
  test.eq!(probe_hi, pci.bar_probe_hi32(reg.bar2_size))
  bus.ecam_write!(bar2_lo_cfg, 4_u32, orig_lo)
  bus.ecam_write!(bar2_hi_cfg, 4_u32, orig_hi)
  test.eq!(bus.ecam_read(bar2_lo_cfg, 4_u32), orig_lo)
  test.eq!(bus.ecam_read(bar2_hi_cfg, 4_u32), orig_hi)

  # Modular HyperionDeviceBus PIO/MMIO routing, overlap rejection, and custom MMIO device
  dbus = devices.HyperionDeviceBus.standard_x86
  test.true!(dbus.lookup_pio(0x3F8_u16).some?, "COM1 registered on HyperionDeviceBus")
  test.true!(dbus.lookup_pio(0xCF8_u16).some?, "PCI CF8 registered on HyperionDeviceBus")
  test.true!(dbus.lookup_pio(0xCF9_u16).some?, "Reset CF9 registered on HyperionDeviceBus")
  test.true!(dbus.lookup_mmio(0xE000_0000_u64).some?, "ECAM registered on HyperionDeviceBus")
  test.true!(dbus.lookup_mmio(0xFED4_0030_u64).some?, "TPM CRB registered on HyperionDeviceBus")

  cid = test.ok!(dbus.register_custom_mmio_device!(
    "unit-accel",
    reg.bar0_gpa,
    reg.bar0_size,
    pci.PCI_ACCEL_MAGIC,
    pci.PCI_ACCEL_VERSION,
    devices.DEV_KIND_CUSTOM_GPU,
    11_u32,
    8_u16,
    reg.bdf
  ))
  # Overlapping MMIO registration must be rejected cleanly
  dup = dbus.register_custom_mmio_device!(
    "overlap-accel",
    reg.bar0_gpa,
    0x1000_u64,
    0x1234_u32,
    1_u32
  )
  test.true!(dup.err?, "HyperionDeviceBus rejects overlapping MMIO region")

  # Custom MMIO control registers (magic, version, doorbell)
  test.eq!(dbus.custom_mmio_read(cid, 0_u64, 4_u32), pci.PCI_ACCEL_MAGIC.to_u64)
  test.eq!(dbus.custom_mmio_read(cid, 4_u64, 4_u32), pci.PCI_ACCEL_VERSION.to_u64)
  db_rang = dbus.custom_mmio_write!(cid, 0x18_u64, 4_u32, 1_u64)
  test.true!(db_rang, "custom PCI accel doorbell write signaled")
  test.eq!(dbus.custom_doorbell_count(cid), 1_u64)

  # Verify MSI-X table & ACPI _PRT GSI routing
  msix = pci.MsixTable.create(4_u16)
  msix.mmio_write!(0_u64, 4_u32, 0xFEE0_0000_u64)
  msix.mmio_write!(8_u64, 4_u32, 0x0000_4021_u64)
  msix.mmio_write!(12_u64, 4_u32, 0_u64)
  test.false!(msix.vector_masked?(0_u16), "MSI-X vector 0 unmasked")
  test.eq!(acpi.pci_prt_gsi(1_u64, 0_u64), 16_u64)
  test.eq!(acpi.pci_prt_gsi(2_u64, 0_u64), 17_u64)

  # ISO-9660 verified helpers
  test.true!(iso9660.iso_sector_size_valid?(2048_u64), "2048B ISO sector valid")
  test.eq!(iso9660.iso_lba_to_offset(16_u64, 2048_u64), 32768_u64)
  test.true!(iso9660.iso_extent_in_image?(16_u64, 2048_u64, 2048_u64, 65536_u64), "PVD in image")
  test.eq!(iso9660.normalize_iso_name("VMLINUZ.;1"), "VMLINUZ")
  puts("  [ok] phase2 (HyperionDeviceBus, PCIe 32/64-bit BAR probe, MSI-X, _PRT, PciAccel, ISO-9660)")
end

# ============================================================================
# 10. Phase 2 Full Subsystem Integration Unit Tests (WS1-WS4)
# ============================================================================

def test_phase2_ws1_to_ws4_subsystems
  # WS1: Q35 PCI bus + FwCfg + PFlash01 + HPET + ACPI table-loader
  q35 = pci.PciBus.new_q35
  q35_rc = q35.ecam_read(0xE000_0000_u64, 4_u32)
  test.eq!(q35_rc, (pci.Q35_MCH_DEVICE_ID.to_u64 << 16_u64) | pci.INTEL_VENDOR_ID.to_u64)

  fw = firmware.FwCfg.create(4_u32, 4_u32, 2048_u64 * 1048576_u64, false)
  _ = fw.set_bootorder!("/pci@i0cf8/pci8086,2922@1f,2/drive@0/disk@0\n")
  test.true!(fw.file_selector("bootorder").some?, "fw_cfg bootorder file registered")
  fw.pio_write!(firmware.FW_CFG_PORT_SEL, 2_u8, firmware.FW_CFG_SIGNATURE.to_u32)
  s0 = fw.pio_read!(firmware.FW_CFG_PORT_DATA, 1_u8)
  s1 = fw.pio_read!(firmware.FW_CFG_PORT_DATA, 1_u8)
  s2 = fw.pio_read!(firmware.FW_CFG_PORT_DATA, 1_u8)
  s3 = fw.pio_read!(firmware.FW_CFG_PORT_DATA, 1_u8)
  test.eq!(s0, 0x51_u32) # 'Q'
  test.eq!(s1, 0x45_u32) # 'E'
  test.eq!(s2, 0x4D_u32) # 'M'
  test.eq!(s3, 0x55_u32) # 'U'

  pf_buf = Array[UInt8].new
  pf_buf.resize!(8192_u64)
  pf = pflash.PflashCfi01.from_bytes(0xFFC0_0000_u64, pf_buf, false)
  # Verify EDK2 QemuFlashDetected probe: 0x50 (Clear Status) -> 0x70 (Read Status) == 0x00
  pf.mmio_write!(0xFFC0_0000_u64, 1_u32, 0x50_u64)
  pf.mmio_write!(0xFFC0_0000_u64, 1_u32, 0x70_u64)
  test.eq!(pf.mmio_read!(0xFFC0_0000_u64, 1_u32), 0x00_u64)
  pf.mmio_write!(0xFFC0_0000_u64, 1_u32, 0x40_u64) # Single-byte program
  pf.mmio_write!(0xFFC0_0010_u64, 1_u32, 0x5A_u64)
  pf.mmio_write!(0xFFC0_0000_u64, 1_u32, 0x70_u64)
  test.eq!(pf.mmio_read!(0xFFC0_0000_u64, 1_u32), 0x80_u64)
  pf.mmio_write!(0xFFC0_0000_u64, 1_u32, 0xFF_u64) # Read Array mode
  test.eq!(pf.mmio_read!(0xFFC0_0010_u64, 1_u32), 0x5A_u64)

  hp = hpet.HpetDevice.create(hpet.HPET_MMIO_BASE)
  test.eq!(hp.mmio_read(hpet.HPET_MMIO_BASE, 8_u32), hpet.HPET_CAP_ID_REG)

  blobs = acpi.AcpiTables.build_fw_cfg_blobs(acpi.AcpiConfig.standard(4_u32, true))
  test.true!(blobs.rsdp.size == 36_u64 && blobs.tables.size > 256_u64 && blobs.table_loader.size > 0_u64, "ACPI fw_cfg blobs built")

  # WS2: AHCI HBA + Native Pure-Demantoid QCOW2 v3 BlockImage & VirtioBlk R/W
  ahci_dev = ahci.AhciController.create(0xB002_0000_u64)
  test.eq!(ahci_dev.mmio_read(0xB002_0000_u64 + ahci.AHCI_REG_VS, 4_u32), ahci.AHCI_VS_1_3_1.to_u64)
  qcow_hdr = Array[UInt8].new
  qcow_hdr.push!(0x51_u8); qcow_hdr.push!(0x46_u8); qcow_hdr.push!(0x49_u8); qcow_hdr.push!(0xFB_u8)
  test.true!(qcow2.qcow2_magic_bytes?(qcow_hdr), "qcow2 magic detected")
  test.eq!(qcow2.qcow2_l1_index(0_u64, 65536_u64, 8192_u64), 0_u64)
  test.eq!(qcow2.qcow2_l2_index(65536_u64, 65536_u64, 8192_u64), 1_u64)
  test.eq!(qcow2.qcow2_cluster_offset(65540_u64, 65536_u64), 4_u64)
  test.eq!(qcow2.qcow2_chunk_in_cluster(65500_u64, 100_u64, 65536_u64), 36_u64)
  test.eq!(qcow2.qcow2_align_up_cluster(65537_u64, 65536_u64), 131072_u64)

  # Build minimal valid QCOW2 v3 image (cluster_bits=16 -> 64KiB clusters, 1MiB virtual size):
  # Cluster 0 (0x00000): header, Cluster 1 (0x10000): refcount table, Cluster 2 (0x20000): refcount block, Cluster 3 (0x30000): L1 table
  qpath = "/tmp/hyperion_unit_qcow2.qcow2"
  qimg = Array[UInt8].new
  qimg.resize!(262144_u64)
  # Magic "QFI\xfb" + version 3
  qimg[0] = 0x51_u8; qimg[1] = 0x46_u8; qimg[2] = 0x49_u8; qimg[3] = 0xFB_u8
  qimg[7] = 0x03_u8
  # cluster_bits = 16 (offset 20..23)
  qimg[23] = 16_u8
  # virtual size = 1 MiB = 0x0010_0000 (offset 24..31 BE64)
  qimg[29] = 0x10_u8
  # l1_size = 1 (offset 36..39 BE32), l1_table_offset = 0x30000 (offset 40..47 BE64)
  qimg[39] = 1_u8
  qimg[45] = 0x03_u8
  # refcount_table_offset = 0x10000 (offset 48..55 BE64), refcount_table_clusters = 1 (offset 56..59 BE32)
  qimg[53] = 0x01_u8
  qimg[59] = 1_u8
  # v3 refcount_order = 4 (16-bit, offset 96..99 BE32), header_length = 104 (offset 100..103 BE32)
  qimg[99] = 4_u8
  qimg[103] = 104_u8
  # Refcount table[0] @ 0x10000 = 0x20000 (BE64)
  qimg[0x10005] = 0x02_u8
  # Refcount block @ 0x20000: clusters 0..3 have refcount 1 (BE16)
  qimg[0x20001] = 1_u8; qimg[0x20003] = 1_u8; qimg[0x20005] = 1_u8; qimg[0x20007] = 1_u8
  qfd = kvm_abi.open_create_rw(qpath, 0x1A4_i32)
  test.true!(qfd >= 0_i32, "created unit qcow2 file")
  test.eq!(kvm_abi.fd_write_bytes(qfd, qimg), 0_i32)
  _ = kvm_abi.close_fd(qfd)

  bimg = test.ok!(qcow2.BlockImage.open(qpath, false))
  test.eq!(bimg.format_name, "qcow2")
  test.eq!(bimg.size_bytes, 1048576_u64)
  # Cross-cluster write across boundary 65536 (offset 65528..65544)
  payload = Array[UInt8].new
  pi = 0_u64
  while pi < 16_u64
    payload.push!((0xA0_u64 + pi).to_u8)
    pi += 1_u64
  end
  test.true!(bimg.pwrite_at!(65528_u64, payload).ok?, "QCOW2 cross-cluster write succeeded")
  test.true!(bimg.flush!, "QCOW2 flush succeeded")
  rb_back = test.ok!(bimg.pread_at!(65528_u64, 16_u64))
  test.eq!(rb_back.size, 16_u64)
  test.eq!(rb_back[0], 0xA0_u8)
  test.eq!(rb_back[8], 0xA8_u8)
  test.eq!(rb_back[15], 0xAF_u8)
  bimg.close!

  # Verify VirtioBlk opens QCOW2 image natively and reports format_name == "qcow2"
  vblk_q = test.ok!(virtio.VirtioBlk.open(qpath, false, "unit-qcow2", false))
  test.eq!(vblk_q.format_name, "qcow2")
  test.eq!(vblk_q.capacity_sectors, 2048_u64)
  vblk_q.close!
  _ = fs.remove_file(qpath)

  # WS3: Dynamic PCIe BAR relocation tracking + VirtioVsockPci offline
  ahci_slot_bar = q35.alloc_mmio32!(4096_u64)
  q35.add_device!(pci.PciDeviceConfig.ahci_hba(0x1F_u8, ahci_slot_bar, 23_u8, 0_u8, 2_u8))
  bar5_ecam = 0xE000_0000_u64 + pci.ecam_offset(0_u64, 0x1F_u64, 2_u64, 0x24_u64)
  q35.ecam_write!(bar5_ecam, 4_u32, 0xC001_0000_u64)
  test.true!(q35.has_bar_changes?, "PCIe BAR relocation tracked")
  changes = q35.take_bar_changes!
  test.eq!(changes.size, 1_u64)
  test.eq!(changes[0].new_base, 0xC001_0000_u64)

  vs = vhost.VirtioVsockPci.create_offline(42_u32)
  test.eq!(vs.mmio_read(0x3000_u64, 4_u32), 42_u64)

  # WS4: Hfb0Shm + BochsVbeDisplay + split VirtioInput + Ps2 XT scancode + DeviceBus relocation
  fb_path = "/tmp/hyperion_unit_hfb0.fb"
  hfb = test.ok!(fb_shm.Hfb0Shm.create(fb_path, 320_u32, 200_u32))
  pix = Array[UInt8].new
  pix.resize!(64_u64 * 32_u64 * 4_u64)
  pix[0] = 0x11_u8; pix[1] = 0x22_u8; pix[2] = 0x33_u8; pix[3] = 0xFF_u8
  seq = hfb.publish_frame_bytes!(pix, 64_u32, 32_u32, 256_u32, fb_shm.HFB0_FMT_BGRA)
  test.eq!(seq, 1_u64)
  test.eq!(hfb.current_width, 64_u32)
  hfb.set_shutdown!
  hfb.unlink!

  kbd = virtio.VirtioInput.keyboard("Unit Kbd", "unit-kbd0")
  kbd.inject_xt_scancode!(0x1C_u32, true) # Enter
  test.true!(kbd.pending_count >= 2_u64, "VirtioInput keyboard queued EV_KEY + EV_SYN")

  ps2 = devices.Ps2Controller.create
  ps2.push_xt_scancode!(0x1C_u32, true)
  test.true!(ps2.take_irq1_pending!, "PS/2 XT scancode raised IRQ 1")
  test.eq!(ps2.io_read!(0x60_u16), 0x1C_u8)

  # WS2/HDA: Intel ICH9 HD Audio controller + HAU0 SHM smoke check
  hda_shm_path = "/tmp/hyperion_unit_hau0.audio"
  hda_dev = hda.HdaController.create(0xC003_0000_u64, hda_shm_path)
  test.true!(hda_dev.shm_open?, "Hau0Shm created and mapped")
  test.eq!(hda_dev.mmio_read(0xC003_0000_u64, 2_u32), 0x1101_u64) # GCAP = 1 ISS + 1 OSS + 64OK
  test.eq!(hda_dev.playback_sample_rate, 48000_u32)
  test.eq!(hda_dev.playback_channels, 2_u32)
  hda_dev.unlink_shm!

  # WS5: Reboot VmConfig snapshot clears boot_once, drops ejected empty disks, preserves live HFB0 path control
  rb_cfg = vmm.VmConfig.new_default("rb-unit", 4_u32, 2048_u64)
  rb_cfg.with_q35!(true)
  rb_cfg.with_uefi!("/usr/share/edk2/x64/OVMF_CODE.4m.fd", "/tmp/rb-vars.fd", false)
  rb_cfg.boot_once = "cdrom".to_string
  rb_cfg.add_disk!("/tmp/rb-disk.raw", "disk0")
  rb_cfg.add_cdrom!("", "cdrom0") # Simulates ejected CD-ROM
  rb_cfg.with_display!(1280_u32, 720_u32, "/tmp/rb-disp.fb")
  rb_next = vmm.clone_vm_config(rb_cfg, true, true)
  test.eq!(rb_next.boot_once, "")
  test.eq!(rb_next.disks.size, 1_u64)
  test.eq!(rb_next.disks[0].path, "/tmp/rb-disk.raw")
  test.eq!(rb_next.fb_shm_path, "")

  puts("  [ok] phase2-ws1-ws4 (Q35, FwCfg, PFlash01, HPET, AHCI, BAR reloc, Vsock, HFB0, Kbd+PS/2)")
end

def test_gpu2d_1080p_and_audio_pacing
  # Regression benchmark: 60x 1920x1080 VirtioGpu2d TRANSFER_TO_HOST_2D + flush_to_hfb0!
  # across 2,025 reverse-mapped 4 KiB scatter-gather pages (worst-case fragmentation).
  mem = test.ok!(memory.GuestMemory.allocate_ram(16_u64 * 1048576_u64, false)) # 16 MiB
  span = match mem.slot_at(0_u64)
    when Some(s0) then virtio.VirtioMemSpan.from_raw(s0.host_ptr, s0.gpa, s0.size)
    when None then virtio.VirtioMemSpan.empty
  end
  test.true!(span.valid?, "16 MiB VirtioMemSpan valid")
  gpu = virtio.VirtioGpu2d.create(1920_u32, 1080_u32)
  fb_path = "/tmp/hyperion_unit_1080p.fb"
  hfb = test.ok!(fb_shm.Hfb0Shm.create(fb_path, 1920_u32, 1080_u32))

  g_desc = 0x10000_u64; g_avail = 0x11000_u64; g_used = 0x12000_u64
  g_req = 0x14000_u64; g_rsp = 0x20000_u64
  gpu.transport.configure_queue!(0_u64, 16_u16, g_desc, g_avail, g_used)

  # 1. RESOURCE_CREATE_2D (1920x1080 BGRA, rid=1)
  ok_unit!(mem.write_u32!(g_req + 0_u64, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D))
  ok_unit!(mem.write_u32!(g_req + 24_u64, 1_u32))
  ok_unit!(mem.write_u32!(g_req + 28_u64, 1_u32))
  ok_unit!(mem.write_u32!(g_req + 32_u64, 1920_u32))
  ok_unit!(mem.write_u32!(g_req + 36_u64, 1080_u32))
  vq_write_desc!(mut mem, g_desc, 0_u16, g_req, 40_u32, VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, g_desc, 1_u16, g_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, g_avail, 0_u16, 0_u16, 1_u16)
  test.eq!(gpu.process_controlq!(span), 1_u32)
  test.eq!(test.ok!(mem.read_u32(g_rsp)), VIRTIO_GPU_RESP_OK_NODATA)

  # 2. RESOURCE_ATTACH_BACKING with 2,025 reverse-mapped 4 KiB pages starting at 0x200000
  fb_bytes = 1920_u64 * 1080_u64 * 4_u64 # 8,294,400 = 2025 * 4096
  nr_pages = fb_bytes / 4096_u64
  fb_base = 0x200000_u64
  # Stamp distinct pixel patterns on first page (mapped to last physical page) and a sub-rect page
  ok_unit!(mem.write_u32!(fb_base + (nr_pages - 1_u64) * 4096_u64, 0xFF112233_u32))
  ok_unit!(mem.write_u32!(g_req + 0_u64, VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING))
  ok_unit!(mem.write_u32!(g_req + 24_u64, 1_u32))
  ok_unit!(mem.write_u32!(g_req + 28_u64, nr_pages.to_u32))
  pi = 0_u64
  while pi < nr_pages
    ent_off = g_req + 32_u64 + pi * 16_u64
    pg_gpa = fb_base + (nr_pages - 1_u64 - pi) * 4096_u64
    ok_unit!(mem.write_u64!(ent_off + 0_u64, pg_gpa))
    ok_unit!(mem.write_u32!(ent_off + 8_u64, 4096_u32))
    ok_unit!(mem.write_u32!(ent_off + 12_u64, 0_u32))
    pi += 1_u64
  end
  attach_len = (32_u64 + nr_pages * 16_u64).to_u32
  vq_write_desc!(mut mem, g_desc, 0_u16, g_req, attach_len, VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, g_desc, 1_u16, g_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, g_avail, 1_u16, 0_u16, 2_u16)
  test.eq!(gpu.process_controlq!(span), 1_u32)
  test.eq!(test.ok!(mem.read_u32(g_rsp)), VIRTIO_GPU_RESP_OK_NODATA)

  # 3. SET_SCANOUT (scanout 0 -> rid 1, 1920x1080)
  ok_unit!(mem.write_u32!(g_req + 0_u64, VIRTIO_GPU_CMD_SET_SCANOUT))
  ok_unit!(mem.write_u32!(g_req + 24_u64, 0_u32))
  ok_unit!(mem.write_u32!(g_req + 28_u64, 0_u32))
  ok_unit!(mem.write_u32!(g_req + 32_u64, 1920_u32))
  ok_unit!(mem.write_u32!(g_req + 36_u64, 1080_u32))
  ok_unit!(mem.write_u32!(g_req + 40_u64, 0_u32))
  ok_unit!(mem.write_u32!(g_req + 44_u64, 1_u32))
  vq_write_desc!(mut mem, g_desc, 0_u16, g_req, 48_u32, VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, g_desc, 1_u16, g_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, g_avail, 2_u16, 0_u16, 3_u16)
  test.eq!(gpu.process_controlq!(span), 1_u32)
  test.eq!(test.ok!(mem.read_u32(g_rsp)), VIRTIO_GPU_RESP_OK_NODATA)

  # 4. Run 60x full 1920x1080 TRANSFER_TO_HOST_2D + RESOURCE_FLUSH -> flush_to_hfb0!
  g_req2 = 0x15000_u64
  ok_unit!(mem.write_u32!(g_req + 0_u64, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D))
  ok_unit!(mem.write_u32!(g_req + 24_u64, 0_u32))
  ok_unit!(mem.write_u32!(g_req + 28_u64, 0_u32))
  ok_unit!(mem.write_u32!(g_req + 32_u64, 1920_u32))
  ok_unit!(mem.write_u32!(g_req + 36_u64, 1080_u32))
  ok_unit!(mem.write_u64!(g_req + 40_u64, 0_u64))
  ok_unit!(mem.write_u32!(g_req + 48_u64, 1_u32))

  ok_unit!(mem.write_u32!(g_req2 + 0_u64, VIRTIO_GPU_CMD_RESOURCE_FLUSH))
  ok_unit!(mem.write_u32!(g_req2 + 24_u64, 0_u32))
  ok_unit!(mem.write_u32!(g_req2 + 28_u64, 0_u32))
  ok_unit!(mem.write_u32!(g_req2 + 32_u64, 1920_u32))
  ok_unit!(mem.write_u32!(g_req2 + 36_u64, 1080_u32))
  ok_unit!(mem.write_u32!(g_req2 + 40_u64, 1_u32))

  avail_idx = 3_u16
  t0 = Clock.monotonic_ns
  fi = 0_u64
  while fi < 60_u64
    vq_write_desc!(mut mem, g_desc, 0_u16, g_req, 56_u32, VIRTQ_DESC_F_NEXT, 1_u16)
    vq_write_desc!(mut mem, g_desc, 1_u16, g_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
    vq_publish_avail!(mut mem, g_avail, avail_idx % 16_u16, 0_u16, avail_idx + 1_u16)
    avail_idx += 1_u16
    vq_write_desc!(mut mem, g_desc, 2_u16, g_req2, 48_u32, VIRTQ_DESC_F_NEXT, 3_u16)
    vq_write_desc!(mut mem, g_desc, 3_u16, g_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
    vq_publish_avail!(mut mem, g_avail, avail_idx % 16_u16, 2_u16, avail_idx + 1_u16)
    avail_idx += 1_u16
    test.eq!(gpu.process_controlq!(span), 2_u32)
    fseq = gpu.flush_to_hfb0!(mut hfb)
    test.eq!(fseq, fi + 1_u64)
    fi += 1_u64
  end
  t1 = Clock.monotonic_ns
  elapsed_us = (t1 - t0) / 1000
  avg_us = elapsed_us / 60
  # Verify pixel 0 landed intact in active HFB0 buffer
  px0 = kvm_abi.mem_read_u32(hfb.active_buf_ptr, 0_u64)
  test.eq!(px0, 0xFF112233_u32)
  test.true!(avg_us < 10000, "1080p TRANSFER_TO_HOST_2D + HFB0 flush must average < 10ms/frame (got #{avg_us}us)")

  # 5. Partial sub-rect TRANSFER_TO_HOST_2D fidelity check (rx=120, ry=80, rw=320, rh=240)
  sub_off = (80_u64 * 1920_u64 + 120_u64) * 4_u64
  sub_pg = sub_off / 4096_u64
  sub_in_pg = sub_off % 4096_u64
  ok_unit!(mem.write_u32!(fb_base + (nr_pages - 1_u64 - sub_pg) * 4096_u64 + sub_in_pg, 0xFFAABBCC_u32))
  ok_unit!(mem.write_u32!(g_req + 24_u64, 120_u32))
  ok_unit!(mem.write_u32!(g_req + 28_u64, 80_u32))
  ok_unit!(mem.write_u32!(g_req + 32_u64, 320_u32))
  ok_unit!(mem.write_u32!(g_req + 36_u64, 240_u32))
  ok_unit!(mem.write_u64!(g_req + 40_u64, sub_off))
  vq_write_desc!(mut mem, g_desc, 0_u16, g_req, 56_u32, VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, g_desc, 1_u16, g_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, g_avail, avail_idx % 16_u16, 0_u16, avail_idx + 1_u16)
  avail_idx += 1_u16
  test.eq!(gpu.process_controlq!(span), 1_u32)
  test.eq!(test.ok!(mem.read_u32(g_rsp)), VIRTIO_GPU_RESP_OK_NODATA)
  _ = gpu.flush_to_hfb0!(mut hfb)
  px_sub = kvm_abi.mem_read_u32(hfb.active_buf_ptr, sub_off)
  test.eq!(px_sub, 0xFFAABBCC_u32)

  # 6. Regression: cursor-only UPDATE_CURSOR must NOT copy 8.3 MB scanout or bump frame_seq,
  #    non-scanout RESOURCE_FLUSH must NOT dirty scanout, and RESOURCE_UNREF must reuse slots O(1).
  c_desc = 0x4000_u64
  c_avail = 0x5000_u64
  c_used = 0x6000_u64
  ok_cq = gpu.transport.configure_queue!(1_u16, 16_u16, c_desc, c_avail, c_used)
  test.true!(ok_cq, "configure_queue! cursorq")
  # Create 32x32 cursor resource rid=2
  ok_unit!(mem.write_u32!(g_req + 0_u64, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D))
  ok_unit!(mem.write_u32!(g_req + 24_u64, 2_u32))
  ok_unit!(mem.write_u32!(g_req + 28_u64, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM))
  ok_unit!(mem.write_u32!(g_req + 32_u64, 32_u32))
  ok_unit!(mem.write_u32!(g_req + 36_u64, 32_u32))
  vq_write_desc!(mut mem, g_desc, 0_u16, g_req, 40_u32, VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, g_desc, 1_u16, g_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, g_avail, avail_idx % 16_u16, 0_u16, avail_idx + 1_u16)
  avail_idx += 1_u16
  test.eq!(gpu.process_controlq!(span), 1_u32)
  test.eq!(gpu.resource_count, 2_u64)

  # Submit UPDATE_CURSOR on cursorq (q1) via mmio_write_with_hfb0!
  seq_before_cursor = hfb.current_frame_seq
  c_req = 0x16000_u64
  ok_unit!(mem.write_u32!(c_req + 0_u64, VIRTIO_GPU_CMD_UPDATE_CURSOR))
  ok_unit!(mem.write_u32!(c_req + 28_u64, 100_u32))
  ok_unit!(mem.write_u32!(c_req + 32_u64, 200_u32))
  ok_unit!(mem.write_u32!(c_req + 40_u64, 2_u32))
  ok_unit!(mem.write_u32!(c_req + 44_u64, 4_u32))
  ok_unit!(mem.write_u32!(c_req + 48_u64, 4_u32))
  vq_write_desc!(mut mem, c_desc, 0_u16, c_req, 56_u32, 0_u16, 0_u16)
  vq_publish_avail!(mut mem, c_avail, 0_u16, 0_u16, 1_u16)
  irq_c = gpu.mmio_write_with_hfb0!(VIRTIO_MMIO_NOTIFY_OFF + 4_u64, 2_u32, 1_u64, span, mut hfb)
  test.true!(irq_c, "cursorq UPDATE_CURSOR must raise IRQ")
  test.eq!(hfb.current_frame_seq, seq_before_cursor)
  test.true!(hfb.cursor_seq > 0_u32, "UPDATE_CURSOR must advance HFB0 cursor_seq")

  # Non-scanout RESOURCE_FLUSH(rid=2) must NOT bump frame_seq
  ok_unit!(mem.write_u32!(g_req2 + 0_u64, VIRTIO_GPU_CMD_RESOURCE_FLUSH))
  ok_unit!(mem.write_u32!(g_req2 + 40_u64, 2_u32))
  vq_write_desc!(mut mem, g_desc, 2_u16, g_req2, 48_u32, VIRTQ_DESC_F_NEXT, 3_u16)
  vq_write_desc!(mut mem, g_desc, 3_u16, g_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, g_avail, avail_idx % 16_u16, 2_u16, avail_idx + 1_u16)
  avail_idx += 1_u16
  irq_f = gpu.mmio_write_with_hfb0!(VIRTIO_MMIO_NOTIFY_OFF, 2_u32, 0_u64, span, mut hfb)
  test.true!(irq_f, "non-scanout RESOURCE_FLUSH must raise IRQ")
  test.eq!(hfb.current_frame_seq, seq_before_cursor)

  # RESOURCE_UNREF(rid=2) clears slot in-place & next CREATE_2D(rid=3) reuses slot (resources.size stays 2)
  ok_unit!(mem.write_u32!(g_req + 0_u64, VIRTIO_GPU_CMD_RESOURCE_UNREF))
  ok_unit!(mem.write_u32!(g_req + 24_u64, 2_u32))
  vq_write_desc!(mut mem, g_desc, 0_u16, g_req, 32_u32, VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, g_desc, 1_u16, g_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, g_avail, avail_idx % 16_u16, 0_u16, avail_idx + 1_u16)
  avail_idx += 1_u16
  test.eq!(gpu.process_controlq!(span), 1_u32)
  test.eq!(gpu.resource_count, 1_u64)
  ok_unit!(mem.write_u32!(g_req + 0_u64, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D))
  ok_unit!(mem.write_u32!(g_req + 24_u64, 3_u32))
  ok_unit!(mem.write_u32!(g_req + 28_u64, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM))
  ok_unit!(mem.write_u32!(g_req + 32_u64, 16_u32))
  ok_unit!(mem.write_u32!(g_req + 36_u64, 16_u32))
  vq_write_desc!(mut mem, g_desc, 0_u16, g_req, 40_u32, VIRTQ_DESC_F_NEXT, 1_u16)
  vq_write_desc!(mut mem, g_desc, 1_u16, g_rsp, 24_u32, VIRTQ_DESC_F_WRITE, 0_u16)
  vq_publish_avail!(mut mem, g_avail, avail_idx % 16_u16, 0_u16, avail_idx + 1_u16)
  avail_idx += 1_u16
  test.eq!(gpu.process_controlq!(span), 1_u32)
  test.eq!(gpu.resource_count, 2_u64)
  test.eq!(gpu.resources.size, 2_u64)

  # VirtIO status=0 reset clears all resources & scanout cleanly
  _ = gpu.mmio_write!(0x14_u64, 1_u32, 0_u64, span)
  test.eq!(gpu.resource_count, 0_u64)
  test.false!(gpu.scanout.enabled, "reset must disable scanout")

  hfb.set_shutdown!
  hfb.unlink!
  puts("  [ok] gpu2d-1080p-60fps (60x 1920x1080 2025-SG TRANSFER+HFB0 total=#{elapsed_us}us avg=#{avg_us}us/frame, cursor/unref O(1))")
end

def main -> Int64
  puts("=== Hyperion Pure Unit Test Suite ===")
  test_kvm_abi
  test_memory
  test_pci
  test_acpi_smbios
  test_devices
  test_tpm
  test_virtio
  test_control
  test_phase2_modular_bus_bar_probe_and_iso9660
  test_phase2_ws1_to_ws4_subsystems
  test_gpu2d_1080p_and_audio_pacing
  puts("OK all 11 Hyperion unit test groups passed")
  0
end
