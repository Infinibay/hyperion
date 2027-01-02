# Hyperion — Pure-Demantoid Linux KVM Virtual Machine Monitor (VMM) Engine
#
# 100% pure Demantoid. Standalone generic Linux KVM VMM (zero custom C files).
# Assembles KVM, GuestMemory, SMP vCPUs (with optional Hyper-V enlightenments),
# PCIe ECAM bus (Q35 or standard), ACPI 6.x / SMBIOS 3.0, OVMF fw_cfg + PFlash01,
# HPET, ICH9 AHCI, 16550 UART, UTC CMOS RTC, PS/2, ACPI PM S5, BootInfoPort,
# Bochs-VBE/HFB0 display, TPM 2.0 CRB, IvshmemPci BAR2, VirtIO-Vsock, and
# VirtIO 1.2 Modern PCI devices, plus live /dev/kvm self-test kernels.

module HyperionVmm

import kvm_abi
import memory
import kvm
import x86_cpu
import pci
import acpi
import devices
import tpm
import virtio
import net_firewall
import net_pipeline
import debug_trace
import boot
import firmware
import pflash
import hpet
import ahci
import hda
import xhci
import usbredir
import vhost
import fb_shm
import helios_gpu
import observability as obs
import hyperbus as hbus
import snapshot as snap
import std.io.fs
import std.io.path as fspath
import std.os.sys

# ============================================================================
# VirtIO PCI Slot Routing Kinds
# ============================================================================

pub const VSLOT_BLK: UInt8 = 1_u8
pub const VSLOT_NET: UInt8 = 2_u8
pub const VSLOT_CHANNEL: UInt8 = 3_u8
pub const VSLOT_RNG: UInt8 = 4_u8
pub const VSLOT_INPUT: UInt8 = 5_u8
pub const VSLOT_BALLOON: UInt8 = 6_u8
pub const VSLOT_GPU2D: UInt8 = 7_u8
pub const VSLOT_INPUT_KBD: UInt8 = 8_u8
pub const VSLOT_VSOCK: UInt8 = 9_u8

# ============================================================================
# Generic Composable VM Configuration (`VmConfig`)
# ============================================================================

pub struct VmDiskSpec
  id: String
  path: String
  read_only: Bool
  removable: Bool
  bus: String
  serial: String
  cache_mode: String
  format: String
  discard: Bool
end

impl VmDiskSpec
  pub def raw_disk(path: StrView, serial: StrView = "disk0", cache_mode: StrView = "writeback", bus: StrView = "") -> VmDiskSpec
    VmDiskSpec.new(
      id: serial.to_string,
      path: path.to_string,
      read_only: false,
      removable: false,
      bus: bus.to_string,
      serial: serial.to_string,
      cache_mode: cache_mode.to_string,
      format: "raw".to_string,
      discard: true
    )
  end

  pub def iso_cdrom(path: StrView, serial: StrView = "cdrom0") -> VmDiskSpec
    VmDiskSpec.new(
      id: serial.to_string,
      path: path.to_string,
      read_only: true,
      removable: true,
      bus: "ahci".to_string,
      serial: serial.to_string,
      cache_mode: "none".to_string,
      format: "raw".to_string,
      discard: false
    )
  end
end

pub struct VmShmSpec
  id: String
  path: String
  size_mib: UInt64
end

pub struct VmConfig
  vm_id: String
  name: String
  internal_name: String
  vm_uuid: String
  vcpus: UInt32
  cpu_pinning: Array[Int32]
  ram_mib: UInt64
  hugepages: Bool
  shared_ram: Bool
  use_q35: Bool
  uefi_code_path: String
  uefi_vars_path: String
  secure_boot: Bool
  boot_order: Array[String]
  boot_once: String
  kernel_path: String
  cmdline: String
  initrd_path: String
  enable_tpm: Bool
  tpm_socket_path: String
  hyperv: x86_cpu.HypervConfig
  disks: Array[VmDiskSpec]
  tap_ifname: String
  mac_addr: Array[UInt8]
  net_queues: UInt16
  enable_vhost_net: Bool
  net_model: String
  net_assigned_ip: UInt32
  net_prefix_len: UInt32
  net_gateway_ip: UInt32
  net_dns_ip: UInt32
  net_embedded_dhcp: Bool
  net_anti_spoof: Bool
  net_fw_enabled: Bool
  net_fw_default_deny: Bool
  net_fw_block_quic: Bool
  net_quota_tx_bytes: UInt64
  net_quota_rx_bytes: UInt64
  net_quota_total_bytes: UInt64
  net_rate_tx_bps: UInt64
  net_rate_rx_bps: UInt64
  net_rate_max_pps: UInt64
  net_rate_max_syn_pps: UInt64
  net_rate_max_bum_pps: UInt64
  enable_balloon: Bool
  enable_rng: Bool
  enable_tablet: Bool
  enable_audio: Bool
  audio_shm_path: String
  enable_xhci: Bool
  usb_redir_sockets: Array[String]
  enable_gpu_2d: Bool
  gpu_driver_mode: String
  helios_irq_sock_path: String
  helios_gpu_subclass: UInt8
  agent_channels: Array[String]
  agent_channel_sockets: Array[String]
  shm_devices: Array[VmShmSpec]
  vsock_cid: UInt32
  fb_width: UInt32
  fb_height: UInt32
  fb_shm_path: String
  ctl_socket_path: String
  pidfile_path: String
  serial_stdout: Bool
  interactive_serial: Bool
  enable_hyperbus: Bool
  sandbox: Bool
end

def default_mac_bytes -> Array[UInt8]
  m = Array[UInt8].new
  m.push!(0x52_u8)
  m.push!(0x54_u8)
  m.push!(0x00_u8)
  m.push!(0x48_u8)
  m.push!(0x59_u8)
  m.push!(0x01_u8)
  m
end

impl VmConfig
  pub def new_default(
    name: StrView = "hyperion-vm",
    vcpus: UInt32 = 1_u32,
    ram_mib: UInt64 = 128_u64
  ) -> VmConfig
    VmConfig.new(
      vm_id: name.to_string,
      name: name.to_string,
      internal_name: name.to_string,
      vm_uuid: "00000000-0000-4000-8000-000000000000".to_string,
      vcpus: if vcpus == 0_u32 then 1_u32 else vcpus end,
      cpu_pinning: Array[Int32].new,
      ram_mib: if ram_mib < 16_u64 then 16_u64 else ram_mib end,
      hugepages: false,
      shared_ram: false,
      use_q35: false,
      uefi_code_path: "".to_string,
      uefi_vars_path: "".to_string,
      secure_boot: false,
      boot_order: Array[String].new,
      boot_once: "".to_string,
      kernel_path: "".to_string,
      cmdline: "console=ttyS0 reboot=k panic=1".to_string,
      initrd_path: "".to_string,
      enable_tpm: true,
      tpm_socket_path: "".to_string,
      hyperv: x86_cpu.HypervConfig.disabled,
      disks: Array[VmDiskSpec].new,
      tap_ifname: "".to_string,
      mac_addr: default_mac_bytes,
      net_queues: 1_u16,
      enable_vhost_net: false,
      net_model: "virtio-net".to_string,
      net_assigned_ip: 0_u32,
      net_prefix_len: 24_u32,
      net_gateway_ip: 0_u32,
      net_dns_ip: 0_u32,
      net_embedded_dhcp: false,
      net_anti_spoof: false,
      net_fw_enabled: false,
      net_fw_default_deny: false,
      net_fw_block_quic: false,
      net_quota_tx_bytes: 0_u64,
      net_quota_rx_bytes: 0_u64,
      net_quota_total_bytes: 0_u64,
      net_rate_tx_bps: 0_u64,
      net_rate_rx_bps: 0_u64,
      net_rate_max_pps: 0_u64,
      net_rate_max_syn_pps: 0_u64,
      net_rate_max_bum_pps: 0_u64,
      enable_balloon: true,
      enable_rng: true,
      enable_tablet: true,
      enable_audio: false,
      audio_shm_path: "".to_string,
      enable_xhci: false,
      usb_redir_sockets: Array[String].new,
      enable_gpu_2d: true,
      gpu_driver_mode: "legacy".to_string,
      helios_irq_sock_path: "".to_string,
      helios_gpu_subclass: pci.HELIOS_GPU_SUBCLASS_VGA,
      agent_channels: Array[String].new,
      agent_channel_sockets: Array[String].new,
      shm_devices: Array[VmShmSpec].new,
      vsock_cid: 0_u32,
      fb_width: 1280_u32,
      fb_height: 720_u32,
      fb_shm_path: "".to_string,
      ctl_socket_path: "".to_string,
      pidfile_path: "".to_string,
      serial_stdout: false,
      interactive_serial: false,
      enable_hyperbus: false,
      sandbox: false
    )
  end

  pub def with_hyperbus!(enabled: Bool = true)
    @enable_hyperbus = enabled
  end

  pub def with_sandbox!(enabled: Bool = true)
    @sandbox = enabled
  end

  # Ultra-fast cold-boot microVM preset (strips TPM/GPU2D/Audio/Balloon/Tablet/Q35 overhead)
  pub def microvm(
    name: StrView = "hyperion-microvm",
    vcpus: UInt32 = 1_u32,
    ram_mib: UInt64 = 128_u64
  ) -> VmConfig
    mut cfg = VmConfig.new_default(name, vcpus, ram_mib)
    cfg.use_q35 = false
    cfg.enable_tpm = false
    cfg.enable_gpu_2d = false
    cfg.enable_audio = false
    cfg.enable_balloon = false
    cfg.enable_tablet = false
    cfg
  end

  pub def with_q35!(enabled: Bool = true)
    @use_q35 = enabled
  end

  pub def with_uefi!(code_path: StrView, vars_path: StrView = "", secure_boot: Bool = false)
    @uefi_code_path = code_path.to_string
    @uefi_vars_path = vars_path.to_string
    @secure_boot = secure_boot
  end

  pub def with_tpm!(enabled: Bool = true, socket_path: StrView = "")
    @enable_tpm = enabled
    @tpm_socket_path = socket_path.to_string
  end

  pub def with_hyperv!(enabled: Bool = true)
    @hyperv = if enabled then x86_cpu.HypervConfig.win11_defaults else x86_cpu.HypervConfig.disabled end
  end

  pub def add_disk!(path: StrView, serial: StrView = "disk0", cache_mode: StrView = "writeback", bus: StrView = "")
    @disks.push!(VmDiskSpec.raw_disk(path, serial, cache_mode, bus))
  end

  pub def add_cdrom!(path: StrView, serial: StrView = "cdrom0")
    @disks.push!(VmDiskSpec.iso_cdrom(path, serial))
  end

  pub def with_net!(tap_ifname: StrView, mac_addr: Array[UInt8], queues: UInt16 = 1_u16, vhost: Bool = false)
    @tap_ifname = tap_ifname.to_string
    @mac_addr = mac_addr
    @net_queues = if queues == 0_u16 then 1_u16 else queues end
    @enable_vhost_net = vhost && !tap_ifname.empty?
  end

  pub def add_serial_channel!(name: StrView, socket_path: StrView = "")
    @agent_channels.push!(name.to_string)
    @agent_channel_sockets.push!(socket_path.to_string)
  end

  pub def add_shm_device!(path: StrView, size_mib: UInt64, id: StrView = "shm0")
    @shm_devices.push!(VmShmSpec.new(id: id.to_string, path: path.to_string, size_mib: size_mib))
  end

  pub def with_vsock!(cid: UInt32)
    @vsock_cid = cid
  end

  pub def with_display!(width: UInt32, height: UInt32, fb_shm_path: StrView = "")
    @fb_width = if width >= 64_u32 then width else 1280_u32 end
    @fb_height = if height >= 64_u32 then height else 720_u32 end
    @fb_shm_path = fb_shm_path.to_string
  end

  pub def with_gpu_driver_mode!(mode: StrView, irq_sock_path: StrView = "", subclass: UInt8 = 0x00_u8)
    @gpu_driver_mode = if mode == "helios-wddm" then "helios-wddm".to_string else "legacy".to_string end
    @helios_irq_sock_path = irq_sock_path.to_string
    @helios_gpu_subclass = if subclass == pci.HELIOS_GPU_SUBCLASS_3D then pci.HELIOS_GPU_SUBCLASS_3D else pci.HELIOS_GPU_SUBCLASS_VGA end
  end

  pub def helios_wddm_mode? -> Bool
    @gpu_driver_mode == "helios-wddm"
  end

  pub def with_audio!(enabled: Bool = true, shm_path: StrView = "")
    @enable_audio = enabled
    @audio_shm_path = if enabled then shm_path.to_string else "".to_string end
  end

  pub def with_xhci!(enabled: Bool = true)
    @enable_xhci = enabled
  end

  pub def add_usb_redir_socket!(socket_path: StrView)
    if !socket_path.empty?
      @enable_xhci = true
      @usb_redir_sockets.push!(socket_path.to_string)
    end
  end

  pub def with_cpu_pinning!(take cores: Array[Int32])
    @cpu_pinning = take cores
  end

  pub def describe_plan -> String
    mut sb = String.new
    total_bytes = @ram_mib * 1048576_u64
    split = memory.compute_ram_split(total_bytes)
    sb << "=== Hyperion VM Configuration ===\n"
    sb << "  VM ID / Name   : #{@vm_id} / #{@name}\n"
    sb << "  UUID           : #{@vm_uuid}\n"
    sb << "  Chipset        : #{if @use_q35 then "Q35" else "Standard" end}\n"
    sb << "  vCPUs          : #{@vcpus} (pinning count=#{@cpu_pinning.size})\n"
    sb << "  RAM            : #{@ram_mib} MiB (low=#{split.low_size / 1048576_u64} MiB, high=#{split.high_size / 1048576_u64} MiB, hugepages=#{@hugepages})\n"
    sb << "  Firmware       : UEFI code=#{@uefi_code_path}, vars=#{@uefi_vars_path}, secure_boot=#{@secure_boot}\n"
    sb << "  TPM 2.0 CRB    : enabled=#{@enable_tpm}, socket=#{@tpm_socket_path}\n"
    sb << "  Hyper-V        : enabled=#{@hyperv.enabled}, synic=#{@hyperv.synic}, stimer=#{@hyperv.stimer}, tlbflush=#{@hyperv.tlbflush}, ipi=#{@hyperv.ipi}\n"
    sb << "  Storage        : #{@disks.size} attached\n"
    i = 0_u64
    while i < @disks.size
      mode = if @disks[i].read_only then "ro/cdrom" else "rw/disk" end
      sb << "    [#{i}] #{@disks[i].serial} (#{mode}, cache=#{@disks[i].cache_mode}): #{@disks[i].path}\n"
      i += 1_u64
    end
    sb << "  Network        : VirtIO-Net tap=#{@tap_ifname}, queues=#{@net_queues}, vhost=#{@enable_vhost_net}\n"
    if @gpu_driver_mode == "helios-wddm"
      sb << "  Display        : Helios WDDM 2.x GPU 4859:0201 + Bochs-VBE/GOP (#{@fb_width}x#{@fb_height}, shm=#{@fb_shm_path}, irq_sock=#{@helios_irq_sock_path})\n"
    else
      sb << "  Display        : Bochs-VBE + VirtioGpu2d (#{@fb_width}x#{@fb_height}, shm=#{@fb_shm_path})\n"
    end
    sb << "  Input/Balloon  : tablet=#{@enable_tablet}, balloon=#{@enable_balloon}, rng=#{@enable_rng}\n"
    sb << "  Serial Channels: #{@agent_channels.size} ports (VirtioChannel)\n"
    sb << "  SHM Devices    : #{@shm_devices.size}, vsock CID=#{@vsock_cid}\n"
    sb << "  Control Proto  : HyperionCtl (hyperionctl/1.0)\n"
    sb
  end
end

pub def clone_vm_config(
  cfg: VmConfig,
  clear_boot_once: Bool = false,
  clear_fb_shm: Bool = false,
  clear_audio_shm: Bool = false,
  clear_usb_redir: Bool = false
) -> VmConfig
  pin_copy = Array[Int32].new
  pi = 0_u64
  while pi < cfg.cpu_pinning.size
    pin_copy.push!(cfg.cpu_pinning[pi])
    pi += 1_u64
  end

  bo_copy = Array[String].new
  bi = 0_u64
  while bi < cfg.boot_order.size
    bo_copy.push!(cfg.boot_order[bi].to_string)
    bi += 1_u64
  end

  disks_copy = Array[VmDiskSpec].new
  di = 0_u64
  while di < cfg.disks.size
    d = cfg.disks[di]
    if !d.path.empty?
      disks_copy.push!(VmDiskSpec.new(
        id: d.id.to_string,
        path: d.path.to_string,
        read_only: d.read_only,
        removable: d.removable,
        bus: d.bus.to_string,
        serial: d.serial.to_string,
        cache_mode: d.cache_mode.to_string,
        format: d.format.to_string,
        discard: d.discard
      ))
    end
    di += 1_u64
  end

  mac_copy = Array[UInt8].new
  mi = 0_u64
  while mi < cfg.mac_addr.size
    mac_copy.push!(cfg.mac_addr[mi])
    mi += 1_u64
  end

  ch_copy = Array[String].new
  ci = 0_u64
  while ci < cfg.agent_channels.size
    ch_copy.push!(cfg.agent_channels[ci].to_string)
    ci += 1_u64
  end

  chs_copy = Array[String].new
  si = 0_u64
  while si < cfg.agent_channel_sockets.size
    chs_copy.push!(cfg.agent_channel_sockets[si].to_string)
    si += 1_u64
  end

  shm_copy = Array[VmShmSpec].new
  hi = 0_u64
  while hi < cfg.shm_devices.size
    s = cfg.shm_devices[hi]
    shm_copy.push!(VmShmSpec.new(
      id: s.id.to_string,
      path: s.path.to_string,
      size_mib: s.size_mib
    ))
    hi += 1_u64
  end

  next_boot_once = if clear_boot_once then "".to_string else cfg.boot_once.to_string end
  next_fb_path = if clear_fb_shm then "".to_string else cfg.fb_shm_path.to_string end
  next_audio_path = if clear_audio_shm then "".to_string else cfg.audio_shm_path.to_string end
  usb_socks_copy = Array[String].new
  if !clear_usb_redir
    ui = 0_u64
    while ui < cfg.usb_redir_sockets.size
      usb_socks_copy.push!(cfg.usb_redir_sockets[ui].to_string)
      ui += 1_u64
    end
  end

  VmConfig.new(
    vm_id: cfg.vm_id.to_string,
    name: cfg.name.to_string,
    internal_name: cfg.internal_name.to_string,
    vm_uuid: cfg.vm_uuid.to_string,
    vcpus: cfg.vcpus,
    cpu_pinning: take pin_copy,
    ram_mib: cfg.ram_mib,
    hugepages: cfg.hugepages,
    shared_ram: cfg.shared_ram,
    use_q35: cfg.use_q35,
    uefi_code_path: cfg.uefi_code_path.to_string,
    uefi_vars_path: cfg.uefi_vars_path.to_string,
    secure_boot: cfg.secure_boot,
    boot_order: take bo_copy,
    boot_once: next_boot_once,
    kernel_path: cfg.kernel_path.to_string,
    cmdline: cfg.cmdline.to_string,
    initrd_path: cfg.initrd_path.to_string,
    enable_tpm: cfg.enable_tpm,
    tpm_socket_path: cfg.tpm_socket_path.to_string,
    hyperv: cfg.hyperv,
    disks: take disks_copy,
    tap_ifname: cfg.tap_ifname.to_string,
    mac_addr: take mac_copy,
    net_queues: cfg.net_queues,
    enable_vhost_net: cfg.enable_vhost_net,
    net_model: cfg.net_model.to_string,
    net_assigned_ip: cfg.net_assigned_ip,
    net_prefix_len: cfg.net_prefix_len,
    net_gateway_ip: cfg.net_gateway_ip,
    net_dns_ip: cfg.net_dns_ip,
    net_embedded_dhcp: cfg.net_embedded_dhcp,
    net_anti_spoof: cfg.net_anti_spoof,
    net_fw_enabled: cfg.net_fw_enabled,
    net_fw_default_deny: cfg.net_fw_default_deny,
    net_fw_block_quic: cfg.net_fw_block_quic,
    net_quota_tx_bytes: cfg.net_quota_tx_bytes,
    net_quota_rx_bytes: cfg.net_quota_rx_bytes,
    net_quota_total_bytes: cfg.net_quota_total_bytes,
    net_rate_tx_bps: cfg.net_rate_tx_bps,
    net_rate_rx_bps: cfg.net_rate_rx_bps,
    net_rate_max_pps: cfg.net_rate_max_pps,
    net_rate_max_syn_pps: cfg.net_rate_max_syn_pps,
    net_rate_max_bum_pps: cfg.net_rate_max_bum_pps,
    enable_balloon: cfg.enable_balloon,
    enable_rng: cfg.enable_rng,
    enable_tablet: cfg.enable_tablet,
    enable_audio: cfg.enable_audio,
    audio_shm_path: next_audio_path,
    enable_xhci: cfg.enable_xhci,
    usb_redir_sockets: take usb_socks_copy,
    enable_gpu_2d: cfg.enable_gpu_2d,
    gpu_driver_mode: cfg.gpu_driver_mode.to_string,
    helios_irq_sock_path: cfg.helios_irq_sock_path.to_string,
    helios_gpu_subclass: cfg.helios_gpu_subclass,
    agent_channels: take ch_copy,
    agent_channel_sockets: take chs_copy,
    shm_devices: take shm_copy,
    vsock_cid: cfg.vsock_cid,
    fb_width: cfg.fb_width,
    fb_height: cfg.fb_height,
    fb_shm_path: next_fb_path,
    ctl_socket_path: cfg.ctl_socket_path.to_string,
    pidfile_path: cfg.pidfile_path.to_string,
    serial_stdout: cfg.serial_stdout,
    interactive_serial: cfg.interactive_serial,
    enable_hyperbus: cfg.enable_hyperbus,
    sandbox: cfg.sandbox
  )
end

# ============================================================================
# Runtime State, Execution Stats & VirtIO PCI BAR Routing
# ============================================================================

pub enum VmRunState = Created | Running | Paused | Halted | PowerOff | ResetRequested | Stopped | Faulted

pub def vm_state_name(st: VmRunState) -> String
  match st
    when VmRunState::Created then "created".to_string
    when VmRunState::Running then "running".to_string
    when VmRunState::Paused then "paused".to_string
    when VmRunState::Halted then "halted".to_string
    when VmRunState::PowerOff then "poweroff".to_string
    when VmRunState::ResetRequested then "reset_requested".to_string
    when VmRunState::Stopped then "stopped".to_string
    when VmRunState::Faulted then "faulted".to_string
  end
end

pub def vm_ctl_state_name(st: VmRunState) -> String
  match st
    when VmRunState::Created then "prelaunch".to_string
    when VmRunState::Running then "running".to_string
    when VmRunState::Paused then "paused".to_string
    when VmRunState::Halted then "paused".to_string
    when VmRunState::PowerOff then "shutdown".to_string
    when VmRunState::ResetRequested then "running".to_string
    when VmRunState::Stopped then "stopped".to_string
    when VmRunState::Faulted then "guest-panicked".to_string
  end
end

pub struct VmStats
  exits_total: UInt64
  exits_io_in: UInt64
  exits_io_out: UInt64
  exits_mmio_read: UInt64
  exits_mmio_write: UInt64
  exits_hlt: UInt64
  exits_shutdown: UInt64
  irqs_injected: UInt64
end

impl VmStats
  pub def zero -> VmStats
    VmStats.new(
      exits_total: 0_u64,
      exits_io_in: 0_u64,
      exits_io_out: 0_u64,
      exits_mmio_read: 0_u64,
      exits_mmio_write: 0_u64,
      exits_hlt: 0_u64,
      exits_shutdown: 0_u64,
      irqs_injected: 0_u64
    )
  end
end

pub struct VirtioPciSlot
  pci_dev_slot: UInt8
  pci_fn: UInt8
  msix_bar_idx: UInt8
  bar0_base: UInt64
  bar0_size: UInt64
  bar2_base: UInt64
  bar2_size: UInt64
  bar4_base: UInt64
  bar4_size: UInt64
  irq_line: UInt8
  kind: UInt8
  index: UInt64
  name: String
  msix_table: pci.MsixTable
end

impl VirtioPciSlot
  pub def contains?(addr: UInt64) -> Bool
    addr >= @bar4_base && (addr - @bar4_base) < @bar4_size
  end

  pub def msix_contains?(addr: UInt64) -> Bool
    if @msix_bar_idx == 2_u8
      addr >= @bar2_base && (addr - @bar2_base) < @bar2_size
    else
      addr >= @bar0_base && (addr - @bar0_base) < @bar0_size
    end
  end
end

pub struct DiskAttachment
  config_index: UInt64
  is_ahci: Bool
  ahci_port: UInt32
  ahci_pci_slot: UInt8
  ahci_pci_fn: UInt8
  blk_index: UInt64
  blk_pci_slot: UInt8
  removable: Bool
end

def hex_lower_u8(v: UInt8) -> String
  digits = "0123456789abcdef".as_bytes
  hi = ((v >> 4_u8) & 0x0F_u8).to_u64
  lo = (v & 0x0F_u8).to_u64
  mut sb = String.new
  if hi > 0_u64
    sb.push_byte!(digits[hi])
  end
  sb.push_byte!(digits[lo])
  sb
end

# ============================================================================
# VirtualMachine — Complete Pure-Demantoid KVM VMM Engine
# ============================================================================

pub struct VirtualMachine
  config: VmConfig
  state: VmRunState
  stats: VmStats
  caps: kvm.KvmCaps
  sys: kvm.KvmSystem
  vm: kvm.KvmVm
  mem: memory.GuestMemory
  vcpus: Array[kvm.KvmVcpu]
  vcpu_thread_ids: Array[Int64]
  pci_bus: pci.PciBus
  device_bus: devices.HyperionDeviceBus
  acpi_cfg: acpi.AcpiConfig
  acpi_tables: acpi.AcpiTables
  smbios_tables: acpi.SmbiosTables
  fw_cfg: firmware.FwCfg
  pflash_devices: Array[pflash.PflashCfi01]
  hpet: hpet.HpetDevice
  ahci_devices: Array[ahci.AhciController]
  ahci_pci_slot: UInt8
  ahci_pci_fn: UInt8
  ahci_irq_line: UInt8
  hda_devices: Array[hda.HdaController]
  hda_pci_slot: UInt8
  hda_irq_line: UInt8
  xhci_devices: Array[xhci.XhciController]
  xhci_pci_slot: UInt8
  xhci_irq_line: UInt8
  xhci_msix_table: pci.MsixTable
  serial: devices.Serial16550
  cmos: devices.CmosRtc
  ps2: devices.Ps2Controller
  fast_a20: devices.FastA20
  reset_ctrl: devices.ResetControl
  acpi_pm: devices.AcpiPm
  boot_info: devices.HyperionBootInfoPort
  framebuffer: devices.HyperionFramebuffer
  bochs_vbe: fb_shm.BochsVbeDisplay
  hfb0_devices: Array[fb_shm.Hfb0Shm]
  vram_slot_id: UInt32
  vram_bar0_gpa: UInt64
  vram_size: UInt64
  vga_pci_slot: UInt8
  vga_bar2_gpa: UInt64
  vga_vslot_idx: UInt64
  has_vga_vram: Bool
  vram_memslot_active: Bool
  helios_gpu_devices: Array[helios_gpu.HeliosGpuDevice]
  has_helios_gpu: Bool
  tpm: tpm.Tpm2Crb
  shm_devices: Array[pci.IvshmemPci]
  shm_slot_ids: Array[UInt32]
  shm_mapped: Array[Bool]
  shm_memslot_active: Array[Bool]
  vsock_devices: Array[vhost.VirtioVsockPci]
  vsock_pci_slot: UInt8
  vsock_bar4_gpa: UInt64
  vsock_irq_line: UInt8
  vsock_ioeventfd_bound: Bool
  vsock_ioeventfd_gpa: UInt64
  blk_devices: Array[virtio.VirtioBlk]
  disk_attachments: Array[DiskAttachment]
  net_devices: Array[virtio.VirtioNet]
  channel: virtio.VirtioChannel
  rng_devices: Array[virtio.VirtioRng]
  input: virtio.VirtioInput
  input_kbd: virtio.VirtioInput
  balloon: virtio.VirtioBalloon
  gpu2d: virtio.VirtioGpu2d
  virtio_slots: Array[VirtioPciSlot]
  pci_gsi_level: Array[Bool]
  last_hfb0_seq: UInt64
  io_wake_fd: Int32
  defer_blk_io: Bool
  pending_blk_io_q: Array[virtio.PendingBlkIo]
  pending_ahci_io_q: Array[ahci.PendingAhciIo]
  uefi_booted: Bool
  vcpus_drained: Bool
  last_error: String
  exit_profiler: obs.VmExitProfiler
  boot_ring: obs.BootRingBuffer
  debug: debug_trace.DebugTracer
  hbus_regions: Array[hbus.LiveHBusRegion]
end

impl VirtualMachine
  pub def create(take cfg: VmConfig) -> Result[VirtualMachine, String]
    create_with_options(take cfg, false)
  end

  pub def create_smp(take cfg: VmConfig) -> Result[VirtualMachine, String]
    create_with_options(take cfg, true)
  end

  pub def create_with_options(take cfg: VmConfig, runnable_aps: Bool = false) -> Result[VirtualMachine, String]
    # 1. Open /dev/kvm, probe capabilities, create VM & x86 standard IRQCHIP/PIT2
    sys = try kvm.KvmSystem.open
    caps = sys.probe_caps
    vm = try sys.create_vm(0_u64)
    _ = try vm.setup_standard_x86_platform

    # 2. Allocate guest RAM and register KVM memslots
    total_ram_bytes = cfg.ram_mib * 1048576_u64
    mem = if cfg.shared_ram
      try memory.GuestMemory.allocate_shared_ram(total_ram_bytes, cfg.name)
    else
      try memory.GuestMemory.allocate_ram(total_ram_bytes, cfg.hugepages)
    end
    _ = try vm.register_guest_memory(mem)

    # 3. Create SMP vCPUs and configure CPUID (including Windows 11 Hyper-V enlightenments)
    vcpu_count = if cfg.vcpus == 0_u32 then 1_u32 else cfg.vcpus end
    vcpus = try x86_cpu.setup_smp_vcpus_for_vm(
      vm, sys, vcpu_count, cfg.hyperv, caps,
      pin_cpus: cfg.cpu_pinning, runnable_aps: runnable_aps
    )

    # 4. Generate & install ACPI 6.x and SMBIOS 3.0 tables into guest RAM
    acpi_cfg = acpi.AcpiConfig.standard(vcpu_count, cfg.enable_tpm)
    acpi_tables = acpi.AcpiTables.generate(acpi_cfg)
    smbios_cfg = acpi.SmbiosConfig.standard(cfg.vm_uuid, cfg.name, vcpu_count, cfg.ram_mib)
    smbios_tables = acpi.SmbiosTables.generate(smbios_cfg)
    _ = try boot.install_platform_tables!(mut mem, acpi_tables, smbios_tables)

    # 5. Build standard platform devices & Hyperion native BootInfo / Framebuffer / TPM 2.0
    live_tx = cfg.serial_stdout || cfg.interactive_serial
    serial = devices.Serial16550.create(cfg.serial_stdout, live_tx)
    cmos = devices.CmosRtc.create(mem.low_ram_size, mem.high_ram_size)
    ps2 = devices.Ps2Controller.create
    fast_a20 = devices.FastA20.create
    reset_ctrl = devices.ResetControl.create
    acpi_pm = devices.AcpiPm.create

    feat_bits = HYPERION_FEAT_ACPI | HYPERION_FEAT_SMBIOS
    if cfg.enable_tpm
      feat_bits = feat_bits | HYPERION_FEAT_TPM2
    end
    if !cfg.uefi_code_path.empty?
      feat_bits = feat_bits | HYPERION_FEAT_UEFI
    end
    if cfg.hyperv.enabled
      feat_bits = feat_bits | HYPERION_FEAT_HYPERV
    end

    boot_info = devices.HyperionBootInfoPort.create(
      vcpu_count,
      mem.low_ram_size,
      mem.high_ram_size,
      acpi_tables.rsdp_gpa,
      smbios_tables.entry_gpa,
      PCIE_ECAM_BASE,
      HYPERION_FB_MEM_GPA,
      cfg.fb_width,
      cfg.fb_height,
      feat_bits
    )
    framebuffer = devices.HyperionFramebuffer.create(
      cfg.fb_width,
      cfg.fb_height,
      HYPERION_FB_CTRL_GPA,
      HYPERION_FB_MEM_GPA
    )
    tpm_dev = tpm.Tpm2Crb.create(TPM_BASE_GPA, false)
    if cfg.enable_tpm && !cfg.tpm_socket_path.empty?
      _ = tpm_dev.connect_socket!(cfg.tpm_socket_path)
    end

    # 6. Build PCIe ECAM Bus & Modular HyperionDeviceBus Registry
    pci_bus = if cfg.use_q35
      pci.PciBus.new_q35
    else
      pci.PciBus.new_standard
    end
    device_bus = devices.HyperionDeviceBus.standard_x86(
      PCIE_ECAM_BASE,
      PCIE_ECAM_SIZE,
      TPM_BASE_GPA,
      TPM_REGION_SIZE,
      HYPERION_FB_CTRL_GPA,
      HYPERION_FB_MEM_GPA,
      framebuffer.fb_size
    )
    # Register OVMF fw_cfg + debugcon PIO ports and HPET MMIO on HyperionDeviceBus
    _ = device_bus.register_pio!("ovmf-debugcon", DEBUGCON_PORT, 1_u16, DEV_KIND_FW_CFG, 0_u32)
    _ = device_bus.register_pio!("fw-cfg-io", FW_CFG_PORT_SEL, 2_u16, DEV_KIND_FW_CFG, 0_u32)
    _ = device_bus.register_pio!("fw-cfg-dma", FW_CFG_PORT_DMA_HI, 8_u16, DEV_KIND_FW_CFG, 0_u32)
    hpet_dev = hpet.HpetDevice.create(HPET_MMIO_BASE)
    _ = device_bus.register_mmio!("hpet", HPET_MMIO_BASE, HPET_MMIO_SIZE, DEV_KIND_HPET, 0_u32, 0_u8, true)

    # Optional HFB0 shared memory framebuffer
    hfb0_devices = Array[fb_shm.Hfb0Shm].new
    if !cfg.fb_shm_path.empty?
      match fb_shm.Hfb0Shm.create(cfg.fb_shm_path)
        when Ok(hfb) then hfb0_devices.push!(take hfb)
        when Err(_) then nil
      end
    end

    virtio_slots = Array[VirtioPciSlot].new
    blk_devices = Array[virtio.VirtioBlk].new
    disk_attachments = Array[DiskAttachment].new
    ahci_devices = Array[ahci.AhciController].new
    ahci_pci_slot: UInt8 = 0x1F_u8
    ahci_pci_fn: UInt8 = 2_u8
    ahci_irq_line: UInt8 = acpi.pci_prt_gsi(0x1F_u64, 0_u64).to_u8
    ahci_next_port: UInt32 = 0_u32

    if cfg.use_q35
      ahci_bar5 = pci_bus.alloc_mmio32!(AHCI_MMIO_SIZE)
      pci_bus.add_device!(pci.PciDeviceConfig.ahci_hba(
        ahci_pci_slot, ahci_bar5, ahci_irq_line, 0_u8, ahci_pci_fn
      ))
      _ = device_bus.register_mmio!("ich9-ahci", ahci_bar5, AHCI_MMIO_SIZE, DEV_KIND_AHCI, 0_u32, 5_u8, true)
      device_bus.register_irq_route!(
        "ich9-ahci", 0_u32, ahci_irq_line.to_u32, 0_u16,
        pci.pci_bdf(0_u64, ahci_pci_slot.to_u64, ahci_pci_fn.to_u64).to_u16
      )
      ahci_devices.push!(ahci.AhciController.create(ahci_bar5))
    end

    # 6a. Storage Devices: AHCI SATA/ATAPI (Q35 CD-ROMs & AHCI-preferred disks) + VirtIO-blk
    di = 0_u64
    while di < cfg.disks.size
      dspec = cfg.disks[di]
      is_cd = dspec.removable || dspec.read_only
      prefer_ahci_disk = dspec.bus == "ahci" || (dspec.bus.empty? && cfg.hyperv.enabled)
      use_ahci = cfg.use_q35 && ahci_devices.size > 0_u64 && ahci_next_port < AHCI_NUM_PORTS && (is_cd || prefer_ahci_disk)
      if use_ahci
        port_idx = ahci_next_port
        if is_cd
          _ = try ahci_devices[0].attach_cdrom!(port_idx, dspec.path)
        else
          _ = try ahci_devices[0].attach_disk!(port_idx, dspec.path, dspec.read_only)
        end
        disk_attachments.push!(DiskAttachment.new(
          config_index: di,
          is_ahci: true,
          ahci_port: port_idx,
          ahci_pci_slot: ahci_pci_slot,
          ahci_pci_fn: ahci_pci_fn,
          blk_index: 0_u64,
          blk_pci_slot: 0_u8,
          removable: is_cd
        ))
        ahci_next_port += 1_u32
      else
        blk = if is_cd
          try virtio.VirtioBlk.open_iso(dspec.path, dspec.serial)
        else
          try virtio.VirtioBlk.open(dspec.path, false, dspec.serial, false)
        end
        slot_num = pci_bus.alloc_dev_slot!
        bar0 = pci_bus.alloc_mmio32!(8192_u64)
        bar4 = pci_bus.alloc_mmio32!(16384_u64)
        irq = acpi.pci_prt_gsi(slot_num.to_u64, 0_u64).to_u8
        pci_bus.add_device!(pci.PciDeviceConfig.virtio_modern(
          0_u8, slot_num, 0_u8, dspec.serial,
          VIRTIO_DEV_BLK.to_u16, 0x01_u8, 0x00_u8,
          bar0, bar4, 16384_u64, irq, 1_u8, 4_u16
        ))
        blk_idx = blk_devices.size
        blk_devices.push!(take blk)
        vslot_id = virtio_slots.size.to_u32
        virtio_slots.push!(VirtioPciSlot.new(
          pci_dev_slot: slot_num, pci_fn: 0_u8, msix_bar_idx: 0_u8,
          bar0_base: bar0, bar0_size: 8192_u64,
          bar2_base: 0_u64, bar2_size: 0_u64,
          bar4_base: bar4, bar4_size: 16384_u64, irq_line: irq,
          kind: VSLOT_BLK, index: blk_idx, name: dspec.serial.to_string,
          msix_table: pci.MsixTable.create(4_u16, 0_u32, 0x1000_u32)
        ))
        _ = device_bus.register_mmio!("#{dspec.serial}-msix", bar0, 8192_u64, DEV_KIND_MSIX_TABLE, vslot_id, 0_u8, true)
        _ = device_bus.register_mmio!(dspec.serial, bar4, 16384_u64, DEV_KIND_VIRTIO_MMIO, vslot_id, 4_u8, true)
        device_bus.register_irq_route!(dspec.serial, vslot_id, irq.to_u32, 4_u16, pci.pci_bdf(0_u64, slot_num.to_u64, 0_u64).to_u16)
        disk_attachments.push!(DiskAttachment.new(
          config_index: di,
          is_ahci: false,
          ahci_port: 0_u32,
          ahci_pci_slot: 0_u8,
          ahci_pci_fn: 0_u8,
          blk_index: blk_idx,
          blk_pci_slot: slot_num,
          removable: is_cd
        ))
      end
      di += 1_u64
    end

    # 6b. VirtIO Net device (TAP if configured, else disconnected loopback-ready) + VmNetPipeline
    has_pipeline = cfg.net_fw_enabled || cfg.net_embedded_dhcp || cfg.net_anti_spoof ||
      cfg.net_quota_tx_bytes > 0_u64 || cfg.net_quota_rx_bytes > 0_u64 || cfg.net_quota_total_bytes > 0_u64 ||
      cfg.net_rate_tx_bps > 0_u64 || cfg.net_rate_rx_bps > 0_u64 || cfg.net_rate_max_pps > 0_u64 ||
      cfg.net_rate_max_syn_pps > 0_u64 || cfg.net_rate_max_bum_pps > 0_u64
    # When inline userspace VmNetPipeline is active (L7 firewall / embedded DHCP / anti-spoof / quotas),
    # use standard segmented/checksummed Ethernet frames (vnet_hdr=false) so L3/L4/L7 inspection sees
    # valid IP lengths & checksums and Windows NetKVM.sys never receives partial-checksum GSO/TSO frames.
    use_vnet_hdr = !has_pipeline
    net_devices = Array[virtio.VirtioNet].new
    mut net_dev = if !cfg.tap_ifname.empty?
      nd = try virtio.VirtioNet.open_tap(cfg.tap_ifname, cfg.mac_addr, cfg.net_queues, use_vnet_hdr)
      if cfg.enable_vhost_net && !has_pipeline
        _ = nd.attach_vhost_net!
      end
      take nd
    else
      virtio.VirtioNet.create_disconnected(cfg.mac_addr, cfg.net_queues, use_vnet_hdr)
    end
    if has_pipeline
      def_pol = if cfg.net_fw_default_deny then net_firewall.DefaultPolicy::DefaultDeny else net_firewall.DefaultPolicy::DefaultAllow end
      mut pipe = net_pipeline.VmNetPipeline.create_for_vm(
        net_dev.mac,
        cfg.net_assigned_ip,
        cfg.net_prefix_len,
        cfg.net_gateway_ip,
        cfg.net_dns_ip,
        cfg.net_embedded_dhcp,
        cfg.net_anti_spoof,
        default_policy: def_pol
      )
      if cfg.net_fw_block_quic
        pipe.firewall.set_strict_l7_guards!(true, false, true)
      end
      if cfg.net_quota_tx_bytes > 0_u64 || cfg.net_quota_rx_bytes > 0_u64 || cfg.net_quota_total_bytes > 0_u64
        pipe.update_quota!(cfg.net_quota_tx_bytes, cfg.net_quota_rx_bytes, cfg.net_quota_total_bytes, false, false)
      end
      if cfg.net_rate_tx_bps > 0_u64 || cfg.net_rate_rx_bps > 0_u64 || cfg.net_rate_max_pps > 0_u64 ||
          cfg.net_rate_max_syn_pps > 0_u64 || cfg.net_rate_max_bum_pps > 0_u64
        pipe.update_rate_limits!(
          cfg.net_rate_tx_bps, cfg.net_rate_rx_bps, cfg.net_rate_max_pps,
          cfg.net_rate_max_syn_pps, cfg.net_rate_max_bum_pps, kvm_abi.clock_monotonic_ns
        )
      end
      net_dev.attach_pipeline!(take pipe)
    end
    net_devices.push!(take net_dev)
    net_slot = pci_bus.alloc_dev_slot!
    net_bar0 = pci_bus.alloc_mmio32!(8192_u64)
    net_bar4 = pci_bus.alloc_mmio32!(16384_u64)
    net_irq = acpi.pci_prt_gsi(net_slot.to_u64, 0_u64).to_u8
    pci_bus.add_device!(pci.PciDeviceConfig.virtio_modern(
      0_u8, net_slot, 0_u8, "virtio-net",
      VIRTIO_DEV_NET.to_u16, 0x02_u8, 0x00_u8,
      net_bar0, net_bar4, 16384_u64, net_irq, 1_u8, 16_u16
    ))
    net_vslot_id = virtio_slots.size.to_u32
    virtio_slots.push!(VirtioPciSlot.new(
      pci_dev_slot: net_slot, pci_fn: 0_u8, msix_bar_idx: 0_u8,
      bar0_base: net_bar0, bar0_size: 8192_u64,
      bar2_base: 0_u64, bar2_size: 0_u64,
      bar4_base: net_bar4, bar4_size: 16384_u64, irq_line: net_irq,
      kind: VSLOT_NET, index: 0_u64, name: "virtio-net".to_string,
      msix_table: pci.MsixTable.create(16_u16, 0_u32, 0x1000_u32)
    ))
    _ = device_bus.register_mmio!("virtio-net-msix", net_bar0, 8192_u64, DEV_KIND_MSIX_TABLE, net_vslot_id, 0_u8, true)
    _ = device_bus.register_mmio!("virtio-net", net_bar4, 16384_u64, DEV_KIND_VIRTIO_MMIO, net_vslot_id, 4_u8, true)
    device_bus.register_irq_route!("virtio-net", net_vslot_id, net_irq.to_u32, 16_u16, pci.pci_bdf(0_u64, net_slot.to_u64, 0_u64).to_u16)

    # 6c. VirtIO Multi-Port Serial Channel (generic guest agent / telemetry channels)
    ch_ports = if cfg.agent_channels.size > 0_u64
      cfg.agent_channels
    else
      p_default = Array[String].new
      p_default.push!("org.hyperion.telemetry".to_string)
      p_default
    end
    channel = virtio.VirtioChannel.create(ch_ports, 4_u32)
    csi = 0_u64
    while csi < cfg.agent_channel_sockets.size
      if !cfg.agent_channel_sockets[csi].empty?
        _ = channel.bind_port_socket!(csi.to_u32, cfg.agent_channel_sockets[csi])
      end
      csi += 1_u64
    end
    ch_slot = pci_bus.alloc_dev_slot!
    ch_bar0 = pci_bus.alloc_mmio32!(8192_u64)
    ch_bar4 = pci_bus.alloc_mmio32!(16384_u64)
    ch_irq = acpi.pci_prt_gsi(ch_slot.to_u64, 0_u64).to_u8
    pci_bus.add_device!(pci.PciDeviceConfig.virtio_modern(
      0_u8, ch_slot, 0_u8, "virtio-channel",
      VIRTIO_DEV_CONSOLE.to_u16, 0x07_u8, 0x80_u8,
      ch_bar0, ch_bar4, 16384_u64, ch_irq, 1_u8, 16_u16
    ))
    ch_vslot_id = virtio_slots.size.to_u32
    virtio_slots.push!(VirtioPciSlot.new(
      pci_dev_slot: ch_slot, pci_fn: 0_u8, msix_bar_idx: 0_u8,
      bar0_base: ch_bar0, bar0_size: 8192_u64,
      bar2_base: 0_u64, bar2_size: 0_u64,
      bar4_base: ch_bar4, bar4_size: 16384_u64, irq_line: ch_irq,
      kind: VSLOT_CHANNEL, index: 0_u64, name: "virtio-channel".to_string,
      msix_table: pci.MsixTable.create(16_u16, 0_u32, 0x1000_u32)
    ))
    _ = device_bus.register_mmio!("virtio-channel-msix", ch_bar0, 8192_u64, DEV_KIND_MSIX_TABLE, ch_vslot_id, 0_u8, true)
    _ = device_bus.register_mmio!("virtio-channel", ch_bar4, 16384_u64, DEV_KIND_VIRTIO_MMIO, ch_vslot_id, 4_u8, true)
    device_bus.register_irq_route!("virtio-channel", ch_vslot_id, ch_irq.to_u32, 16_u16, pci.pci_bdf(0_u64, ch_slot.to_u64, 0_u64).to_u16)

    # 6d. VirtIO RNG
    rng_devices = Array[virtio.VirtioRng].new
    if cfg.enable_rng
      match virtio.VirtioRng.open
        when Ok(r) then rng_devices.push!(take r)
        when Err(_) then nil
      end
    end
    if rng_devices.size > 0_u64
      r_slot = pci_bus.alloc_dev_slot!
      r_bar0 = pci_bus.alloc_mmio32!(8192_u64)
      r_bar4 = pci_bus.alloc_mmio32!(16384_u64)
      r_irq = acpi.pci_prt_gsi(r_slot.to_u64, 0_u64).to_u8
      pci_bus.add_device!(pci.PciDeviceConfig.virtio_modern(
        0_u8, r_slot, 0_u8, "virtio-rng",
        VIRTIO_DEV_RNG.to_u16, 0x00_u8, 0xFF_u8,
        r_bar0, r_bar4, 16384_u64, r_irq, 1_u8, 4_u16
      ))
      r_vslot_id = virtio_slots.size.to_u32
      virtio_slots.push!(VirtioPciSlot.new(
        pci_dev_slot: r_slot, pci_fn: 0_u8, msix_bar_idx: 0_u8,
        bar0_base: r_bar0, bar0_size: 8192_u64,
        bar2_base: 0_u64, bar2_size: 0_u64,
        bar4_base: r_bar4, bar4_size: 16384_u64, irq_line: r_irq,
        kind: VSLOT_RNG, index: 0_u64, name: "virtio-rng".to_string,
        msix_table: pci.MsixTable.create(4_u16, 0_u32, 0x1000_u32)
      ))
      _ = device_bus.register_mmio!("virtio-rng-msix", r_bar0, 8192_u64, DEV_KIND_MSIX_TABLE, r_vslot_id, 0_u8, true)
      _ = device_bus.register_mmio!("virtio-rng", r_bar4, 16384_u64, DEV_KIND_VIRTIO_MMIO, r_vslot_id, 4_u8, true)
      device_bus.register_irq_route!("virtio-rng", r_vslot_id, r_irq.to_u32, 4_u16, pci.pci_bdf(0_u64, r_slot.to_u64, 0_u64).to_u16)
    end

    # 6e. VirtIO Input (Split Absolute Tablet + Dedicated Keyboard PCI devices)
    input_dev = virtio.VirtioInput.tablet("Hyperion Absolute Tablet", "hyperion-tablet0")
    input_kbd = virtio.VirtioInput.keyboard("Hyperion Keyboard", "hyperion-kbd0")
    if cfg.enable_tablet
      in_slot = pci_bus.alloc_dev_slot!
      in_bar0 = pci_bus.alloc_mmio32!(8192_u64)
      in_bar4 = pci_bus.alloc_mmio32!(16384_u64)
      in_irq = acpi.pci_prt_gsi(in_slot.to_u64, 0_u64).to_u8
      pci_bus.add_device!(pci.PciDeviceConfig.virtio_modern(
        0_u8, in_slot, 0_u8, "virtio-tablet",
        VIRTIO_DEV_INPUT.to_u16, 0x09_u8, 0x80_u8,
        in_bar0, in_bar4, 16384_u64, in_irq, 1_u8, 4_u16
      ))
      in_vslot_id = virtio_slots.size.to_u32
      virtio_slots.push!(VirtioPciSlot.new(
        pci_dev_slot: in_slot, pci_fn: 0_u8, msix_bar_idx: 0_u8,
        bar0_base: in_bar0, bar0_size: 8192_u64,
        bar2_base: 0_u64, bar2_size: 0_u64,
        bar4_base: in_bar4, bar4_size: 16384_u64, irq_line: in_irq,
        kind: VSLOT_INPUT, index: 0_u64, name: "virtio-tablet".to_string,
        msix_table: pci.MsixTable.create(4_u16, 0_u32, 0x1000_u32)
      ))
      _ = device_bus.register_mmio!("virtio-tablet-msix", in_bar0, 8192_u64, DEV_KIND_MSIX_TABLE, in_vslot_id, 0_u8, true)
      _ = device_bus.register_mmio!("virtio-tablet", in_bar4, 16384_u64, DEV_KIND_VIRTIO_MMIO, in_vslot_id, 4_u8, true)
      device_bus.register_irq_route!("virtio-tablet", in_vslot_id, in_irq.to_u32, 4_u16, pci.pci_bdf(0_u64, in_slot.to_u64, 0_u64).to_u16)

      kb_slot = pci_bus.alloc_dev_slot!
      kb_bar0 = pci_bus.alloc_mmio32!(8192_u64)
      kb_bar4 = pci_bus.alloc_mmio32!(16384_u64)
      kb_irq = acpi.pci_prt_gsi(kb_slot.to_u64, 0_u64).to_u8
      pci_bus.add_device!(pci.PciDeviceConfig.virtio_modern(
        0_u8, kb_slot, 0_u8, "virtio-keyboard",
        VIRTIO_DEV_INPUT.to_u16, 0x09_u8, 0x00_u8,
        kb_bar0, kb_bar4, 16384_u64, kb_irq, 1_u8, 4_u16
      ))
      kb_vslot_id = virtio_slots.size.to_u32
      virtio_slots.push!(VirtioPciSlot.new(
        pci_dev_slot: kb_slot, pci_fn: 0_u8, msix_bar_idx: 0_u8,
        bar0_base: kb_bar0, bar0_size: 8192_u64,
        bar2_base: 0_u64, bar2_size: 0_u64,
        bar4_base: kb_bar4, bar4_size: 16384_u64, irq_line: kb_irq,
        kind: VSLOT_INPUT_KBD, index: 0_u64, name: "virtio-keyboard".to_string,
        msix_table: pci.MsixTable.create(4_u16, 0_u32, 0x1000_u32)
      ))
      _ = device_bus.register_mmio!("virtio-keyboard-msix", kb_bar0, 8192_u64, DEV_KIND_MSIX_TABLE, kb_vslot_id, 0_u8, true)
      _ = device_bus.register_mmio!("virtio-keyboard", kb_bar4, 16384_u64, DEV_KIND_VIRTIO_MMIO, kb_vslot_id, 4_u8, true)
      device_bus.register_irq_route!("virtio-keyboard", kb_vslot_id, kb_irq.to_u32, 4_u16, pci.pci_bdf(0_u64, kb_slot.to_u64, 0_u64).to_u16)
    end

    # 6f. VirtIO Balloon
    balloon_dev = virtio.VirtioBalloon.create
    if cfg.enable_balloon
      b_slot = pci_bus.alloc_dev_slot!
      b_bar0 = pci_bus.alloc_mmio32!(8192_u64)
      b_bar4 = pci_bus.alloc_mmio32!(16384_u64)
      b_irq = acpi.pci_prt_gsi(b_slot.to_u64, 0_u64).to_u8
      pci_bus.add_device!(pci.PciDeviceConfig.virtio_modern(
        0_u8, b_slot, 0_u8, "virtio-balloon",
        VIRTIO_DEV_BALLOON.to_u16, 0x00_u8, 0xFF_u8,
        b_bar0, b_bar4, 16384_u64, b_irq, 1_u8, 4_u16
      ))
      b_vslot_id = virtio_slots.size.to_u32
      virtio_slots.push!(VirtioPciSlot.new(
        pci_dev_slot: b_slot, pci_fn: 0_u8, msix_bar_idx: 0_u8,
        bar0_base: b_bar0, bar0_size: 8192_u64,
        bar2_base: 0_u64, bar2_size: 0_u64,
        bar4_base: b_bar4, bar4_size: 16384_u64, irq_line: b_irq,
        kind: VSLOT_BALLOON, index: 0_u64, name: "virtio-balloon".to_string,
        msix_table: pci.MsixTable.create(4_u16, 0_u32, 0x1000_u32)
      ))
      _ = device_bus.register_mmio!("virtio-balloon-msix", b_bar0, 8192_u64, DEV_KIND_MSIX_TABLE, b_vslot_id, 0_u8, true)
      _ = device_bus.register_mmio!("virtio-balloon", b_bar4, 16384_u64, DEV_KIND_VIRTIO_MMIO, b_vslot_id, 4_u8, true)
      device_bus.register_irq_route!("virtio-balloon", b_vslot_id, b_irq.to_u32, 4_u16, pci.pci_bdf(0_u64, b_slot.to_u64, 0_u64).to_u16)
    end

    # 6g. Display & Unified Helios WDDM 2.x GPU (`4859:0201`) vs Legacy VirtIO-VGA + IVSHMEM
    use_helios_wddm = cfg.gpu_driver_mode == "helios-wddm"
    gpu2d_dev = virtio.VirtioGpu2d.create(cfg.fb_width, cfg.fb_height)
    bochs_vbe = fb_shm.BochsVbeDisplay.create(Ffi.null, 0_u64, cfg.fb_width, cfg.fb_height)
    vram_slot_id: UInt32 = 0_u32
    vram_bar0_gpa: UInt64 = 0_u64
    vram_size: UInt64 = 0_u64
    vga_pci_slot: UInt8 = 0_u8
    vga_bar2_gpa: UInt64 = 0_u64
    vga_vslot_idx: UInt64 = 0_u64
    has_vga_vram = false
    helios_gpu_devices = Array[helios_gpu.HeliosGpuDevice].new
    has_helios_gpu = false

    if use_helios_wddm
      vram_size = pci.HELIOS_GPU_BAR0_SIZE
      vga_pci_slot = pci_bus.alloc_dev_slot!
      vram_bar0_gpa = pci_bus.alloc_mmio32!(vram_size)
      vga_bar2_gpa = pci_bus.alloc_mmio32!(pci.HELIOS_GPU_BAR2_SIZE)
      hg_irq = acpi.pci_prt_gsi(vga_pci_slot.to_u64, 0_u64).to_u8
      vram_res = try mem.alloc_vram_slot!(vram_bar0_gpa, vram_size, "helios-gpu-vram")
      _ = try vm.set_user_memory_region!(vram_res.slot_id, 0_u32, vram_res.gpa, vram_res.size, vram_res.userspace_addr)
      vram_slot_id = vram_res.slot_id
      has_vga_vram = true
      bochs_vbe = fb_shm.BochsVbeDisplay.create(vram_res.host_ptr, vram_res.size, cfg.fb_width, cfg.fb_height)

      mut hg_bar4_gpa: UInt64 = 0_u64
      mut hg_shm_size: UInt64 = 0_u64
      mut hg_shm_path = "".to_string
      if cfg.shm_devices.size > 0_u64 && !cfg.shm_devices[0].path.empty? && cfg.shm_devices[0].size_mib > 0_u64
        hg_shm_size = cfg.shm_devices[0].size_mib * 1048576_u64
        hg_bar4_gpa = pci_bus.alloc_mmio64!(hg_shm_size)
        hg_shm_path = cfg.shm_devices[0].path.to_string
      end

      hg_irq_sock = if !cfg.helios_irq_sock_path.empty?
        cfg.helios_irq_sock_path.to_string
      elsif !cfg.ctl_socket_path.empty?
        fspath.join(fspath.dirname(cfg.ctl_socket_path), "#{cfg.vm_id}.helios-irq.sock")
      else
        "".to_string
      end

      mut hg = helios_gpu.HeliosGpuDevice.create(
        cfg.vm_id,
        vga_pci_slot,
        hg_irq,
        vram_bar0_gpa,
        vram_size,
        vga_bar2_gpa,
        hg_bar4_gpa,
        hg_shm_size,
        0_u64,
        cfg.fb_width,
        cfg.fb_height,
        hg_irq_sock,
        hg_shm_path
      )
      hg_rom_gpa = pci_bus.alloc_mmio32!(hg.rom_size)
      hg.rom_gpa = hg_rom_gpa

      pci_bus.add_device!(pci.PciDeviceConfig.helios_gpu(
        vga_pci_slot,
        vram_bar0_gpa,
        vram_size,
        vga_bar2_gpa,
        hg_bar4_gpa,
        hg_shm_size,
        hg_irq,
        0_u8,
        0_u8,
        cfg.helios_gpu_subclass,
        hg_rom_gpa,
        hg.rom_size
      ))

      if hg_shm_size > 0_u64
        mres = try mem.map_external_shm!(hg_shm_path, hg_bar4_gpa, hg_shm_size, false)
        _ = try vm.set_user_memory_region!(mres.slot_id, 0_u32, mres.gpa, mres.size, mres.userspace_addr)
        hg.set_shm_backing!(mres.host_ptr, mres.size, mres.slot_id)
        boot_info.set_shm_device!(hg_bar4_gpa, hg_shm_size, cfg.vsock_cid)
      end

      _ = device_bus.register_pio!("bochs-vbe-dispi", VBE_DISPI_IOPORT_INDEX, 2_u16, DEV_KIND_BOCHS_VBE, 0_u32)
      _ = device_bus.register_pio!("bochs-vga-io", VGA_IOPORT_BASE, 32_u16, DEV_KIND_BOCHS_VBE, 0_u32)
      _ = device_bus.register_mmio!("helios-gpu-bar2", vga_bar2_gpa, pci.HELIOS_GPU_BAR2_SIZE, helios_gpu.DEV_KIND_HELIOS_GPU, 0_u32, 2_u8, true)
      _ = device_bus.register_mmio_disabled("helios-gpu-rom", hg.rom_size, helios_gpu.DEV_KIND_HELIOS_GPU_ROM, 0_u32, pci.PCI_ROM_BAR_INDEX, false)
      device_bus.register_irq_route!(
        "helios-gpu", 0_u32, hg_irq.to_u32, pci.HELIOS_GPU_MSIX_VECTORS,
        pci.pci_bdf(0_u64, vga_pci_slot.to_u64, 0_u64).to_u16
      )
      _ = hg.bind_kvm_ioeventfds!(vm, vga_bar2_gpa)
      helios_gpu_devices.push!(take hg)
      has_helios_gpu = true
    elsif cfg.enable_gpu_2d && cfg.use_q35
      vram_size = 16_u64 * 1048576_u64
      vga_pci_slot = pci_bus.alloc_dev_slot!
      vram_bar0_gpa = pci_bus.alloc_mmio32!(vram_size)
      vga_bar2_gpa = pci_bus.alloc_mmio32!(16384_u64)
      g_bar4 = pci_bus.alloc_mmio32!(16384_u64)
      g_irq = acpi.pci_prt_gsi(vga_pci_slot.to_u64, 0_u64).to_u8
      vram_res = try mem.alloc_vram_slot!(vram_bar0_gpa, vram_size, "bochs-vbe-vram")
      _ = try vm.set_user_memory_region!(vram_res.slot_id, 0_u32, vram_res.gpa, vram_res.size, vram_res.userspace_addr)
      vram_slot_id = vram_res.slot_id
      has_vga_vram = true
      bochs_vbe = fb_shm.BochsVbeDisplay.create(vram_res.host_ptr, vram_res.size, cfg.fb_width, cfg.fb_height)

      pci_bus.add_device!(pci.PciDeviceConfig.virtio_vga(
        vga_pci_slot, vram_bar0_gpa, vram_size, vga_bar2_gpa, g_bar4, g_irq, 0_u8, 0_u8, 4_u16
      ))
      g_vslot_id = virtio_slots.size.to_u32
      vga_vslot_idx = virtio_slots.size
      virtio_slots.push!(VirtioPciSlot.new(
        pci_dev_slot: vga_pci_slot, pci_fn: 0_u8, msix_bar_idx: 2_u8,
        bar0_base: vram_bar0_gpa, bar0_size: vram_size,
        bar2_base: vga_bar2_gpa, bar2_size: 16384_u64,
        bar4_base: g_bar4, bar4_size: 16384_u64, irq_line: g_irq,
        kind: VSLOT_GPU2D, index: 0_u64, name: "virtio-vga".to_string,
        msix_table: pci.MsixTable.create(4_u16, 0x1000_u32, 0x2000_u32)
      ))
      _ = device_bus.register_pio!("bochs-vbe-dispi", VBE_DISPI_IOPORT_INDEX, 2_u16, DEV_KIND_BOCHS_VBE, 0_u32)
      _ = device_bus.register_pio!("bochs-vga-io", VGA_IOPORT_BASE, 32_u16, DEV_KIND_BOCHS_VBE, 0_u32)
      _ = device_bus.register_mmio!("virtio-vga-bar2", vga_bar2_gpa, 16384_u64, DEV_KIND_BOCHS_VBE, g_vslot_id, 2_u8, true)
      _ = device_bus.register_mmio!("virtio-gpu2d", g_bar4, 16384_u64, DEV_KIND_VIRTIO_MMIO, g_vslot_id, 4_u8, true)
      device_bus.register_irq_route!("virtio-vga", g_vslot_id, g_irq.to_u32, 4_u16, pci.pci_bdf(0_u64, vga_pci_slot.to_u64, 0_u64).to_u16)
    elsif cfg.enable_gpu_2d
      g_slot = pci_bus.alloc_dev_slot!
      g_bar0 = pci_bus.alloc_mmio32!(8192_u64)
      g_bar4 = pci_bus.alloc_mmio32!(16384_u64)
      g_irq = acpi.pci_prt_gsi(g_slot.to_u64, 0_u64).to_u8
      pci_bus.add_device!(pci.PciDeviceConfig.virtio_modern(
        0_u8, g_slot, 0_u8, "virtio-gpu2d",
        VIRTIO_DEV_GPU.to_u16, 0x03_u8, 0x00_u8,
        g_bar0, g_bar4, 16384_u64, g_irq, 1_u8, 4_u16
      ))
      g_vslot_id = virtio_slots.size.to_u32
      vga_vslot_idx = virtio_slots.size
      virtio_slots.push!(VirtioPciSlot.new(
        pci_dev_slot: g_slot, pci_fn: 0_u8, msix_bar_idx: 0_u8,
        bar0_base: g_bar0, bar0_size: 8192_u64,
        bar2_base: 0_u64, bar2_size: 0_u64,
        bar4_base: g_bar4, bar4_size: 16384_u64, irq_line: g_irq,
        kind: VSLOT_GPU2D, index: 0_u64, name: "virtio-gpu2d".to_string,
        msix_table: pci.MsixTable.create(4_u16, 0_u32, 0x1000_u32)
      ))
      _ = device_bus.register_mmio!("virtio-gpu2d-msix", g_bar0, 8192_u64, DEV_KIND_MSIX_TABLE, g_vslot_id, 0_u8, true)
      _ = device_bus.register_mmio!("virtio-gpu2d", g_bar4, 16384_u64, DEV_KIND_VIRTIO_MMIO, g_vslot_id, 4_u8, true)
      device_bus.register_irq_route!("virtio-gpu2d", g_vslot_id, g_irq.to_u32, 4_u16, pci.pci_bdf(0_u64, g_slot.to_u64, 0_u64).to_u16)
    end

    # 6h. Generic IVSHMEM Shared-Memory PCI Devices (1AF4:1110 Rev 0x01, BAR0 stub + 64-bit BAR2 MAP_SHARED memslot)
    # In `helios-wddm` mode, shm_devices[0] is unified into BAR4+5 of PCI 4859:0201 instead of 1AF4:1110.
    shm_devices = Array[pci.IvshmemPci].new
    shm_slot_ids = Array[UInt32].new
    shm_mapped = Array[Bool].new
    shm_memslot_active = Array[Bool].new
    si = if use_helios_wddm then 1_u64 else 0_u64 end
    while si < cfg.shm_devices.size
      sspec = cfg.shm_devices[si]
      if !sspec.path.empty? && sspec.size_mib > 0_u64
        shm_bytes = sspec.size_mib * 1048576_u64
        h_slot = pci_bus.alloc_dev_slot!
        h_ctrl = pci_bus.alloc_mmio32!(4096_u64)
        h_shm = pci_bus.alloc_mmio64!(shm_bytes)
        h_irq = acpi.pci_prt_gsi(h_slot.to_u64, 0_u64).to_u8
        s_dev_idx = shm_devices.size.to_u32
        h_dev = pci.IvshmemPci.create(
          h_slot,
          sspec.path,
          h_ctrl,
          h_shm,
          shm_bytes,
          cfg.vsock_cid,
          h_irq,
          sspec.id
        )
        pci_bus.add_device!(h_dev.to_pci_config)
        if s_dev_idx == 0_u32
          boot_info.set_shm_device!(h_shm, h_dev.shm_size, cfg.vsock_cid)
        end
        _ = device_bus.register_mmio!("hyperion-ivshmem-#{s_dev_idx}", h_ctrl, IVSHMEM_BAR0_SIZE, DEV_KIND_IVSHMEM, s_dev_idx, 0_u8, true)
        device_bus.register_irq_route!("hyperion-ivshmem-#{s_dev_idx}", s_dev_idx, h_irq.to_u32, 0_u16, pci.pci_bdf(0_u64, h_slot.to_u64, 0_u64).to_u16)
        # Map existing external SHM file as MAP_SHARED KVM memslot (NEVER O_TRUNC!)
        # Fail cleanly instead of silently exposing an unbacked IVSHMEM BAR2 to the guest.
        mres = try mem.map_external_shm!(sspec.path, h_shm, h_dev.shm_size, false)
        _ = try vm.set_user_memory_region!(mres.slot_id, 0_u32, mres.gpa, mres.size, mres.userspace_addr)
        mapped_id = mres.slot_id
        is_mapped = true
        shm_devices.push!(take h_dev)
        shm_slot_ids.push!(mapped_id)
        shm_mapped.push!(is_mapped)
        shm_memslot_active.push!(is_mapped)
      end
      si += 1_u64
    end

    # 6i. VirtIO-Vsock PCI Device (1AF4:1053) + /dev/vhost-vsock when CID >= 3
    vsock_devices = Array[vhost.VirtioVsockPci].new
    vsock_pci_slot: UInt8 = 0_u8
    vsock_bar4_gpa: UInt64 = 0_u64
    vsock_irq_line: UInt8 = 0_u8
    if cfg.vsock_cid >= 3_u32
      vdev = match vhost.VirtioVsockPci.open(cfg.vsock_cid)
        when Ok(v) then v
        when Err(_) then vhost.VirtioVsockPci.create_offline(cfg.vsock_cid)
      end
      vsock_pci_slot = pci_bus.alloc_dev_slot!
      vs_bar0 = pci_bus.alloc_mmio32!(8192_u64)
      vsock_bar4_gpa = pci_bus.alloc_mmio32!(16384_u64)
      vsock_irq_line = acpi.pci_prt_gsi(vsock_pci_slot.to_u64, 0_u64).to_u8
      pci_bus.add_device!(pci.PciDeviceConfig.virtio_vsock(
        vsock_pci_slot, vs_bar0, vsock_bar4_gpa, vsock_irq_line, 0_u8, 0_u8, 4_u16
      ))
      vs_vslot_id = virtio_slots.size.to_u32
      virtio_slots.push!(VirtioPciSlot.new(
        pci_dev_slot: vsock_pci_slot, pci_fn: 0_u8, msix_bar_idx: 0_u8,
        bar0_base: vs_bar0, bar0_size: 8192_u64,
        bar2_base: 0_u64, bar2_size: 0_u64,
        bar4_base: vsock_bar4_gpa, bar4_size: 16384_u64, irq_line: vsock_irq_line,
        kind: VSLOT_VSOCK, index: 0_u64, name: "virtio-vsock".to_string,
        msix_table: pci.MsixTable.create(4_u16, 0_u32, 0x1000_u32)
      ))
      _ = device_bus.register_mmio!("virtio-vsock-msix", vs_bar0, 8192_u64, DEV_KIND_MSIX_TABLE, vs_vslot_id, 0_u8, true)
      _ = device_bus.register_mmio!("virtio-vsock", vsock_bar4_gpa, 16384_u64, DEV_KIND_VIRTIO_VSOCK, vs_vslot_id, 4_u8, true)
      device_bus.register_irq_route!("virtio-vsock", vs_vslot_id, vsock_irq_line.to_u32, 4_u16, pci.pci_bdf(0_u64, vsock_pci_slot.to_u64, 0_u64).to_u16)
      vsock_devices.push!(take vdev)
    end

    # 6j. Intel ICH9 HD Audio Controller (8086:293E) + generic HAU0 SHM ring
    hda_devices = Array[hda.HdaController].new
    hda_pci_slot: UInt8 = 0_u8
    hda_irq_line: UInt8 = 0_u8
    if cfg.enable_audio
      hda_pci_slot = pci_bus.alloc_dev_slot!
      hda_bar0 = pci_bus.alloc_mmio32!(hda.HDA_MMIO_SIZE)
      hda_irq_line = acpi.pci_prt_gsi(hda_pci_slot.to_u64, 0_u64).to_u8
      pci_bus.add_device!(pci.PciDeviceConfig.ich9_hda(hda_pci_slot, hda_bar0, hda_irq_line))
      hda_dev = hda.HdaController.create(hda_bar0, cfg.audio_shm_path)
      _ = device_bus.register_mmio!("ich9-hda", hda_bar0, hda.HDA_MMIO_SIZE, DEV_KIND_HDA, 0_u32, 0_u8, true)
      device_bus.register_irq_route!("ich9-hda", 0_u32, hda_irq_line.to_u32, 0_u16, pci.pci_bdf(0_u64, hda_pci_slot.to_u64, 0_u64).to_u16)
      hda_devices.push!(take hda_dev)
    end

    # 6k. PCIe xHCI 1.2 USB 3.0 Controller (1B36:000D) + `usbredir` 0.7 Unix Socket Server
    xhci_devices = Array[xhci.XhciController].new
    xhci_pci_slot: UInt8 = 0_u8
    xhci_irq_line: UInt8 = 0_u8
    xhci_msix_table = pci.MsixTable.create(4_u16, 0x3000_u64, 0x3800_u64)
    if cfg.enable_xhci || cfg.usb_redir_sockets.size > 0_u64
      xhci_pci_slot = pci_bus.alloc_dev_slot!
      xhci_bar0 = pci_bus.alloc_mmio32!(xhci.XHCI_MMIO_SIZE)
      xhci_irq_line = acpi.pci_prt_gsi(xhci_pci_slot.to_u64, 0_u64).to_u8
      pci_bus.add_device!(pci.PciDeviceConfig.xhci(xhci_pci_slot, xhci_bar0, xhci_irq_line, 0_u8, 0_u8, 4_u16))
      xhci_dev = xhci.XhciController.create_with_usbredir(xhci_bar0, 16_u8, 8_u8, cfg.usb_redir_sockets)
      _ = device_bus.register_mmio!("qemu-xhci", xhci_bar0, xhci.XHCI_MMIO_SIZE, DEV_KIND_XHCI, 0_u32, 0_u8, true)
      device_bus.register_irq_route!("qemu-xhci", 0_u32, xhci_irq_line.to_u32, 4_u16, pci.pci_bdf(0_u64, xhci_pci_slot.to_u64, 0_u64).to_u16)
      xhci_devices.push!(take xhci_dev)
    end

    # 7. Populate OVMF fw_cfg tables (E820, ACPI/table-loader, SMBIOS, 64-bit PCI aperture, bootorder)
    fw_cfg = firmware.FwCfg.create(vcpu_count, vcpu_count, mem.low_ram_size, cfg.serial_stdout)
    boot.populate_fw_cfg!(
      mut fw_cfg,
      mem.low_ram_size,
      mem.high_ram_size,
      acpi_cfg,
      smbios_tables,
      65536_u64,
      ""
    )

    vcpu_tids = Array[Int64].new
    ti = 0_u64
    while ti < vcpus.size
      vcpu_tids.push!(0)
      ti += 1_u64
    end

    gsi_levels = Array[Bool].new
    gi = 0_u64
    while gi < 24_u64
      gsi_levels.push!(false)
      gi += 1_u64
    end

    boot_ring = try obs.BootRingBuffer.create(65536_u64)
    exit_profiler = obs.VmExitProfiler.create
    hbus_regions = Array[hbus.LiveHBusRegion].new
    if cfg.enable_hyperbus
      hb_layout = try hbus.HBusMemfdLayout.compute(1_u64, 64_u64, 4096_u64, 4_u64, 65536_u64)
      hb_caps = hbus.HBUS_CAP_CONTROL | hbus.HBUS_CAP_INTROSPECT | hbus.HBUS_CAP_QUIESCE
      hb_reg = try hbus.LiveHBusRegion.create(hb_layout, hb_caps, 128_u64)
      init_snap = hbus.TelemetrySnapshot.new(
        seq: 0_u64,
        session_epoch: 1_u64,
        host_monotonic_ns: Clock.monotonic_ns.to_u64,
        guest_uptime_ns: 0_u64,
        cpu_pressure_avg10_ppm: 0_u32,
        mem_pressure_avg10_ppm: 0_u32,
        io_pressure_avg10_ppm: 0_u32,
        active_windows: cfg.vcpus,
        vcpu_steal_ns: 0_u64,
        guest_free_mem_kb: cfg.ram_mib * 1024_u64,
        quiesce_state: 0_u32,
        vsock_fallback_active: false
      )
      _ = try hb_reg.publish_telemetry!(init_snap)
      hbus_regions.push!(take hb_reg)
    end

    vm_obj = VirtualMachine.new(
      config: take cfg,
      state: VmRunState::Created,
      stats: VmStats.zero,
      caps: caps,
      sys: take sys,
      vm: take vm,
      mem: take mem,
      vcpus: take vcpus,
      vcpu_thread_ids: take vcpu_tids,
      pci_bus: take pci_bus,
      device_bus: take device_bus,
      acpi_cfg: acpi_cfg,
      acpi_tables: take acpi_tables,
      smbios_tables: take smbios_tables,
      fw_cfg: take fw_cfg,
      pflash_devices: Array[pflash.PflashCfi01].new,
      hpet: take hpet_dev,
      ahci_devices: take ahci_devices,
      ahci_pci_slot: ahci_pci_slot,
      ahci_pci_fn: ahci_pci_fn,
      ahci_irq_line: ahci_irq_line,
      hda_devices: take hda_devices,
      hda_pci_slot: hda_pci_slot,
      hda_irq_line: hda_irq_line,
      xhci_devices: take xhci_devices,
      xhci_pci_slot: xhci_pci_slot,
      xhci_irq_line: xhci_irq_line,
      xhci_msix_table: take xhci_msix_table,
      serial: take serial,
      cmos: take cmos,
      ps2: take ps2,
      fast_a20: take fast_a20,
      reset_ctrl: take reset_ctrl,
      acpi_pm: take acpi_pm,
      boot_info: take boot_info,
      framebuffer: take framebuffer,
      bochs_vbe: take bochs_vbe,
      hfb0_devices: take hfb0_devices,
      vram_slot_id: vram_slot_id,
      vram_bar0_gpa: vram_bar0_gpa,
      vram_size: vram_size,
      vga_pci_slot: vga_pci_slot,
      vga_bar2_gpa: vga_bar2_gpa,
      vga_vslot_idx: vga_vslot_idx,
      has_vga_vram: has_vga_vram,
      vram_memslot_active: has_vga_vram,
      helios_gpu_devices: take helios_gpu_devices,
      has_helios_gpu: has_helios_gpu,
      tpm: take tpm_dev,
      shm_devices: take shm_devices,
      shm_slot_ids: take shm_slot_ids,
      shm_mapped: take shm_mapped,
      shm_memslot_active: take shm_memslot_active,
      vsock_devices: take vsock_devices,
      vsock_pci_slot: vsock_pci_slot,
      vsock_bar4_gpa: vsock_bar4_gpa,
      vsock_irq_line: vsock_irq_line,
      vsock_ioeventfd_bound: false,
      vsock_ioeventfd_gpa: 0_u64,
      blk_devices: take blk_devices,
      disk_attachments: take disk_attachments,
      net_devices: take net_devices,
      channel: take channel,
      rng_devices: take rng_devices,
      input: take input_dev,
      input_kbd: take input_kbd,
      balloon: take balloon_dev,
      gpu2d: take gpu2d_dev,
      virtio_slots: take virtio_slots,
      pci_gsi_level: take gsi_levels,
      last_hfb0_seq: 0_u64,
      io_wake_fd: -1_i32,
      defer_blk_io: false,
      pending_blk_io_q: Array[virtio.PendingBlkIo].new,
      pending_ahci_io_q: Array[ahci.PendingAhciIo].new,
      uefi_booted: false,
      vcpus_drained: true,
      last_error: "".to_string,
      exit_profiler: exit_profiler,
      boot_ring: boot_ring,
      debug: debug_trace.DebugTracer.create,
      hbus_regions: take hbus_regions
    )
    vm_obj.refresh_fw_cfg_bootorder!
    Ok(vm_obj)
  end

  pub def hbus_active? -> Bool
    @hbus_regions.size > 0_u64 && @hbus_regions[0].mapped?
  end

  pub def hbus_raw_fd -> Int32
    return -1_i32 if @hbus_regions.size == 0_u64
    @hbus_regions[0].raw_fd
  end

  pub def hbus_layout -> Option[hbus.HBusMemfdLayout]
    return None if @hbus_regions.size == 0_u64
    Some(@hbus_regions[0].layout)
  end

  pub def publish_live_telemetry! -> Result[UInt64, String]
    return Err("HyperBus is not enabled on this VM") if @hbus_regions.size == 0_u64
    ts = hbus.TelemetrySnapshot.new(
      seq: 0_u64,
      session_epoch: @hbus_regions[0].layout.session_epoch,
      host_monotonic_ns: Clock.monotonic_ns.to_u64,
      guest_uptime_ns: @stats.exits_total,
      cpu_pressure_avg10_ppm: 0_u32,
      mem_pressure_avg10_ppm: 0_u32,
      io_pressure_avg10_ppm: 0_u32,
      active_windows: @config.vcpus,
      vcpu_steal_ns: @exit_profiler.total_latency_ns,
      guest_free_mem_kb: @config.ram_mib * 1024_u64,
      quiesce_state: 0_u32,
      vsock_fallback_active: false
    )
    @hbus_regions[0].publish_telemetry!(ts)
  end

  pub def capture_live_snapshot!(snap_id: StrView, out_path: StrView) -> Result[String, String]
    t0 = Clock.monotonic_ns
    vm_hash = snap.fnv1a_64(@config.vm_id.as_bytes.to_array, 0_u64)
    mut s = snap.VmSnapshot.new_empty(snap_id, vm_hash, t0.to_u64)
    s.crash_consistent_ok = true

    vi = 0_u64
    while vi < @vcpus.size
      regs = try @vcpus[vi].get_regs
      sregs = try @vcpus[vi].get_sregs
      mp = @vcpus[vi].get_mp_state.unwrap_or(0_u32)
      vs = snap.VcpuSnapshotState.from_kvm(vi.to_u32, regs, sregs, mp)
      s.add_vcpu!(vs)
      vi += 1_u64
    end

    # Capture persistent early-boot serial ring buffer as a device state section
    ring_str = @boot_ring.snapshot_string
    ring_bytes = Array[UInt8].new
    ri = 0
    while ri < ring_str.byte_len
      ring_bytes.push!(ring_str[ri])
      ri += 1
    end
    _ = try s.devices.register!("serial-boot-ring", "obs.boot_ring", 1_u32, ring_bytes)

    # Capture ALL non-zero 4 KiB RAM pages via fast bulk sparse scanner
    ram_bytes = try s.capture_sparse_ram!(@mem, 0_u64)
    written = try s.save_to_file!(out_path)
    dt_ns = Clock.monotonic_ns - t0
    capture_us = if dt_ns > 0 then (dt_ns / 1000).to_u64 else 0_u64 end
    Ok("{\"snapshot_id\":\"#{snap_id}\",\"path\":\"#{out_path}\",\"bytes\":#{written},\"vcpus\":#{@vcpus.size},\"ram_bytes\":#{ram_bytes},\"capture_us\":#{capture_us}}")
  end

  pub def restore_live_snapshot!(snap_path: StrView) -> Result[String, String]
    t0 = Clock.monotonic_ns
    s = try snap.load_snapshot_from_file(snap_path)
    if s.vcpus.size > @vcpus.size
      return Err("snapshot has #{s.vcpus.size} vCPUs but target VM only has #{@vcpus.size}")
    end

    # 1. Restore all sparse RAM regions directly into live KVM guest memory
    ram_bytes = try s.restore_ram_into!(mut @mem)

    # 2. Restore full KVM vCPU sregs, regs, and mp_state
    vi = 0_u64
    while vi < s.vcpus.size
      vs = s.vcpus[vi]
      _ = try @vcpus[vi].set_sregs(vs.to_kvm_sregs)
      _ = try @vcpus[vi].set_regs(vs.to_kvm_regs)
      _ = @vcpus[vi].set_mp_state(vs.mp_state)
      @vcpus[vi].set_immediate_exit!(false)
      vi += 1_u64
    end

    # 3. Restore early-boot serial ring buffer if present
    match s.devices.find("serial-boot-ring")
      when Some(dev)
        @boot_ring.clear!
        bi = 0_u64
        while bi < dev.payload.size
          @boot_ring.write_byte!(dev.payload[bi])
          bi += 1_u64
        end
      when None then nil
    end

    # 4. Post-restore hygiene: bump HyperBus session_epoch if active & clear ACPI poweroff latch
    if @hbus_regions.size > 0_u64
      @hbus_regions[0].layout.session_epoch += 1_u64
      _ = publish_live_telemetry!
    end
    @acpi_pm = devices.AcpiPm.create
    @state = VmRunState::Running

    dt_ns = Clock.monotonic_ns - t0
    restore_us = if dt_ns > 0 then (dt_ns / 1000).to_u64 else 0_u64 end
    Ok("{\"snapshot_id\":\"#{s.snapshot_id}\",\"path\":\"#{snap_path}\",\"vcpus\":#{s.vcpus.size},\"ram_bytes\":#{ram_bytes},\"restore_us\":#{restore_us}}")
  end

  pub def virtio_mem_span -> virtio.VirtioMemSpan
    low_opt = @mem.slot_at(0_u64)
    return virtio.VirtioMemSpan.empty if low_opt.none?
    low = low_opt
    high_opt = @mem.slot_at(1_u64)
    if high_opt.some?
      hi = high_opt
      if hi.ram?
        return virtio.VirtioMemSpan.from_dual(low.host_ptr, low.gpa, low.size, hi.host_ptr, hi.gpa, hi.size)
      end
    end
    virtio.VirtioMemSpan.from_raw(low.host_ptr, low.gpa, low.size)
  end

  pub def low_ram_span -> virtio.VirtioMemSpan
    virtio_mem_span
  end

  def ofw_path_for_attachment(att: DiskAttachment) -> String
    if att.is_ahci
      s_hex = hex_lower_u8(att.ahci_pci_slot)
      if att.ahci_pci_fn > 0_u8
        "/pci@i0cf8/pci8086,2922@#{s_hex},#{att.ahci_pci_fn}/drive@#{att.ahci_port}/disk@0"
      else
        "/pci@i0cf8/pci8086,2922@#{s_hex}/drive@#{att.ahci_port}/disk@0"
      end
    else
      s_hex = hex_lower_u8(att.blk_pci_slot)
      "/pci@i0cf8/scsi@#{s_hex}/disk@0,0"
    end
  end

  pub def build_fw_cfg_bootorder -> String
    cd_first = @config.boot_once == "cdrom"
    if !cd_first && @config.boot_once.empty? && @config.boot_order.size > 0_u64
      if @config.boot_order[0] == "cdrom"
        cd_first = true
      end
    end
    mut sb = String.new
    # Pass 1: primary boot category
    i = 0_u64
    while i < @disk_attachments.size
      att = @disk_attachments[i]
      if (cd_first && att.removable) || (!cd_first && !att.removable)
        sb << ofw_path_for_attachment(att)
        sb << "\n"
      end
      i += 1_u64
    end
    # Pass 2: secondary boot category
    i = 0_u64
    while i < @disk_attachments.size
      att = @disk_attachments[i]
      if (cd_first && !att.removable) || (!cd_first && att.removable)
        sb << ofw_path_for_attachment(att)
        sb << "\n"
      end
      i += 1_u64
    end
    sb
  end

  pub def refresh_fw_cfg_bootorder!
    bo = build_fw_cfg_bootorder
    if !bo.empty?
      _ = @fw_cfg.set_bootorder!(bo)
    end
  end

  pub def boot_linux!(kernel_path: StrView, cmdline: StrView, initrd_path: StrView = "") -> Result[boot.LinuxBootResult, String]
    if @vcpus.size == 0_u64
      return Err("no vCPUs created")
    end
    res = try boot.load_linux_bzimage!(
      mut @mem,
      mut @vcpus[0],
      kernel_path,
      cmdline,
      initrd_path,
      @acpi_tables.rsdp_gpa
    )
    @state = VmRunState::Running
    Ok(res)
  end

  pub def boot_iso!(iso_path: StrView, cmdline: StrView) -> Result[boot.LinuxBootResult, String]
    if @vcpus.size == 0_u64
      return Err("no vCPUs created")
    end
    res = try boot.load_linux_from_iso!(
      mut @mem,
      mut @vcpus[0],
      iso_path,
      cmdline,
      @acpi_tables.rsdp_gpa
    )
    @state = VmRunState::Running
    Ok(res)
  end

  pub def boot_uefi!(code_path: StrView, vars_path: StrView = "") -> Result[boot.UefiLoadResult, String]
    if @vcpus.size == 0_u64
      return Err("no vCPUs created")
    end
    bo = build_fw_cfg_bootorder
    # Pass empty vars_path so PflashCfi01 is owned directly by @pflash_devices (no Option move/copy)
    res = try boot.load_uefi_with_pflash!(
      mut @vm,
      mut @mem,
      mut @vcpus[0],
      code_path,
      "",
      @acpi_cfg,
      @acpi_tables,
      @smbios_tables,
      mut @fw_cfg,
      mut @boot_info,
      65536_u64,
      bo,
      false
    )
    vars_gpa = 0_u64
    vars_size = 0_u64
    if !vars_path.empty?
      pf = try pflash.PflashCfi01.open(0_u64, vars_path, false)
      vars_size = memory.align_up_4k(pf.size)
      if res.code_size + vars_size > 67_108_864_u64
        pf.close!
        return Err("UEFI CODE + VARS exceeds 64 MiB ceiling")
      end
      vars_gpa = boot.uefi_vars_base(res.code_size, vars_size)
      pf.base_gpa = vars_gpa
      if @pflash_devices.size > 0_u64
        @pflash_devices[0].close!
        @pflash_devices[0] = take pf
      else
        @pflash_devices.push!(take pf)
      end
      _ = @device_bus.register_mmio!("ovmf-vars-pflash", vars_gpa, vars_size, DEV_KIND_PFLASH, 0_u32, 0_u8, true)
      @boot_info.set_boot_blob!(
        "hyperion.boot=uefi;code_gpa=#{res.code_gpa};code_size=#{res.code_size};vars_gpa=#{vars_gpa};vars_size=#{vars_size};rsdp=#{@acpi_tables.rsdp_gpa};smbios=#{@smbios_tables.entry_gpa}"
      )
    end
    @uefi_booted = true
    @state = VmRunState::Running
    Ok(boot.UefiLoadResult.new(
      code_gpa: res.code_gpa,
      code_size: res.code_size,
      vars_gpa: vars_gpa,
      vars_size: vars_size,
      reset_vector_linear: res.reset_vector_linear
    ))
  end

  pub def setup_real_mode_at!(cs_selector: UInt16, ip: UInt64, sp: UInt64 = 0x7C00_u64) -> Result[Unit, String]
    if @vcpus.size == 0_u64
      return Err("no vCPUs created")
    end
    x86_cpu.setup_real_mode_at!(mut @vcpus[0], cs_selector, ip, sp)
  end

  pub def setup_long_mode_64!(
    entry_rip: UInt64,
    stack_rsp: UInt64,
    pml4_gpa: UInt64 = 0x9000_u64,
    gdt_gpa: UInt64 = 0x0500_u64,
    map_gib: UInt64 = 4_u64,
    rsi: UInt64 = 0_u64
  ) -> Result[Unit, String]
    setup_long_mode_64_vcpu!(0_u64, entry_rip, stack_rsp, pml4_gpa, gdt_gpa, map_gib, rsi)
  end

  pub def setup_long_mode_64_vcpu!(
    vcpu_idx: UInt64,
    entry_rip: UInt64,
    stack_rsp: UInt64,
    pml4_gpa: UInt64 = 0x9000_u64,
    gdt_gpa: UInt64 = 0x0500_u64,
    map_gib: UInt64 = 4_u64,
    rsi: UInt64 = 0_u64
  ) -> Result[Unit, String]
    if vcpu_idx >= @vcpus.size
      return Err("vCPU index #{vcpu_idx} out of bounds")
    end
    x86_cpu.setup_long_mode_64!(mut @vcpus[vcpu_idx], mut @mem, entry_rip, stack_rsp, pml4_gpa, gdt_gpa, map_gib, rsi)
  end

  # ==========================================================================
  # Pluggable Custom PCI & Accelerator Device Registration
  # ==========================================================================

  pub def register_custom_pci_device!(
    desc: pci.DeviceDescriptor,
    magic: UInt32 = 0x48594456_u32,
    version: UInt32 = 0x00010000_u32,
    kind: UInt32 = DEV_KIND_CUSTOM
  ) -> Result[pci.RegisteredPciDevice, String]
    reg = @pci_bus.register_custom_device!(desc)
    if reg.bar0_size > 0_u64
      _ = try @device_bus.register_custom_mmio_device!(
        reg.name,
        reg.bar0_gpa,
        reg.bar0_size,
        magic,
        version,
        kind,
        reg.irq_line.to_u32,
        reg.msix_vectors,
        reg.bdf
      )
    end
    Ok(reg)
  end

  pub def register_accel_device!(profile: pci.PciAccelDevice) -> Result[pci.RegisteredPciDevice, String]
    reg = @pci_bus.register_accel_device!(profile)
    magic = PCI_ACCEL_MAGIC
    ver = PCI_ACCEL_VERSION
    if reg.bar0_size > 0_u64
      _ = try @device_bus.register_custom_mmio_device!(
        reg.name,
        reg.bar0_gpa,
        reg.bar0_size,
        magic,
        ver,
        DEV_KIND_CUSTOM_GPU,
        reg.irq_line.to_u32,
        reg.msix_vectors,
        reg.bdf
      )
    end
    Ok(reg)
  end

  # ==========================================================================
  # Dynamic PCIe BAR Relocation & Level-Triggered Wire-OR PCI INTx
  # ==========================================================================

  pub def apply_pci_bar_changes!
    return unless @pci_bus.has_bar_changes?
    changes = @pci_bus.take_bar_changes!
    ci = 0_u64
    while ci < changes.size
      ch = changes[ci]
      # 1. ICH9 AHCI BAR5 (ABAR)
      if @ahci_devices.size > 0_u64 && ch.dev_slot == @ahci_pci_slot && ch.fn_num == @ahci_pci_fn && ch.bar_index == 5_u8
        _ = @device_bus.relocate_mmio_u32!(DEV_KIND_AHCI, 0_u32, 5_u8, ch.new_base, ch.mem_enabled)
        if ch.new_base != 0_u64
          @ahci_devices[0].set_base_gpa!(ch.new_base)
        end
        ci += 1_u64
        next
      end

      # 1b. Intel ICH9 HD Audio BAR0 (16 KiB MMIO)
      if @hda_devices.size > 0_u64 && ch.dev_slot == @hda_pci_slot && ch.fn_num == 0_u8 && ch.bar_index == 0_u8
        _ = @device_bus.relocate_mmio_u32!(DEV_KIND_HDA, 0_u32, 0_u8, ch.new_base, ch.mem_enabled)
        if ch.new_base != 0_u64
          @hda_devices[0].set_base_gpa!(ch.new_base)
        end
        ci += 1_u64
        next
      end

      # 1c. PCIe xHCI 1.2 BAR0 (16 KiB 64-bit MMIO + MSI-X)
      if @xhci_devices.size > 0_u64 && ch.dev_slot == @xhci_pci_slot && ch.fn_num == 0_u8 && ch.bar_index == 0_u8
        _ = @device_bus.relocate_mmio_u32!(DEV_KIND_XHCI, 0_u32, 0_u8, ch.new_base, ch.mem_enabled)
        if ch.new_base != 0_u64
          @xhci_devices[0].set_base_gpa!(ch.new_base)
        end
        ci += 1_u64
        next
      end

      # 2. IVSHMEM Shared-Memory PCI Devices (BAR0 stub + BAR2 64-bit MAP_SHARED KVM memslot)
      handled_shm = false
      hi = 0_u64
      while hi < @shm_devices.size
        if ch.dev_slot == @shm_devices[hi].dev_slot && ch.fn_num == 0_u8
          if ch.bar_index == 0_u8
            _ = @device_bus.relocate_mmio_u32!(DEV_KIND_IVSHMEM, hi.to_u32, 0_u8, ch.new_base, ch.mem_enabled)
            if ch.new_base != 0_u64
              @shm_devices[hi].set_ctrl_gpa!(ch.new_base)
            end
          elsif ch.bar_index == 2_u8
            if ch.new_base != 0_u64
              @shm_devices[hi].set_shm_gpa!(ch.new_base)
            end
            if hi < @shm_mapped.size && @shm_mapped[hi] && hi < @shm_slot_ids.size
              sid = @shm_slot_ids[hi]
              s_opt = @mem.slot_by_id(sid)
              if s_opt.some?
                slot = s_opt
                en = ch.mem_enabled && ch.new_base != 0_u64
                if hi < @shm_memslot_active.size && @shm_memslot_active[hi]
                  _ = @vm.set_user_memory_region!(sid, 0_u32, 0_u64, 0_u64, slot.userspace_addr)
                  @shm_memslot_active[hi] = false
                end
                if ch.new_base != 0_u64
                  _ = @mem.relocate_slot!(sid, ch.new_base)
                end
                if en
                  mres = @vm.set_user_memory_region!(sid, 0_u32, ch.new_base, slot.size, slot.userspace_addr)
                  if mres.ok? && hi < @shm_memslot_active.size
                    @shm_memslot_active[hi] = true
                  end
                end
              end
            end
          end
          handled_shm = true
          break
        end
        hi += 1_u64
      end
      if handled_shm
        ci += 1_u64
        next
      end

      # 2b. Unified Helios WDDM 2.x GPU (4859:0201): BAR0 VRAM, BAR2 Bochs/MSI-X/KMD + ioeventfd, BAR4+5 SHM, ROM BAR 0x30
      if @has_helios_gpu && @helios_gpu_devices.size > 0_u64 && ch.dev_slot == @helios_gpu_devices[0].pci_slot && ch.fn_num == 0_u8
        @debug.record!("helios-gpu", "bar_reloc", ch.bar_index.to_u64, ch.new_base, if ch.mem_enabled then 1_u64 else 0_u64 end)
        if ch.bar_index == 0_u8
          s_opt = @mem.slot_by_id(@vram_slot_id)
          if s_opt.some?
            slot = s_opt
            en = ch.mem_enabled && ch.new_base != 0_u64
            if @vram_memslot_active
              _ = @vm.set_user_memory_region!(@vram_slot_id, 0_u32, 0_u64, 0_u64, slot.userspace_addr)
              @vram_memslot_active = false
            end
            if ch.new_base != 0_u64
              _ = @mem.relocate_slot!(@vram_slot_id, ch.new_base)
              @vram_bar0_gpa = ch.new_base
              @helios_gpu_devices[0].bar0_gpa = ch.new_base
            end
            if en
              vres = @vm.set_user_memory_region!(@vram_slot_id, 0_u32, ch.new_base, slot.size, slot.userspace_addr)
              if vres.ok?
                @vram_memslot_active = true
              end
            end
          end
          ci += 1_u64
          next
        elsif ch.bar_index == 2_u8
          _ = @device_bus.relocate_mmio_u32!(helios_gpu.DEV_KIND_HELIOS_GPU, 0_u32, 2_u8, ch.new_base, ch.mem_enabled)
          if ch.new_base != 0_u64
            @vga_bar2_gpa = ch.new_base
            @helios_gpu_devices[0].bar2_gpa = ch.new_base
          end
          if ch.mem_enabled && ch.new_base != 0_u64
            _ = @helios_gpu_devices[0].bind_kvm_ioeventfds!(@vm, ch.new_base)
          else
            @helios_gpu_devices[0].unbind_kvm_ioeventfds!(@vm)
          end
          ci += 1_u64
          next
        elsif ch.bar_index == 4_u8
          if ch.new_base != 0_u64
            @helios_gpu_devices[0].bar4_gpa = ch.new_base
          end
          if @helios_gpu_devices[0].shm_mapped
            sid = @helios_gpu_devices[0].shm_slot_id
            s_opt = @mem.slot_by_id(sid)
            if s_opt.some?
              slot = s_opt
              en = ch.mem_enabled && ch.new_base != 0_u64
              if @helios_gpu_devices[0].shm_memslot_active
                _ = @vm.set_user_memory_region!(sid, 0_u32, 0_u64, 0_u64, slot.userspace_addr)
                @helios_gpu_devices[0].shm_memslot_active = false
              end
              if ch.new_base != 0_u64
                _ = @mem.relocate_slot!(sid, ch.new_base)
              end
              if en
                mres = @vm.set_user_memory_region!(sid, 0_u32, ch.new_base, slot.size, slot.userspace_addr)
                if mres.ok?
                  @helios_gpu_devices[0].shm_memslot_active = true
                end
              end
            end
          end
          ci += 1_u64
          next
        elsif ch.bar_index == pci.PCI_ROM_BAR_INDEX
          _ = @device_bus.relocate_mmio_u32!(helios_gpu.DEV_KIND_HELIOS_GPU_ROM, 0_u32, pci.PCI_ROM_BAR_INDEX, ch.new_base, ch.mem_enabled)
          if ch.new_base != 0_u64
            @helios_gpu_devices[0].rom_gpa = ch.new_base
          end
          ci += 1_u64
          next
        end
      end

      # 3. VirtIO-VGA BAR0 (Linear VRAM KVM memslot), BAR2 (Bochs-VBE + MSI-X), BAR4 (VirtIO GPU)
      if @has_vga_vram && ch.dev_slot == @vga_pci_slot && ch.fn_num == 0_u8
        @debug.record!("virtio-vga", "bar_reloc", ch.bar_index.to_u64, ch.new_base, if ch.mem_enabled then 1_u64 else 0_u64 end)
        if ch.bar_index == 0_u8
          s_opt = @mem.slot_by_id(@vram_slot_id)
          if s_opt.some?
            slot = s_opt
            en = ch.mem_enabled && ch.new_base != 0_u64
            if @vram_memslot_active
              _ = @vm.set_user_memory_region!(@vram_slot_id, 0_u32, 0_u64, 0_u64, slot.userspace_addr)
              @vram_memslot_active = false
            end
            if ch.new_base != 0_u64
              _ = @mem.relocate_slot!(@vram_slot_id, ch.new_base)
              @vram_bar0_gpa = ch.new_base
              if @vga_vslot_idx < @virtio_slots.size
                @virtio_slots[@vga_vslot_idx].bar0_base = ch.new_base
              end
            end
            if en
              vres = @vm.set_user_memory_region!(@vram_slot_id, 0_u32, ch.new_base, slot.size, slot.userspace_addr)
              if vres.ok?
                @vram_memslot_active = true
              end
            end
          end
          ci += 1_u64
          next
        elsif ch.bar_index == 2_u8
          _ = @device_bus.relocate_mmio_u32!(DEV_KIND_BOCHS_VBE, @vga_vslot_idx.to_u32, 2_u8, ch.new_base, ch.mem_enabled)
          if ch.new_base != 0_u64
            @vga_bar2_gpa = ch.new_base
            if @vga_vslot_idx < @virtio_slots.size
              @virtio_slots[@vga_vslot_idx].bar2_base = ch.new_base
            end
          end
          ci += 1_u64
          next
        elsif ch.bar_index == 4_u8
          _ = @device_bus.relocate_mmio_u32!(DEV_KIND_VIRTIO_MMIO, @vga_vslot_idx.to_u32, 4_u8, ch.new_base, ch.mem_enabled)
          if ch.new_base != 0_u64 && @vga_vslot_idx < @virtio_slots.size
            @virtio_slots[@vga_vslot_idx].bar4_base = ch.new_base
          end
          ci += 1_u64
          next
        end
      end

      # 4. All VirtIO 1.2 Modern PCI Devices (BAR0 MSI-X, BAR4 VirtIO/Vsock MMIO)
      si = 0_u64
      while si < @virtio_slots.size
        if @virtio_slots[si].pci_dev_slot == ch.dev_slot && @virtio_slots[si].pci_fn == ch.fn_num
          @debug.record!(@virtio_slots[si].name, "bar_reloc", ch.bar_index.to_u64, ch.new_base, if ch.mem_enabled then 1_u64 else 0_u64 end)
          if ch.bar_index == 0_u8
            _ = @device_bus.relocate_mmio_u32!(DEV_KIND_MSIX_TABLE, si.to_u32, 0_u8, ch.new_base, ch.mem_enabled)
            if ch.new_base != 0_u64
              @virtio_slots[si].bar0_base = ch.new_base
            end
          elsif ch.bar_index == 4_u8
            dkind = if @virtio_slots[si].kind == VSLOT_VSOCK then DEV_KIND_VIRTIO_VSOCK else DEV_KIND_VIRTIO_MMIO end
            _ = @device_bus.relocate_mmio_u32!(dkind, si.to_u32, 4_u8, ch.new_base, ch.mem_enabled)
            if ch.new_base != 0_u64
              @virtio_slots[si].bar4_base = ch.new_base
              if @virtio_slots[si].kind == VSLOT_VSOCK
                @vsock_bar4_gpa = ch.new_base
                sync_vsock_ioeventfds!
              end
            end
          end
          break
        end
        si += 1_u64
      end
      ci += 1_u64
    end
  end

  def slot_irq_asserted?(sidx: UInt64) -> Bool
    return false if sidx >= @virtio_slots.size
    kind = @virtio_slots[sidx].kind
    didx = @virtio_slots[sidx].index
    if kind == VSLOT_BLK && didx < @blk_devices.size
      @blk_devices[didx].irq_asserted?
    elsif kind == VSLOT_NET && @net_devices.size > 0_u64
      @net_devices[0].irq_asserted?
    elsif kind == VSLOT_CHANNEL
      @channel.irq_asserted?
    elsif kind == VSLOT_RNG && @rng_devices.size > 0_u64
      @rng_devices[0].irq_asserted?
    elsif kind == VSLOT_INPUT
      @input.irq_asserted?
    elsif kind == VSLOT_INPUT_KBD
      @input_kbd.irq_asserted?
    elsif kind == VSLOT_BALLOON
      @balloon.irq_asserted?
    elsif kind == VSLOT_GPU2D
      @gpu2d.irq_asserted?
    elsif kind == VSLOT_VSOCK && @vsock_devices.size > 0_u64
      @vsock_devices[0].irq_asserted?
    else
      false
    end
  end

  def sync_pci_gsi_level!(gsi: UInt8)
    gidx = gsi.to_u64
    return if gidx >= @pci_gsi_level.size
    asserted = false
    if @ahci_devices.size > 0_u64 && @ahci_irq_line == gsi
      if @ahci_devices[0].irq_asserted?
        asserted = true
      end
    end
    if !asserted && @hda_devices.size > 0_u64 && @hda_irq_line == gsi
      if @hda_devices[0].irq_asserted?
        asserted = true
      end
    end
    if !asserted && @xhci_devices.size > 0_u64 && @xhci_irq_line == gsi
      if !@pci_bus.device_msix_enabled?(0_u8, @xhci_pci_slot, 0_u8)
        if @xhci_devices[0].irq_asserted?
          asserted = true
        end
      end
    end
    if !asserted && @has_helios_gpu && @helios_gpu_devices.size > 0_u64 && @helios_gpu_devices[0].irq_line == gsi
      if !@pci_bus.device_msix_enabled?(0_u8, @helios_gpu_devices[0].pci_slot, 0_u8)
        if @helios_gpu_devices[0].irq_asserted?
          asserted = true
        end
      end
    end
    if !asserted
      si = 0_u64
      while si < @virtio_slots.size
        if @virtio_slots[si].irq_line == gsi
          if !@pci_bus.device_msix_enabled?(0_u8, @virtio_slots[si].pci_dev_slot, @virtio_slots[si].pci_fn)
            if slot_irq_asserted?(si)
              asserted = true
              break
            end
          end
        end
        si += 1_u64
      end
    end
    if asserted != @pci_gsi_level[gidx]
      @pci_gsi_level[gidx] = asserted
      _ = @vm.set_irq_level!(gsi.to_u32, asserted)
      if asserted
        @stats.irqs_injected += 1_u64
      end
    end
  end

  # ==========================================================================
  # Modular HyperionDeviceBus PIO & MMIO Dispatch
  # ==========================================================================

  pub def handle_io_in!(port: UInt16, size: UInt8) -> UInt32
    reg_opt = @device_bus.lookup_pio(port)
    if reg_opt.some?
      reg = reg_opt
      if reg.kind == DEV_KIND_SERIAL
        return @serial.io_read!(port - COM1_BASE_PORT).to_u32
      elsif reg.kind == DEV_KIND_CMOS_RTC
        return @cmos.io_read!(port).to_u32
      elsif reg.kind == DEV_KIND_PS2
        b = @ps2.io_read!(port)
        # Re-assert IRQ 1 immediately when additional bytes remain in the i8042 output buffer
        # (e.g. 0xE0 extended scancodes or key-release break codes queued behind make codes).
        if port == PS2_DATA_PORT && @ps2.take_irq1_pending!
          _ = @vm.pulse_irq(1_u32)
          @stats.irqs_injected += 1_u64
        end
        return b.to_u32
      elsif reg.kind == DEV_KIND_FAST_A20
        return @fast_a20.io_read.to_u32
      elsif reg.kind == DEV_KIND_RESET_CTRL
        return @reset_ctrl.io_read.to_u32
      elsif reg.kind == DEV_KIND_ACPI_PM
        return @acpi_pm.io_read(port, size)
      elsif reg.kind == DEV_KIND_BOOT_INFO
        return @boot_info.io_read!(port, size)
      elsif reg.kind == DEV_KIND_PCI_LEGACY
        return @pci_bus.io_read(port, size)
      elsif reg.kind == DEV_KIND_FW_CFG
        return @fw_cfg.pio_read!(port, size)
      elsif reg.kind == DEV_KIND_BOCHS_VBE
        return @bochs_vbe.pio_read!(port, size)
      end
    end
    match size
      when 1_u8 then 0xFF_u32
      when 2_u8 then 0xFFFF_u32
      when _ then 0xFFFFFFFF_u32
    end
  end

  pub def handle_io_out!(port: UInt16, size: UInt8, val: UInt32)
    b = (val & 0xFF_u32).to_u8
    reg_opt = @device_bus.lookup_pio(port)
    return if reg_opt.none?
    reg = reg_opt
    if reg.kind == DEV_KIND_SERIAL
      if port == COM1_BASE_PORT
        @boot_ring.write_byte!(b)
      end
      @serial.io_write!(port - COM1_BASE_PORT, b)
      if @serial.irq_pending?
        _ = @vm.pulse_irq(COM1_IRQ)
        @stats.irqs_injected += 1_u64
      end
    elsif reg.kind == DEV_KIND_CMOS_RTC
      @cmos.io_write!(port, b)
    elsif reg.kind == DEV_KIND_PS2
      @ps2.io_write!(port, b)
      if @ps2.take_irq1_pending!
        _ = @vm.pulse_irq(1_u32)
        @stats.irqs_injected += 1_u64
      end
      if @ps2.reset_requested
        @state = VmRunState::ResetRequested
      end
    elsif reg.kind == DEV_KIND_FAST_A20
      @fast_a20.io_write!(b)
      if @fast_a20.reset_requested
        @state = VmRunState::ResetRequested
      end
    elsif reg.kind == DEV_KIND_RESET_CTRL
      @reset_ctrl.io_write!(b)
      if @reset_ctrl.reset_requested
        @state = VmRunState::ResetRequested
      end
    elsif reg.kind == DEV_KIND_ACPI_PM
      @acpi_pm.io_write!(port, size, val)
      sync_acpi_sci_irq!
      if @acpi_pm.poweroff_requested
        @state = VmRunState::PowerOff
        vi = 0_u64
        while vi < @vcpus.size
          @vcpus[vi].set_immediate_exit!(true)
          vi += 1_u64
        end
      end
    elsif reg.kind == DEV_KIND_BOOT_INFO
      @boot_info.io_write!(port, size, val)
    elsif reg.kind == DEV_KIND_PCI_LEGACY
      @pci_bus.io_write!(port, size, val)
      apply_pci_bar_changes!
      if @has_helios_gpu
        flush_helios_gpu_msix!
      end
    elsif reg.kind == DEV_KIND_FW_CFG
      _ = @fw_cfg.pio_write_with_mem!(port, size, val, mut @mem)
    elsif reg.kind == DEV_KIND_BOCHS_VBE
      @bochs_vbe.pio_write!(port, size, val)
    end
  end

  pub def handle_mmio_read!(addr: UInt64, len: UInt32) -> UInt64
    reg_opt = @device_bus.lookup_mmio(addr)
    if reg_opt.none?
      @debug.record_unmapped!(false, addr, len.to_u64)
      return 0_u64
    end
    reg = reg_opt
    if reg.kind == DEV_KIND_PCI_ECAM
      v = @pci_bus.ecam_read(addr, len)
      @debug.record_mmio_read!("pci-ecam", addr - reg.base_gpa, v)
      return v
    elsif reg.kind == DEV_KIND_PFLASH
      if @pflash_devices.size > 0_u64
        v = @pflash_devices[0].mmio_read!(addr, len)
        @debug.record_mmio_read!("pflash", addr - reg.base_gpa, v)
        return v
      end
    elsif reg.kind == DEV_KIND_HPET
      v = @hpet.mmio_read(addr, len)
      @debug.record_mmio_read!("hpet", addr - reg.base_gpa, v)
      return v
    elsif reg.kind == DEV_KIND_AHCI
      if @ahci_devices.size > 0_u64
        v = @ahci_devices[0].mmio_read(addr, len)
        @debug.record_mmio_read!("ahci", addr - reg.base_gpa, v)
        return v
      end
    elsif reg.kind == DEV_KIND_HDA
      if @hda_devices.size > 0_u64
        off = addr - reg.base_gpa
        if off == hda.HDA_REG_WALCLK ||
           off == hda.HDA_WALCLK_ALIAS ||
           off == (hda.HDA_SD0_BASE + hda.SD_REG_LPIB) ||
           off == (hda.HDA_SD1_BASE + hda.SD_REG_LPIB) ||
           off == hda.HDA_SD0_LPIB_ALIAS ||
           off == hda.HDA_SD1_LPIB_ALIAS
          poll_audio_fast!
        end
        v = @hda_devices[0].mmio_read(addr, len)
        @debug.record_mmio_read!("ich9-hda", off, v)
        return v
      end
    elsif reg.kind == DEV_KIND_XHCI
      if @xhci_devices.size > 0_u64
        off = addr - reg.base_gpa
        if off >= xhci.XHCI_MSIX_BASE
          v = @xhci_msix_table.mmio_read(off, len)
          @debug.record_mmio_read!("xhci-msix", off, v)
          return v
        end
        v = @xhci_devices[0].mmio_read(addr, len)
        @debug.record_mmio_read!("qemu-xhci", off, v)
        return v
      end
    elsif reg.kind == DEV_KIND_TPM_CRB
      v = @tpm.mmio_read(addr, len)
      @debug.record_mmio_read!("tpm-crb", addr - reg.base_gpa, v)
      return v
    elsif reg.kind == DEV_KIND_FRAMEBUFFER
      v = @framebuffer.mmio_read(addr, len)
      @debug.record_mmio_read!("framebuffer", addr - reg.base_gpa, v)
      return v
    elsif reg.kind == helios_gpu.DEV_KIND_HELIOS_GPU
      if @helios_gpu_devices.size > 0_u64
        off = addr - reg.base_gpa
        if off < helios_gpu.BAR2_BOCHS_END
          v = @bochs_vbe.mmio_read!(off, len)
          @debug.record_mmio_read!("helios-bochs", off, v)
          return v
        elsif off < helios_gpu.BAR2_KMD_OFF
          v = @helios_gpu_devices[0].msix_table.mmio_read(off, len)
          @debug.record_mmio_read!("helios-msix", off, v)
          return v
        elsif off < helios_gpu.BAR2_KMD_END
          v = @helios_gpu_devices[0].kmd_mmio_read(off, len)
          @debug.record_mmio_read!("helios-kmd", off, v)
          return v
        end
      end
      return 0_u64
    elsif reg.kind == helios_gpu.DEV_KIND_HELIOS_GPU_ROM
      if @helios_gpu_devices.size > 0_u64
        off = addr - reg.base_gpa
        v = @helios_gpu_devices[0].rom_mmio_read(off, len)
        @debug.record_mmio_read!("helios-rom", off, v)
        return v
      end
      return 0_u64
    elsif reg.kind == DEV_KIND_BOCHS_VBE
      sidx = reg.device_id.to_u64
      off = addr - reg.base_gpa
      if off >= 0x1000_u64 && sidx < @virtio_slots.size
        v = @virtio_slots[sidx].msix_table.mmio_read(off, len)
        @debug.record_mmio_read!("bochs-msix", off, v)
        return v
      end
      v = @bochs_vbe.mmio_read!(off, len)
      @debug.record_mmio_read!("bochs-vbe", off, v)
      return v
    elsif reg.kind == DEV_KIND_IVSHMEM
      didx = reg.device_id.to_u64
      if didx < @shm_devices.size
        v = @shm_devices[didx].mmio_read(addr, len)
        @debug.record_mmio_read!("ivshmem", addr - reg.base_gpa, v)
        return v
      end
    elsif reg.kind == DEV_KIND_MSIX_TABLE
      sidx = reg.device_id.to_u64
      if sidx < @virtio_slots.size
        off = addr - @virtio_slots[sidx].bar0_base
        v = @virtio_slots[sidx].msix_table.mmio_read(off, len)
        @debug.record_mmio_read!("msix-table", off, v)
        return v
      end
    elsif reg.kind == DEV_KIND_VIRTIO_VSOCK
      sidx = reg.device_id.to_u64
      if sidx < @virtio_slots.size && @vsock_devices.size > 0_u64
        off = addr - @virtio_slots[sidx].bar4_base
        val = @vsock_devices[0].mmio_read(off, len)
        @debug.record_mmio_read!("virtio-vsock", off, val)
        if off >= VIRTIO_MMIO_ISR_OFF && off < VIRTIO_MMIO_DEVICE_OFF
          sync_pci_gsi_level!(@virtio_slots[sidx].irq_line)
        end
        return val
      end
    elsif reg.kind == DEV_KIND_VIRTIO_MMIO
      sidx = reg.device_id.to_u64
      if sidx < @virtio_slots.size
        kind = @virtio_slots[sidx].kind
        didx = @virtio_slots[sidx].index
        off = addr - @virtio_slots[sidx].bar4_base
        val = 0_u64
        if kind == VSLOT_BLK && didx < @blk_devices.size
          val = @blk_devices[didx].mmio_read(off, len)
        elsif kind == VSLOT_NET && @net_devices.size > 0_u64
          val = @net_devices[0].mmio_read(off, len)
        elsif kind == VSLOT_CHANNEL
          val = @channel.mmio_read(off, len)
        elsif kind == VSLOT_RNG && @rng_devices.size > 0_u64
          val = @rng_devices[0].mmio_read(off, len)
        elsif kind == VSLOT_INPUT
          val = @input.mmio_read(off, len)
        elsif kind == VSLOT_INPUT_KBD
          val = @input_kbd.mmio_read(off, len)
        elsif kind == VSLOT_BALLOON
          val = @balloon.mmio_read(off, len)
        elsif kind == VSLOT_GPU2D
          val = @gpu2d.mmio_read(off, len)
        end
        @debug.record_mmio_read!(@virtio_slots[sidx].name, off, val)
        # Reading VirtIO ISR clears it; deassert level-triggered PCI INTx if no peer shares it
        if off >= VIRTIO_MMIO_ISR_OFF && off < VIRTIO_MMIO_DEVICE_OFF
          sync_pci_gsi_level!(@virtio_slots[sidx].irq_line)
        end
        return val
      end
    elsif reg.kind == DEV_KIND_CUSTOM_GPU || reg.kind == DEV_KIND_CUSTOM
      return @device_bus.custom_mmio_read(reg.device_id, addr - reg.base_gpa, len)
    end
    0_u64
  end

  def deliver_helios_gpu_irq!(vector: UInt16)
    return if !@has_helios_gpu || @helios_gpu_devices.size == 0_u64
    pci_slot = @helios_gpu_devices[0].pci_slot
    irq_line = @helios_gpu_devices[0].irq_line
    if @pci_bus.device_msix_enabled?(0_u8, pci_slot, 0_u8)
      return if vector >= pci.HELIOS_GPU_MSIX_VECTORS
      # Windows WDDM with DXGK_DRIVERCAPS.InterruptMessageNumber = 0 may only program/unmask
      # MSI-X Vector 0 while leaving Vectors 1..3 unconfigured/masked; fall back to Vector 0
      # so BAR2 REG_IRQ_STATUS bits (Fence/Resize/AsyncErr) are always delivered cleanly.
      mut eff_vec = vector
      if eff_vec > 0_u16
        vec_ready = !@helios_gpu_devices[0].msix_table.vector_masked?(eff_vec) && match @helios_gpu_devices[0].msix_table.entry_at(eff_vec)
          when Some(e) then e.configured?
          when None then false
        end
        if !vec_ready
          eff_vec = 0_u16
        end
      end
      if @pci_bus.device_msix_can_deliver?(0_u8, pci_slot, 0_u8) && !@helios_gpu_devices[0].msix_table.vector_masked?(eff_vec)
        match @helios_gpu_devices[0].msix_table.entry_at(eff_vec)
          when Some(ent)
            if ent.configured?
              _ = @vm.signal_msi(ent.addr_lo, ent.addr_hi, ent.data)
              @helios_gpu_devices[0].msix_table.clear_pending!(vector)
              @helios_gpu_devices[0].msix_table.clear_pending!(eff_vec)
              @stats.irqs_injected += 1_u64
              @debug.record_irq!("helios-gpu", eff_vec.to_u64)
            else
              @helios_gpu_devices[0].msix_table.set_pending!(vector)
            end
          when None then nil
        end
      else
        @helios_gpu_devices[0].msix_table.set_pending!(vector)
      end
    else
      sync_pci_gsi_level!(irq_line)
    end
  end

  def flush_helios_gpu_msix!
    return if !@has_helios_gpu || @helios_gpu_devices.size == 0_u64
    pci_slot = @helios_gpu_devices[0].pci_slot
    return unless @pci_bus.device_msix_can_deliver?(0_u8, pci_slot, 0_u8)
    v0_unmasked = !@helios_gpu_devices[0].msix_table.vector_masked?(0_u16)
    mut v = 0_u16
    while v < pci.HELIOS_GPU_MSIX_VECTORS
      if @helios_gpu_devices[0].msix_table.pending?(v) &&
         (!@helios_gpu_devices[0].msix_table.vector_masked?(v) || (v > 0_u16 && v0_unmasked))
        deliver_helios_gpu_irq!(v)
      end
      v += 1_u16
    end
  end

  pub def helios_vsync_tfd -> Int32
    return -1_i32 if !@has_helios_gpu || @helios_gpu_devices.size == 0_u64
    @helios_gpu_devices[0].vsync_tfd
  end

  pub def helios_fence_efd -> Int32
    return -1_i32 if !@has_helios_gpu || @helios_gpu_devices.size == 0_u64
    @helios_gpu_devices[0].helios_fence_efd
  end

  pub def helios_irq_listen_fd -> Int32
    return -1_i32 if !@has_helios_gpu || @helios_gpu_devices.size == 0_u64
    @helios_gpu_devices[0].irq_listen_fd
  end

  pub def handle_helios_vsync_tick!
    return if !@has_helios_gpu || @helios_gpu_devices.size == 0_u64
    if @helios_gpu_devices[0].on_vsync_tick!
      deliver_helios_gpu_irq!(helios_gpu.HELIOS_VEC_VSYNC)
    end
  end

  pub def handle_helios_fence_event!
    return if !@has_helios_gpu || @helios_gpu_devices.size == 0_u64
    if @helios_gpu_devices[0].on_fence_event!
      deliver_helios_gpu_irq!(helios_gpu.HELIOS_VEC_FENCE)
    end
  end

  pub def accept_helios_irq_client!
    return if !@has_helios_gpu || @helios_gpu_devices.size == 0_u64
    _ = @helios_gpu_devices[0].accept_irq_client!
  end

  def deliver_xhci_irq!
    return if @xhci_devices.size == 0_u64
    if @pci_bus.device_msix_enabled?(0_u8, @xhci_pci_slot, 0_u8)
      if @xhci_devices[0].take_msix_pending!
        if @pci_bus.device_msix_can_deliver?(0_u8, @xhci_pci_slot, 0_u8) && !@xhci_msix_table.vector_masked?(0_u16)
          match @xhci_msix_table.entry_at(0_u16)
            when Some(ent)
              if ent.configured?
                _ = @vm.signal_msi(ent.addr_lo, ent.addr_hi, ent.data)
                @xhci_msix_table.clear_pending!(0_u16)
                @stats.irqs_injected += 1_u64
                @debug.record_irq!("qemu-xhci", 0_u64)
              end
            when None then nil
          end
        else
          @xhci_msix_table.set_pending!(0_u16)
        end
      end
    else
      _ = @xhci_devices[0].take_msix_pending!
      sync_pci_gsi_level!(@xhci_irq_line)
    end
  end

  def flush_xhci_msix!
    return if @xhci_devices.size == 0_u64
    return unless @pci_bus.device_msix_can_deliver?(0_u8, @xhci_pci_slot, 0_u8)
    if @xhci_msix_table.pending?(0_u16) && !@xhci_msix_table.vector_masked?(0_u16)
      match @xhci_msix_table.entry_at(0_u16)
        when Some(ent)
          if ent.configured?
            _ = @vm.signal_msi(ent.addr_lo, ent.addr_hi, ent.data)
            @xhci_msix_table.clear_pending!(0_u16)
            @stats.irqs_injected += 1_u64
            @debug.record_irq!("qemu-xhci", 0_u64)
          end
        when None then nil
      end
    end
  end

  def deliver_msix_or_intx!(sidx: UInt64, vector: UInt16)
    return if sidx >= @virtio_slots.size
    pci_slot = @virtio_slots[sidx].pci_dev_slot
    pci_fn = @virtio_slots[sidx].pci_fn
    irq_line = @virtio_slots[sidx].irq_line
    if @pci_bus.device_msix_enabled?(0_u8, pci_slot, pci_fn)
      return if vector == 0xFFFF_u16
      if @pci_bus.device_msix_can_deliver?(0_u8, pci_slot, pci_fn) && !@virtio_slots[sidx].msix_table.vector_masked?(vector)
        ent_opt = @virtio_slots[sidx].msix_table.entry_at(vector)
        if ent_opt.some?
          ent = ent_opt
          if ent.configured?
            _ = @vm.signal_msi(ent.addr_lo, ent.addr_hi, ent.data)
            @virtio_slots[sidx].msix_table.clear_pending!(vector)
            @stats.irqs_injected += 1_u64
            @debug.record_irq!(@virtio_slots[sidx].name, vector.to_u64)
          end
        end
      else
        @virtio_slots[sidx].msix_table.set_pending!(vector)
      end
    else
      sync_pci_gsi_level!(irq_line)
    end
  end

  def flush_pending_msix!(sidx: UInt64)
    return if sidx >= @virtio_slots.size
    pci_slot = @virtio_slots[sidx].pci_dev_slot
    pci_fn = @virtio_slots[sidx].pci_fn
    return unless @pci_bus.device_msix_can_deliver?(0_u8, pci_slot, pci_fn)
    nvecs = @virtio_slots[sidx].msix_table.vector_count
    v = 0_u16
    while v < nvecs
      if @virtio_slots[sidx].msix_table.pending?(v) && !@virtio_slots[sidx].msix_table.vector_masked?(v)
        deliver_msix_or_intx!(sidx, v)
      end
      v += 1_u16
    end
  end

  def queue_msix_vector_for_slot(sidx: UInt64, qidx: UInt16) -> UInt16
    return 0xFFFF_u16 if sidx >= @virtio_slots.size
    kind = @virtio_slots[sidx].kind
    didx = @virtio_slots[sidx].index
    qi = qidx.to_u64
    if kind == VSLOT_BLK && didx < @blk_devices.size
      if qi < @blk_devices[didx].transport.queues.size
        return @blk_devices[didx].transport.queues[qi].msix_vector
      elsif @blk_devices[didx].transport.queues.size > 0_u64
        return @blk_devices[didx].transport.queues[0].msix_vector
      end
    elsif kind == VSLOT_NET && @net_devices.size > 0_u64
      if qi < @net_devices[0].transport.queues.size
        return @net_devices[0].transport.queues[qi].msix_vector
      elsif @net_devices[0].transport.queues.size > 0_u64
        return @net_devices[0].transport.queues[0].msix_vector
      end
    elsif kind == VSLOT_CHANNEL
      if qi < @channel.transport.queues.size
        return @channel.transport.queues[qi].msix_vector
      elsif @channel.transport.queues.size > 0_u64
        return @channel.transport.queues[0].msix_vector
      end
    elsif kind == VSLOT_RNG && @rng_devices.size > 0_u64
      if qi < @rng_devices[0].transport.queues.size
        return @rng_devices[0].transport.queues[qi].msix_vector
      elsif @rng_devices[0].transport.queues.size > 0_u64
        return @rng_devices[0].transport.queues[0].msix_vector
      end
    elsif kind == VSLOT_INPUT
      if qi < @input.transport.queues.size
        return @input.transport.queues[qi].msix_vector
      elsif @input.transport.queues.size > 0_u64
        return @input.transport.queues[0].msix_vector
      end
    elsif kind == VSLOT_INPUT_KBD
      if qi < @input_kbd.transport.queues.size
        return @input_kbd.transport.queues[qi].msix_vector
      elsif @input_kbd.transport.queues.size > 0_u64
        return @input_kbd.transport.queues[0].msix_vector
      end
    elsif kind == VSLOT_BALLOON
      if qi < @balloon.transport.queues.size
        return @balloon.transport.queues[qi].msix_vector
      elsif @balloon.transport.queues.size > 0_u64
        return @balloon.transport.queues[0].msix_vector
      end
    elsif kind == VSLOT_GPU2D
      if qi < @gpu2d.transport.queues.size
        return @gpu2d.transport.queues[qi].msix_vector
      elsif @gpu2d.transport.queues.size > 0_u64
        return @gpu2d.transport.queues[0].msix_vector
      end
    elsif kind == VSLOT_VSOCK && @vsock_devices.size > 0_u64
      return @vsock_devices[0].queue_msix_vector(qidx)
    end
    0xFFFF_u16
  end

  def deliver_channel_dirty_irqs!(sidx: UInt64, fallback_irq: Bool, fallback_qidx: UInt16)
    qmask = @channel.take_dirty_queues!
    if qmask != 0_u64
      qi = 0_u16
      nq = @channel.transport.num_queues
      while qi < nq && qi < 64_u16
        if (qmask & (1_u64 << qi.to_u64)) != 0_u64
          vec = queue_msix_vector_for_slot(sidx, qi)
          deliver_msix_or_intx!(sidx, vec)
        end
        qi += 1_u16
      end
    elsif fallback_irq
      vec = queue_msix_vector_for_slot(sidx, fallback_qidx)
      deliver_msix_or_intx!(sidx, vec)
    else
      sync_pci_gsi_level!(@virtio_slots[sidx].irq_line)
    end
  end

  pub def handle_mmio_write!(addr: UInt64, len: UInt32, val: UInt64)
    reg_opt = @device_bus.lookup_mmio(addr)
    if reg_opt.none?
      if addr >= 0xC0000000_u64
        @debug.record_unmapped!(true, addr, val)
      end
      return
    end
    reg = reg_opt
    if reg.kind == DEV_KIND_PCI_ECAM
      @pci_bus.ecam_write!(addr, len, val)
      apply_pci_bar_changes!
      if @has_helios_gpu
        flush_helios_gpu_msix!
      end
    elsif reg.kind == DEV_KIND_PFLASH
      if @pflash_devices.size > 0_u64
        @pflash_devices[0].mmio_write!(addr, len, val)
      end
    elsif reg.kind == DEV_KIND_HPET
      @hpet.mmio_write!(addr, len, val)
    elsif reg.kind == DEV_KIND_AHCI
      if @ahci_devices.size > 0_u64
        if @defer_blk_io
          pending_ahci = @ahci_devices[0].mmio_write_defer_io!(addr, len, val, mut @mem, true)
          if pending_ahci.active
            @pending_ahci_io_q.push!(take pending_ahci)
          end
        else
          @ahci_devices[0].mmio_write!(addr, len, val, mut @mem)
        end
        sync_pci_gsi_level!(@ahci_irq_line)
        poll_audio_fast!
      end
    elsif reg.kind == DEV_KIND_HDA
      if @hda_devices.size > 0_u64
        @hda_devices[0].mmio_write!(addr, len, val, mut @mem)
        sync_pci_gsi_level!(@hda_irq_line)
      end
    elsif reg.kind == DEV_KIND_XHCI
      if @xhci_devices.size > 0_u64
        off = addr - reg.base_gpa
        if off >= xhci.XHCI_MSIX_BASE
          @debug.record!("qemu-xhci", "msix_w", off, val, len.to_u64)
          @xhci_msix_table.mmio_write!(off, len, val)
          flush_xhci_msix!
        else
          @debug.record_mmio_write!("qemu-xhci", off, val)
          @xhci_devices[0].mmio_write!(addr, len, val, mut @mem)
          deliver_xhci_irq!
        end
      end
    elsif reg.kind == DEV_KIND_TPM_CRB
      @tpm.mmio_write!(addr, len, val)
    elsif reg.kind == DEV_KIND_FRAMEBUFFER
      @framebuffer.mmio_write!(addr, len, val)
    elsif reg.kind == helios_gpu.DEV_KIND_HELIOS_GPU
      if @helios_gpu_devices.size > 0_u64
        off = addr - reg.base_gpa
        if off < helios_gpu.BAR2_BOCHS_END
          @bochs_vbe.mmio_write!(off, len, val)
        elsif off < helios_gpu.BAR2_KMD_OFF
          @debug.record!("helios-gpu", "msix_w", off, val, len.to_u64)
          @helios_gpu_devices[0].msix_table.mmio_write!(off, len, val)
          flush_helios_gpu_msix!
        elsif off < helios_gpu.BAR2_KMD_END
          @debug.record_mmio_write!("helios-kmd", off, val)
          @helios_gpu_devices[0].kmd_mmio_write!(off, len, val)
          sync_pci_gsi_level!(@helios_gpu_devices[0].irq_line)
        end
      end
    elsif reg.kind == helios_gpu.DEV_KIND_HELIOS_GPU_ROM
      # PCI Expansion ROM is strictly read-only
      nil
    elsif reg.kind == DEV_KIND_BOCHS_VBE
      sidx = reg.device_id.to_u64
      off = addr - reg.base_gpa
      if off >= 0x1000_u64 && sidx < @virtio_slots.size
        @debug.record!("virtio-vga", "msix_w", off, val, len.to_u64)
        @virtio_slots[sidx].msix_table.mmio_write!(off, len, val)
        flush_pending_msix!(sidx)
      else
        @bochs_vbe.mmio_write!(off, len, val)
      end
    elsif reg.kind == DEV_KIND_IVSHMEM
      didx = reg.device_id.to_u64
      if didx < @shm_devices.size
        rang = @shm_devices[didx].mmio_write!(addr, len, val)
        if rang
          _ = @vm.pulse_irq(@shm_devices[didx].irq_line.to_u32)
          @stats.irqs_injected += 1_u64
        end
      end
    elsif reg.kind == DEV_KIND_MSIX_TABLE
      sidx = reg.device_id.to_u64
      if sidx < @virtio_slots.size
        off = addr - @virtio_slots[sidx].bar0_base
        @debug.record!(@virtio_slots[sidx].name, "msix_w", off, val, len.to_u64)
        @virtio_slots[sidx].msix_table.mmio_write!(off, len, val)
        flush_pending_msix!(sidx)
      end
    elsif reg.kind == DEV_KIND_VIRTIO_VSOCK
      sidx = reg.device_id.to_u64
      if sidx < @virtio_slots.size && @vsock_devices.size > 0_u64
        off = addr - @virtio_slots[sidx].bar4_base
        @debug.record_mmio_write!(@virtio_slots[sidx].name, off, val)
        if off == 0x14_u64
          @debug.record!(@virtio_slots[sidx].name, "status", val, sidx, VSLOT_VSOCK.to_u64)
        end
        irq_needed = match @vsock_devices[0].mmio_write_with_mem!(off, len, val, @mem)
          when Ok(flag) then flag
          when Err(err_msg)
            err_code = if err_msg.contains?("not ready")
              1_u64
            elsif err_msg.contains?("guest RAM")
              2_u64
            elsif err_msg.contains?("mem_table") || err_msg.contains?("MEM_TABLE")
              3_u64
            elsif err_msg.contains?("features") || err_msg.contains?("FEATURES")
              4_u64
            elsif err_msg.contains?("vring") || err_msg.contains?("VRING")
              5_u64
            elsif err_msg.contains?("running") || err_msg.contains?("RUNNING")
              6_u64
            else
              99_u64
            end
            @debug.record_device_error!(@virtio_slots[sidx].name, "activate_err", off, val, err_code)
            false
        end
        sync_vsock_ioeventfds!
        if irq_needed
          vec = queue_msix_vector_for_slot(sidx, 0_u16)
          deliver_msix_or_intx!(sidx, vec)
        else
          sync_pci_gsi_level!(@virtio_slots[sidx].irq_line)
        end
      end
    elsif reg.kind == DEV_KIND_VIRTIO_MMIO
      sidx = reg.device_id.to_u64
      if sidx < @virtio_slots.size
        kind = @virtio_slots[sidx].kind
        didx = @virtio_slots[sidx].index
        off = addr - @virtio_slots[sidx].bar4_base
        @debug.record_mmio_write!(@virtio_slots[sidx].name, off, val)
        if off == 0x14_u64
          @debug.record!(@virtio_slots[sidx].name, "status", val, sidx, kind.to_u64)
        end
        span = virtio_mem_span
        irq_needed = false
        if kind == VSLOT_BLK && didx < @blk_devices.size
          if @defer_blk_io
            (blk_irq, pending_io) = @blk_devices[didx].mmio_write_defer_io!(off, len, val, span, sidx, didx, true)
            irq_needed = blk_irq
            if pending_io.active
              @pending_blk_io_q.push!(take pending_io)
            end
          else
            irq_needed = @blk_devices[didx].mmio_write!(off, len, val, span)
          end
          poll_audio_fast!
        elsif kind == VSLOT_NET && @net_devices.size > 0_u64
          irq_needed = @net_devices[0].mmio_write!(off, len, val, span)
        elsif kind == VSLOT_CHANNEL
          ch_irq_needed = @channel.mmio_write!(off, len, val, span)
          ch_qidx: UInt16 = if off >= VIRTIO_MMIO_NOTIFY_OFF && off < VIRTIO_MMIO_ISR_OFF
            if off > VIRTIO_MMIO_NOTIFY_OFF
              ((off - VIRTIO_MMIO_NOTIFY_OFF) / 4_u64).to_u16
            else
              (val & 0xFFFF_u64).to_u16
            end
          else
            0_u16
          end
          deliver_channel_dirty_irqs!(sidx, ch_irq_needed, ch_qidx)
          return
        elsif kind == VSLOT_RNG && @rng_devices.size > 0_u64
          irq_needed = @rng_devices[0].mmio_write!(off, len, val, span)
        elsif kind == VSLOT_INPUT
          irq_needed = @input.mmio_write!(off, len, val, span)
        elsif kind == VSLOT_INPUT_KBD
          irq_needed = @input_kbd.mmio_write!(off, len, val, span)
        elsif kind == VSLOT_BALLOON
          irq_needed = @balloon.mmio_write!(off, len, val, span)
        elsif kind == VSLOT_GPU2D
          @debug.record_mmio_write!("virtio-vga", off, val)
          @debug.record!("virtio-vga", "w", off, val, len.to_u64)
          if @hfb0_devices.size > 0_u64
            prev_seq = @hfb0_devices[0].current_frame_seq
            irq_needed = @gpu2d.mmio_write_with_hfb0!(off, len, val, span, mut @hfb0_devices[0])
            if @hfb0_devices[0].current_frame_seq > prev_seq
              signal_io_wake!
            end
          else
            irq_needed = @gpu2d.mmio_write!(off, len, val, span)
          end
          poll_audio_fast!
        end
        if irq_needed
          qidx: UInt16 = if off >= VIRTIO_MMIO_NOTIFY_OFF && off < VIRTIO_MMIO_ISR_OFF
            if off > VIRTIO_MMIO_NOTIFY_OFF
              ((off - VIRTIO_MMIO_NOTIFY_OFF) / 4_u64).to_u16
            else
              (val & 0xFFFF_u64).to_u16
            end
          else
            0_u16
          end
          vec = queue_msix_vector_for_slot(sidx, qidx)
          deliver_msix_or_intx!(sidx, vec)
        else
          sync_pci_gsi_level!(@virtio_slots[sidx].irq_line)
        end
      end
    elsif reg.kind == DEV_KIND_CUSTOM_GPU || reg.kind == DEV_KIND_CUSTOM
      rang = @device_bus.custom_mmio_write!(reg.device_id, addr - reg.base_gpa, len, val)
      if rang
        _ = @vm.pulse_irq(11_u32)
        @stats.irqs_injected += 1_u64
      end
    end
  end

  # ==========================================================================
  # KVM vCPU Execution Step, Concurrent SMP Exit Dispatch & Background I/O
  # ==========================================================================

  pub def step_vcpu!(vcpu_idx: UInt64 = 0_u64) -> Result[Bool, String]
    if vcpu_idx >= @vcpus.size
      return Err("vCPU index #{vcpu_idx} out of bounds")
    end
    if @state == VmRunState::PowerOff || @state == VmRunState::Stopped || @state == VmRunState::ResetRequested
      return Ok(false)
    end

    @state = VmRunState::Running
    t0 = Clock.monotonic_ns
    exit = try @vcpus[vcpu_idx].run!
    @stats.exits_total += 1_u64

    match exit
      when VcpuExit::IoIn(port, size, count)
        @stats.exits_io_in += 1_u64
        if count <= 1_u32
          io_in_val: UInt32 = handle_io_in!(port, size)
          @vcpus[vcpu_idx].complete_io_in!(io_in_val)
        else
          ci = 0_u32
          while ci < count
            io_in_elem: UInt32 = handle_io_in!(port, size)
            @vcpus[vcpu_idx].write_io_elem!(ci, io_in_elem)
            ci += 1_u32
          end
        end
        dt = Clock.monotonic_ns - t0
        @exit_profiler.record_exit!(obs.VmExitReason::IoIn, if dt > 0 then dt.to_u64 else 1_u64 end)
        Ok(true)

      when VcpuExit::IoOut(port, size, io_out_val, count)
        @stats.exits_io_out += 1_u64
        if count <= 1_u32
          handle_io_out!(port, size, io_out_val)
        else
          ci = 0_u32
          while ci < count
            io_out_elem: UInt32 = @vcpus[vcpu_idx].read_io_elem(ci)
            handle_io_out!(port, size, io_out_elem)
            ci += 1_u32
          end
        end
        dt = Clock.monotonic_ns - t0
        @exit_profiler.record_exit!(obs.VmExitReason::IoOut, if dt > 0 then dt.to_u64 else 1_u64 end)
        keep_running = @state == VmRunState::Running
        Ok(keep_running)

      when VcpuExit::MmioRead(addr, len)
        @stats.exits_mmio_read += 1_u64
        mmio_rval: UInt64 = handle_mmio_read!(addr, len)
        @vcpus[vcpu_idx].complete_mmio_read!(mmio_rval)
        dt = Clock.monotonic_ns - t0
        @exit_profiler.record_exit!(obs.VmExitReason::Mmio, if dt > 0 then dt.to_u64 else 1_u64 end)
        Ok(true)

      when VcpuExit::MmioWrite(addr, len, mmio_wval)
        @stats.exits_mmio_write += 1_u64
        handle_mmio_write!(addr, len, mmio_wval)
        dt = Clock.monotonic_ns - t0
        @exit_profiler.record_exit!(obs.VmExitReason::Mmio, if dt > 0 then dt.to_u64 else 1_u64 end)
        keep_running = @state == VmRunState::Running
        Ok(keep_running)

      when VcpuExit::Hlt
        @stats.exits_hlt += 1_u64
        dt = Clock.monotonic_ns - t0
        @exit_profiler.record_exit!(obs.VmExitReason::Halt, if dt > 0 then dt.to_u64 else 1_u64 end)
        @state = VmRunState::Halted
        Ok(false)

      when VcpuExit::Shutdown
        @stats.exits_shutdown += 1_u64
        dt = Clock.monotonic_ns - t0
        @exit_profiler.record_exit!(obs.VmExitReason::Shutdown, if dt > 0 then dt.to_u64 else 1_u64 end)
        @state = VmRunState::PowerOff
        Ok(false)

      when VcpuExit::SystemEvent
        ev_type = kvm_abi.kvm_run_system_event_type(@vcpus[vcpu_idx].run_ptr)
        if ev_type == kvm_abi.KVM_SYSTEM_EVENT_SHUTDOWN
          @stats.exits_shutdown += 1_u64
          @state = VmRunState::PowerOff
          Ok(false)
        elsif ev_type == kvm_abi.KVM_SYSTEM_EVENT_RESET
          @state = VmRunState::ResetRequested
          Ok(false)
        elsif ev_type == kvm_abi.KVM_SYSTEM_EVENT_CRASH
          @state = VmRunState::Faulted
          @last_error = "KVM_EXIT_SYSTEM_EVENT crash (type=3)"
          Err(@last_error)
        else
          @state = VmRunState::Faulted
          @last_error = "KVM_EXIT_SYSTEM_EVENT unknown type=#{ev_type}"
          Err(@last_error)
        end

      when VcpuExit::Intr
        Ok(true)

      when VcpuExit::Hyperv
        Ok(true)

      when VcpuExit::FailEntry(reason)
        @state = VmRunState::Faulted
        @last_error = "KVM_EXIT_FAIL_ENTRY reason=#{reason}"
        Err(@last_error)

      when VcpuExit::InternalError(suberr)
        @state = VmRunState::Faulted
        @last_error = "KVM_EXIT_INTERNAL_ERROR suberror=#{suberr}"
        Err(@last_error)

      when VcpuExit::Unknown(code)
        if code == KVM_EXIT_IOAPIC_EOI
          Ok(true)
        else
          @state = VmRunState::Faulted
          @last_error = "KVM_EXIT_UNKNOWN code=#{code}"
          Err(@last_error)
        end
    end
  end

  # Dispatches a KVM_RUN exit already returned on a concurrent vCPU pthread (called under VM mutex).
  # Returns: 1 = keep running, 0 = stop/poweroff/reset, -1 = faulted.
  pub def dispatch_vcpu_run_exit!(vcpu_idx: UInt64, run_rc: Int32) -> Int32
    return -1_i32 if vcpu_idx >= @vcpus.size
    if run_rc < 0_i32
      if run_rc == -4_i32 || run_rc == -11_i32
        if @state == VmRunState::Running || @state == VmRunState::Created || @state == VmRunState::Paused
          return 1_i32
        else
          return 0_i32
        end
      end
      @state = VmRunState::Faulted
      @last_error = "KVM_RUN failed on vCPU #{vcpu_idx} (rc=#{run_rc})"
      return -1_i32
    end

    rptr = @vcpus[vcpu_idx].run_ptr
    t0 = Clock.monotonic_ns
    reason = kvm_abi.kvm_run_exit_reason(rptr)
    @stats.exits_total += 1_u64

    if reason == KVM_EXIT_IO
      info = kvm_abi.decode_io_exit(rptr)
      if info.direction == KVM_EXIT_IO_IN
        @stats.exits_io_in += 1_u64
        if info.count <= 1_u32
          io_in_val: UInt32 = handle_io_in!(info.port, info.size)
          kvm_abi.kvm_run_io_write_val(rptr, io_in_val)
        else
          ci = 0_u32
          while ci < info.count
            io_in_elem: UInt32 = handle_io_in!(info.port, info.size)
            kvm_abi.kvm_run_io_write_elem(rptr, ci, io_in_elem)
            ci += 1_u32
          end
        end
        dt = Clock.monotonic_ns - t0
        @exit_profiler.record_exit!(obs.VmExitReason::IoIn, if dt > 0 then dt.to_u64 else 1_u64 end)
        return 1_i32
      else
        @stats.exits_io_out += 1_u64
        if info.count <= 1_u32
          io_out_val: UInt32 = kvm_abi.kvm_run_io_read_val(rptr)
          handle_io_out!(info.port, info.size, io_out_val)
        else
          ci = 0_u32
          while ci < info.count
            io_out_elem: UInt32 = kvm_abi.kvm_run_io_read_elem(rptr, ci)
            handle_io_out!(info.port, info.size, io_out_elem)
            ci += 1_u32
          end
        end
        dt = Clock.monotonic_ns - t0
        @exit_profiler.record_exit!(obs.VmExitReason::IoOut, if dt > 0 then dt.to_u64 else 1_u64 end)
        if @state == VmRunState::Running || @state == VmRunState::Paused
          return 1_i32
        else
          return 0_i32
        end
      end
    elsif reason == KVM_EXIT_MMIO
      addr = kvm_abi.kvm_run_mmio_addr(rptr)
      len = kvm_abi.kvm_run_mmio_len(rptr)
      is_wr = kvm_abi.kvm_run_mmio_is_write(rptr)
      if is_wr != 0_u8
        @stats.exits_mmio_write += 1_u64
        mmio_wval: UInt64 = kvm_abi.kvm_run_mmio_read_data(rptr)
        handle_mmio_write!(addr, len, mmio_wval)
        dt = Clock.monotonic_ns - t0
        @exit_profiler.record_exit!(obs.VmExitReason::Mmio, if dt > 0 then dt.to_u64 else 1_u64 end)
        if @state == VmRunState::Running || @state == VmRunState::Paused
          return 1_i32
        else
          return 0_i32
        end
      else
        @stats.exits_mmio_read += 1_u64
        mmio_rval: UInt64 = handle_mmio_read!(addr, len)
        kvm_abi.kvm_run_mmio_write_data(rptr, mmio_rval)
        dt = Clock.monotonic_ns - t0
        @exit_profiler.record_exit!(obs.VmExitReason::Mmio, if dt > 0 then dt.to_u64 else 1_u64 end)
        return 1_i32
      end
    elsif reason == KVM_EXIT_HLT
      @stats.exits_hlt += 1_u64
      dt = Clock.monotonic_ns - t0
      @exit_profiler.record_exit!(obs.VmExitReason::Halt, if dt > 0 then dt.to_u64 else 1_u64 end)
      return 1_i32
    elsif reason == KVM_EXIT_SHUTDOWN
      @stats.exits_shutdown += 1_u64
      dt = Clock.monotonic_ns - t0
      @exit_profiler.record_exit!(obs.VmExitReason::Shutdown, if dt > 0 then dt.to_u64 else 1_u64 end)
      @state = VmRunState::PowerOff
      return 0_i32
    elsif reason == KVM_EXIT_SYSTEM_EVENT
      ev_type = kvm_abi.kvm_run_system_event_type(rptr)
      if ev_type == kvm_abi.KVM_SYSTEM_EVENT_SHUTDOWN
        @stats.exits_shutdown += 1_u64
        @state = VmRunState::PowerOff
        return 0_i32
      elsif ev_type == kvm_abi.KVM_SYSTEM_EVENT_RESET
        @state = VmRunState::ResetRequested
        return 0_i32
      elsif ev_type == kvm_abi.KVM_SYSTEM_EVENT_CRASH
        @state = VmRunState::Faulted
        @last_error = "KVM_EXIT_SYSTEM_EVENT crash (type=3)"
        return -1_i32
      else
        @state = VmRunState::Faulted
        @last_error = "KVM_EXIT_SYSTEM_EVENT unknown type=#{ev_type}"
        return -1_i32
      end
    elsif reason == KVM_EXIT_INTR || reason == KVM_EXIT_HYPERV || reason == KVM_EXIT_IOAPIC_EOI
      if @state == VmRunState::Running || @state == VmRunState::Paused
        return 1_i32
      else
        return 0_i32
      end
    elsif reason == KVM_EXIT_FAIL_ENTRY
      sub = kvm_abi.kvm_run_fail_entry_reason(rptr)
      @state = VmRunState::Faulted
      @last_error = "KVM_EXIT_FAIL_ENTRY reason=#{sub}"
      return -1_i32
    elsif reason == KVM_EXIT_INTERNAL_ERROR
      sub = kvm_abi.kvm_run_internal_suberror(rptr)
      @state = VmRunState::Faulted
      @last_error = "KVM_EXIT_INTERNAL_ERROR suberror=#{sub}"
      return -1_i32
    else
      @state = VmRunState::Faulted
      @last_error = "KVM_EXIT_UNKNOWN code=#{reason}"
      return -1_i32
    end
  end

  # Returns true while HDA playback or capture DMA is actively streaming (enables 1ms reactor cadence).
  pub def audio_active? -> Bool
    return false if @hda_devices.size == 0_u64
    @hda_devices[0].playback_active? || @hda_devices[0].capture_active?
  end

  # Returns true while any remote `usbredir` device is attached (enables 1ms reactor cadence for sub-2ms gamepad/HID latency).
  pub def usb_active? -> Bool
    return false if @xhci_devices.size == 0_u64
    @xhci_devices[0].usb_device_connected?
  end

  # Advances real-time HDA audio DMA immediately if any stream is active, keeping
  # LPIB, DPLBASE, HAU0 ring, and PCI GSI level nanosecond-phase-locked to WALCLK.
  pub def poll_audio_fast!
    if @hda_devices.size > 0_u64 && (@hda_devices[0].playback_active? || @hda_devices[0].capture_active?)
      if @hda_devices[0].poll_audio!(mut @mem) || @hda_devices[0].irq_asserted?
        sync_pci_gsi_level!(@hda_irq_line)
      end
    end
  end

  # Returns raw kernel vhost-vsock RX/TX call eventfds (or -1 if unavailable) for zero-CPU PollSet wakeup.
  pub def vsock_rx_call_fd -> Int32
    return -1_i32 if @vsock_devices.size == 0_u64
    @vsock_devices[0].rx_call_fd
  end

  pub def vsock_tx_call_fd -> Int32
    return -1_i32 if @vsock_devices.size == 0_u64
    @vsock_devices[0].tx_call_fd
  end

  # Keeps KVM ioeventfds synchronized with VirtioVsockPci active state and BAR4 GPA
  # (zero VM-exit guest kicks on RX/TX notify writes; cleanly unbound on reset/relocation/shutdown).
  def sync_vsock_ioeventfds!
    return if @vsock_devices.size == 0_u64
    active = @vsock_devices[0].active?
    cur_gpa = @vsock_bar4_gpa
    if @vsock_ioeventfd_bound && (!active || cur_gpa != @vsock_ioeventfd_gpa)
      @vsock_devices[0].unbind_kvm_ioeventfds!(@vm, @vsock_ioeventfd_gpa)
      @vsock_ioeventfd_bound = false
      @vsock_ioeventfd_gpa = 0_u64
    end
    if active && !@vsock_ioeventfd_bound && cur_gpa != 0_u64
      match @vsock_devices[0].bind_kvm_ioeventfds!(@vm, cur_gpa)
        when Ok(_)
          @vsock_ioeventfd_bound = true
          @vsock_ioeventfd_gpa = cur_gpa
        when Err(_) then nil
      end
    end
  end

  # Polls kernel vhost-vsock RX (q0) & TX (q1) call eventfds and delivers each
  # queue's exact MSI-X vector (coalescing shared vectors such as Windows viosock.sys
  # MessageNumberLimit=1 vector 0, or falling back to shared INTx) with zero dropped TX IRQs.
  pub def poll_vsock_irqs! -> Bool
    return false if @vsock_devices.size == 0_u64
    return false unless @vsock_devices[0].poll_call_events!
    rx_p = @vsock_devices[0].take_rx_irq_pending!
    tx_p = @vsock_devices[0].take_tx_irq_pending!
    vi = 0_u64
    while vi < @virtio_slots.size
      if @virtio_slots[vi].kind == VSLOT_VSOCK
        rx_vec = queue_msix_vector_for_slot(vi, 0_u16)
        tx_vec = queue_msix_vector_for_slot(vi, 1_u16)
        if rx_p
          deliver_msix_or_intx!(vi, rx_vec)
        end
        if tx_p && (!rx_p || tx_vec != rx_vec)
          deliver_msix_or_intx!(vi, tx_vec)
        end
        if !rx_p && !tx_p
          deliver_msix_or_intx!(vi, rx_vec)
        end
        return true
      end
      vi += 1_u64
    end
    false
  end

  pub def set_io_wake_fd!(fd: Int32)
    @io_wake_fd = fd
  end

  pub def signal_io_wake!
    if @io_wake_fd >= 0_i32
      _ = kvm_abi.eventfd_signal(@io_wake_fd)
    end
  end

  pub def set_defer_blk_io!(enabled: Bool)
    @defer_blk_io = enabled
  end

  pub def take_pending_blk_io! -> virtio.PendingBlkIo
    if @pending_blk_io_q.size == 0_u64
      return virtio.PendingBlkIo.empty
    end
    @pending_blk_io_q.pop!
  end

  pub def hdi_blk_needs_superblock_commit?(blk_idx: UInt64) -> Bool
    return false if blk_idx >= @blk_devices.size
    @blk_devices[blk_idx].hdi_needs_superblock_commit?
  end

  pub def hdi_blk_stage_bitmaps!(blk_idx: UInt64) -> Int32
    return -1_i32 if blk_idx >= @blk_devices.size
    @blk_devices[blk_idx].hdi_stage_bitmaps_for_sync!
  end

  pub def hdi_blk_stage_superblock_slot!(blk_idx: UInt64) -> Int32
    return -1_i32 if blk_idx >= @blk_devices.size
    @blk_devices[blk_idx].hdi_stage_superblock_slot_for_sync!
  end

  # Completes a deferred VirtIO-Blk I/O (injecting its MSI-X/INTx IRQ) and pops the next queued
  # VirtIO-Blk descriptor if any, returning the next `PendingBlkIo` for lock-free execution.
  pub def finish_pending_blk_io!(io: virtio.PendingBlkIo, io_ok: Bool) -> virtio.PendingBlkIo
    return virtio.PendingBlkIo.empty if !io.active || io.blk_idx >= @blk_devices.size
    span = virtio_mem_span
    mut irq_needed = @blk_devices[io.blk_idx].complete_pending_io!(span, io, io_ok)
    (more_done, next_io) = @blk_devices[io.blk_idx].process_queue_defer_io!(span, io.slot_idx, io.blk_idx, @defer_blk_io)
    if more_done > 0_u32
      irq_needed = true
    end
    if irq_needed && io.slot_idx < @virtio_slots.size
      vec = queue_msix_vector_for_slot(io.slot_idx, 0_u16)
      deliver_msix_or_intx!(io.slot_idx, vec)
    end
    poll_audio_fast!
    take next_io
  end

  pub def take_pending_ahci_io! -> ahci.PendingAhciIo
    if @pending_ahci_io_q.size == 0_u64
      return ahci.PendingAhciIo.empty
    end
    @pending_ahci_io_q.pop!
  end

  pub def hdi_ahci_needs_superblock_commit?(port_idx: UInt64) -> Bool
    return false if @ahci_devices.size == 0_u64
    @ahci_devices[0].port_hdi_needs_superblock_commit?(port_idx)
  end

  pub def hdi_ahci_stage_bitmaps!(port_idx: UInt64) -> Int32
    return -1_i32 if @ahci_devices.size == 0_u64
    @ahci_devices[0].port_hdi_stage_bitmaps_for_sync!(port_idx)
  end

  pub def hdi_ahci_stage_superblock_slot!(port_idx: UInt64) -> Int32
    return -1_i32 if @ahci_devices.size == 0_u64
    @ahci_devices[0].port_hdi_stage_superblock_slot_for_sync!(port_idx)
  end

  # Completes a deferred AHCI SATA I/O (posting D2H/PIO FIS + syncing INTx IRQ) and pops the next
  # queued AHCI command slot if any, returning the next `PendingAhciIo` for lock-free execution.
  pub def finish_pending_ahci_io!(io: ahci.PendingAhciIo, io_ok: Bool) -> ahci.PendingAhciIo
    return ahci.PendingAhciIo.empty if !io.active || @ahci_devices.size == 0_u64
    _ = @ahci_devices[0].complete_pending_io!(io, io_ok, mut @mem)
    (_, next_io) = @ahci_devices[0].process_pending_defer_io!(mut @mem, @defer_blk_io)
    sync_pci_gsi_level!(@ahci_irq_line)
    poll_audio_fast!
    take next_io
  end

  # Polls host-side background I/O (HDA audio DMA, Bochs-VBE -> HFB0, TAP RX, channels, vsock, HPET).
  # Returns the new HFB0 frame_seq if a new frame was published (else 0).
  pub def prepare_bochs_sync_plan -> fb_shm.BochsSyncPlan
    if @hfb0_devices.size == 0_u64 || !virtio.bochs_vbe_allowed?(@gpu2d.scanout.resource_id, @gpu2d.has_owned_scanout?, @bochs_vbe.enabled?)
      return fb_shm.BochsSyncPlan.empty
    end
    @bochs_vbe.prepare_sync_plan(@hfb0_devices[0])
  end

  pub def commit_bochs_sync_plan!(plan: fb_shm.BochsSyncPlan) -> UInt64
    return 0_u64 if @hfb0_devices.size == 0_u64 || !virtio.bochs_vbe_allowed?(@gpu2d.scanout.resource_id, @gpu2d.has_owned_scanout?, @bochs_vbe.enabled?)
    seq = @bochs_vbe.commit_sync_plan!(plan, mut @hfb0_devices[0])
    if seq > 0_u64
      if plan.width != @framebuffer.width || plan.height != @framebuffer.height
        @framebuffer.width = plan.width
        @framebuffer.height = plan.height
        @framebuffer.stride = plan.width * 4_u32
      end
      if seq > @last_hfb0_seq
        @last_hfb0_seq = seq
      end
    end
    seq
  end

  pub def poll_background_io! -> UInt64
    _ = @debug.poll_trace_expiry!
    span = virtio_mem_span
    new_frame_seq = 0_u64

    # 0. Intel ICH9 HDA real-time BDL DMA audio pacing FIRST (lowest jitter, never starved by display/net)
    if @hda_devices.size > 0_u64
      if @hda_devices[0].poll_audio!(mut @mem) || @hda_devices[0].irq_asserted?
        sync_pci_gsi_level!(@hda_irq_line)
      end
    end

    # 0b. PCIe xHCI 1.2 `usbredir` 0.7 Unix socket polling & async transfer completion
    if @xhci_devices.size > 0_u64
      if @xhci_devices[0].poll_usbredir!(mut @mem) || @xhci_devices[0].irq_asserted?
        deliver_xhci_irq!
      end
    end

    # 1. Bochs-VBE linear VRAM -> HFB0 SHM sync:
    #    32bpp fast path is prepared/executed lock-free outside mtx_box[0] in main.dm (60 Hz);
    #    only non-32bpp legacy boot modes fall back to inline sync_to_hfb0!.
    if @hfb0_devices.size > 0_u64
      if virtio.bochs_vbe_allowed?(@gpu2d.scanout.resource_id, @gpu2d.has_owned_scanout?, @bochs_vbe.enabled?) && @bochs_vbe.bpp != 32_u16
        _ = @bochs_vbe.sync_to_hfb0!(mut @hfb0_devices[0])
      end
      cw = @hfb0_devices[0].current_width
      ch = @hfb0_devices[0].current_height
      if cw > 0_u32 && ch > 0_u32 && (cw != @framebuffer.width || ch != @framebuffer.height)
        @framebuffer.width = cw
        @framebuffer.height = ch
        @framebuffer.stride = cw * 4_u32
      end
      cur_seq = @hfb0_devices[0].current_frame_seq
      if cur_seq > @last_hfb0_seq
        @last_hfb0_seq = cur_seq
        new_frame_seq = cur_seq
      end
    end

    # 2. VirtIO-Net TAP RX polling
    if @net_devices.size > 0_u64 && @net_devices[0].tap_fd >= 0_i32
      if @net_devices[0].poll_rx_all!(span)
        ni = 0_u64
        while ni < @virtio_slots.size
          if @virtio_slots[ni].kind == VSLOT_NET
            vec = queue_msix_vector_for_slot(ni, 0_u16)
            deliver_msix_or_intx!(ni, vec)
            break
          end
          ni += 1_u64
        end
      end
    end

    # 3. VirtIO-Channel host AF_UNIX socket bridge polling (per-queue MSI-X via take_dirty_queues!)
    if @channel.poll_host_sockets!(span)
      ci = 0_u64
      while ci < @virtio_slots.size
        if @virtio_slots[ci].kind == VSLOT_CHANNEL
          deliver_channel_dirty_irqs!(ci, true, 0_u16)
          break
        end
        ci += 1_u64
      end
    end

    # 4. VirtIO-Vsock host call eventfd polling (fallback alongside instant PollSet thread; delivers both q0 RX & q1 TX MSI-X)
    _ = poll_vsock_irqs!

    # 5. HPET timer interrupt polling
    hpet_irqs = @hpet.poll_pending_irqs!
    hi = 0_u64
    while hi < hpet_irqs.size
      _ = @vm.pulse_irq(hpet_irqs[hi])
      @stats.irqs_injected += 1_u64
      hi += 1_u64
    end

    # 6. Flush any pending VirtIO Input events (covers drivers that refill eventq without kicking)
    if @input.transport.driver_ok? && @input.pending_count > 0_u64
      flush_input_irq!
    end
    if @input_kbd.transport.driver_ok? && @input_kbd.pending_count > 0_u64
      flush_kbd_irq!
    end

    # 7. Interactive COM1 stdin polling
    if @config.interactive_serial
      poll_interactive_stdin!
    end

    new_frame_seq
  end

  # Builds a fresh VmConfig snapshot for a clean full-KVM architectural reboot:
  # - Consumes one-shot `boot_once` so post-install reboots boot from disk
  # - Reflects live hot-ejected/inserted removable media (omits ejected empty paths)
  # - Optionally clears `fb_shm_path` during `VirtualMachine.create` so an existing
  #   live `Hfb0Shm` mapping can be seamlessly carried across the reboot without
  #   emitting `HFB0_FLAG_SHUTDOWN` or resetting monotonic `frame_seq`.
  pub def clone_config_for_reboot(preserve_hfb0: Bool = true, preserve_hau0: Bool = true, preserve_usbredir: Bool = true) -> VmConfig
    clone_vm_config(
      @config,
      true,
      preserve_hfb0 && @hfb0_devices.size > 0_u64,
      preserve_hau0 && @hda_devices.size > 0_u64 && @hda_devices[0].shm_open?,
      preserve_usbredir && @xhci_devices.size > 0_u64 && @xhci_devices[0].usbredir_srv.slot_count > 0_u64
    )
  end

  pub def detach_usbredir_for_reboot!(out_box: Array[usbredir.UsbRedirServer])
    return if @xhci_devices.size == 0_u64 || @xhci_devices[0].usbredir_srv.slot_count == 0_u64
    carried = @xhci_devices[0].detach_usbredir_for_reboot!
    out_box.push!(take carried)
  end

  pub def attach_usbredir_from_reboot!(src_box: Array[usbredir.UsbRedirServer], orig_sockets: Array[String])
    return if src_box.size == 0_u64 || @xhci_devices.size == 0_u64
    carried = src_box[0].detach_for_reboot!
    src_box.clear!
    @xhci_devices[0].attach_usbredir_from_reboot!(take carried)
    mut socks = Array[String].new
    i = 0_u64
    while i < orig_sockets.size
      socks.push!(orig_sockets[i].to_string)
      i += 1_u64
    end
    @config.usb_redir_sockets = take socks
  end

  # Detaches live Hau0Shm mapping into `out_box` before dropping an old VirtualMachine on guest reboot
  # so `HAU0_FLAG_SHUTDOWN` is NOT set and an attached audio consumer stays seamlessly connected.
  pub def detach_hau0_for_reboot!(out_box: Array[hda.Hau0Shm])
    return if @hda_devices.size == 0_u64 || !@hda_devices[0].shm_open?
    carried = @hda_devices[0].detach_shm_for_reboot!
    out_box.push!(take carried)
  end

  # Re-attaches a preserved live Hau0Shm mapping from `src_box` onto a freshly rebooted VirtualMachine.
  pub def attach_hau0_from_reboot!(src_box: Array[hda.Hau0Shm], orig_audio_path: StrView)
    return if src_box.size == 0_u64 || @hda_devices.size == 0_u64
    carried = src_box[0].detach_for_reboot!
    src_box.clear!
    @hda_devices[0].attach_shm!(take carried)
    @config.audio_shm_path = orig_audio_path.to_string
  end

  # Detaches live Hfb0Shm mapping into `out_box` before dropping an old VirtualMachine on guest reboot.
  # Disarms the old Hfb0Shm's base/fd in-place so its Drop/close! will NOT set HFB0_FLAG_SHUTDOWN
  # or munmap/close the shared display buffer, while avoiding `take @field` struct-field double-frees.
  pub def detach_hfb0_for_reboot!(out_box: Array[fb_shm.Hfb0Shm])
    return if @hfb0_devices.size == 0_u64
    h = @hfb0_devices[0]
    transferred = fb_shm.Hfb0Shm.new(
      path: h.path.to_string,
      fd: h.fd,
      base: h.base,
      map_size: h.map_size,
      max_width: h.max_width,
      max_height: h.max_height,
      slot_size: h.slot_size,
      buf0_offset: h.buf0_offset,
      buf1_offset: h.buf1_offset,
      cursor_offset: h.cursor_offset,
      cursor_capacity: h.cursor_capacity,
      active_index: h.active_index,
      frame_seq: h.frame_seq,
      cursor_seq: h.cursor_seq,
      flags: h.flags,
      width: h.width,
      height: h.height,
      stride: h.stride,
      pixel_format: h.pixel_format,
      full_sync_remaining: 2_u32,
      prev_dirty_x: 0_u32,
      prev_dirty_y: 0_u32,
      prev_dirty_w: 0_u32,
      prev_dirty_h: 0_u32
    )
    @hfb0_devices[0].base = Ffi.null
    @hfb0_devices[0].fd = -1_i32
    out_box.push!(take transferred)
  end

  # Re-attaches a preserved live Hfb0Shm mapping from `src_box` onto a freshly rebooted VirtualMachine.
  pub def attach_hfb0_from_reboot!(src_box: Array[fb_shm.Hfb0Shm], orig_shm_path: StrView, prev_seq: UInt64)
    return if src_box.size == 0_u64
    h = src_box[0]
    transferred = fb_shm.Hfb0Shm.new(
      path: h.path.to_string,
      fd: h.fd,
      base: h.base,
      map_size: h.map_size,
      max_width: h.max_width,
      max_height: h.max_height,
      slot_size: h.slot_size,
      buf0_offset: h.buf0_offset,
      buf1_offset: h.buf1_offset,
      cursor_offset: h.cursor_offset,
      cursor_capacity: h.cursor_capacity,
      active_index: h.active_index,
      frame_seq: h.frame_seq,
      cursor_seq: h.cursor_seq,
      flags: h.flags,
      width: h.width,
      height: h.height,
      stride: h.stride,
      pixel_format: h.pixel_format,
      full_sync_remaining: 2_u32,
      prev_dirty_x: 0_u32,
      prev_dirty_y: 0_u32,
      prev_dirty_w: 0_u32,
      prev_dirty_h: 0_u32
    )
    src_box[0].base = Ffi.null
    src_box[0].fd = -1_i32
    src_box.clear!
    @hfb0_devices.push!(take transferred)
    @config.fb_shm_path = orig_shm_path.to_string
    @last_hfb0_seq = prev_seq
  end

  # Performs a clean in-place warm UEFI reboot (clears one-shot boot_once so OS installs boot from disk!).
  pub def perform_warm_reset! -> Bool
    return false unless @uefi_booted && @vcpus.size > 0_u64
    # Consume one-shot boot_once and refresh fw_cfg bootorder for the post-install boot
    if !@config.boot_once.empty?
      @config.boot_once = "".to_string
      refresh_fw_cfg_bootorder!
    end
    # Flush PFlash NVRAM before reboot
    if @pflash_devices.size > 0_u64
      _ = @pflash_devices[0].flush_all!
    end
    # Reset BSP to UEFI architectural reset vector and APs to UNINITIALIZED
    _ = x86_cpu.setup_real_mode_uefi_reset!(mut @vcpus[0])
    _ = @vcpus[0].set_mp_state(KVM_MP_STATE_RUNNABLE)
    @vcpus[0].set_immediate_exit!(false)
    vi = 1_u64
    while vi < @vcpus.size
      _ = x86_cpu.setup_real_mode_uefi_reset!(mut @vcpus[vi])
      _ = @vcpus[vi].set_mp_state(KVM_MP_STATE_UNINITIALIZED)
      @vcpus[vi].set_immediate_exit!(false)
      vi += 1_u64
    end
    # Reset guest reset/poweroff flags
    @reset_ctrl.reset_requested = false
    @ps2.reset_requested = false
    @fast_a20.reset_requested = false
    @acpi_pm.poweroff_requested = false
    @gpu2d.reset_scanout_ownership!
    @state = VmRunState::Running
    true
  end

  pub def shutdown_cleanup!
    @serial.flush_mirror!
    if @pflash_devices.size > 0_u64
      _ = @pflash_devices[0].flush_all!
      @pflash_devices[0].close!
    end
    if @hfb0_devices.size > 0_u64
      @hfb0_devices[0].set_shutdown!
      @hfb0_devices[0].close!
    end
    if @ahci_devices.size > 0_u64
      @ahci_devices[0].close!
    end
    if @hda_devices.size > 0_u64
      @hda_devices[0].shutdown_shm!
      @hda_devices[0].close!
    end
    if @xhci_devices.size > 0_u64
      @xhci_devices[0].close!
    end
    if @helios_gpu_devices.size > 0_u64
      @helios_gpu_devices[0].unbind_kvm_ioeventfds!(@vm)
      @helios_gpu_devices[0].close!
    end
    bi = 0_u64
    while bi < @blk_devices.size
      @blk_devices[bi].close!
      bi += 1_u64
    end
    ni = 0_u64
    while ni < @net_devices.size
      @net_devices[ni].close!
      ni += 1_u64
    end
    if @vsock_devices.size > 0_u64
      if @vsock_ioeventfd_bound
        @vsock_devices[0].unbind_kvm_ioeventfds!(@vm, @vsock_ioeventfd_gpa)
        @vsock_ioeventfd_bound = false
        @vsock_ioeventfd_gpa = 0_u64
      end
      @vsock_devices[0].close!
    end
    @channel.close!
    ri = 0_u64
    while ri < @rng_devices.size
      @rng_devices[ri].close!
      ri += 1_u64
    end
  end

  pub def poll_interactive_stdin!
    return unless @config.interactive_serial
    match sys.poll_fd(0_i32, sys.POLLIN, 0_i32)
      when Ok(revents)
        if (revents & sys.POLLIN) != 0_i32
          match kvm_abi.fd_read_nonblock(0_i32, 64_u64)
            when Ok(chunk)
              if chunk.size > 0_u64
                if @serial.push_rx_bytes!(chunk)
                  _ = @vm.pulse_irq(COM1_IRQ)
                  @stats.irqs_injected += 1_u64
                end
              end
            when Err(_) then nil
          end
        end
      when Err(_) then nil
    end
  end

  pub def run_loop!(max_exits: UInt64 = 100000_u64) -> Result[VmRunState, String]
    steps = 0_u64
    while steps < max_exits
      if @config.interactive_serial && (steps & 63_u64) == 0_u64
        poll_interactive_stdin!
      end
      cont = try step_vcpu!(0_u64)
      break unless cont
      steps += 1_u64
    end
    @serial.flush_mirror!
    Ok(@state)
  end

  # ==========================================================================
  # Native Control Actions (Invoked by HyperionCtl)
  # ==========================================================================

  pub def is_running? -> Bool
    @state == VmRunState::Running
  end

  def sync_acpi_sci_irq!
    pending = @acpi_pm.sci_pending?
    _ = @vm.set_irq_level!(9_u32, pending)
    if pending
      @stats.irqs_injected += 1_u64
    end
  end

  pub def request_powerdown!
    @acpi_pm.trigger_power_button!
    if @acpi_pm.sci_pending?
      sync_acpi_sci_irq!
    else
      # Fallback if guest hasn't enabled PM1a_EN bit 8 yet: assert level-triggered SCI briefly
      _ = @vm.pulse_irq(9_u32)
      @stats.irqs_injected += 1_u64
    end
  end

  pub def detach_debug_for_reboot!(out_box: Array[debug_trace.DebugTracer], reason: StrView)
    @debug.snapshot_before_reset!(reason)
    out_box.clear!
    carried = @debug
    @debug = debug_trace.DebugTracer.create
    out_box.push!(take carried)
  end

  pub def attach_debug_from_reboot!(src_box: Array[debug_trace.DebugTracer])
    return if src_box.size == 0_u64
    carried = src_box.pop!
    @debug = take carried
  end

  pub def request_reset!
    @state = VmRunState::ResetRequested
    i = 0_u64
    while i < @vcpus.size
      @vcpus[i].set_immediate_exit!(true)
      i += 1_u64
    end
  end

  pub def request_stop!
    @state = VmRunState::Stopped
    i = 0_u64
    while i < @vcpus.size
      @vcpus[i].set_immediate_exit!(true)
      i += 1_u64
    end
  end

  pub def request_pause!
    @state = VmRunState::Paused
    i = 0_u64
    while i < @vcpus.size
      @vcpus[i].set_immediate_exit!(true)
      i += 1_u64
    end
  end

  pub def request_resume!
    if @state == VmRunState::Paused || @state == VmRunState::Halted || @state == VmRunState::Created
      @state = VmRunState::Running
      i = 0_u64
      while i < @vcpus.size
        @vcpus[i].set_immediate_exit!(false)
        i += 1_u64
      end
    end
  end

  pub def set_balloon_target_mib!(mib: UInt32)
    @balloon.set_target_mib!(mib)
  end

  pub def set_display_size!(width: UInt32, height: UInt32) -> Result[Unit, String]
    if width < 64_u32 || width > 7680_u32 || height < 64_u32 || height > 4320_u32
      return Err("display size #{width}x#{height} out of bounds (64..7680 x 64..4320)")
    end
    w = (width / 2_u32) * 2_u32
    h = (height / 2_u32) * 2_u32
    @config.fb_width = w
    @config.fb_height = h
    @framebuffer.mmio_write!(@framebuffer.ctrl_gpa + 0x08_u64, 4_u32, w.to_u64)
    @framebuffer.mmio_write!(@framebuffer.ctrl_gpa + 0x0C_u64, 4_u32, h.to_u64)
    @bochs_vbe.set_preferred_size!(w, h)
    @gpu2d.set_display_size!(w, h)
    if @has_helios_gpu && @helios_gpu_devices.size > 0_u64
      if @helios_gpu_devices[0].set_display_size!(w, h)
        deliver_helios_gpu_irq!(helios_gpu.HELIOS_VEC_RESIZE)
      end
    end
    gi = 0_u64
    while gi < @virtio_slots.size
      if @virtio_slots[gi].kind == VSLOT_GPU2D
        deliver_msix_or_intx!(gi, @gpu2d.transport.msix_config)
        break
      end
      gi += 1_u64
    end
    Ok(Unit)
  end

  pub def eject_media!(device: StrView, force: Bool = false) -> Result[Unit, String]
    i = 0_u64
    while i < @config.disks.size
      if @config.disks[i].id == device || @config.disks[i].serial == device
        if !@config.disks[i].removable && !@config.disks[i].read_only
          return Err("device '#{device}' is not removable media")
        end
        if i < @disk_attachments.size && @disk_attachments[i].is_ahci && @ahci_devices.size > 0_u64
          _ = try @ahci_devices[0].eject_port!(@disk_attachments[i].ahci_port, force)
          @config.disks[i].path = "".to_string
          return Ok(Unit)
        elsif i < @disk_attachments.size && !@disk_attachments[i].is_ahci
          bidx = @disk_attachments[i].blk_index
          if bidx < @blk_devices.size
            _ = try @blk_devices[bidx].eject!
          end
          @config.disks[i].path = "".to_string
          return Ok(Unit)
        end
        @config.disks[i].path = "".to_string
        return Ok(Unit)
      end
      i += 1_u64
    end
    Err("block device '#{device}' not found")
  end

  pub def insert_media!(device: StrView, path: StrView) -> Result[Unit, String]
    if path.empty?
      return Err("media path cannot be empty")
    end
    i = 0_u64
    while i < @config.disks.size
      if @config.disks[i].id == device || @config.disks[i].serial == device
        if !@config.disks[i].removable && !@config.disks[i].read_only
          return Err("device '#{device}' is not removable media")
        end
        if i < @disk_attachments.size && @disk_attachments[i].is_ahci && @ahci_devices.size > 0_u64
          _ = try @ahci_devices[0].insert_port!(@disk_attachments[i].ahci_port, path)
          @config.disks[i].path = path.to_string
          return Ok(Unit)
        elsif i < @disk_attachments.size && !@disk_attachments[i].is_ahci
          bidx = @disk_attachments[i].blk_index
          if bidx < @blk_devices.size
            _ = try @blk_devices[bidx].insert!(path)
          end
          @config.disks[i].path = path.to_string
          return Ok(Unit)
        end
        @config.disks[i].path = path.to_string
        return Ok(Unit)
      end
      i += 1_u64
    end
    Err("block device '#{device}' not found")
  end

  pub def inject_abs_pointer!(x: UInt32, y: UInt32)
    @input.inject_mouse_move!(x, y)
    flush_input_irq!
  end

  pub def inject_mouse_move!(x: Int32, y: Int32, absolute: Bool, abs_x: UInt32, abs_y: UInt32, has_abs: Bool = false)
    return unless @input.transport.driver_ok?
    if absolute
      fb_w = if @hfb0_devices.size > 0_u64 && @hfb0_devices[0].current_width > 0_u32
        @hfb0_devices[0].current_width
      else
        @framebuffer.width
      end
      fb_h = if @hfb0_devices.size > 0_u64 && @hfb0_devices[0].current_height > 0_u32
        @hfb0_devices[0].current_height
      else
        @framebuffer.height
      end
      use_raw_abs = has_abs || abs_x > 0_u32 || abs_y > 0_u32
      ax = if use_raw_abs
        if abs_x > 32767_u32 then 32767_u32 else abs_x end
      elsif x >= 0_i32 && fb_w > 1_u32
        scaled = (x.to_u64 * 32767_u64) / (fb_w.to_u64 - 1_u64)
        if scaled > 32767_u64 then 32767_u32 else scaled.to_u32 end
      else
        0_u32
      end
      ay = if use_raw_abs
        if abs_y > 32767_u32 then 32767_u32 else abs_y end
      elsif y >= 0_i32 && fb_h > 1_u32
        scaled = (y.to_u64 * 32767_u64) / (fb_h.to_u64 - 1_u64)
        if scaled > 32767_u64 then 32767_u32 else scaled.to_u32 end
      else
        0_u32
      end
      @input.inject_mouse_move!(ax, ay)
    else
      @input.inject_rel_mouse!(x, y)
    end
    flush_input_irq!
  end

  pub def inject_key!(scancode: UInt16, pressed: Bool)
    # Once the guest OS has bound the VirtIO Keyboard (DRIVER_OK), deliver exclusively
    # to VirtIO Keyboard so PS/2 i8042 (atkbd/i8042prt) never double-fires or races.
    # During firmware / bootloader (OVMF / GRUB / WinPE), deliver via PS/2 i8042 IRQ 1.
    if @input_kbd.transport.driver_ok?
      @input_kbd.inject_xt_scancode!(scancode.to_u32, pressed)
      flush_kbd_irq!
    else
      @ps2.push_xt_scancode!(scancode.to_u32, pressed)
      if @ps2.take_irq1_pending!
        _ = @vm.pulse_irq(1_u32)
        @stats.irqs_injected += 1_u64
      end
    end
  end

  pub def inject_button!(button: UInt16, pressed: Bool)
    return unless @input.transport.driver_ok?
    @input.inject_button!(button, pressed)
    flush_input_irq!
  end

  pub def inject_mouse_button!(button: UInt8, pressed: Bool)
    return unless @input.transport.driver_ok?
    @input.inject_mouse_button!(button, pressed)
    flush_input_irq!
  end

  def normalize_wheel_notches(delta: Int32) -> Int32
    return 0_i32 if delta == 0_i32
    # Clients commonly send Win32/HID-style 120-unit wheel notches (+/-120 per click);
    # normalize to +/-1..8 evdev REL_WHEEL clicks while preserving direct +/-1 callers.
    steps = if delta >= 120_i32 || delta <= -120_i32
      delta / 120_i32
    else
      delta
    end
    if steps > 8_i32
      8_i32
    elsif steps < -8_i32
      -8_i32
    else
      steps
    end
  end

  pub def inject_mouse_wheel!(dx: Int32, dy: Int32)
    return unless @input.transport.driver_ok?
    ndx = normalize_wheel_notches(dx)
    ndy = normalize_wheel_notches(dy)
    return if ndx == 0_i32 && ndy == 0_i32
    @input.inject_mouse_wheel!(ndx, ndy)
    flush_input_irq!
  end

  def flush_input_irq!
    span = virtio_mem_span
    if @input.flush_pending!(span)
      i = 0_u64
      while i < @virtio_slots.size
        if @virtio_slots[i].kind == VSLOT_INPUT
          vec = queue_msix_vector_for_slot(i, 0_u16)
          deliver_msix_or_intx!(i, vec)
          break
        end
        i += 1_u64
      end
    end
  end

  def flush_kbd_irq!
    span = virtio_mem_span
    if @input_kbd.flush_pending!(span)
      i = 0_u64
      while i < @virtio_slots.size
        if @virtio_slots[i].kind == VSLOT_INPUT_KBD
          vec = queue_msix_vector_for_slot(i, 0_u16)
          deliver_msix_or_intx!(i, vec)
          break
        end
        i += 1_u64
      end
    end
  end
end

# ============================================================================
# Built-in Live /dev/kvm Self-Test Guests (16-bit Real Mode & 64-bit Long Mode)
# ============================================================================

pub struct RealModeSelfTestResult
  serial_output: String
  rtc_hour_bcd: UInt8
  rtc_year_bcd: UInt8
  poweroff_clean: Bool
  exits_total: UInt64
end

pub struct LongMode64SelfTestResult
  serial_output: String
  boot_info_magic: UInt32
  ecam_root_vid_did: UInt32
  tpm_crb_intf_id: UInt32
  halted_clean: Bool
  exits_total: UInt64
end

def push_com1_string_bytes!(mut code: Array[UInt8], text: StrView, long_mode_64: Bool)
  # mov dx, 0x03F8
  if long_mode_64
    code.push!(0x66_u8) # operand-size prefix for 16-bit DX in 64-bit mode
  end
  code.push!(0xBA_u8)
  code.push!(0xF8_u8)
  code.push!(0x03_u8)
  b = text.as_bytes
  i = 0_u64
  while i < b.size
    code.push!(0xB0_u8) # mov al, imm8
    code.push!(b[i])
    code.push!(0xEE_u8) # out dx, al
    i += 1_u64
  end
end

# (a) 16-bit Real Mode Guest:
#   - Writes "HYPERION-RM-OK\n" to COM1 (0x3F8)
#   - Reads host UTC RTC hour (CMOS 0x04 -> BL) and year (CMOS 0x09 -> BH)
#   - Triggers clean ACPI S5 poweroff via PM1a_CNT (port 0x604 <- 0x3400)
pub def build_real_mode_selftest_code -> Array[UInt8]
  code = Array[UInt8].new
  push_com1_string_bytes!(mut code, "HYPERION-RM-OK\n", false)

  # Read CMOS RTC Hour (reg 0x04) -> BL
  code.push!(0xB0_u8); code.push!(0x04_u8) # mov al, 0x04
  code.push!(0xE6_u8); code.push!(0x70_u8) # out 0x70, al
  code.push!(0xE4_u8); code.push!(0x71_u8) # in al, 0x71
  code.push!(0x88_u8); code.push!(0xC3_u8) # mov bl, al

  # Read CMOS RTC Year (reg 0x09) -> BH
  code.push!(0xB0_u8); code.push!(0x09_u8) # mov al, 0x09
  code.push!(0xE6_u8); code.push!(0x70_u8) # out 0x70, al
  code.push!(0xE4_u8); code.push!(0x71_u8) # in al, 0x71
  code.push!(0x88_u8); code.push!(0xC7_u8) # mov bh, al

  # ACPI S5 poweroff: outw 0x604, 0x3400 (SLP_EN=1<<13 | SLP_TYP=5<<10)
  code.push!(0xBA_u8); code.push!(0x04_u8); code.push!(0x06_u8) # mov dx, 0x0604
  code.push!(0xB8_u8); code.push!(0x00_u8); code.push!(0x34_u8) # mov ax, 0x3400
  code.push!(0xEF_u8)                                           # out dx, ax
  code.push!(0xF4_u8)                                           # hlt (fallback)
  code
end

# (b) 64-bit Long Mode Guest (running under 4-level identity paging):
#   - Reads HyperionBootInfoPort magic (port 0x520 -> R8D = "HYPR" 0x48595052)
#   - Reads PCIe ECAM Root Complex Vendor/Device ID ([0xE000_0000] -> R9D = 0x0001_4859)
#   - Reads TPM 2.0 CRB Interface ID ([0xFED4_0030] -> R10D = 0x0000_4111)
#   - Writes "HYPERION-LM64-OK\n" to COM1 (0x3F8)
#   - Executes HLT cleanly
pub def build_long_mode_64_selftest_code -> Array[UInt8]
  code = Array[UInt8].new

  # 1. Read HyperionBootInfoPort magic at port 0x520 -> r8d
  code.push!(0x66_u8); code.push!(0xBA_u8); code.push!(0x20_u8); code.push!(0x05_u8) # mov dx, 0x0520
  code.push!(0xED_u8)                                                                 # in eax, dx
  code.push!(0x41_u8); code.push!(0x89_u8); code.push!(0xC0_u8)                      # mov r8d, eax

  # 2. Read PCIe ECAM Root Complex Vendor/Device ID at 0xE000_0000 -> r9d
  code.push!(0xB8_u8); code.push!(0x00_u8); code.push!(0x00_u8); code.push!(0x00_u8); code.push!(0xE0_u8) # mov eax, 0xE0000000
  code.push!(0x44_u8); code.push!(0x8B_u8); code.push!(0x08_u8)                                            # mov r9d, dword ptr [rax]

  # 3. Read TPM 2.0 CRB Interface ID at 0xFED4_0030 -> r10d
  code.push!(0xB8_u8); code.push!(0x30_u8); code.push!(0x00_u8); code.push!(0xD4_u8); code.push!(0xFE_u8) # mov eax, 0xFED40030
  code.push!(0x44_u8); code.push!(0x8B_u8); code.push!(0x10_u8)                                            # mov r10d, dword ptr [rax]

  # 4. Write "HYPERION-LM64-OK\n" to COM1
  push_com1_string_bytes!(mut code, "HYPERION-LM64-OK\n", true)

  # 5. Clean ACPI S5 shutdown (in-kernel IRQCHIP absorbs HLT waiting for IRQ, so signal PM1a_CNT S5!)
  code.push!(0x66_u8); code.push!(0xBA_u8); code.push!(0x04_u8); code.push!(0x06_u8) # mov dx, 0x0604
  code.push!(0x66_u8); code.push!(0xB8_u8); code.push!(0x00_u8); code.push!(0x34_u8) # mov ax, 0x3400
  code.push!(0x66_u8); code.push!(0xEF_u8)                                           # out dx, ax
  code.push!(0xF4_u8)                                                                # hlt (fallback)
  code
end

pub def run_selftest_real_mode -> Result[RealModeSelfTestResult, String]
  cfg = VmConfig.new_default("selftest-rm16", 1_u32, 32_u64)
  vm = try VirtualMachine.create(take cfg)
  code = build_real_mode_selftest_code
  _ = try vm.mem.write_bytes!(0x1000_u64, code)
  _ = try vm.setup_real_mode_at!(0x0100_u16, 0x0000_u64, 0x7C00_u64)
  final_state = try vm.run_loop!(1000_u64)
  regs = try vm.vcpus[0].get_regs

  hour_bcd = (regs.rbx & 0xFF_u64).to_u8
  year_bcd = ((regs.rbx >> 8_u64) & 0xFF_u64).to_u8
  Ok(RealModeSelfTestResult.new(
    serial_output: vm.serial.output_string,
    rtc_hour_bcd: hour_bcd,
    rtc_year_bcd: year_bcd,
    poweroff_clean: final_state == VmRunState::PowerOff && vm.acpi_pm.poweroff_requested,
    exits_total: vm.stats.exits_total
  ))
end

pub def run_selftest_long_mode_64 -> Result[LongMode64SelfTestResult, String]
  cfg = VmConfig.new_default("selftest-lm64", 1_u32, 64_u64)
  vm = try VirtualMachine.create(take cfg)
  code = build_long_mode_64_selftest_code
  entry_gpa = 0x0010_0000_u64
  stack_gpa = 0x0020_0000_u64
  _ = try vm.mem.write_bytes!(entry_gpa, code)
  _ = try vm.setup_long_mode_64!(
    entry_gpa,
    stack_gpa,
    0x9000_u64,
    0x0500_u64,
    4_u64,
    0_u64
  )
  final_state = try vm.run_loop!(1000_u64)
  regs = try vm.vcpus[0].get_regs

  Ok(LongMode64SelfTestResult.new(
    serial_output: vm.serial.output_string,
    boot_info_magic: (regs.r8 & 0xFFFFFFFF_u64).to_u32,
    ecam_root_vid_did: (regs.r9 & 0xFFFFFFFF_u64).to_u32,
    tpm_crb_intf_id: (regs.r10 & 0xFFFFFFFF_u64).to_u32,
    halted_clean: final_state == VmRunState::PowerOff || final_state == VmRunState::Halted,
    exits_total: vm.stats.exits_total
  ))
end

# ============================================================================
# Phase 2 Live /dev/kvm Self-Tests: Concurrent 2-vCPU SMP & OVMF UEFI Probe
# ============================================================================

pub struct SmpSelfTestResult
  vcpu0_marker: UInt32
  vcpu1_marker: UInt32
  atomic_counter: UInt32
  vcpu0_rc: Int32
  vcpu1_rc: Int32
  ok: Bool
end

# 64-bit SMP worker guest run concurrently on BOTH vCPU 0 and vCPU 1:
#   1. CPUID(EAX=1) -> EBX[31:24] = hardware APIC ID (0 on BSP, 1 on AP)
#   2. Compute marker = 0x48590010 | apic_id -> store dword at [RSI + apic_id * 8]
#   3. LOCK ADD dword ptr [RSI + 0x10], 1  (atomic cross-vCPU shared memory increment)
#   4. OUT 0xE9, AL -> clean single-exit return from KVM_RUN on each OS pthread!
pub def build_smp_worker_64_code -> Array[UInt8]
  code = Array[UInt8].new
  # mov eax, 1; cpuid
  code.push!(0xB8_u8); code.push!(0x01_u8); code.push!(0x00_u8); code.push!(0x00_u8); code.push!(0x00_u8)
  code.push!(0x0F_u8); code.push!(0xA2_u8)
  # mov eax, ebx; shr eax, 24; mov ecx, eax
  code.push!(0x89_u8); code.push!(0xD8_u8)
  code.push!(0xC1_u8); code.push!(0xE8_u8); code.push!(0x18_u8)
  code.push!(0x89_u8); code.push!(0xC1_u8)
  # or eax, 0x48590010
  code.push!(0x0D_u8); code.push!(0x10_u8); code.push!(0x00_u8); code.push!(0x59_u8); code.push!(0x48_u8)
  # mov dword ptr [rsi + rcx*8], eax
  code.push!(0x89_u8); code.push!(0x04_u8); code.push!(0xCE_u8)
  # lock add dword ptr [rsi + 0x10], 1
  code.push!(0xF0_u8); code.push!(0x83_u8); code.push!(0x46_u8); code.push!(0x10_u8); code.push!(0x01_u8)
  # out 0xE9, al (immediate clean KVM_EXIT_IO back to host vCPU thread)
  code.push!(0xE6_u8); code.push!(0xE9_u8)
  code
end

pub def run_selftest_smp_2vcpu -> Result[SmpSelfTestResult, String]
  cfg = VmConfig.new_default("selftest-smp2", 2_u32, 32_u64)
  vm = try VirtualMachine.create_smp(take cfg)
  if vm.vcpus.size < 2_u64
    return Err("expected 2 SMP vCPUs, got #{vm.vcpus.size}")
  end

  code_gpa = 0x0010_0000_u64
  shared_gpa = 0x0030_0000_u64
  _ = try vm.mem.zero_range!(shared_gpa, 4096_u64)
  _ = try vm.mem.write_bytes!(code_gpa, build_smp_worker_64_code)

  # Configure BOTH vCPU 0 (BSP) and vCPU 1 (AP) in 64-bit Long Mode with separate stacks
  _ = try vm.setup_long_mode_64_vcpu!(0_u64, code_gpa, 0x0020_0000_u64, 0x9000_u64, 0x0500_u64, 4_u64, shared_gpa)
  _ = try vm.setup_long_mode_64_vcpu!(1_u64, code_gpa, 0x0021_0000_u64, 0x9000_u64, 0x0500_u64, 4_u64, shared_gpa)

  fd0 = vm.vcpus[0].raw_fd
  fd1 = vm.vcpus[1].raw_fd

  # Execute BOTH vCPUs concurrently on real OS pthreads via structured `task_scope`!
  rc0: Int32 = -1_i32
  rc1: Int32 = -1_i32
  task_scope do |s|
    t0 = s.spawn { kvm_abi.kvm_run(fd0) }
    rc1 = kvm_abi.kvm_run(fd1)
    rc0 = t0.join
  end

  m0 = try vm.mem.read_u32(shared_gpa)
  m1 = try vm.mem.read_u32(shared_gpa + 8_u64)
  cnt = try vm.mem.read_u32(shared_gpa + 16_u64)
  ok = rc0 == 0_i32 && rc1 == 0_i32 && m0 == 0x48590010_u32 && m1 == 0x48590011_u32 && cnt == 2_u32

  Ok(SmpSelfTestResult.new(
    vcpu0_marker: m0,
    vcpu1_marker: m1,
    atomic_counter: cnt,
    vcpu0_rc: rc0,
    vcpu1_rc: rc1,
    ok: ok
  ))
end

pub struct UefiProbeResult
  skipped: Bool
  code_path: String
  code_gpa: UInt64
  code_size: UInt64
  vars_gpa: UInt64
  vars_size: UInt64
  exits_executed: UInt64
  io_exits: UInt64
  mmio_exits: UInt64
  final_rip: UInt64
  final_cr0: UInt64
  clean: Bool
end

pub def run_selftest_uefi_probe(max_exits: UInt64 = 2000_u64) -> Result[UefiProbeResult, String]
  ovmf = boot.find_ovmf_paths
  if !ovmf.found
    return Ok(UefiProbeResult.new(
      skipped: true, code_path: "".to_string,
      code_gpa: 0_u64, code_size: 0_u64, vars_gpa: 0_u64, vars_size: 0_u64,
      exits_executed: 0_u64, io_exits: 0_u64, mmio_exits: 0_u64,
      final_rip: 0_u64, final_cr0: 0_u64, clean: true
    ))
  end

  tmp_vars = "".to_string
  if !ovmf.vars_path.empty?
    tmp_vars = "/tmp/hyperion_selftest_ovmf_vars.fd".to_string
    _ = match fs.copy_file(ovmf.vars_path, tmp_vars)
      when Ok(_) then Unit
      when Err(_) then tmp_vars = "".to_string
    end
  end

  cfg = VmConfig.new_default("selftest-ovmf", 1_u32, 512_u64)
  cfg.with_q35!(true)
  cfg.with_uefi!(ovmf.code_path, tmp_vars, false)
  cfg.serial_stdout = false
  vm = try VirtualMachine.create(take cfg)
  load_res = match vm.boot_uefi!(ovmf.code_path, tmp_vars)
    when Ok(r) then r
    when Err(e)
      if !tmp_vars.empty?
        _ = fs.remove_file(tmp_vars)
      end
      return Err(e)
  end

  steps = 0_u64
  clean = true
  while steps < max_exits
    step_res = vm.step_vcpu!(0_u64)
    match step_res
      when Ok(cont)
        steps += 1_u64
        break unless cont
      when Err(e)
        if !tmp_vars.empty?
          _ = fs.remove_file(tmp_vars)
        end
        return Err("UEFI probe faulted at exit #{steps}: #{e}")
    end
  end

  regs = try vm.vcpus[0].get_regs
  sregs = try vm.vcpus[0].get_sregs

  if !tmp_vars.empty?
    _ = fs.remove_file(tmp_vars)
  end

  Ok(UefiProbeResult.new(
    skipped: false,
    code_path: ovmf.code_path.to_string,
    code_gpa: load_res.code_gpa,
    code_size: load_res.code_size,
    vars_gpa: load_res.vars_gpa,
    vars_size: load_res.vars_size,
    exits_executed: vm.stats.exits_total,
    io_exits: vm.stats.exits_io_in + vm.stats.exits_io_out,
    mmio_exits: vm.stats.exits_mmio_read + vm.stats.exits_mmio_write,
    final_rip: regs.rip,
    final_cr0: sregs.cr0,
    clean: clean && vm.stats.exits_total > 0_u64
  ))
end
