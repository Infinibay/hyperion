<p align="center">
  <a href="https://www.infinibay.net">
    <img src="./docs/assets/banner.png" alt="Hyperion — Pure-Demantoid Linux KVM Virtual Machine Monitor" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://github.com/Infinibay/hyperion/releases/tag/v0.2.2"><img src="https://img.shields.io/badge/Release-v0.2.2-10b981?style=flat-square" alt="Release v0.2.2" /></a>
  <img src="https://img.shields.io/badge/Language-100%25%20Demantoid-06b6d4?style=flat-square" alt="100% Demantoid" />
  <img src="https://img.shields.io/badge/dm%20verify-1348%2F1348%20Theorems-10b981?style=flat-square" alt="1348 Verified Theorems" />
  <img src="https://img.shields.io/badge/Test%20Suites-36%2F36%20(100%25)-6366f1?style=flat-square" alt="36/36 Test Suites" />
  <a href="https://github.com/Infinibay/Infinibay"><img src="https://img.shields.io/badge/Part%20of-Infinibay%20v0.2.2-0284c7?style=flat-square" alt="Part of Infinibay" /></a>
  <img src="https://img.shields.io/badge/License-AGPL--3.0--or--later-334155?style=flat-square" alt="License AGPL-3.0" />
</p>

# Hyperion — 100% Pure Demantoid Linux KVM Virtualization Library & VMM

> **100% Pure Demantoid (`.dm` files only) · ZERO Custom C Files · Standalone Generic Linux KVM VMM · Formally Verified Contracts (`dm verify` + `specs.lock`) · Full 54-Module Architecture**

Hyperion is a standalone, general-purpose Linux KVM virtualization library and Virtual Machine Monitor (VMM) written 100% in **Demantoid** — with zero custom C source files, zero QEMU/libvirt runtime dependencies, and **1,348 formally verified theorems** (`verified total def`, pinned in [`specs.lock`](specs.lock)) proved by the native pure-Rust Demantoid verifier.

See **[RFC-0004: Hyperion VMM Architecture, Device ABI & Control Protocol](docs/RFC-0004-HYPERION-VMM-ARCHITECTURE.md)** for the full normative specification (GPA/PCIe/ACPI map, unified Helios WDDM 2.x Virtual GPU `4859:0201`, `HIRQ` `SCM_RIGHTS` bridge, `HFB0`, `HAU0`, `hyperionctl/1.0`, concurrency invariants, and verification gates).

It boots unmodified UEFI & direct-kernel operating systems (Linux, Windows 11 with Secure Boot + TPM 2.0 + Hyper-V enlightenments, confidential SEV-SNP/TDX workloads, and multi-architecture ARM64/RISC-V guests) via composable hardware configuration or generic JSON specs (`hyperion run --spec <spec.json>`), controlled over a multi-client NDJSON Unix domain socket protocol (`hyperionctl/1.0` & transactional `HyperionCtl v2`).

```mermaid
flowchart LR
  CTL["HyperionCtl v1/v2<br/>(AF_UNIX NDJSON)"] --> VMM["VirtualMachine Engine<br/>(x86-64 Q35 · ARM64 · RISC-V)"]
  VMM --> KVM["Linux /dev/kvm<br/>vCPUs · Hyper-V · SEV-SNP/TDX"]
  VMM --> STO["Storage Plane<br/>HDI v1 · QCOW2 · NVMe · io_uring"]
  VMM --> GPU["Display & vGPU<br/>HFB0 · VirtIO-GPU · Helios IVSHMEM"]
  VMM --> BUS["Guest Fabric<br/>HyperBus · vhost-vsock · TPM 2.0"]
  VMM --> SEC["Isolation<br/>Device-Driven seccomp-bpf · Landlock"]
```

---

## Architecture

```
hyperion/
├── demantoid.toml                # Demantoid package manifest (verify_gate + per-module [capabilities])
├── specs.lock                    # Cryptographic SHA-256 lock of all 1,348 verified theorems
├── docs/
│   ├── RFC-0004-HYPERION-VMM-ARCHITECTURE.md # Normative VMM, PCI 4859:0201, HFB0/HAU0 & HyperionCtl spec
│   ├── BENCHMARKS.md             # Bare-metal vs Hyperion KVM/HDI/Helios benchmarks
│   └── ROADMAP_DECISIONS.md      # Architectural decisions & roadmap records
├── src/
│   ├── # --- Core KVM VMM Engine ---
│   ├── kvm_abi.dm                # Pure-Demantoid Linux KVM/TAP/Vhost/VFIO/POSIX syscall ABI (libc only)
│   ├── memory.dm                 # Formally verified x86-64 RAM split (<3 GiB / >=4 GiB), memslots, VRAM & external SHM
│   ├── kvm.dm                    # RAII KvmSystem, KvmVm, KvmVcpu, KVM_RUN zero-copy exit decoding & level INTx
│   ├── x86_cpu.dm                # SMP CPUID, AMD/Intel topology, Hyper-V enlightenments, 64-bit page tables & GDT
│   ├── pci.dm                    # Q35/standard PCIe ECAM (0xE000_0000) + dynamic BAR relocation + IvshmemPci (1AF4:1110)
│   ├── firmware.dm               # OVMF fw_cfg PIO/DMA interface & debugcon (0x402)
│   ├── pflash.dm                 # CFI PFlash01 MMIO device for persistent UEFI NVRAM (OVMF_VARS)
│   ├── hpet.dm                   # HPET MMIO timer (0xFED0_0000)
│   ├── acpi.dm                   # Binary ACPI 6.x (RSDP/XSDT/FADT/MADT/MCFG/HPET/TPM2/DSDT + table-loader) & SMBIOS 3.0
│   ├── ahci.dm                   # Intel ICH9 AHCI 1.3.1 SATA disk & ATAPI CD-ROM HBA (8086:2922)
│   ├── qcow2.dm                  # Fail-closed QCOW2 v2/v3 parser & cluster translator + unified BlockImage (RAW/QCOW2/HDI)
│   ├── hdi.dm                    # Linux-native HDI v1 disk engine (1:1 data plane, FICLONE CoW, PUNCH_HOLE TRIM, CBT, SSE4.2 CRC32C, AVX2 SIMD)
│   ├── iso9660.dm                # Verified ISO-9660 filesystem reader for direct ISO kernel extraction
│   ├── devices.dm                # 16550A UART, UTC CMOS RTC, PS/2 i8042, ACPI PM S5, BootInfoPort, HyperionDeviceBus
│   ├── tpm.dm                    # TPM 2.0 CRB (0xFED4_0000) built-in command engine & swtpm SCM_RIGHTS socket bridge
│   ├── fb_shm.dm                 # Double-buffered HFB0 shared-memory scanout & Bochs-VBE/VGA linear VRAM display
│   ├── helios_gpu.dm             # Unified Helios WDDM 2.x Virtual GPU (4859:0201), GOP ROM, VSync timerfd, ioeventfd, HIRQ
│   ├── hda.dm                    # Intel ICH9 HDA audio controller (8086:293E) & HAU0 duplex SHM ring
│   ├── usbredir.dm               # Native usbredir 0.7 AF_UNIX bridge (4 virtual USB slots)
│   ├── debug_trace.dm            # Live hardware I/O & PCI/IRQ forensic ring tracer
│   ├── vhost.dm                  # Kernel vhost-vsock & vhost-net backend + VirtioVsockPci (1AF4:1053)
│   ├── virtio.dm                 # Dual-slot Split Virtqueue DMA + VirtIO 1.2 (Blk, Net, Channel, Rng, Input, Balloon, Gpu2d)
│   ├── boot.dm                   # Linux x86-64 bzImage Boot Protocol v2.15 + UEFI/OVMF PFlash01 Loader
│   ├── vmm.dm                    # Composable VmConfig, VirtualMachine engine, dynamic BAR/IRQ/SMP runtime & KVM self-tests
│   ├── control.dm                # Native NDJSON control plane (`hyperionctl/1.0`) & generic JSON `VmSpec` Schema v1
│   ├── # --- Stage 1 Subsystems (23 Modules) ---
│   ├── hyperbus.dm               # BUS-01,03,04,05: 3-Plane PCIe Fabric (4859:0300), Capability Mounts, Computer-Use DX, Introspection
│   ├── hypernet.dm               # Native custom PCIe NIC (4859:0400) with 16B SPSC slab rings
│   ├── net_pipeline.dm           # Transport-agnostic VM network pipeline (anti-spoof, DHCP, conntrack, firewall, QoS)
│   ├── secret_broker.dm          # BUS-02: Host-Anchored Zero-Disk Secret & Identity Broker (Ed25519 blind-sign, OIDC/mTLS)
│   ├── snapshot.dm               # LIFE-01,03,04,06: vm.fork() CoW Branching, GPU Suspend/Resume, Snapshots, ACPI S3/S4 & Watchdog
│   ├── migration.dm              # LIFE-02,05: Hitless VMM Live-Upgrade (<5ms) & Pre/Post-Copy Live Migration
│   ├── mem_elastic.dm            # MEM-01..05: virtio-mem, virtio-pmem, KSM Guard, Dirty-Log Ring, 1 GiB Hugepages
│   ├── jailer.dm                 # SEC-01,04: Device-Driven seccomp-bpf, Landlock, Namespaces/Chroot & vhost-user Isolation
│   ├── confidential.dm           # SEC-02,03,05,06: Combined TEE+specs.lock Attestation, SEV-SNP/TDX, Dual Profiles, AES-XTS
│   ├── observability.dm          # OBS-01..05: Forensic I/O Recorder, GDB RSP & ELF64 Dump, Prometheus, Boot Ring, Boundary VMI
│   ├── io_uring.dm               # STO-01: Linux io_uring Async I/O SQ/CQ Scheduler
│   ├── vhost_user.dm             # STO-02: Standard vhost-user v1 Protocol & SCM_RIGHTS FD Table
│   ├── nvme.dm                   # STO-04: Emulated PCIe NVMe 1.4/2.0 Controller (Admin + NVM I/O Queues)
│   ├── virtio_storage.dm         # STO-01,03,05,06: Packed Virtqueue Blk MQ, virtio-fs DAX, virtio-scsi QoS & Dirty-Bitmap CBT
│   ├── net_firewall.dm           # NET-01: Programmable L7 Firewall Sidecar (CIDR, TLS SNI, HTTP/1.1 Mock, Audit)
│   ├── net_advanced.dm           # NET-02..06: vhost-user-net MQ/RSS, Rootless passt/gvproxy, AF_XDP, VLAN/QoS, SR-IOV Failover
│   ├── slirp.dm                  # TRAP-02: Optional Embedded User-Mode SLiRP Stack (ARP/ICMP/DHCP/DNS/NAT)
│   ├── vfio.dm                   # HW-01,03: VFIO / iommufd PCIe Passthrough, MSI-X, FLR & PCIe Hotplug Root Ports
│   ├── iommu.dm                  # HW-02: Formally Verified vIOMMU (virtio-iommu + Intel VT-d DMAR ACPI)
│   ├── xhci.dm                   # HW-04: USB 3.x xHCI Controller, TRB Rings, USB Passthrough & USB/IP Framing
│   ├── gpu3d.dm                  # HW-05,06: virtio-gpu 3D Native Context, Helios Bridge, Multi-Monitor HDR/VRR & virtio-video
│   ├── cpu_advanced.dm           # CPU-01..03,05..06: Migratable CPUID, Virtual NUMA SRAT/SLIT, CPU Hotplug, Nested VMX/SVM, vPMU
│   ├── ctl_v2.dm                 # CTL-01..05: HyperionCtl v2 Transactional Reconfig, OCI/Kata, hyperion img, libhyperion, cgroups v2
│   ├── # --- Stage 2 Subsystems (4 Modules, 3 Features) ---
│   ├── arch_arm64.dm             # CPU-04: ARM64 (aarch64) KVM virt Machine, GICv3, PL011, FDT/DTB & ACPI GTDT/MADT
│   ├── arch_riscv.dm             # CPU-04: RISC-V 64 (riscv64) KVM virt Machine, PLIC/AIA IMSIC, 16550 & OpenSBI/FDT
│   ├── legacy_hw.dm              # TRAP-01: Opt-In Legacy 90s Hardware (i440FX/PIIX3/SeaBIOS, VENOM-Safe FDC, IDE, e1000, AC97, UHCI)
│   ├── disk_formats.dm           # TRAP-04: Strict Fail-Closed VMDK, VHDX & VDI Parsers (No Auto-Probing) + RAW/QCOW2 Conversion
│   ├── # --- Unified Integration & CLI ---
│   ├── subsystems.dm             # Unified Stage-1 & Stage-2 SubsystemRegistry, capability probe & `hyperion img` dispatcher
│   └── main.dm                   # CLI: run, probe, self-test, img, serve-ctl, run-linux, run-iso, run-uefi
├── spec/                         # RSpec BDD Test Suites (`dm test hyperion/spec`)
│   ├── hyperbus_spec.dm
│   ├── lifecycle_mem_spec.dm
│   ├── security_obs_spec.dm
│   ├── storage_spec.dm
│   ├── network_spec.dm
│   ├── hardware_spec.dm
│   ├── cpu_ctl_spec.dm
│   ├── multiarch_spec.dm
│   ├── legacy_hw_spec.dm
│   ├── disk_formats_spec.dm
│   └── integration_spec.dm
├── hyperion_unit_test.dm         # Core VMM pure unit tests (`dm test`)
└── hyperion_kvm_test.dm          # Live `/dev/kvm` integration tests (`dm test`)
```

---

## Core & Roadmap Capabilities

| Domain | Modules & Highlights |
| :--- | :--- |
| **HyperBus & Secrets** | `hyperbus.dm`, `secret_broker.dm`: 3-Plane PCIe fabric (seqlock telemetry, SPSC RPC rings, bulk slab arena), zero-disk Ed25519 blind-signing secret broker, capability mounts, `vdi.computer_use` DX plane, collaborative PSI/quiesce introspection. |
| **Lifecycle & Elasticity** | `snapshot.dm`, `migration.dm`, `mem_elastic.dm`: `vm.fork()` CoW branching (<15ms), hitless VMM live-upgrade (<5ms), GPU-aware suspend/resume, pre/post-copy live migration, `virtio-mem`, `virtio-pmem`, KSM guard, dirty-log ring, 1 GiB hugepages. |
| **Security & Confidential** | `jailer.dm`, `confidential.dm`, `tpm.dm`: Device-driven `seccomp-bpf` generator/verifier, Landlock, namespaces/chroot planner, `vhost-user` worker isolation, combined TEE + `specs.lock` attestation, SEV-SNP/TDX `guest_memfd`, dual `Confidential`/`AgentSandbox` profiles, AES-XTS disk encryption & volatile RAM zeroize. |
| **Observability & Forensics** | `observability.dm`: Hash-chained deterministic I/O recorder & forensic rollback, GDB RSP codec & ELF64 `ET_CORE` crash dump builder, Prometheus telemetry + VM-exit histogram profiler, multiplexed serial + early-boot circular ring buffer, `AgentSandbox`-gated boundary VMI. |
| **Storage & Disk Formats** | `io_uring.dm`, `vhost_user.dm`, `nvme.dm`, `virtio_storage.dm`, `disk_formats.dm`: `io_uring` async scheduler, `vhost-user-blk`, NVMe 1.4/2.0, packed virtqueues, `virtio-fs` DAX, `virtio-scsi` hotplug/QoS, dirty-bitmap CBT, strict fail-closed VMDK/VHDX/VDI parsers. |
| **Networking** | `net_firewall.dm`, `net_advanced.dm`, `slirp.dm`: Programmable L7 firewall sidecar (TLS SNI, HTTP mock, CIDR), `vhost-user-net` MQ/RSS, rootless `passt`/`gvproxy`, `AF_XDP`, VLAN/QoS/SPAN, SR-IOV failover, optional user-mode SLiRP. |
| **Hardware, CPU & Control** | `vfio.dm`, `iommu.dm`, `xhci.dm`, `gpu3d.dm`, `cpu_advanced.dm`, `ctl_v2.dm`: VFIO/`iommufd`, verified vIOMMU (`virtio-iommu`/VT-d DMAR), PCIe hotplug, USB 3.x xHCI + USB/IP, `virtio-gpu` 3D/Helios/HDR/VRR/`virtio-video`, migratable CPUID, virtual NUMA, nested VMX/SVM, `HyperionCtl v2`, OCI/Kata, `hyperion img`, `libhyperion` C ABI, `cgroups v2`. |
| **Multi-Arch & Opt-In Legacy** | `arch_arm64.dm`, `arch_riscv.dm`, `legacy_hw.dm`: ARM64 (`aarch64` GICv3/PL011/FDT/ACPI), RISC-V 64 (`riscv64` PLIC/AIA/OpenSBI/FDT), opt-in legacy 90s hardware (i440FX/PIIX3/SeaBIOS, VENOM-safe FDC, IDE, e1000, AC97, UHCI). |

---

## Performance & Benchmarks

Measured live on AMD Threadripper PRO 3975WX + NVIDIA RTX A5000 comparing bare-metal Linux against a live 8-vCPU / 16 GiB Hyperion VM (`-O3, lto=full`) with Helios Vulkan 1.3 remoting (see [docs/BENCHMARKS.md](docs/BENCHMARKS.md) & [`scripts/bench.sh`](scripts/bench.sh)):

| Workload | Bare Metal | Hyperion VM | % of Bare Metal |
| :--- | :---: | :---: | :---: |
| **CPU 1-Thread** (`openssl sha256 16K`) | `2,045 MB/s` | `2,007 MB/s` | **98.1%** |
| **CPU 8-Thread** (`openssl sha256 16K`) | `15,888 MB/s` | `15,543 MB/s` | **97.8%** |
| **RAM Bandwidth** (`256 MiB × 20 memcpy`) | `2.00 GB/s` | `2.25 GB/s` | **~99–100%** |
| **Disk Seq Write** (`256 MiB O_DIRECT`, HDI v1) | `1.6 GB/s` | **`2.7 GB/s`** | **+50% vs QCOW2** *(11 GB/s read, live `fstrim`)* |
| **3D GPU (Helios Vulkan/Zink)** (`glxgears`) | RTX A5000 | **`1,424.5 FPS`** | **~85–95%** *(GPU-bound)* |
| **UEFI 2-vCPU Cold Startup** (OVMF + `--sandbox`) | — | **`13.0 ms`** *(3-run median)* | Zero-copy `pread` boot |
| **MicroVM Cold Boot** (64-bit guest → COM1) | — | **`23.91 ms`** | `VmConfig.microvm` |
| **Live `/dev/kvm` Snapshot Save / Restore** (MicroVM) | — | **`6.39 ms` / `1.54 ms`** | Sparse RAM + full vCPU |
| **Live `/dev/kvm` Self-Test** (10 suites + OVMF) | — | **`0.448 s`** *(3-run median)* | 10/10 PASS |

---

## Building, Verifying & Testing

```bash
# Typecheck the full integrated VMM (all 54 modules)
dm check src/main.dm

# Formally verify all modules, audit specs for non-vacuity, and verify specs.lock
dm verify --all-modules --audit-specs --check-lock specs.lock src/main.dm

# Audit TCB boundaries and per-module capability declarations (zero custom C)
dm audit src/main.dm --check-caps

# Run all RSpec BDD & integration test suites (36 suites)
dm test hyperion_unit_test.dm
dm test hyperion_kvm_test.dm
dm test spec/
dm test tests/

# Build native binary (-O3, full LTO)
dm build -O3 src/main.dm -o build/hyperion

# Probe host KVM / Hyper-V / vhost / VFIO / OVMF + integrated Stage-1/Stage-2 subsystems
./build/hyperion probe

# Manage disk images via native `hyperion img` CLI (real HDI v1 / QCOW2 v3 / RAW files)
./build/hyperion img create /tmp/vm.hdi hdi 64M
./build/hyperion img create /tmp/vm.qcow2 qcow2 16M
./build/hyperion img info /tmp/vm.qcow2
./build/hyperion img check /tmp/vm.qcow2
./build/hyperion img resize /tmp/vm.qcow2 32M
./build/hyperion img convert /tmp/vm.qcow2 /tmp/vm.raw raw

# Execute built-in live `/dev/kvm` self-tests
./build/hyperion self-test

# Launch a VM from a generic Schema v1 JSON spec
./build/hyperion run --spec /path/to/vm.spec.json --ctl-sock /run/hyperion/vm.ctl --pidfile /run/hyperion/vm.pid [--daemonize] [--serial-stdout]
```

---

## License

Licensed under the **GNU Affero General Public License v3.0 or later** (`AGPL-3.0-or-later`). See [LICENSE](LICENSE).
