# Hyperion VMM — Roadmap Decisions (User Approved)

Recorded from interactive selection on `hyperion-roadmap-debate.html` (`2026-12-24`).

- **Stage 1 (Implement Now — `go`)**: **56 features**
- **Stage 2 (Continue Immediately After Stage 1 — `later`)**: **3 features**
- **Discarded (`no`)**: **3 features**
- **Mandatory Quality Bar**: Every generated module must be pure Demantoid (`.dm`), pass `dm check`, pass `dm verify` on all `verified total def` contracts, and include comprehensive RSpec-style BDD tests (`hyperion/spec/*_spec.dm` using `describe`/`context`/`it`/`expect`/`factory`/`mock`) passing under `dm test`.

---

## Stage 1 — Implement Now (56 Features)

### 1. Native Host-Guest Fabric: HyperBus (`BUS-01`..`BUS-05`)
- **BUS-01**: HyperBus (`HBus`) Core — 3-Plane PCIe Fabric (4 KiB Telemetry Page 0-VM-exit seqlock, SPSC Lock-Free RPC Rings w/ 32 B `no_alloc` verified header + single-fetch anti-TOCTOU, Bulk Zero-Copy Slab Arena) + automatic binary `vhost-vsock` fallback + single unified micro-driver ABI (`infinibay_bus.sys` / `helios_shm`).
- **BUS-02**: Host-Anchored Secret & Identity Broker (Zero-Disk Credentials, OIDC/mTLS, blind signing).
- **BUS-03**: On-Demand Capability Mounts & Zero-Copy Clipboard / DnD via Slab Arena.
- **BUS-04**: `vdi.computer_use` & Native DX Plane (`exec` <1ms, HFB0 + UI tree, deterministic input, opt-in capability-gated `net.port_hint`).
- **BUS-05**: Collaborative Introspection (PSI, sub-second VSS/`fsfreeze`, window metadata).

### 2. Snapshots, Instant Cloning & Lifecycle (`LIFE-01`..`LIFE-06`)
- **LIFE-01**: `vm.fork()` + Branching Copy-on-Write (<15 ms, `userfaultfd` + dirty ring + mandatory `ACPI VMGENID` + `virtio-rng` reseed + `HV_X64_MSR_TIME_REF_COUNT`).
- **LIFE-02**: Hitless VMM Live-Upgrade (`memfd` + `SCM_RIGHTS`, <5 ms pause, verified binary state schema).
- **LIFE-03**: GPU-Aware Suspend / Resume & Heterogeneous Portability (coordinated with Helios + `HFB0`).
- **LIFE-04**: Complete VM Snapshots (RAM + full vCPU/device state + quiesced disk).
- **LIFE-05**: Host-to-Host Live Migration (Pre-Copy, Post-Copy `userfaultfd`, Storage Migration).
- **LIFE-06**: ACPI S3 (Suspend-to-RAM), S4 (Hibernate) & Virtual Watchdog (`iTCO` / `virtio-watchdog`).

### 3. Security, Formal Verification & Confidential Computing (`SEC-01`..`SEC-06`)
- **SEC-01**: Jailer & Strict Sandboxing (auto-generated `seccomp-bpf` + Landlock + namespaces + privilege drop).
- **SEC-02**: `strict-verified` Profile + Combined Attestation (Hardware TEE quote + `specs.lock` formal proof hash).
- **SEC-03**: Confidential Computing (AMD SEV-SNP / Intel TDX + `guest_memfd` + encrypted vTPM).
- **SEC-04**: Device-Process Isolation (`vhost-user` / unprivileged device workers).
- **SEC-05**: Dual Security Profiles: Confidential (Zero-Trust Host) vs. Agent-Sandbox (Out-of-Band Capability Guardrails).
- **SEC-06**: Disk Encryption at Rest (LUKS / QCOW2 AES-XTS) & Volatile RAM Zeroize.

### 4. Storage & Shared Filesystems (`STO-01`..`STO-06`)
- **STO-01**: Async I/O Engine (`io_uring`) + VirtIO-Blk Multi-Queue + Packed Virtqueues.
- **STO-02**: `vhost-user-blk` (SPDK, Ceph, NVMe-oF, distributed storage).
- **STO-03**: `virtio-fs` + DAX Window (shared host-guest filesystems).
- **STO-04**: Emulated NVMe 1.4/2.0 Controller (Admin + I/O queues, namespaces, Windows/Linux inbox driver).
- **STO-05**: `virtio-scsi` + Disk Hotplug + Live Resize + IOPS/BW QoS.
- **STO-06**: Incremental Backups with Changed Block Tracking (Persistent Dirty Bitmaps).

### 5. High-Performance & Programmable Networking (`NET-01`..`NET-06` + `TRAP-02`)
- **NET-01**: Programmable L7 Firewall Sidecar (`vhost-user-net` / netns: domain/SNI allowlist, mocking, audit).
- **NET-02**: `vhost-user-net` + Scalable Multi-Queue (>4 queues, RSS/TSO/GSO/USO).
- **NET-03**: Rootless User-Mode External Networking (`passt` / `gvproxy` socket backend).
- **NET-04**: Kernel-Bypass `AF_XDP` Zero-Copy Networking.
- **NET-05**: NIC Hotplug, VLAN Tagging, Traffic Shaping/QoS & Port Mirroring.
- **NET-06**: SR-IOV + VirtIO-Net Failover (`VIRTIO_NET_F_STANDBY`).
- **TRAP-02**: Optional Embedded User-Mode TCP/IP/DNS/DHCP Stack (SLiRP) for zero-setup networking.

### 6. PCIe Passthrough, vIOMMU, GPU & USB (`HW-01`..`HW-06`)
- **HW-01**: Full VFIO / `iommufd` PCIe Passthrough (GPU, NVMe, NIC, MSI-X, FLR, ROMs).
- **HW-02**: Formally Verified vIOMMU (`virtio-iommu` / Intel VT-d DMAR).
- **HW-03**: Native PCIe Hotplug (Root Ports + ACPI/SHPC).
- **HW-04**: USB 3.x (`xHCI`) Controller + USB Passthrough & USB/IP Redirection.
- **HW-05**: Paravirtual 3D GPU (`virtio-gpu` Native Context / DMA-BUF) & Helios Demantoid Native Bridge *(User note: "Seria nuestro helios??? tendriamos que migrar helios a demantoid? no me molestaria la verdadd")*.
- **HW-06**: Dynamic Multi-Monitor, HDR / VRR & Paravirtual Video Codec (`virtio-video`).

### 7. CPU Engine & Topology (`CPU-01`, `CPU-02`, `CPU-03`, `CPU-05`, `CPU-06`)
- **CPU-01**: Migratable CPU Profiles & CPUID Feature Masking.
- **CPU-02**: Virtual NUMA Topology (ACPI `SRAT`/`SLIT` + `mbind` RAM pinning).
- **CPU-03**: CPU Hotplug / Hot-Unplug.
- **CPU-05**: Nested Virtualization (Nested KVM / VMX / SVM + Enlightened VMCS).
- **CPU-06**: vPMU, KVM Steal Time (`pvclock`/`kvmclock`) & Paravirt Spinlocks.

### 8. Advanced Memory & Elasticity (`MEM-01`..`MEM-05`)
- **MEM-01**: `virtio-mem` Elastic Memory.
- **MEM-02**: `virtio-pmem` / Virtual NVDIMM.
- **MEM-03**: KSM (`MADV_MERGEABLE`) & Overcommit Policies.
- **MEM-04**: Modern Dirty-Page Tracking (`KVM_CAP_DIRTY_LOG_RING`).
- **MEM-05**: 1 GiB Hugepages (`hugetlbfs`) & Controlled Pre-Faulting.

### 9. Debugging, Observability & Forensics (`OBS-01`..`OBS-05`)
- **OBS-01**: Deterministic I/O Recording & Forensic Rollback.
- **OBS-02**: GDB Remote Stub (`gdbserver` KVM) & Guest Crash Dump (ELF).
- **OBS-03**: Native Structured Telemetry (Prometheus / OpenTelemetry / VM-Exit Profiler).
- **OBS-04**: Multiplexed Serial Console & Persistent Early-Boot Ring Buffer.
- **OBS-05**: Selective Boundary VMI (non-invasive, Agent-Sandbox profile only).

### 10. Control Plane, Orchestration & DX (`CTL-01`..`CTL-05`)
- **CTL-01**: Transactional API-First Control Plane (`HyperionCtl v2` + declarative hot-reconfig).
- **CTL-02**: Cloud-Native Integration (OCI / Kata Runtime Shim + native `cloud-init`/Ignition via `fw_cfg`/HyperBus).
- **CTL-03**: Native `hyperion img` CLI (create, info, check, resize, snapshot, rebase, commit, compact, convert QCOW2/RAW).
- **CTL-04**: Embeddable Library (`libhyperion` C ABI + Demantoid SDK).
- **CTL-05**: Native Resource Governance & QoS (`cgroups v2`, CPU quota, I/O & Net caps).

---

## Stage 2 — Continue Immediately After Stage 1 (3 Features)

- **CPU-04**: Multi-Architecture Support: ARM64 (`aarch64` GICv3, PL011, DTB/ACPI, UEFI AA64) & RISC-V.
- **TRAP-01**: Legacy 90s Hardware Emulation (i440FX, SeaBIOS, Floppy, IDE, e1000, AC97, UHCI).
- **TRAP-04**: Popular Additional Disk Formats (VMDK, VHDX, VDI — strict safe parsers, no unsafe probing; *User note: "Solo los mas populares y utiles"*).

---

## Discarded — Do NOT Implement (3 Features)

- **BUS-06**: Legacy QGA (`org.qemu.guest_agent.0`) compatibility shim over HyperBus *(User note: "No me interesa darle soporte a cosas de redhat si lo podemos hacer mejor nosotros")*.
- **TRAP-03**: Software CPU Binary Translation (`TCG` cross-arch).
- **TRAP-05**: 1:1 QEMU CLI/QMP compatibility & embedded VNC/SPICE servers.
