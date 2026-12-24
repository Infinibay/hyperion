# Hyperion — 100% Pure Demantoid Linux KVM Virtualization Library & VMM

> **100% Pure Demantoid (`.dm` files only) · ZERO Custom C Files · Standalone Generic Linux KVM VMM · Formally Verified Contracts (`dm verify`)**

Hyperion is a standalone, general-purpose Linux KVM virtualization library and Virtual Machine Monitor (VMM) written 100% in **Demantoid** — with zero custom C source files, zero QEMU/libvirt runtime dependencies, and formally verified memory/PCI/ACPI/VirtIO/AHCI/TPM/firmware math kernels.

It boots unmodified UEFI & direct-kernel operating systems (Linux, Windows 11 with Secure Boot + TPM 2.0 + Hyper-V enlightenments, and custom guests) via composable hardware configuration or generic JSON specs (`hyperion run --spec <spec.json>`), controlled over a multi-client NDJSON Unix domain socket protocol (`hyperionctl/1.0`).

---

## Architecture

```
hyperion/
├── demantoid.toml          # Demantoid package manifest
├── src/
│   ├── kvm_abi.dm          # Pure-Demantoid Linux KVM/TAP/Vhost/VFIO/POSIX syscall ABI (libc only)
│   ├── memory.dm           # Formally verified x86-64 RAM split (<3 GiB / >=4 GiB), memslots, VRAM & external SHM
│   ├── kvm.dm              # RAII KvmSystem, KvmVm, KvmVcpu, KVM_RUN zero-copy exit decoding & level INTx
│   ├── x86_cpu.dm          # SMP CPUID, AMD/Intel topology, Hyper-V enlightenments, 64-bit page tables & GDT
│   ├── pci.dm              # Q35/standard PCIe ECAM (0xE000_0000) + dynamic BAR relocation + IvshmemPci (1AF4:1110)
│   ├── firmware.dm         # OVMF fw_cfg PIO/DMA interface & debugcon (0x402)
│   ├── pflash.dm           # CFI PFlash01 MMIO device for persistent UEFI NVRAM (OVMF_VARS)
│   ├── hpet.dm             # HPET MMIO timer (0xFED0_0000)
│   ├── acpi.dm             # Binary ACPI 6.x (RSDP/XSDT/FADT/MADT/MCFG/HPET/TPM2/DSDT + table-loader) & SMBIOS 3.0
│   ├── ahci.dm             # Intel ICH9 AHCI 1.3.1 SATA disk & ATAPI CD-ROM HBA (8086:2922)
│   ├── iso9660.dm          # Verified ISO-9660 filesystem reader for direct ISO kernel extraction
│   ├── devices.dm          # 16550A UART, UTC CMOS RTC, PS/2 i8042, ACPI PM S5, BootInfoPort, HyperionDeviceBus
│   ├── tpm.dm              # TPM 2.0 CRB (0xFED4_0000) built-in command engine & swtpm SCM_RIGHTS socket bridge
│   ├── fb_shm.dm           # Double-buffered HFB0 shared-memory scanout & Bochs-VBE/VGA linear VRAM display
│   ├── vhost.dm            # Kernel vhost-vsock & vhost-net backend + VirtioVsockPci (1AF4:1053)
│   ├── virtio.dm           # Dual-slot Split Virtqueue DMA + VirtIO 1.2 (Blk, Net, Channel, Rng, Input, Balloon, Gpu2d)
│   ├── boot.dm             # Linux x86-64 bzImage Boot Protocol v2.15 + UEFI/OVMF PFlash01 Loader
│   ├── vmm.dm              # Composable VmConfig, VirtualMachine engine, dynamic BAR/IRQ/SMP runtime & KVM self-tests
│   ├── control.dm          # Native NDJSON control plane (`hyperionctl/1.0`) & generic JSON `VmSpec` Schema v1
│   └── main.dm             # CLI: run, probe, self-test, serve-ctl, run-linux, run-iso, run-uefi
├── hyperion_unit_test.dm   # Pure unit tests across all modules (`dm test`)
└── hyperion_kvm_test.dm    # Live `/dev/kvm` integration tests (`dm test`)
```

---

## Core Capabilities

| Subsystem | Implementation |
| :--- | :--- |
| **Control Plane** | **`HyperionCtl`** (`hyperionctl/1.0` multi-client NDJSON over `AF_UNIX` with `HELLO` greeting and async lifecycle/frame events: `vm.status`, `vm.vcpus`, `vm.powerdown`, `vm.reset`, `vm.stop`, `vm.pause`, `vm.resume`, `vm.balloon`, `vm.balloon_info`, `vm.block_list`, `vm.media_eject`, `vm.media_insert`, `vm.framebuffer_info`, `vm.set_display_size`, `vm.shm_info`, `vm.stats`, `vm.inject_input`). |
| **Chipset & Firmware** | Q35 MCH (`8086:29C0`) + ICH9 LPC (`8086:2918`) + PCIe ECAM (`0xE000_0000`) with dynamic BAR relocation, OVMF `fw_cfg` PIO/DMA + `etc/table-loader`, CFI `PflashCfi01` persistent UEFI NVRAM, HPET (`0xFED0_0000`), ACPI 6.x + SMBIOS 3.0. |
| **Storage** | Intel ICH9 AHCI 1.3.1 SATA + ATAPI CD-ROM (`8086:2922`) with hot eject/insert and fail-closed qcow2 guard + VirtIO 1.2 Block (`VirtioBlk`) with dual-slot High-RAM (`>= 4 GiB`) DMA. |
| **Display & Input** | VirtIO-VGA (`1AF4:1050`) with 16 MiB KVM-memslot linear VRAM (Bochs-VBE / UEFI GOP), VirtIO-GPU 2D with EDID & cursorq, lock-free double-buffered `HFB0` shared-memory framebuffer, split VirtIO Tablet + Keyboard + PS/2 i8042 IRQ 1 fallback. |
| **Security & OS Support** | UEFI Secure Boot, TPM 2.0 CRB (`0xFED4_0000`, `MSFT0101`) with built-in TPM 2.0 engine and `swtpm` `SCM_RIGHTS` Unix socket support, Hyper-V CPUID enlightenments (`KVM_GET_SUPPORTED_HV_CPUID`), UTC CMOS RTC. |
| **Shared Memory & Vsock** | Generic `IvshmemPci` (`1AF4:1110` Rev `0x01`, BAR0 256B + BAR2 64-bit prefetchable `MAP_SHARED` KVM memslot without truncating pre-existing files) and `VirtioVsockPci` (`1AF4:1053`) backed by `/dev/vhost-vsock`. |
| **Concurrency** | Concurrent N-vCPU execution on dedicated OS pthreads with optional host CPU affinity (`sched_setaffinity`), concurrent I/O & `HyperionCtl` reactor, and `--daemonize` with readiness pipe handshake. |

---

## Building, Verifying & Running

```bash
# Typecheck the full VMM
dm check src/main.dm

# Formally verify all verified modules (zero external solvers)
for f in $(grep -l "verified total def" src/*.dm); do dm verify "$f"; done

# Audit TCB boundaries (standard libc / dm_rt only — zero custom C)
dm audit src/main.dm

# Build native binary
dm build src/main.dm -o build/hyperion

# Run unit & live `/dev/kvm` integration tests
dm test .

# Probe host KVM / Hyper-V / vhost / VFIO / OVMF capabilities
./build/hyperion probe

# Execute built-in live `/dev/kvm` self-tests
./build/hyperion self-test

# Launch a VM from a generic Schema v1 JSON spec
./build/hyperion run --spec /path/to/vm.spec.json --ctl-sock /run/hyperion/vm.ctl --pidfile /run/hyperion/vm.pid [--daemonize] [--serial-stdout]

# Direct kernel / ISO / UEFI boot helpers
./build/hyperion run-linux /path/to/bzImage "console=ttyS0" /path/to/initrd.img
./build/hyperion run-iso /path/to/linux.iso /path/to/disk.raw
./build/hyperion run-uefi /usr/share/edk2/x64/OVMF_CODE.4m.fd /path/to/OVMF_VARS.fd /path/to/disk.raw /path/to/install.iso
```

---

## License

Licensed under the **GNU Affero General Public License v3.0 or later** (`AGPL-3.0-or-later`). See [LICENSE](LICENSE).
