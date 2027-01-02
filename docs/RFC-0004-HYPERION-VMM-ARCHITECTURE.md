# RFC-0004: Hyperion Pure-Demantoid VMM Architecture, Device ABI & Control Protocol

| Field | Value |
| :--- | :--- |
| **RFC ID** | RFC-0004 |
| **Title** | Hyperion Pure-Demantoid Linux KVM VMM Architecture, Device ABI & Control Protocol |
| **Status** | Normative — Implemented & Verified (`dm verify --all-modules --audit-specs --check-lock specs.lock`) |
| **Version** | `1.0` (Hyperion `v0.2.2`) |
| **Scope** | `hyperion/` (`demantoid.toml`, `src/*.dm`, `specs.lock`) |
| **Cross-References** | [RFC-0001](../../infinigpu/docs/RFC-0001-STREAMING-PROTOCOL.md) (InfiniGPU Streaming, HFB0, HAU0, HyperionCtl, HPRS), [RFC-0002](../../helios/docs/RFC-0002-HELIOS-PROTOCOL.md) (Helios SHM & Broker), [RFC-0003](../../helios/docs/RFC-0003-WDDM2-PURE-DEMANTOID-DRIVER.md) (Helios WDDM 2.x Virtual GPU `4859:0201`) |

---

## 1. Conventions, Terminology & Architectural Boundaries

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHOULD**, **SHOULD NOT**, and **MAY** in this document are to be interpreted as described in RFC 2119.

### 1.1 Pure-Demantoid & Zero-C Invariant
- Hyperion **MUST** be implemented 100% in Demantoid (`.dm` source files) with **zero** custom `.c` / `.h` compilation units linked into the VMM binary, and **zero** QEMU or libvirt runtime dependencies.
- All host kernel interactions (Linux `/dev/kvm`, `vhost-vsock`, `vhost-net`, `io_uring`, `timerfd`, `eventfd`, `seccomp-bpf`, `AF_UNIX` `SCM_RIGHTS`, `mmap`/`pread`/`pwrite`) **MUST** cross explicit `extern_spec("libc")` boundaries audited via `dm audit --check-caps` against `[capabilities]` in `hyperion/demantoid.toml`.
- All formally verified hardware math kernels (`verified total def`) **MUST** pass `dm verify --all-modules --audit-specs --check-lock specs.lock` with zero `sorry`, zero vacuous specifications, and zero weakened postconditions.

### 1.2 Architectural Role in Infinibay
Hyperion owns the guest physical machine, KVM vCPU execution loop, virtual PCI/ACPI/UEFI/chipset fabric, storage & networking engines, local shared-memory capture rings (`HFB0`, `HAU0`), and the `hyperionctl/1.0` control plane:

```
┌────────────────────────────────────────────────────────────────────────────┐
│                             Host Process Boundary                          │
│                                                                            │
│  infinibay-backend ──AF_UNIX NDJSON──▶ HyperionCtl (hyperionctl/1.0)       │
│  infinigpu-host    ◀── HFB0 SHM ─────  Hfb0Shm (4K hdr + 2x VRAM + cursor) │
│                    ◀── HAU0 SHM ─────  Hau0Shm (4K hdr + 128K PB + 128K CP)│
│                    ◀── usbredir ─────  xHCI 1.2 (1B36:000D, 4 slots)       │
│  helios-host       ◀── BAR4+5 SHM ───  HeliosGpu (4859:0201)               │
│                    ◀── HIRQ SCM_RIGHTS (.helios-irq.sock: 3 eventfds)      │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. x86-64 Guest Physical Address (GPA) Map, PCIe ECAM & ACPI Topology

Hyperion exposes a Q35/ICH9-compatible x86-64 physical memory map verified by `HyperionMemory` (`src/memory.dm`) and `HyperionPci` (`src/pci.dm`):

| GPA Range | Size | Region | Notes |
| :--- | :--- | :--- | :--- |
| `0x0000_0000 .. min(RAM, 0xC000_0000)` | Up to 3 GiB | Low Guest RAM | 4 KiB / 2 MiB aligned; verified `compute_ram_split` |
| `0xC000_0000 .. 0xDFFF_FFFF` | 512 MiB | 32-bit PCI MMIO Window | BAR0 VRAM, BAR2 control/MSI-X, HDA, AHCI, xHCI, VirtIO, Option ROM |
| `0xE000_0000 .. 0xEFFF_FFFF` | 256 MiB | PCIe ECAM (`MCFG`) | Bus 0..255 (`bus<<20 | dev<<15 | fn<<12 | reg`) |
| `0xFEC0_0000 .. 0xFEC0_0FFF` | 4 KiB | I/O APIC | 24 GSI pins (`0..23`) |
| `0xFED0_0000 .. 0xFED0_0FFF` | 4 KiB | HPET | 100 ns tick period (`10_000_000 Hz`) |
| `0xFED4_0000 .. 0xFED4_4FFF` | 20 KiB | TPM 2.0 CRB/TIS | Built-in TPM 2.0 engine or `swtpm` `SCM_RIGHTS` bridge |
| `0xFEE0_0000 .. 0xFEE0_0FFF` | 4 KiB | Local APIC | In-kernel KVM `KVM_CREATE_IRQCHIP` |
| `0xFFC0_0000 .. 0xFFFF_FFFF` | 4 MiB | UEFI PFlash01 | `OVMF_VARS` (RW CFI flash) + `OVMF_CODE` (RO, top at 4 GiB) |
| `0x1_0000_0000 .. HIGH_RAM_END` | `RAM - 3 GiB` | High Guest RAM | Present iff total RAM > 3 GiB |
| `0x40_0000_0000 .. 0x4F_FFFF_FFFF` | 64 GiB | 64-bit PCI MMIO Aperture | Declared in ACPI `PCI0._CRS` `QWordMemory`; hosts BAR4+5 SHM |

### 2.1 ACPI & Interrupt Routing Invariants (`src/acpi.dm`)
- **Tables emitted**: `RSDP` v2, `XSDT`, `FADT` (v6, PM1a at `0x604`, S5 sleep type `0x3400`), `MADT` (xAPIC/x2APIC per vCPU), `MCFG` (`0xE000_0000`), `HPET`, `TPM2` (when TPM enabled), `DSDT`, and SMBIOS 3.0.
- **PCI `_CRS` 64-bit Aperture**: `DSDT` `PCI0._CRS` **MUST** advertise the 64-bit `QWordMemory` resource `[0x40_0000_0000, 0x4F_FFFF_FFFF]` (64 GiB). All 64-bit PCI SHM BARs (`4859:0201` BAR4+5 and legacy `1AF4:1110` BAR2+3) **MUST** be allocated inside this window so OVMF, Linux, and Windows `pci.sys` never reject them with Code 12.
- **PCI `_PRT` GSI Swizzle**: Legacy INTx pins on Root Bus 0 route to IOAPIC GSIs `16..23` using deterministic slot swizzle; MSI-X-capable devices deliver directly via `KVM_SIGNAL_MSI`.
- **PCIe ECAM Root Bus 0 Rule**: Devices placed directly on Root Bus 0 (without a PCIe Root Port bridge) **MUST NOT** advertise an orphan PCI Express Endpoint capability (`0x10`), which causes Windows 11 `pci.sys` to fail enumeration (Code 10 / Code 12).

---

## 3. Unified Helios WDDM 2.x Virtual GPU (`PCI 4859:0201`)

When `gpu_driver_mode == "helios-wddm"`, Hyperion exposes a single unified virtual GPU device (`src/helios_gpu.dm`, `src/pci.dm`) implementing RFC-0003 deliverables `HYP-01` through `HYP-08`. In `'legacy'` mode (default), Hyperion exposes `1AF4:1050` (VirtIO-VGA) + `1AF4:1110` (IVSHMEM) and **MUST NOT** expose `4859:0201`.

### 3.1 PCI Configuration Space Identity
| Offset | Field | Value |
| :--- | :--- | :--- |
| `0x00` | Vendor ID | `0x4859` (`"HY"`) |
| `0x02` | Device ID | `0x0201` |
| `0x08` | Revision ID | `0x01` |
| `0x09` | ProgIf | `0x00` |
| `0x0A` | Subclass | `0x00` (VGA-compatible, default) or `0x02` (3D Controller, via `heliosGpuSubclass`) |
| `0x0B` | Class Code | `0x03` (Display Controller) |
| `0x2C` | Subsystem Vendor ID | `0x4859` |
| `0x2E` | Subsystem Device ID | `0x0001` |
| `0x30` | Expansion ROM BAR | 8 KiB aperture serving embedded 6,144 B PE32+ UEFI GOP Option ROM (`HeliosGop.rom`) |
| Cap `0x11` | MSI-X Capability | 4 vectors (`TableSize - 1 = 3`), Table at `BAR2+0x1000`, PBA at `BAR2+0x2000` |
| Cap `0x10` | PCIe Capability | **MUST BE ABSENT** on Root Bus 0 |

### 3.2 BAR Layout
| BAR | Type | Size | Purpose |
| :--- | :--- | :--- | :--- |
| **BAR0** | 32-bit Prefetchable | 16 MiB (`0x0100_0000`) | Linear Bochs-VBE / UEFI GOP / Windows BSOD VRAM (backed by KVM memslot, scanned into `HFB0`) |
| **BAR2** | 32-bit Non-Prefetchable | 64 KiB (`0x0001_0000`) | Page-isolated MMIO control windows (see §3.3) |
| **BAR4+5** | 64-bit Prefetchable | External SHM size (e.g. 256–1024 MiB) | Unified Helios SHM (RFC-0002 / RFC-0003) mapped directly as a KVM memslot inside `[0x40_0000_0000, 0x4F_FFFF_FFFF]` |
| **ROM (`0x30`)** | 32-bit Expansion ROM | 8 KiB | Embedded `HeliosGop.rom` (`0x55 0xAA`, `"PCIR"`, x86-64 UEFI PE32+ GOP) |

### 3.3 BAR2 Page-Isolated Windows & KMD MMIO Register Map
Each subsystem in BAR2 sits on its own 4 KiB page boundary for strict WDDM KMD / OS page-table isolation:
- `BAR2 + 0x0000 .. 0x0FFF`: Bochs-VBE dispi & 128-byte EDID 1.3 registers (delegated to `BochsVbeDisplay`).
- `BAR2 + 0x1000 .. 0x1FFF`: MSI-X Vector Table (4 entries × 16 bytes = 64 bytes).
- `BAR2 + 0x2000 .. 0x2FFF`: MSI-X Pending Bit Array (PBA).
- `BAR2 + 0x3000 .. 0x3FFF`: Helios KMD MMIO Control Register Block:

| Offset | Name | Access | Width | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x3000` | `REG_MAGIC` | RO | 32 | `0x484C4750` (`"HLGP"`) |
| `0x3004` | `REG_VERSION` | RO | 32 | `0x0002_0000` (WDDM 2.0) |
| `0x3008` | `REG_FEATURES` | RO | 32 | Bitmask: `0`=VSyncTimerfd, `1`=IoeventfdDoorbells, `2`=FenceEfd, `3`=EdidResize, `4`=UefiGopRom, `5`=ShmBar4 |
| `0x300C` | `REG_IRQ_STATUS` | RW1C | 32 | Latched IRQ bits: `0`=VSync, `1`=Fence, `2`=Resize, `3`=AsyncErr |
| `0x3010` | `REG_IRQ_MASK` | RW | 32 | Per-bit enable mask (`1`=enabled, reset `0x0F`, masked to `0x0F`) |
| `0x3014` | `REG_VSYNC_ENABLE` | RW | 32 | `bit0=1` arms periodic `CLOCK_MONOTONIC` VSync `timerfd`; `0` disarms |
| `0x3018` | `REG_VSYNC_PERIOD_NS` | RW | 32/64 | VSync period in ns, clamped to `[4_000_000, 100_000_000]` (250 Hz .. 10 Hz; default `16_666_667` = 60 Hz). 64-bit writes **MUST** clamp the full 64-bit value before updating. |
| `0x3020` | `REG_VSYNC_SEQ_LO` | RO | 32/64 | Monotonic VSync counter (low 32b or full 64b) |
| `0x3024` | `REG_VSYNC_SEQ_HI` | RO | 32 | Monotonic VSync counter (high 32b) |
| `0x3028` | `REG_VSYNC_TS_LO` | RO | 32/64 | Last VSync `CLOCK_MONOTONIC` timestamp ns (low 32b or full 64b) |
| `0x302C` | `REG_VSYNC_TS_HI` | RO | 32 | Last VSync `CLOCK_MONOTONIC` timestamp ns (high 32b) |
| `0x3030` | `REG_SCANLINE` | RO | 32 | Interpolated current scanline `[0, vtotal)` |
| `0x3038` | `REG_DISPLAY_WIDTH` | RO | 32 | Preferred host display width (px) |
| `0x303C` | `REG_DISPLAY_HEIGHT` | RO | 32 | Preferred host display height (px) |
| `0x3040` | `REG_DISPLAY_HZ` | RO | 32 | Preferred refresh rate (Hz) |
| `0x3100` | `REG_KMD_DOORBELL` | WO | 32 | `KVM_IOEVENTFD` zero-exit doorbell for `Q_KMD` (also fallback-signals if MMIO trapped) |
| `0x3108` | `REG_PRESENT_DOORBELL` | WO | 32 | `KVM_IOEVENTFD` zero-exit doorbell for `Present` / HPRS |
| `0x3110` | `REG_RESET_ENGINE` | RW | 32 | Write non-zero triggers per-engine TDR reset & increments monotonic `reset_seq`; read returns `reset_seq` |

### 3.4 `HIRQ` v1 `SCM_RIGHTS` Interrupt Bridge & Coalescing
Hyperion binds an `AF_UNIX` `SOCK_STREAM` listener at `helios_irq_socket_path` (default `/run/hyperion/<vm_id>.helios-irq.sock`). When `helios-host` connects, Hyperion sends a single `sendmsg()` packet containing:
- **16-byte little-endian payload**: `magic = 0x51524948` (`"HIRQ"`), `version = 1`, `fd_count = 3`, `pad = 0`.
- **Ancillary `SCM_RIGHTS` array (3 `eventfd`s, exact order)**:
  1. `kmd_doorbell_efd` — bound via `KVM_IOEVENTFD` at `BAR2 + 0x3100` (4-byte write, zero VM-exit).
  2. `present_doorbell_efd` — bound via `KVM_IOEVENTFD` at `BAR2 + 0x3108` (4-byte write, zero VM-exit).
  3. `helios_fence_efd` — signaled by `helios-host` on GPU fence completion; polled by Hyperion's I/O reactor (`PollSet`) to inject `HELIOS_IRQ_FENCE` (MSI-X Vector 1).

**SHM CL3 Mirror & Coalescing (`HostStatusBlock` in BAR4+5 SHM, RFC-0003 `HOST-01`)**:
- `+0x10D0` (`kmd_vsync_seq`, `u64`): Mirrored atomically (`Release`) by Hyperion on every VSync `timerfd` tick.
- `+0x10D8` (`kmd_irq_armed`, `u32`): Edge-triggered arm flag. `helios-host` / `signal_fence_coalesced!` atomically swaps `1 -> 0` before signaling `helios_fence_efd` so bursts of N completions coalesce into 1 IRQ until KMD re-arms.

**MSI-X Shared-Vector Fallback (Windows WDDM Compatibility)**:
- Windows WDDM `dxgkrnl.sys` may connect only MSI-X Vector 0 (`InterruptMessageNumber = 0`) and leave Vectors 1..3 masked/unconfigured.
- When delivering Vector `v ∈ {1, 2, 3}`, if Vector `v` is unconfigured or masked while Vector 0 is configured, Hyperion **MUST** route delivery through Vector 0 (and if Vector 0 is temporarily masked, latch Vector `v` in PBA and flush it automatically upon Vector 0 unmask).

---

## 4. Local Capture, Audio & Peripheral Shared-Memory Protocols

### 4.1 `HFB0` v1 Shared-Memory Framebuffer (`src/fb_shm.dm`)
Fully conforms to [RFC-0001 §9.1](../../infinigpu/docs/RFC-0001-STREAMING-PROTOCOL.md#91-hfb0-framebuffer-shared-memory-devshmhyperionvm_idfb):
- **Magic / Version**: `0x48464230` (`"HFB0"`), version `1`, 4096-byte header (`0x1000`), `buffer_count = 2`, 64 KiB cursor region (`128×128×4`), max file cap `256 MiB`, max resolution `7680×4320`.
- **Pixel Formats**: `1` = `BGRA8888`, `2` = `RGBA8888`.
- **Flags (`0x50`)**: `bit0` = `DISPLAY_ENABLED`, `bit1` = `CURSOR_VISIBLE`, `bit2` = `SHUTDOWN`.
- **Exact Dirty-Rect Publication**: Bochs-VBE scanout compares KVM VRAM against the active slot via `memcmp`, computes the union of current and previous frame dirty rectangles (so the inactive double-buffer slot never retains stale pixels from N-2), falls back to full-frame copy when union area ≥ 75%, stores `active_index` (`0x1C`) with `Release` ordering, then increments `frame_seq` (`0x20`) with `Release` ordering, and wakes the reactor via `eventfd`.
- **Warm-Reboot Continuity**: On guest warm reboot, Hyperion detaches and re-attaches the live `Hfb0Shm` mapping (preserving the file inode and monotonic `frame_seq` for `infinigpu-host`) and **MUST** set `full_sync_remaining = 2` and zero `prev_dirty_{x,y,w,h}` so both double-buffer slots refresh cleanly with post-reboot pixels.

### 4.2 `HAU0` v1 Audio Ring & Intel ICH9 HDA (`src/hda.dm`)
Fully conforms to [RFC-0001 §9.2](../../infinigpu/docs/RFC-0001-STREAMING-PROTOCOL.md#92-hau0-audio-shared-memory-devshmhyperionvm_idaudio):
- **PCI Device**: Intel ICH9 HDA (`8086:293E`, Class `0x04/0x03/0x00`, BAR0 16 KiB MMIO, CORB/RIRB + Immediate Command, 24 MHz `WALCLK`, SD0 Input `0x80`, SD1 Output `0xA0`, built-in full-duplex codec).
- **SHM Layout (`0x41000` = 266,240 bytes)**:
  - `0x0000 .. 0x0FFF`: 4 KiB header (`magic = 0x48415530` `"HAU0"`, `version = 1`, `flags` at `0x08`, playback metadata `0x10..0x34` incl. `pb_format_gen` at `0x30` and `pb_muted` at `0x34`, cache-line separated `pb_write_pos` at `0x40` and `pb_read_pos` at `0x80`, capture metadata `0xC0..0xE0`, `cap_write_pos` at `0x100`, `cap_read_pos` at `0x140`).
  - `0x1000 .. 0x20FFF`: 128 KiB power-of-2 playback SPSC ring (Hyperion writes, `infinigpu-host` reads).
  - `0x21000 .. 0x40FFF`: 128 KiB power-of-2 capture SPSC ring (`infinigpu-host` writes, Hyperion reads).

### 4.3 Peripheral Fabrics
| Device / Fabric | PCI ID / Class | Module | Key Contract |
| :--- | :--- | :--- | :--- |
| **xHCI 1.2 + `usbredir` 0.7** | `1B36:000D` (`0x0C/0x03/0x30`) | `src/xhci.dm`, `src/usbredir.dm` | 16 KiB BAR0, 8 root ports (4 USB 2.0 + 4 USB 3.0), 4 `usbredir` Unix sockets, initial `PLS=5` (`RxDetect`) |
| **vhost-vsock** | `1AF4:1053` | `src/vhost.dm` | Kernel `/dev/vhost-vsock` (`VHOST_VSOCK_SET_GUEST_CID`), used by HyperBus fallback & guest agent |
| **HyperBus (`HBus`)** | `4859:0300` (Sub `4859:0301`) | `src/hyperbus.dm` | 3-Plane PCIe fabric (4 KiB seqlock telemetry, 32 B header SPSC RPC rings, zero-copy slab arena) + `vsock` port `4859` |
| **HyperNet (`HNet`)** | `4859:0400` (Sub `4859:0401`) | `src/hypernet.dm`, `src/net_pipeline.dm` | 16 KiB BAR0 + BAR2 16-byte SPSC slab rings wired to `VmNetPipeline` (anti-spoof, DHCP, conntrack, L7 firewall, QoS) |
| **ICH9 AHCI 1.3.1** | `8086:2922` (`0x01/0x06/0x01`) | `src/ahci.dm` | SATA HDD + ATAPI CD-ROM, unlocked host disk I/O outside `mtx_box[0]` |
| **VirtIO 1.2 Modern PCI** | `1AF4:1040+id` | `src/virtio.dm` | Blk (unlocked I/O), Net, Console/Channel, RNG, Input (kbd/tablet), Balloon, GPU-2D (`1AF4:1050`) |

---

## 5. Control Plane (`hyperionctl/1.0`) & `VmSpec` Schema v1

Fully conforms to [RFC-0001 §9.3](../../infinigpu/docs/RFC-0001-STREAMING-PROTOCOL.md#93-hyperionctl-af_unix-ndjson-protocol-runhyperionvm_idctl) (`src/control.dm`):

### 5.1 Framing, Greeting & Bounds
- **Transport**: Multi-client `AF_UNIX` `SOCK_STREAM` socket with newline-delimited JSON (`\n`), protocol tag `"hyperionctl/1.0"`.
- **Greeting**: On connect, the server immediately sends `{"protocol":"hyperionctl/1.0","event":"HELLO","data":{"version":"0.2.0","vm_id":"<id>"},"ts":<ms>}`.
- **Line Limit (DoS Protection)**: Incoming client lines **MUST NOT** exceed `HYPERIONCTL_MAX_LINE_BYTES = 262_144` (256 KiB), enforced by `verified total def hyperionctl_line_len_valid?`. Clients exceeding this bound without a newline delimiter are disconnected immediately.
- **Droppable Frame Events**: `frame_ready` broadcasts use non-blocking sends and are dropped per-client on `EAGAIN` so a slow control client never stalls vCPUs or the scanout loop.

### 5.2 Supported Operations
- **Lifecycle**: `vm.status` (includes `gpu_driver_mode` and `helios_gpu`), `vm.vcpus`, `vm.powerdown`, `vm.reset`, `vm.stop`, `vm.pause`, `vm.resume`, `vm.snapshot`, `vm.restore`.
- **Display, Audio & Input**: `vm.framebuffer_info`, `vm.set_display_size`, `vm.audio_info`, `vm.inject_input` (`abs_pointer`, `mouse_move`, `key`, `mouse_button`, `button`, `mouse_wheel`).
- **Devices & SHM**: `vm.shm_info` (reports both legacy `ivshmem` entries and `helios-gpu-bar4` + `gpu_driver_mode` + `helios_irq_sock_path`), `vm.usb_info`, `vm.block_list`, `vm.media_eject`, `vm.media_insert`, `vm.balloon`, `vm.balloon_info`, `vm.hyperbus_info`.
- **Networking**: `net.firewall.stats`, `net.firewall.audit_tail`, `net.firewall.set_policy`, `net.quota.update`, `net.qos.update`.
- **Telemetry & Debug**: `vm.stats`, `vm.metrics`, `vm.console_tail`, `vm.debug.set_trace`, `vm.debug.trace_tail`, `vm.debug.devices`, `vm.debug.reset_snapshot`.

### 5.3 `VmSpec` Schema v1 (`hyperion run --spec <path>`)
`VmSpec.from_json` accepts both camelCase and snake_case keys for Helios GPU configuration:
- `gpuDriverMode` / `gpu_driver_mode`: `"legacy"` (default) or `"helios-wddm"`.
- `heliosIrqSocketPath` / `helios_irq_socket_path`: Override path for the `HIRQ` v1 `SCM_RIGHTS` socket.
- `heliosGpuSubclass` / `helios_gpu_subclass`: PCI display subclass (`0` = VGA `0x00`, `2` = 3D Controller `0x02`).

---

## 6. Concurrency, Lock Ordering, Storage & Warm Reboot

### 6.1 Mutex & I/O Discipline (`src/main.dm`, `src/vmm.dm`)
- Shared VM device state is guarded by `mtx_box[0]`.
- **Unlocked Slow I/O**: Blocking host disk operations (`pread`/`pwrite`/`fdatasync` for VirtIO-Blk and AHCI) and Bochs-VBE 32bpp VRAM `memcmp`/`memcpy` **MUST** execute outside `mtx_box[0]` so vCPU threads and control-plane commands never block behind disk or scanout latency.
- **Snapshot/Restore Barrier**: `vm.snapshot` and `vm.restore` **MUST** pause all vCPUs and drain in-flight I/O via the Dekker pause/drain handshake before serializing or mutating guest memory and vCPU registers.
- **Per-vCPU Exit Safety**: `step_vcpu!(vcpu_idx)` **MUST** decode `kvm_run` fields (`VcpuExit::SystemEvent`, MMIO, PIO) exclusively from `@vcpus[vcpu_idx].run_ptr` (never hardcoded to vCPU 0).

### 6.2 Storage Format Integrity (`src/hdi.dm`, `src/qcow2.dm`, `src/disk_formats.dm`)
- **HDI v1**: 1:1 raw data plane with 2-phase commit superblock, SSE4.2 CRC32C checksums, `FICLONE` CoW snapshots, `FALLOC_FL_PUNCH_HOLE` TRIM, and changed-block tracking (CBT).
- **Fail-Closed Parsing**: QCOW2 v2/v3, VMDK, VHDX, and VDI parsers **MUST** reject corrupt headers, `INCOMPAT_DIRTY` RW mounts, and out-of-bounds cluster offsets rather than auto-probing or silently truncating.

### 6.3 Clean Warm Reboot (`KVM_EXIT_SYSTEM_EVENT` / `vm.reset`)
On guest reset, Hyperion tears down and recreates the KVM VM cleanly while preserving external host contracts:
- **Preserved**: `Hfb0Shm` (with `full_sync_remaining = 2` and cleared `prev_dirty_*`), `Hau0Shm`, `UsbRedirServer`, `DebugTracer`, and `HyperionCtlServer`.
- **Rotated**: `.helios-irq.sock` is rebound with fresh `KVM_IOEVENTFD` / `helios_fence_efd` descriptors (new inode triggers `helios-host` reconnect and re-acquisition of the 3 eventfds).
- **Cleared**: `boot_once` is cleared and ejected CD-ROMs are dropped on `clone_vm_config`.

---

## 7. Security, Sandboxing & Formal Verification Gates

### 7.1 Jailer & Device-Driven `seccomp-bpf` (`src/jailer.dm`, `src/main.dm`)
- `--sandbox` compiles a per-VM `seccomp-bpf` allowlist from the VM's active `DeviceCapability` set (`VmmRuntime`, `VirtioBlk`, `VirtioNet`, `VirtioGpu`, `VirtioVsock`, `Tpm`, etc.) and applies `PR_SET_NO_NEW_PRIVS` + `SECCOMP_SET_MODE_FILTER`.
- Both `VmmRuntime` and `VirtioGpu` profiles **MUST** allow `SYS_EVENTFD2` (290), `SYS_TIMERFD_CREATE` (283), `SYS_TIMERFD_SETTIME` (286), `SYS_SENDMSG` (46), and `SYS_RECVMSG` (47) for Helios WDDM 2.x operation, and `VirtioBlk` **MUST** allow `SYS_FALLOCATE` (285) for HDI TRIM/preallocation.
- If seccomp build or installation fails before vCPU start, Hyperion **MUST** close `HyperionCtlServer`, run `vm.shutdown_cleanup!`, remove its pidfile, and exit non-zero.

### 7.2 Mandatory Verification & Audit Gates
Every change to `hyperion/` **MUST** pass all four gates cleanly:

```bash
dm check src/main.dm
dm verify --all-modules --audit-specs --check-lock specs.lock src/main.dm
dm audit src/main.dm --check-caps
dm test hyperion_unit_test.dm && dm test hyperion_kvm_test.dm && dm test spec/ && dm test tests/
```

- `demantoid.toml` enforces `[verify] verify_gate = true` and exact per-module `[capabilities]` declarations for all 54 modules under `src/`.
- `specs.lock` cryptographically pins the SHA-256 specification hash of all formally verified contracts across `hyperion/`.
