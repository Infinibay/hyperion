/*
 * HyperNet (HNet) v1.0 PCIe Guest Driver ABI Header
 *
 * Shared C ABI for:
 *   - Windows guest driver: hypernet.sys (NetAdapterCx)
 *   - Linux guest driver:   hypernet.ko  (NAPI + MMIO auto-IP)
 *
 * Mirrors hyperion/src/hypernet.dm byte-for-byte.
 */

#ifndef HYPERION_HYPERNET_ABI_H
#define HYPERION_HYPERNET_ABI_H

#include <stdint.h>

#define HNET_PCI_VENDOR_ID        0x4859u  /* "HY" (Hyperion) */
#define HNET_PCI_DEVICE_ID        0x0400u  /* HyperNet Native Ethernet Controller */
#define HNET_PCI_SUBSYS_VENDOR    0x4859u
#define HNET_PCI_SUBSYS_DEVICE    0x0401u

#define HNET_MAGIC                0x484E4554u  /* "HNET" */
#define HNET_VERSION_1_0          0x00010000u

/* BAR0 (16 KiB) MMIO region offsets */
#define HNET_BAR0_SIZE            16384u
#define HNET_BAR0_CTRL_OFF        0x0000u
#define HNET_BAR0_IDCFG_OFF       0x0400u  /* Read-Only Identity & IPv4 Config Page */
#define HNET_BAR0_DOORBELL_OFF    0x1000u  /* TX doorbell[pair] = 0x1000 + pair * 4 */
#define HNET_BAR0_MSIX_OFF        0x2000u
#define HNET_BAR0_TELEMETRY_OFF   0x3000u  /* Seqlock 0-VM-exit Telemetry Page */

/* Feature flags (BAR0 + 0x08) */
#define HNET_FEAT_CSUM              (1ULL << 0)
#define HNET_FEAT_TSO4              (1ULL << 1)
#define HNET_FEAT_TSO6              (1ULL << 2)
#define HNET_FEAT_ZERO_COPY_SLAB    (1ULL << 3)
#define HNET_FEAT_MMIO_IP_CONFIG    (1ULL << 4)
#define HNET_FEAT_SEQLOCK_TELEMETRY (1ULL << 5)
#define HNET_FEAT_ANTI_SPOOF        (1ULL << 6)

/* Descriptor flags */
#define HNET_DESC_F_CSUM_OFFLOAD    (1u << 0)
#define HNET_DESC_F_TSO4            (1u << 1)
#define HNET_DESC_F_TSO6            (1u << 2)

/* Fixed 16-byte SPSC ring descriptor (BAR2) */
struct hnet_desc {
    uint32_t slab_idx;    /* Index into BAR2 Packet Slab Arena */
    uint32_t len;         /* Ethernet frame length in bytes (14..=slab_stride) */
    uint32_t flags;       /* HNET_DESC_F_* offload flags */
    uint16_t gso_size;    /* MSS for TSO4/TSO6 */
    uint16_t csum_start;  /* Checksum start offset */
};

/* Read-Only Identity & IP Config Page (BAR0 + 0x0400) */
struct hnet_idcfg_page {
    uint8_t  mac[6];
    uint16_t mtu;
    uint32_t assigned_ipv4;  /* Host-order IPv4 assigned by IPAM (0 = use DHCP) */
    uint32_t gateway_ipv4;
    uint32_t dns1_ipv4;
    uint32_t dns2_ipv4;
    uint8_t  prefix_len;     /* CIDR prefix length (e.g. 24) */
    uint8_t  flags;          /* bit 0: anti_spoof_active */
    uint16_t reserved;
};

/* Seqlock Telemetry Page (BAR0 + 0x3000) */
struct hnet_telemetry_page {
    uint64_t seqlock;        /* Even = stable; odd = host updating */
    uint64_t tx_packets;
    uint64_t tx_bytes;
    uint64_t rx_packets;
    uint64_t rx_bytes;
    uint64_t fw_drops;
    uint64_t slab_oom_drops;
    uint64_t invalid_desc_drops;
};

#endif /* HYPERION_HYPERNET_ABI_H */
