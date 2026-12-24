#!/usr/bin/env bash
# Hyperion reproducible bare-metal / guest VM benchmark suite
# Usage:
#   ./scripts/bench.sh          # Host bare-metal + Hyperion live /dev/kvm self-test
#   ./scripts/bench.sh --guest  # Run identical CPU/RAM/Disk suite inside a Linux VM
set -euo pipefail

MODE="host"
if [[ "${1:-}" == "--guest" ]]; then
  MODE="guest"
fi

echo "============================================================"
echo " Hyperion Benchmark Suite (mode=${MODE})"
echo " Hostname : $(hostname)"
echo " Kernel   : $(uname -srm)"
echo " CPUs     : $(nproc)"
echo "============================================================"

if [[ "$MODE" == "host" && -x "./build/hyperion" ]]; then
  echo ""
  echo "--- 1. Hyperion Live /dev/kvm Self-Test (10 suites) ---"
  time ./build/hyperion self-test
fi

echo ""
echo "--- 2. CPU 1-Thread (openssl speed -evp sha256, 2s) ---"
openssl speed -seconds 2 -evp sha256 2>&1 | tail -n 3

THREADS=$(( $(nproc) < 8 ? $(nproc) : 8 ))
echo ""
echo "--- 3. CPU ${THREADS}-Thread (openssl speed -multi ${THREADS} -evp sha256, 2s) ---"
openssl speed -seconds 2 -multi "$THREADS" -evp sha256 2>&1 | tail -n 3

echo ""
echo "--- 4. RAM Copy Bandwidth (256 MiB x 20) ---"
python3 - <<'PY'
import time
buf = bytearray(256 * 1024 * 1024)
t0 = time.perf_counter()
for _ in range(20):
    _ = bytes(buf)
dt = time.perf_counter() - t0
print(f"RAM_COPY_GBS={(256 * 20 / 1024) / dt:.2f} GB/s ({dt:.3f}s)")
PY

echo ""
echo "--- 5. Disk Sequential Write (256 MiB O_DIRECT on /var/tmp) ---"
TMP_DISK="/var/tmp/hyperion_bench_$$.bin"
trap 'rm -f "$TMP_DISK"' EXIT
dd if=/dev/zero of="$TMP_DISK" bs=1M count=256 oflag=direct 2>&1 | tail -n 1

echo ""
echo "--- 6. Disk Sequential Read (256 MiB O_DIRECT on /var/tmp) ---"
dd if="$TMP_DISK" of=/dev/null bs=1M iflag=direct 2>&1 | tail -n 1 || echo "(O_DIRECT read skipped on this filesystem)"

if command -v vulkaninfo >/dev/null 2>&1; then
  echo ""
  echo "--- 7. Vulkan Device Summary ---"
  vulkaninfo --summary 2>&1 | grep -E "deviceName|driverName|apiVersion|driverInfo" | head -n 8 || true
fi
