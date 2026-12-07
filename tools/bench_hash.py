"""Compare the miner's hashlib loop with 1-thread and 4-thread libsha256d scans."""

import argparse
import os
import platform
import struct
import sys
import time
from pathlib import Path

from lottery_miner.bitcoin import double_sha256, hash_meets_target
from lottery_miner.config import MINING_BATCH_SIZE
from lottery_miner.native_hash import (
    IMPL_ARMV8_CRYPTO,
    IMPL_SCALAR,
    MAX_NONCE,
    NativeHashUnavailable,
    load_native_hasher,
)


def _under_qemu() -> bool:
    if os.environ.get("SHA256D_QEMU") or os.environ.get("QEMU_LD_PREFIX") or os.environ.get("QEMU_CPU"):
        return True
    if platform.machine().lower() in ("aarch64", "arm64"):
        try:
            return "vendor_id" in Path("/proc/cpuinfo").read_text(errors="ignore")
        except OSError:
            pass
    return False


def _is_raspberry_pi() -> bool:
    for path in ("/proc/device-tree/model", "/sys/firmware/devicetree/base/model", "/proc/cpuinfo"):
        try:
            if "raspberry pi" in Path(path).read_text(errors="ignore").lower():
                return True
        except OSError:
            continue
    return False


def detect_environment(force_qemu: bool = False) -> str:
    if force_qemu or _under_qemu():
        return "qemu-aarch64"
    arch = platform.machine().lower()
    if sys.platform.startswith("win"):
        if arch in ("amd64", "x86_64", "x86", "i386", "i686"):
            return "windows-x86"
        return f"windows-{arch}"
    if sys.platform.startswith("linux"):
        if _is_raspberry_pi():
            return "raspberry-pi"
        if arch in ("x86_64", "amd64", "x86", "i386", "i686"):
            return "linux-x86"
        return f"linux-{arch}"
    return f"{platform.system().lower()}-{arch}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=200_000, help="nonces to hash per backend")
    parser.add_argument("--qemu", action="store_true", help="label the run as emulated")
    parser.add_argument(
        "--allow-missing-native",
        action="store_true",
        help="exit 0 if libsha256d.so is unavailable (still benchmarks Python hashlib)",
    )
    args = parser.parse_args()
    if not 1 <= args.count <= MAX_NONCE:
        parser.error(f"--count must be between 1 and {MAX_NONCE}")

    environment = detect_environment(force_qemu=args.qemu)
    if environment == "qemu-aarch64":
        note = " [emulated; not Raspberry Pi 4 rates]"
    elif environment != "raspberry-pi":
        note = " [not Raspberry Pi 4 rates]"
    else:
        note = ""
    print(f"Environment: {environment} ({platform.machine()}){note}, {args.count:,} nonces")

    header = bytearray(80)
    target = bytes(32)
    start = time.perf_counter()
    for nonce in range(args.count):
        struct.pack_into("<I", header, 76, nonce)
        if hash_meets_target(double_sha256(header), target):
            parser.exit(1, "Unexpected hit on the benchmark target\n")
    print(f"Python hashlib (1 thread): {args.count / (time.perf_counter() - start):,.0f} H/s", flush=True)

    try:
        native = load_native_hasher()
    except NativeHashUnavailable as exc:
        stream = sys.stdout if args.allow_missing_native else sys.stderr
        print(f"C scan unavailable: {exc}", file=stream)
        return 0 if args.allow_missing_native else 1

    if native.sha256d_hash(bytes(header)) != double_sha256(header):
        parser.exit(1, "Native digest disagrees with hashlib\n")
    midstate, tail = native.midstate_from_header(bytes(header))
    available = set(native.available_impls())
    print(f"C default backend: {native.best_impl_name}", flush=True)

    for impl in range(IMPL_SCALAR, IMPL_ARMV8_CRYPTO + 1):
        name = native.impl_name(impl)
        if impl not in available:
            print(f"C scan ({name}): unavailable", flush=True)
            continue

        start = time.perf_counter()
        for nonce in range(0, args.count, MINING_BATCH_SIZE):
            count = min(MINING_BATCH_SIZE, args.count - nonce)
            hashed, hit, _ = native.scan(midstate, tail, nonce, count, 1, target, impl=impl)
            if hashed != count or hit is not None:
                parser.exit(1, f"Native scan ({name}, 1 thread) ended before exhausting range\n")
        elapsed_1 = time.perf_counter() - start
        print(f"C scan ({name}, 1 thread):  {args.count / elapsed_1:,.0f} H/s", flush=True)

        start = time.perf_counter()
        hashed, hit, _ = native.scan_threaded(midstate, tail, 0, args.count, target, nthreads=4, impl=impl)
        if hashed != args.count or hit is not None:
            parser.exit(1, f"Native scan ({name}, 4 threads) ended before exhausting range\n")
        elapsed_4 = time.perf_counter() - start
        print(f"C scan ({name}, 4 threads): {args.count / elapsed_4:,.0f} H/s", flush=True)

    return 0


if __name__ == "__main__":
    sys.exit(main())
