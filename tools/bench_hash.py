"""Compare the miner's hashlib loop with single-worker libsha256d scans."""

import argparse
import os
import platform
import struct
import sys
import time
from pathlib import Path

from lottery_miner.bitcoin import double_sha256, hash_meets_target
from lottery_miner.config import MINING_BATCH_SIZE
from lottery_miner.native_hash import MAX_NONCE, NativeHashUnavailable, load_native_hasher


def _under_qemu() -> bool:
    if os.environ.get("QEMU_LD_PREFIX") or os.environ.get("QEMU_CPU"):
        return True
    if platform.machine().lower() in ("aarch64", "arm64"):
        try:
            return "vendor_id" in Path("/proc/cpuinfo").read_text()
        except OSError:
            pass
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=200_000, help="nonces to hash per backend")
    parser.add_argument("--qemu", action="store_true", help="label the run as emulated")
    args = parser.parse_args()
    if not 1 <= args.count <= MAX_NONCE:
        parser.error(f"--count must be between 1 and {MAX_NONCE}")

    environment = "qemu" if args.qemu or _under_qemu() else "local"
    print(f"Environment: {environment} ({platform.machine()}), one worker, {args.count:,} nonces")

    header = bytearray(80)
    target = bytes(32)
    start = time.perf_counter()
    for nonce in range(args.count):
        struct.pack_into("<I", header, 76, nonce)
        if hash_meets_target(double_sha256(header), target):
            parser.exit(1, "Unexpected hit on the benchmark target\n")
    print(f"Python hashlib: {args.count / (time.perf_counter() - start):,.0f} H/s", flush=True)

    try:
        native = load_native_hasher()
    except NativeHashUnavailable as exc:
        print(f"C scan unavailable: {exc}", file=sys.stderr)
        return 1

    if native.sha256d_hash(bytes(header)) != double_sha256(header):
        parser.exit(1, "Native digest disagrees with hashlib\n")
    midstate, tail = native.midstate_from_header(bytes(header))
    start = time.perf_counter()
    for nonce in range(0, args.count, MINING_BATCH_SIZE):
        count = min(MINING_BATCH_SIZE, args.count - nonce)
        hashed, hit, _ = native.scan(midstate, tail, nonce, count, 1, target)
        if hashed != count or hit is not None:
            parser.exit(1, "Native scan ended before exhausting the benchmark range\n")
    elapsed = time.perf_counter() - start
    print(f"C scan ({native.best_impl_name}): {args.count / elapsed:,.0f} H/s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
