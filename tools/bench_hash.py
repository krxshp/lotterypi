"""Compare the miner's hashlib loop with 1-thread and 4-thread libsha256d scans."""

import argparse
import os
import platform
import struct
import sys
import threading
import time
from multiprocessing import Value
from pathlib import Path
from queue import Queue

from lottery_miner.bitcoin import double_sha256, hash_meets_target
from lottery_miner.config import MINING_BATCH_SIZE
from lottery_miner.native_hash import (
    ALL_IMPLS,
    MAX_NONCE,
    NativeHashUnavailable,
    load_native_hasher,
)
from lottery_miner.stratum import StratumClient
from lottery_miner.workers import (
    BatchSizer,
    PoolJobChannel,
    native_pool_mining_loop,
    pool_mining_worker,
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


def _run_pool_loop_bench(
    duration: float,
    native,
    nthreads: int = 4,
) -> tuple[str, int, float]:
    """Measure end-to-end Stratum pool-loop throughput against a local mock pool."""
    from tools.test_stratum import MockStratumServer, _make_happy_handler

    # High difficulty so the mock pool benchmarks pure mining throughput without share spam.
    server = MockStratumServer([_make_happy_handler(job_id="bench-job-1", difficulty=1e9)])
    client = StratumClient("127.0.0.1", server.port, "bench.worker", "x")
    try:
        client.connect()
        if not client.wait_for_job(timeout=3.0):
            raise RuntimeError("mock pool did not send initial job")

        share_q: Queue = Queue()
        if native is not None:
            channel = PoolJobChannel(client.get_job_snapshot())
            total = 0
            lock = threading.Lock()

            def on_hashes(n: int) -> None:
                nonlocal total
                with lock:
                    total += n

            sizer = BatchSizer(
                target_seconds=min(0.5, max(0.2, duration / 3.0)),
                min_seconds=0.1,
                max_seconds=2.0,
                initial_batch_size=262_144,
                align=max(1, nthreads) * 72,
            )
            worker = threading.Thread(
                target=native_pool_mining_loop,
                args=(native, nthreads, channel, on_hashes, share_q.put),
                kwargs={"impl": native.best_impl, "batch_sizer": sizer},
                daemon=True,
            )
            t0 = time.perf_counter()
            worker.start()
            time.sleep(duration)
            channel.request_stop()
            worker.join(timeout=5.0)
            elapsed = time.perf_counter() - t0
            client.drain_share_queue(share_q)
            return f"native {native.best_impl_name} ({nthreads} threads)", total, elapsed

        # Hashlib fallback path (single-thread in-process pool_mining_worker for clean timing).
        job = client.get_job_snapshot()
        version = Value("i", 1)
        stop = Value("b", False)
        total_val = Value("Q", 0)
        worker = threading.Thread(
            target=pool_mining_worker,
            args=(0, 1, job, version, stop, total_val, share_q, MINING_BATCH_SIZE),
            daemon=True,
        )
        t0 = time.perf_counter()
        worker.start()
        time.sleep(duration)
        stop.value = True
        worker.join(timeout=5.0)
        elapsed = time.perf_counter() - t0
        client.drain_share_queue(share_q)
        return "python hashlib fallback (1 thread)", int(total_val.value), elapsed
    finally:
        client.disconnect()
        server.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=200_000, help="nonces to hash per backend")
    parser.add_argument("--qemu", action="store_true", help="label the run as emulated")
    parser.add_argument(
        "--allow-missing-native",
        action="store_true",
        help="exit 0 if libsha256d.so is unavailable (still benchmarks Python hashlib)",
    )
    parser.add_argument(
        "--pool-bench",
        action="store_true",
        help="also run an end-to-end pool-loop benchmark against the mock Stratum server",
    )
    parser.add_argument(
        "--pool-seconds",
        type=float,
        default=1.5,
        help="duration in seconds for --pool-bench (default: 1.5)",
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

    native = None
    try:
        native = load_native_hasher()
    except NativeHashUnavailable as exc:
        stream = sys.stdout if args.allow_missing_native else sys.stderr
        print(f"C scan unavailable: {exc}", file=stream)
        if args.pool_bench:
            label, hashes, elapsed = _run_pool_loop_bench(args.pool_seconds, None)
            print(
                f"Pool loop end-to-end ({label}, {environment}): "
                f"{hashes / max(elapsed, 1e-6):,.0f} H/s ({hashes:,} hashes in {elapsed:.3f} s)",
                flush=True,
            )
        return 0 if args.allow_missing_native else 1

    if native.sha256d_hash(bytes(header)) != double_sha256(header):
        parser.exit(1, "Native digest disagrees with hashlib\n")
    midstate, tail = native.midstate_from_header(bytes(header))
    available = set(native.available_impls())
    print(f"C default backend: {native.best_impl_name}", flush=True)

    for impl in ALL_IMPLS:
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

    if args.pool_bench:
        label, hashes, elapsed = _run_pool_loop_bench(args.pool_seconds, native)
        print(
            f"Pool loop end-to-end ({label}, {environment}): "
            f"{hashes / max(elapsed, 1e-6):,.0f} H/s ({hashes:,} hashes in {elapsed:.3f} s)",
            flush=True,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
