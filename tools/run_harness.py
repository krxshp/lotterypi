"""Software-only test and benchmark harness (no Raspberry Pi required)."""

import argparse
import platform
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.bench_hash import detect_environment

UNITTEST_MODULES = [
    "tools.test_vectors",
    "tools.test_stratum",
    "tools.test_native_hash",
]


def _run(cmd: list[str]) -> int:
    print(f"+ {' '.join(cmd)}", flush=True)
    result = subprocess.run(cmd, cwd=REPO_ROOT)
    return result.returncode


def _select_native_toolchain() -> tuple[str | None, str, str]:
    """Return (compiler, target_env_label, skip_reason)."""
    host_env = detect_environment()
    if not sys.platform.startswith("linux"):
        return None, host_env, f"not Linux ({host_env}); skipping Linux C/QEMU native build"

    if not shutil.which("make"):
        return None, host_env, "make not found in PATH"

    arch = platform.machine().lower()
    has_cross = shutil.which("aarch64-linux-gnu-gcc") is not None
    has_qemu = shutil.which("qemu-aarch64") is not None
    has_gcc = shutil.which("gcc") is not None

    if arch in ("aarch64", "arm64"):
        if has_gcc:
            return "gcc", host_env, ""
        return None, host_env, "gcc not found in PATH"

    if has_cross and has_qemu:
        return "aarch64-linux-gnu-gcc", "qemu-aarch64", ""
    if has_cross and not has_qemu and has_gcc:
        return "gcc", host_env, "qemu-aarch64 not found; falling back to host gcc scalar build"
    if has_gcc:
        return "gcc", host_env, ""
    if has_cross and not has_qemu:
        return None, host_env, "aarch64-linux-gnu-gcc found but qemu-aarch64 and host gcc are missing"
    return None, host_env, "no C compiler (aarch64-linux-gnu-gcc or gcc) found in PATH"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bench",
        action="store_true",
        help="run short Python and (when available) native C hashrate benchmarks",
    )
    parser.add_argument(
        "--bench-count",
        type=int,
        default=50_000,
        help="nonce count for tools.bench_hash when --bench is set (default: 50000)",
    )
    parser.add_argument(
        "--native-bench-count",
        type=int,
        default=200_000,
        help="BENCH_COUNT for make -C native bench when --bench is set (default: 200000)",
    )
    args = parser.parse_args()

    host_env = detect_environment()
    print(f"=== LotteryPi Harness ({host_env}, {platform.machine()}) ===", flush=True)

    print("\n--- Python unit tests ---", flush=True)
    rc = _run([sys.executable, "-m", "unittest", *UNITTEST_MODULES, "-v"])
    if rc != 0:
        return rc

    print("\n--- Native C / QEMU tests ---", flush=True)
    cc, native_env, note = _select_native_toolchain()
    if cc is None:
        print(f"Skipping native C tests: {note}", flush=True)
    else:
        if note:
            print(f"Note: {note}", flush=True)
        print(f"Native target environment: {native_env} (CC={cc})", flush=True)
        rc = _run(["make", "-C", "native", f"CC={cc}", "test"])
        if rc != 0:
            return rc

    if args.bench:
        print("\n--- Hashrate benchmark ---", flush=True)
        print(f"Python benchmark environment: {host_env}", flush=True)
        rc = _run([
            sys.executable,
            "-m",
            "tools.bench_hash",
            "--count",
            str(args.bench_count),
            "--allow-missing-native",
        ])
        if rc != 0:
            return rc

        if cc is None:
            print(f"Skipping native C benchmark: {note}", flush=True)
        else:
            if native_env == "qemu-aarch64":
                print(
                    "Native C benchmark environment: qemu-aarch64 "
                    "(emulated; not Raspberry Pi 4 rates)",
                    flush=True,
                )
            else:
                print(f"Native C benchmark environment: {native_env}", flush=True)
            rc = _run([
                "make",
                "-C",
                "native",
                f"CC={cc}",
                "bench",
                f"BENCH_COUNT={args.native_bench_count}",
            ])
            if rc != 0:
                return rc

    print("\nHarness completed successfully.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
