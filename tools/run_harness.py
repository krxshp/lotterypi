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
    "tools.test_display",
]


def _run(cmd: list[str]) -> int:
    print(f"+ {' '.join(cmd)}", flush=True)
    result = subprocess.run(cmd, cwd=REPO_ROOT)
    return result.returncode


def _is_aarch64(machine: str | None = None) -> bool:
    arch = (machine or platform.machine()).lower()
    return arch in ("aarch64", "arm64")


def _have_make_and(compiler: str) -> bool:
    return shutil.which("make") is not None and shutil.which(compiler) is not None


def _build_host_library() -> tuple[bool, str]:
    """Build a libsha256d.so the host Python can load. Returns (built, note)."""
    if not sys.platform.startswith("linux"):
        return False, f"not Linux ({detect_environment()}); no host libsha256d.so"
    if not _have_make_and("gcc"):
        return False, "make or gcc not found in PATH; Python native tests will skip"

    print("\n--- Host libsha256d.so (for Python ctypes tests) ---", flush=True)
    if _run(["make", "-C", "native", "CC=gcc", "clean"]) != 0:
        return False, "host make clean failed"
    if _run(["make", "-C", "native", "CC=gcc", "libsha256d.so"]) != 0:
        return False, "host libsha256d.so build failed"
    label = "native aarch64/gcc" if _is_aarch64() else "host gcc scalar"
    return True, label


def _select_qemu_or_native_cc() -> tuple[str | None, str, str]:
    """Compiler for the native C tests (aarch64 cross+QEMU when available, else host gcc)."""
    host_env = detect_environment()
    if not shutil.which("make"):
        return None, host_env, "make not found in PATH"

    if _is_aarch64():
        if shutil.which("gcc"):
            return "gcc", host_env, ""
        return None, host_env, "gcc not found in PATH"

    has_cross = shutil.which("aarch64-linux-gnu-gcc") is not None
    has_qemu = shutil.which("qemu-aarch64") is not None
    if has_cross and has_qemu:
        return "aarch64-linux-gnu-gcc", "qemu-aarch64", ""

    missing_note = (
        "aarch64-linux-gnu-gcc found but qemu-aarch64 is missing; "
        if has_cross
        else "aarch64-linux-gnu-gcc / qemu-aarch64 not found; "
    )
    if shutil.which("gcc"):
        return "gcc", host_env, f"{missing_note}running host scalar C tests with CC=gcc"
    return None, host_env, f"{missing_note}gcc not found; skipped native C tests"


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

    host_lib_built, host_lib_note = _build_host_library()
    if host_lib_built:
        print(f"Built {host_lib_note} library for Python native tests.", flush=True)
    else:
        print(f"Skipping host library: {host_lib_note}", flush=True)

    print("\n--- Python unit tests ---", flush=True)
    rc = _run([sys.executable, "-m", "unittest", *UNITTEST_MODULES, "-v"])
    if rc != 0:
        return rc

    if args.bench:
        print("\n--- Hashrate benchmark (Python / host C if loadable) ---", flush=True)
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

    print("\n--- Native C / QEMU tests ---", flush=True)
    cc, native_env, note = _select_qemu_or_native_cc()
    if cc is None:
        print(f"Skipping native C tests: {note}", flush=True)
    else:
        already_built_on_host = host_lib_built and cc == "gcc"
        if already_built_on_host:
            print(f"Native target environment: {native_env} (CC={cc}, already built)", flush=True)
        else:
            if note:
                print(f"Note: {note}", flush=True)
            print(f"Native target environment: {native_env} (CC={cc})", flush=True)
            rc = _run(["make", "-C", "native", f"CC={cc}", "clean"])
            if rc != 0:
                return rc
        rc = _run(["make", "-C", "native", f"CC={cc}", "test"])
        if rc != 0:
            return rc

        if args.bench:
            if native_env == "qemu-aarch64":
                print(
                    "\nNative C benchmark environment: qemu-aarch64 "
                    "(emulated; not Raspberry Pi 4 rates)",
                    flush=True,
                )
            else:
                print(f"\nNative C benchmark environment: {native_env}", flush=True)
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
