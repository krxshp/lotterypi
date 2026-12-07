#!/bin/sh
# One-shot self-test for Lottery Pi (Raspberry Pi 4 and non-Pi hosts).
# Builds the native hasher, runs C and Python tests, runs short benchmarks,
# and optionally probes Pi hardware without starting mining or using sudo.
set -e

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

SKIP_BENCH=0
BENCH_C_COUNT=2000000
BENCH_PY_COUNT=200000

usage() {
    cat <<EOF
Usage: $0 [OPTIONS]

Run the Lottery Pi self-test from the repository root:
  1. Build the native C SHA-256d hasher (make -C native CC=gcc)
  2. Run native C tests (make -C native CC=gcc test)
  3. Run Python unit tests (vectors, Stratum, native hasher)
  4. Run software-only OLED display and NeoPixel ring unit tests
  5. Run short C and Python benchmarks (unless --skip-bench is given)
  6. Probe optional Pi hardware (temperature, status.json, OLED, NeoPixel)

Options:
  --skip-bench    Skip native C and Python hashrate benchmarks
  -h, --help      Show this help message

Notes:
  Does not start mining, modify systemd, write secrets, or invoke sudo.
  Optional hardware probes never fail the overall software exit code.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --skip-bench)
            SKIP_BENCH=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Error: unknown option: %s\n' "$1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

HOST_OS=$(uname -s 2>/dev/null || printf 'unknown')
HOST_ARCH=$(uname -m 2>/dev/null || printf 'unknown')
IS_AARCH64=0
case "$HOST_ARCH" in
    aarch64|arm64)
        IS_AARCH64=1
        ;;
esac

PYTHON=""
if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
    PYTHON="python3"
elif command -v python >/dev/null 2>&1 && python -c "import sys" >/dev/null 2>&1; then
    PYTHON="python"
fi

SW_FAIL=0
NATIVE_BUILT=0

ST_BUILD="SKIP";   NOTE_BUILD=""
ST_CTEST="SKIP";   NOTE_CTEST=""
ST_PYTEST="SKIP";  NOTE_PYTEST=""
ST_DISPLAY="SKIP"; NOTE_DISPLAY=""
ST_CBENCH="SKIP";  NOTE_CBENCH=""
ST_PYBENCH="SKIP"; NOTE_PYBENCH=""

HW_TEMP="SKIP";    NOTE_HW_TEMP=""
HW_STATUS="SKIP";  NOTE_HW_STATUS=""
HW_OLED="SKIP";    NOTE_HW_OLED=""
HW_NEO="SKIP";     NOTE_HW_NEO=""

printf '=== Lottery Pi self-test ===\n'
printf 'Repo root: %s\n' "$REPO_ROOT"
printf 'Host:      %s (%s)\n' "$HOST_OS" "$HOST_ARCH"
if [ -n "$PYTHON" ]; then
    printf 'Python:    %s\n' "$PYTHON"
else
    printf 'Python:    not found\n'
fi

# ---------------------------------------------------------------------------
# 1. Build native hasher
# ---------------------------------------------------------------------------
printf '\n--- [1/6] Build native hasher ---\n'
if command -v make >/dev/null 2>&1 && command -v gcc >/dev/null 2>&1; then
    # Clean first so a leftover aarch64 or host build cannot be reused on the wrong machine.
    if make -C native CC=gcc clean all; then
        ST_BUILD="PASS"
        NATIVE_BUILT=1
    else
        ST_BUILD="FAIL"
        NOTE_BUILD="make -C native CC=gcc failed"
        SW_FAIL=1
    fi
else
    if [ "$IS_AARCH64" -eq 1 ]; then
        ST_BUILD="FAIL"
        NOTE_BUILD="make or gcc not found in PATH"
        SW_FAIL=1
    else
        ST_BUILD="SKIP"
        NOTE_BUILD="make or gcc not found on non-aarch64 host"
        printf 'SKIP: %s\n' "$NOTE_BUILD"
    fi
fi

# ---------------------------------------------------------------------------
# 2. Native C unit tests
# ---------------------------------------------------------------------------
printf '\n--- [2/6] Native C tests ---\n'
if [ "$NATIVE_BUILT" -eq 1 ]; then
    if make -C native CC=gcc test; then
        ST_CTEST="PASS"
    else
        ST_CTEST="FAIL"
        NOTE_CTEST="make -C native CC=gcc test failed"
        SW_FAIL=1
    fi
elif [ "$ST_BUILD" = "SKIP" ]; then
    ST_CTEST="SKIP"
    NOTE_CTEST="native build skipped"
    printf 'SKIP: %s\n' "$NOTE_CTEST"
else
    ST_CTEST="FAIL"
    NOTE_CTEST="native build failed"
    SW_FAIL=1
    printf 'FAIL: %s\n' "$NOTE_CTEST"
fi

# ---------------------------------------------------------------------------
# 3. Python unit tests
# ---------------------------------------------------------------------------
printf '\n--- [3/6] Python unit tests ---\n'
if [ -n "$PYTHON" ]; then
    if "$PYTHON" -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash -v; then
        ST_PYTEST="PASS"
    else
        ST_PYTEST="FAIL"
        NOTE_PYTEST="unittest failed"
        SW_FAIL=1
    fi
else
    ST_PYTEST="FAIL"
    NOTE_PYTEST="python3/python not found in PATH"
    SW_FAIL=1
    printf 'FAIL: %s\n' "$NOTE_PYTEST"
fi

# ---------------------------------------------------------------------------
# 4. Software-only display and NeoPixel tests (no hardware required)
# ---------------------------------------------------------------------------
printf '\n--- [4/6] Display and NeoPixel software tests ---\n'
if [ -n "$PYTHON" ]; then
    if "$PYTHON" -m unittest tools.test_display -v; then
        ST_DISPLAY="PASS"
    else
        ST_DISPLAY="FAIL"
        NOTE_DISPLAY="tools.test_display failed"
        SW_FAIL=1
    fi
else
    ST_DISPLAY="FAIL"
    NOTE_DISPLAY="python3/python not found in PATH"
    SW_FAIL=1
    printf 'FAIL: %s\n' "$NOTE_DISPLAY"
fi

# ---------------------------------------------------------------------------
# 5. Native C benchmark
# ---------------------------------------------------------------------------
printf '\n--- [5/6] Native C benchmark ---\n'
if [ "$SKIP_BENCH" -eq 1 ]; then
    ST_CBENCH="SKIP"
    NOTE_CBENCH="--skip-bench"
    printf 'SKIP: %s\n' "$NOTE_CBENCH"
elif [ "$NATIVE_BUILT" -eq 1 ]; then
    if make -C native CC=gcc bench "BENCH_COUNT=$BENCH_C_COUNT"; then
        ST_CBENCH="PASS"
    else
        ST_CBENCH="FAIL"
        NOTE_CBENCH="make -C native CC=gcc bench failed"
        SW_FAIL=1
    fi
elif [ "$ST_BUILD" = "SKIP" ]; then
    ST_CBENCH="SKIP"
    NOTE_CBENCH="native build skipped"
    printf 'SKIP: %s\n' "$NOTE_CBENCH"
else
    ST_CBENCH="FAIL"
    NOTE_CBENCH="native build failed"
    SW_FAIL=1
    printf 'FAIL: %s\n' "$NOTE_CBENCH"
fi

# ---------------------------------------------------------------------------
# 6. Python vs C benchmark
# ---------------------------------------------------------------------------
printf '\n--- [6/6] Python bench_hash ---\n'
if [ "$SKIP_BENCH" -eq 1 ]; then
    ST_PYBENCH="SKIP"
    NOTE_PYBENCH="--skip-bench"
    printf 'SKIP: %s\n' "$NOTE_PYBENCH"
elif [ -z "$PYTHON" ]; then
    ST_PYBENCH="FAIL"
    NOTE_PYBENCH="python3/python not found in PATH"
    SW_FAIL=1
    printf 'FAIL: %s\n' "$NOTE_PYBENCH"
elif [ -f "$REPO_ROOT/native/libsha256d.so" ]; then
    if [ "$IS_AARCH64" -eq 1 ]; then
        if "$PYTHON" -m tools.bench_hash --count "$BENCH_PY_COUNT"; then
            ST_PYBENCH="PASS"
        else
            ST_PYBENCH="FAIL"
            NOTE_PYBENCH="tools.bench_hash failed"
            SW_FAIL=1
        fi
    else
        if "$PYTHON" -m tools.bench_hash --count "$BENCH_PY_COUNT" --allow-missing-native; then
            ST_PYBENCH="PASS"
        else
            ST_PYBENCH="FAIL"
            NOTE_PYBENCH="tools.bench_hash failed"
            SW_FAIL=1
        fi
    fi
else
    if [ "$IS_AARCH64" -eq 1 ]; then
        ST_PYBENCH="FAIL"
        NOTE_PYBENCH="native/libsha256d.so not built"
        SW_FAIL=1
        printf 'FAIL: %s\n' "$NOTE_PYBENCH"
    else
        ST_PYBENCH="SKIP"
        NOTE_PYBENCH="native/libsha256d.so not built"
        printf 'SKIP: %s\n' "$NOTE_PYBENCH"
    fi
fi

# ---------------------------------------------------------------------------
# Optional hardware probes (never fail the software exit code)
# ---------------------------------------------------------------------------
printf '\n--- Optional hardware probes ---\n'

# Chip temperature via vcgencmd
if [ "$IS_AARCH64" -ne 1 ]; then
    HW_TEMP="SKIP"
    NOTE_HW_TEMP="non-aarch64 host ($HOST_ARCH)"
elif ! command -v vcgencmd >/dev/null 2>&1; then
    HW_TEMP="SKIP"
    NOTE_HW_TEMP="vcgencmd not installed"
else
    _temp_out=$(vcgencmd measure_temp 2>&1 || true)
    if printf '%s\n' "$_temp_out" | grep -q 'temp='; then
        HW_TEMP="OK"
        NOTE_HW_TEMP="$_temp_out"
    else
        HW_TEMP="FAIL"
        NOTE_HW_TEMP="${_temp_out:-vcgencmd measure_temp failed}"
    fi
fi
printf '%-4s  hw: vcgencmd temp    %s\n' "$HW_TEMP" "$NOTE_HW_TEMP"

# status.json peek (file or local HTTP API if miner is already running)
if [ -z "$PYTHON" ]; then
    HW_STATUS="SKIP"
    NOTE_HW_STATUS="python not available"
else
    _status_rc=0
    _status_out=$("$PYTHON" -c '
import json, sys, urllib.request
from pathlib import Path

data = None
source = ""
status_file = Path("status.json")
if status_file.is_file():
    try:
        data = json.loads(status_file.read_text(encoding="utf-8"))
        source = "status.json"
    except Exception as exc:
        print(f"status.json unreadable: {exc}")
        sys.exit(1)
else:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8765/status.json", timeout=1) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            source = "http://127.0.0.1:8765/status.json"
    except Exception:
        print("miner not running (no status.json)")
        sys.exit(2)

running = data.get("running")
paused = data.get("mining_paused")
hps = data.get("hashes_per_second", 0)
temp = data.get("cpu_temp_c", 0)
auth = data.get("pool_authorized")
print(f"{source}: running={running} paused={paused} speed={hps} H/s temp={temp} C pool_auth={auth}")
' 2>&1) || _status_rc=$?
    if [ "$_status_rc" -eq 0 ]; then
        HW_STATUS="OK"
        NOTE_HW_STATUS="$_status_out"
    elif [ "$_status_rc" -eq 2 ]; then
        HW_STATUS="SKIP"
        NOTE_HW_STATUS="$_status_out"
    else
        HW_STATUS="FAIL"
        NOTE_HW_STATUS="$_status_out"
    fi
fi
printf '%-4s  hw: status.json      %s\n' "$HW_STATUS" "$NOTE_HW_STATUS"

# OLED / I2C probe
if [ "$IS_AARCH64" -ne 1 ]; then
    HW_OLED="SKIP"
    NOTE_HW_OLED="non-aarch64 host ($HOST_ARCH)"
elif [ -z "$PYTHON" ]; then
    HW_OLED="SKIP"
    NOTE_HW_OLED="python not available"
else
    _oled_rc=0
    _oled_out=$("$PYTHON" -c '
import sys
from pathlib import Path

try:
    import luma.core.interface.serial  # noqa: F401
except ImportError:
    print("luma.oled not installed")
    sys.exit(2)

from lottery_miner.config import OLED_I2C_BUS
from lottery_miner.display import probe_i2c_oled

if not Path(f"/dev/i2c-{OLED_I2C_BUS}").exists():
    print(f"/dev/i2c-{OLED_I2C_BUS} not present (I2C not enabled)")
    sys.exit(2)

info = probe_i2c_oled()
msg = info.get("message", "")
bus = info.get("bus")
addr = info.get("address")
print(f"{msg} (bus {bus}, {addr})")
sys.exit(0 if info.get("ok") else 1)
' 2>&1) || _oled_rc=$?
    if [ "$_oled_rc" -eq 0 ]; then
        HW_OLED="OK"
        NOTE_HW_OLED="$_oled_out"
    elif [ "$_oled_rc" -eq 2 ]; then
        HW_OLED="SKIP"
        NOTE_HW_OLED="$_oled_out"
    else
        HW_OLED="FAIL"
        NOTE_HW_OLED="$_oled_out"
    fi
fi
printf '%-4s  hw: OLED / I2C       %s\n' "$HW_OLED" "$NOTE_HW_OLED"

# NeoPixel probe
if [ "$IS_AARCH64" -ne 1 ]; then
    HW_NEO="SKIP"
    NOTE_HW_NEO="non-aarch64 host ($HOST_ARCH)"
elif [ -z "$PYTHON" ]; then
    HW_NEO="SKIP"
    NOTE_HW_NEO="python not available"
else
    _neo_rc=0
    _neo_out=$("$PYTHON" -c '
import os, sys

try:
    from rpi_ws281x import PixelStrip
except ImportError:
    print("rpi_ws281x not installed")
    sys.exit(2)

from lottery_miner.neopixel_ring import _build_strip_configs

configs = _build_strip_configs()
if not configs:
    print("no LED strips configured")
    sys.exit(2)

parts = []
for c in configs:
    lbl = c["label"]
    cnt = c["count"]
    pin = c["pin"]
    parts.append(f"{lbl}:{cnt}@GPIO{pin}")
desc = ", ".join(parts)
if hasattr(os, "geteuid") and os.geteuid() != 0:
    print(f"rpi_ws281x importable ({desc}); live GPIO drive requires root")
    sys.exit(0)

try:
    cfg = configs[0]
    strip = PixelStrip(cfg["count"], cfg["pin"], 800000, 10, False, int(255 * cfg["brightness"]), 0)
    strip.begin()
    for i in range(cfg["count"]):
        strip.setPixelColor(i, 0)
    strip.show()
    print(f"initialized ({desc})")
    sys.exit(0)
except Exception as exc:
    print(f"NeoPixel init failed ({desc}): {exc}")
    sys.exit(1)
' 2>&1) || _neo_rc=$?
    if [ "$_neo_rc" -eq 0 ]; then
        HW_NEO="OK"
        NOTE_HW_NEO="$_neo_out"
    elif [ "$_neo_rc" -eq 2 ]; then
        HW_NEO="SKIP"
        NOTE_HW_NEO="$_neo_out"
    else
        HW_NEO="FAIL"
        NOTE_HW_NEO="$_neo_out"
    fi
fi
printf '%-4s  hw: NeoPixel         %s\n' "$HW_NEO" "$NOTE_HW_NEO"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
print_row() {
    _status=$1
    _label=$2
    _note=$3
    if [ -n "$_note" ]; then
        printf '  %-4s  %-20s  %s\n' "$_status" "$_label" "$_note"
    else
        printf '  %-4s  %s\n' "$_status" "$_label"
    fi
}

printf '\n=== Summary ===\n'
print_row "$ST_BUILD"   "native build"       "$NOTE_BUILD"
print_row "$ST_CTEST"   "native C tests"     "$NOTE_CTEST"
print_row "$ST_PYTEST"  "python unit tests"  "$NOTE_PYTEST"
print_row "$ST_DISPLAY" "display/ring tests" "$NOTE_DISPLAY"
print_row "$ST_CBENCH"  "native C bench"     "$NOTE_CBENCH"
print_row "$ST_PYBENCH" "python bench_hash"  "$NOTE_PYBENCH"
print_row "$HW_TEMP"    "hw: vcgencmd temp"  "$NOTE_HW_TEMP"
print_row "$HW_STATUS"  "hw: status.json"    "$NOTE_HW_STATUS"
print_row "$HW_OLED"    "hw: OLED / I2C"     "$NOTE_HW_OLED"
print_row "$HW_NEO"     "hw: NeoPixel"       "$NOTE_HW_NEO"

printf '\n'
if [ "$SW_FAIL" -eq 0 ]; then
    printf 'OVERALL: PASS\n'
    exit 0
else
    printf 'OVERALL: FAIL\n'
    exit 1
fi
