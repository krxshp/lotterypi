#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
unit=lottery-miner-pi5.service
count=${1:-16000000}

restore=0
finish() {
    local status=$?
    if (( restore )) && command -v systemctl >/dev/null 2>&1; then
        if ! systemctl start "$unit"; then
            status=1
        fi
    fi
    exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ $(id -u) == 0 ]]; then
    mkdir -p /run/lock
    exec 9>/run/lock/lottery-miner-pi5.lock
    flock 9
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$unit"; then
        systemctl stop "$unit"
        restore=1
    fi
elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$unit"; then
    echo "Warning: $unit is active; run with sudo so the service is paused during benchmarking." >&2
fi

printf 'Building native SHA-256d library and benchmarks...\n'
make -C "$root/native" CC="${CC:-gcc}" all

printf '\nRunning native correctness tests...\n'
"$root/native/test_sha256d"

printf '\nBoard and system info\n'
if [[ -r /proc/device-tree/model ]]; then
    tr -d '\000' < /proc/device-tree/model
    printf '\n'
elif [[ -r /sys/firmware/devicetree/base/model ]]; then
    tr -d '\000' < /sys/firmware/devicetree/base/model
    printf '\n'
else
    printf 'model: unknown\n'
fi
uname -m
if [[ -r /proc/meminfo ]]; then
    awk '/^MemTotal:/ { print }' /proc/meminfo
fi
if [[ -r /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor ]]; then
    printf 'CPU governor: %s\n' "$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
fi

firmware_status() {
    if command -v vcgencmd >/dev/null 2>&1; then
        vcgencmd measure_temp || true
        vcgencmd measure_clock arm || true
        vcgencmd get_throttled || true
    fi
}

printf '\nBefore benchmark\n'
firmware_status

printf '\nRunning Pi 5 SHA-256d benchmark (%s nonces per run)...\n' "$count"
SHA256D_AUTOTUNE_VERBOSE=1 "$root/native/bench_sha256d" --variants "$count"

printf '\nAfter benchmark\n'
firmware_status
