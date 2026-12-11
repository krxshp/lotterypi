#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
unit=lottery-miner-pi5.service
count=${1:-16000000}

if [[ $(id -u) != 0 || ! -x $root/native/bench_sha256d ]]; then
    echo 'Build the miner and run this script with sudo.' >&2
    exit 1
fi

exec 9>/run/lock/lottery-miner-pi5.lock
flock 9
restore=0
finish() {
    local status=$?
    if (( restore )) && ! systemctl start "$unit"; then
        status=1
    fi
    exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if systemctl is-active --quiet "$unit"; then
    systemctl stop "$unit"
    restore=1
fi

printf '\nBoard and storage\n'
tr -d '\000' < /proc/device-tree/model
printf '\n'
uname -m
awk '/^MemTotal:/ { print }' /proc/meminfo
findmnt -n -o SOURCE,FSTYPE /
lsblk -d -o NAME,SIZE,TRAN,MODEL

firmware_status() {
    if command -v vcgencmd >/dev/null; then
        vcgencmd measure_temp || true
        vcgencmd measure_clock arm || true
        vcgencmd get_throttled || true
    fi
}

printf '\nBefore benchmark\n'
firmware_status
"$root/native/bench_sha256d" "$count"
printf '\nAfter benchmark\n'
firmware_status
