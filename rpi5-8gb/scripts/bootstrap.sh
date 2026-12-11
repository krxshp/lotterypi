#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
unit=lottery-miner-pi5.service
service_user=${1:-${SUDO_USER:-lotterypi}}

if [[ $(id -u) != 0 ]]; then
    echo 'Run this script with sudo.' >&2
    exit 1
fi
model=$(tr -d '\000' 2>/dev/null < /proc/device-tree/model || true)
if [[ $model != 'Raspberry Pi 5 Model B'* || $(uname -m) != aarch64 || $(getconf LONG_BIT) != 64 ]]; then
    echo 'This installer requires a Raspberry Pi 5 running 64-bit Linux.' >&2
    exit 1
fi
if [[ ! $service_user =~ ^[a-z_][a-z0-9_-]*$ ]] ||
    ! service_uid=$(id -u "$service_user") || [[ $service_uid == 0 ]]; then
    echo 'Provide an existing unprivileged service account.' >&2
    exit 1
fi
home_dir=$(getent passwd "$service_user" | cut -d: -f6)
if [[ ! $home_dir =~ ^/[a-zA-Z0-9_./-]+$ || ! -d $home_dir ]]; then
    echo 'The service account needs an existing home directory.' >&2
    exit 1
fi
prefix=$home_dir/lottery-miner-pi5

exec 9>/run/lock/lottery-miner-pi5.lock
flock 9
export DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1
apt-get -o Acquire::Retries=3 -o DPkg::Lock::Timeout=120 update
apt-get -o Acquire::Retries=3 -o DPkg::Lock::Timeout=120 install -y --no-install-recommends build-essential python3

cd -- "$root"
make -C native CC=gcc clean
make -C native CC=gcc -j "$(nproc)" all
make -C native CC=gcc test
python3 -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display
python3 -c 'from lottery_miner.native_hash import load_native_hasher; print("Native backend:", load_native_hasher().best_impl_name)'

stopped=0
restore_service() {
    if (( stopped )); then
        systemctl start "$unit"
    fi
}
trap restore_service EXIT
if systemctl is-active --quiet "$unit"; then
    systemctl stop "$unit"
    stopped=1
fi

install -d -m 0755 -o "$service_user" "$prefix"
install -d -m 0755 "$prefix/lottery_miner" "$prefix/native" "$prefix/scripts" "$prefix/tools"
install -m 0644 lottery_miner/*.py "$prefix/lottery_miner/"
install -m 0644 native/libsha256d.so "$prefix/native/"
install -m 0755 native/bench_sha256d "$prefix/native/"
install -m 0755 scripts/benchmark.sh "$prefix/scripts/"
install -m 0644 tools/wait_mining.py "$prefix/tools/"
sed -e "s|^User=lotterypi$|User=$service_user|" \
    -e "s|^WorkingDirectory=.*$|WorkingDirectory=$prefix|" \
    "systemd/$unit" > "/etc/systemd/system/$unit"

systemctl daemon-reload
systemctl enable --now "$unit"
systemctl is-active "$unit"
stopped=0
printf 'Miner installed at %s\n' "$prefix"
