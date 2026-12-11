# LotteryPi for Raspberry Pi 5 (8 GB)

The miner runs on 64-bit Raspberry Pi OS and uses the configured payout address with the `lotterypi5` pool worker name. It starts four workers by default. The ARM SHA2 kernel uses `sha256h`, `sha256h2`, `sha256su0`, and `sha256su1` and interleaves two nonce scans. The crypto object is compiled with `-mcpu=cortex-a76+crypto`. The dispatcher and NEON fallback are built for baseline ARMv8-A and tuned for Cortex-A76. Linux reports SHA2 availability through `AT_HWCAP`.

## Install

Run the bootstrap from this directory on the Pi.

```sh
sudo bash scripts/bootstrap.sh
```

The installer uses the invoking account's home directory. Pass the service account as the first argument to select a different account. It installs Debian build dependencies, builds and runs the native and Python tests, and enables `lottery-miner-pi5.service`.

```sh
systemctl status lottery-miner-pi5.service
python3 ~/lottery-miner-pi5/tools/wait_mining.py
python3 ~/lottery-miner-pi5/tools/wait_mining.py --observe-seconds 600
```

The 600-second check reports mean hashrate, share counts and peak CPU temperature. The installer uses the running OS and the service account's home directory. The benchmark records detected drives and the root filesystem. The optional OLED and RGB controls start disabled.

## Test and benchmark

The native tests check Bitcoin genesis and block 125552 against known digests. They also exercise the two-nonce batches, odd tails, target boundaries, nonce wraparound and threaded scans.

```sh
make -C native CC=gcc all test
python3 -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display
sudo bash scripts/benchmark.sh 16000000
```

The benchmark reports one- and four-thread throughput for each backend and restores a running miner after the measurement. On Linux x86-64 with the AArch64 GNU toolchain and QEMU user-mode installed, `make -C native all test` cross-builds and runs the native suite.

## Headless deployment from KRISH-NODE

The SD image needs SSH enabled, the `lotterypi` account provisioned with the same Ed25519 public key as the Pi 4, and passwordless `sudo` for the bootstrap. Use the hostname `lotterypi5` to match the watcher's first candidate. The watcher also accepts explicit DNS names or LAN IPv4 addresses with `-HostName`.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\farm\jobs\n1\pi5-watch.ps1 -Revision <full-commit-id>
```

The watcher checks the Raspberry Pi model over SSH, deploys that commit's package, runs the benchmark, and checks for pool authorization and positive hashrate. It records results in `RESULT_PI5.md` in the Windows checkout.
