# LotteryPi for Raspberry Pi 5 (8 GB)

The miner runs on 64-bit Raspberry Pi OS and uses the configured payout address with the `lotterypi5` pool worker name. It starts four workers by default. The ARM SHA2 kernel uses `sha256h`, `sha256h2`, `sha256su0`, and `sha256su1` in a batched chunk loop with folded constant padding schedules, Pass 2 early-exit top-word rejection, and selectable 2-, 3-, or 4-way nonce interleaving (defaulting to `3way-early`). The crypto object is compiled with `-mcpu=cortex-a76+crypto -fno-plt -fomit-frame-pointer`. The dispatcher and NEON fallback are built for baseline ARMv8-A and tuned for Cortex-A76. Linux reports SHA2 availability through `AT_HWCAP`.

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

The native tests check Bitcoin genesis and block 125552 against known digests, randomized headers and targets (differential against scalar), every selectable ARMv8 SHA2 variant (`baseline`, `2way`, `3way`, `4way`, `2way-early`, `3way-early`, `4way-early`), odd tails, target boundaries, nonce wraparound, and threaded scans.

```sh
make -C native CC=gcc all test
python3 -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash tools.test_display
sudo bash scripts/bench-pi5.sh 16000000
```

`scripts/bench-pi5.sh` builds with GCC if needed, runs `native/test_sha256d`, reports board model and `vcgencmd` clock/temperature if present, benchmarks 1-thread and 4-thread throughput across all backends and ARMv8 SHA2 variants (`baseline` through `4way-early`), prints a summary speedup table against `baseline`, and restores `lottery-miner-pi5.service` if it was running. Set `SHA256D_CRYPTO_VARIANT` (e.g., `baseline`, `2way`, `3way`, `4way`, `2way-early`, `3way-early`, `4way-early`) to select a specific crypto kernel at runtime without changing the public ABI. On Linux x86-64 with the AArch64 GNU toolchain and QEMU user-mode installed, `make -C native all test` cross-builds and runs the native suite.

## Headless deployment from KRISH-NODE

The SD image needs SSH enabled, the `lotterypi` account provisioned with the same Ed25519 public key as the Pi 4, and passwordless `sudo` for the bootstrap. Use the hostname `lotterypi5` to match the watcher's first candidate. The watcher also accepts explicit DNS names or LAN IPv4 addresses with `-HostName`.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\farm\jobs\n1\pi5-watch.ps1 -Revision <full-commit-id>
```

The watcher checks the Raspberry Pi model over SSH, deploys that commit's package, runs the benchmark, and checks for pool authorization and positive hashrate. It records results in `RESULT_PI5.md` in the Windows checkout.
