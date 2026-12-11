# LotteryPi for Raspberry Pi 4 (4 GB)

This package contains the Cortex-A72 SHA-256d miner, native build and test sources, pool and hardware settings, and systemd units. The benchmark board is a Raspberry Pi 4 Model B with 3,938,004 kB of usable RAM reported by Linux. On 64-bit Raspberry Pi OS, the miner automatically selects the 13-way NEON + scalar backend and uses four workers by default.

The bundled kernel schedules compression and message expansion across pairs of shared NEON rounds and inline second-hash rounds, starting the inline schedule at round 23. It pairs NEON constant loads, pre-adds the independent NEON state terms for the round-60 filter, and scans 32 groups per macro-batch. The filter reuses a state register for Choose in rounds 59 and 60. The hybrid kernel loads inline scalar constants from the fixed table and copies the shared block's 24 scalar constants to the stack at scan entry. At 2.0 GHz it measured 704.41 cycles/hash on one core and 11,232,724 H/s on four cores in interleaved 48-million-nonce trials.

## Build and verify

Run the build from this directory on a Pi with 64-bit Raspberry Pi OS.

```sh
sudo apt install build-essential curl psmisc python3
make -C native CC=gcc all
make -C native CC=gcc test
python3 tools/run_harness.py
```

The checked-in assembly builds directly. To regenerate it after changing the kernel generator, run `python3 native/gen_aarch64_asm.py` before rebuilding. The native test runs the scalar, NEON and hybrid paths. The Pi 4 skips the ARM SHA2 extension path.

## Install and run

Set `WALLET_ADDRESS` in `lottery_miner/config.py` to your own Bitcoin address and review the pool and worker settings in the same file. The installer defaults to the `lotterypi` account and `/home/lotterypi/lottery-miner`. To use another account, pass `--service-user NAME --prefix /home/NAME/lottery-miner` to the installer.

```sh
make -C native CC=gcc libsha256d.so
sudo sh scripts/install-lottery-miner.sh --system
sudo systemctl enable --now lottery-miner.service
curl -fsS http://127.0.0.1:8765/status.json
```

For an existing installation, restart the unit after copying the new library. `status.json` reports `pool_connected`, `pool_authorized`, `worker_count`, and `hashes_per_second`.

The OLED and RGB ring are optional. Their setup scripts and the `lottery-neo.service` unit are included. Miner settings are in `lottery_miner/config.py`.

## Benchmark at 2.0 GHz

The test board used the settings in `config/firmware-2ghz.conf` and the `performance` CPU governor. Apply those settings only if you want to reproduce this clock on a cooled Pi 4. The firmware settings go in `/boot/firmware/config.txt` under the Pi 4 section and take effect after a reboot. The included governor drop-in goes in `/etc/systemd/system/lottery-miner.service.d/`. Run `sudo systemctl daemon-reload` after installing the drop-in.

Use `vcgencmd measure_clock arm` and `vcgencmd get_throttled` to check the clock and current throttle flags before and after a run. Wait for other benchmark jobs to finish and stop `lottery-miner.service` before measuring. Restart the service when finished.

```sh
make -C native CC=gcc bench BENCH_COUNT=16000000
```

The benchmark prints one- and four-thread rates for available backends. The PMU measurements and tuning history are in [RESULT_CODEX2.md](RESULT_CODEX2.md), [RESULT_CODEX.md](RESULT_CODEX.md), [RESULT.md](RESULT.md), and [CPUMINER_COMPARE.md](CPUMINER_COMPARE.md).
