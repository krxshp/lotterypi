# Lottery Pi

A Minecraft-torch Bitcoin lottery miner on a Raspberry Pi 4. It hashes in software, talks to a pool over Stratum, and sits in a removable 3D-printed torch enclosure so the Pi can be pulled out and used for other projects.

The [4 GB Raspberry Pi 4 package](rpi4-4gb/README.md) includes the tuned 13-way kernel, build and test instructions, systemd units, and Cortex-A72 benchmark results.

The Python miner runs one worker process per configured core. It loads the optional C SHA-256d scanner when available and falls back to Python's hashlib otherwise. Each worker logs its backend at startup and includes the selected implementation name when using C.

Print files: [Thingiverse](https://www.thingiverse.com/thing:7381592)

# Hardware

- Raspberry Pi 4
- 16-LED WS2812 NeoPixel ring on GPIO 18 (physical pin 12), plus 5 V and GND
- Adafruit 128×64 SH1107 OLED FeatherWing on I2C (address `0x3C`, bus 1)
- 3D-printed Minecraft torch enclosure (Inventor parts and STLs in `3d prints/`)

# Build the native hasher

The C library lives in `native/`. Its public ABI is `native/sha256d.h`. It has a portable scalar reference implementation, an optimized 8-way/4-way NEON nonce scanner tuned for Cortex-A72, and an optional ARMv8 Crypto implementation for chips that have SHA2 extensions (such as Raspberry Pi 5 / Cortex-A76). At runtime it selects Crypto if `HWCAP_SHA2` is present, else NEON, else scalar. The Raspberry Pi 4 (Broadcom BCM2711, Cortex-A72) has no ARMv8 SHA1/SHA2 extensions (`HWCAP_SHA2` is false), so Pi 4 runs the NEON backend by default.

On 64-bit Raspberry Pi OS, build and test from the project root:

```bash
make -C native CC=gcc
make -C native CC=gcc test
make -C native CC=gcc bench
```

On an x86 Linux host, install the AArch64 cross compiler and QEMU user-mode (`gcc-aarch64-linux-gnu`, `libc6-dev-arm64-cross`, and `qemu-user` on Debian or Ubuntu). Start with a clean `native/` build when switching architectures. `make test` and `make bench` invoke `qemu-aarch64` automatically and label those rates as qemu. QEMU numbers are not Raspberry Pi 4 numbers; run the same commands on the Pi for real throughput.

```bash
make -C native CC=aarch64-linux-gnu-gcc
make -C native CC=aarch64-linux-gnu-gcc test
make -C native CC=aarch64-linux-gnu-gcc bench BENCH_COUNT=8000000
```

Put the resulting `libsha256d.so` in `~/lottery-miner/native/` on the Pi. Its architecture must match the Python process loading it. The loader also checks beside the Python package files and in the directories listed in `LD_LIBRARY_PATH`.

# How to run

On the Pi, keep the project in `~/lottery-miner`. Install the Python deps from `requirements.txt` (or `sudo apt install python3-luma-oled` and `rpi-ws281x`), then set up the display and LED ring:

```bash
bash setup_oled.sh      # enables I2C; reboot afterwards
bash setup_neopixel.sh
```

To run in the foreground, use `python3 -m lottery_miner.miner` from `~/lottery-miner`. Use either the foreground command or the service on a given Pi.

## Install script

Use `scripts/install-lottery-miner.sh` to copy the runtime files and render the systemd unit files with your chosen install prefix. Preview and validate the rendered units on any host (no Raspberry Pi or root required):

```bash
sh scripts/install-lottery-miner.sh --dry-run --destdir ./tmp-install
```

Install the system units (`lottery-miner.service` and `lottery-neo.service`) on the Pi:

```bash
sudo sh scripts/install-lottery-miner.sh --system --prefix /home/lotterypi/lottery-miner
sudo systemctl enable --now lottery-miner lottery-neo
```

Or install the user unit (`lottery-miner.user.service`) instead:

```bash
sh scripts/install-lottery-miner.sh --user --prefix "$HOME/lottery-miner"
systemctl --user enable --now lottery-miner
```

The existing manual `cp` steps still work if you prefer to install the units by hand:

```bash
mkdir -p ~/.config/systemd/user
cp systemd/lottery-miner.user.service ~/.config/systemd/user/lottery-miner.service
sudo cp systemd/lottery-neo.service /etc/systemd/system/
systemctl --user daemon-reload
systemctl --user enable --now lottery-miner
sudo systemctl daemon-reload
sudo systemctl enable --now lottery-neo
```

`lottery-miner` runs `python3 -m lottery_miner.miner` and serves the desktop dashboard's API at `http://127.0.0.1:8765/status.json` on the Pi. With `POOL_ENABLED = True` in `lottery_miner/config.py` it mines through a pool. Set that to `False` for solo lottery mode. Use the Lottery Pi desktop dashboard to pause and resume, or run these commands on the Pi.

```bash
bash start_mining.sh    # resume hashing
bash stop_mining.sh     # pause hashing; the OLED stays on
```

Before the first run, edit `lottery_miner/config.py`. Put your Bitcoin receive address in `WALLET_ADDRESS`, and replace the placeholders:

- `<POOL_PASSWORD>` — whatever password your pool expects (many pools accept any value)
- `<PI_PASSWORD>` — the Pi SSH/sudo password used by the PC-side tools (`pi_connect.py`, `run_led.py`). You can set `LOTTERY_PI_PASSWORD` in the environment instead.
- Headless Wi-Fi: copy `headless/wpa_supplicant.conf.example` to the boot partition as `wpa_supplicant.conf` and fill in the SSID and PSK
- `last_tailscale_url.txt` uses `<TAILSCALE_AUTH_URL>` in place of a one-time Tailscale login link

From a PC, `deploy.ps1` copies the miner onto the Pi, and `lottery_pi_app/main.py` is the desktop control app (`launch_lottery_pi.bat` on Windows).

# Cooling and display metrics

With the Pi 4's cooler, the miner defaults to four workers running continuously at 100% duty. Temperature is displayed on the OLED and desktop dashboard. `TEMP_WARN_C` controls the displayed warning, and automatic thermal pause and resume are disabled. Setting `WORKER_COUNT = 0` in `lottery_miner/config.py` uses all detected cores.

Both hashing backends feed the same hash counters. The miner publishes `hashes_per_second`, `cpu_temp_c`, `pool_shares_accepted`, and `mining_paused` in `status.json`. The `lottery-neo` service reads that file to drive the flame and pulse on accepted shares. The OLED receives hashrate, temperature, accepted shares, and pause state through the miner's metrics callback, so it can still show chip temperature during a manual pause.

# Benchmark

Run the single-worker comparison from the project root after building the library.

```bash
python3 -m tools.bench_hash --count 200000
```

The script prints hashes per second for the Python hashlib loop and the C nonce scanner. It reports the C implementation selected by the runtime. These are single-worker hash-loop rates. The dashboard measures the running miner across all workers.

On x86, use an AArch64 Python interpreter and its matching userspace under QEMU. For example, with an arm64 Linux root filesystem that includes Python:

```bash
ARM64_ROOTFS=/path/to/arm64-rootfs
qemu-aarch64 -L "$ARM64_ROOTFS" -E PYTHONHOME="$ARM64_ROOTFS/usr" \
  "$ARM64_ROOTFS/usr/bin/python3" -m tools.bench_hash --qemu --count 200000
```

Pass `--qemu` for explicitly labeled emulated runs. QEMU rates reflect the host, emulator, and CPU features exposed to the guest. For Pi throughput, run the comparison directly on the Pi.

# Tests without a Pi

Run the software-only test harness from the project root on Windows, Linux, or macOS without Raspberry Pi hardware:

```bash
python3 tools/run_harness.py
```

Pass `--bench` to include a short hashrate benchmark (`tools.bench_hash --count 50000` and, when a Linux C toolchain is available, `make -C native bench BENCH_COUNT=200000`):

```bash
python3 tools/run_harness.py --bench
```

To run only the Python unit tests (genesis and constructed share vectors, Stratum prevhash word-swap, mock Stratum server handshake/reconnect/backoff stress tests, and worker scan tests):

```bash
python3 -m unittest tools.test_vectors tools.test_stratum tools.test_native_hash -v
```

On x86 Linux, the harness first builds a host scalar `libsha256d.so` with `gcc` so the Python tests can exercise the C scanner, then — when the AArch64 cross compiler and QEMU user-mode are installed (`gcc-aarch64-linux-gnu`, `libc6-dev-arm64-cross`, `qemu-user`) — runs `make -C native CC=aarch64-linux-gnu-gcc test`. You can also invoke the native C targets directly:

```bash
make -C native CC=aarch64-linux-gnu-gcc test
make -C native CC=aarch64-linux-gnu-gcc bench BENCH_COUNT=200000
```

On Windows or when the Linux C/QEMU tools are missing, the harness skips the native C step cleanly and reports why. QEMU and x86 benchmark rates are not Raspberry Pi 4 rates.

# Self-test on the Pi

Run the one-shot self-test on the Raspberry Pi 4 to build the native hasher, run the C and Python test suites, run short benchmarks, and optionally probe Pi temperature, `status.json`, OLED/I2C, and NeoPixel without starting mining or calling `sudo`:

```bash
cd ~/lottery-miner
chmod +x scripts/pi-selftest.sh
bash scripts/pi-selftest.sh
```

Pass `--skip-bench` to skip the benchmark steps, or `--help` to see all options. Hardware probes are labeled `OK`, `FAIL`, or `SKIP` and do not fail the software exit code when optional hardware is absent.

Once the self-test passes, install the services with `scripts/install-lottery-miner.sh` and verify the live miner with `bash health_check.sh`.

# Real-Pi first-run checklist

1. Install 64-bit Raspberry Pi OS Lite on the Pi 4.
2. Copy or clone this repository to `~/lottery-miner`.
3. Fill in your values in `lottery_miner/config.py` (`WALLET_ADDRESS`, `<POOL_PASSWORD>`, and `<PI_PASSWORD>` or `LOTTERY_PI_PASSWORD`), and if using headless Wi-Fi, copy `headless/wpa_supplicant.conf.example` to the boot partition as `wpa_supplicant.conf` and fill in your SSID and PSK.
4. Build and verify the native hasher on the Pi with `gcc`:
   ```bash
   make -C native CC=gcc
   make -C native CC=gcc test
   make -C native CC=gcc bench
   ```
5. Run the Python vs. native benchmark from `~/lottery-miner`:
   ```bash
   python3 -m tools.bench_hash
   ```
6. Start the miner in the foreground with `python3 -m lottery_miner.miner`, or install and enable the `lottery-miner` and `lottery-neo` systemd units shown above.

Live pool submission, SH1107 OLED output, WS2812 NeoPixel animations, and sustained thermal behavior still require testing on the real Raspberry Pi once it is set up and its hostname is known.

# Folder layout

```
lottery_miner/        miner, stratum client, pool worker, OLED, NeoPixel, and config
native/               C SHA-256d ABI and native build directory
tools/                test harness (run_harness.py), unit tests, and bench_hash.py
lottery_pi_app/       desktop app for controlling the Pi
systemd/              lottery-miner (system and user) and lottery-neo (system) units
scripts/              POSIX installer (install-lottery-miner.sh) and Pi self-test (pi-selftest.sh)
headless/             first-boot SSH enable file and wpa_supplicant example
3d prints/            Inventor torch parts, assembly, and STLs (older revs in OldVersions/)
*.sh, *.ps1           deploy, hardware setup, health checks, start/stop
led_on.py             standalone ring animation, with led-rotate.service and run_led.py
```

# License

GNU GPL v3. See `LICENSE`.
