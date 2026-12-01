# Lottery Pi

A Minecraft-torch Bitcoin lottery miner on a Raspberry Pi 4. It hashes in software, talks to a pool over Stratum, and sits in a removable 3D-printed torch enclosure so the Pi can be pulled out and used for other projects.

The Python miner runs one worker process per configured core. It loads the optional C SHA-256d scanner when available and falls back to Python's hashlib otherwise. Each worker logs its backend at startup and includes the selected implementation name when using C.

Print files: [Thingiverse](https://www.thingiverse.com/thing:7381592)

# Hardware

- Raspberry Pi 4
- 16-LED WS2812 NeoPixel ring on GPIO 18 (physical pin 12), plus 5 V and GND
- Adafruit 128×64 SH1107 OLED FeatherWing on I2C (address `0x3C`, bus 1)
- 3D-printed Minecraft torch enclosure (Inventor parts and STLs in `3d prints/`)

# Build the native hasher

The C library lives in `native/`. Its public ABI is `native/sha256d.h`. It has a portable scalar implementation, a 4-lane NEON nonce scanner, and an ARMv8 Crypto implementation. At runtime it selects Crypto when the CPU advertises it (the Pi 4's Cortex-A72 does), otherwise NEON, otherwise scalar.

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

Install the systemd units and start them:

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

# Folder layout

```
lottery_miner/        miner, stratum client, pool worker, OLED, NeoPixel, and config
native/               C SHA-256d ABI and native build directory
tools/bench_hash.py   Python versus native hashing benchmark
lottery_pi_app/       desktop app for controlling the Pi
systemd/              lottery-miner (user) and lottery-neo (system) units
headless/             first-boot SSH enable file and wpa_supplicant example
3d prints/            Inventor torch parts, assembly, and STLs (older revs in OldVersions/)
*.sh, *.ps1           deploy, hardware setup, health checks, start/stop
led_on.py             standalone ring animation, with led-rotate.service and run_led.py
```

# License

GNU GPL v3. See `LICENSE`.
