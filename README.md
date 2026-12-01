# Lottery Pi

A Minecraft-torch Bitcoin lottery miner on a Raspberry Pi 4. It hashes in software, talks to a pool over Stratum, and sits in a removable 3D-printed torch enclosure so the Pi can be pulled out and used for other projects.

A custom SHA-256 implementation optimized for ARM/NEON is still the goal. The miner in this repo is Python.

Print files: [Thingiverse](https://www.thingiverse.com/thing:7381592)

# Hardware

- Raspberry Pi 4
- 16-LED WS2812 NeoPixel ring on GPIO 18 (physical pin 12), plus 5 V and GND
- Adafruit 128×64 SH1107 OLED FeatherWing on I2C (address `0x3C`, bus 1)
- 3D-printed Minecraft torch enclosure (Inventor parts and STLs in `3d prints/`)

# How to run

On the Pi, keep the project in `~/lottery-miner`. Install the Python deps from `requirements.txt` (or `sudo apt install python3-luma-oled` and `rpi-ws281x`), then set up the display and LED ring:

```bash
bash setup_oled.sh      # enables I2C; reboot afterwards
bash setup_neopixel.sh
```

Install the systemd units and start them:

```bash
mkdir -p ~/.config/systemd/user
cp systemd/lottery-miner.user.service ~/.config/systemd/user/lottery-miner.service
sudo cp systemd/lottery-neo.service /etc/systemd/system/
systemctl --user daemon-reload
systemctl --user enable --now lottery-miner
sudo systemctl enable --now lottery-neo
```

`lottery-miner` runs `python3 -m lottery_miner.miner` and serves a dashboard at `http://127.0.0.1:8765/`. With `POOL_ENABLED = True` in `lottery_miner/config.py` it mines through a pool; set that to `False` for solo lottery mode. `lottery-neo` drives the NeoPixel flame.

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

# Folder layout

```
lottery_miner/        miner, stratum client, pool worker, OLED, NeoPixel, and config
lottery_pi_app/       desktop app for controlling the Pi
systemd/              lottery-miner (user) and lottery-neo (system) units
headless/             first-boot SSH enable file and wpa_supplicant example
3d prints/            Inventor torch parts, assembly, and STLs (older revs in OldVersions/)
*.sh, *.ps1           deploy, hardware setup, health checks, start/stop
led_on.py             standalone ring animation, with led-rotate.service and run_led.py
```

# License

GNU GPL v3. See `LICENSE`.
