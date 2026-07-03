#!/usr/bin/env python3
"""Test OLED or RGB LEDs on the Pi.

Usage:
  python3 test_hardware.py oled
  python3 test_hardware.py neo
"""

import sys
import time

if len(sys.argv) < 2 or sys.argv[1] not in ("oled", "neo"):
    print("Usage: python3 test_hardware.py oled|neo")
    raise SystemExit(1)

mode = sys.argv[1]

if mode == "oled":
    from luma.core.interface.serial import i2c
    from luma.core.render import canvas
    from lottery_miner.config import OLED_I2C_ADDRESS, OLED_I2C_BUS
    from lottery_miner.display import _draw_screen, create_oled_device

    bus = i2c(port=OLED_I2C_BUS, address=OLED_I2C_ADDRESS)
    screen = create_oled_device(bus)
    print("OLED test — 8 frames counting up")
    for i in range(8):
        with canvas(screen) as draw:
            _draw_screen(draw, screen, 10.0 + i, 72.0 + i, i)
        time.sleep(1)
    print("OLED OK")

else:
    from lottery_miner.neopixel_ring import _build_strip_configs, _frame

    try:
        from rpi_ws281x import Color, PixelStrip
    except ImportError:
        print("Run: bash ~/lottery-miner/setup_neopixel.sh")
        raise SystemExit(1)

    configs = _build_strip_configs()
    if not configs:
        print("No LED strips in config.py (set FREENOVE_ENABLED / NEOPIXEL_COUNT)")
        raise SystemExit(1)

    strips: list[tuple] = []
    for cfg in configs:
        strip = PixelStrip(
            cfg["count"],
            cfg["pin"],
            800000,
            10,
            False,
            int(255 * cfg["brightness"]),
            0,
        )
        strip.begin()
        strips.append((strip, cfg))
        print(f"  {cfg['label']}: {cfg['count']} LEDs on GPIO {cfg['pin']}")

    print("RGB aurora — Ctrl+C to stop")
    start = time.monotonic()
    try:
        while True:
            t = time.monotonic() - start
            for strip, cfg in strips:
                n = cfg["count"]
                for i, (r, g, b) in enumerate(_frame(t, n, False, 0.0)):
                    strip.setPixelColor(i, Color(r, g, b))
                strip.show()
            time.sleep(1 / 30)
    except KeyboardInterrupt:
        for strip, cfg in strips:
            for i in range(cfg["count"]):
                strip.setPixelColor(i, 0)
            strip.show()
        print("RGB OK")
