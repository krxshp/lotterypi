"""
16-LED WS2812 ring — smooth aurora / comet loading animation while the miner runs.
"""

import json
import math
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from lottery_miner.config import (
    FREENOVE_BRIGHTNESS,
    FREENOVE_COUNT,
    FREENOVE_ENABLED,
    FREENOVE_PIN,
    NEOPIXEL_BRIGHTNESS,
    NEOPIXEL_COUNT,
    NEOPIXEL_PIN,
    TEMP_WARN_C,
)
from lottery_miner.messages import NEO_FAIL, NEO_LOG_PREFIX, NEO_NOT_CHECKED, NEO_OK

NEO_STATUS_FILE = Path(__file__).resolve().parent.parent / "neo_status.txt"

# WS2812 strips driven together (ring + Freenove 8 RGB module).
_STRIP_CONFIGS: list[dict] = []


def _build_strip_configs() -> list[dict]:
    configs: list[dict] = []
    if NEOPIXEL_COUNT > 0:
        configs.append(
            {"count": NEOPIXEL_COUNT, "pin": NEOPIXEL_PIN, "brightness": NEOPIXEL_BRIGHTNESS, "label": "ring"}
        )
    if FREENOVE_ENABLED and FREENOVE_COUNT > 0:
        configs.append(
            {"count": FREENOVE_COUNT, "pin": FREENOVE_PIN, "brightness": FREENOVE_BRIGHTNESS, "label": "freenove"}
        )
    return configs

# Bitcoin orange → gold → cool accent → violet (shifted over time)
_PALETTE = (
    (247, 147, 26),   # BTC orange
    (255, 204, 102),  # gold
    (72, 187, 255),   # sky blue
    (155, 89, 255),   # violet
    (255, 120, 180),  # pink
)


def _write_status(msg: str) -> None:
    NEO_STATUS_FILE.write_text(msg, encoding="utf-8")
    print(f"[{NEO_LOG_PREFIX}] {msg}")


def read_neo_status() -> str:
    if NEO_STATUS_FILE.exists():
        return NEO_STATUS_FILE.read_text(encoding="utf-8").strip()
    return NEO_NOT_CHECKED


def _blend(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        int(a[0] + (b[0] - a[0]) * t),
        int(a[1] + (b[1] - a[1]) * t),
        int(a[2] + (b[2] - a[2]) * t),
    )


def _scale(rgb: tuple[int, int, int], level: float) -> tuple[int, int, int]:
    level = max(0.0, min(1.0, level))
    return (int(rgb[0] * level), int(rgb[1] * level), int(rgb[2] * level))


def _frame(t: float, n: int, hot: bool, share_pulse: float) -> list[tuple[int, int, int]]:
    """One animation frame — aurora base + two chasing comets."""
    colors: list[tuple[int, int, int]] = []
    speed = 0.22 if not hot else 0.14
    comet1 = (t * speed) % 1.0
    comet2 = (comet1 + 0.5) % 1.0

    for i in range(n):
        pos = i / n
        # Smooth palette sweep
        palette_pos = (pos + t * 0.06) % 1.0
        idx = palette_pos * (len(_PALETTE) - 1)
        i0 = int(idx) % len(_PALETTE)
        i1 = (i0 + 1) % len(_PALETTE)
        base = _blend(_PALETTE[i0], _PALETTE[i1], idx - int(idx))
        glow = 0.18 + 0.12 * math.sin((pos * 6.28) + t * 1.4)

        # Comet heads + soft tails
        for comet, strength, width in ((comet1, 1.0, 0.11), (comet2, 0.75, 0.09)):
            dist = abs(pos - comet)
            dist = min(dist, 1.0 - dist)
            glow += strength * max(0.0, 1.0 - dist / width) ** 2

        if hot:
            base = _blend(base, (255, 70, 30), 0.55)

        rgb = _scale(base, min(glow, 1.0))

        # Golden burst when a share is found
        if share_pulse > 0.01:
            rgb = _blend(rgb, (255, 240, 180), share_pulse)

        colors.append(rgb)

    return colors


def map_status_to_neo_stats(stats: dict) -> dict:
    """Map a status.json payload into the live-stats dict read by NeoPixelRing."""
    paused = bool(stats.get("mining_paused", False))
    temp_c = float(stats.get("cpu_temp_c", 0.0))
    return {
        "hps": 0.0 if paused else float(stats.get("hashes_per_second", 0.0)),
        "temp_c": temp_c,
        "shares": int(stats.get("pool_shares_accepted", 0)),
        "paused": paused,
        "hot": temp_c >= TEMP_WARN_C,
    }


def step_ring_state(
    stats: dict, last_shares: int, share_pulse: float
) -> tuple[bool, int, float]:
    """Update hot flag and decaying share pulse from one live-stats sample."""
    temp = float(stats.get("temp_c", 0.0))
    shares = int(stats.get("shares", 0))
    hot = temp >= TEMP_WARN_C

    if shares > last_shares:
        share_pulse = 1.0
        last_shares = shares
    share_pulse *= 0.92

    return hot, last_shares, share_pulse


class NeoPixelRing:
    """Background thread driving one or more WS2812 strips (ring + Freenove)."""

    def __init__(self, get_live_stats: Callable[[], dict]) -> None:
        self._get_live_stats = get_live_stats
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._strips: list[tuple] = []  # (PixelStrip, led_count)
        self._last_shares = 0
        self._share_pulse = 0.0

    def _setup_strips(self) -> bool:
        configs = _build_strip_configs()
        if not configs:
            _write_status("no LED strips configured")
            return False

        try:
            from rpi_ws281x import PixelStrip
        except ImportError:
            _write_status(NEO_FAIL)
            return False

        self._strips = []
        labels: list[str] = []
        for cfg in configs:
            strip = None
            last_err = None
            for dma in (10, 13, 6):
                try:
                    strip = PixelStrip(
                        cfg["count"],
                        cfg["pin"],
                        800000,
                        dma,
                        False,
                        int(255 * cfg["brightness"]),
                        0,
                    )
                    strip.begin()
                    self._strips.append((strip, cfg["count"]))
                    labels.append(f"{cfg['label']}:{cfg['count']}@GPIO{cfg['pin']}")
                    break
                except Exception as exc:
                    last_err = exc
                    strip = None
            if strip is None:
                _write_status(f"skip {cfg['label']}: {last_err}")

        if not self._strips:
            _write_status(NEO_FAIL)
            return False

        _write_status(
            NEO_OK.format(count=sum(n for _, n in self._strips), pin=NEOPIXEL_PIN)
            + " [" + ", ".join(labels) + "]"
        )
        return True

    def _apply_frame(self, colors: list[tuple[int, int, int]], strip, n: int) -> None:
        from rpi_ws281x import Color

        for i in range(min(n, len(colors))):
            r, g, b = colors[i]
            strip.setPixelColor(i, Color(r, g, b))
        strip.show()

    def _blackout_all(self) -> None:
        for strip, n in self._strips:
            for i in range(n):
                strip.setPixelColor(i, 0)
            strip.show()

    def _refresh_loop(self) -> None:
        if not self._setup_strips():
            return

        start = time.monotonic()
        try:
            while self._running:
                stats = self._get_live_stats()
                hot, self._last_shares, self._share_pulse = step_ring_state(
                    stats, self._last_shares, self._share_pulse
                )

                t = time.monotonic() - start
                for strip, n in self._strips:
                    frame = _frame(t, n, hot, self._share_pulse)
                    self._apply_frame(frame, strip, n)
                time.sleep(1 / 30)
        finally:
            self._blackout_all()

    def start(self) -> None:
        self._running = True
        self._thread = threading.Thread(target=self._refresh_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
        self._blackout_all()
        self._strips = []
        _write_status("RGB LEDs off")


# --- NeoPixel daemon (systemd: python3 -m lottery_miner.neopixel_ring) ---


def _neo_live_stats(status_file: Path | None = None) -> dict:
    path = status_file or (Path(__file__).resolve().parent.parent / "status.json")
    try:
        stats = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        stats = {}
    return map_status_to_neo_stats(stats)


def run_neo_daemon() -> None:
    ring: NeoPixelRing | None = None
    print("NeoPixel daemon (OFF until neo_enabled flag is set)")
    try:
        while True:
            from lottery_miner.status import is_neo_enabled
            if is_neo_enabled():
                if ring is None:
                    ring = NeoPixelRing(_neo_live_stats)
                    ring.start()
            elif ring is not None:
                ring.stop()
                ring = None
                _write_status("RGB ring off")
            time.sleep(1)
    except KeyboardInterrupt:
        if ring is not None:
            ring.stop()


def flash_then_off(seconds: float = 10.0) -> None:
    """Full-brightness flash then off."""
    from rpi_ws281x import Color, PixelStrip

    configs = _build_strip_configs()
    if not configs:
        print("No LED strips configured")
        return
    cfg = configs[0]
    orange = Color(247, 147, 26)
    strip = PixelStrip(cfg["count"], cfg["pin"], 800000, 10, False, 255, 0)
    strip.begin()
    for i in range(cfg["count"]):
        strip.setPixelColor(i, orange)
    strip.show()
    time.sleep(seconds)
    for i in range(cfg["count"]):
        strip.setPixelColor(i, 0)
    strip.show()


if __name__ == "__main__":
    run_neo_daemon()
