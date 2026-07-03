"""Minecraft-style flame — 16 WS2812 ring on GPIO 18."""
import math
import random
import time

from rpi_ws281x import Color, PixelStrip

PIN = 18
N = 16

strip = PixelStrip(N, PIN, 800000, 10, False, 235, 0)
strip.begin()

heat = [0.25] * N


def mc_flame_color(t: float) -> tuple[int, int, int]:
    """Hot reds/oranges/yellows only — Minecraft fire palette."""
    t = max(0.0, min(1.0, t))
    # Quantize slightly for blocky MC feel
    t = round(t * 7) / 7

    if t < 0.15:
        # Smoldering coal
        return int(40 + t * 120), 0, 0
    if t < 0.35:
        u = (t - 0.15) / 0.2
        return int(55 + u * 170), int(u * 25), 0
    if t < 0.55:
        u = (t - 0.35) / 0.2
        return 255, int(25 + u * 90), 0
    if t < 0.75:
        u = (t - 0.55) / 0.2
        return 255, int(115 + u * 100), int(u * 15)
    u = (t - 0.75) / 0.25
    return 255, int(215 + u * 40), int(15 + u * 60)


print(f"Minecraft flame — {N} LEDs on GPIO {PIN}")
start = time.monotonic()
try:
    while True:
        t = time.monotonic() - start
        drift = int(t * 3.2) % N

        for i in range(N):
            heat[i] = max(0.1, heat[i] - random.uniform(0.03, 0.11))

        prev = heat[:]
        for i in range(N):
            src = (i - 1 + drift) % N
            nxt = (i + 1) % N
            heat[i] = max(
                prev[i] * 0.3 + prev[src] * 0.45 + prev[nxt] * 0.22,
                0.1,
            )

        # Fuel whole ring — red/orange base
        for i in range(N):
            heat[i] = min(1.0, heat[i] + random.uniform(0.03, 0.14))

        # Sharp sparks (MC pop)
        for _ in range(random.randint(2, 5)):
            spark = random.randint(0, N - 1)
            heat[spark] = min(1.0, heat[spark] + random.uniform(0.45, 1.0))

        # 3 flame tongues chasing around ring
        for k in range(3):
            center = (int(t * (4.0 + k * 0.9)) + k * 5) % N
            for j in range(-2, 3):
                idx = (center + j) % N
                falloff = max(0.0, 1.0 - abs(j) / 2.2)
                heat[idx] = min(1.0, heat[idx] + 0.35 * falloff)

        for i in range(N):
            # Ember bed — always reddish, never black
            ember = 0.14 + 0.07 * math.sin(t * 4.0 + i * 0.6)
            # Chunky MC flicker
            flicker = 0.78 + 0.22 * (
                math.sin(t * 14 + i * 2.1) * math.sin(t * 9 + i * 1.4)
            )
            level = max(heat[i] * flicker, ember)
            r, g, b = mc_flame_color(level)
            strip.setPixelColor(i, Color(r, g, b))

        strip.show()
        time.sleep(1 / 40)
except KeyboardInterrupt:
    for i in range(N):
        strip.setPixelColor(i, 0)
    strip.show()
