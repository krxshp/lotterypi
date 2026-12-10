"""
Your miner settings — the only file most people need to touch.

1. Paste your wallet address below
2. Save (Ctrl+S)
3. Redeploy to the Pi (run deploy.ps1 or scp the lottery_miner folder)

The cooled Pi 4 mines continuously on four workers by default.
"""

# -----------------------------------------------------------------------------
# Your Bitcoin wallet — where payouts would go
# -----------------------------------------------------------------------------
# Paste your receive address from Sparrow, BlueWallet, Electrum, etc.
# Looks like: bc1qxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

WALLET_ADDRESS = "bc1qymwqvxw47tuzwpn32sfa3r5ha9wmypfyt0h98y"

# -----------------------------------------------------------------------------
# Savings jar on the dashboard (just for fun / tracking)
# -----------------------------------------------------------------------------
GOAL_USD = 100.0       # dream goal in dollars
GOAL_YEARS = 10        # years to reach that goal
BTC_USD = 100_000.0    # rough BTC price for jar estimates

# -----------------------------------------------------------------------------
# Solo / lottery pool mining — mine directly to your wallet address
# -----------------------------------------------------------------------------
# True  = mine through a Stratum solo/lottery pool (public-pool.io by default)
# False = local solo header loop (no Stratum pool connection)

POOL_ENABLED = True
POOL_HOST = "public-pool.io"
POOL_PORT = 21496
POOL_WORKER_NAME = "lotterypi"   # your miner nickname on the pool
POOL_PASSWORD = "x"              # public solo pools ignore password; use "x"
POOL_SUGGEST_DIFFICULTY = 1.0    # hint low share difficulty for CPU/Pi miners

# Login name sent to the pool (solo pool format: <wallet>.<worker>)
POOL_USER = f"{WALLET_ADDRESS}.{POOL_WORKER_NAME}"

# -----------------------------------------------------------------------------
# OLED screen — Adafruit 128x64 SH1107 FeatherWing
# -----------------------------------------------------------------------------
OLED_I2C_ADDRESS = 0x3C
OLED_I2C_BUS = 1

# Chip driver: must be "sh1107" for the Adafruit FeatherWing (not sh1106)
OLED_DRIVER = "sh1107"

# SH1107 memory layout is 64 wide × 128 tall; rotate=1 shows 128×64 landscape
OLED_WIDTH = 64
OLED_HEIGHT = 128

# Rotation: 0=portrait, 1=landscape, 2=upside-down, 3=landscape flipped
OLED_ROTATE = 1

# Starts OFF at boot — enable from Lottery Pi app or POST /control/oled
OLED_ENABLED = False

# -----------------------------------------------------------------------------
# Performance & temperature
# -----------------------------------------------------------------------------
# How many CPU workers to run. 0 = all detected cores.
WORKER_COUNT = 4

# Hashes per worker loop before checking pause/job updates (8192 is a good Pi default).
MINING_BATCH_SIZE = 8192

# Native pool scan batching (auto-sized from measured rate to ~0.5-4.0 s).
# Set POOL_NATIVE_BATCH_SIZE > 0 (or LOTTERY_NATIVE_BATCH_SIZE) to override auto-sizing.
POOL_BATCH_TARGET_SECONDS = 2.0
POOL_BATCH_MIN_SECONDS = 0.5
POOL_BATCH_MAX_SECONDS = 4.0
POOL_NATIVE_BATCH_SIZE = 0

# Hasher backend: "auto" (NEON+scalar hybrid on Pi 4), "scalar", "neon", "crypto", or "neon+scalar".
POOL_HASH_BACKEND = "auto"

# Rolling average window (seconds) for logged and status.json hashrate.
HASHRATE_WINDOW_SECONDS = 10.0

# Dashboard and OLED warn you when the CPU hits this temperature (°C)
TEMP_WARN_C = 80.0

# If True, miner starts hashing on boot (clears a leftover pause file).
# Set False to stay paused across restarts until you hit Resume on the dashboard.
START_MINING_ON_BOOT = True

# Automatic thermal pause and resume are disabled.
THERMAL_PAUSE_C = 0
THERMAL_RESUME_C = 0

# Parameters for the unused PWM helpers in system.py.
THERMAL_PWM_MIN_ON_SEC = 40.0
THERMAL_PWM_MAX_OFF_SEC = 90.0
THERMAL_PWM_MIN_DUTY = 0.15

# -----------------------------------------------------------------------------
# RGB LEDs — 16-LED WS2812 ring on GPIO 18 (pin 12)
#   DIN → GPIO 18, 5V, GND
# -----------------------------------------------------------------------------

NEOPIXEL_ENABLED = True
NEOPIXEL_COUNT = 16
NEOPIXEL_PIN = 18
NEOPIXEL_BRIGHTNESS = 0.45

FREENOVE_ENABLED = False
FREENOVE_COUNT = 8
FREENOVE_PIN = 18
FREENOVE_BRIGHTNESS = 0.45
