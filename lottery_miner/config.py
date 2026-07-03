"""
Your miner settings — the only file most people need to touch.

1. Paste your wallet address below
2. Save (Ctrl+S)
3. Redeploy to the Pi (run deploy.ps1 or scp the lottery_miner folder)

If the Pi runs hot, lower WORKER_COUNT (0 = all CPU cores).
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
# Pool mining — team up with other miners for tiny payouts
# -----------------------------------------------------------------------------
# True  = mine through a pool (recommended on a Pi)
# False = solo lottery mode (no pool, no micro-payouts)

POOL_ENABLED = True
POOL_HOST = "stratum.braiins.com"
POOL_PORT = 3333
POOL_WORKER_NAME = "lotterypi"   # your miner nickname on the pool
POOL_PASSWORD = "<POOL_PASSWORD>"              # pools usually don't need a real password

# Login name sent to the pool (Braiins account format: account.worker)
POOL_USER = f"lotterypi.{POOL_WORKER_NAME}"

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
# How many CPU cores to use. 0 = all cores. Lower (e.g. 3) if the Pi gets too hot.
WORKER_COUNT = 0

# Hashes per worker loop before checking pause/job updates (8192 is a good Pi default).
MINING_BATCH_SIZE = 8192

# Dashboard and OLED warn you when the CPU hits this temperature (°C)
TEMP_WARN_C = 80.0

# If True, miner starts hashing on boot (clears a leftover pause file).
# Set False to stay paused across restarts until you hit Resume on the dashboard.
START_MINING_ON_BOOT = True

# Auto-pause mining above this chip temperature (°C). Set to 0 to disable.
THERMAL_PAUSE_C = 85.0

# Auto-resume after a thermal pause once the chip cools below this (°C). Set to 0 to disable.
THERMAL_RESUME_C = 78.0

# Smart PWM mining when throttling is detected (see system.py).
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
