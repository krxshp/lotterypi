"""Friendly text shown on the dashboard, OLED, terminal, and in logs."""



APP_NAME = "Bitcoin Lottery Miner"

APP_TAGLINE = "Your Raspberry Pi playing the world's longest lottery"

DEVICE_NAME = "lotterypi"



# --- OLED screen ---

OLED_TITLE = "Bitcoin Miner"

OLED_DEVICE_NAME = DEVICE_NAME

OLED_SHARES_LABEL = "shares"

OLED_PAUSED = "PAUSED — idle"

OLED_THERMAL = "HOT — cooling"

OLED_HOT_PREFIX = "hot"

OLED_NOT_CHECKED = "hasn't been checked yet"

OLED_LOG_PREFIX = "screen"



# --- Status messages (dashboard + logs) ---

MSG_STARTING = "Warming up — grabbing the latest Bitcoin block..."

MSG_STOPPED = "Miner stopped. See you next time!"
MSG_PAUSED = "Mining paused — dashboard still online"
MSG_THERMAL_PAUSE = "Too hot ({temp:.0f}°C) — mining auto-paused"
MSG_THERMAL_RESUMED = "Cooled to {temp:.1f}°C — mining resumed"
MSG_PWM_COOLING = "Throttled — PWM mining at {duty}% ({temp:.0f}°C)"
MSG_RESUMED = "Mining resumed"

MSG_POOL_CONNECTED = "Connected to the mining pool — hashing away"

MSG_POOL_RECONNECTED = "Back online with the pool — picking up where we left off"

MSG_POOL_CONNECT_FAILED = "Could not reach the mining pool"

MSG_POOL_RECONNECT_FAILED = "Lost pool connection — will try again soon"

MSG_POOL_DISCONNECTED = "Pool connection dropped"

MSG_SOLO_MINING = "Solo mode — every hash is one lottery ticket"

MSG_SHARE_FOUND = "Nice! Pool accepted a share — total so far: {count}"

MSG_RUNNING_HOT = "Running hot at {temp:.0f}°C — try fewer CPU cores in config.py"

MSG_POOL_MINING = "Pool mining on {cores} CPU cores — grinding away"

MSG_THROTTLED = "Pi slowed itself down to stay cool"

MSG_WAITING_FOR_INTERNET = "Waiting for internet — need the latest Bitcoin block..."



# --- Startup & periodic logs (terminal) ---

LOG_SOLO_START = "Solo lottery mode on {cores} cores — payouts go to {wallet}..."

LOG_POOL_CONNECTING = "Dialing the pool at {host} as {user}..."

LOG_POOL_CONNECT_FAILED = "Pool unreachable: {error}"

LOG_POOL_LOST = "Pool connection lost — trying to reconnect..."

LOG_POOL_RECONNECT_FAILED = "Reconnect didn't work: {error}"

LOG_SOLO_TICK = "{speed} | {cores} cores | {temp:.0f}°C | {hashes:,} tickets tried | block #{height}"

LOG_POOL_TICK = "{speed} | {shares} shares accepted | {temp:.0f}°C | {hashes:,} tickets tried"

LOG_JACKPOT = "[core {worker}] *** JACKPOT HASH — this would win a block! *** {hash}"



# --- Collector jar (dashboard) ---

JAR_TITLE = "Savings Jar"

JAR_LOADING = "Counting your lottery tickets..."

JAR_NOTE_POOL = (

    "Each accepted share nudges you toward tiny pool payouts. "

    "On a Pi the amounts are still microscopic — this jar is just for fun."

)

JAR_NOTE_SOLO = (

    "Theoretical value from your hashes — not spendable unless you find a block. "

    "Think of it as watching scratch tickets pile up."

)

JAR_GOAL_LINE = (

    "Dream goal: <b>{goal_usd}</b> in <b>{goal_years} years</b> "

    "&nbsp;|&nbsp; Progress: <b>{progress:.8f}%</b>"

)

JAR_TICKETS_LINE = (

    "Tickets collected: <b>{tickets:,}</b> "

    "&nbsp;|&nbsp; About <b>{usd_per_day}/day</b> (theoretical) "

    "&nbsp;|&nbsp; At this pace: <b>{years_label}</b>"

)

JAR_YEARS_UNIVERSE = "longer than the universe will last"

JAR_YEARS_MILLION = "{years} million years"

JAR_YEARS_MANY = "{years} years"

JAR_YEARS_FEW = "{years} years"



# --- OLED setup help ---

OLED_FAIL_PACKAGES = "Screen needs software — run: bash ~/lottery-miner/setup_oled.sh"

OLED_FAIL_I2C = "I2C is off — run setup_oled.sh on the Pi, then reboot"

OLED_FAIL_WIRING = "Check wiring: SDA=pin 3, SCL=pin 5, 3V, GND"

OLED_OK = "Screen ready (landscape mode)"

# --- NeoPixel ring ---
NEO_LOG_PREFIX = "rgb"
NEO_NOT_CHECKED = "hasn't been checked yet"
NEO_OK = "RGB ring ready ({count} LEDs on GPIO {pin})"
NEO_FAIL = "RGB ring needs setup — run: bash ~/lottery-miner/setup_neopixel.sh"



# --- PC watcher (watch.py) ---

WATCH_CONNECTING = "Connecting to {host} at http://{host}:{port}/ ..."

WATCH_CANNOT_REACH = "Cannot reach your Pi right now."

WATCH_TRIED = "Tried: http://{host}:{port}/"

WATCH_REASON = "Reason: {error}"

WATCH_HINT = "Check that the Pi is on and the miner service is running."

WATCH_BYE = "Bye!"

WATCH_MODE_POOL = "pool team"

WATCH_MODE_SOLO = "solo lottery"

WATCH_HOT = "  ** getting warm! **"

WATCH_DASHBOARD = "Open dashboard : http://{host}:{port}/"

WATCH_REFRESH = "Updates every {seconds:.0f}s  |  Ctrl+C to quit"



# --- Dashboard field labels ---

LABEL_MINER = "Miner"

LABEL_STYLE = "Style"

LABEL_RIGHT_NOW = "Right now"

LABEL_SPEED = "Speed"

LABEL_TEMP = "Pi temperature"

LABEL_THROTTLED = "Slowed by heat?"

LABEL_CORES = "CPU cores used"

LABEL_HASHES = "Tickets tried"

LABEL_POOL_ONLINE = "Pool online?"

LABEL_SHARES = "Shares found"

LABEL_SHARES_REJECTED = "Shares rejected"

LABEL_POOL_SERVER = "Pool server"

LABEL_POOL_LOGIN = "Logged into pool?"

LABEL_SHARE_DIFF = "Share difficulty"

LABEL_POOL_ISSUE = "Pool issue"

LABEL_WALLET = "Your wallet"

LABEL_LOCAL_IP = "SSH from PC"

LABEL_SCREEN = "Little screen"

LABEL_UPTIME = "Running for"

LABEL_BLOCK = "Bitcoin block #"

LABEL_ODDS = "Lottery odds"

LABEL_LUCKY_STREAK = "Best lucky streak"

LABEL_UPDATED = "Last updated"

LABEL_RUNNING = "Running"

LABEL_STOPPED = "Stopped"

LABEL_POOL_TEAM = "Pool team"

LABEL_SOLO = "Solo lottery"

LABEL_YES = "Yes"

LABEL_NO = "No"

LABEL_NONE = "none"

LABEL_WALLET_UNSET = "not set yet"

LABEL_STYLE_POOL = "pool team"

LABEL_STYLE_SOLO = "solo lottery"


