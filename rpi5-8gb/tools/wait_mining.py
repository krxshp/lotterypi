"""Check pool authorization and measure a live mining window."""

import argparse
import json
import sys
import time
from pathlib import Path
from urllib.request import urlopen

FIELDS = (
    "running", "mining_paused", "pool_connected", "pool_authorized",
    "worker_count", "hashes_per_second", "cpu_temp_c",
)
COUNTERS = (
    "total_hashes", "pool_shares_accepted", "pool_shares_rejected", "pool_shares_stale",
)
CPU_CLOCK = Path("/sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq")


def read_status(url):
    try:
        with urlopen(url, timeout=3) as response:
            return json.load(response)
    except (OSError, ValueError):
        return {}


def is_mining(status):
    return (
        status.get("running") and not status.get("mining_paused")
        and status.get("pool_connected") and status.get("pool_authorized")
        and status.get("hashes_per_second", 0) > 0
    )


def cpu_clock_mhz():
    try:
        return int(CPU_CLOCK.read_text()) / 1000
    except (OSError, ValueError):
        return None


def observe(url, seconds, start_status):
    if any(key not in start_status for key in COUNTERS):
        print("Miner status is missing a counter required for measurement.", file=sys.stderr)
        return 1

    started = time.monotonic()
    status = start_status
    peak_temp = status.get("cpu_temp_c")
    clocks = []
    while True:
        clock = cpu_clock_mhz()
        if clock is not None:
            clocks.append(clock)
        elapsed = time.monotonic() - started
        if elapsed >= seconds:
            break
        time.sleep(min(1, seconds - elapsed))
        current = read_status(url)
        if not is_mining(current):
            print("Mining was interrupted during the measurement.", file=sys.stderr)
            return 1
        if current.get("pid") != start_status.get("pid") or any(
            current.get(key, -1) < status[key] for key in COUNTERS
        ):
            print("Miner counters reset during the measurement.", file=sys.stderr)
            return 1
        status = current
        temp = status.get("cpu_temp_c")
        if temp is not None:
            peak_temp = temp if peak_temp is None else max(peak_temp, temp)

    delta = {key: status[key] - start_status[key] for key in COUNTERS}
    print(json.dumps({
        "elapsed_seconds": round(elapsed, 2),
        "mean_mh_per_second": round(delta["total_hashes"] / elapsed / 1_000_000, 3),
        "end_mh_per_second": round(status["hashes_per_second"] / 1_000_000, 3),
        "shares_accepted": delta["pool_shares_accepted"],
        "shares_rejected": delta["pool_shares_rejected"],
        "shares_stale": delta["pool_shares_stale"],
        "peak_cpu_temp_c": peak_temp,
        "min_cpu_clock_mhz": min(clocks, default=None),
        "max_cpu_clock_mhz": max(clocks, default=None),
    }, indent=2), flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--observe-seconds", type=int, default=0)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or args.observe_seconds < 0:
        parser.error("the port must be 1–65535 and the duration must be nonnegative")
    url = f"http://127.0.0.1:{args.port}/status.json"

    deadline = time.monotonic() + 90
    while True:
        status = read_status(url)
        mining = is_mining(status)
        if mining or time.monotonic() >= deadline:
            print(json.dumps({key: status.get(key) for key in FIELDS}, indent=2), flush=True)
            if mining and args.observe_seconds:
                return observe(url, args.observe_seconds, status)
            return 0 if mining else 1
        time.sleep(3)


if __name__ == "__main__":
    sys.exit(main())
