"""Wait for the service to report pool authorization and active hashing."""

import json
import sys
import time
from urllib.request import urlopen


def main():
    deadline = time.monotonic() + 90
    status = {}
    fields = (
        "running", "mining_paused", "pool_connected", "pool_authorized",
        "worker_count", "hashes_per_second", "cpu_temp_c",
    )
    while True:
        try:
            with urlopen("http://127.0.0.1:8765/status.json", timeout=3) as response:
                status = json.load(response)
        except (OSError, ValueError):
            status = {}

        mining = (
            status.get("running") and not status.get("mining_paused")
            and status.get("pool_connected") and status.get("pool_authorized")
            and status.get("hashes_per_second", 0) > 0
        )
        if mining or time.monotonic() >= deadline:
            print(json.dumps({key: status.get(key) for key in fields}, indent=2))
            return 0 if mining else 1
        time.sleep(3)


if __name__ == "__main__":
    sys.exit(main())
