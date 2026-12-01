#!/usr/bin/env python3
"""Local verification — run on PC before deploy: python verify_local.py"""

import json
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

FAILURES: list[str] = []


def ok(name: str) -> None:
    print(f"  OK  {name}")


def fail(name: str, detail: str = "") -> None:
    msg = f"{name}: {detail}" if detail else name
    FAILURES.append(msg)
    print(f"  FAIL {msg}")


def test_imports() -> None:
    print("==> imports")
    try:
        from lottery_miner import __version__
        from lottery_miner.miner import main as miner_main
        from lottery_miner.pool_miner import PoolMiner
        from lottery_miner.workers import mining_worker, pool_mining_worker
        from lottery_miner.display import prepare_oled, probe_i2c_oled
        from lottery_miner.neopixel_ring import flash_then_off, run_neo_daemon
        from lottery_miner.native_hash import load_native_hasher
        from lottery_miner.system import get_pi_stats
        from lottery_miner.stratum import StratumClient, difficulty_to_target
        ok(f"all modules (v{__version__})")
    except Exception as exc:
        fail("imports", str(exc))


def test_bitcoin() -> None:
    print("==> bitcoin")
    from lottery_miner.bitcoin import double_sha256, compact_to_target, hash_meets_target

    h = double_sha256(b"test")
    if len(h) != 32:
        fail("double_sha256 length")
    else:
        ok("double_sha256")
    target = compact_to_target(0x1D00FFFF)
    if target <= 0:
        fail("compact_to_target")
    else:
        ok("compact_to_target")


def test_stratum_parse() -> None:
    print("==> stratum (Braiins empty extranonce)")
    from lottery_miner.stratum import StratumClient

    client = StratumClient("x", 3333, "u", "p")
    line = json.dumps({"id": 1, "result": [True, "", 4], "error": None})
    client._handle_line(line)
    if not client._subscribe_ready:
        fail("empty extranonce subscribe")
    else:
        ok("empty extranonce subscribe")
    snap = client.get_job_snapshot()
    if snap["extranonce1"] != "" or snap["extranonce2_size"] != 4:
        fail("extranonce snapshot", str(snap))
    else:
        ok("extranonce snapshot")


def test_thermal() -> None:
    print("==> passive temperature")
    from unittest.mock import patch
    from lottery_miner.config import THERMAL_PAUSE_C, THERMAL_RESUME_C, WORKER_COUNT
    from lottery_miner.system import get_pi_stats

    if (WORKER_COUNT, THERMAL_PAUSE_C, THERMAL_RESUME_C) == (4, 0, 0):
        ok("four workers with automatic thermal pause and resume disabled")
    else:
        fail("default worker count or thermal policy")
    with patch("lottery_miner.system._run_vcgencmd", side_effect=["temp=86.0'C", "throttled=0x4"]):
        stats = get_pi_stats()
    if stats.cpu_temp_c == 86.0 and stats.temp_throttled:
        ok("temperature and hardware throttle telemetry")
    else:
        fail("temperature and hardware throttle telemetry", str(stats))


def test_status_api() -> None:
    print("==> status HTTP API")
    from lottery_miner.status import StatusStore, start_status_server, is_paused, set_paused

    td = Path(tempfile.mkdtemp())
    store = StatusStore(td / "status.json")
    store.update(running=True, version="test", hashes_per_second=999.0)

    port = 18765
    for p in range(18765, 18775):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", p))
            s.close()
            port = p
            break
        except OSError:
            continue

    server = start_status_server(store, "127.0.0.1", port)
    time.sleep(0.3)
    base = f"http://127.0.0.1:{port}"

    def get(path: str) -> dict:
        with urllib.request.urlopen(base + path, timeout=5) as resp:
            return json.loads(resp.read())

    def post(path: str, body: dict) -> dict:
        data = json.dumps(body).encode()
        req = urllib.request.Request(
            base + path, data=data, headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())

    try:
        snap = get("/status.json")
        if snap.get("hashes_per_second") != 999.0:
            fail("GET status.json", str(snap.get("hashes_per_second")))
        else:
            ok("GET /status.json")

        set_paused(True)
        snap = get("/status.json")
        if not snap.get("mining_paused"):
            fail("mining_paused flag")
        else:
            ok("mining_paused flag")

        r = post("/control/mining", {"action": "resume"})
        if not r.get("ok") or r.get("paused"):
            fail("POST /control/mining resume", str(r))
        else:
            ok("POST /control/mining resume")

        r = post("/control/neo", {"action": "on"})
        if not r.get("ok") or not r.get("enabled"):
            fail("POST /control/neo", str(r))
        else:
            ok("POST /control/neo")

        r = get("/api/drives")
        if "drives" not in r:
            fail("GET /api/drives", str(r))
        else:
            ok("GET /api/drives")
    except urllib.error.URLError as exc:
        fail("HTTP API", str(exc))
    finally:
        server.shutdown()


def main() -> None:
    print("Lottery Miner — local verification (PC-safe, no pool connection)\n")
    test_imports()
    test_bitcoin()
    test_stratum_parse()
    test_thermal()
    test_status_api()
    print()
    if FAILURES:
        print(f"FAILED ({len(FAILURES)}):")
        for f in FAILURES:
            print(f"  - {f}")
        raise SystemExit(1)
    print("All checks passed.")


if __name__ == "__main__":
    main()
