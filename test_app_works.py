#!/usr/bin/env python3
"""Full app connectivity check — connect, files, API, Tailscale readiness."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from pi_actions import ensure_tailscale_file_transfer, test_file_transfer
from pi_connect import (
    API_PORT,
    connect_ssh,
    find_reachable_host,
    pc_tailscale_ready,
    probe_api,
    probe_ssh,
    tailscale_peer_status,
)


def main() -> int:
    print("=== Lottery Pi app — does it work? ===\n")
    ok = True

    # 1. Connect (auto: LAN at home, Tailscale when away)
    host, via = find_reachable_host(mode="auto", need_ssh=True, log=print)
    if not host:
        print("\nFAIL: Cannot connect to Pi")
        return 1
    print(f"\nConnect: OK via {via} ({host})")

    # 2. Files
    if test_file_transfer(mode="auto"):
        print("Files:   OK (upload + download)")
    else:
        print("Files:   FAIL")
        ok = False

    # 3. Miner API
    if probe_api(host):
        try:
            import urllib.request
            d = json.loads(urllib.request.urlopen(f"http://{host}:{API_PORT}/status.json", timeout=5).read())
            print(f"Miner:   OK — {d.get('mining_mode')} pool_auth={d.get('pool_authorized')} {round(d.get('hashes_per_second',0))} H/s")
        except Exception as exc:
            print(f"Miner:   API up but parse failed: {exc}")
            ok = False
    else:
        print("Miner:   API down (run: fuser -k 8765/tcp && restart miner)")
        ok = False

    # 4. Tailscale readiness (for away-from-home)
    ts_ip, pi_ts, _ = tailscale_peer_status()
    pc_ok, pc_hint = pc_tailscale_ready()
    print(f"\nPi Tailscale:     {'online ' + (ts_ip or '') if pi_ts or ts_ip else 'check Pi'}")
    print(f"PC Tailscale:     {'OK' if pc_ok else pc_hint}")

    ts_host, ts_via = find_reachable_host(mode="tailscale", need_ssh=True)
    if ts_host:
        print(f"Tailscale SSH:    OK ({ts_host})")
        if test_file_transfer(mode="tailscale"):
            print("Tailscale files:  OK")
        else:
            print("Tailscale files:  FAIL")
            ok = False
    else:
        print("Tailscale SSH:    needs PC sign-in (Setup → PC Tailscale)")
        if not pc_ok:
            print("  → App works at home now. Sign in on PC for worldwide access.")

    print()
    if ok:
        print("PASS: App is ready. Open Lottery Pi → Files tab.")
        return 0
    print("Some checks failed — see above.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
