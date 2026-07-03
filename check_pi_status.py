#!/usr/bin/env python3
"""Quick Pi health check — Tailscale, miner, pool."""
import json
import sys
from datetime import datetime

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from pi_actions import ssh_out
from pi_connect import connect_ssh


def main() -> int:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        client, host, via = connect_ssh(prefer_lan=True)
    except Exception as exc:
        print(f"[{ts}] OFFLINE — cannot reach Pi: {exc}")
        return 1

    tailscale_ip = ssh_out(client, "tailscale ip -4 2>&1").strip().splitlines()
    ts_ip = tailscale_ip[0] if tailscale_ip and tailscale_ip[0].startswith("100.") else "DOWN"
    svc = ssh_out(client, "systemctl --user is-active lottery-miner 2>&1").strip()
    raw = ssh_out(client, "curl -s --max-time 5 http://127.0.0.1:8765/status.json 2>&1")
    client.close()

    pool_ok = False
    hps = 0
    mode = "?"
    try:
        d = json.loads(raw)
        pool_ok = bool(d.get("pool_authorized"))
        hps = round(d.get("hashes_per_second") or 0)
        mode = d.get("mining_mode", "?")
    except json.JSONDecodeError:
        pass

    api_ok = mode == "pool" and pool_ok and hps > 0
    if ts_ip.startswith("100.") and svc == "active" and api_ok:
        print(f"[{ts}] OK  Pi={host} Tailscale={ts_ip} pool={mode} {hps} H/s")
        return 0
    if ts_ip.startswith("100.") and svc == "active" and not api_ok:
        print(f"[{ts}] WARN  Tailscale OK but miner API/pool issue — service={svc}")
        return 2
    print(f"[{ts}] WARN  Pi={host} Tailscale={ts_ip} miner={svc} pool_ok={pool_ok} hps={hps}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
