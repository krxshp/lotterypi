#!/usr/bin/env python3
"""Verify app works over Tailscale SSH only (no LAN)."""
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from pi_actions import ssh_out, test_file_transfer
from pi_connect import (
    REMOTE_FILES,
    all_hosts,
    connect_ssh,
    ensure_remote_files_dir,
    find_reachable_host,
    pc_tailscale_ready,
    probe_api,
    probe_ssh,
    tailscale_hosts,
)


def main() -> int:
    print("=== Tailscale-only app check ===\n")

    pc_ok, pc_hint = pc_tailscale_ready()
    print(f"PC Tailscale: {'OK — ' + pc_hint if pc_ok else 'NEEDED — ' + pc_hint}")

    lan_hosts = [h for h in all_hosts(mode="auto") if h.startswith("192.168.") or h.endswith(".local")]
    print(f"LAN hosts (must NOT be used): {lan_hosts}")
    print(f"Tailscale hosts only: {tailscale_hosts()}\n")

    for h in lan_hosts:
        if probe_ssh(h, timeout=1.5):
            print(f"  (LAN reachable: {h} — tailscale-only mode will skip this)")

    host, via = find_reachable_host(mode="tailscale", need_ssh=True, log=print)
    if not host:
        print("\nFAIL: Cannot reach Pi via Tailscale SSH from this PC.")
        if not pc_ok:
            print("Fix: Lottery Pi app → Setup → PC Tailscale, then sign in.")
        return 1

    if via != "Tailscale" or host in lan_hosts:
        print(f"\nFAIL: Connected via wrong path ({host} / {via})")
        return 1

    print(f"\nSSH via Tailscale: OK ({host})")

    client, _, _ = connect_ssh(mode="tailscale")
    sftp = client.open_sftp()
    ensure_remote_files_dir(sftp)
    stamp = datetime.now().strftime("%H:%M:%S")
    local = Path.home() / "LotteryPiFiles" / "_tailscale_only_test.txt"
    local.parent.mkdir(exist_ok=True)
    local.write_text(f"tailscale only {stamp}\n", encoding="utf-8")
    remote = f"{REMOTE_FILES}/_tailscale_only_test.txt"
    sftp.put(str(local), remote)
    sftp.get(remote, str(local.parent / "_tailscale_only_dl.txt"))
    client.close()
    print("SFTP upload/download: OK")

    api_ok = probe_api(host)
    print(f"Miner API over Tailscale: {'OK' if api_ok else 'down (SSH/files still work)'}")

    if not test_file_transfer(mode="tailscale"):
        print("\nFAIL: test_file_transfer(tailscale) failed")
        return 1

    print("\nPASS: App can run on Tailscale SSH only (no LAN).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
