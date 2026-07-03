#!/usr/bin/env python3
"""PC tools for lotterypi — or use the Lottery Pi app Setup tab (no typing).

Usage:
  python pi_tools.py status
  python pi_tools.py bootstrap
  python pi_tools.py tailscale
  python pi_tools.py filetest
"""

from __future__ import annotations

import argparse

from pi_actions import deploy_to_pi, get_tailscale_auth_url, restart_miner, setup_pc_tailscale, setup_tailscale_on_pi, test_file_transfer
from pi_connect import PI_USER, connect_ssh, find_reachable_host, tailscale_peer_status


def cmd_status(_args: argparse.Namespace) -> None:
    print("=== Lottery Pi status ===\n")
    print("[PC Tailscale]")
    ts_ip, ts_online, hint = tailscale_peer_status()
    if hint == "unavailable":
        print("  Not running — run setup_pc_tailscale.ps1 or Lottery Pi -> Setup -> PC Tailscale")
    elif ts_online:
        print(f"  OK  lotterypi online at {ts_ip}")
    else:
        print(f"  OFFLINE  Pi needs Tailscale login ({hint})")
        print("  At home: Lottery Pi app -> Setup -> Fix Tailscale on Pi")

    print("\n[Reach Pi]")
    host, via = find_reachable_host(mode="auto", need_ssh=True, log=print)
    if host:
        print(f"\n  OK  {PI_USER}@{host} via {via}")
    else:
        print("\n  FAIL  Pi unreachable")


def cmd_bootstrap(_args: argparse.Namespace) -> None:
    deploy_to_pi()


def cmd_tailscale(_args: argparse.Namespace) -> None:
    setup_tailscale_on_pi()


def cmd_geturl(args: argparse.Namespace) -> None:
    url = get_tailscale_auth_url(open_browser=args.open)
    if url:
        print("\nOpen that link in your browser while logged into Tailscale.")
    elif not url:
        raise SystemExit(1)


def cmd_filetest(_args: argparse.Namespace) -> None:
    if not test_file_transfer():
        raise SystemExit(1)


def main() -> None:
    p = argparse.ArgumentParser(description="Lottery Pi tools")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="Check connectivity").set_defaults(func=cmd_status)
    sub.add_parser("bootstrap", help="Deploy to Pi").set_defaults(func=cmd_bootstrap)
    sub.add_parser("tailscale", help="Set up Tailscale on Pi").set_defaults(func=cmd_tailscale)
    p_url = sub.add_parser("get-url", help="Print Pi Tailscale login link (at home)")
    p_url.add_argument("--open", action="store_true", help="Open link in browser")
    p_url.set_defaults(func=cmd_geturl)
    sub.add_parser("filetest", help="Test file transfer").set_defaults(func=cmd_filetest)
    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
