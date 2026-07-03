"""Shared Pi connection helpers — LAN, Tailscale, or Tailscale-only."""

from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from typing import Callable, Literal, Optional

try:
    import paramiko
except ImportError:
    paramiko = None  # type: ignore

ConnectionMode = Literal["auto", "lan", "tailscale"]

LAN_HOSTS = ["192.168.1.93", "lotterypi.local"]
TAILSCALE_HOSTS = ["lotterypi", "100.117.159.99"]
API_PORT = 8765

LAN_PROBE_TIMEOUT = 2.0
TAILSCALE_PROBE_TIMEOUT = 12.0

PI_USER = os.environ.get("LOTTERY_PI_USER", "krish")
PI_PASSWORD = os.environ.get("LOTTERY_PI_PASSWORD", "<PI_PASSWORD>")

REMOTE_FILES = "/home/lotterypi/LotteryPiFiles"


def tailscale_hosts() -> list[str]:
    """Tailscale addresses only — never LAN."""
    ts_ip, _, _ = tailscale_peer_status()
    hosts: list[str] = []
    if ts_ip:
        hosts.append(ts_ip)
    for h in TAILSCALE_HOSTS:
        if h not in hosts:
            hosts.append(h)
    return hosts


def all_hosts(*, mode: ConnectionMode = "auto") -> list[str]:
    """Build host probe order from connection mode."""
    tail = tailscale_hosts()
    lan = list(LAN_HOSTS)
    if mode == "tailscale":
        return tail
    if mode == "lan":
        return lan
    return lan + tail


def connection_mode_from_cfg(cfg: dict) -> ConnectionMode:
    """Read mode from app config (supports legacy prefer_lan flag)."""
    raw = (cfg.get("connection_mode") or "").strip().lower()
    if raw in ("auto", "lan", "tailscale"):
        return raw  # type: ignore[return-value]
    if cfg.get("tailscale_only"):
        return "tailscale"
    if cfg.get("prefer_lan") is False:
        return "tailscale"
    return "auto"


def host_kind(host: str) -> str:
    if host in LAN_HOSTS or host.startswith("192.168."):
        return "LAN"
    return "Tailscale"


def _probe_timeout(host: str) -> float:
    return LAN_PROBE_TIMEOUT if host_kind(host) == "LAN" else TAILSCALE_PROBE_TIMEOUT


def pc_tailscale_ready() -> tuple[bool, str]:
    """Return (ready, message). Ready when this PC has a Tailscale IP."""
    try:
        ip = subprocess.check_output(["tailscale", "ip", "-4"], timeout=8, text=True).strip()
        if ip.startswith("100."):
            return True, ip
        return False, "Sign in to Tailscale on this PC (Setup → PC Tailscale)"
    except FileNotFoundError:
        return False, "Tailscale is not installed on this PC"
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False, "Tailscale is starting — open the Tailscale app and sign in"


def tailscale_peer_status() -> tuple[Optional[str], bool, str]:
    """Return (ip, online, raw_hint)."""
    try:
        out = subprocess.check_output(["tailscale", "status", "--json"], timeout=10, text=True)
        data = json.loads(out)
        for peer in (data.get("Peer") or {}).values():
            name = (peer.get("DNSName") or peer.get("HostName") or "").split(".")[0].lower()
            if name == "lotterypi" and peer.get("TailscaleIPs"):
                ip = peer["TailscaleIPs"][0]
                return ip, bool(peer.get("Online", False)), "peer"
    except (subprocess.CalledProcessError, FileNotFoundError, json.JSONDecodeError, subprocess.TimeoutExpired):
        pass
    try:
        out = subprocess.check_output(["tailscale", "status"], timeout=8, text=True)
        if "lotterypi" in out.lower():
            offline = "offline" in out.lower().split("lotterypi", 1)[1][:60]
            for ip in TAILSCALE_HOSTS:
                if ip.startswith("100.") and ip in out and not offline:
                    return ip, True, "status"
            return TAILSCALE_HOSTS[1], False, "offline"
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return None, False, "unavailable"


def probe_api(host: str, timeout: Optional[float] = None) -> bool:
    if timeout is None:
        timeout = _probe_timeout(host)
    try:
        with urllib.request.urlopen(f"http://{host}:{API_PORT}/status.json", timeout=timeout) as resp:
            return resp.status == 200
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def probe_ssh(host: str, timeout: Optional[float] = None) -> bool:
    if paramiko is None:
        return False
    if timeout is None:
        timeout = _probe_timeout(host)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, username=PI_USER, password=PI_PASSWORD, timeout=timeout)
        return True
    except Exception:
        return False
    finally:
        try:
            client.close()
        except OSError:
            pass


def find_reachable_host(
    *,
    mode: ConnectionMode = "auto",
    need_ssh: bool = True,
    log: Optional[Callable[[str], None]] = None,
) -> tuple[Optional[str], str]:
    """Try each host; return (host, via_label)."""
    if mode == "tailscale":
        pc_ok, pc_hint = pc_tailscale_ready()
        if not pc_ok:
            if log:
                log(f"  {pc_hint}")
            return None, ""

    hosts = all_hosts(mode=mode)
    checker = probe_ssh if need_ssh else probe_api

    for host in hosts:
        if log:
            log(f"  trying {host} ({host_kind(host)})…")
        if checker(host):
            if mode == "tailscale" and host_kind(host) == "LAN":
                continue
            return host, "Tailscale" if mode == "tailscale" else host_kind(host)

    return None, ""


def connect_ssh(
    *,
    mode: ConnectionMode = "auto",
    prefer_lan: bool | None = None,
    log: Optional[Callable[[str], None]] = None,
) -> tuple["paramiko.SSHClient", str, str]:
    if paramiko is None:
        raise RuntimeError("pip install paramiko")

    if prefer_lan is not None:
        mode = "auto" if prefer_lan else "tailscale"

    host, via = find_reachable_host(mode=mode, need_ssh=True, log=log)
    if not host and mode == "auto":
        if log:
            log("  LAN unreachable — trying Tailscale only…")
        host, via = find_reachable_host(mode="tailscale", need_ssh=True, log=log)

    if not host:
        pc_ok, pc_hint = pc_tailscale_ready()
        ts_ip, pi_online, _ = tailscale_peer_status()
        lines = ["Cannot reach lotterypi."]
        if mode == "tailscale":
            lines.append(f"  Tailscale-only mode: {pc_hint}")
            if pc_ok and ts_ip and not pi_online:
                lines.append("  Pi is offline on Tailscale.")
        else:
            lines.append("  At home: Pi must be on and on the same Wi‑Fi.")
            if not pc_ok:
                lines.append(f"  Away from home: {pc_hint}")
            elif ts_ip and not pi_online:
                lines.append("  Pi is offline on Tailscale — power it on or fix Wi‑Fi at home.")
            else:
                lines.append("  Away: both devices need Tailscale (Setup → PC Tailscale + Fix Tailscale on Pi).")
        raise ConnectionError("\n".join(lines))

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    timeout = _probe_timeout(host)
    client.connect(host, username=PI_USER, password=PI_PASSWORD, timeout=timeout)
    label = "Tailscale" if mode == "tailscale" or host_kind(host) != "LAN" else via
    return client, host, label


def ensure_remote_files_dir(sftp: "paramiko.SFTPClient") -> None:
    try:
        sftp.stat(REMOTE_FILES)
    except OSError:
        sftp.mkdir(REMOTE_FILES)
