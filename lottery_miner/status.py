"""Local API for Lottery Pi app — control flags, drives, HTTP server."""

import json
import socket
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

from lottery_miner.config import OLED_I2C_BUS, START_MINING_ON_BOOT
from lottery_miner.display import probe_i2c_oled, prepare_oled
from lottery_miner.messages import MSG_STARTING
from lottery_miner.neopixel_ring import read_neo_status

# --- Control flags (pause / OLED / LEDs) ---

_BASE = Path(__file__).resolve().parent.parent
PAUSE_FILE = _BASE / "mining_paused"
THERMAL_PAUSE_FILE = _BASE / "mining_thermal_pause"
OLED_ENABLE_FILE = _BASE / "oled_enabled"
NEO_ENABLE_FILE = _BASE / "neo_enabled"


def is_paused() -> bool:
    return PAUSE_FILE.exists()


def is_thermal_pause() -> bool:
    return THERMAL_PAUSE_FILE.exists()


def is_oled_enabled() -> bool:
    return OLED_ENABLE_FILE.exists()


def is_neo_enabled() -> bool:
    return NEO_ENABLE_FILE.exists()


def set_paused(paused: bool, *, thermal: bool = False) -> None:
    if paused:
        PAUSE_FILE.write_text("1", encoding="utf-8")
        if thermal:
            THERMAL_PAUSE_FILE.write_text("1", encoding="utf-8")
    else:
        PAUSE_FILE.unlink(missing_ok=True)
        THERMAL_PAUSE_FILE.unlink(missing_ok=True)


def set_oled_enabled(enabled: bool) -> None:
    if enabled:
        OLED_ENABLE_FILE.write_text("1", encoding="utf-8")
    else:
        OLED_ENABLE_FILE.unlink(missing_ok=True)


def set_neo_enabled(enabled: bool) -> None:
    if enabled:
        NEO_ENABLE_FILE.write_text("1", encoding="utf-8")
    else:
        NEO_ENABLE_FILE.unlink(missing_ok=True)


def apply_boot_policy() -> None:
    if START_MINING_ON_BOOT and is_paused():
        set_paused(False)


# --- USB / mounted drives ---


def list_drives() -> list[dict]:
    drives: list[dict] = []
    try:
        result = subprocess.run(
            ["lsblk", "-J", "-o", "NAME,SIZE,TYPE,MOUNTPOINT,LABEL,MODEL"],
            capture_output=True, text=True, timeout=8, check=False,
        )
        if result.returncode == 0 and result.stdout.strip():
            for dev in json.loads(result.stdout).get("blockdevices", []):
                _walk_lsblk(dev, drives)
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        pass
    return drives or _drives_from_proc_mounts()


def _walk_lsblk(node: dict, out: list) -> None:
    name = node.get("name", "")
    mount = node.get("mountpoint") or ""
    if mount or node.get("type") == "disk":
        out.append({
            "name": name, "path": f"/dev/{name}" if name else "",
            "size": node.get("size", ""), "type": node.get("type", ""),
            "mount": mount, "label": node.get("label") or "", "model": node.get("model") or "",
        })
    for child in node.get("children") or []:
        _walk_lsblk(child, out)


def _drives_from_proc_mounts() -> list[dict]:
    out = []
    try:
        for line in Path("/proc/mounts").read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            dev, mount = parts[0], parts[1]
            if mount.startswith(("/media", "/mnt")) or dev.startswith("/dev/sd"):
                out.append({"name": dev.split("/")[-1], "path": dev, "size": "", "type": "part", "mount": mount, "label": "", "model": ""})
    except OSError:
        pass
    return out


# --- HTTP status API ---


@dataclass
class MinerStatus:
    running: bool = False
    hostname: str = "lotterypi"
    version: str = "1.0.0"
    wallet_address: str = ""
    worker_count: int = 0
    uptime_seconds: float = 0.0
    total_hashes: int = 0
    hashes_per_second: float = 0.0
    best_hash: str = ""
    best_hash_zeros: int = 0
    block_height: int = 0
    block_hash: str = ""
    target_bits: int = 0
    lottery_odds: str = ""
    last_tick: str = ""
    pid: int = 0
    message: str = MSG_STARTING
    collector_lifetime_hashes: int = 0
    collector_jar_sats: float = 0.0
    collector_jar_usd: float = 0.0
    collector_goal_usd: float = 100.0
    collector_goal_years: int = 10
    collector_goal_progress_pct: float = 0.0
    collector_years_to_goal: float = 0.0
    collector_usd_per_day: float = 0.0
    collector_note: str = ""
    mining_mode: str = "solo"
    pool_host: str = ""
    pool_user: str = ""
    pool_connected: bool = False
    pool_authorized: bool = False
    pool_difficulty: float = 1.0
    pool_shares_accepted: int = 0
    pool_shares_rejected: int = 0
    pool_shares_stale: int = 0
    pool_error: str = ""
    pool_job_id: str = ""
    cpu_temp_c: float = 0.0
    temp_throttled: bool = False
    temp_warn_c: float = 80.0
    thermal_pwm_duty: float = 1.0
    oled_status: str = ""
    neo_status: str = ""
    mining_paused: bool = False
    local_ipv4: str = ""


class StatusStore:
    def __init__(self, status_file: Path):
        self._status_file = status_file
        self._lock = threading.Lock()
        self._status = MinerStatus()

    def update(self, **kwargs) -> None:
        with self._lock:
            for key, value in kwargs.items():
                setattr(self._status, key, value)
            self._status.last_tick = time.strftime("%Y-%m-%d %H:%M:%S")
            payload = asdict(self._status)
            self._status_file.parent.mkdir(parents=True, exist_ok=True)
            self._status_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def snapshot(self) -> dict:
        with self._lock:
            return asdict(self._status)


class StatusHandler(BaseHTTPRequestHandler):
    store: Optional[StatusStore] = None

    def log_message(self, format: str, *args) -> None:
        return

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def _route_path(self) -> str:
        path = self.path.split("?", 1)[0]
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")
        return path

    def do_POST(self) -> None:
        path = self._route_path()
        if path == "/control/mining":
            self._handle_mining_control()
        elif path == "/control/oled":
            self._handle_oled_control()
        elif path == "/control/neo":
            self._handle_neo_control()
        else:
            self.send_error(404)

    def do_GET(self) -> None:
        path = self._route_path()
        if path == "/status.json":
            snap = self.store.snapshot() if self.store else {}
            snap["mining_paused"] = is_paused()
            snap["neo_status"] = read_neo_status()
            snap["oled_enabled"] = is_oled_enabled()
            snap["neo_enabled"] = is_neo_enabled()
            self._send_json(snap)
        elif path == "/api/oled/probe":
            self._send_json(probe_i2c_oled())
        elif path == "/api/drives":
            self._send_json({"drives": list_drives()})
        else:
            self.send_error(404)

    def _handle_mining_control(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {}

        action = body.get("action", "toggle")
        if action in ("pause", "stop"):
            set_paused(True)
        elif action in ("resume", "start"):
            set_paused(False)
        else:
            set_paused(not is_paused())

        self._send_json({"ok": True, "paused": is_paused(), "action": action})

    def _handle_oled_control(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {}
        action = body.get("action", "toggle")
        if action in ("on", "enable", "start"):
            setup = prepare_oled()
            probe = probe_i2c_oled()
            if probe.get("ok"):
                set_oled_enabled(True)
                payload = {"ok": True, "enabled": True, "probe": probe, "setup": setup}
            else:
                set_oled_enabled(False)
                msg = probe.get("message", "")
                if setup.get("reboot_needed"):
                    msg = f"{msg} — reboot the Pi once (I2C enabled in boot config)"
                payload = {"ok": False, "enabled": False, "error": msg, "probe": probe, "setup": setup}
        elif action in ("off", "disable", "stop"):
            set_oled_enabled(False)
            payload = {"ok": True, "enabled": False}
        else:
            set_oled_enabled(not is_oled_enabled())
            payload = {"ok": True, "enabled": is_oled_enabled()}
        self._send_json(payload)

    def _handle_neo_control(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {}
        action = body.get("action", "toggle")
        if action in ("on", "enable", "start"):
            set_neo_enabled(True)
        elif action in ("off", "disable", "stop"):
            set_neo_enabled(False)
        else:
            set_neo_enabled(not is_neo_enabled())
        self._send_json({"ok": True, "enabled": is_neo_enabled()})

    def _send_json(self, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _DualStackServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


class _IPv4Server(ThreadingHTTPServer):
    allow_reuse_address = True


def _free_port(port: int) -> None:
    try:
        subprocess.run(
            ["/usr/bin/fuser", "-k", f"{port}/tcp"],
            check=False,
            capture_output=True,
            timeout=5,
        )
        time.sleep(1.5)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        pass


def start_status_server(store: StatusStore, host: str, port: int) -> ThreadingHTTPServer:
    StatusHandler.store = store
    last_exc: OSError | None = None
    for attempt in range(6):
        if attempt:
            _free_port(port)
        try:
            server: ThreadingHTTPServer = _DualStackServer(("::", port), StatusHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            return server
        except OSError as exc:
            last_exc = exc
            try:
                server = _IPv4Server((host, port), StatusHandler)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                return server
            except OSError as exc2:
                last_exc = exc2
                if attempt < 5:
                    time.sleep(1.0)
                    continue
    raise OSError(
        f"Port {port} in use — run: fuser -k {port}/tcp && systemctl --user restart lottery-miner"
    ) from last_exc
