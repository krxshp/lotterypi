"""Pi hardware stats + smart thermal PWM mining."""

import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from lottery_miner.config import (
    TEMP_WARN_C,
    THERMAL_PAUSE_C,
    THERMAL_PWM_MAX_OFF_SEC,
    THERMAL_PWM_MIN_DUTY,
    THERMAL_PWM_MIN_ON_SEC,
)

_THERMAL_ZONE_PATH = Path("/sys/class/thermal/thermal_zone0/temp")
_THROTTLE_CACHE_TTL_SEC = 10.0
_last_throttle_check = 0.0
_last_throttle_flags = 0


@dataclass
class PiStats:
    cpu_temp_c: float = 0.0
    throttled_flags: int = 0
    under_voltage: bool = False
    freq_capped: bool = False
    temp_throttled: bool = False


def _run_vcgencmd(arg: str) -> str:
    try:
        result = subprocess.run(
            ["vcgencmd", arg], capture_output=True, text=True, timeout=3, check=False,
        )
        return result.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


def _read_sysfs_temp_c() -> float | None:
    try:
        raw = _THERMAL_ZONE_PATH.read_text(encoding="ascii").strip()
        return int(raw) / 1000.0
    except (OSError, ValueError):
        return None


def get_pi_stats() -> PiStats:
    global _last_throttle_check, _last_throttle_flags

    temp_c = _read_sysfs_temp_c()
    if temp_c is None:
        temp_c = 0.0
        temp_raw = _run_vcgencmd("measure_temp")
        if "temp=" in temp_raw:
            try:
                temp_c = float(temp_raw.split("=")[1].replace("'C", "").strip())
            except ValueError:
                pass

    now = time.monotonic()
    if _last_throttle_check == 0.0 or (now - _last_throttle_check) >= _THROTTLE_CACHE_TTL_SEC:
        throttle_raw = _run_vcgencmd("get_throttled")
        if "throttled=" in throttle_raw:
            try:
                _last_throttle_flags = int(throttle_raw.split("=")[1], 16)
            except ValueError:
                pass
        _last_throttle_check = now

    flags = _last_throttle_flags
    return PiStats(
        cpu_temp_c=temp_c,
        throttled_flags=flags,
        under_voltage=bool(flags & 0x1),
        freq_capped=bool(flags & 0x2),
        temp_throttled=bool(flags & 0x4),
    )


def get_local_ipv4() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127."):
                return ip
    except OSError:
        pass
    return ""


def thermal_mining_duty(stats: PiStats) -> float:
    """Fraction of time mining should be ON (0.0–1.0)."""
    if THERMAL_PAUSE_C > 0 and stats.cpu_temp_c >= THERMAL_PAUSE_C:
        return 0.0

    duty = 1.0
    if stats.temp_throttled or stats.freq_capped:
        duty = min(duty, 0.35)
    if stats.under_voltage:
        duty = min(duty, 0.25)

    if stats.cpu_temp_c >= TEMP_WARN_C and THERMAL_PAUSE_C > TEMP_WARN_C:
        span = THERMAL_PAUSE_C - TEMP_WARN_C
        over = stats.cpu_temp_c - TEMP_WARN_C
        temp_factor = max(0.2, 1.0 - (over / span) * 0.75)
        duty = min(duty, temp_factor)

    return max(THERMAL_PWM_MIN_DUTY if duty > 0 else 0.0, duty)


def pwm_intervals(duty: float) -> tuple[float, float]:
    if duty >= 0.999:
        return (THERMAL_PWM_MIN_ON_SEC, 0.0)
    if duty <= 0.0:
        return (0.0, THERMAL_PWM_MAX_OFF_SEC)
    off = THERMAL_PWM_MIN_ON_SEC * (1.0 - duty) / max(duty, 0.05)
    off = min(max(off, 5.0), THERMAL_PWM_MAX_OFF_SEC)
    return (THERMAL_PWM_MIN_ON_SEC, off)


def pwm_should_mine(duty: float, phase_started: float, now: float) -> bool:
    on_sec, off_sec = pwm_intervals(duty)
    cycle = on_sec + off_sec
    if cycle <= 0:
        return duty > 0
    elapsed = (now - phase_started) % cycle
    return elapsed < on_sec
