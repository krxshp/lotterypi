"""

Drives the small OLED screen on the Pi.



Shows hash rate, temperature, and share count — updates every second.

"""



import threading

import time

from pathlib import Path

from typing import Callable, Optional



from lottery_miner.system import get_pi_stats

from lottery_miner.config import (

    OLED_DRIVER,

    OLED_HEIGHT,

    OLED_I2C_ADDRESS,

    OLED_I2C_BUS,

    OLED_ROTATE,

    OLED_WIDTH,

    TEMP_WARN_C,

)

from lottery_miner.messages import (

    OLED_DEVICE_NAME,

    OLED_FAIL_I2C,

    OLED_FAIL_PACKAGES,

    OLED_FAIL_WIRING,

    OLED_HOT_PREFIX,

    OLED_LOG_PREFIX,

    OLED_NOT_CHECKED,

    OLED_OK,

    OLED_PAUSED,

    OLED_THERMAL,

    OLED_SHARES_LABEL,

    OLED_TITLE,

)



OLED_STATUS_FILE = Path(__file__).resolve().parent.parent / "oled_status.txt"





def _write_status(msg: str) -> None:

    OLED_STATUS_FILE.write_text(msg, encoding="utf-8")

    print(f"[{OLED_LOG_PREFIX}] {msg}")





def read_oled_status() -> str:

    if OLED_STATUS_FILE.exists():

        return OLED_STATUS_FILE.read_text(encoding="utf-8").strip()

    return OLED_NOT_CHECKED





def create_oled_device(bus):

    """Open the OLED with the right driver for this hardware."""

    from luma.oled.device import sh1106, sh1107



    driver = OLED_DRIVER.lower()

    if driver == "sh1107":

        return sh1107(

            bus,

            width=OLED_WIDTH,

            height=OLED_HEIGHT,

            rotate=OLED_ROTATE,

        )

    if driver == "sh1106":

        return sh1106(bus, width=128, height=64, rotate=OLED_ROTATE)

    raise ValueError(f"Unknown OLED_DRIVER: {OLED_DRIVER}")





def _draw_screen(
    draw,
    device,
    hash_rate_khs: float,
    temp_c: float,
    shares: int,
    paused: bool = False,
    thermal: bool = False,
) -> None:

    """Draw one frame — clear first so old pixels don't leave garbage."""

    draw.rectangle(device.bounding_box, outline=0, fill=0)

    temp_text = f"{temp_c:.1f} C"
    if temp_c >= TEMP_WARN_C:
        temp_text = f"{OLED_HOT_PREFIX} {temp_text}"

    draw.text((0, 0), OLED_TITLE, fill=255)
    draw.text((0, 16), temp_text, fill=255)

    if paused:
        line = OLED_THERMAL if thermal else OLED_PAUSED
        draw.text((0, 32), line, fill=255)
    else:
        draw.text((0, 32), f"{hash_rate_khs:.2f} kH/s", fill=255)

    draw.text((0, 48), f"{OLED_SHARES_LABEL} {shares}  {OLED_DEVICE_NAME}", fill=255)


def render_oled_frame(draw, device, stats: dict) -> None:
    """Render one OLED frame from a live-stats dict without requiring I2C."""
    hash_rate_khs = float(stats.get("hps", 0.0)) / 1000.0
    temp_c = float(stats.get("temp_c", 0.0))
    if temp_c <= 0.0:
        temp_c = get_pi_stats().cpu_temp_c
    shares = int(stats.get("shares", 0))
    paused = bool(stats.get("paused", False))
    thermal = bool(stats.get("thermal_pause", False))
    _draw_screen(
        draw,
        device,
        hash_rate_khs,
        temp_c,
        shares,
        paused=paused,
        thermal=thermal,
    )





class OledDisplay:

    """Background thread that keeps the OLED updated while the miner runs."""



    def __init__(self, get_live_stats: Callable[[], dict]) -> None:

        self._get_live_stats = get_live_stats

        self._running = False

        self._thread: Optional[threading.Thread] = None

        self._screen = None

        self._draw_canvas = None



    def _setup_screen(self) -> bool:

        try:

            from luma.core.interface.serial import i2c

            from luma.core.render import canvas

        except ImportError:

            _write_status(OLED_FAIL_PACKAGES)

            return False



        if not Path(f"/dev/i2c-{OLED_I2C_BUS}").exists():

            _write_status(OLED_FAIL_I2C)

            return False



        try:

            bus = i2c(port=OLED_I2C_BUS, address=OLED_I2C_ADDRESS)

            self._screen = create_oled_device(bus)

            self._draw_canvas = canvas

            mode = "landscape" if OLED_ROTATE in (1, 3) else "portrait"

            _write_status(f"{OLED_OK} ({OLED_DRIVER}, {mode})")

            return True

        except Exception as exc:

            _write_status(f"{OLED_FAIL_WIRING} ({exc})")

            return False



    def _refresh_loop(self) -> None:

        if not self._setup_screen():

            return



        while self._running:

            try:

                stats = self._get_live_stats()

                with self._draw_canvas(self._screen) as draw:
                    render_oled_frame(draw, self._screen, stats)

            except Exception:

                pass

            time.sleep(1.0)



    def start(self) -> None:

        self._running = True

        self._thread = threading.Thread(target=self._refresh_loop, daemon=True)

        self._thread.start()



    def stop(self) -> None:

        self._running = False


def probe_i2c_oled() -> dict:
    """Detect whether the OLED responds on I2C (for app error toast)."""
    import subprocess

    addr = f"{OLED_I2C_ADDRESS:02x}"
    info: dict = {
        "ok": False,
        "address": f"0x{addr}",
        "bus": OLED_I2C_BUS,
        "message": "",
    }
    i2c_dev = Path(f"/dev/i2c-{OLED_I2C_BUS}")
    if not i2c_dev.exists():
        info["message"] = "I2C bus not enabled — run setup_oled.sh and reboot"
        return info

    try:
        scan = subprocess.run(
            ["i2cdetect", "-y", str(OLED_I2C_BUS)],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        if addr not in scan.stdout.lower():
            info["message"] = f"No device at 0x{addr} — check wiring (SDA/SCL)"
            return info
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        info["message"] = "Install i2c-tools: sudo apt install i2c-tools"
        return info

    try:
        from luma.core.interface.serial import i2c

        bus = i2c(port=OLED_I2C_BUS, address=OLED_I2C_ADDRESS)
        create_oled_device(bus)
        info["ok"] = True
        info["message"] = OLED_OK
    except ImportError:
        info["message"] = OLED_FAIL_PACKAGES
    except Exception as exc:
        info["message"] = f"{OLED_FAIL_WIRING} ({exc})"
    return info


def prepare_oled() -> dict:
    """Enable I2C / install deps when app turns OLED on."""
    import subprocess as sp

    base = Path(__file__).resolve().parent.parent
    setup_sh = base / "setup_oled.sh"
    result = {"steps": [], "reboot_needed": False, "ok": False}

    if setup_sh.exists():
        try:
            proc = sp.run(["bash", str(setup_sh)], capture_output=True, text=True, timeout=180, check=False)
            out = (proc.stdout or "") + (proc.stderr or "")
            result["steps"].append({"setup_oled.sh": proc.returncode, "detail": out[-400:]})
            if "REBOOT required" in out and not Path(f"/dev/i2c-{OLED_I2C_BUS}").exists():
                result["reboot_needed"] = True
        except (sp.TimeoutExpired, OSError) as exc:
            result["steps"].append({"error": str(exc)})

    if not Path(f"/dev/i2c-{OLED_I2C_BUS}").exists():
        sp.run(["sudo", "modprobe", "i2c-dev"], capture_output=True, timeout=15, check=False)

    for cfg in (Path("/boot/firmware/config.txt"), Path("/boot/config.txt")):
        if cfg.exists() and "dtparam=i2c_arm=on" not in cfg.read_text(encoding="utf-8", errors="ignore"):
            result["reboot_needed"] = True
            break

    result["ok"] = Path(f"/dev/i2c-{OLED_I2C_BUS}").exists()
    return result

