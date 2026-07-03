"""One-click Pi actions — used by Lottery Pi app and pi_tools."""

from __future__ import annotations

import os
import time
import webbrowser
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

import paramiko

from pi_connect import PI_PASSWORD, PI_USER, REMOTE_FILES, connect_ssh, ensure_remote_files_dir, pc_tailscale_ready, connection_mode_from_cfg

ROOT = Path(__file__).resolve().parent
LAST_TS_URL = ROOT / "last_tailscale_url.txt"
SUDO = os.environ.get("LOTTERY_PI_SUDO", PI_PASSWORD)
AUTH_KEY = os.environ.get("LOTTERY_TAILSCALE_AUTHKEY", "")
LogFn = Callable[[str], None]


def _log(fn: Optional[LogFn], msg: str) -> None:
    if fn:
        fn(msg)
    else:
        print(msg)


def ssh_out(client: paramiko.SSHClient, cmd: str, sudo: bool = False, timeout: int = 120) -> str:
    if sudo:
        cmd = f"echo '{SUDO}' | sudo -S bash -c {repr(cmd)}"
    _, stdout, stderr = client.exec_command(cmd, get_pty=True, timeout=timeout)
    return (stdout.read() + stderr.read()).decode(errors="replace")


def sftp_tree(sftp: paramiko.SFTPClient, local: Path, remote: str) -> None:
    if local.is_file():
        sftp.put(str(local), remote)
        return
    try:
        sftp.mkdir(remote)
    except OSError:
        pass
    for item in local.iterdir():
        if item.name in ("__pycache__", ".git", "lottery_pi_app", ".vercel", ".cursor"):
            continue
        dest = f"{remote}/{item.name}"
        if item.is_dir():
            sftp_tree(sftp, item, dest)
        else:
            sftp.put(str(item), dest)


def deploy_to_pi(log: Optional[LogFn] = None) -> tuple[str, str]:
    """Upload miner code and restart services. Returns (host, via)."""
    _log(log, "Connecting (LAN first)…")
    client, host, via = connect_ssh(prefer_lan=True, log=lambda m: _log(log, m))
    sftp = client.open_sftp()
    ssh_out(client, "mkdir -p ~/lottery-miner/systemd ~/.config/systemd/user ~/LotteryPiFiles")
    _log(log, "Uploading…")
    sftp_tree(sftp, ROOT / "lottery_miner", "/home/lotterypi/lottery-miner/lottery_miner")
    for name in [
        "requirements.txt", "health_check.sh", "start_mining.sh", "stop_mining.sh",
        "setup_oled.sh", "setup_neopixel.sh", "setup_tailscale.sh", "pre_start_miner.sh", "pi_tools.py",
        "pi_connect.py", "pi_actions.py", "recover_pi.sh", "fix_wifi.sh",
        "test_hardware.py", "goodnight.sh", "verify_local.py",
    ]:
        p = ROOT / name
        if p.exists():
            sftp.put(str(p), f"/home/lotterypi/lottery-miner/{name}")
    sftp.put(str(ROOT / "systemd" / "lottery-miner.user.service"), "/home/lotterypi/.config/systemd/user/lottery-miner.service")
    sftp.put(str(ROOT / "systemd" / "lottery-neo.service"), "/home/lotterypi/lottery-miner/systemd/lottery-neo.service")

    _log(log, "Installing…")
    ssh_out(client, "pip3 install --user --break-system-packages -r ~/lottery-miner/requirements.txt 2>/dev/null || true")
    ssh_out(client, "sed -i 's/\\r$//' ~/lottery-miner/*.sh 2>/dev/null; chmod +x ~/lottery-miner/*.sh")
    ssh_out(client, "systemctl --user daemon-reload && systemctl --user enable lottery-miner && systemctl --user restart lottery-miner")
    ssh_out(client, "sudo cp ~/lottery-miner/systemd/lottery-neo.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl restart lottery-neo", sudo=True)
    _log(log, f"Done — deployed via {via} ({host})")
    client.close()
    return host, via


def get_tailscale_auth_url(log: Optional[LogFn] = None, open_browser: bool = False) -> Optional[str]:
    """SSH to Pi over LAN, run tailscale up, return the login URL."""
    _log(log, "Connecting to Pi (LAN only — must be at home)…")
    client, host, via = connect_ssh(prefer_lan=True, log=lambda m: _log(log, m))
    _log(log, f"Connected {host} ({via})")
    ssh_out(client, "command -v tailscale || curl -fsSL https://tailscale.com/install.sh | sh", sudo=True)
    ssh_out(client, "sudo systemctl enable --now tailscaled", sudo=True)

    up = "sudo tailscale up --accept-routes --ssh --reset"
    if AUTH_KEY:
        up = f"sudo tailscale up --auth-key={AUTH_KEY} --accept-routes --ssh --reset"

    chan = client.get_transport().open_session()
    chan.settimeout(45)
    chan.exec_command(f"echo '{SUDO}' | {up} 2>&1")
    buf = b""
    deadline = time.time() + 40
    while time.time() < deadline:
        if chan.recv_ready():
            buf += chan.recv(4096)
            if b"https://" in buf:
                break
        elif chan.exit_status_ready():
            buf += chan.recv(65535)
            break
        time.sleep(0.3)

    out = buf.decode(errors="replace")
    auth_url = None
    for line in out.splitlines():
        if "login.tailscale.com" in line:
            for word in line.split():
                if word.startswith("https://"):
                    auth_url = word.strip()
                    break
        if auth_url:
            break

    if auth_url:
        LAST_TS_URL.write_text(auth_url + "\n", encoding="utf-8")
        _log(log, "")
        _log(log, auth_url)
        _log(log, f"Saved to {LAST_TS_URL}")
        if open_browser:
            try:
                webbrowser.open(auth_url)
            except OSError:
                pass
    else:
        _log(log, "No URL returned — Pi may already be logged in:")
        _log(log, ssh_out(client, "tailscale status 2>&1; tailscale ip -4 2>&1").strip())

    client.close()
    return auth_url


def setup_tailscale_on_pi(log: Optional[LogFn] = None, open_browser: bool = True) -> bool:
    """Install Tailscale on Pi. Returns True if Pi gets a 100.x address."""
    _log(log, "Connecting to Pi (must be at home on LAN)…")
    client, host, via = connect_ssh(prefer_lan=True, log=lambda m: _log(log, m))
    _log(log, f"Connected {host} ({via})")
    _log(log, ssh_out(client, "tailscale status 2>&1; tailscale ip -4 2>&1").strip() or "(not yet on Tailscale)")

    ssh_out(client, "command -v tailscale || curl -fsSL https://tailscale.com/install.sh | sh", sudo=True)
    ssh_out(client, "sudo systemctl enable --now tailscaled", sudo=True)

    up = "sudo tailscale up --accept-routes --ssh --reset"
    if AUTH_KEY:
        up = f"sudo tailscale up --auth-key={AUTH_KEY} --accept-routes --ssh --reset"
        _log(log, "Using auth key — no browser click needed.")

    chan = client.get_transport().open_session()
    chan.settimeout(45)
    chan.exec_command(f"echo '{SUDO}' | {up} 2>&1")
    buf = b""
    deadline = time.time() + 40
    while time.time() < deadline:
        if chan.recv_ready():
            buf += chan.recv(4096)
            if b"https://" in buf:
                break
        elif chan.exit_status_ready():
            buf += chan.recv(65535)
            break
        time.sleep(0.3)

    out = buf.decode(errors="replace")
    if out.strip():
        _log(log, out.strip())

    auth_url = None
    for line in out.splitlines():
        if "https://" in line:
            auth_url = line.strip()
            break

    if auth_url and not AUTH_KEY:
        LAST_TS_URL.write_text(auth_url + "\n", encoding="utf-8")
        _log(log, "\n>>> CLICK THIS LINK ONCE (same Tailscale account as this PC):")
        _log(log, auth_url)
        _log(log, f"(saved to {LAST_TS_URL.name})")
        if open_browser:
            try:
                webbrowser.open(auth_url)
            except OSError:
                pass

    _log(log, "Waiting for login (90s)…")
    ok = False
    for _ in range(18):
        time.sleep(5)
        after = ssh_out(client, "tailscale status 2>&1; tailscale ip -4 2>&1")
        if "Logged out" not in after and "100." in after:
            _log(log, "SUCCESS — Pi is on Tailscale!")
            _log(log, after.strip())
            ok = True
            break

    ssh_out(client, "sudo systemctl enable tailscaled", sudo=True)
    client.close()
    if not ok and not AUTH_KEY:
        _log(log, "Still waiting — click the link above, then press Reconnect in the app.")
    return ok


def test_file_transfer(log: Optional[LogFn] = None, *, mode: str = "auto") -> bool:
    """Round-trip a .txt file. Returns True on success."""
    _log(log, "Testing file transfer…")
    client, host, via = connect_ssh(mode=mode)  # type: ignore[arg-type]
    sftp = client.open_sftp()
    ensure_remote_files_dir(sftp)
    ssh_out(client, f"mkdir -p {REMOTE_FILES}")

    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    local = Path.home() / "LotteryPiFiles" / "_test_upload.txt"
    local.parent.mkdir(parents=True, exist_ok=True)
    local.write_text(f"Hello from laptop at {stamp}\n", encoding="utf-8")

    remote = f"{REMOTE_FILES}/_test_upload.txt"
    sftp.put(str(local), remote)
    _log(log, f"Uploaded → {remote}")

    remote_pi = f"{REMOTE_FILES}/_test_from_pi.txt"
    ssh_out(client, f"echo 'Hello from Pi at {stamp}' > {remote_pi}")
    local_down = local.parent / "_test_download.txt"
    sftp.get(remote_pi, str(local_down))
    _log(log, f"Downloaded ← {remote_pi}")

    ok = (
        local.read_text(encoding="utf-8").startswith("Hello from laptop")
        and local_down.read_text(encoding="utf-8").startswith("Hello from Pi")
    )
    _log(log, f"{'OK' if ok else 'FAIL'} — files work via {via}")
    client.close()
    return ok


def send_text_to_pi(text: str, filename: str = "note.txt") -> str:
    """Write text to Pi ~/LotteryPiFiles. Returns remote path."""
    client, _, _ = connect_ssh(prefer_lan=True)
    sftp = client.open_sftp()
    ensure_remote_files_dir(sftp)
    local = Path.home() / "LotteryPiFiles" / filename
    local.parent.mkdir(parents=True, exist_ok=True)
    local.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
    remote = f"{REMOTE_FILES}/{filename}"
    sftp.put(str(local), remote)
    client.close()
    return remote


def fetch_text_from_pi(filename: str = "note.txt") -> str:
    """Read a text file from Pi ~/LotteryPiFiles."""
    client, _, _ = connect_ssh(prefer_lan=True)
    sftp = client.open_sftp()
    local = Path.home() / "LotteryPiFiles" / f"_fetched_{filename}"
    local.parent.mkdir(parents=True, exist_ok=True)
    sftp.get(f"{REMOTE_FILES}/{filename}", str(local))
    client.close()
    return local.read_text(encoding="utf-8")


def restart_miner(log: Optional[LogFn] = None) -> None:
    client, host, via = connect_ssh(mode="auto")
    out = ssh_out(
        client,
        "systemctl --user stop lottery-miner; "
        "pkill -9 -f lottery_miner.miner 2>/dev/null || true; "
        "fuser -k 8765/tcp 2>/dev/null || true; "
        "sleep 3; "
        "systemctl --user start lottery-miner; "
        "sleep 8; "
        "systemctl --user is-active lottery-miner",
    )
    _log(log, f"Miner restart via {via}: {out.strip()}")
    client.close()


def setup_pc_tailscale(log: Optional[LogFn] = None) -> None:
    """Log this PC into Tailscale so Files/SSH work from anywhere."""
    _log(log, "Starting Tailscale on this PC…")
    _log(log, "Sign in with the SAME account as the Pi when the browser opens.")
    try:
        import subprocess

        if os.name == "nt":
            for exe in (
                os.path.expandvars(r"%ProgramFiles%\Tailscale\tailscale.exe"),
                os.path.expandvars(r"%LocalAppData%\Tailscale\tailscale.exe"),
            ):
                if os.path.isfile(exe):
                    try:
                        subprocess.Popen([exe.replace("tailscale.exe", "Tailscale.exe")])
                    except OSError:
                        pass
                    break

        subprocess.run(
            ["tailscale", "up", "--accept-routes"],
            timeout=120,
            check=False,
        )
        time.sleep(4)
        ready, hint = pc_tailscale_ready()
        if ready:
            _log(log, f"PC Tailscale OK — your IP is {hint}")
        else:
            _log(log, hint)
        try:
            st = subprocess.check_output(["tailscale", "status"], timeout=10, text=True)
            _log(log, st.strip()[:600])
        except Exception:
            pass
    except Exception as exc:
        _log(log, f"Failed: {exc}")


def ensure_tailscale_file_transfer(log: Optional[LogFn] = None) -> bool:
    """Prepare Pi for SFTP over Tailscale (folder + tailscale ssh). Returns True if ready."""
    _log(log, "Ensuring Pi is ready for file transfer over Tailscale…")
    client, host, via = connect_ssh(prefer_lan=True, log=lambda m: _log(log, m))
    _log(log, f"Connected {host} ({via})")

    ssh_out(client, f"mkdir -p {REMOTE_FILES} && chmod 755 {REMOTE_FILES}")
    ssh_out(client, "command -v tailscale >/dev/null || curl -fsSL https://tailscale.com/install.sh | sh", sudo=True)
    ssh_out(client, "sudo systemctl enable --now tailscaled", sudo=True)

    up = "sudo tailscale up --accept-routes --ssh"
    if AUTH_KEY:
        up = f"sudo tailscale up --auth-key={AUTH_KEY} --accept-routes --ssh"
    ssh_out(client, up, sudo=True)

    ts_out = ssh_out(client, "tailscale ip -4 2>&1; test -d " + REMOTE_FILES + " && echo FILES_OK").strip()
    _log(log, ts_out)
    ok = "FILES_OK" in ts_out and any(line.startswith("100.") for line in ts_out.splitlines())
    _log(log, "Pi ready for Tailscale file transfer" if ok else "Pi setup incomplete — check Tailscale login")
    client.close()
    return ok
