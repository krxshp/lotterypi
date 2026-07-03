"""
Lottery Pi — desktop control for lotterypi.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

try:
    import paramiko
except ImportError:
    paramiko = None

APP_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(APP_DIR.parent))
from pi_connect import (  # noqa: E402
    API_PORT,
    PI_PASSWORD,
    PI_USER,
    REMOTE_FILES,
    connect_ssh,
    connection_mode_from_cfg,
    ensure_remote_files_dir,
    find_reachable_host,
    host_kind,
    pc_tailscale_ready,
    tailscale_peer_status,
)
from pi_actions import (  # noqa: E402
    deploy_to_pi,
    ensure_tailscale_file_transfer,
    fetch_text_from_pi,
    restart_miner,
    send_text_to_pi,
    setup_pc_tailscale,
    setup_tailscale_on_pi,
    test_file_transfer,
)

CONFIG_FILE = APP_DIR / "lottery_pi_config.json"
LOCAL_FILES = Path.home() / "LotteryPiFiles"
PI_SUDO = os.environ.get("LOTTERY_PI_SUDO", PI_PASSWORD)

# Minimal palette
C = {
    "bg": "#09090b",
    "surface": "#131316",
    "surface2": "#1a1a1f",
    "border": "#27272a",
    "text": "#fafafa",
    "muted": "#71717a",
    "accent": "#f7931a",
    "green": "#22c55e",
    "red": "#ef4444",
    "blue": "#3b82f6",
    "purple": "#a855f7",
}

HELP_TEXT = """Lottery Pi — almost everything is a button.

DAILY USE
  • Mining / OLED / LEDs — top pills.
  • Files tab — send notes, upload, download (no terminal needed).
  • Setup tab — deploy, Tailscale, file test (one click each).

AT HOME
  • App auto-connects over LAN. No Tailscale needed day-to-day.

AWAY FROM HOME (Tailscale SSH only)
  • Setup → PC Tailscale — sign in on this laptop (once).
  • Setup → Tailscale only — app never uses home Wi‑Fi, only Tailscale SSH.
  • Setup → Test files (Tailscale) — verify upload/download over Tailscale.
  • Setup → Fix Tailscale on Pi — once while at home.

Folders:  ~/LotteryPiFiles  on laptop and Pi.
"""


def load_config() -> dict:
    if CONFIG_FILE.exists():
        try:
            return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {"host": "", "connection_mode": "auto", "prefer_lan": True}


def save_config(cfg: dict) -> None:
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def resolve_pi_host(cfg: dict) -> tuple[str, str]:
    """Pick best host for miner API."""
    mode = connection_mode_from_cfg(cfg)
    if cfg.get("host"):
        h = cfg["host"]
        if mode == "tailscale" and host_kind(h) == "LAN":
            cfg["host"] = ""
        else:
            return h, host_kind(h)
    host, via = find_reachable_host(mode=mode, need_ssh=False)
    if host:
        return host, via
    from pi_connect import all_hosts

    for h in all_hosts(mode=mode):
        try:
            with urllib.request.urlopen(f"http://{h}:{API_PORT}/status.json", timeout=2) as r:
                if r.status == 200:
                    return h, host_kind(h)
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    if mode == "tailscale":
        ts_ip, _, _ = tailscale_peer_status()
        return (ts_ip or "lotterypi"), "Tailscale"
    return "192.168.1.93", "LAN"


def api_post(host: str, path: str, body: dict, timeout: int = 30) -> dict:
    data = json.dumps(body).encode()
    req = urllib.request.Request(
        f"http://{host}:{API_PORT}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def api_get(host: str, path: str, timeout: int = 8) -> dict:
    with urllib.request.urlopen(f"http://{host}:{API_PORT}{path}", timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def ssh_run(ssh: paramiko.SSHClient, cmd: str, timeout: int = 120) -> str:
    _, stdout, stderr = ssh.exec_command(cmd, get_pty=True, timeout=timeout)
    return (stdout.read() + stderr.read()).decode(errors="replace")


class PillButton(tk.Frame):
    """Minimal toggle pill."""

    def __init__(
        self,
        parent: tk.Misc,
        label: str,
        command,
        off_color: str = C["surface2"],
        on_color: str = C["accent"],
        **kw,
    ) -> None:
        super().__init__(parent, bg=C["bg"], **kw)
        self._on = False
        self._command = command
        self._off_color = off_color
        self._on_color = on_color
        self.btn = tk.Label(
            self,
            text=label,
            font=("Segoe UI", 10),
            fg=C["muted"],
            bg=off_color,
            padx=16,
            pady=8,
            cursor="hand2",
        )
        self.btn.pack()
        self.btn.bind("<Button-1>", lambda _e: self._command())

    def set_on(self, on: bool, label: str) -> None:
        self._on = on
        self.btn.config(
            text=label,
            fg=C["text"] if on else C["muted"],
            bg=self._on_color if on else self._off_color,
        )


class StatCard(tk.Frame):
    """Single metric card."""

    def __init__(self, parent: tk.Misc, title: str, **kw) -> None:
        super().__init__(parent, bg=C["surface"], highlightbackground=C["border"], highlightthickness=1, **kw)
        tk.Label(self, text=title, font=("Segoe UI", 9), fg=C["muted"], bg=C["surface"]).pack(anchor=tk.W, padx=14, pady=(12, 0))
        self.value = tk.Label(self, text="—", font=("Segoe UI", 22, "bold"), fg=C["text"], bg=C["surface"])
        self.value.pack(anchor=tk.W, padx=14, pady=(2, 12))

    def set(self, text: str, color: str | None = None) -> None:
        self.value.config(text=text, fg=color or C["text"])


class LotteryPiApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Lottery Pi")
        self.geometry("920x640")
        self.minsize(780, 520)
        self.configure(bg=C["bg"])

        self.cfg = load_config()
        self.host = ""
        self.via = ""
        self.ssh: paramiko.SSHClient | None = None
        self.sftp: paramiko.SFTPClient | None = None
        self._shell = None
        self._shell_reader_running = False
        self.remote_path = REMOTE_FILES
        self._toast_after = None
        self._poll_after = None
        self._last_status: dict = {}
        self._connecting = False
        self._action_running = False

        LOCAL_FILES.mkdir(parents=True, exist_ok=True)
        icon = APP_DIR / "assets" / "bitcoin.ico"
        if icon.exists():
            self.iconbitmap(str(icon))

        self._style_notebook()
        self._build_ui()
        threading.Thread(target=self._connect_flow, daemon=True).start()

    def _style_notebook(self) -> None:
        s = ttk.Style()
        s.theme_use("clam")
        s.configure("TNotebook", background=C["bg"], borderwidth=0)
        s.configure("TNotebook.Tab", background=C["surface"], foreground=C["muted"], padding=[14, 8], font=("Segoe UI", 10))
        s.map("TNotebook.Tab", background=[("selected", C["surface2"])], foreground=[("selected", C["text"])])
        s.configure("Treeview", background=C["surface"], fieldbackground=C["surface"], foreground=C["text"], borderwidth=0, rowheight=28)
        s.configure("Treeview.Heading", background=C["surface2"], foreground=C["muted"], relief="flat")
        s.map("Treeview", background=[("selected", C["border"])])

    def _build_ui(self) -> None:
        # Header
        header = tk.Frame(self, bg=C["surface"], pady=14, padx=20)
        header.pack(fill=tk.X)
        left = tk.Frame(header, bg=C["surface"])
        left.pack(side=tk.LEFT)
        tk.Label(left, text="Lottery Pi", font=("Segoe UI", 16, "bold"), fg=C["accent"], bg=C["surface"]).pack(side=tk.LEFT)
        self.dot = tk.Label(left, text="●", font=("Segoe UI", 10), fg=C["muted"], bg=C["surface"])
        self.dot.pack(side=tk.LEFT, padx=(10, 4))
        self.conn_label = tk.Label(left, text="Connecting…", font=("Segoe UI", 10), fg=C["muted"], bg=C["surface"])
        self.conn_label.pack(side=tk.LEFT)

        right = tk.Frame(header, bg=C["surface"])
        right.pack(side=tk.RIGHT)
        tk.Button(
            right, text="Reconnect", command=self._reconnect, font=("Segoe UI", 9),
            fg=C["text"], bg=C["surface2"], activebackground=C["border"],
            relief=tk.FLAT, padx=12, pady=4, cursor="hand2",
        ).pack(side=tk.RIGHT, padx=(6, 0))

        self.toast = tk.Label(self, text="", fg=C["text"], bg=C["red"], font=("Segoe UI", 9), padx=10, pady=5)

        # Controls
        ctrl = tk.Frame(self, bg=C["bg"], pady=12, padx=20)
        ctrl.pack(fill=tk.X)
        self.pill_mine = PillButton(ctrl, "Mining", self.toggle_mining, on_color="#166534")
        self.pill_mine.pack(side=tk.LEFT, padx=(0, 8))
        self.pill_oled = PillButton(ctrl, "OLED", self.toggle_oled, on_color="#9a3412")
        self.pill_oled.pack(side=tk.LEFT, padx=(0, 8))
        self.pill_leds = PillButton(ctrl, "LEDs", self.toggle_neo, on_color="#581c87")
        self.pill_leds.pack(side=tk.LEFT, padx=(0, 8))
        tk.Button(
            ctrl, text="All off", command=self.all_off, font=("Segoe UI", 9),
            fg=C["muted"], bg=C["surface2"], relief=tk.FLAT, padx=12, pady=8, cursor="hand2",
        ).pack(side=tk.LEFT, padx=(0, 8))

        quick = tk.Frame(ctrl, bg=C["bg"])
        quick.pack(side=tk.RIGHT)
        for txt, cmd in [("Setup", lambda: self.notebook.select(3)), ("Health", self.run_health), ("Reboot", self.reboot_pi)]:
            tk.Button(
                quick, text=txt, command=cmd, font=("Segoe UI", 9),
                fg=C["muted"], bg=C["surface2"], relief=tk.FLAT, padx=10, pady=6, cursor="hand2",
            ).pack(side=tk.LEFT, padx=3)

        # Stat cards
        cards = tk.Frame(self, bg=C["bg"], padx=20)
        cards.pack(fill=tk.X, pady=(0, 8))
        for i in range(4):
            cards.columnconfigure(i, weight=1)
        self.card_speed = StatCard(cards, "Hash rate")
        self.card_speed.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.card_temp = StatCard(cards, "CPU temp")
        self.card_temp.grid(row=0, column=1, sticky="nsew", padx=6)
        self.card_tickets = StatCard(cards, "All-time tickets")
        self.card_tickets.grid(row=0, column=2, sticky="nsew", padx=6)
        self.card_shares = StatCard(cards, "Pool shares")
        self.card_shares.grid(row=0, column=3, sticky="nsew", padx=(6, 0))

        # Tabs
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=20, pady=(4, 16))
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

        home = tk.Frame(self.notebook, bg=C["bg"])
        self.notebook.add(home, text="Overview")
        self.status_line = tk.Label(home, text="", font=("Segoe UI", 10), fg=C["muted"], bg=C["bg"], anchor=tk.W, justify=tk.LEFT)
        self.status_line.pack(fill=tk.X, padx=4, pady=8)
        self.detail = tk.Label(home, text="", font=("Segoe UI", 9), fg=C["muted"], bg=C["surface"],
                               anchor=tk.W, justify=tk.LEFT, padx=14, pady=12)
        self.detail.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)

        term = tk.Frame(self.notebook, bg=C["bg"])
        self.notebook.add(term, text="Terminal")
        tquick = tk.Frame(term, bg=C["bg"])
        tquick.pack(fill=tk.X, pady=(8, 0))
        for label, cmd in [
            ("Miner status", "systemctl --user status lottery-miner --no-pager | head -12"),
            ("Temperature", "vcgencmd measure_temp"),
            ("Tailscale", "tailscale status 2>&1 | head -8"),
            ("Disk", "df -h / /home"),
        ]:
            tk.Button(
                tquick, text=label,
                command=lambda c=cmd: self._run_terminal_cmd(c),
                font=("Segoe UI", 8), fg=C["muted"], bg=C["surface2"],
                relief=tk.FLAT, padx=8, pady=3, cursor="hand2",
            ).pack(side=tk.LEFT, padx=2)
        self.term_out = scrolledtext.ScrolledText(
            term, font=("Cascadia Mono", 10), bg="#050506", fg=C["green"],
            insertbackground=C["green"], relief=tk.FLAT, padx=10, pady=10, state=tk.DISABLED,
        )
        self.term_out.pack(fill=tk.BOTH, expand=True, pady=(8, 4))
        trow = tk.Frame(term, bg=C["bg"])
        trow.pack(fill=tk.X, pady=(0, 8))
        self.term_in = tk.Entry(trow, font=("Cascadia Mono", 10), bg=C["surface2"], fg=C["text"],
                                insertbackground=C["text"], relief=tk.FLAT, state=tk.DISABLED)
        self.term_in.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=6, padx=(0, 8))
        self.term_in.bind("<Return>", self._term_send)
        self.btn_send = tk.Button(trow, text="Send", command=self._term_send, font=("Segoe UI", 9),
                                  fg=C["text"], bg=C["green"], relief=tk.FLAT, padx=14, state=tk.DISABLED)
        self.btn_send.pack(side=tk.RIGHT)

        files = tk.Frame(self.notebook, bg=C["bg"])
        self.notebook.add(files, text="Files")
        fbar = tk.Frame(files, bg=C["bg"])
        fbar.pack(fill=tk.X, pady=8)
        self.path_var = tk.StringVar(value=self.remote_path)
        tk.Entry(fbar, textvariable=self.path_var, font=("Segoe UI", 9), bg=C["surface2"], fg=C["text"],
                 insertbackground=C["text"], relief=tk.FLAT).pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=4, padx=(0, 6))
        for txt, cmd in [("Go", self._go_remote_path), ("Up", self._remote_up), ("USB", self.list_drives)]:
            tk.Button(fbar, text=txt, command=cmd, font=("Segoe UI", 9), fg=C["muted"],
                      bg=C["surface2"], relief=tk.FLAT, padx=10, pady=4).pack(side=tk.LEFT, padx=2)
        tk.Button(fbar, text="Download", command=self.download_selected, font=("Segoe UI", 9), fg=C["text"],
                  bg=C["green"], relief=tk.FLAT, padx=10, pady=4).pack(side=tk.RIGHT, padx=(4, 0))
        tk.Button(fbar, text="Upload", command=self.upload_to_pi, font=("Segoe UI", 9), fg=C["text"],
                  bg=C["blue"], relief=tk.FLAT, padx=10, pady=4).pack(side=tk.RIGHT)
        tk.Button(fbar, text="Refresh", command=self.refresh_remote_list, font=("Segoe UI", 9), fg=C["muted"],
                  bg=C["surface2"], relief=tk.FLAT, padx=10, pady=4).pack(side=tk.RIGHT, padx=(0, 4))
        tk.Button(fbar, text="Laptop folder", command=self.open_local_folder, font=("Segoe UI", 9), fg=C["muted"],
                  bg=C["surface2"], relief=tk.FLAT, padx=10, pady=4).pack(side=tk.RIGHT, padx=(0, 4))
        tk.Button(fbar, text="Pi folder", command=self.go_files_folder, font=("Segoe UI", 9), fg=C["muted"],
                  bg=C["surface2"], relief=tk.FLAT, padx=10, pady=4).pack(side=tk.RIGHT, padx=(0, 4))

        lf = tk.Frame(files, bg=C["bg"])
        lf.pack(fill=tk.BOTH, expand=True)
        cols = ("name", "kind", "size")
        self.file_tree = ttk.Treeview(lf, columns=cols, show="headings", height=12)
        self.file_tree.heading("name", text="Name")
        self.file_tree.heading("kind", text="Type")
        self.file_tree.heading("size", text="Size")
        self.file_tree.column("name", width=320)
        self.file_tree.column("kind", width=70)
        self.file_tree.column("size", width=80)
        self.file_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb = ttk.Scrollbar(lf, orient=tk.VERTICAL, command=self.file_tree.yview)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.file_tree.configure(yscrollcommand=sb.set)
        self.file_tree.bind("<Double-1>", self._on_file_double_click)
        self.files_status = tk.Label(files, text=str(LOCAL_FILES), font=("Segoe UI", 8), fg=C["muted"], bg=C["bg"], anchor=tk.W)
        self.files_status.pack(fill=tk.X, pady=(6, 0))

        note_bar = tk.LabelFrame(files, text=" Quick note (.txt — no file picker) ", font=("Segoe UI", 9),
                                 fg=C["muted"], bg=C["bg"], labelanchor=tk.NW)
        note_bar.pack(fill=tk.X, pady=(8, 0))
        self.note_text = tk.Text(note_bar, height=3, font=("Segoe UI", 10), bg=C["surface2"], fg=C["text"],
                                 insertbackground=C["text"], relief=tk.FLAT, padx=8, pady=6)
        self.note_text.pack(fill=tk.X, padx=8, pady=(4, 0))
        nbtns = tk.Frame(note_bar, bg=C["bg"])
        nbtns.pack(fill=tk.X, padx=8, pady=6)
        tk.Button(nbtns, text="Send to Pi", command=self.send_note_to_pi, font=("Segoe UI", 9),
                  fg=C["text"], bg=C["blue"], relief=tk.FLAT, padx=12, pady=4).pack(side=tk.LEFT, padx=(0, 6))
        tk.Button(nbtns, text="Get from Pi", command=self.get_note_from_pi, font=("Segoe UI", 9),
                  fg=C["text"], bg=C["surface2"], relief=tk.FLAT, padx=12, pady=4).pack(side=tk.LEFT, padx=(0, 6))
        tk.Button(nbtns, text="Test transfer", command=self.run_file_test, font=("Segoe UI", 9),
                  fg=C["text"], bg=C["green"], relief=tk.FLAT, padx=12, pady=4).pack(side=tk.LEFT)

        setup_tab = tk.Frame(self.notebook, bg=C["bg"])
        self.notebook.add(setup_tab, text="Setup")
        sbar = tk.Frame(setup_tab, bg=C["bg"])
        sbar.pack(fill=tk.X, pady=8)
        setup_buttons = [
            ("Deploy to Pi", self.run_deploy, C["accent"]),
            ("Fix Tailscale on Pi", self.run_tailscale_setup, C["purple"]),
            ("PC Tailscale", self.run_pc_tailscale, C["surface2"]),
            ("Tailscale only", self.run_tailscale_only_mode, C["purple"]),
            ("Test files (Tailscale)", self.run_file_test_tailscale, C["green"]),
            ("Prep files (Tailscale)", self.run_prep_tailscale_files, C["purple"]),
            ("Test files", self.run_file_test, C["green"]),
            ("Restart miner", self.run_restart_miner, C["blue"]),
            ("Reconnect", self._reconnect, C["surface2"]),
        ]
        for i, (label, cmd, bg) in enumerate(setup_buttons):
            tk.Button(
                sbar, text=label, command=cmd, font=("Segoe UI", 9),
                fg=C["text"], bg=bg, relief=tk.FLAT, padx=14, pady=8, cursor="hand2",
            ).grid(row=i // 3, column=i % 3, padx=4, pady=4, sticky="ew")
        for c in range(3):
            sbar.columnconfigure(c, weight=1)
        tk.Label(setup_tab, text="Log", font=("Segoe UI", 9), fg=C["muted"], bg=C["bg"], anchor=tk.W).pack(fill=tk.X, padx=4)
        self.setup_log = scrolledtext.ScrolledText(
            setup_tab, font=("Cascadia Mono", 9), bg=C["surface"], fg=C["text"],
            relief=tk.FLAT, padx=10, pady=10, height=14, state=tk.DISABLED,
        )
        self.setup_log.pack(fill=tk.BOTH, expand=True, padx=4, pady=(0, 8))

        help_tab = tk.Frame(self.notebook, bg=C["bg"])
        self.notebook.add(help_tab, text="Help")
        help_text = scrolledtext.ScrolledText(
            help_tab, font=("Segoe UI", 10), bg=C["surface"], fg=C["text"],
            relief=tk.FLAT, padx=16, pady=16, wrap=tk.WORD, height=16,
        )
        help_text.pack(fill=tk.BOTH, expand=True, padx=4, pady=8)
        help_text.insert(tk.END, HELP_TEXT)
        help_text.config(state=tk.DISABLED)

    def _setup_log_append(self, text: str) -> None:
        self.setup_log.config(state=tk.NORMAL)
        self.setup_log.insert(tk.END, text + "\n")
        self.setup_log.see(tk.END)
        self.setup_log.config(state=tk.DISABLED)

    def _run_action(self, title: str, fn, ok_msg: str = "") -> None:
        if getattr(self, "_action_running", False):
            self.show_toast("Already running…")
            return
        self.notebook.select(3)
        self._setup_log_append(f"--- {title} ---")

        def worker() -> None:
            self._action_running = True
            try:
                def log(msg: str) -> None:
                    self.after(0, lambda m=msg: self._setup_log_append(m))
                result = fn(log)
                if ok_msg:
                    self.after(0, lambda: self.show_toast(ok_msg, ok=True))
                if title.startswith("Fix Tailscale") and result:
                    self.after(0, self._reconnect)
                if title == "Deploy to Pi":
                    self.after(0, self._reconnect)
            except Exception as exc:
                self.after(0, lambda: self._setup_log_append(f"ERROR: {exc}"))
                self.after(0, lambda: self.show_toast(str(exc)[:80]))
            finally:
                self._action_running = False

        threading.Thread(target=worker, daemon=True).start()

    def run_deploy(self) -> None:
        self._run_action("Deploy to Pi", lambda log: deploy_to_pi(log), "Deployed")

    def run_tailscale_setup(self) -> None:
        self._run_action(
            "Fix Tailscale on Pi",
            lambda log: setup_tailscale_on_pi(log, open_browser=True),
            "Tailscale ready — reconnecting",
        )

    def run_file_test(self) -> None:
        def do_test(log):
            ok = test_file_transfer(log, mode="auto")
            if not ok:
                raise RuntimeError("File test failed")
            return ok
        self._run_action("Test files", do_test, "File transfer OK")

    def run_file_test_tailscale(self) -> None:
        def do_test(log):
            ok = test_file_transfer(log, mode="tailscale")
            if not ok:
                raise RuntimeError("Tailscale file test failed")
            return ok
        self._run_action("Test files (Tailscale)", do_test, "Tailscale file transfer OK")

    def run_tailscale_only_mode(self) -> None:
        self.cfg["connection_mode"] = "tailscale"
        self.cfg["prefer_lan"] = False
        self.cfg["host"] = ""
        save_config(self.cfg)
        self.show_toast("Tailscale-only mode — reconnecting…", ok=True)
        self._reconnect()

    def run_restart_miner(self) -> None:
        self._run_action("Restart miner", restart_miner, "Miner restarted")
        self.after(3000, self.refresh_status)

    def run_pc_tailscale(self) -> None:
        self._run_action("PC Tailscale", setup_pc_tailscale, "Check browser to sign in")

    def run_prep_tailscale_files(self) -> None:
        def do_prep(log):
            if not ensure_tailscale_file_transfer(log):
                raise RuntimeError("Pi file-transfer prep failed")
        self._run_action("Prep files (Tailscale)", do_prep, "Pi ready for Files over Tailscale")

    def _on_tab_changed(self, _evt=None) -> None:
        try:
            if self.notebook.index(self.notebook.select()) == 2:
                self.after(100, self._files_tab_opened)
        except tk.TclError:
            pass

    def _files_tab_opened(self) -> None:
        if not self.sftp:
            self._try_reconnect_for_files()
        self.refresh_remote_list()

    def _ensure_sftp(self) -> bool:
        if self.sftp:
            return True
        return self._try_reconnect_for_files()

    def _sftp_call(self, action, fail_msg: str = "File transfer failed") -> bool:
        """Run an SFTP action; reconnect once on failure."""
        if not self._ensure_sftp():
            return False
        try:
            action()
            return True
        except Exception as first:
            if not self._try_reconnect_for_files():
                self.show_toast(f"{fail_msg}: {first}"[:80])
                return False
            try:
                action()
                return True
            except Exception as second:
                self.show_toast(f"{fail_msg}: {second}"[:80])
                return False

    def send_note_to_pi(self) -> None:
        text = self.note_text.get("1.0", tk.END).strip()
        if not text:
            self.show_toast("Type a note first")
            return

        def worker() -> None:
            try:
                remote = send_text_to_pi(text, "note.txt")
                self.after(0, lambda: self.show_toast(f"Sent → {remote}", ok=True))
                self.after(0, self.refresh_remote_list)
            except Exception as exc:
                self.after(0, lambda: self.show_toast(str(exc)[:80]))

        self.show_toast("Sending…")
        threading.Thread(target=worker, daemon=True).start()

    def get_note_from_pi(self) -> None:
        def worker() -> None:
            try:
                text = fetch_text_from_pi("note.txt")
                self.after(0, lambda: (self.note_text.delete("1.0", tk.END), self.note_text.insert("1.0", text)))
                self.after(0, lambda: self.show_toast("Got note.txt from Pi", ok=True))
            except Exception as exc:
                self.after(0, lambda: self.show_toast(str(exc)[:80]))

        threading.Thread(target=worker, daemon=True).start()

    def _run_terminal_cmd(self, cmd: str) -> None:
        if not self.ssh:
            self.show_toast("Not connected")
            return
        self._term_append(f"\n$ {cmd}\n")
        threading.Thread(
            target=lambda: self.after(0, lambda: self._term_append(ssh_run(self.ssh, cmd, 60))),
            daemon=True,
        ).start()

    def _set_connection(self, state: str, color: str, detail: str) -> None:
        self.dot.config(fg=color)
        self.conn_label.config(text=detail, fg=C["muted"] if state != "ok" else C["text"])

    def _reconnect(self) -> None:
        if self._connecting:
            return
        threading.Thread(target=self._connect_flow, daemon=True).start()

    def _connect_flow(self) -> None:
        if self._connecting:
            return
        self._connecting = True
        self.after(0, lambda: self._set_connection("wait", C["accent"], "Connecting…"))

        mode = connection_mode_from_cfg(self.cfg)
        self.host, self.via = resolve_pi_host(self.cfg)
        self.cfg["host"] = self.host
        save_config(self.cfg)

        ts_ip, ts_online, _ = tailscale_peer_status()
        pc_ok, pc_hint = pc_tailscale_ready()
        ts_note = ""
        if mode == "tailscale":
            ts_note = " · Tailscale-only"
        if ts_online and pc_ok:
            ts_note += " · Tailscale ok"
        elif mode == "tailscale" and not pc_ok:
            ts_note += f" · {pc_hint[:35]}"
        elif ts_ip and not ts_online:
            ts_note += " · Pi offline on Tailscale"

        if paramiko:
            try:
                if self.ssh:
                    try:
                        self._shell_reader_running = False
                        self.ssh.close()
                    except OSError:
                        pass
                client, host, via = connect_ssh(mode=mode)
                self.ssh = client
                self.host = host
                self.via = via
                self.sftp = client.open_sftp()
                ensure_remote_files_dir(self.sftp)
                self.remote_path = REMOTE_FILES
                self.after(0, self._start_interactive_shell)
                self.after(0, lambda: self._set_connection("ok", C["green"], f"{host} · {via}{ts_note}"))
                self.after(0, self.refresh_remote_list)
            except Exception as exc:
                self.after(0, lambda: self._set_connection("err", C["red"], f"Offline{ts_note}"))
                away_hint = pc_hint if not pc_ok else "Check Pi is powered on."
                self.after(0, lambda: self.show_toast(f"{str(exc)[:50]} — {away_hint}"))
        else:
            self.after(0, lambda: self._set_connection("ok", C["green"], self.host))

        self.after(0, self.refresh_status)
        self._connecting = False
        self._schedule_poll()

    def _start_interactive_shell(self) -> None:
        if not self.ssh:
            return
        try:
            self._shell = self.ssh.invoke_shell(width=120, height=40)
            self._shell.settimeout(0.0)
            self._shell_reader_running = True
            self.term_in.config(state=tk.NORMAL)
            self.btn_send.config(state=tk.NORMAL)
            self._term_append(f"\n$ connected to {PI_USER}@{self.host}\n")
            threading.Thread(target=self._shell_reader_loop, daemon=True).start()
        except Exception as exc:
            self.show_toast(str(exc))

    def _shell_reader_loop(self) -> None:
        while self._shell_reader_running and self._shell:
            try:
                if self._shell.recv_ready():
                    data = self._shell.recv(65535).decode(errors="replace")
                    if data:
                        self.after(0, lambda d=data: self._term_append(d))
                else:
                    time.sleep(0.05)
            except (OSError, EOFError):
                break

    def _term_append(self, text: str) -> None:
        self.term_out.config(state=tk.NORMAL)
        self.term_out.insert(tk.END, text)
        self.term_out.see(tk.END)
        self.term_out.config(state=tk.DISABLED)

    def _schedule_poll(self) -> None:
        if self._poll_after:
            self.after_cancel(self._poll_after)
        self._poll_after = self.after(3000, self._poll_tick)

    def _poll_tick(self) -> None:
        self.refresh_status(silent=True)
        self._schedule_poll()

    def show_toast(self, msg: str, ms: int = 5000, ok: bool = False) -> None:
        if not msg:
            self.toast.place_forget()
            return
        self.toast.config(text=msg[:100], bg=C["green"] if ok else C["red"])
        self.toast.place(relx=1.0, x=-12, y=12, anchor="ne")
        if self._toast_after:
            self.after_cancel(self._toast_after)
        self._toast_after = self.after(ms, lambda: self.toast.place_forget())

    def refresh_status(self, silent: bool = False) -> None:
        if not self.host:
            return
        try:
            d = api_get(self.host, "/status.json")
            self._last_status = d
        except Exception as exc:
            if not silent:
                self.show_toast(str(exc))
            self.after(0, lambda: self._set_connection("err", C["red"], "Pi unreachable"))
            return

        hps = d.get("hashes_per_second", 0) / 1000
        temp = float(d.get("cpu_temp_c", 0))
        temp_color = C["green"] if temp < 70 else (C["accent"] if temp < 80 else C["red"])
        paused = d.get("mining_paused", False)
        mining = d.get("running") and not paused

        self.card_speed.set(f"{hps:.1f} kH/s", C["accent"] if mining else C["muted"])
        self.card_temp.set(f"{temp:.0f}°C", temp_color)
        self.card_tickets.set(f"{int(d.get('total_hashes', 0)):,}")
        self.card_shares.set(str(d.get("pool_shares_accepted", 0)))

        state = "Mining" if mining else ("Paused" if paused else "Stopped")
        pwm = int(float(d.get("thermal_pwm_duty") or 1) * 100)
        self.status_line.config(
            text=f"{state}  ·  {d.get('worker_count', 0)} cores  ·  pool {'ok' if d.get('pool_authorized') else 'waiting'}"
        )

        uptime = d.get("uptime_seconds", 0)
        h, r = divmod(int(uptime), 3600)
        m, s = divmod(r, 60)
        lines = [
            f"Version {d.get('version', '?')}  ·  {d.get('hostname', 'lotterypi')}",
            f"Uptime {h}h {m}m {s}s  ·  PWM {pwm}%  ·  Throttled: {'yes' if d.get('temp_throttled') else 'no'}",
            f"Pool {d.get('pool_user', '-')}  ·  {d.get('pool_host', '')}",
            f"Jar estimate ${float(d.get('collector_jar_usd', 0)):.8f}",
            d.get("message", ""),
        ]
        self.detail.config(text="\n".join(lines))

        self.pill_mine.set_on(mining, "Mining" if mining else ("Paused" if paused else "Start"))
        self.pill_oled.set_on(d.get("oled_enabled"), "OLED on" if d.get("oled_enabled") else "OLED")
        self.pill_leds.set_on(d.get("neo_enabled"), "LEDs on" if d.get("neo_enabled") else "LEDs")

    def toggle_mining(self) -> None:
        try:
            d = self._last_status or api_get(self.host, "/status.json")
            action = "resume" if d.get("mining_paused") else "pause"
            api_post(self.host, "/control/mining", {"action": action})
            self.refresh_status()
            self.show_toast("Mining resumed" if action == "resume" else "Mining paused", ok=True)
        except Exception as exc:
            self.show_toast(str(exc))

    def toggle_oled(self) -> None:
        try:
            d = self._last_status or api_get(self.host, "/status.json")
            turning_on = not d.get("oled_enabled")
            if turning_on and self.ssh:
                self.show_toast("Setting up OLED…")
                threading.Thread(
                    target=lambda: ssh_run(self.ssh, f"echo '{PI_SUDO}' | sudo -S bash ~/lottery-miner/setup_oled.sh 2>&1 | tail -3", 180),
                    daemon=True,
                ).start()
            action = "off" if d.get("oled_enabled") else "on"
            r = api_post(self.host, "/control/oled", {"action": action}, timeout=120)
            if not r.get("ok") and r.get("error"):
                self.show_toast(r.get("error", "OLED not detected"))
            elif turning_on and r.get("setup", {}).get("reboot_needed"):
                self.show_toast("Reboot Pi once if screen fails")
            else:
                self.show_toast("OLED on" if action == "on" and r.get("ok") else "OLED off", ok=r.get("ok", True))
            self.refresh_status()
        except Exception as exc:
            self.show_toast(str(exc))

    def toggle_neo(self) -> None:
        try:
            d = self._last_status or api_get(self.host, "/status.json")
            turning_on = not d.get("neo_enabled")
            if turning_on and self.ssh:
                def setup() -> None:
                    ssh_run(self.ssh, f"echo '{PI_SUDO}' | sudo -S bash ~/lottery-miner/setup_neopixel.sh 2>&1 | tail -2", 120)
                    ssh_run(self.ssh, "sudo systemctl restart lottery-neo 2>/dev/null || true", 30)
                threading.Thread(target=setup, daemon=True).start()
            action = "off" if d.get("neo_enabled") else "on"
            api_post(self.host, "/control/neo", {"action": action})
            self.show_toast("LEDs on" if action == "on" else "LEDs off", ok=True)
            self.refresh_status()
        except Exception as exc:
            self.show_toast(str(exc))

    def all_off(self) -> None:
        try:
            api_post(self.host, "/control/oled", {"action": "off"})
            api_post(self.host, "/control/neo", {"action": "off"})
            self.refresh_status()
            self.show_toast("OLED and LEDs off", ok=True)
        except Exception as exc:
            self.show_toast(str(exc))

    def run_health(self) -> None:
        if not self.ssh:
            self.show_toast("Not connected")
            return
        self.notebook.select(1)
        self._term_append("\n$ bash ~/lottery-miner/health_check.sh\n")
        threading.Thread(
            target=lambda: self.after(0, lambda: self._term_append(ssh_run(self.ssh, "bash ~/lottery-miner/health_check.sh", 60))),
            daemon=True,
        ).start()

    def reboot_pi(self) -> None:
        if not self.ssh:
            self.show_toast("Not connected")
            return
        if not messagebox.askyesno("Reboot Pi", "Reboot lotterypi now?"):
            return
        threading.Thread(
            target=lambda: ssh_run(self.ssh, f"echo '{PI_SUDO}' | sudo -S reboot", 10),
            daemon=True,
        ).start()
        self.show_toast("Rebooting…", ok=True)
        self._set_connection("wait", C["accent"], "Rebooting…")

    def _term_send(self, _evt=None) -> None:
        if not self._shell:
            self.show_toast("Terminal not ready")
            return
        cmd = self.term_in.get()
        if not cmd:
            return
        self.term_in.delete(0, tk.END)
        try:
            self._shell.send(cmd + "\n")
        except OSError as exc:
            self.show_toast(str(exc))

    def _go_remote_path(self) -> None:
        self.remote_path = self.path_var.get().strip() or "/home/lotterypi"
        self.refresh_remote_list()

    def _remote_up(self) -> None:
        p = Path(self.remote_path)
        self.remote_path = str(p.parent) if p.parent != p else "/"
        self.path_var.set(self.remote_path)
        self.refresh_remote_list()

    def refresh_remote_list(self) -> None:
        if not self._ensure_sftp():
            self.files_status.config(
                text=f"Not connected — Setup → Reconnect  ·  Laptop: {LOCAL_FILES}",
            )
            return
        self.path_var.set(self.remote_path)
        for row in self.file_tree.get_children():
            self.file_tree.delete(row)

        def load_listing() -> None:
            for name in sorted(self.sftp.listdir(self.remote_path)):
                full = f"{self.remote_path.rstrip('/')}/{name}"
                try:
                    st = self.sftp.stat(full)
                    kind = "folder" if stat.S_ISDIR(st.st_mode) else "file"
                    size = "" if kind == "folder" else self._fmt_size(st.st_size)
                    self.file_tree.insert("", tk.END, values=(name, kind, size), tags=(full, kind))
                except OSError:
                    self.file_tree.insert("", tk.END, values=(name, "?", ""), tags=(full, "?"))
            self.files_status.config(text=f"Pi: {self.remote_path}  ·  Laptop: {LOCAL_FILES}")

        if not self._sftp_call(load_listing, "Could not list Pi files"):
            self.files_status.config(text=f"Pi folder unavailable  ·  Laptop: {LOCAL_FILES}")

    def _on_file_double_click(self, _evt) -> None:
        sel = self.file_tree.selection()
        if not sel:
            return
        tags = self.file_tree.item(sel[0], "tags")
        if len(tags) >= 2 and tags[1] == "folder":
            self.remote_path = tags[0]
            self.refresh_remote_list()
        elif len(tags) >= 2 and tags[1] == "file":
            self.file_tree.selection_set(sel[0])
            self.download_selected()

    def _selected_remote_path(self) -> str | None:
        sel = self.file_tree.selection()
        if not sel:
            self.show_toast("Select a file")
            return None
        tags = self.file_tree.item(sel[0], "tags")
        if len(tags) < 2 or tags[1] != "file":
            self.show_toast("Select a file, not a folder")
            return None
        return tags[0]

    def _fmt_size(self, n: int) -> str:
        if n < 1024:
            return f"{n} B"
        if n < 1024 * 1024:
            return f"{n / 1024:.0f} KB"
        return f"{n / (1024 * 1024):.1f} MB"

    def go_files_folder(self) -> None:
        self.remote_path = REMOTE_FILES
        self.path_var.set(self.remote_path)
        self.refresh_remote_list()

    def open_local_folder(self) -> None:
        LOCAL_FILES.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            os.startfile(LOCAL_FILES)  # type: ignore[attr-defined]
        else:
            subprocess.Popen(["xdg-open", str(LOCAL_FILES)])

    def _try_reconnect_for_files(self) -> bool:
        """Reconnect SSH/SFTP (LAN or Tailscale) before a file operation."""
        if not paramiko:
            self.show_toast("pip install paramiko")
            return False
        try:
            if self.ssh:
                try:
                    self.ssh.close()
                except OSError:
                    pass
            client, host, via = connect_ssh(mode=connection_mode_from_cfg(self.cfg))
            self.ssh = client
            self.host = host
            self.via = via
            self.sftp = client.open_sftp()
            ensure_remote_files_dir(self.sftp)
            self.remote_path = REMOTE_FILES
            self._set_connection("ok", C["green"], f"{host} · {via}")
            return True
        except Exception as exc:
            pc_ok, pc_hint = pc_tailscale_ready()
            hint = pc_hint if not pc_ok else str(exc)
            self.show_toast(f"Not connected — {hint[:70]}")
            return False

    def download_selected(self) -> None:
        remote = self._selected_remote_path()
        if not remote:
            return
        dest = LOCAL_FILES / Path(remote).name

        def do_download() -> None:
            self.sftp.get(remote, str(dest))
            self.show_toast(f"Saved to {dest.name}", ok=True)
            self.files_status.config(text=f"Downloaded → {dest}")

        self._sftp_call(do_download, "Download failed")

    def upload_to_pi(self) -> None:
        if not self._ensure_sftp():
            return
        LOCAL_FILES.mkdir(parents=True, exist_ok=True)
        txts = sorted(LOCAL_FILES.glob("*.txt"), key=lambda p: p.stat().st_mtime, reverse=True)
        if len(txts) == 1:
            local = str(txts[0])
        else:
            local = filedialog.askopenfilename(initialdir=str(LOCAL_FILES), title="Upload to Pi")
        if not local:
            return
        dest_dir = REMOTE_FILES if self.remote_path in ("", "/") else self.remote_path.rstrip("/")
        remote = f"{dest_dir}/{Path(local).name}"
        local_path = local

        def do_upload() -> None:
            self.sftp.put(local_path, remote)
            self.show_toast(f"Uploaded {Path(local_path).name}", ok=True)
            self.remote_path = dest_dir
            self.path_var.set(self.remote_path)
            self.refresh_remote_list()

        self._sftp_call(do_upload, "Upload failed")

    def list_drives(self) -> None:
        try:
            r = api_get(self.host, "/api/drives")
            drives = r.get("drives", [])
            if not drives:
                self.show_toast("No USB drive mounted")
                return
            self.remote_path = drives[0].get("mount") or drives[0].get("path") or "/media"
            self.notebook.select(2)
            self.refresh_remote_list()
        except Exception as exc:
            self.show_toast(str(exc))


def main() -> None:
    if paramiko is None:
        messagebox.showerror("Lottery Pi", "Run: pip install paramiko")
        return
    LotteryPiApp().mainloop()


if __name__ == "__main__":
    main()
