#!/usr/bin/env python3
"""Simulate Lottery Pi app file-transfer paths (no GUI)."""
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from pi_actions import ensure_tailscale_file_transfer, test_file_transfer
from pi_connect import REMOTE_FILES, connect_ssh, ensure_remote_files_dir

LOCAL = Path.home() / "LotteryPiFiles"


def app_style_upload_download() -> bool:
    """Same SFTP flow the Files tab uses after connect."""
    client, host, via = connect_ssh(prefer_lan=True)
    sftp = client.open_sftp()
    ensure_remote_files_dir(sftp)
    LOCAL.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%H:%M:%S")
    local = LOCAL / "_app_upload_test.txt"
    local.write_text(f"app upload test {stamp}\n", encoding="utf-8")
    remote = f"{REMOTE_FILES}/_app_upload_test.txt"

    sftp.put(str(local), remote)
    listing = sftp.listdir(REMOTE_FILES)
    if "_app_upload_test.txt" not in listing:
        print("FAIL: uploaded file not in Pi folder listing")
        return False

    dest = LOCAL / "_app_download_test.txt"
    sftp.get(remote, str(dest))
    ok = dest.read_text(encoding="utf-8").startswith("app upload test")
    print(f"App-style transfer via {via} ({host}): {'OK' if ok else 'FAIL'}")
    client.close()
    return ok


def main() -> int:
    print("=== App file transfer check ===\n")
    ensure_tailscale_file_transfer()
    ok1 = test_file_transfer()
    ok2 = app_style_upload_download()
    print()
    if ok1 and ok2:
        print("Files tab in Lottery Pi app is ready (Upload / Download / Refresh).")
        return 0
    print("Something failed — open app → Setup → Test files")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
