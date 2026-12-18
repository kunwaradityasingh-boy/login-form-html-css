"""Standalone Desktop Application launcher for Workspace OS (Windows App-Mode)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path


def resolve_app_paths() -> tuple[Path, Path]:
    """Return `(static_root, persistent_db_path)` safe for both source and frozen EXE modes."""
    is_frozen = bool(getattr(sys, "frozen", False))
    meipass = getattr(sys, "_MEIPASS", None)
    static_root = Path(meipass) if (is_frozen and meipass) else Path(__file__).resolve().parent

    if is_frozen:
        local_app = Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
        data_dir = local_app / "WorkspaceOS" / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        db_path = data_dir / "auth.db"
    else:
        db_path = Path(__file__).resolve().parent / "data" / "auth.db"

    return static_root, db_path


# Ensure persistent DB path is configured before importing server modules
_STATIC_ROOT, _PERSISTENT_DB_PATH = resolve_app_paths()
os.environ.setdefault("AUTH_DB_PATH", str(_PERSISTENT_DB_PATH))

from server.app import create_server  # noqa: E402


def find_desktop_browser() -> str | None:
    """Locate Microsoft Edge or Google Chrome binary for native App-Mode windowing."""
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        shutil.which("msedge"),
        shutil.which("chrome"),
        shutil.which("chromium"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(candidate)
    return None


def wait_for_health(base_url: str, timeout_seconds: float = 8.0) -> bool:
    """Poll local /api/health without proxies until backend server is ready."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with opener.open(f"{base_url}/api/health", timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.15)
    return False


def launch_desktop() -> int:
    """Start local Workspace OS backend on ephemeral port and open App-Mode desktop window."""
    server = create_server(
        host="127.0.0.1",
        port=0,
        db_path=_PERSISTENT_DB_PATH,
        static_root=_STATIC_ROOT,
        quiet=True,
    )
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    if not wait_for_health(base_url):
        server.shutdown()
        server.server_close()
        print("Failed to start Workspace OS desktop backend.", file=sys.stderr)
        return 1

    profile_dir = (
        Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
        / "WorkspaceOS"
        / "DesktopProfile"
    )
    profile_dir.mkdir(parents=True, exist_ok=True)

    browser_bin = find_desktop_browser()
    try:
        if browser_bin:
            proc = subprocess.Popen(
                [
                    browser_bin,
                    f"--app={base_url}/",
                    f"--user-data-dir={profile_dir}",
                    "--window-size=1320,860",
                    "--no-first-run",
                ]
            )
            return proc.wait()
        webbrowser.open(f"{base_url}/")
        print(f"Workspace OS Desktop running at {base_url}. Press Ctrl+C to quit.")
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        return 0
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(launch_desktop())
