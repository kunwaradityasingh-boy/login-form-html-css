"""Create one-click Desktop Launcher, SHA-256 manifest, and optional PyInstaller EXE."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT / "dist"


def compute_sha256_manifest(target_files: list[Path]) -> list[str]:
    """Return sorted `<sha256>  <relative_path>` lines for integrity verification."""
    lines: list[str] = []
    for path in sorted(target_files):
        if not path.is_file():
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rel = path.relative_to(ROOT).as_posix()
        lines.append(f"{digest}  {rel}")
    return lines


def create_desktop_launcher(desktop_dir: Path | None = None) -> Path:
    """Create a one-click `Workspace OS.bat` launcher on Windows Desktop."""
    target_desktop = desktop_dir or (Path.home() / "Desktop")
    target_desktop.mkdir(parents=True, exist_ok=True)
    launcher_path = target_desktop / "Workspace OS.bat"
    py_exe = shutil.which("pythonw") or sys.executable
    script_body = (
        "@echo off\r\n"
        f'cd /d "{ROOT}"\r\n'
        f'start "" "{py_exe}" "{ROOT / "desktop_app.py"}"\r\n'
    )
    launcher_path.write_text(script_body, encoding="utf-8")
    return launcher_path


def write_checksum_manifest() -> Path:
    """Write dist/SHA256SUMS.txt covering core application source and desktop launcher."""
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    files = [
        ROOT / "app.py",
        ROOT / "desktop_app.py",
        ROOT / "index.html",
        ROOT / "css/style.css",
        *sorted((ROOT / "js").glob("*.js")),
        *sorted((ROOT / "server").glob("*.py")),
    ]
    exe_path = DIST_DIR / "WorkspaceOS.exe"
    if exe_path.is_file():
        files.append(exe_path)
    manifest_path = DIST_DIR / "SHA256SUMS.txt"
    manifest_path.write_text("\n".join(compute_sha256_manifest(files)) + "\n", encoding="utf-8")
    return manifest_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Workspace OS Desktop launcher & checksums.")
    parser.add_argument(
        "--build-exe",
        action="store_true",
        help="Bundle standalone .exe via PyInstaller if installed.",
    )
    args = parser.parse_args()

    launcher = create_desktop_launcher()
    manifest = write_checksum_manifest()
    print(f"[OK] Desktop launcher created : {launcher}")
    print(f"[OK] SHA-256 manifest written : {manifest}")

    if args.build_exe:
        cmd = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--onefile",
            "--windowed",
            "--name",
            "WorkspaceOS",
            "--add-data",
            f"{ROOT / 'index.html'};.",
            "--add-data",
            f"{ROOT / 'css'};css",
            "--add-data",
            f"{ROOT / 'js'};js",
            str(ROOT / "desktop_app.py"),
        ]
        subprocess.run(cmd, cwd=str(ROOT), check=True)
        exe_out = DIST_DIR / "WorkspaceOS.exe"
        if exe_out.is_file():
            desktop_exe = Path.home() / "Desktop" / "WorkspaceOS.exe"
            shutil.copy2(exe_out, desktop_exe)
            manifest = write_checksum_manifest()
            print(f"[OK] Standalone EXE built     : {exe_out}")
            print(f"[OK] Copied EXE to Desktop    : {desktop_exe}")
            print(f"[OK] Updated SHA-256 manifest : {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
