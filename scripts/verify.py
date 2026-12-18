"""Single-command CI & local verification runner for Workspace OS."""

from __future__ import annotations

import json
import os
import py_compile
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def check_python_syntax() -> None:
    py_files = [
        ROOT / "app.py",
        *sorted((ROOT / "server").glob("*.py")),
        *sorted((ROOT / "tests").glob("*.py")),
        *sorted((ROOT / "scripts").glob("*.py")),
    ]
    for path in py_files:
        py_compile.compile(str(path), doraise=True)
    print(f"[OK] Compiled {len(py_files)} Python files cleanly.")


def check_configs_and_frontend_security() -> None:
    vercel_data = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
    if "headers" not in vercel_data:
        raise AssertionError("vercel.json missing 'headers' key.")

    html = (ROOT / "index.html").read_text(encoding="utf-8")
    js_files = sorted((ROOT / "js").glob("*.js"))
    js_combined = "\n".join(p.read_text(encoding="utf-8") for p in js_files)

    inline_handlers = re.findall(r"\son[a-z]+\s*=", html)
    if inline_handlers:
        raise AssertionError(f"Found inline JS event handlers in index.html: {inline_handlers}")

    inner_html_uses = re.findall(r"\.innerHTML\b", js_combined)
    if inner_html_uses:
        raise AssertionError("Found forbidden .innerHTML usage in frontend JS.")

    ids_referenced = sorted(set(re.findall(r'getElementById\("([^"]+)"\)', js_combined)))
    missing_ids = [
        dom_id for dom_id in ids_referenced if f'id="{dom_id}"' not in html
    ]
    if missing_ids:
        raise AssertionError(f"Missing DOM IDs in index.html: {missing_ids}")

    print(
        f"[OK] Frontend security & DOM audit passed "
        f"({len(ids_referenced)} DOM IDs verified, 0 innerHTML, 0 inline handlers)."
    )


def check_secret_hygiene() -> None:
    """Verify no private keys, env secrets, or database files are tracked in repo."""
    tracked_paths: list[Path] = []
    if (ROOT / ".git").exists():
        try:
            out = subprocess.check_output(
                ["git", "ls-files"], cwd=str(ROOT), text=True, stderr=subprocess.DEVNULL
            )
            tracked_paths = [ROOT / line for line in out.splitlines() if line.strip()]
        except Exception:
            tracked_paths = []

    if not tracked_paths:
        for p in ROOT.rglob("*"):
            if p.is_file() and not any(part in {".git", "data", "__pycache__"} for part in p.parts):
                tracked_paths.append(p)

    forbidden_names = {".env", ".totp_dev.key"}
    forbidden_suffixes = {".db", ".sqlite", ".sqlite3", ".pem", ".key", ".p12"}
    key_pattern = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
    pg_secret_pattern = re.compile(r"postgresql://[^/\s:@]+:[^/\s@]+@(?!host\b)[^\s]+")

    scanned = 0
    for path in tracked_paths:
        rel = path.relative_to(ROOT).as_posix()
        if path.name in forbidden_names or path.suffix.lower() in forbidden_suffixes:
            raise AssertionError(f"Forbidden secret/database artifact tracked: {rel}")
        if not path.is_file() or rel.startswith(("tests/", "assets/", "docs/")):
            continue
        if path.name in {".env.example", "verify.py"}:
            continue
        if path.suffix.lower() not in {".py", ".js", ".html", ".css", ".yml", ".yaml", ".md", ".json"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        scanned += 1
        if key_pattern.search(text):
            raise AssertionError(f"Potential private key literal found in {rel}")
        if pg_secret_pattern.search(text):
            raise AssertionError(f"Potential hardcoded PostgreSQL credential URI found in {rel}")

    print(f"[OK] Repository secret hygiene audit passed ({scanned} source files scanned, 0 leaks).")


def run_test_suite() -> None:
    # Ensure CI / build host env vars (e.g., RENDER=true, DATABASE_URL) never leak into unit tests
    for env_key in (
        "RENDER",
        "AUTH_HTTPS",
        "DATABASE_URL",
        "AUTH_ALLOW_EPHEMERAL_DB",
        "AUTH_ENABLE_DEMO_SEED",
        "TOTP_ENCRYPTION_KEY",
        "TOTP_ENCRYPTION_KEYS",
    ):
        os.environ.pop(env_key, None)

    suite = unittest.defaultTestLoader.discover(start_dir=str(ROOT / "tests"))
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if not result.wasSuccessful():
        sys.exit(1)
    print(f"[OK] All {result.testsRun} automated tests passed.")


def main() -> None:
    check_python_syntax()
    check_configs_and_frontend_security()
    check_secret_hygiene()
    run_test_suite()
    print("\nALL VERIFICATION CHECKS PASSED.")


if __name__ == "__main__":
    main()
