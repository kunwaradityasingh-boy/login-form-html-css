"""Single-command CI & local verification runner for Workspace OS."""

from __future__ import annotations

import json
import os
import py_compile
import re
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
    run_test_suite()
    print("\nALL VERIFICATION CHECKS PASSED.")


if __name__ == "__main__":
    main()
