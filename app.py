"""Entrypoint to run the Workspace OS full-stack authentication & SaaS server."""

from __future__ import annotations

import signal
import sys

from server import config
from server.app import create_server


def main() -> None:
    server = create_server()

    def _shutdown_handler(signum: int, _frame: object) -> None:
        print(f"\nReceived signal {signum}, shutting down gracefully...")
        server.server_close()
        sys.exit(0)

    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown_handler)

    print(f"Workspace OS running at http://{config.HOST}:{config.PORT}")
    if getattr(server.db, "enable_demo_seed", False):
        print("Demo user: demo@example.com / Demo@1234")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        server.server_close()


if __name__ == "__main__":
    main()
