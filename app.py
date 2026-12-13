"""Entrypoint to run the Level 2 full-stack authentication server locally."""

from __future__ import annotations

from server import config
from server.app import create_server


def main() -> None:
    server = create_server()
    print(f"Auth App running at http://{config.HOST}:{config.PORT}")
    print("Demo user: demo@example.com / Demo@1234")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        server.server_close()


if __name__ == "__main__":
    main()
