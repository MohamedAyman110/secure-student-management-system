#!/usr/bin/env python3
"""One command to start the Secure Student Management System.

    python run.py                 # http://127.0.0.1:5000
    python run.py --https         # https://127.0.0.1:5000 (self-signed, for the demo)
    python run.py --reset         # delete the database and re-seed
    python run.py demo-code admin # print the current TOTP code for a demo account

The database is created and seeded automatically on first start.
"""
import argparse
import os
import sys

from app import config, db
from app.seed import seed


def reset_database() -> None:
    db.ensure_directories()
    for suffix in ("", "-wal", "-shm"):
        path = str(config.DB_PATH) + suffix
        if os.path.exists(path):
            os.unlink(path)
    conn = db.connect()
    db.init_schema(conn)
    seed(conn)
    conn.close()


def demo_code(email: str) -> int:
    from app.security.auth import find_user_by_email, totp_now, totp_secret_for
    user = find_user_by_email(email if "@" in email else f"{email}@ssms.edu")
    if not user:
        print(f"No account for {email}")
        return 1
    secret = totp_secret_for(user)
    if not secret:
        print(f"{user['email']} does not have MFA enabled.")
        return 1
    print(f"{user['email']} TOTP code: {totp_now(secret)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Secure Student Management System")
    parser.add_argument("--host", default=os.environ.get("SSMS_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SSMS_PORT", "5000")))
    parser.add_argument("--https", action="store_true",
                        help="serve over TLS with a self-signed certificate")
    parser.add_argument("--reset", action="store_true", help="wipe and re-seed the database")
    parser.add_argument("command", nargs="?", help="demo-code <account>")
    parser.add_argument("target", nargs="?")
    args = parser.parse_args()

    if args.command == "demo-code":
        return demo_code(args.target or "admin")

    if args.reset:
        reset_database()
        print("Database wiped and re-seeded. Start the app with: python run.py")
        return 0

    from app import create_app
    app = create_app()

    scheme = "https" if args.https else "http"
    print(f"Secure Student Management System -> {scheme}://{args.host}:{args.port}")
    print("Demo accounts are listed in instance/demo_accounts.txt")
    if args.https:
        app.run(host=args.host, port=args.port, debug=False, threaded=True,
                ssl_context="adhoc")
    else:
        app.run(host=args.host, port=args.port, debug=False, threaded=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
