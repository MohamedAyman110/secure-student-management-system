#!/usr/bin/env python3
"""Write audit log lines until the rotating file has rolled over (TC-03).

Uses the application's own logger and handler configuration, so the rotation
under test is the production one: 5 MB per file, three backups.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config                      # noqa: E402
from app.security.audit import get_logger   # noqa: E402


def main() -> int:
    target_mb = float(sys.argv[1]) if len(sys.argv) > 1 else 6.0
    logger = get_logger()
    log_file = config.LOG_DIR / "security.log"
    target = int(target_mb * 1024 * 1024)
    written = 0
    line = ("ts=volume-test actor=load-generator role=none action=volume:test "
            "target=/tests/gen_log_volume result=OK ip=127.0.0.1 request_id=- "
            "detail=padding " + "x" * 120)
    while written < target:
        logger.info(line)
        written += len(line) + 40
    print(f"wrote about {written // (1024 * 1024)} MB to {log_file}")
    for path in sorted(config.LOG_DIR.glob("security.log*")):
        print(f"{path.name}: {path.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
