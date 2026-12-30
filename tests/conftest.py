"""Test fixtures: an isolated instance directory and a seeded application."""
import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

WORK = Path("/tmp/ssms-pytest")


@pytest.fixture(scope="session")
def app():
    shutil.rmtree(WORK, ignore_errors=True)
    (WORK / "instance").mkdir(parents=True)
    os.environ["SSMS_INSTANCE_DIR"] = str(WORK / "instance")
    os.environ["SSMS_STORAGE_DIR"] = str(WORK / "storage")
    os.environ["SSMS_DB_PATH"] = str(WORK / "instance" / "app.db")
    from app import create_app
    application = create_app({"TESTING": True})
    yield application
    shutil.rmtree(WORK, ignore_errors=True)


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture(autouse=True)
def reset_rate_limits(app):
    """Each test starts with an empty sliding window, so cases do not 429 each other."""
    from app import db
    with app.app_context():
        db.execute("DELETE FROM rate_events")
    yield
