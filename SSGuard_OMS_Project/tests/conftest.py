import re
import sys
from pathlib import Path
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from database import connect_db, set_security_mode
from scripts.seed_database import seed


@pytest.fixture
def app(tmp_path):
    db_file = tmp_path / "ssguard_test.db"
    seed(str(db_file))
    application = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(db_file),
        "ALLOW_VULNERABLE_DEMO": True,
        "RATELIMIT_ENABLED": True,
        "SECRET_KEY": "pytest-ephemeral-secret-key-ssguard-oms",
    })
    yield application


@pytest.fixture
def client(app):
    return app.test_client()


def set_mode(app, mode):
    conn = connect_db(app.config["DATABASE_PATH"])
    try:
        set_security_mode(conn, mode, allow_vulnerable=True)
    finally:
        conn.close()


def extract_csrf(html):
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match
    return match.group(1)


def login_as(client, username, password, hardened=True):
    resp = client.get("/login")
    data = {"username": username, "password": password}
    if hardened:
        data["csrf_token"] = extract_csrf(resp.get_data(as_text=True))
    return client.post("/login", data=data, follow_redirects=False)
