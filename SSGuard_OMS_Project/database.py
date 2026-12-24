import sqlite3
from pathlib import Path
from flask import current_app, g

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('customer', 'warehouse', 'support', 'admin')),
    password_hash TEXT NOT NULL,
    vulnerable_password TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_sessions (
    session_token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    last_activity REAL NOT NULL,
    expires_at REAL NOT NULL,
    is_revoked INTEGER NOT NULL DEFAULT 0,
    ip_address TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY,
    tracking_code TEXT UNIQUE NOT NULL,
    customer_user_id INTEGER NOT NULL,
    customer_name TEXT NOT NULL,
    phone TEXT NOT NULL,
    street_address TEXT NOT NULL,
    district_city TEXT NOT NULL,
    shoe_model TEXT NOT NULL,
    shoe_size TEXT NOT NULL,
    cod_amount INTEGER NOT NULL CHECK(cod_amount >= 0),
    status TEXT NOT NULL CHECK(status IN ('PROCESSING', 'PACKED', 'DISPATCHED', 'DELIVERED', 'CANCELLED')),
    delivery_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    dispatched_at TEXT,
    FOREIGN KEY (customer_user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    user_id INTEGER,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    order_id INTEGER,
    ip_address TEXT NOT NULL,
    details TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS order_access_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_key TEXT NOT NULL,
    username TEXT NOT NULL,
    order_id INTEGER NOT NULL,
    ip_address TEXT NOT NULL,
    accessed_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    summary TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);
"""


def connect_db(db_path):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect_db(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(e=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(db_path):
    conn = connect_db(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        conn.execute(
            "INSERT OR IGNORE INTO system_settings (key, value) VALUES (?, ?)",
            ("security_mode", "hardened"),
        )
        conn.commit()
    finally:
        conn.close()


def get_security_mode(db, allow_vulnerable=True):
    if not allow_vulnerable:
        return "hardened"
    row = db.execute("SELECT value FROM system_settings WHERE key = ?", ("security_mode",)).fetchone()
    if row and row["value"] in ("hardened", "vulnerable"):
        return row["value"]
    return "hardened"


def set_security_mode(db, mode, allow_vulnerable=True):
    if mode not in ("hardened", "vulnerable"):
        raise ValueError("Invalid security mode.")
    if mode == "vulnerable" and not allow_vulnerable:
        mode = "hardened"
    db.execute(
        "INSERT INTO system_settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        ("security_mode", mode),
    )
    db.commit()
    return mode
