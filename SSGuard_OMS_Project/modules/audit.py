import hashlib
from datetime import datetime, timezone

GENESIS_HASH = "0" * 64


# compute sha256 digest chained to prev_hash
def compute_record_hash(timestamp, user_id, username, role, action, order_id, ip_address, details, prev_hash):
    payload = "|".join([
        str(timestamp),
        "" if user_id is None else str(user_id),
        str(username),
        str(role),
        str(action),
        "" if order_id is None else str(order_id),
        str(ip_address),
        str(details),
        str(prev_hash),
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_audit_event(db, action, username="anonymous", role="public", user_id=None, order_id=None, ip_address="127.0.0.1", details=""):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    last = db.execute("SELECT record_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last["record_hash"] if last else GENESIS_HASH
    rec_hash = compute_record_hash(ts, user_id, username, role, action, order_id, ip_address, details, prev_hash)
    cur = db.execute(
        "INSERT INTO audit_logs (timestamp, user_id, username, role, action, order_id, ip_address, details, prev_hash, record_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (ts, user_id, username, role, action, order_id, ip_address, details, prev_hash, rec_hash),
    )
    db.commit()
    return int(cur.lastrowid)


# verify full audit hash chain
def verify_audit_chain(db):
    rows = db.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    expected_prev = GENESIS_HASH
    checked = 0

    for row in rows:
        checked += 1
        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "total_records": len(rows),
                "verified_before_failure": checked - 1,
                "failed_record_id": row["id"],
                "reason": f"Chain linkage mismatch at record #{row['id']}.",
            }
        recomputed = compute_record_hash(
            row["timestamp"], row["user_id"], row["username"], row["role"],
            row["action"], row["order_id"], row["ip_address"], row["details"], row["prev_hash"],
        )
        if recomputed != row["record_hash"]:
            return {
                "valid": False,
                "total_records": len(rows),
                "verified_before_failure": checked - 1,
                "failed_record_id": row["id"],
                "reason": f"Record hash mismatch at record #{row['id']} (tampered).",
            }
        expected_prev = row["record_hash"]

    return {
        "valid": True,
        "total_records": len(rows),
        "verified_before_failure": len(rows),
        "failed_record_id": None,
        "reason": f"All {len(rows)} audit records verified intact.",
    }


def get_recent_audit_logs(db, limit=50):
    rows = db.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]
