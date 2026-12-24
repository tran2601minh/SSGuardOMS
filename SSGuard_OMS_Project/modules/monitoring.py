import time
from datetime import datetime, timezone


# flag bulk order access in sliding window
def record_order_access_and_check_anomaly(db, actor_key, username, order_id, ip_address, window_seconds=60, threshold=5):
    now = time.time()
    db.execute(
        "INSERT INTO order_access_events (actor_key, username, order_id, ip_address, accessed_at) VALUES (?, ?, ?, ?, ?)",
        (actor_key, username, order_id, ip_address, now),
    )

    cutoff = now - window_seconds
    row = db.execute(
        "SELECT COUNT(DISTINCT order_id) AS distinct_orders FROM order_access_events WHERE actor_key = ? AND accessed_at >= ?",
        (actor_key, cutoff),
    ).fetchone()
    distinct_count = int(row["distinct_orders"]) if row else 0

    alert = None
    if distinct_count >= threshold:
        cutoff_iso = datetime.fromtimestamp(cutoff, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        recent = db.execute(
            "SELECT id FROM security_alerts WHERE alert_type = 'BULK_ORDER_ACCESS' AND actor = ? AND timestamp >= ? ORDER BY id DESC LIMIT 1",
            (username, cutoff_iso),
        ).fetchone()
        if recent is None:
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            summary = f"Bulk order access detected: actor '{username}' ({ip_address}) accessed {distinct_count} distinct orders within {window_seconds}s."
            cur = db.execute(
                "INSERT INTO security_alerts (timestamp, severity, alert_type, actor, ip_address, summary) VALUES (?, ?, ?, ?, ?, ?)",
                (ts, "HIGH", "BULK_ORDER_ACCESS", username, ip_address, summary),
            )
            alert = {
                "id": cur.lastrowid,
                "timestamp": ts,
                "severity": "HIGH",
                "alert_type": "BULK_ORDER_ACCESS",
                "actor": username,
                "ip_address": ip_address,
                "summary": summary,
            }

    db.commit()
    return alert


def create_security_alert(db, severity, alert_type, actor, ip_address, summary):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur = db.execute(
        "INSERT INTO security_alerts (timestamp, severity, alert_type, actor, ip_address, summary) VALUES (?, ?, ?, ?, ?, ?)",
        (ts, severity, alert_type, actor, ip_address, summary),
    )
    db.commit()
    return int(cur.lastrowid)


def get_recent_alerts(db, limit=30):
    rows = db.execute("SELECT * FROM security_alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]
