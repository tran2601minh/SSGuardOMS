from database import connect_db
from modules.audit import log_audit_event, verify_audit_chain
from tests.conftest import login_as, set_mode


def test_audit_hash_chain_detects_tampering(app):
    conn = connect_db(app.config["DATABASE_PATH"])
    try:
        log_audit_event(conn, action="ORDER_VIEW", username="admin_minh", role="admin", user_id=1, order_id=1001, details="check 1")
        log_audit_event(conn, action="ORDER_VIEW", username="admin_minh", role="admin", user_id=1, order_id=1002, details="check 2")

        intact = verify_audit_chain(conn)
        assert intact["valid"] is True
        assert intact["total_records"] >= 3

        # tamper row 2 directly
        conn.execute("UPDATE audit_logs SET details = 'Altered history' WHERE id = 2")
        conn.commit()

        tampered = verify_audit_chain(conn)
        assert tampered["valid"] is False
        assert tampered["failed_record_id"] == 2
        assert "mismatch" in tampered["reason"].lower()
    finally:
        conn.close()


def test_bulk_order_access_triggers_anomaly_alert(app, client):
    set_mode(app, "hardened")
    login_as(client, "support_linh", "Support#SSG2026!", hardened=True)

    # hit 6 distinct orders
    for oid in (1001, 1002, 1003, 1004, 1005, 1006):
        resp = client.get(f"/orders/{oid}")
        assert resp.status_code == 200

    conn = connect_db(app.config["DATABASE_PATH"])
    try:
        alert = conn.execute(
            "SELECT * FROM security_alerts WHERE alert_type = 'BULK_ORDER_ACCESS' AND actor = 'support_linh'"
        ).fetchone()
        assert alert is not None
        assert alert["severity"] == "HIGH"
        assert "5" in alert["summary"] or "6" in alert["summary"]
    finally:
        conn.close()
