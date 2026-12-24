from database import connect_db
from modules.orders import update_delivery_note
from tests.conftest import extract_csrf, login_as, set_mode

HARMLESS_XSS_PAYLOAD = "Leave at lobby <script>alert('SSGuard XSS Demo')</script>"


def test_stored_xss_executes_unescaped_in_vulnerable_mode(app, client):
    set_mode(app, "vulnerable")
    login_as(client, "support_linh", "Support#SSG2026!", hardened=False)

    post_resp = client.post("/orders/1001/note", data={"delivery_note": HARMLESS_XSS_PAYLOAD}, follow_redirects=True)
    body = post_resp.get_data(as_text=True)
    assert post_resp.status_code == 200
    assert "<script>alert('SSGuard XSS Demo')</script>" in body
    assert "Content-Security-Policy" not in post_resp.headers


def test_stored_xss_prevented_in_hardened_mode(app, client):
    set_mode(app, "hardened")
    login_as(client, "support_linh", "Support#SSG2026!", hardened=True)

    page = client.get("/orders/1001")
    token = extract_csrf(page.get_data(as_text=True))

    # input validation rejects script tag
    rejected = client.post("/orders/1001/note", data={"csrf_token": token, "delivery_note": HARMLESS_XSS_PAYLOAD})
    assert rejected.status_code == 400

    # even if stored in db, output gets escaped
    conn = connect_db(app.config["DATABASE_PATH"])
    try:
        update_delivery_note(conn, 1001, HARMLESS_XSS_PAYLOAD)
    finally:
        conn.close()

    rendered = client.get("/orders/1001")
    html = rendered.get_data(as_text=True)
    assert rendered.status_code == 200
    assert "<script>alert('SSGuard XSS Demo')</script>" not in html
    assert "&lt;script&gt;alert(&#39;SSGuard XSS Demo&#39;)&lt;/script&gt;" in html
    assert "script-src 'self' 'nonce-" in rendered.headers.get("Content-Security-Policy", "")
    assert rendered.headers.get("X-Frame-Options") == "DENY"
    assert rendered.headers.get("X-Content-Type-Options") == "nosniff"
