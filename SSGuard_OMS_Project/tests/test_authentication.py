from database import connect_db
from tests.conftest import extract_csrf, login_as, set_mode


def test_bruteforce_and_weak_session_in_vulnerable_mode(app, client):
    set_mode(app, "vulnerable")

    # user enum
    non_exist = client.post("/login", data={"username": "no_such_user", "password": "x"})
    assert "does not exist" in non_exist.get_data(as_text=True)

    # brute force without lockout
    guesses = ["123456", "password", "admin", "shoes2026", "qwerty", "demo123"]
    final_resp = None
    for pw in guesses:
        final_resp = client.post("/login", data={"username": "demo_staff", "password": pw})
        if final_resp.status_code == 302:
            break
    assert final_resp is not None and final_resp.status_code == 302
    cookies = final_resp.headers.getlist("Set-Cookie")
    assert any("ssguard_weak_sid=weak_sess_demo_staff" in c for c in cookies)


def test_argon2_lockout_session_regen_and_revocation_in_hardened_mode(app, client):
    set_mode(app, "hardened")

    # check argon2id hash
    conn = connect_db(app.config["DATABASE_PATH"])
    try:
        row = conn.execute("SELECT password_hash FROM users WHERE username = 'demo_staff'").fetchone()
        assert row["password_hash"].startswith("$argon2id$")
    finally:
        conn.close()

    # lockout on 5th fail
    login_page = client.get("/login")
    csrf = extract_csrf(login_page.get_data(as_text=True))
    statuses = []
    for i in range(5):
        r = client.post("/login", data={"csrf_token": csrf, "username": "demo_staff", "password": f"wrong{i}"})
        statuses.append(r.status_code)
        if i < 4:
            assert "Invalid username or password." in r.get_data(as_text=True)
    assert statuses[-1] == 429

    # still blocked while locked
    blocked_valid = client.post("/login", data={"csrf_token": csrf, "username": "demo_staff", "password": "demo123"})
    assert blocked_valid.status_code == 429

    # session regen and cookie flags
    r1 = login_as(client, "admin_minh", "Admin#SSG2026!", hardened=True)
    assert r1.status_code == 302
    set_cookies = " ".join(r1.headers.getlist("Set-Cookie"))
    assert "HttpOnly" in set_cookies
    assert "SameSite=Strict" in set_cookies

    with client.session_transaction() as sess:
        token_before = sess.get("secure_session_token")
    assert token_before is not None

    r2 = login_as(client, "admin_minh", "Admin#SSG2026!", hardened=True)
    assert r2.status_code == 302
    with client.session_transaction() as sess:
        token_after = sess.get("secure_session_token")
    assert token_after is not None and token_after != token_before

    # logout revokes token in db
    dash = client.get("/dashboard")
    logout_csrf = extract_csrf(dash.get_data(as_text=True))
    client.post("/logout", data={"csrf_token": logout_csrf})

    conn = connect_db(app.config["DATABASE_PATH"])
    try:
        srow = conn.execute("SELECT is_revoked FROM user_sessions WHERE session_token = ?", (token_after,)).fetchone()
        assert srow["is_revoked"] == 1
    finally:
        conn.close()
