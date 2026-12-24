from database import connect_db
from tests.conftest import extract_csrf, login_as, set_mode


def test_csrf_forged_update_succeeds_in_vulnerable_mode(app, client):
    set_mode(app, "vulnerable")
    login_as(client, "support_linh", "Support#SSG2026!", hardened=False)

    resp = client.post(
        "/orders/1002/update",
        data={"street_address": "999 Forged Scam Hub", "cod_amount": "0"},
        follow_redirects=False,
    )
    assert resp.status_code == 302

    conn = connect_db(app.config["DATABASE_PATH"])
    try:
        row = conn.execute("SELECT street_address, cod_amount FROM orders WHERE id = 1002").fetchone()
        assert row["street_address"] == "999 Forged Scam Hub"
        assert row["cod_amount"] == 0
    finally:
        conn.close()


def test_csrf_forged_update_rejected_in_hardened_mode(app, client):
    set_mode(app, "hardened")
    login_as(client, "support_linh", "Support#SSG2026!", hardened=True)

    # missing token
    forged = client.post("/orders/1002/update", data={"street_address": "999 Forged Scam Hub", "cod_amount": "0"})
    assert forged.status_code == 403

    # invalid token
    bad_tok = client.post(
        "/orders/1002/update",
        data={"csrf_token": "invalid-token-123", "street_address": "999 Forged", "cod_amount": "0"},
    )
    assert bad_tok.status_code == 403

    # order untouched
    conn = connect_db(app.config["DATABASE_PATH"])
    try:
        row = conn.execute("SELECT street_address, cod_amount FROM orders WHERE id = 1002").fetchone()
        assert row["street_address"] == "88 Le Loi Blvd, Ben Nghe Ward"
        assert row["cod_amount"] == 3190000
    finally:
        conn.close()

    # valid token ok
    page = client.get("/orders/1002")
    valid_token = extract_csrf(page.get_data(as_text=True))
    legit = client.post(
        "/orders/1002/update",
        data={"csrf_token": valid_token, "street_address": "88 Le Loi Blvd, Floor 4", "cod_amount": "3190000"},
        follow_redirects=False,
    )
    assert legit.status_code == 302
