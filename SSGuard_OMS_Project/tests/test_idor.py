from tests.conftest import login_as, set_mode


def test_idor_succeeds_in_vulnerable_mode(app, client):
    set_mode(app, "vulnerable")
    login_as(client, "cust_an", "ShoeBuyer1!", hardened=False)

    resp = client.get("/orders/1002")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "Hoa Vo" in body
    assert "0902000202" in body
    assert "88 Le Loi Blvd" in body


def test_idor_blocked_in_hardened_mode(app, client):
    set_mode(app, "hardened")
    login_as(client, "cust_an", "ShoeBuyer1!", hardened=True)

    # other user order blocked
    denied = client.get("/orders/1002")
    assert denied.status_code == 403
    assert "0902000202" not in denied.get_data(as_text=True)

    # own order allowed
    allowed = client.get("/orders/1001")
    assert allowed.status_code == 200
    assert "An Le" in allowed.get_data(as_text=True)


def test_public_tracking_api_idor_vulnerable_vs_hardened(app, client):
    set_mode(app, "vulnerable")
    vuln_resp = client.get("/api/tracking/1002")
    assert vuln_resp.status_code == 200
    payload = vuln_resp.get_json()
    assert payload["phone"] == "0902000202"
    assert payload["cod_amount"] == 3190000

    set_mode(app, "hardened")
    hard_resp = client.get("/api/tracking/1002")
    assert hard_resp.status_code == 403
    assert "phone" not in hard_resp.get_json()
