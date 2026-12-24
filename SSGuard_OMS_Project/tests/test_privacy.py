from tests.conftest import extract_csrf, login_as, set_mode


def test_public_tracking_masks_pii_in_hardened_mode(app, client):
    set_mode(app, "hardened")
    page = client.get("/tracking")
    csrf = extract_csrf(page.get_data(as_text=True))

    resp = client.post(
        "/tracking",
        data={"csrf_token": csrf, "tracking_code": "SSG-8F12-B741", "phone_last4": "0202"},
    )
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "UrbanCourt Low Leather" in html
    assert "DISPATCHED" in html
    assert "0902000202" not in html
    assert "88 Le Loi Blvd" not in html
    assert "Hidden (privacy control)" in html


def test_warehouse_vs_support_vs_admin_pii_visibility(app, client):
    set_mode(app, "hardened")

    # warehouse
    login_as(client, "warehouse_nam", "Pack#SSG2026!", hardened=True)
    w_html = client.get("/orders/1002").get_data(as_text=True)
    assert "UrbanCourt Low Leather" in w_html
    assert "0902000202" not in w_html
    assert "88 Le Loi Blvd" not in w_html
    assert "Hidden (privacy control)" in w_html

    # support
    login_as(client, "support_linh", "Support#SSG2026!", hardened=True)
    s_html = client.get("/orders/1002").get_data(as_text=True)
    assert "Hoa Vo" in s_html
    assert "090****202" in s_html
    assert "0902000202" not in s_html
    assert "3,190,000 VND" in s_html

    # admin
    login_as(client, "admin_minh", "Admin#SSG2026!", hardened=True)
    a_html = client.get("/orders/1002").get_data(as_text=True)
    assert "Hoa Vo" in a_html
    assert "0902000202" in a_html
    assert "88 Le Loi Blvd" in a_html
