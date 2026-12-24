from database import connect_db
from modules.orders import secure_search_orders
from tests.conftest import login_as, set_mode


def test_sqli_exposes_all_orders_in_vulnerable_mode(app, client):
    set_mode(app, "vulnerable")
    login_as(client, "cust_an", "ShoeBuyer1!", hardened=False)

    resp = client.get("/orders?q=' OR '1'='1' --")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "Hoa Vo" in body
    assert "0902000202" in body
    assert "Khanh Ly" in body
    assert "0909000909" in body


def test_sqli_blocked_by_validation_and_parameterized_sql_in_hardened_mode(app, client):
    set_mode(app, "hardened")
    login_as(client, "cust_an", "ShoeBuyer1!", hardened=True)

    resp = client.get("/orders?q=' OR '1'='1' --")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 400
    assert "Hoa Vo" not in body
    assert "0902000202" not in body

    # check parameterized query directly
    conn = connect_db(app.config["DATABASE_PATH"])
    try:
        rows = secure_search_orders(conn, {"id": 4, "role": "customer"}, "' OR '1'='1' --")
        assert rows == []
    finally:
        conn.close()
