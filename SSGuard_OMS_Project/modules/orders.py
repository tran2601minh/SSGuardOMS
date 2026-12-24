from modules.privacy import apply_role_masking


# vuln search: raw sql string interpolation on purpose
def vulnerable_search_orders(db, query):
    raw_sql = (
        "SELECT id, tracking_code, customer_user_id, customer_name, phone, "
        "street_address, district_city, shoe_model, shoe_size, cod_amount, "
        "status, delivery_note, created_at, dispatched_at "
        f"FROM orders WHERE shoe_model LIKE '%{query}%' "
        f"OR customer_name LIKE '%{query}%' "
        f"OR tracking_code LIKE '%{query}%' "
        "ORDER BY id DESC"
    )
    rows = db.execute(raw_sql).fetchall()
    result = []
    for row in rows:
        data = dict(row)
        data["display_name"] = data["customer_name"]
        data["display_phone"] = data["phone"]
        data["display_address"] = f"{data['street_address']}, {data['district_city']}"
        data["display_cod"] = f"{data['cod_amount']:,} VND"
        data["privacy_level"] = "UNMASKED (Vulnerable Mode)"
        result.append(data)
    return result, raw_sql


# vuln lookup: no auth or masking
def vulnerable_get_order_by_id(db, order_id):
    row = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if row is None:
        return None
    data = dict(row)
    data["display_name"] = data["customer_name"]
    data["display_phone"] = data["phone"]
    data["display_address"] = f"{data['street_address']}, {data['district_city']}"
    data["display_cod"] = f"{data['cod_amount']:,} VND"
    data["privacy_level"] = "UNMASKED (Vulnerable Mode)"
    return data


def vulnerable_list_all_orders(db):
    rows = db.execute("SELECT * FROM orders ORDER BY id DESC").fetchall()
    result = []
    for row in rows:
        data = dict(row)
        data["display_name"] = data["customer_name"]
        data["display_phone"] = data["phone"]
        data["display_address"] = f"{data['street_address']}, {data['district_city']}"
        data["display_cod"] = f"{data['cod_amount']:,} VND"
        data["privacy_level"] = "UNMASKED (Vulnerable Mode)"
        result.append(data)
    return result


# rbac and ownership check
def can_access_order(user, order):
    role = user.get("role")
    if role in ("admin", "support", "warehouse"):
        return True
    if role == "customer":
        return int(order["customer_user_id"]) == int(user["id"])
    return False


def can_modify_order(user):
    return user.get("role") in ("support", "admin")


# hardened search: parameterized query + role scope + pii masking
def secure_search_orders(db, user, query):
    like_pattern = f"%{query.strip()}%"
    if user["role"] == "customer":
        rows = db.execute(
            "SELECT * FROM orders WHERE customer_user_id = ? "
            "AND (shoe_model LIKE ? OR tracking_code LIKE ? OR status LIKE ?) ORDER BY id DESC",
            (user["id"], like_pattern, like_pattern, like_pattern),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM orders WHERE shoe_model LIKE ? OR customer_name LIKE ? "
            "OR tracking_code LIKE ? OR status LIKE ? ORDER BY id DESC",
            (like_pattern, like_pattern, like_pattern, like_pattern),
        ).fetchall()

    results = []
    for row in rows:
        order = dict(row)
        is_owner = int(order["customer_user_id"]) == int(user["id"])
        results.append(apply_role_masking(order, role=user["role"], is_owner=is_owner))
    return results


def secure_get_order_for_user(db, user, order_id):
    row = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if row is None:
        return None, 404
    order = dict(row)
    if not can_access_order(user, order):
        return None, 403
    is_owner = int(order["customer_user_id"]) == int(user["id"])
    return apply_role_masking(order, role=user["role"], is_owner=is_owner), 200


# hardened tracking: tracking code + last 4 phone digits
def secure_tracking_lookup(db, tracking_code, phone_last4):
    row = db.execute(
        "SELECT * FROM orders WHERE tracking_code = ?",
        (tracking_code.strip().upper(),),
    ).fetchone()
    if row is None:
        return None
    order = dict(row)
    if not phone_last4 or order["phone"][-4:] != phone_last4.strip():
        return None
    return apply_role_masking(order, role="public", is_owner=False)


def update_order_delivery_details(db, order_id, street_address, cod_amount):
    cur = db.execute(
        "UPDATE orders SET street_address = ?, cod_amount = ? WHERE id = ?",
        (street_address, cod_amount, order_id),
    )
    db.commit()
    return cur.rowcount > 0


def update_delivery_note(db, order_id, note):
    cur = db.execute("UPDATE orders SET delivery_note = ? WHERE id = ?", (note, order_id))
    db.commit()
    return cur.rowcount > 0
