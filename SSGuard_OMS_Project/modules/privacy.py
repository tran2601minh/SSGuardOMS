def mask_name(full_name):
    parts = [p for p in (full_name or "").strip().split() if p]
    if not parts:
        return "***"
    return " ".join(p[0] + "*" * max(len(p) - 1, 2) for p in parts)


def mask_phone(phone, reveal_prefix=3, reveal_suffix=3):
    digits = (phone or "").strip()
    if len(digits) <= reveal_prefix + reveal_suffix:
        return "*" * len(digits)
    hidden = "*" * (len(digits) - reveal_prefix - reveal_suffix)
    return f"{digits[:reveal_prefix]}{hidden}{digits[-reveal_suffix:]}"


def mask_address(street_address, district_city, include_street=False):
    if include_street:
        return f"{street_address}, {district_city}"
    return f"[Street Hidden], {district_city}"


def format_cod(cod_amount, reveal=True):
    if not reveal:
        return "Hidden (privacy control)"
    return f"{cod_amount:,} VND"


# mask pii fields by role
def apply_role_masking(order, role, is_owner=False):
    data = dict(order)

    if role == "admin" or (role == "customer" and is_owner):
        data["display_name"] = data["customer_name"]
        data["display_phone"] = data["phone"]
        data["display_address"] = mask_address(data["street_address"], data["district_city"], include_street=True)
        data["display_cod"] = format_cod(data["cod_amount"], reveal=True)
        data["privacy_level"] = "Full (Audited Admin)" if role == "admin" else "Full (Verified Owner)"
        return data

    if role == "support":
        data["display_name"] = data["customer_name"]
        data["display_phone"] = mask_phone(data["phone"], reveal_prefix=3, reveal_suffix=3)
        data["display_address"] = mask_address(data["street_address"], data["district_city"], include_street=False)
        data["display_cod"] = format_cod(data["cod_amount"], reveal=True)
        data["privacy_level"] = "Partial (Customer Support)"
        return data

    if role == "warehouse":
        parts = data["customer_name"].split()
        data["display_name"] = f"{parts[0]} {parts[-1][0]}." if len(parts) > 1 else mask_name(data["customer_name"])
        data["display_phone"] = mask_phone(data["phone"], reveal_prefix=2, reveal_suffix=2)
        data["display_address"] = mask_address(data["street_address"], data["district_city"], include_street=False)
        data["display_cod"] = format_cod(data["cod_amount"], reveal=False)
        data["privacy_level"] = "Minimal (Warehouse Fulfilment)"
        return data

    # public tracking default
    data["display_name"] = mask_name(data["customer_name"])
    data["display_phone"] = mask_phone(data["phone"], reveal_prefix=3, reveal_suffix=2)
    data["display_address"] = data["district_city"]
    data["display_cod"] = format_cod(data["cod_amount"], reveal=False)
    data["privacy_level"] = "Restricted (Public Tracking)"
    return data


def get_role_visibility_matrix():
    return [
        {"role": "Public Tracking", "name": "Masked", "phone": "Masked (090*****12)", "address": "District / City only", "shoe_status": "Visible", "cod": "Hidden", "purpose": "Status check without leaking PII."},
        {"role": "Warehouse Staff", "name": "Short name", "phone": "Masked (09******12)", "address": "District hub only", "shoe_status": "Visible", "cod": "Hidden", "purpose": "Pick and pack without phone or COD."},
        {"role": "Support Staff", "name": "Full name", "phone": "Partial (090****412)", "address": "Street hidden", "shoe_status": "Visible", "cod": "Visible", "purpose": "Handle delivery queries with limited PII."},
        {"role": "Customer (Owner)", "name": "Full (own)", "phone": "Full (own)", "address": "Full (own)", "shoe_status": "Visible (own)", "cod": "Visible (own)", "purpose": "Own orders only; other IDs return 403."},
        {"role": "Administrator", "name": "Full (audited)", "phone": "Full (audited)", "address": "Full (audited)", "shoe_status": "Visible", "cod": "Visible", "purpose": "Admin view under audit logs and alerts."},
    ]
