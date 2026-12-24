import re
import secrets
from flask import g, request
from flask_wtf.csrf import generate_csrf, validate_csrf
from wtforms import ValidationError

SEARCH_SAFE_PATTERN = re.compile(r"^[A-Za-z0-9\s\-_./]{0,80}$")
HTML_TAG_PATTERN = re.compile(r"<\s*/?\s*(script|iframe|object|embed|svg|img|body|link|style)", re.IGNORECASE)


def generate_csp_nonce():
    nonce = secrets.token_urlsafe(16)
    g.csp_nonce = nonce
    return nonce


# attach security headers only in hardened mode
def apply_security_headers(response, mode):
    response.headers["Cache-Control"] = "no-store"
    if mode == "hardened":
        nonce = getattr(g, "csp_nonce", None) or generate_csp_nonce()
        response.headers["Content-Security-Policy"] = (
            f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self'; "
            "img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


# verify csrf token and origin header
def verify_csrf_request():
    token = request.form.get("csrf_token") or request.headers.get("X-CSRFToken")
    if not token:
        return False, "Missing CSRF token."
    try:
        validate_csrf(token)
    except ValidationError as exc:
        return False, f"Invalid CSRF token: {exc}"

    origin = request.headers.get("Origin")
    if origin:
        expected = f"{request.scheme}://{request.host}"
        if origin.rstrip("/") != expected.rstrip("/"):
            return False, f"Cross-origin request blocked (Origin={origin})."
    return True, "OK"


def get_csrf_token():
    return generate_csrf()


def validate_search_query(query):
    if len(query) > 80:
        return False, "Search query exceeds 80 characters."
    if not SEARCH_SAFE_PATTERN.match(query):
        return False, "Search query contains disallowed characters."
    return True, "OK"


def validate_delivery_note(note):
    if len(note) > 300:
        return False, "Delivery note exceeds 300 characters."
    if HTML_TAG_PATTERN.search(note):
        return False, "HTML or script tags are not allowed."
    return True, "OK"


def validate_order_update(street_address, cod_amount_raw):
    cleaned = (street_address or "").strip()
    if not cleaned or len(cleaned) > 200:
        return False, "Invalid street address.", None
    try:
        cod_amount = int(cod_amount_raw)
    except (TypeError, ValueError):
        return False, "COD amount must be an integer.", None
    if cod_amount < 0 or cod_amount > 50_000_000:
        return False, "COD amount out of range.", None
    return True, "OK", cod_amount
