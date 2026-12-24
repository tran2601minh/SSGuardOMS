import sqlite3
from functools import wraps
from flask import Flask, flash, g, jsonify, make_response, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect

from config import Config
from database import close_db, get_db, get_security_mode, init_db, set_security_mode
from modules.audit import get_recent_audit_logs, log_audit_event, verify_audit_chain
from modules.authentication import (
    create_secure_session,
    revoke_secure_session,
    secure_authenticate_user,
    validate_secure_session,
    vulnerable_authenticate_user,
    vulnerable_session_token,
)
from modules.monitoring import create_security_alert, get_recent_alerts, record_order_access_and_check_anomaly
from modules.orders import (
    can_access_order,
    can_modify_order,
    secure_get_order_for_user,
    secure_search_orders,
    secure_tracking_lookup,
    update_delivery_note,
    update_order_delivery_details,
    vulnerable_get_order_by_id,
    vulnerable_list_all_orders,
    vulnerable_search_orders,
)
from modules.privacy import get_role_visibility_matrix
from modules.security import (
    apply_security_headers,
    generate_csp_nonce,
    get_csrf_token,
    validate_delivery_note,
    validate_order_update,
    validate_search_query,
    verify_csrf_request,
)


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    init_db(app.config["DATABASE_PATH"])

    # manual csrf check so vuln mode can toggle off
    app.config["WTF_CSRF_CHECK_DEFAULT"] = False
    CSRFProtect(app)

    limiter = Limiter(
        key_func=get_remote_address,
        app=app,
        storage_uri=app.config.get("RATELIMIT_STORAGE_URI", "memory://"),
        default_limits=[],
    )

    app.teardown_appcontext(close_db)

    def current_mode():
        return get_security_mode(get_db(), app.config["ALLOW_VULNERABLE_DEMO"])

    def load_current_user():
        db = get_db()
        if current_mode() == "hardened":
            token = session.get("secure_session_token")
            if not token:
                return None
            user = validate_secure_session(db, token, idle_timeout=app.config["SESSION_IDLE_TIMEOUT_SECONDS"])
            if user is None:
                session.clear()
            return user

        # vuln mode accepts weak cookie
        weak_cookie = request.cookies.get("ssguard_weak_sid")
        if weak_cookie and weak_cookie.startswith("weak_sess_"):
            uname = weak_cookie.replace("weak_sess_", "", 1)
            row = db.execute("SELECT id, username, full_name, email, role FROM users WHERE username = ?", (uname,)).fetchone()
            if row:
                return dict(row)
        if session.get("vuln_username"):
            row = db.execute("SELECT id, username, full_name, email, role FROM users WHERE username = ?", (session["vuln_username"],)).fetchone()
            if row:
                return dict(row)
        return None

    @app.before_request
    def before_request_hook():
        g.mode = current_mode()
        g.csp_nonce = generate_csp_nonce()
        g.user = load_current_user()

    @app.after_request
    def after_request_hook(response):
        return apply_security_headers(response, getattr(g, "mode", "hardened"))

    @app.context_processor
    def inject_template_globals():
        return {
            "security_mode": getattr(g, "mode", "hardened"),
            "current_user": getattr(g, "user", None),
            "csp_nonce": getattr(g, "csp_nonce", ""),
            "csrf_token_value": get_csrf_token(),
        }

    def login_required(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if g.user is None:
                flash("Please sign in to access SSGuard OMS.", "warning")
                return redirect(url_for("login"))
            return fn(*args, **kwargs)
        return wrapper

    def require_csrf_in_hardened():
        if g.mode != "hardened":
            return None
        ok, reason = verify_csrf_request()
        if not ok:
            db = get_db()
            actor = g.user["username"] if g.user else "anonymous"
            role = g.user["role"] if g.user else "public"
            uid = g.user["id"] if g.user else None
            ip = request.remote_addr or "127.0.0.1"
            log_audit_event(db, action="CSRF_REJECTED", username=actor, role=role, user_id=uid, ip_address=ip, details=f"{request.path} - {reason}")
            create_security_alert(db, severity="HIGH", alert_type="CSRF_BLOCKED", actor=actor, ip_address=ip, summary=f"Blocked request to {request.path}: {reason}")
            return render_template("error.html", code=403, message="CSRF protection rejected this request."), 403
        return None

    # mode toggle route
    @app.route("/toggle-mode", methods=["POST"])
    def toggle_mode():
        db = get_db()
        target = request.form.get("mode")
        if target not in ("hardened", "vulnerable"):
            target = "vulnerable" if g.mode == "hardened" else "hardened"
        new_mode = set_security_mode(db, target, app.config["ALLOW_VULNERABLE_DEMO"])
        actor = g.user["username"] if g.user else "workbench_operator"
        role = g.user["role"] if g.user else "public"
        log_audit_event(db, action="MODE_SWITCHED", username=actor, role=role, user_id=g.user["id"] if g.user else None, ip_address=request.remote_addr or "127.0.0.1", details=f"Switched mode to {new_mode.upper()}.")

        # keep user logged in when switching to hardened
        if new_mode == "hardened" and g.user and not session.get("secure_session_token"):
            tok = create_secure_session(db, g.user["id"], request.remote_addr or "127.0.0.1", app.config["SESSION_ABSOLUTE_TIMEOUT_SECONDS"])
            session["secure_session_token"] = tok
        flash(f"SSGuard OMS switched to {new_mode.upper()} MODE.", "info")
        next_url = request.form.get("next") or request.referrer
        if next_url and next_url.startswith("/"):
            return redirect(next_url)
        return redirect(url_for("dashboard" if g.user else "login"))

    @app.route("/")
    def index():
        return redirect(url_for("dashboard" if g.user else "login"))

    # auth routes
    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit("12 per minute", exempt_when=lambda: current_mode() == "vulnerable")
    def login():
        if request.method == "GET":
            return render_template("login.html")

        db = get_db()
        ip = request.remote_addr or "127.0.0.1"
        if g.mode == "hardened":
            csrf_err = require_csrf_in_hardened()
            if csrf_err is not None:
                return csrf_err

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if g.mode == "vulnerable":
            user, msg, status = vulnerable_authenticate_user(db, username, password)
            if user is None:
                log_audit_event(db, action="LOGIN_FAILED_VULN", username=username or "empty", role="public", ip_address=ip, details=msg)
                flash(msg, "danger")
                return render_template("login.html"), status

            weak_tok = vulnerable_session_token(user["username"], request.cookies.get("ssguard_weak_sid"))
            session["vuln_username"] = user["username"]
            log_audit_event(db, action="LOGIN_SUCCESS_VULN", username=user["username"], role=user["role"], user_id=user["id"], ip_address=ip, details=f"weak_sid={weak_tok}")
            resp = make_response(redirect(url_for("dashboard")))
            # weak cookie on purpose
            resp.set_cookie("ssguard_weak_sid", weak_tok, httponly=False, samesite=None)
            return resp

        user, msg, status, lockout_triggered = secure_authenticate_user(
            db, username, password,
            max_attempts=app.config["MAX_FAILED_LOGIN_ATTEMPTS"],
            lockout_seconds=app.config["ACCOUNT_LOCKOUT_SECONDS"],
        )
        if user is None:
            log_audit_event(db, action="LOGIN_FAILED", username=username or "empty", role="public", ip_address=ip, details=msg)
            if lockout_triggered:
                create_security_alert(db, severity="HIGH", alert_type="BRUTE_FORCE_LOCKOUT", actor=username or "unknown", ip_address=ip, summary=f"Account '{username}' locked after repeated failed logins.")
            flash(msg, "danger")
            return render_template("login.html"), status

        old_token = session.get("secure_session_token")
        session.clear()
        new_token = create_secure_session(db, user["id"], ip, app.config["SESSION_ABSOLUTE_TIMEOUT_SECONDS"], old_token=old_token)
        session["secure_session_token"] = new_token
        log_audit_event(db, action="LOGIN_SUCCESS", username=user["username"], role=user["role"], user_id=user["id"], ip_address=ip, details="Argon2id login ok.")
        resp = make_response(redirect(url_for("dashboard")))
        resp.delete_cookie("ssguard_weak_sid")
        return resp

    @app.route("/logout", methods=["POST", "GET"])
    def logout():
        db = get_db()
        ip = request.remote_addr or "127.0.0.1"
        if g.mode == "hardened" and request.method == "POST":
            csrf_err = require_csrf_in_hardened()
            if csrf_err is not None:
                return csrf_err

        if g.user:
            log_audit_event(db, action="LOGOUT", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], ip_address=ip, details=f"mode={g.mode}")

        if g.mode == "hardened":
            token = session.get("secure_session_token")
            if token:
                revoke_secure_session(db, token)
            session.clear()
            resp = make_response(redirect(url_for("login")))
            resp.delete_cookie("ssguard_weak_sid")
            flash("You have been signed out.", "info")
            return resp

        session.pop("vuln_username", None)
        flash("Signed out (Vulnerable Mode).", "warning")
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        db = get_db()
        return render_template(
            "dashboard.html",
            total_orders=db.execute("SELECT COUNT(*) AS c FROM orders").fetchone()["c"],
            dispatched_orders=db.execute("SELECT COUNT(*) AS c FROM orders WHERE status = 'DISPATCHED'").fetchone()["c"],
            alert_count=db.execute("SELECT COUNT(*) AS c FROM security_alerts").fetchone()["c"],
            audit_status=verify_audit_chain(db),
            recent_alerts=get_recent_alerts(db, limit=5),
            visibility_matrix=get_role_visibility_matrix(),
        )

    # orders and sqli demo
    @app.route("/orders")
    @login_required
    def orders_list():
        db = get_db()
        q = request.args.get("q", "").strip()
        ip = request.remote_addr or "127.0.0.1"
        executed_sql = None
        error_msg = None

        if g.mode == "vulnerable":
            if q:
                try:
                    orders, executed_sql = vulnerable_search_orders(db, q)
                    log_audit_event(db, action="ORDER_SEARCH_VULN", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], ip_address=ip, details=f"query={q!r}")
                except sqlite3.Error as exc:
                    orders = []
                    error_msg = f"SQLite Error (Vulnerable Mode): {exc}"
            else:
                orders = vulnerable_list_all_orders(db)
            return render_template("orders.html", orders=orders, query=q, executed_sql=executed_sql, error_msg=error_msg)

        if q:
            valid, reason = validate_search_query(q)
            if not valid:
                log_audit_event(db, action="SQLI_INPUT_REJECTED", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], ip_address=ip, details=f"query={q!r}")
                flash(f"Search blocked: {reason}", "warning")
                orders = secure_search_orders(db, g.user, "")
                return render_template("orders.html", orders=orders, query=q, executed_sql=None, error_msg=None), 400
            orders = secure_search_orders(db, g.user, q)
        else:
            orders = secure_search_orders(db, g.user, "")

        log_audit_event(db, action="ORDER_SEARCH", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], ip_address=ip, details=f"query={q!r} count={len(orders)}")
        return render_template("orders.html", orders=orders, query=q, executed_sql=None, error_msg=None)

    # order detail, idor, xss, csrf
    @app.route("/orders/<int:order_id>")
    @login_required
    def order_detail(order_id):
        db = get_db()
        ip = request.remote_addr or "127.0.0.1"

        if g.mode == "vulnerable":
            order = vulnerable_get_order_by_id(db, order_id)
            if order is None:
                return render_template("error.html", code=404, message="Order not found."), 404
            log_audit_event(db, action="ORDER_VIEW_VULN", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], order_id=order_id, ip_address=ip)
            return render_template("order_detail.html", order=order, can_edit=True)

        order, status = secure_get_order_for_user(db, g.user, order_id)
        if status == 404:
            return render_template("error.html", code=404, message="Order not found."), 404
        if status == 403:
            log_audit_event(db, action="IDOR_BLOCKED", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], order_id=order_id, ip_address=ip)
            create_security_alert(db, severity="HIGH", alert_type="IDOR_ATTEMPT", actor=g.user["username"], ip_address=ip, summary=f"User '{g.user['username']}' attempted access to order #{order_id}.")
            return render_template("error.html", code=403, message="Access denied."), 403

        log_audit_event(db, action="ORDER_VIEW", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], order_id=order_id, ip_address=ip)
        alert = record_order_access_and_check_anomaly(
            db, f"user:{g.user['id']}:{ip}", g.user["username"], order_id, ip,
            window_seconds=app.config["BULK_ACCESS_WINDOW_SECONDS"],
            threshold=app.config["BULK_ACCESS_ORDER_THRESHOLD"],
        )
        if alert:
            log_audit_event(db, action="BULK_ACCESS_ALERT", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], order_id=order_id, ip_address=ip, details=alert["summary"])
        return render_template("order_detail.html", order=order, can_edit=can_modify_order(g.user))

    @app.route("/orders/<int:order_id>/note", methods=["POST"])
    @login_required
    def update_order_note(order_id):
        db = get_db()
        ip = request.remote_addr or "127.0.0.1"
        note = request.form.get("delivery_note", "")

        if g.mode == "hardened":
            csrf_err = require_csrf_in_hardened()
            if csrf_err is not None:
                return csrf_err
            row = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
            if row is None:
                return render_template("error.html", code=404, message="Order not found."), 404
            if not can_access_order(g.user, dict(row)):
                return render_template("error.html", code=403, message="Access denied."), 403
            ok, reason = validate_delivery_note(note)
            if not ok:
                log_audit_event(db, action="XSS_PAYLOAD_REJECTED", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], order_id=order_id, ip_address=ip, details=reason)
                flash(f"Delivery note rejected: {reason}", "danger")
                return redirect(url_for("order_detail", order_id=order_id)), 400

        update_delivery_note(db, order_id, note)
        log_audit_event(db, action="NOTE_UPDATED", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], order_id=order_id, ip_address=ip)
        flash("Delivery note updated.", "success")
        return redirect(url_for("order_detail", order_id=order_id))

    @app.route("/orders/<int:order_id>/update", methods=["POST"])
    @login_required
    def update_order(order_id):
        db = get_db()
        ip = request.remote_addr or "127.0.0.1"

        if g.mode == "hardened":
            csrf_err = require_csrf_in_hardened()
            if csrf_err is not None:
                return csrf_err
            if not can_modify_order(g.user):
                log_audit_event(db, action="UNAUTHORIZED_EDIT_BLOCKED", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], order_id=order_id, ip_address=ip)
                return render_template("error.html", code=403, message="Not allowed to modify order."), 403

        street_address = request.form.get("street_address", "")
        cod_raw = request.form.get("cod_amount", "")

        if g.mode == "hardened":
            ok, reason, cod_val = validate_order_update(street_address, cod_raw)
            if not ok or cod_val is None:
                flash(f"Validation error: {reason}", "danger")
                return redirect(url_for("order_detail", order_id=order_id)), 400
        else:
            try:
                cod_val = int(cod_raw)
            except (TypeError, ValueError):
                cod_val = 0

        if not update_order_delivery_details(db, order_id, street_address.strip(), cod_val):
            return render_template("error.html", code=404, message="Order not found."), 404

        log_audit_event(db, action="ORDER_MODIFIED", username=g.user["username"], role=g.user["role"], user_id=g.user["id"], order_id=order_id, ip_address=ip)
        flash("Order delivery details updated.", "success")
        return redirect(url_for("order_detail", order_id=order_id))

    # public tracking and api
    @app.route("/tracking", methods=["GET", "POST"])
    def tracking():
        db = get_db()
        ip = request.remote_addr or "127.0.0.1"
        order = None
        lookup_error = None

        if g.mode == "vulnerable":
            raw = request.values.get("order_id", "").strip()
            if raw:
                try:
                    oid = int(raw)
                    order = vulnerable_get_order_by_id(db, oid)
                    if order:
                        log_audit_event(db, action="PUBLIC_TRACKING_IDOR", username="public_visitor", role="public", order_id=oid, ip_address=ip)
                    else:
                        lookup_error = f"No order found for ID {oid}."
                except ValueError:
                    lookup_error = "Order ID must be numeric."
            return render_template("tracking.html", order=order, lookup_error=lookup_error)

        tracking_code = request.values.get("tracking_code", "").strip().upper()
        phone_last4 = request.values.get("phone_last4", "").strip()
        if tracking_code or phone_last4:
            order = secure_tracking_lookup(db, tracking_code, phone_last4)
            if order:
                log_audit_event(db, action="PUBLIC_TRACKING_MASKED", username="public_visitor", role="public", order_id=order["id"], ip_address=ip)
            else:
                lookup_error = "No matching shipment found."
        return render_template("tracking.html", order=order, lookup_error=lookup_error)

    @app.route("/api/tracking/<int:order_id>")
    def api_tracking(order_id):
        db = get_db()
        ip = request.remote_addr or "127.0.0.1"

        if g.mode == "vulnerable":
            order = vulnerable_get_order_by_id(db, order_id)
            if order is None:
                return jsonify({"error": "Order not found"}), 404
            log_audit_event(db, action="API_IDOR_EXPOSURE", username="unauthenticated_client", role="public", order_id=order_id, ip_address=ip)
            return jsonify({
                "mode": "vulnerable",
                "order_id": order["id"],
                "tracking_code": order["tracking_code"],
                "customer_name": order["customer_name"],
                "phone": order["phone"],
                "address": f"{order['street_address']}, {order['district_city']}",
                "shoe_model": order["shoe_model"],
                "shoe_size": order["shoe_size"],
                "cod_amount": order["cod_amount"],
                "status": order["status"],
            }), 200

        log_audit_event(db, action="API_IDOR_BLOCKED", username="unauthenticated_client", role="public", order_id=order_id, ip_address=ip)
        record_order_access_and_check_anomaly(
            db, f"api:{ip}", "unauthenticated_harvester", order_id, ip,
            window_seconds=app.config["BULK_ACCESS_WINDOW_SECONDS"],
            threshold=app.config["BULK_ACCESS_ORDER_THRESHOLD"],
        )
        return jsonify({"mode": "hardened", "error": "Sequential order ID lookup is disabled."}), 403

    @app.route("/csrf-demo")
    @login_required
    def csrf_demo():
        return render_template("csrf_demo.html")

    @app.route("/monitoring")
    @login_required
    def monitoring():
        db = get_db()
        if g.mode == "hardened" and g.user["role"] not in ("admin", "support"):
            return render_template("error.html", code=403, message="Access denied."), 403
        return render_template(
            "monitoring.html",
            chain_result=verify_audit_chain(db),
            logs=get_recent_audit_logs(db, limit=40),
            alerts=get_recent_alerts(db, limit=25),
            visibility_matrix=get_role_visibility_matrix(),
        )

    @app.errorhandler(404)
    def handle_404(_err):
        return render_template("error.html", code=404, message="Resource not found."), 404

    @app.errorhandler(429)
    def handle_429(_err):
        return render_template("error.html", code=429, message="Too many requests."), 429

    @app.errorhandler(500)
    def handle_500(_err):
        return render_template("error.html", code=500, message="Internal server error."), 500

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5055, debug=False)
