import secrets
import time
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError

_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def hash_password(plaintext):
    return _ph.hash(plaintext)


def verify_argon2_password(stored_hash, candidate):
    try:
        return _ph.verify(stored_hash, candidate)
    except (VerifyMismatchError, InvalidHashError):
        return False


# vuln login: plaintext check, user enum, no lockout
def vulnerable_authenticate_user(db, username, password):
    row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        return None, f"Login failed: username '{username}' does not exist.", 401
    if row["vulnerable_password"] != password:
        return None, "Login failed: incorrect password for this user.", 401
    return dict(row), "Authenticated (Vulnerable Mode).", 200


# vuln session: predictable token, no regen
def vulnerable_session_token(username, existing_token=None):
    if existing_token:
        return existing_token
    return f"weak_sess_{username}"


# hardened login: argon2id, lockout, generic error
def secure_authenticate_user(db, username, password, max_attempts=5, lockout_seconds=120):
    now = time.time()
    row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        # dummy verify for timing pad
        try:
            _ph.verify(_ph.hash("dummy_timing_pad"), password)
        except VerifyMismatchError:
            pass
        return None, "Invalid username or password.", 401, False

    if row["locked_until"] and row["locked_until"] > now:
        remaining = int(row["locked_until"] - now)
        return None, f"Account temporarily locked. Retry in {remaining}s.", 429, False

    if not verify_argon2_password(row["password_hash"], password):
        attempts = int(row["failed_attempts"]) + 1
        lockout_triggered = attempts >= max_attempts
        locked_until = now + lockout_seconds if lockout_triggered else 0.0
        db.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
            (attempts, locked_until, row["id"]),
        )
        db.commit()
        if lockout_triggered:
            return None, f"Account temporarily locked after {max_attempts} failed attempts.", 429, True
        return None, "Invalid username or password.", 401, False

    db.execute("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?", (row["id"],))
    db.commit()
    return dict(row), "Authenticated successfully.", 200, False


# regen session token on login
def create_secure_session(db, user_id, ip_address, absolute_timeout=3600, old_token=None):
    if old_token:
        db.execute("UPDATE user_sessions SET is_revoked = 1 WHERE session_token = ?", (old_token,))
    now = time.time()
    new_token = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO user_sessions (session_token, user_id, created_at, last_activity, expires_at, is_revoked, ip_address) "
        "VALUES (?, ?, ?, ?, ?, 0, ?)",
        (new_token, user_id, now, now, now + absolute_timeout, ip_address),
    )
    db.commit()
    return new_token


def validate_secure_session(db, session_token, idle_timeout=900):
    if not session_token:
        return None
    now = time.time()
    row = db.execute(
        "SELECT s.session_token, s.last_activity, s.expires_at, s.is_revoked, "
        "u.id, u.username, u.full_name, u.email, u.role "
        "FROM user_sessions s JOIN users u ON u.id = s.user_id WHERE s.session_token = ?",
        (session_token,),
    ).fetchone()
    if row is None or row["is_revoked"]:
        return None
    if now > row["expires_at"] or (now - row["last_activity"]) > idle_timeout:
        db.execute("UPDATE user_sessions SET is_revoked = 1 WHERE session_token = ?", (session_token,))
        db.commit()
        return None

    db.execute("UPDATE user_sessions SET last_activity = ? WHERE session_token = ?", (now, session_token))
    db.commit()
    return {
        "id": row["id"],
        "username": row["username"],
        "full_name": row["full_name"],
        "email": row["email"],
        "role": row["role"],
        "session_token": row["session_token"],
    }


def revoke_secure_session(db, session_token):
    if not session_token:
        return
    db.execute("UPDATE user_sessions SET is_revoked = 1 WHERE session_token = ?", (session_token,))
    db.commit()
