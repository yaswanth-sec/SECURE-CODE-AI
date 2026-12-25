"""Authentication blueprint: registration, email verification, OTP login, and optional OAuth2."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from flask import Blueprint, current_app, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from backend.auth.email_service import is_smtp_configured, send_security_code_email
from backend.config import Config
from backend import database as db
from backend.security.rate_limit import rate_limiter
from backend.security.validation import is_valid_email

try:
    from authlib.integrations.flask_client import OAuth

    AUTHLIB_OK = True
except Exception:
    AUTHLIB_OK = False

auth_bp = Blueprint("auth", __name__)
_oauth = None


def init_oauth(app):
    global _oauth
    if not AUTHLIB_OK:
        return
    _oauth = OAuth(app)
    if Config.GOOGLE_CLIENT_ID and Config.GOOGLE_CLIENT_SECRET:
        _oauth.register(
            name="google",
            client_id=Config.GOOGLE_CLIENT_ID,
            client_secret=Config.GOOGLE_CLIENT_SECRET,
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile"},
        )
    if Config.GITHUB_CLIENT_ID and Config.GITHUB_CLIENT_SECRET:
        _oauth.register(
            name="github",
            client_id=Config.GITHUB_CLIENT_ID,
            client_secret=Config.GITHUB_CLIENT_SECRET,
            access_token_url="https://github.com/login/oauth/access_token",
            authorize_url="https://github.com/login/oauth/authorize",
            api_base_url="https://api.github.com/",
            client_kwargs={"scope": "read:user user:email"},
        )


def oauth_configured(provider):
    if not AUTHLIB_OK or _oauth is None:
        return False
    if provider == "google":
        return bool(Config.GOOGLE_CLIENT_ID and Config.GOOGLE_CLIENT_SECRET)
    if provider == "github":
        return bool(Config.GITHUB_CLIENT_ID and Config.GITHUB_CLIENT_SECRET)
    return False


def _hash_code(email, code):
    key = (current_app.secret_key or Config.SECRET_KEY).encode("utf-8")
    msg = f"{email.lower()}:{code.strip()}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _new_code():
    return f"{secrets.randbelow(1000000):06d}"


def _expiry_iso():
    return (datetime.now(timezone.utc) + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)).isoformat()


def _is_expired(iso_str):
    try:
        return datetime.now(timezone.utc) > datetime.fromisoformat(iso_str)
    except Exception:
        return True


def _cooldown_remaining(last_sent_iso):
    try:
        last_dt = datetime.fromisoformat(last_sent_iso)
        elapsed = (datetime.now(timezone.utc) - last_dt).total_seconds()
        rem = int(Config.OTP_RESEND_COOLDOWN_SECONDS - elapsed)
        return max(0, rem)
    except Exception:
        return 0


def _start_session(email, name, provider):
    session.clear()
    session.permanent = True
    session["user"] = {"email": email, "name": name, "provider": provider}
    session["expires_at"] = (
        datetime.now(timezone.utc) + timedelta(minutes=Config.SESSION_LIFETIME_MINUTES)
    ).isoformat()


@auth_bp.post("/api/auth/register")
def register():
    ip = request.remote_addr or "local"
    if not rate_limiter.allow(f"register:{ip}", 10, 300):
        return jsonify(error="Too many registration requests. Please wait a few minutes."), 429

    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if len(name) < 2:
        return jsonify(error="Enter your full name (at least 2 characters)."), 400
    if not is_valid_email(email):
        return jsonify(error="Enter a valid email address."), 400
    if len(password) < 8:
        return jsonify(error="Password must be at least 8 characters."), 400
    if not is_smtp_configured():
        return (
            jsonify(
                error="Email verification is unavailable because SMTP is not configured. "
                "Set SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, and SMTP_FROM."
            ),
            503,
        )

    existing = db.get_user(email)
    if existing and existing.get("verified"):
        return jsonify(error="An account with this email already exists. Please sign in."), 409

    pending = db.get_verification_code(email)
    if pending:
        rem = _cooldown_remaining(pending["last_sent_at"])
        if rem > 0:
            return jsonify(error=f"Please wait {rem}s before requesting another verification email."), 429

    code = _new_code()
    now_iso = db.utc_now()
    db.save_verification_code(
        email=email,
        name=name,
        password_hash=generate_password_hash(password),
        code_hash=_hash_code(email, code),
        expires_at=_expiry_iso(),
        last_sent_at=now_iso,
    )
    try:
        send_security_code_email(email, name, code, purpose="verification")
    except Exception as exc:
        return jsonify(error=f"Failed to send verification email: {type(exc).__name__}"), 502

    db.log_audit(email, "register_verification_sent", "Verification email sent")
    return jsonify(ok=True, message="Verification email sent")


@auth_bp.post("/api/auth/verify-email")
def verify_email():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    code = (data.get("code") or "").strip()

    if not is_valid_email(email) or not code:
        return jsonify(error="Email and verification code are required."), 400

    record = db.get_verification_code(email)
    if not record:
        return jsonify(error="No pending verification found for this email."), 400
    if _is_expired(record["expires_at"]):
        return jsonify(error="Code expired"), 400
    if record["attempts"] >= Config.OTP_MAX_ATTEMPTS:
        return jsonify(error="Too many attempts"), 429

    if not hmac.compare_digest(_hash_code(email, code), record["code_hash"]):
        db.increment_verification_attempts(email)
        return jsonify(error="Invalid code"), 400

    db.promote_verified_user(email, record["name"], record["password_hash"])
    db.log_audit(email, "email_verified", "Account activated")
    _start_session(email, record["name"], "Email")
    return jsonify(ok=True, message="Verification successful")


@auth_bp.post("/api/auth/login")
def login():
    ip = request.remote_addr or "local"
    if not rate_limiter.allow(f"login:{ip}", 15, 300):
        return jsonify(error="Too many login attempts. Please wait a few minutes."), 429

    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    user = db.get_user(email)
    if (
        not user
        or not user.get("verified")
        or not user.get("password_hash")
        or not check_password_hash(user["password_hash"], password)
    ):
        return jsonify(error="Invalid email/password or unverified account."), 401

    if not is_smtp_configured():
        return (
            jsonify(
                error="Email OTP login requires SMTP configuration. "
                "Set SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, and SMTP_FROM."
            ),
            503,
        )

    existing_otp = db.get_login_otp(email)
    if existing_otp:
        rem = _cooldown_remaining(existing_otp["last_sent_at"])
        if rem > 0:
            return jsonify(error=f"Please wait {rem}s before requesting another login code."), 429

    code = _new_code()
    db.save_login_otp(email, _hash_code(email, code), _expiry_iso(), db.utc_now())
    try:
        send_security_code_email(email, user["name"], code, purpose="login")
    except Exception as exc:
        return jsonify(error=f"Failed to send login OTP email: {type(exc).__name__}"), 502

    db.log_audit(email, "login_otp_sent", "Login OTP emailed")
    return jsonify(ok=True, otp_required=True, message="Authentication code sent to your email.")


@auth_bp.post("/api/auth/verify-login")
def verify_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    code = (data.get("code") or "").strip()

    if not is_valid_email(email) or not code:
        return jsonify(error="Email and authentication code are required."), 400

    record = db.get_login_otp(email)
    if not record:
        return jsonify(error="No active login code found. Please sign in again."), 400
    if _is_expired(record["expires_at"]):
        db.delete_login_otp(email)
        return jsonify(error="Code expired"), 400
    if record["attempts"] >= Config.OTP_MAX_ATTEMPTS:
        return jsonify(error="Too many attempts"), 429

    if not hmac.compare_digest(_hash_code(email, code), record["code_hash"]):
        db.increment_login_otp_attempts(email)
        return jsonify(error="Invalid code"), 400

    db.delete_login_otp(email)
    user = db.get_user(email)
    if not user:
        return jsonify(error="User not found."), 404

    _start_session(email, user["name"], "Email + OTP")
    db.log_audit(email, "login_success", "Email OTP verified")
    return jsonify(ok=True, message="Login successful")


@auth_bp.post("/api/auth/resend-code")
def resend_code():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    purpose = (data.get("purpose") or "verification").strip().lower()

    if not is_valid_email(email):
        return jsonify(error="Valid email is required."), 400
    if not is_smtp_configured():
        return jsonify(error="SMTP is not configured."), 503

    if purpose == "login":
        user = db.get_user(email)
        if not user or not user.get("verified"):
            return jsonify(error="Verified account not found."), 404
        existing = db.get_login_otp(email)
        if existing:
            rem = _cooldown_remaining(existing["last_sent_at"])
            if rem > 0:
                return jsonify(error=f"Please wait {rem}s before resending."), 429
        code = _new_code()
        db.save_login_otp(email, _hash_code(email, code), _expiry_iso(), db.utc_now())
        send_security_code_email(email, user["name"], code, purpose="login")
        return jsonify(ok=True, message="Login OTP resent.")

    pending = db.get_verification_code(email)
    if not pending:
        return jsonify(error="No pending verification found."), 404
    rem = _cooldown_remaining(pending["last_sent_at"])
    if rem > 0:
        return jsonify(error=f"Please wait {rem}s before resending."), 429
    code = _new_code()
    db.save_verification_code(
        email, pending["name"], pending["password_hash"], _hash_code(email, code), _expiry_iso(), db.utc_now()
    )
    send_security_code_email(email, pending["name"], code, purpose="verification")
    return jsonify(ok=True, message="Verification email sent")


@auth_bp.post("/api/auth/logout")
def api_logout():
    user = session.get("user")
    if user:
        db.log_audit(user["email"], "logout", "User signed out")
    session.clear()
    return jsonify(ok=True)


@auth_bp.get("/logout")
def logout_redirect():
    user = session.get("user")
    if user:
        db.log_audit(user["email"], "logout", "User signed out")
    session.clear()
    return redirect(url_for("home"))


@auth_bp.get("/login/<provider>")
def login_provider(provider):
    if provider not in ("google", "github"):
        return "Unsupported provider", 400
    if not oauth_configured(provider):
        return (
            jsonify(
                error=f"{provider.title()} OAuth is not configured. "
                f"Set {provider.upper()}_CLIENT_ID and {provider.upper()}_CLIENT_SECRET environment variables."
            ),
            503,
        )
    client = _oauth.create_client(provider)
    redirect_uri = url_for(f"auth.auth_{provider}", _external=True)
    return client.authorize_redirect(redirect_uri)


@auth_bp.get("/auth/google")
def auth_google():
    if not oauth_configured("google"):
        return "Google OAuth is not configured.", 503
    client = _oauth.create_client("google")
    token = client.authorize_access_token()
    info = token.get("userinfo") or {}
    email = (info.get("email") or "").lower()
    if not email or info.get("email_verified") is False:
        return "Google account email is not verified.", 403
    name = info.get("name") or email
    db.upsert_oauth_user(email, name, "Google")
    db.log_audit(email, "oauth_login", "Google OAuth")
    _start_session(email, name, "Google")
    return redirect(url_for("home"))


@auth_bp.get("/auth/github")
def auth_github():
    if not oauth_configured("github"):
        return "GitHub OAuth is not configured.", 503
    client = _oauth.create_client("github")
    token = client.authorize_access_token()
    profile = client.get("user").json()
    email_resp = client.get("user/emails")
    emails = email_resp.json() if email_resp.ok else []
    verified = next((e for e in emails if e.get("primary") and e.get("verified")), None)
    email = ((verified or {}).get("email") or profile.get("email") or "").lower()
    if not email:
        return "No verified GitHub email was available.", 403
    name = profile.get("name") or profile.get("login") or email
    db.upsert_oauth_user(email, name, "GitHub")
    db.log_audit(email, "oauth_login", "GitHub OAuth")
    _start_session(email, name, "GitHub")
    return redirect(url_for("home"))
