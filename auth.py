"""
auth.py — Authentication helpers: bcrypt hashing, TOTP 2FA, session decorators,
          and input validation/sanitization.
"""

import re
import bcrypt
import pyotp
import qrcode
import io
import base64
from functools import wraps
from flask import session, redirect, url_for, flash

# ---------------------------------------------------------------------------
# Password helpers
# ---------------------------------------------------------------------------

BCRYPT_ROUNDS = 12   # Work factor — increase over time as hardware speeds up


def hash_password(plain_password: str) -> str:
    """Hash a plain-text password with bcrypt. Returns a utf-8 string."""
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt(rounds=BCRYPT_ROUNDS))
    return hashed.decode("utf-8")


def check_password(plain_password: str, hashed: str) -> bool:
    """
    Constant-time bcrypt comparison — safe against timing attacks.
    Returns True if the password matches.
    """
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed.encode("utf-8"))


# ---------------------------------------------------------------------------
# TOTP 2FA helpers
# ---------------------------------------------------------------------------

APP_NAME = "SecureLoginSystem"


def generate_totp_secret() -> str:
    """Generate a fresh base32 TOTP secret."""
    return pyotp.random_base32()


def get_totp_uri(secret: str, username: str) -> str:
    """Build the otpauth:// URI for QR code generation."""
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=username, issuer_name=APP_NAME)


def generate_qr_base64(secret: str, username: str) -> str:
    """
    Generate a QR code PNG from the TOTP URI and return it as a
    base64-encoded data URI suitable for embedding in HTML.
    """
    uri = get_totp_uri(secret, username)
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=6,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="white", back_color="#0f0f1a")

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    b64 = base64.b64encode(buf.read()).decode("utf-8")
    return f"data:image/png;base64,{b64}"


def verify_totp(secret: str, token: str) -> bool:
    """
    Verify a TOTP token with a ±1 window (allows for 30s clock drift).
    Returns True if valid.
    """
    totp = pyotp.TOTP(secret)
    return totp.verify(token, valid_window=1)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,32}$")
EMAIL_RE    = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_username(username: str):
    """Returns (True, '') or (False, error_message)."""
    username = username.strip()
    if not username:
        return False, "Username is required."
    if not USERNAME_RE.match(username):
        return False, "Username must be 3–32 characters: letters, digits, underscores."
    return True, ""


def validate_email(email: str):
    """Returns (True, '') or (False, error_message)."""
    email = email.strip().lower()
    if not email:
        return False, "Email is required."
    if not EMAIL_RE.match(email):
        return False, "Please enter a valid email address."
    return True, ""


def validate_password(password: str):
    """
    Password policy:
      - At least 8 characters
      - At least one uppercase letter
      - At least one digit
      - At least one special character
    Returns (True, '') or (False, error_message).
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one digit."
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-]", password):
        return False, "Password must contain at least one special character."
    return True, ""


# ---------------------------------------------------------------------------
# Session / route protection
# ---------------------------------------------------------------------------

def login_required(f):
    """Decorator: redirect to /login if the user is not authenticated."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def two_fa_required(f):
    """Decorator: redirect to 2FA verification if 2FA not yet verified this session."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login"))
        if session.get("two_fa_pending"):
            return redirect(url_for("verify_2fa"))
        return f(*args, **kwargs)
    return decorated
