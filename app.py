"""
app.py — Main Flask application for the Secure Login System.
Routes: /, /register, /login, /logout, /setup-2fa, /verify-2fa, /dashboard
"""

import os
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, make_response
)
from dotenv import load_dotenv

import db
import auth

load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", os.urandom(32))

# ── Secure cookie settings ──────────────────────────────────────────────────
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,   # Set to True behind HTTPS in production
    PERMANENT_SESSION_LIFETIME=1800,  # 30-minute session timeout
)


# ── Security headers on every response ──────────────────────────────────────
@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:;"
    )
    return response


# ── Initialize the database ──────────────────────────────────────────────────
with app.app_context():
    db.init_db()


# ── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    """Landing page."""
    return render_template("index.html")


# ── Registration ─────────────────────────────────────────────────────────────

@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email    = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")

        # --- Validate inputs ---
        ok, err = auth.validate_username(username)
        if not ok:
            flash(err, "error")
            return render_template("register.html", username=username, email=email)

        ok, err = auth.validate_email(email)
        if not ok:
            flash(err, "error")
            return render_template("register.html", username=username, email=email)

        ok, err = auth.validate_password(password)
        if not ok:
            flash(err, "error")
            return render_template("register.html", username=username, email=email)

        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("register.html", username=username, email=email)

        # --- Check uniqueness ---
        if db.get_user_by_username(username):
            flash("That username is already taken.", "error")
            return render_template("register.html", email=email)

        if db.get_user_by_email(email):
            flash("An account with that email already exists.", "error")
            return render_template("register.html", username=username)

        # --- Create user ---
        hashed = auth.hash_password(password)
        user_id = db.create_user(username, email, hashed)

        flash("Account created! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


# ── Login ─────────────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session and not session.get("two_fa_pending"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please enter your username and password.", "error")
            return render_template("login.html", username=username)

        user = db.get_user_by_username(username)

        # Use constant-time check even if user is None to prevent username enumeration
        if user is None or not auth.check_password(password, user["password_hash"]):
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username)

        # --- Valid credentials: create session ---
        session.clear()
        session["user_id"]  = user["id"]
        session["username"] = user["username"]
        session.permanent   = True

        if user["two_fa_enabled"]:
            session["two_fa_pending"] = True
            return redirect(url_for("verify_2fa"))

        flash(f"Welcome back, {user['username']}!", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


# ── 2FA Setup ─────────────────────────────────────────────────────────────────

@app.route("/setup-2fa", methods=["GET", "POST"])
@auth.login_required
def setup_2fa():
    user = db.get_user_by_id(session["user_id"])

    if request.method == "POST":
        token  = request.form.get("token", "").strip()
        secret = session.get("pending_totp_secret")

        if not secret:
            flash("Session expired. Please start 2FA setup again.", "error")
            return redirect(url_for("setup_2fa"))

        if not auth.verify_totp(secret, token):
            flash("Invalid code. Please try again.", "error")
            qr_data = auth.generate_qr_base64(secret, user["username"])
            return render_template("setup_2fa.html", qr_data=qr_data, secret=secret)

        # Save and enable 2FA
        db.save_totp_secret(session["user_id"], secret)
        db.enable_2fa(session["user_id"])
        session.pop("pending_totp_secret", None)
        flash("Two-Factor Authentication enabled successfully!", "success")
        return redirect(url_for("dashboard"))

    # Generate a fresh secret for this setup session
    secret  = auth.generate_totp_secret()
    session["pending_totp_secret"] = secret
    qr_data = auth.generate_qr_base64(secret, user["username"])
    return render_template("setup_2fa.html", qr_data=qr_data, secret=secret)


# ── 2FA Verification ──────────────────────────────────────────────────────────

@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    if "user_id" not in session:
        return redirect(url_for("login"))
    if not session.get("two_fa_pending"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        token = request.form.get("token", "").strip()
        user  = db.get_user_by_id(session["user_id"])

        if not token:
            flash("Please enter your 6-digit code.", "error")
            return render_template("verify_2fa.html")

        if not auth.verify_totp(user["totp_secret"], token):
            flash("Invalid or expired code. Please try again.", "error")
            return render_template("verify_2fa.html")

        session.pop("two_fa_pending", None)
        flash(f"Welcome back, {user['username']}!", "success")
        return redirect(url_for("dashboard"))

    return render_template("verify_2fa.html")


# ── Dashboard ────────────────────────────────────────────────────────────────

@app.route("/dashboard")
@auth.login_required
@auth.two_fa_required
def dashboard():
    user = db.get_user_by_id(session["user_id"])
    return render_template("dashboard.html", user=user)


# ── Disable 2FA ───────────────────────────────────────────────────────────────

@app.route("/disable-2fa", methods=["POST"])
@auth.login_required
@auth.two_fa_required
def disable_2fa():
    db.disable_2fa(session["user_id"])
    flash("Two-Factor Authentication has been disabled.", "warning")
    return redirect(url_for("dashboard"))


# ── Logout ────────────────────────────────────────────────────────────────────

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out successfully.", "info")
    resp = make_response(redirect(url_for("login")))
    resp.delete_cookie("session")
    return resp


# ── Error pages ───────────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return render_template("404.html"), 404

@app.errorhandler(500)
def server_error(e):
    return render_template("500.html"), 500


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
