"""
OTP Verification System - Flask backend.

Flow:
  1. /register  -> creates an unverified user, issues an OTP, emails it
  2. /verify    -> checks the OTP, marks the user verified, logs them in
  3. /resend-otp -> reissues an OTP (rate-limited)
  4. /login     -> checks email+password; verified users get a login OTP too
                    (a lightweight, opt-in style of 2FA) before a session starts
  5. /dashboard -> the logged-in user's own profile
  6. /admin     -> admin-only view of every user's profile, with emails
                    masked and NO password hashes or OTPs ever exposed
"""

import re
import secrets
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

from config import Config
from utils.db import get_db
from utils.otp_generator import generate_otp, make_stored_value, verify_otp
from utils.email_sender import send_otp_email
from utils.sms_sender import send_otp_sms, CARRIER_GATEWAYS

app = Flask(__name__)
app.config.from_object(Config)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ------------------------------------------------------------------
# Small helpers
# ------------------------------------------------------------------

def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = get_csrf_token


def csrf_protect():
    token = session.get("csrf_token")
    submitted = request.form.get("csrf_token")
    if not token or not submitted or not secrets.compare_digest(token, submitted):
        flash("Your session expired. Please try again.", "error")
        return False
    return True


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("is_admin"):
            flash("Admin access only.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def mask_email(email: str) -> str:
    """user@example.com -> us***@example.com"""
    name, _, domain = email.partition("@")
    if len(name) <= 2:
        masked = name[0] + "*"
    else:
        masked = name[:2] + "*" * (len(name) - 2)
    return f"{masked}@{domain}"


# ------------------------------------------------------------------
# OTP issuing / verifying
# ------------------------------------------------------------------

def issue_otp(user_id: int, purpose: str, email: str, is_resend: bool = False,
              phone: str = None, carrier: str = None):
    """
    Create + send a fresh OTP for a user. Returns (ok: bool, message: str).
    Handles resend cooldown and hourly resend caps.
    """
    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute(
            "SELECT * FROM otp_codes WHERE user_id=%s AND purpose=%s "
            "ORDER BY id DESC LIMIT 1",
            (user_id, purpose),
        )
        last = cur.fetchone()

        now = datetime.utcnow()
        window_start = now
        resend_count = 0

        if last:
            if last["window_start"] and now - last["window_start"] < timedelta(hours=1):
                window_start = last["window_start"]
                resend_count = last["resend_count"]

            if is_resend:
                if last["last_sent_at"] and \
                        now - last["last_sent_at"] < timedelta(seconds=Config.OTP_RESEND_COOLDOWN_SECONDS):
                    wait = Config.OTP_RESEND_COOLDOWN_SECONDS - (now - last["last_sent_at"]).seconds
                    return False, f"Please wait {wait}s before requesting another code."
                if resend_count >= Config.OTP_MAX_RESENDS_PER_HOUR:
                    return False, "Too many resend attempts. Please try again in an hour."
                resend_count += 1

        # invalidate any still-active OTP for this user/purpose
        cur.execute(
            "UPDATE otp_codes SET is_used=1 WHERE user_id=%s AND purpose=%s AND is_used=0",
            (user_id, purpose),
        )

        otp = generate_otp(Config.OTP_LENGTH)
        stored_value = make_stored_value(otp)
        expires_at = now + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)

        cur.execute(
            "INSERT INTO otp_codes (user_id, otp_hash, purpose, attempts, "
            "resend_count, window_start, last_sent_at, expires_at) "
            "VALUES (%s,%s,%s,0,%s,%s,%s,%s)",
            (user_id, stored_value, purpose, resend_count, window_start, now, expires_at),
        )
        db.commit()

        email_ok = send_otp_email(email, otp, purpose)

        sms_ok = True
        if Config.ENABLE_SMS_OTP and phone and carrier:
            sms_ok = send_otp_sms(phone, carrier, otp)

        if not email_ok:
            return False, "Could not send the email. Check your SMTP settings."
        if Config.ENABLE_SMS_OTP and phone and carrier and not sms_ok:
            return True, "Code emailed, but the SMS could not be delivered."
        return True, "Verification code sent."
    finally:
        cur.close()
        db.close()


def check_otp(user_id: int, purpose: str, submitted_code: str):
    """Returns (ok: bool, message: str)."""
    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute(
            "SELECT * FROM otp_codes WHERE user_id=%s AND purpose=%s AND is_used=0 "
            "ORDER BY id DESC LIMIT 1",
            (user_id, purpose),
        )
        row = cur.fetchone()
        if not row:
            return False, "No active code found. Please request a new one."

        if datetime.utcnow() > row["expires_at"]:
            cur.execute("UPDATE otp_codes SET is_used=1 WHERE id=%s", (row["id"],))
            db.commit()
            return False, "That code has expired. Please request a new one."

        if row["attempts"] >= Config.OTP_MAX_VERIFY_ATTEMPTS:
            cur.execute("UPDATE otp_codes SET is_used=1 WHERE id=%s", (row["id"],))
            db.commit()
            return False, "Too many incorrect attempts. Please request a new code."

        if verify_otp(submitted_code, row["otp_hash"]):
            cur.execute("UPDATE otp_codes SET is_used=1 WHERE id=%s", (row["id"],))
            db.commit()
            return True, "Verified."
        else:
            cur.execute("UPDATE otp_codes SET attempts = attempts + 1 WHERE id=%s", (row["id"],))
            db.commit()
            remaining = Config.OTP_MAX_VERIFY_ATTEMPTS - (row["attempts"] + 1)
            return False, f"Incorrect code. {max(remaining, 0)} attempt(s) left."
    finally:
        cur.close()
        db.close()


# ------------------------------------------------------------------
# Routes
# ------------------------------------------------------------------

@app.route("/")
def index():
    if session.get("is_admin"):
        return redirect(url_for("admin_dashboard"))
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", carriers=CARRIER_GATEWAYS.keys(),
                                sms_enabled=Config.ENABLE_SMS_OTP)

    if not csrf_protect():
        return redirect(url_for("register"))

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    carrier = request.form.get("carrier", "").strip()
    password = request.form.get("password", "")
    confirm = request.form.get("confirm_password", "")

    if not name or not email or not password:
        flash("Name, email and password are required.", "error")
        return redirect(url_for("register"))
    if not EMAIL_RE.match(email):
        flash("Please enter a valid email address.", "error")
        return redirect(url_for("register"))
    if len(password) < 8:
        flash("Password must be at least 8 characters.", "error")
        return redirect(url_for("register"))
    if password != confirm:
        flash("Passwords do not match.", "error")
        return redirect(url_for("register"))

    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute("SELECT id, is_verified FROM users WHERE email=%s", (email,))
        existing = cur.fetchone()

        if existing and existing["is_verified"]:
            flash("An account with that email already exists. Please log in.", "error")
            return redirect(url_for("login"))

        password_hash = generate_password_hash(password)

        if existing:
            # unverified leftover registration - update it and re-send a code
            user_id = existing["id"]
            cur.execute(
                "UPDATE users SET name=%s, phone=%s, password_hash=%s WHERE id=%s",
                (name, phone, password_hash, user_id),
            )
        else:
            cur.execute(
                "INSERT INTO users (name, email, phone, password_hash) VALUES (%s,%s,%s,%s)",
                (name, email, phone, password_hash),
            )
            user_id = cur.lastrowid
        db.commit()
    finally:
        cur.close()
        db.close()

    ok, message = issue_otp(user_id, "register", email, phone=phone, carrier=carrier)
    if not ok:
        flash(message, "error")
        return redirect(url_for("register"))

    session["pending_user_id"] = user_id
    session["pending_purpose"] = "register"
    flash(message, "success")
    return redirect(url_for("verify"))


@app.route("/verify", methods=["GET", "POST"])
def verify():
    user_id = session.get("pending_user_id")
    purpose = session.get("pending_purpose")
    if not user_id or not purpose:
        flash("Nothing to verify. Please register or log in first.", "error")
        return redirect(url_for("register"))

    if request.method == "GET":
        return render_template("verify.html", expiry_minutes=Config.OTP_EXPIRY_MINUTES)

    if not csrf_protect():
        return redirect(url_for("verify"))

    submitted = "".join(request.form.get(f"digit{i}", "") for i in range(1, Config.OTP_LENGTH + 1))
    if len(submitted) != Config.OTP_LENGTH or not submitted.isdigit():
        flash("Please enter the full code.", "error")
        return redirect(url_for("verify"))

    ok, message = check_otp(user_id, purpose, submitted)
    if not ok:
        flash(message, "error")
        return redirect(url_for("verify"))

    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        if purpose == "register":
            cur.execute("UPDATE users SET is_verified=1 WHERE id=%s", (user_id,))
            db.commit()

        cur.execute("SELECT id, name, is_admin FROM users WHERE id=%s", (user_id,))
        user = cur.fetchone()
    finally:
        cur.close()
        db.close()

    session.pop("pending_user_id", None)
    session.pop("pending_purpose", None)
    session.permanent = True
    session["user_id"] = user["id"]
    session["is_admin"] = bool(user["is_admin"])

    flash(f"Welcome, {user['name']}!", "success")
    return redirect(url_for("admin_dashboard") if user["is_admin"] else url_for("dashboard"))


@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    user_id = session.get("pending_user_id")
    purpose = session.get("pending_purpose")
    if not user_id or not purpose:
        flash("Nothing to resend. Please register or log in first.", "error")
        return redirect(url_for("register"))

    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute("SELECT email, phone FROM users WHERE id=%s", (user_id,))
        user = cur.fetchone()
    finally:
        cur.close()
        db.close()

    ok, message = issue_otp(user_id, purpose, user["email"], is_resend=True, phone=user["phone"])
    flash(message, "success" if ok else "error")
    return redirect(url_for("verify"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    if not csrf_protect():
        return redirect(url_for("login"))

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM users WHERE email=%s", (email,))
        user = cur.fetchone()

        if not user:
            flash("Invalid email or password.", "error")
            return redirect(url_for("login"))

        if user["locked_until"] and datetime.utcnow() < user["locked_until"]:
            flash("Too many failed attempts. Please try again later.", "error")
            return redirect(url_for("login"))

        if not check_password_hash(user["password_hash"], password):
            failed = user["failed_logins"] + 1
            locked_until = None
            if failed >= 5:
                locked_until = datetime.utcnow() + timedelta(minutes=15)
                failed = 0
            cur.execute(
                "UPDATE users SET failed_logins=%s, locked_until=%s WHERE id=%s",
                (failed, locked_until, user["id"]),
            )
            db.commit()
            flash("Invalid email or password.", "error")
            return redirect(url_for("login"))

        # correct password
        cur.execute(
            "UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=%s", (user["id"],)
        )
        db.commit()

        if not user["is_verified"]:
            ok, message = issue_otp(user["id"], "register", user["email"], phone=user["phone"])
            session["pending_user_id"] = user["id"]
            session["pending_purpose"] = "register"
            flash("Please verify your email first. " + message, "error")
            return redirect(url_for("verify"))
    finally:
        cur.close()
        db.close()

    # second factor: send a fresh one-time code for this login
    ok, message = issue_otp(user["id"], "login", user["email"], phone=user["phone"])
    if not ok:
        flash(message, "error")
        return redirect(url_for("login"))

    session["pending_user_id"] = user["id"]
    session["pending_purpose"] = "login"
    flash(message, "success")
    return redirect(url_for("verify"))


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute(
            "SELECT name, email, phone, created_at FROM users WHERE id=%s",
            (session["user_id"],),
        )
        user = cur.fetchone()

        cur.execute(
            "SELECT id, title, content, created_at FROM notes WHERE user_id=%s ORDER BY created_at DESC",
            (session["user_id"],),
        )
        notes = cur.fetchall()

        cur.execute(
            "SELECT id, event_date, title, description FROM calendar_events WHERE user_id=%s ORDER BY event_date ASC",
            (session["user_id"],),
        )
        events = cur.fetchall()
    finally:
        cur.close()
        db.close()
    return render_template("success.html", user=user, notes=notes, events=events)

@app.route("/add-note", methods=["POST"])
@login_required
def add_note():
    if not csrf_protect():
        return redirect(url_for("dashboard"))
    title = request.form.get("title", "").strip()
    content = request.form.get("content", "").strip()
    if title and content:
        db = get_db()
        cur = db.cursor()
        try:
            cur.execute(
                "INSERT INTO notes (user_id, title, content) VALUES (%s, %s, %s)",
                (session["user_id"], title, content)
            )
            db.commit()
            flash("Note added successfully.", "success")
        finally:
            cur.close()
            db.close()
    else:
        flash("Title and content are required.", "error")
    return redirect(url_for("dashboard"))

@app.route("/delete-note/<int:note_id>", methods=["POST"])
@login_required
def delete_note(note_id):
    if not csrf_protect():
        return redirect(url_for("dashboard"))
    db = get_db()
    cur = db.cursor()
    try:
        cur.execute("DELETE FROM notes WHERE id=%s AND user_id=%s", (note_id, session["user_id"]))
        db.commit()
        flash("Note deleted.", "success")
    finally:
        cur.close()
        db.close()
    return redirect(url_for("dashboard"))

@app.route("/add-event", methods=["POST"])
@login_required
def add_event():
    if not csrf_protect():
        return redirect(url_for("dashboard"))
    event_date = request.form.get("event_date", "").strip()
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    if event_date and title:
        db = get_db()
        cur = db.cursor()
        try:
            cur.execute(
                "INSERT INTO calendar_events (user_id, event_date, title, description) VALUES (%s, %s, %s, %s)",
                (session["user_id"], event_date, title, description)
            )
            db.commit()
            flash("Event added successfully.", "success")
        finally:
            cur.close()
            db.close()
    else:
        flash("Date and title are required.", "error")
    return redirect(url_for("dashboard"))

@app.route("/delete-event/<int:event_id>", methods=["POST"])
@login_required
def delete_event(event_id):
    if not csrf_protect():
        return redirect(url_for("dashboard"))
    db = get_db()
    cur = db.cursor()
    try:
        cur.execute("DELETE FROM calendar_events WHERE id=%s AND user_id=%s", (event_id, session["user_id"]))
        db.commit()
        flash("Event deleted.", "success")
    finally:
        cur.close()
        db.close()
    return redirect(url_for("dashboard"))



@app.route("/admin")
@admin_required
def admin_dashboard():
    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute(
            "SELECT id, name, email, phone, is_verified, created_at FROM users "
            "ORDER BY created_at DESC"
        )
        users = cur.fetchall()
    finally:
        cur.close()
        db.close()

    # Admin sees profiles, never credentials/OTPs: mask emails, drop password/otp fields entirely
    for u in users:
        u["email"] = mask_email(u["email"])

    return render_template("admin.html", users=users)


if __name__ == "__main__":
    app.run(debug=True)
