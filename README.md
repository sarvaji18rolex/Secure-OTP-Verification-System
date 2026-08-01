# SecureAccess &mdash; OTP Verification System

A complete, 100%-free-stack OTP (one-time passcode) authentication system:
Flask backend, MySQL database, Gmail SMTP for email delivery, and an
optional free SMS fallback via carrier email-to-SMS gateways.

Two things make this more than a tutorial-grade OTP demo:

1. **OTPs are hashed, never stored in plain text** &mdash; the same way
   passwords are, using a salted SHA-256 hash. A full database leak does
   not hand out usable codes.
2. **Login is two-step, not just registration.** After registration you
   verify once by email. From then on, every login checks your password
   *and* sends a brand-new OTP for that specific sign-in &mdash; lightweight
   2FA, not just an email-confirmation gate.

Admins get a read-only roster of every user's profile (name, masked email,
phone, verification status, join date) &mdash; but never passwords or OTPs,
because those are never stored anywhere in a readable form, for anyone.

---

## Project structure

```
OTP-Verification-System/
│
├── app.py                 # Flask app: all routes
├── config.py               # Reads settings from environment / .env
├── database.sql            # MySQL schema (users, otp_codes)
├── requirements.txt
├── make_admin.py            # CLI helper to promote a user to admin
├── .env.example             # Copy to .env and fill in your secrets
│
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── register.html
│   ├── verify.html
│   ├── login.html
│   ├── success.html         # user dashboard
│   └── admin.html           # admin roster
│
├── static/
│   ├── css/style.css
│   └── js/script.js
│
└── utils/
    ├── db.py                # MySQL connection pool
    ├── otp_generator.py     # secure OTP generation + hashing
    ├── email_sender.py      # Gmail SMTP sender
    └── sms_sender.py        # free (carrier gateway) SMS sender
```

---

## How the pieces fit together (recommended build order)

The order in most tutorials jumps straight to "generate an OTP" before
there's anywhere to safely put it. Building it in this order avoids
rework:

1. **Schema first.** Design `users` and `otp_codes` before writing any
   route, so you know exactly what a "pending, unverified user" looks like
   in the database (`is_verified = 0`).
2. **Utilities before routes.** Build `otp_generator.py` (generate + hash)
   and `email_sender.py` (send) as standalone, testable functions, with no
   Flask involved yet.
3. **Registration route**, which: validates input &rarr; hashes the
   password &rarr; inserts an unverified user &rarr; issues an OTP.
4. **Verification route**, including expiry and attempt-limit checks
   *before* you build resend, since resend depends on knowing what "the
   current active OTP" means.
5. **Resend**, layered on top of step 4 with its own cooldown + hourly cap
   so it can't be used to spam an inbox or brute-force by attrition.
6. **Login**, reusing the same OTP machinery for a second-factor code.
7. **Session handling + `@login_required` / `@admin_required` decorators.**
8. **Dashboard and admin views**, which are just read-only queries once
   sessions exist.
9. **UI polish last** &mdash; it's much easier to style a flow you know
   works than to guess at states (error, expired, locked out) up front.

---

## Setup

### 1. Install MySQL (free)

Easiest path: install [XAMPP](https://www.apachefriends.org/) and start
the MySQL service, or install MySQL Community Server directly. Both are
free.

### 2. Create the database

```bash
mysql -u root -p < database.sql
```
(or paste `database.sql` into phpMyAdmin's SQL tab)

### 3. Get a free Gmail App Password

1. Turn on 2-Step Verification on your Google account.
2. Visit https://myaccount.google.com/apppasswords and generate an app
   password for "Mail".
3. Keep it handy for the next step.

### 4. Configure environment variables

```bash
cp .env.example .env
```

Edit `.env` and fill in `SECRET_KEY`, your MySQL credentials, and
`SMTP_EMAIL` / `SMTP_APP_PASSWORD`.

### 5. Install dependencies & run

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Visit http://localhost:5000

### 6. Promote yourself to admin (optional)

Register + verify a normal account first, then:

```bash
python make_admin.py you@example.com
```

Log out and back in to see the admin roster at `/admin`.

---

## About "free SMS"

There is no paid-free-forever SMS API that reliably texts phones worldwide
at $0 cost &mdash; that's a real constraint, not a corner we cut. The one
approach that's genuinely free is an **email-to-SMS gateway**: carriers
like AT&T, T-Mobile, and Verizon will turn an email sent to
`number@carrier-gateway.com` into a text message. `utils/sms_sender.py`
implements this, off by default (`ENABLE_SMS_OTP=false`), with its
limitations documented in the file: US carriers only, no delivery
guarantee, and the user has to tell you their carrier.

If you later need reliable, worldwide SMS, swap only that one file for a
paid provider (Twilio, MSG91, etc.) &mdash; nothing else in the project
needs to change.

---

## Security notes

- Passwords: hashed with Werkzeug's `generate_password_hash` (PBKDF2 +
  per-password salt).
- OTPs: salted SHA-256, single-use, expire after 5 minutes, max 5 verify
  attempts before lockout, max 5 resends per hour with a 60-second
  cooldown between them.
- All SQL uses parameterized queries.
- CSRF tokens on every form.
- Login lockout: 5 failed password attempts locks the account for 15
  minutes.
- Admin view never exposes password hashes or OTP values &mdash; they
  aren't queried, and they wouldn't be human-readable even if they were.

This is a solid learning/portfolio project. Before using it for anything
with real users, add HTTPS (a reverse proxy like Nginx + Let's Encrypt is
free), rate-limit the login/register endpoints at the network level, and
consider a managed secrets store instead of a `.env` file.
