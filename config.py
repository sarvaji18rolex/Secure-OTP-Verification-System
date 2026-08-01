"""
Central configuration for the OTP Verification System.

Everything secret (DB password, Gmail app password, Flask secret key) is read
from environment variables so nothing sensitive is hard-coded or committed to
version control. Copy `.env.example` to `.env` and fill in your own values.
"""

import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()  # loads variables from a .env file if present


class Config:
    # --- Flask ---
    SECRET_KEY = os.getenv("SECRET_KEY", "change-this-in-production")
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)

    # --- MySQL (works with free local MySQL / XAMPP) ---
    MYSQL_HOST = os.getenv("MYSQL_HOST", "localhost")
    MYSQL_USER = os.getenv("MYSQL_USER", "root")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
    MYSQL_DB = os.getenv("MYSQL_DB", "otp_verification_system")
    MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306"))

    # --- Gmail SMTP (100% free) ---
    # Use a Gmail "App Password", not your normal Gmail password.
    # Generate one at: https://myaccount.google.com/apppasswords
    SMTP_SERVER = "smtp.gmail.com"
    SMTP_PORT = 465
    SMTP_EMAIL = os.getenv("SMTP_EMAIL")
    SMTP_APP_PASSWORD = os.getenv("SMTP_APP_PASSWORD")

    # --- Free "SMS" via carrier email-to-SMS gateways ---
    # This is genuinely free (it just sends an email) but only works for a
    # handful of carriers and is not guaranteed to be instant or reliable.
    # See utils/sms_sender.py and README.md for details and limitations.
    ENABLE_SMS_OTP = os.getenv("ENABLE_SMS_OTP", "false").lower() == "true"

    # --- OTP behaviour ---
    OTP_LENGTH = 6
    OTP_EXPIRY_MINUTES = 5
    OTP_RESEND_COOLDOWN_SECONDS = 60      # must wait this long between resends
    OTP_MAX_RESENDS_PER_HOUR = 5          # anti-spam / anti-abuse cap
    OTP_MAX_VERIFY_ATTEMPTS = 5           # wrong guesses allowed before lockout
