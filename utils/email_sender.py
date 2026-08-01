"""
Sends OTP emails using Gmail SMTP (completely free - no paid API needed).

Setup (one-time, free):
1. Turn on 2-Step Verification on your Google account.
2. Go to https://myaccount.google.com/apppasswords and create an
   "App Password" for Mail.
3. Put your Gmail address and the 16-character app password into your
   .env file as SMTP_EMAIL and SMTP_APP_PASSWORD.
"""

import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from config import Config


def _build_otp_html(otp: str, purpose: str, expiry_minutes: int) -> str:
    action = "complete your registration" if purpose == "register" else "log in"
    return f"""
    <div style="font-family: Arial, sans-serif; max-width: 480px; margin: auto;
                border: 1px solid #e5e5e5; border-radius: 12px; overflow: hidden;">
      <div style="background: #101820; padding: 24px; text-align: center;">
        <h1 style="color: #4ADE80; margin: 0; font-size: 20px; letter-spacing: 2px;">
          SECURE VERIFICATION
        </h1>
      </div>
      <div style="padding: 28px; text-align: center;">
        <p style="color: #333; font-size: 15px;">Use the code below to {action}.</p>
        <div style="font-size: 34px; font-weight: bold; letter-spacing: 10px;
                    color: #101820; margin: 20px 0;">
          {otp}
        </div>
        <p style="color: #888; font-size: 13px;">
          This code expires in {expiry_minutes} minutes. If you didn't request
          this, you can safely ignore this email.
        </p>
      </div>
    </div>
    """


def send_otp_email(to_email: str, otp: str, purpose: str = "register") -> bool:
    """Send an OTP email. Returns True on success, False on failure."""
    if not Config.SMTP_EMAIL or not Config.SMTP_APP_PASSWORD:
        raise RuntimeError(
            "SMTP_EMAIL / SMTP_APP_PASSWORD are not set. Add them to your .env file."
        )

    msg = MIMEMultipart("alternative")
    msg["Subject"] = "Your verification code"
    msg["From"] = Config.SMTP_EMAIL
    msg["To"] = to_email

    text_part = MIMEText(f"Your verification code is: {otp} (expires in "
                          f"{Config.OTP_EXPIRY_MINUTES} minutes)", "plain")
    html_part = MIMEText(_build_otp_html(otp, purpose, Config.OTP_EXPIRY_MINUTES), "html")
    msg.attach(text_part)
    msg.attach(html_part)

    context = ssl.create_default_context()
    try:
        with smtplib.SMTP_SSL(Config.SMTP_SERVER, Config.SMTP_PORT, context=context) as server:
            server.login(Config.SMTP_EMAIL, Config.SMTP_APP_PASSWORD)
            server.sendmail(Config.SMTP_EMAIL, to_email, msg.as_string())
        return True
    except Exception as exc:
        print(f"[email_sender] Failed to send OTP email to {to_email}: {exc}")
        return False
