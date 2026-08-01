"""
Optional, genuinely-free "SMS" OTP delivery.

IMPORTANT - read this before you rely on it:
There is no paid-free-forever SMS API that reliably sends real text messages
worldwide for $0. Services like Twilio only offer limited trial credit, not
unlimited free SMS. The one approach that is 100% free is an
"email-to-SMS gateway": every major US carrier will convert an email sent to
a special address into a text message on their network, at no cost to you
(it's just an email).

Limitations (be upfront with your users about these):
  - Only works for carriers in the map below (mostly US carriers).
  - Requires the user to tell you their carrier - there's no reliable way to
    detect it automatically for free.
  - Delivery is not guaranteed or instant; carriers may delay or block it.
  - Doesn't work for most countries outside the US.

For a production app where SMS reliability actually matters, swap this
module out for a paid provider (Twilio, MSG91, Fast2SMS, etc). Everything
else in this project (routes, OTP hashing, expiry) stays the same - you'd
only change this one file.
"""

from utils.email_sender import Config
import smtplib
import ssl
from email.mime.text import MIMEText

# carrier -> email-to-SMS gateway domain
CARRIER_GATEWAYS = {
    "att": "txt.att.net",
    "tmobile": "tmomail.net",
    "verizon": "vtext.com",
    "sprint": "messaging.sprintpcs.com",
    "boost": "sms.myboostmobile.com",
    "cricket": "sms.cricketwireless.net",
    "uscellular": "email.uscc.net",
}


def send_otp_sms(phone_number: str, carrier: str, otp: str) -> bool:
    """
    Send an OTP as a text message via a free carrier email-to-SMS gateway.
    `phone_number` should be digits only (e.g. '5551234567').
    `carrier` must be a key in CARRIER_GATEWAYS.
    """
    gateway = CARRIER_GATEWAYS.get(carrier.lower())
    if not gateway:
        print(f"[sms_sender] Unsupported carrier: {carrier}")
        return False

    to_address = f"{phone_number}@{gateway}"
    msg = MIMEText(f"Your verification code is {otp}. It expires in "
                    f"{Config.OTP_EXPIRY_MINUTES} minutes.")
    msg["From"] = Config.SMTP_EMAIL
    msg["To"] = to_address
    msg["Subject"] = ""

    context = ssl.create_default_context()
    try:
        with smtplib.SMTP_SSL(Config.SMTP_SERVER, Config.SMTP_PORT, context=context) as server:
            server.login(Config.SMTP_EMAIL, Config.SMTP_APP_PASSWORD)
            server.sendmail(Config.SMTP_EMAIL, to_address, msg.as_string())
        return True
    except Exception as exc:
        print(f"[sms_sender] Failed to send OTP SMS to {to_address}: {exc}")
        return False
