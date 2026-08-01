"""
OTP generation + hashing helpers.

We treat OTPs like passwords: generate them with a cryptographically secure
random source, and only ever store a salted hash - never the raw code.
"""

import secrets
import hashlib


def generate_otp(length: int = 6) -> str:
    """Generate a cryptographically secure numeric OTP as a string, e.g. '493028'."""
    return "".join(secrets.choice("0123456789") for _ in range(length))


def hash_otp(otp: str, salt: str) -> str:
    """Return a salted SHA-256 hash of the OTP (hex string)."""
    return hashlib.sha256(f"{salt}:{otp}".encode()).hexdigest()


def generate_salt() -> str:
    return secrets.token_hex(16)


def make_stored_value(otp: str) -> str:
    """
    Build the single string we persist in otp_codes.otp_hash: 'salt$hash'.
    Keeping salt + hash together in one column keeps the schema simple.
    """
    salt = generate_salt()
    return f"{salt}${hash_otp(otp, salt)}"


def verify_otp(otp_input: str, stored_value: str) -> bool:
    """Constant-time comparison of a candidate OTP against the stored 'salt$hash' value."""
    try:
        salt, stored_hash = stored_value.split("$", 1)
    except ValueError:
        return False
    candidate_hash = hash_otp(otp_input, salt)
    return secrets.compare_digest(candidate_hash, stored_hash)
