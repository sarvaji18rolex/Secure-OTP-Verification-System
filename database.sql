-- ============================================================
-- OTP Verification System - Database Schema
-- Import this with: mysql -u root -p < database.sql
-- Or paste it into phpMyAdmin (XAMPP) -> SQL tab
-- ============================================================

CREATE DATABASE IF NOT EXISTS otp_verification_system
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

USE otp_verification_system;

-- ------------------------------------------------------------
-- users
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    name            VARCHAR(100)  NOT NULL,
    email           VARCHAR(150)  NOT NULL UNIQUE,
    phone           VARCHAR(20)   DEFAULT NULL,
    password_hash   VARCHAR(255)  NOT NULL,
    is_verified     TINYINT(1)    NOT NULL DEFAULT 0,
    is_admin        TINYINT(1)    NOT NULL DEFAULT 0,
    failed_logins   INT           NOT NULL DEFAULT 0,
    locked_until    DATETIME      DEFAULT NULL,
    created_at      TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- otp_codes
-- One row per OTP issued. The OTP itself is NEVER stored in
-- plain text -- only a salted hash of it, the same way we treat
-- passwords. This means even a full database leak does not
-- expose usable OTPs.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS otp_codes (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    otp_hash        VARCHAR(255) NOT NULL,
    purpose         ENUM('register', 'login') NOT NULL DEFAULT 'register',
    attempts        INT NOT NULL DEFAULT 0,
    resend_count    INT NOT NULL DEFAULT 0,
    window_start    DATETIME DEFAULT NULL,
    last_sent_at    DATETIME DEFAULT NULL,
    expires_at      DATETIME NOT NULL,
    is_used         TINYINT(1) NOT NULL DEFAULT 0,
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- Speeds up "find the latest active OTP for this user" lookups
CREATE INDEX idx_otp_user_purpose ON otp_codes (user_id, purpose, is_used);

-- ------------------------------------------------------------
-- Promote a user to admin after they've registered, e.g.:
--   UPDATE users SET is_admin = 1 WHERE email = 'you@example.com';
-- ------------------------------------------------------------

-- ------------------------------------------------------------
-- notes
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notes (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    title           VARCHAR(200) NOT NULL,
    content         TEXT NOT NULL,
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- calendar_events
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS calendar_events (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    event_date      DATE NOT NULL,
    title           VARCHAR(200) NOT NULL,
    description     TEXT,
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;
