"""
db.py — Database initialization and query helpers.
All queries use parameterized placeholders (?) to prevent SQL injection.
"""

import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "secure_login.db")


def get_db():
    """Open a new database connection with row_factory for dict-like access."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")   # Better concurrency
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    """Create the users table if it doesn't exist."""
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
                email         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT    NOT NULL,
                totp_secret   TEXT    DEFAULT NULL,
                two_fa_enabled INTEGER DEFAULT 0,
                created_at    TEXT    DEFAULT (datetime('now'))
            )
        """)
        conn.commit()


# ---------------------------------------------------------------------------
# User helpers — all queries parameterized
# ---------------------------------------------------------------------------

def create_user(username: str, email: str, password_hash: str) -> int:
    """Insert a new user and return the new row id."""
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, password_hash),
        )
        conn.commit()
        return cur.lastrowid


def get_user_by_username(username: str):
    """Fetch a user row by username (case-insensitive via COLLATE NOCASE)."""
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()


def get_user_by_email(email: str):
    """Fetch a user row by email."""
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()


def get_user_by_id(user_id: int):
    """Fetch a user row by primary key."""
    with get_db() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)
        ).fetchone()


def save_totp_secret(user_id: int, secret: str):
    """Store a TOTP secret for the user (pre-verification)."""
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET totp_secret = ? WHERE id = ?",
            (secret, user_id),
        )
        conn.commit()


def enable_2fa(user_id: int):
    """Mark 2FA as verified and active for the user."""
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET two_fa_enabled = 1 WHERE id = ?", (user_id,)
        )
        conn.commit()


def disable_2fa(user_id: int):
    """Disable 2FA and clear the secret."""
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET two_fa_enabled = 0, totp_secret = NULL WHERE id = ?",
            (user_id,),
        )
        conn.commit()
