"""
SECURE DATABASE QUERIES
=======================
Hardened counterpart to queries_insecure.py.  Each function
documents which vulnerability it closes and how.
"""

import re
import bcrypt
from database import get_db


# ── Helpers ──────────────────────────────────────────────────

def hash_password(plain: str) -> str:
    """Bcrypt hash with work factor 12 (adjust upward as hardware improves)."""
    return bcrypt.hashpw(plain.encode(), bcrypt.gensalt(rounds=12)).decode()


def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode(), hashed.encode())


def _valid_username(v: str) -> bool:
    return bool(re.fullmatch(r"[a-zA-Z0-9_]{3,30}", v))


def _valid_email(v: str) -> bool:
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v))


def _valid_amount(v) -> bool:
    try:
        f = float(v)
        return 0 < f <= 100_000
    except (TypeError, ValueError):
        return False


# ── Auth ─────────────────────────────────────────────────────

def get_user_by_credentials(username: str, password: str):
    """
    FIX for SQL Injection + Broken Auth.
    - Parameterised query: the DB driver escapes all user data.
    - bcrypt comparison: timing-safe and resistant to offline cracking.
    """
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT * FROM users WHERE username = %s", (username,))
    user = cur.fetchone()
    if user and verify_password(password, user["password"]):
        return user
    return None


def create_user(username: str, password: str, email: str):
    """
    FIX for SQL Injection + Broken Auth (plaintext storage).
    - Input validation rejects malicious or malformed values early.
    - Parameterised INSERT prevents second-order injection.
    - bcrypt hash; plaintext never written to the DB.
    """
    if not _valid_username(username):
        return False, "Username must be 3–30 alphanumeric chars / underscores"
    if not _valid_email(email):
        return False, "Invalid e-mail format"
    if len(password) < 8:
        return False, "Password must be at least 8 characters"

    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute(
        "SELECT id FROM users WHERE username = %s OR email = %s",
        (username, email),
    )
    if cur.fetchone():
        return False, "Username or e-mail already registered"

    cur.execute(
        "INSERT INTO users (username, password, email, balance) VALUES (%s, %s, %s, %s)",
        (username, hash_password(password), email, 1000.00),
    )
    db.commit()
    return True, "Account created"


def get_user_by_id(user_id: int):
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    return cur.fetchone()


def get_all_users():
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT id, username, email, balance FROM users")
    return cur.fetchall()


def get_all_users_admin():
    """Admin-only: returns all user fields including role. Called only from admin routes."""
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT id, username, email, balance, role, created_at FROM users ORDER BY id")
    return cur.fetchall()


# ── Transfers ─────────────────────────────────────────────────

def create_transfer(sender_id: int, receiver_username: str, amount, description: str):
    """
    FIX for SQL Injection + Stored XSS.
    - All queries use parameterised placeholders.
    - Amount validated before arithmetic operations.
    - Description length-capped; HTML escaping happens at render time
    - SELECT FOR UPDATE makes the balance check atomic, preventing
      a time-of-check/time-of-use race that could allow overdrafts.
    """
    if not _valid_amount(amount):
        return False, "Amount must be between $0.01 and $100,000"

    description = (description or "")[:200]

    db = get_db()
    cur = db.cursor(dictionary=True)

    cur.execute("SELECT * FROM users WHERE username = %s", (receiver_username,))
    receiver = cur.fetchone()
    if not receiver:
        return False, "Recipient not found"
    if receiver["id"] == sender_id:
        return False, "Cannot transfer to yourself"

    cur.execute("SELECT balance FROM users WHERE id = %s FOR UPDATE", (sender_id,))
    sender = cur.fetchone()
    if not sender or float(sender["balance"]) < float(amount):
        return False, "Insufficient funds"

    cur.execute("UPDATE users SET balance = balance - %s WHERE id = %s", (amount, sender_id))
    cur.execute("UPDATE users SET balance = balance + %s WHERE id = %s", (amount, receiver["id"]))
    cur.execute(
        "INSERT INTO transactions (sender_id, receiver_id, amount, description) VALUES (%s,%s,%s,%s)",
        (sender_id, receiver["id"], float(amount), description),
    )
    db.commit()
    return True, "Transfer successful"


# ── History ───────────────────────────────────────────────────

def get_transactions(user_id: int):
    """
    FIX for IDOR.
    user_id is always taken from the validated server-side session,
    never from a URL parameter the client controls.
    """
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute(
        """
        SELECT t.*,
               s.username AS sender_username,
               r.username AS receiver_username
        FROM   transactions t
        JOIN   users s ON t.sender_id   = s.id
        JOIN   users r ON t.receiver_id = r.id
        WHERE  t.sender_id = %s OR t.receiver_id = %s
        ORDER  BY t.created_at DESC
        """,
        (user_id, user_id),
    )
    return cur.fetchall()


def get_recent_transactions(user_id: int, limit: int = 5):
    db = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute(
        """
        SELECT t.*,
               s.username AS sender_username,
               r.username AS receiver_username
        FROM   transactions t
        JOIN   users s ON t.sender_id   = s.id
        JOIN   users r ON t.receiver_id = r.id
        WHERE  t.sender_id = %s OR t.receiver_id = %s
        ORDER  BY t.created_at DESC
        LIMIT  %s
        """,
        (user_id, user_id, limit),
    )
    return cur.fetchall()
