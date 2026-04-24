"""
INSECURE DATABASE QUERIES  –  FOR EDUCATIONAL USE ONLY
=======================================================
Every function below contains at least one intentional vulnerability.
Each block is annotated with the vulnerability type, a concrete attack
payload, and a pointer to the secure fix in queries_secure.py.

DO NOT deploy this code in any real environment.
"""

from database import get_db


# ─────────────────────────────────────────────────────────────
# VULNERABILITY 1 – SQL INJECTION (login bypass)
#
# The username and password are pasted directly into the query string.
#
# Attack payload:
#   username = admin'#
#   password = anything
#
# Resulting query:
#   SELECT * FROM users WHERE username = 'admin'# AND password = '...'
#   The # comments out the password check → instant admin login.
#
# Fix → see get_user_by_credentials() in queries_secure.py
# ─────────────────────────────────────────────────────────────
def get_user_by_credentials(username, password):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    # VULNERABLE: f-string interpolation allows SQL injection
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    print(f"[INSECURE SQL] {query}")
    cursor.execute(query)
    return cursor.fetchone()


# ─────────────────────────────────────────────────────────────
# VULNERABILITY 2 – SQL INJECTION (registration) +
#                   BROKEN AUTH (plaintext password storage)
#
# Attack: register with password anything', 'fake@email.com', 500000.00)#
# Also: every password is stored in plaintext – one DB leak
#       exposes every user's credentials everywhere they reuse them.
#
# Fix → see create_user() in queries_secure.py
# ─────────────────────────────────────────────────────────────
def create_user(username, password, email):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    # VULNERABLE: SQLi in existence check
    cursor.execute(f"SELECT id FROM users WHERE username = '{username}'")
    if cursor.fetchone():
        return False, "Username already taken"

    # VULNERABLE: password stored as plaintext
    query = (
        f"INSERT INTO users (username, password, email, balance) "
        f"VALUES ('{username}', '{password}', '{email}', 1000.00)"
    )
    cursor.execute(query)
    db.commit()
    return True, "Account created"


# ─────────────────────────────────────────────────────────────
# VULNERABILITY 3 – SQL INJECTION (user lookup by id)
# ─────────────────────────────────────────────────────────────
def get_user_by_id(user_id):
    db = get_db()
    cursor = db.cursor(dictionary=True)
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cursor.fetchone()


def get_all_users():
    db = get_db()
    cursor = db.cursor(dictionary=True)
    cursor.execute("SELECT id, username, email, balance FROM users")
    return cursor.fetchall()


# ─────────────────────────────────────────────────────────────
# VULNERABILITY 4 – MISSING RBAC (Broken Access Control)
#
# The admin panel performs no role check in insecure mode.
# Any authenticated user (alice, bob, charlie) can navigate
# directly to /admin and view all account data.
#
# Fix → admin_required decorator in routes/auth.py (secure mode only)
# ─────────────────────────────────────────────────────────────
def get_all_users_admin():
    db = get_db()
    cursor = db.cursor(dictionary=True)
    # VULNERABLE: no role enforcement here — access control is the route decorator's job,
    # and in insecure mode that decorator skips the role check entirely.
    cursor.execute("SELECT id, username, email, balance, role, created_at FROM users ORDER BY id")
    return cursor.fetchall()


# ─────────────────────────────────────────────────────────────
# VULNERABILITY 5 – SQL INJECTION in transfer +
#                   STORED XSS via description field
#
# The description is stored raw. If a user enters:
#   <script>alert(document.cookie)</script>
# it is saved verbatim and rendered as HTML on the history page
# NOTE: payloads with single quotes (e.g. '...') will crash the f-string SQL
# before the value is stored — use single-quote-free payloads for this demo.
#
# Fix → see create_transfer() in queries_secure.py
# ─────────────────────────────────────────────────────────────
def create_transfer(sender_id, receiver_username, amount, description):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    # VULNERABLE: receiver_username interpolated into query
    cursor.execute(f"SELECT * FROM users WHERE username = '{receiver_username}'")
    receiver = cursor.fetchone()
    if not receiver:
        return False, "Recipient not found"

    cursor.execute(f"SELECT balance FROM users WHERE id = {sender_id}")
    sender = cursor.fetchone()
    if not sender or float(sender["balance"]) < float(amount):
        return False, "Insufficient funds"

    cursor.execute(f"UPDATE users SET balance = balance - {amount} WHERE id = {sender_id}")
    cursor.execute(f"UPDATE users SET balance = balance + {amount} WHERE id = {receiver['id']}")

    # VULNERABLE: description saved without sanitisation → stored XSS
    cursor.execute(
        f"INSERT INTO transactions (sender_id, receiver_id, amount, description) "
        f"VALUES ({sender_id}, {receiver['id']}, {amount}, '{description}')"
    )
    db.commit()
    return True, "Transfer successful"


# ─────────────────────────────────────────────────────────────
# VULNERABILITY 6 – IDOR (Insecure Direct Object Reference)
#
# user_id is accepted directly from the URL query string (?user_id=X).
# Any authenticated user can read any other user's full transaction
# history just by changing the number in the URL.
#
# Fix → see get_transactions() in queries_secure.py
# ─────────────────────────────────────────────────────────────
def get_transactions(user_id):
    db = get_db()
    cursor = db.cursor(dictionary=True)
    # VULNERABLE: no ownership enforcement – caller controls user_id
    query = (
        f"SELECT t.*, s.username AS sender_username, r.username AS receiver_username "
        f"FROM transactions t "
        f"JOIN users s ON t.sender_id = s.id "
        f"JOIN users r ON t.receiver_id = r.id "
        f"WHERE t.sender_id = {user_id} OR t.receiver_id = {user_id} "
        f"ORDER BY t.created_at DESC"
    )
    cursor.execute(query)
    return cursor.fetchall()


def get_recent_transactions(user_id, limit=5):
    db = get_db()
    cursor = db.cursor(dictionary=True)
    query = (
        f"SELECT t.*, s.username AS sender_username, r.username AS receiver_username "
        f"FROM transactions t "
        f"JOIN users s ON t.sender_id = s.id "
        f"JOIN users r ON t.receiver_id = r.id "
        f"WHERE t.sender_id = {user_id} OR t.receiver_id = {user_id} "
        f"ORDER BY t.created_at DESC LIMIT {limit}"
    )
    cursor.execute(query)
    return cursor.fetchall()
