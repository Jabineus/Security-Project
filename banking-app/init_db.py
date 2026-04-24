"""
Database initialiser
====================
Run this script once before starting the app:

    python init_db.py

It creates the schema and seeds demo users.  When SECURE_MODE=True the
seed passwords are hashed with bcrypt; when False they are stored in plaintext
so SQL-injection demos work cleanly.
"""

import mysql.connector
from config import Config, SECURE_MODE

# Demo accounts: (username, plaintext_password, email, balance, role)
SEED_USERS = [
    ("alice",   "password123", "alice@bank.local",   5000.00, "user"),
    ("bob",     "espresso95",     "bob@bank.local",     2500.00, "user"),
    ("charlie", "raspberry67",      "charlie@bank.local",  750.00, "user"),
    ("admin",   "chocolate45",       "admin@bank.local",   9999.99, "admin"),
]

SEED_TRANSACTIONS = [
    (1, 2, 250.00, "Rent share"),
    (2, 3, 100.00, "Lunch split"),
    (4, 1, 500.00, "Bonus"),
    (3, 1,  50.00, "<b>Bold note</b>"),   # seed an HTML payload to demo stored XSS
    (1, 3,  75.00, "Coffee fund"),
]


def init():
    conn = mysql.connector.connect(
        host=Config.MYSQL_HOST,
        user=Config.MYSQL_USER,
        password=Config.MYSQL_PASSWORD,
    )
    cur = conn.cursor()

    cur.execute(
        "CREATE DATABASE IF NOT EXISTS banking_app "
        "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
    )
    cur.execute("USE banking_app")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id         INT           NOT NULL AUTO_INCREMENT,
            username   VARCHAR(50)   NOT NULL UNIQUE,
            password   VARCHAR(255)  NOT NULL,
            email      VARCHAR(100)  NOT NULL UNIQUE,
            balance    DECIMAL(12,2) NOT NULL DEFAULT 1000.00,
            role       VARCHAR(20)   NOT NULL DEFAULT 'user',
            created_at TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id)
        ) ENGINE=InnoDB
    """)
    # Add role column to existing tables that predate RBAC
    try:
        cur.execute("ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'user'")
    except Exception:
        pass  # column already exists

    cur.execute("""
        CREATE TABLE IF NOT EXISTS transactions (
            id          INT           NOT NULL AUTO_INCREMENT,
            sender_id   INT           NOT NULL,
            receiver_id INT           NOT NULL,
            amount      DECIMAL(12,2) NOT NULL,
            description VARCHAR(500)  DEFAULT NULL,
            created_at  TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            FOREIGN KEY (sender_id)   REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (receiver_id) REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB
    """)

    cur.execute("SET FOREIGN_KEY_CHECKS=0")
    cur.execute("TRUNCATE TABLE transactions")
    cur.execute("TRUNCATE TABLE users")
    cur.execute("SET FOREIGN_KEY_CHECKS=1")

    if SECURE_MODE:
        import bcrypt
        def _hash(p): return bcrypt.hashpw(p.encode(), bcrypt.gensalt(12)).decode()
    else:
        def _hash(p): return p   # plaintext for insecure demo

    for username, password, email, balance, role in SEED_USERS:
        cur.execute(
            "INSERT INTO users (username, password, email, balance, role) VALUES (%s,%s,%s,%s,%s)",
            (username, _hash(password), email, balance, role),
        )
        print(f"  + user '{username}' (role: {role})")

    conn.commit()

    cur.execute("SELECT id FROM users ORDER BY id LIMIT 4")
    ids = [row[0] for row in cur.fetchall()]
    if len(ids) >= 4:
        for s, r, amt, desc in SEED_TRANSACTIONS:
            try:
                cur.execute(
                    "INSERT INTO transactions (sender_id,receiver_id,amount,description) VALUES (%s,%s,%s,%s)",
                    (ids[s - 1], ids[r - 1], amt, desc),
                )
            except Exception:
                pass
        conn.commit()
        print("  + seed transactions inserted")

    conn.close()
    mode = "SECURE" if SECURE_MODE else "INSECURE"
    print(f"\nDatabase ready ({mode} mode). Run:  python app.py")


if __name__ == "__main__":
    print(f"Initialising database  [SECURE_MODE={SECURE_MODE}]")
    init()
