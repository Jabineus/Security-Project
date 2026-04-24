-- Banking App – database schema
-- Run: mysql -u root -p < schema.sql

CREATE DATABASE IF NOT EXISTS banking_app
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE banking_app;

CREATE TABLE IF NOT EXISTS users (
    id         INT           NOT NULL AUTO_INCREMENT,
    username   VARCHAR(50)   NOT NULL UNIQUE,
    password   VARCHAR(255)  NOT NULL,          -- plaintext (insecure) or bcrypt hash (secure)
    email      VARCHAR(100)  NOT NULL UNIQUE,
    balance    DECIMAL(12,2) NOT NULL DEFAULT 1000.00,
    created_at TIMESTAMP     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id)
) ENGINE=InnoDB;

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
) ENGINE=InnoDB;

-- ── Seed data (insecure-mode: plaintext passwords) ───────────────────────────
-- For secure mode run init_db.py instead (generates bcrypt hashes).

INSERT IGNORE INTO users (username, password, email, balance) VALUES
    ('alice',  'password123', 'alice@bank.local',  5000.00),
    ('bob',    'espresso95',  'bob@bank.local',    2500.00),
    ('charlie','raspberry67', 'charlie@bank.local', 750.00),
    ('admin',  'chocolate45', 'admin@bank.local',  9999.99);

INSERT IGNORE INTO transactions (sender_id, receiver_id, amount, description) VALUES
    (1, 2, 250.00, 'Rent share'),
    (2, 3, 100.00, 'Lunch split'),
    (4, 1, 500.00, 'Bonus'),
    (3, 1,  50.00, '<b>Bold note</b>'),
    (1, 3,  75.00, 'Coffee fund');
