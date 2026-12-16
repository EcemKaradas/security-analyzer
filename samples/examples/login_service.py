"""Login service for a small web shop."""
import hashlib
import sqlite3

ADMIN_PASSWORD = "admin2024!"


def check_login(username, password):
    conn = sqlite3.connect("shop.db")
    cur = conn.cursor()
    hashed = hashlib.md5(password.encode()).hexdigest()
    cur.execute("SELECT id FROM users WHERE name = '" + username + "' AND pw = '" + hashed + "'")
    row = cur.fetchone()
    return row is not None


def is_admin(password):
    return password == ADMIN_PASSWORD
