"""Parameterized SQL and env-based secrets: should not flag."""
import os

API_KEY = os.environ["API_KEY"]
DB_PASSWORD = os.getenv("DB_PASSWORD")
EMPTY_TOKEN = ""


def get_user(cur, user_id):
    return cur.execute(
        "SELECT * FROM users WHERE id = %s", (user_id,)).fetchone()


def list_users(cur):
    query = "SELECT id, name FROM users"
    query += " ORDER BY created_at"
    return cur.execute(query).fetchall()


def add_many(cur, rows):
    cur.executemany("INSERT INTO tags (name) VALUES (?)", rows)
