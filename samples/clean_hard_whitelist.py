"""KNOWN FALSE POSITIVES (labelled clean, expected to flag).

Both values come from fixed whitelist dicts, so neither is exploitable,
but the scanner has no whitelist reasoning and still sees a dynamic
string / dynamic path component. Kept in the eval so the score is honest.
"""
import os

BASE_DIR = "/srv/reports"
ALLOWED_SORTS = {"name": "name", "date": "created_at"}
ALLOWED_FILES = {"daily": "daily.pdf", "weekly": "weekly.pdf"}


def list_users(cur, sort_choice):
    query = f"SELECT * FROM users ORDER BY {ALLOWED_SORTS[sort_choice]}"
    return cur.execute(query).fetchall()


def read_report(choice):
    with open(os.path.join(BASE_DIR, ALLOWED_FILES[choice]), "rb") as handle:
        return handle.read()
