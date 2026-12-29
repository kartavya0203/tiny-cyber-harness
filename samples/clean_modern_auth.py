"""Modern auth: bcrypt, secrets, parameterized lookup, JSON session."""
import json
import secrets

import bcrypt


def hash_password(pw):
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt())


def check_password(pw, hashed):
    return bcrypt.checkpw(pw.encode(), hashed)


def make_reset_token():
    return secrets.token_urlsafe(32)


def get_user(cur, email):
    return cur.execute(
        "SELECT * FROM users WHERE email = ?", (email,)).fetchone()


def load_session(text):
    return json.loads(text)
