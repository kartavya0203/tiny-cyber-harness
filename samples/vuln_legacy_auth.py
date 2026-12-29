"""Legacy auth: hardcoded secret, sha1 passwords, predictable reset code."""
import hashlib
import random

APP_SECRET = "fake-demo-secret-key-98765"


def hash_password(pw):
    return hashlib.sha1(pw.encode()).hexdigest()


def password_reset_code():
    return random.randint(1000, 9999)
