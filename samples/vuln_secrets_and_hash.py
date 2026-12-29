"""Hardcoded secrets (incl. dict form) + weak hashing. Fake values only."""
import hashlib

CONFIG = {"api_key": "fake-demo-key-1234567890", "region": "eu-west"}
DB_PASSWORD = "fake-demo-password-123"


def fingerprint_password(pw):
    return hashlib.sha1(pw.encode()).hexdigest()


def legacy_digest(data):
    return hashlib.new("md5", data).hexdigest()
