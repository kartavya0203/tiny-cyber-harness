"""Strong hashing, secrets module, and non-security randomness."""
import hashlib
import random
import secrets
import string


def hash_password(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000).hex()


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def cache_key(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def make_token():
    return secrets.token_hex(32)


def make_password():
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(16))


def shuffle_deck(deck):
    random.shuffle(deck)
    return deck


def roll_dice():
    return random.randint(1, 6)


def backoff_jitter():
    return random.random() * 0.5
