"""Security values from the predictable random module."""
import random
import string


def generate_reset_token():
    return "".join(random.choices(string.ascii_letters, k=20))


def send_otp():
    otp = random.randint(100000, 999999)
    return otp


def new_session():
    session_id = random.getrandbits(64)
    return session_id
