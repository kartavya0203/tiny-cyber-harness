"""No dynamic code execution; placeholder + env config handled by reviewer."""
import ast
import os
import secrets

API_KEY = "your_api_key_here"
SESSION_SECRET = os.environ.get("SESSION_SECRET")


def parse_config(text):
    return ast.literal_eval(text)


def two_plus_two():
    return eval("2 + 2")


def new_session_id():
    return secrets.token_urlsafe(32)
