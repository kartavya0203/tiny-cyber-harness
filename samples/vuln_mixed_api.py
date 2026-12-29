"""A realistic mixed file: secret, SQLi, weak token randomness, SSRF."""
import random
import string

import requests

API_TOKEN = "fake-demo-token-abcdef123456"


def get_invoice(cur, invoice_id):
    return cur.execute(
        f"SELECT * FROM invoices WHERE id = {invoice_id}").fetchone()


def make_api_token():
    token = "".join(random.choices(string.ascii_letters + string.digits, k=32))
    return token


def import_from_url(user_url):
    return requests.get(user_url, timeout=10)
