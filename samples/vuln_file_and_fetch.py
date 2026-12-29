"""Path traversal + SSRF + command injection in one small service."""
import os

import requests

UPLOAD_DIR = "/var/uploads"


def delete_upload(filename):
    os.system(f"rm {UPLOAD_DIR}/{filename}")


def read_upload(filename):
    with open(os.path.join(UPLOAD_DIR, filename), "rb") as handle:
        return handle.read()


def fetch_avatar(avatar_url):
    return requests.get(avatar_url, timeout=5)
