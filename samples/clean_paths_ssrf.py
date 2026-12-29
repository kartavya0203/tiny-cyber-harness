"""Sanitised paths and host-pinned / allowlisted URLs: should not flag."""
import os
from pathlib import Path
from urllib.parse import urlparse

import requests

BASE_DIR = "/srv/files"
BASE_PATH = Path(BASE_DIR)
STATUS_URL = "https://status.example.com/health"
ALLOWED_HOSTS = {"api.example.com", "cdn.example.com"}


def read_upload(filename):
    safe_name = os.path.basename(filename)
    with open(os.path.join(BASE_DIR, safe_name)) as handle:
        return handle.read()


def read_readme():
    return (BASE_PATH / "readme.txt").read_text()


def read_document(name):
    candidate = (BASE_PATH / name).resolve()
    if not candidate.is_relative_to(BASE_PATH):
        raise ValueError("outside base directory")
    return candidate.read_text()


def download(filename):
    return send_from_directory(BASE_DIR, filename)


def health():
    return requests.get(STATUS_URL, timeout=5)


def get_user(user_id):
    return requests.get(
        f"https://api.example.com/users/{user_id}", timeout=5)


def fetch_allowed(url):
    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    return requests.get(url, timeout=5)
