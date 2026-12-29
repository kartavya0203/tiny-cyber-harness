"""User-controlled paths reaching open/Path/send_file unsanitised."""
import os
from pathlib import Path

BASE_DIR = "/srv/files"


def read_upload(filename):
    with open(f"{BASE_DIR}/{filename}") as handle:
        return handle.read()


def read_document(name):
    with open(os.path.join(BASE_DIR, name)) as handle:
        return handle.read()


def read_bytes(filename):
    return Path(BASE_DIR, filename).read_bytes()


def download(request):
    return send_file(request.args.get("path"))
