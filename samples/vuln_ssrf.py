"""User-controlled URLs reaching HTTP clients (host not pinned)."""
import urllib.request

import httpx
import requests


def fetch_url(url):
    return requests.get(url, timeout=5)


def notify(request):
    return requests.post(request.json["callback_url"], timeout=5)


def fetch_target(target):
    return urllib.request.urlopen(target)


def probe(host):
    return httpx.get(f"{host}/admin", timeout=5)
