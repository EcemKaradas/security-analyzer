"""Creates session tokens and downloads user avatars."""
import random
import requests
import string
import tempfile


def make_token(length=16):
    chars = string.ascii_letters + string.digits
    return "".join(random.choice(chars) for _ in range(length))


def download_avatar(url):
    response = requests.get(url, verify=False)
    path = tempfile.mktemp()
    with open(path, "wb") as f:
        f.write(response.content)
    return path
