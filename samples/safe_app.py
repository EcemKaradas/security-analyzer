"""Secure counterpart of vulnerable_app.py: the analyzer should report nothing."""
import ast
import hashlib
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile
import logging

import requests
import yaml

logger = logging.getLogger(__name__)

DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
API_KEY = os.environ.get("API_KEY", "")


def calculate(expr: str) -> object:
    return ast.literal_eval(expr)


def run_command(host: str) -> None:
    subprocess.run(["ping", "-c", "1", host], shell=False, check=False)


def find_user(conn: sqlite3.Connection, username: str) -> list:
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (username,))
    return cur.fetchall()


def load_data(blob: bytes, text: str) -> tuple:
    return json.loads(blob), yaml.safe_load(text)


def hash_password(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()


def make_token() -> str:
    return secrets.token_hex(16)


def fetch(url: str) -> requests.Response:
    return requests.get(url, timeout=10)


def read_user_file() -> str:
    name = os.path.basename(input("File name: "))
    with open(os.path.join("/var/data", name)) as fh:
        return fh.read()


def cleanup() -> str:
    try:
        os.remove("/tmp/x")
    except FileNotFoundError as exc:
        logger.warning("file missing: %s", exc)
    fd, path = tempfile.mkstemp()
    os.close(fd)
    return path
