"""Intentionally insecure sample used to demonstrate the analyzer.
DO NOT use any of this code in a real application."""
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess
import tempfile

import requests
import yaml
from flask import Flask

app = Flask(__name__)

DB_PASSWORD = "SuperSecret123"          # SEC003 hard-coded credential
API_KEY = "sk-live-abcdef123456"        # SEC003


def calculate(expr):                    # SEC012 no type hints
    return eval(expr)                   # SEC001 eval


def run_command(user_input):
    os.system("ping " + user_input)                          # SEC002
    subprocess.run("ls " + user_input, shell=True)           # SEC002


def find_user(conn, username):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + username + "'")   # SEC004
    cur.execute(f"SELECT * FROM users WHERE name = '{username}'")        # SEC004
    query = "DELETE FROM users WHERE name = '%s'" % username
    cur.execute(query)                                                    # SEC004 (via variable)


def load_data(blob, text):
    obj = pickle.loads(blob)            # SEC006
    cfg = yaml.load(text)               # SEC006 (no SafeLoader)
    return obj, cfg


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()    # SEC007


def make_token():
    return str(random.randint(100000, 999999))     # SEC008


def fetch(url):
    return requests.get(url, verify=False)         # SEC009


def risky():
    try:
        os.remove("/tmp/x")
    except:                                        # SEC005 bare except
        pass
    path = tempfile.mktemp()                       # SEC011
    return path


def connect():
    return sqlite3.connect("app.db", password="hunter2")   # SEC003 (keyword)


def read_user_file():
    name = input("File name: ")
    with open("/var/data/" + name) as fh:          # SEC013 path traversal
        return fh.read()


if __name__ == "__main__":
    app.run(debug=True)                            # SEC010
