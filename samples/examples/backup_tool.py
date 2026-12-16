"""Nightly backup helper."""
import os
import subprocess
import sys


def backup(folder):
    os.system("tar -czf /backups/out.tar.gz " + folder)


def upload(host):
    subprocess.call("scp /backups/out.tar.gz " + host + ":/data", shell=True)


if __name__ == "__main__":
    target = input("Folder to back up: ")
    backup(target)
    upload(sys.argv[1])
