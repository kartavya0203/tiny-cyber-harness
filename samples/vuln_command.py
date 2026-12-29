"""Command injection: os.system / os.popen / shell=True with a variable."""
import os
import subprocess


def ping(host):
    os.system(f"ping -c 1 {host}")


def show_file(path):
    return os.popen("cat " + path).read()


def run_user_command(cmd):
    subprocess.Popen(cmd, shell=True)
