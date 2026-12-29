"""Safe subprocess forms: list args, static shell string, shlex.quote."""
import os
import shlex
import subprocess


def run_report(name):
    subprocess.run(["generate_report", name], check=True)


def list_files(directory):
    subprocess.run(["ls", "-la", directory], shell=False, check=True)


def disk_usage():
    subprocess.run("df -h", shell=True, check=True)


def show_file(name):
    subprocess.run(f"cat {shlex.quote(name)}", shell=True, check=True)


def clear_screen():
    os.system("clear")
