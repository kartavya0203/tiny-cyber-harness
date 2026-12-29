import hashlib, os, pickle, sqlite3, subprocess
API_KEY = "fake-demo-key-abcdef123456"

def get_user(conn, user_id):
    return conn.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchall()

def load_session(blob):
    return pickle.loads(blob)

def run_report(name):
    subprocess.run(f"generate_report {name}", shell=True)

def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()

def calc(expr):
    return eval(expr)
