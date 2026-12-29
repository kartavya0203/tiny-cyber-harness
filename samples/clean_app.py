import hashlib, os, sqlite3, subprocess
API_KEY = os.environ["API_KEY"]

def get_user(conn, user_id):
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchall()

def hash_password(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000).hex()

def run_report(name):
    subprocess.run(["generate_report", name], shell=False, check=True)
