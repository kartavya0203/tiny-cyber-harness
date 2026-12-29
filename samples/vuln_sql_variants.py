"""SQL injection via %, .format, a tainted variable, and += concatenation."""


def by_percent(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)


def by_format(cur, email):
    cur.execute("SELECT * FROM users WHERE email = '{}'".format(email))


def by_variable(cur, user_id):
    query = f"SELECT * FROM orders WHERE user_id = {user_id}"
    cur.execute(query)


def by_concat(cur, name):
    query = "SELECT * FROM users"
    query += f" WHERE name = '{name}'"
    cur.execute(query)
