"""KNOWN MISSES (labelled, expected to be FN): no interprocedural dataflow.

The reset-link suffix is predictable randomness, but nothing in the
function/variable/line says "security", and the SQL string is built in a
helper, so the sink only sees a function call. A real harness would need
cross-function taint tracking to catch these.
"""
import random
import string


def make_link():
    suffix = "".join(random.choices(string.ascii_letters, k=20))
    return f"https://example.com/reset/{suffix}"


def build_query(name):
    return f"SELECT * FROM users WHERE name = '{name}'"


def find_user(cur, name):
    cur.execute(build_query(name))
