"""Taint-tracking example (v4) — DO NOT use in production.

The four vulnerable functions below are only caught by the AST
taint analysis: the user input reaches the sink through a helper
function's return value, ``sys.argv``, ``os.getenv`` and
``request.args``. The v3 name-based rules miss all four, and
instead false-positive on the two sanitised functions
(``int()`` cast, ``shlex.quote``) that taint tracking clears.

    python scanner.py examples/taint_example.py            # 4 findings
    python scanner.py examples/taint_example.py --no-ast   # 2 findings
                                                           # (both false
                                                           # positives)
"""

import html
import os
import shlex
import sys


def build_query():
    """Helper: builds a SQL string from input() and returns it."""
    name = input("name: ")
    query = f"SELECT * FROM users WHERE name = '{name}'"
    return query


def search(cursor):
    """SQL Injection: taint flows input() -> build_query() -> execute."""
    cursor.execute(build_query())


def ping_from_argv():
    """Command Injection: sys.argv flows through a variable to a shell."""
    host = sys.argv[1]
    command = "ping -c 1 " + host
    os.system(command)


def read_configured_file():
    """Path Traversal: os.getenv value used as a file path."""
    filename = os.getenv("DATA_FILE")
    path = os.path.join("data", filename)
    with open(path) as f:
        return f.read()


def run_expression(request):
    """Code Injection: request data passed to eval()."""
    expr = request.args.get("expr")
    return eval(expr)


# --- Sanitised flows: taint tracking clears these, no findings. ---


def get_by_id(cursor, user_id):
    """Safe: int() cast cannot carry SQL syntax."""
    cursor.execute(f"SELECT * FROM users WHERE id = {int(user_id)}")


def ping_safe(target_host):
    """Safe: shlex.quote() neutralises shell metacharacters."""
    os.system("ping -c 1 " + shlex.quote(target_host))


def greet_safe(name):
    """Safe: html.escape() before building the HTML page."""
    page = f"<h1>Hello {html.escape(name)}</h1>"
    return page


def get_user_safe(cursor, username):
    """Safe: parameterised query."""
    cursor.execute("SELECT * FROM users WHERE name = %s", (username,))


def read_safe(user_filename):
    """Safe: basename strips directory components."""
    safe_name = os.path.basename(user_filename)
    with open(os.path.join("data", safe_name)) as f:
        return f.read()
