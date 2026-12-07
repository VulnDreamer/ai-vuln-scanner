"""Cross-file taint example, data layer (v7) — DO NOT use in production.

The sinks live here; the user input enters in ``app.py``. Scanning
this directory reports each flow whole, e.g.::

    request.args.get() -> name -> app.py: db.find_user() -> query
        -> db.py: cursor.execute

    python scanner.py examples/cross_file/    # 3 findings
"""

import os


def find_user(cursor, name):
    """SQL Injection sink: name is interpolated into the query."""
    query = f"SELECT * FROM users WHERE name = '{name}'"
    cursor.execute(query)


def read_note(filename):
    """Path Traversal sink: filename is used as a path unchecked."""
    with open(os.path.join("notes", filename)) as f:
        return f.read()


def read_search_term():
    """Source inside the callee: returns raw user input."""
    return input("search: ")


def safe_id(value):
    """Sanitiser helper: int() cannot carry SQL syntax."""
    return int(value)
