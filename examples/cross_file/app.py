"""Cross-file taint example, web layer (v7) — DO NOT use in production.

User input enters here and flows into ``db.py``. Three findings
when scanning the directory: the SQL and path sinks in ``db.py``
(reported there, with taint paths crossing both files) and the
SQL sink below fed by ``db.read_search_term()``'s return value.
``get_by_id`` is clean: ``db.safe_id()`` sanitises across the
file boundary, so it is not flagged.
"""

import db


def search(request, cursor):
    """request input -> db.find_user() -> cursor.execute in db.py."""
    name = request.args.get("name")
    return db.find_user(cursor, name)


def note(request):
    """request input -> db.read_note() -> open() in db.py."""
    return db.read_note(request.args.get("file"))


def search_by_term(cursor):
    """input() inside db.read_search_term() -> execute here."""
    cursor.execute(f"SELECT * FROM docs WHERE title LIKE '%{db.read_search_term()}%'")


def get_by_id(cursor, user_id):
    """Safe: db.safe_id() casts to int in the other file."""
    cursor.execute(f"SELECT * FROM users WHERE id = {db.safe_id(user_id)}")
