"""SQLite access. Every query is parameterised (the ? marks), which stops SQL injection.

Note functions always filter by user_id, so one user can never reach another's rows.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash   TEXT    NOT NULL,
    created_at      TEXT    NOT NULL,
    session_version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS notes (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    encrypted_title   TEXT    NOT NULL,
    encrypted_content TEXT    NOT NULL,
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notes_user ON notes(user_id);
"""


def now() -> str:
    """Current UTC time in ISO 8601 form."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    """One connection per web request."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA secure_delete = ON")  # overwrite deleted data
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_app(app):
    """Create the database file and tables if needed."""
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    app.teardown_appcontext(close_db)
    with app.app_context():
        get_db().executescript(SCHEMA)


# ---------- users ----------

def create_user(username, password_hash):
    """Return the new user's id, or None if the username is taken."""
    db = get_db()
    try:
        with db:  # commits, or rolls back on error
            cursor = db.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (username, password_hash, now()),
            )
    except sqlite3.IntegrityError:
        return None
    return cursor.lastrowid


def find_user(username):
    return get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def get_user(user_id):
    return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def end_sessions(user_id):
    """Make every session cookie issued to this user stop working."""
    db = get_db()
    with db:
        db.execute("UPDATE users SET session_version = session_version + 1 WHERE id = ?", (user_id,))


# ---------- notes ----------

def list_notes(user_id):
    return get_db().execute(
        "SELECT * FROM notes WHERE user_id = ? ORDER BY updated_at DESC, id DESC", (user_id,)
    ).fetchall()


def get_note(note_id, user_id):
    return get_db().execute(
        "SELECT * FROM notes WHERE id = ? AND user_id = ?", (note_id, user_id)
    ).fetchone()


def add_note(user_id, encrypted_title, encrypted_content):
    db = get_db()
    stamp = now()
    with db:
        cursor = db.execute(
            "INSERT INTO notes (user_id, encrypted_title, encrypted_content, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (user_id, encrypted_title, encrypted_content, stamp, stamp),
        )
    return cursor.lastrowid


def update_note(note_id, user_id, encrypted_title, encrypted_content):
    db = get_db()
    with db:
        db.execute(
            "UPDATE notes SET encrypted_title = ?, encrypted_content = ?, updated_at = ?"
            " WHERE id = ? AND user_id = ?",
            (encrypted_title, encrypted_content, now(), note_id, user_id),
        )


def delete_note(note_id, user_id):
    """Return True if a note was deleted."""
    db = get_db()
    with db:
        cursor = db.execute("DELETE FROM notes WHERE id = ? AND user_id = ?", (note_id, user_id))
    return cursor.rowcount == 1
