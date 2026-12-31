"""Database access: SQLite on your computer, Postgres when DATABASE_URL is set.

Every query is parameterised (the ? marks), which stops SQL injection.
Note functions always filter by user_id, so one user can never reach another's rows.
"""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from flask import current_app, g
from psycopg.rows import dict_row

# {id} is filled in per database. Everything else is the same SQL for both.
SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (
        id              {id},
        username        TEXT    NOT NULL,
        password_hash   TEXT    NOT NULL,
        created_at      TEXT    NOT NULL,
        session_version INTEGER NOT NULL DEFAULT 1
    )""",
    # Makes "Alice" and "alice" the same account.
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_name ON users (lower(username))",
    """CREATE TABLE IF NOT EXISTS notes (
        id                {id},
        user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        encrypted_title   TEXT    NOT NULL,
        encrypted_content TEXT    NOT NULL,
        created_at        TEXT    NOT NULL,
        updated_at        TEXT    NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_notes_user ON notes (user_id)",
    """CREATE TABLE IF NOT EXISTS login_failures (
        attempt_key  TEXT             NOT NULL,
        attempted_at DOUBLE PRECISION NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_failures_key ON login_failures (attempt_key)",
]


def now() -> str:
    """Current UTC time in ISO 8601 form."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def using_postgres() -> bool:
    return bool(current_app.config.get("DATABASE_URL"))


def get_db():
    """One connection per web request. Each statement is saved immediately."""
    if "db" not in g:
        if using_postgres():
            g.db = psycopg.connect(
                current_app.config["DATABASE_URL"],
                autocommit=True,
                row_factory=dict_row,
                prepare_threshold=None,  # works with Neon's connection pooler
            )
        else:
            g.db = sqlite3.connect(current_app.config["DATABASE"], isolation_level=None)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
            g.db.execute("PRAGMA secure_delete = ON")  # overwrite deleted data
    return g.db


def run(sql, params=()):
    """Run one query. Postgres writes placeholders as %s instead of ?."""
    if using_postgres():
        sql = sql.replace("?", "%s")
    return get_db().execute(sql, params)


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_app(app):
    """Create the tables if they do not exist yet."""
    app.teardown_appcontext(close_db)
    with app.app_context():
        if using_postgres():
            db = get_db()
            with db.transaction():
                # Stops two servers that start together from creating tables at once.
                db.execute("SELECT pg_advisory_xact_lock(74201)")
                for statement in SCHEMA:
                    db.execute(statement.format(id="SERIAL PRIMARY KEY"))
        else:
            Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
            for statement in SCHEMA:
                get_db().execute(statement.format(id="INTEGER PRIMARY KEY AUTOINCREMENT"))


# ---------- users ----------

def create_user(username, password_hash):
    """Return the new user's id, or None if the username is taken."""
    try:
        rows = run(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?) RETURNING id",
            (username, password_hash, now()),
        ).fetchall()
    except (sqlite3.IntegrityError, psycopg.IntegrityError):
        return None
    return rows[0]["id"]


def find_user(username):
    return run("SELECT * FROM users WHERE lower(username) = lower(?)", (username,)).fetchone()


def get_user(user_id):
    return run("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def end_sessions(user_id):
    """Make every session cookie issued to this user stop working."""
    run("UPDATE users SET session_version = session_version + 1 WHERE id = ?", (user_id,))


# ---------- failed logins ----------
# Kept in the database because Vercel may run several copies of the app.

def count_failures(key, since):
    row = run(
        "SELECT COUNT(*) AS total FROM login_failures WHERE attempt_key = ? AND attempted_at > ?",
        (key, since),
    ).fetchone()
    return row["total"]


def add_failure(key, at, expired_before):
    run("DELETE FROM login_failures WHERE attempted_at <= ?", (expired_before,))
    run("INSERT INTO login_failures (attempt_key, attempted_at) VALUES (?, ?)", (key, at))


def clear_failures(key):
    run("DELETE FROM login_failures WHERE attempt_key = ?", (key,))


# ---------- notes ----------

def list_notes(user_id):
    return run(
        "SELECT * FROM notes WHERE user_id = ? ORDER BY updated_at DESC, id DESC", (user_id,)
    ).fetchall()


def get_note(note_id, user_id):
    return run("SELECT * FROM notes WHERE id = ? AND user_id = ?", (note_id, user_id)).fetchone()


def add_note(user_id, encrypted_title, encrypted_content):
    stamp = now()
    rows = run(
        "INSERT INTO notes (user_id, encrypted_title, encrypted_content, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, ?) RETURNING id",
        (user_id, encrypted_title, encrypted_content, stamp, stamp),
    ).fetchall()
    return rows[0]["id"]


def update_note(note_id, user_id, encrypted_title, encrypted_content):
    run(
        "UPDATE notes SET encrypted_title = ?, encrypted_content = ?, updated_at = ?"
        " WHERE id = ? AND user_id = ?",
        (encrypted_title, encrypted_content, now(), note_id, user_id),
    )


def delete_note(note_id, user_id):
    """Return True if a note was deleted."""
    cursor = run("DELETE FROM notes WHERE id = ? AND user_id = ?", (note_id, user_id))
    return cursor.rowcount == 1
