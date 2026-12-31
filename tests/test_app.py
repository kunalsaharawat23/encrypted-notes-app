"""Automated tests. Run from the project folder:  python -m pytest -v

Each test uses its own temporary database and throwaway keys.
To test against Postgres, set TEST_DATABASE_URL to an EMPTY THROWAWAY database:
its tables are deleted before every test.
"""

import logging
import os
import re
import sys
from pathlib import Path

import psycopg
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import database  # noqa: E402
from webapp import create_app  # noqa: E402
from encryption import (DecryptionError, EncryptionKeyError, NoteCipher,  # noqa: E402
                        create_env_file, generate_key)

PASSWORD = "correct-horse-battery"
POSTGRES = os.environ.get("TEST_DATABASE_URL")


@pytest.fixture
def settings(tmp_path):
    if POSTGRES:
        with psycopg.connect(POSTGRES, autocommit=True) as db:
            db.execute("DROP TABLE IF EXISTS notes, users, login_failures")
    return {
        "DATABASE_URL": POSTGRES,  # never the real database
        "ON_VERCEL": False,
        "TESTING": True,
        "SECRET_KEY": "test-only-secret",
        "NOTES_ENCRYPTION_KEY": generate_key(),
        "DATABASE": str(tmp_path / "test.db"),
        "WTF_CSRF_ENABLED": False,  # CSRF has its own test below
    }


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def client(app):
    return app.test_client()


def register(client, username="alice", password=PASSWORD):
    return client.post("/register", data={
        "username": username, "password": password, "confirm_password": password})


def login(client, username="alice", password=PASSWORD):
    return client.post("/login", data={"username": username, "password": password})


def sign_up(client, username="alice"):
    register(client, username)
    return login(client, username)


def add_note(client, title="Bank plan", content="Secret savings idea"):
    return client.post("/notes/new", data={"title": title, "content": content})


def rows(app, sql):
    with app.app_context():
        found = database.run(sql).fetchall()
        return [tuple(row.values()) if POSTGRES else tuple(row) for row in found]


# ---------- accounts ----------

def test_registration_hashes_the_password(app, client):
    assert register(client).status_code == 302
    username, stored = rows(app, "SELECT username, password_hash FROM users")[0]
    assert username == "alice"
    assert PASSWORD not in stored and stored.startswith(("scrypt:", "pbkdf2:"))


@pytest.mark.parametrize("username,password,confirm", [
    ("al", PASSWORD, PASSWORD),
    ("bad name!", PASSWORD, PASSWORD),
    ("alice", "short", "short"),
    ("alice", PASSWORD, "different-password"),
])
def test_registration_validation(app, client, username, password, confirm):
    response = client.post("/register", data={
        "username": username, "password": password, "confirm_password": confirm})
    assert response.status_code == 400
    assert rows(app, "SELECT * FROM users") == []


def test_duplicate_username_is_rejected(app, client):
    register(client)
    assert register(client, "ALICE").status_code == 400
    assert len(rows(app, "SELECT * FROM users")) == 1


def test_login_and_logout(client):
    assert sign_up(client).headers["Location"] == "/dashboard"
    assert b"Welcome, alice" in client.get("/dashboard").data
    assert client.post("/logout").status_code == 302
    assert client.get("/dashboard").headers["Location"] == "/login"


def test_wrong_password_and_sql_injection_fail(client):
    register(client)
    assert login(client, password="wrong-password").status_code == 401
    assert login(client, username="' OR 1=1 --").status_code == 401


def test_repeated_failures_are_throttled(client):
    register(client)
    for _ in range(5):
        login(client, password="wrong-password")
    assert login(client).status_code == 429


def test_cookie_copied_before_logout_stops_working(app, client):
    sign_up(client)
    stolen = client.get_cookie("session").value
    client.post("/logout")
    attacker = app.test_client()
    attacker.set_cookie("session", stolen)
    assert attacker.get("/dashboard").status_code == 302


# ---------- notes and encryption ----------

def test_create_note_is_encrypted_in_database(app, client):
    sign_up(client)
    response = add_note(client)
    assert response.status_code == 302

    title, content = rows(app, "SELECT encrypted_title, encrypted_content FROM notes")[0]
    assert title.startswith("v1.") and content.startswith("v1.")
    assert "Bank" not in title and "savings" not in content

    if not POSTGRES:  # also search the raw database file
        raw = Path(app.config["DATABASE"]).read_bytes()
        assert b"Bank plan" not in raw and b"Secret savings idea" not in raw

    page = client.get(response.headers["Location"]).data
    assert b"Bank plan" in page and b"Secret savings idea" in page


def test_edit_note(app, client):
    sign_up(client)
    add_note(client)
    before = rows(app, "SELECT encrypted_content FROM notes")
    assert client.post("/notes/1/edit", data={"title": "New title", "content": "New body"}).status_code == 302
    assert rows(app, "SELECT encrypted_content FROM notes") != before
    page = client.get("/notes/1").data
    assert b"New title" in page and b"New body" in page


def test_delete_note_needs_post(app, client):
    sign_up(client)
    add_note(client)
    assert client.get("/notes/1/delete").status_code == 405
    assert client.post("/notes/1/delete").status_code == 302
    assert rows(app, "SELECT * FROM notes") == []


@pytest.mark.parametrize("title,content", [
    ("", "body"), ("title", "   "), ("x" * 151, "body"), ("title", "x" * 20_001)])
def test_note_validation(app, client, title, content):
    sign_up(client)
    assert add_note(client, title, content).status_code == 400
    assert rows(app, "SELECT * FROM notes") == []


def test_largest_allowed_note_with_unicode(client):
    sign_up(client)
    assert add_note(client, "नमस्ते", "🔐" * 20_000).status_code == 302


def test_script_in_note_is_escaped(client):
    sign_up(client)
    add_note(client, "<script>alert(1)</script>", '"><img src=x onerror=alert(1)>')
    page = client.get("/notes/1").data
    assert b"<script>alert(1)" not in page and b"<img src=x" not in page


def test_search_by_title(client):
    sign_up(client)
    add_note(client, "Physics revision", "aaa")
    add_note(client, "Shopping list", "bbb")
    page = client.post("/search", data={"q": "PHYS"}).data.decode()
    results = page.split('id="all-notes"')[1]
    assert "Physics revision" in results and "Shopping list" not in results
    assert "No note title matches" in client.post("/search", data={"q": "zzz"}).data.decode()


# ---------- access control ----------

@pytest.mark.parametrize("method,url", [
    ("get", "/dashboard"), ("get", "/notes/new"), ("get", "/notes/1"),
    ("get", "/notes/1/edit"), ("post", "/notes/1/delete"), ("post", "/search")])
def test_login_is_required(client, method, url):
    response = getattr(client, method)(url)
    assert response.status_code == 302 and response.headers["Location"] == "/login"


def test_users_cannot_touch_each_others_notes(app, client):
    sign_up(client, "alice")
    add_note(client, "Alice private", "only alice")
    before = rows(app, "SELECT * FROM notes")

    bob = app.test_client()
    sign_up(bob, "bob")
    assert bob.get("/notes/1").status_code == 404
    assert bob.get("/notes/1/edit").status_code == 404
    assert bob.post("/notes/1/edit", data={"title": "x", "content": "y"}).status_code == 404
    assert bob.post("/notes/1/delete").status_code == 404
    assert b"Alice private" not in bob.get("/dashboard").data
    assert b"Alice private" not in bob.post("/search", data={"q": "alice"}).data
    assert rows(app, "SELECT * FROM notes") == before


def test_csrf_token_is_required(settings):
    app = create_app({**settings, "WTF_CSRF_ENABLED": True})
    client = app.test_client()
    assert register(client).status_code == 400
    assert rows(app, "SELECT * FROM users") == []

    page = client.get("/register").data.decode()
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    response = client.post("/register", data={
        "csrf_token": token, "username": "alice",
        "password": PASSWORD, "confirm_password": PASSWORD})
    assert response.status_code == 302


def test_security_headers(client):
    headers = client.get("/login").headers
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Frame-Options"] == "DENY"


def test_passwords_and_notes_are_not_logged(client, caplog):
    with caplog.at_level(logging.DEBUG):
        sign_up(client)
        add_note(client, "UNIQUE-TITLE", "UNIQUE-BODY")
    for secret in (PASSWORD, "UNIQUE-TITLE", "UNIQUE-BODY"):
        assert secret not in caplog.text


# ---------- keys ----------

def test_decryption_round_trip_and_tampering():
    cipher = NoteCipher(generate_key())
    token = cipher.encrypt("hello", "user:1|field:title")
    assert cipher.decrypt(token, "user:1|field:title") == "hello"
    assert cipher.encrypt("hello", "user:1|field:title") != token  # fresh nonce
    flipped = token[:-6] + ("A" if token[-6] != "A" else "B") + token[-5:]
    for bad, context in [(flipped, "user:1|field:title"), (token, "user:2|field:title"),
                         ("v1.@@@", "user:1|field:title"), ("plain", "user:1|field:title")]:
        with pytest.raises(DecryptionError):
            cipher.decrypt(bad, context)


@pytest.mark.parametrize("key", [None, "", "not base64 !!", "c2hvcnQ="])
def test_bad_keys_are_refused(key):
    with pytest.raises(EncryptionKeyError):
        NoteCipher(key)


def test_wrong_key_locks_notes_without_destroying_them(settings):
    client = create_app(settings).test_client()
    sign_up(client)
    add_note(client)

    other = create_app({**settings, "NOTES_ENCRYPTION_KEY": generate_key()})
    client = other.test_client()
    login(client)
    before = rows(other, "SELECT * FROM notes")
    page = client.get("/dashboard").data
    assert b"cannot be decrypted" in page and b"Bank plan" not in page
    assert client.get("/notes/1").status_code == 200
    assert client.get("/notes/1/edit").status_code == 409
    assert client.post("/notes/1/edit", data={"title": "x", "content": "y"}).status_code == 409
    assert rows(other, "SELECT * FROM notes") == before


def test_missing_key_never_stores_plaintext(settings):
    app = create_app({**settings, "NOTES_ENCRYPTION_KEY": None})
    client = app.test_client()
    sign_up(client)
    assert b"Encryption key missing" in client.get("/dashboard").data
    assert add_note(client).status_code == 503
    assert rows(app, "SELECT * FROM notes") == []


def test_env_file_is_never_overwritten(tmp_path):
    target = tmp_path / ".env"
    assert create_env_file(target) is True
    first = target.read_text()
    assert create_env_file(target) is False
    assert target.read_text() == first


def test_errors_keep_the_signed_in_layout(settings):
    app = create_app({**settings, "WTF_CSRF_ENABLED": True})
    client = app.test_client()
    with app.app_context():
        user_id = database.create_user("alice", "x")
    with client.session_transaction() as cookie:
        cookie["user_id"], cookie["version"] = user_id, 1
    response = client.post("/notes/new", data={"title": "t", "content": "c"})
    assert response.status_code == 400 and b"Signed in as" in response.data
    huge = client.post("/notes/new", data={"content": "x" * 600_000})
    assert huge.status_code == 413


def test_vercel_settings(settings):
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        create_app({**settings, "ON_VERCEL": True, "DATABASE_URL": None})


def test_failed_logins_store_no_readable_name(app, client):
    login(client, username="someone", password="wrong-password")
    (key,), = rows(app, "SELECT attempt_key FROM login_failures")
    assert "someone" not in key and len(key) == 64
