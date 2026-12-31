"""Encrypted Notes App: Flask routes, authentication and validation."""

import hashlib
import hmac
import re
import time
from datetime import datetime
from functools import wraps

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

import database
from config import Config
from encryption import DecryptionError, EncryptionKeyError, NoteCipher

USERNAME_RULE = re.compile(r"[A-Za-z0-9_]{3,30}")
PASSWORD_MIN, PASSWORD_MAX = 8, 128
TITLE_MAX, CONTENT_MAX = 150, 20_000

# Checked when a username does not exist, so both failures take similar time.
DUMMY_HASH = generate_password_hash("not-a-real-password")

csrf = CSRFProtect()


def create_app(test_config=None):
    # public/ is what Vercel serves directly; Flask serves it on your computer.
    app = Flask(__name__, static_folder="public/static", static_url_path="/static")
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY is missing. Run `python encryption.py` on your computer, "
                           "or add it to the Vercel environment variables.")

    if app.config["ON_VERCEL"]:
        if not app.config.get("DATABASE_URL"):
            raise RuntimeError("DATABASE_URL is missing. Connect a Postgres database in Vercel.")
        # Vercel sits in front of the app: read the visitor's address from its headers.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    # A missing or bad note key does not crash the app: users can still sign in,
    # see a clear warning, and nothing is ever saved unencrypted.
    try:
        cipher = NoteCipher(app.config.get("NOTES_ENCRYPTION_KEY"))
    except EncryptionKeyError as error:
        cipher = None
        app.logger.warning("Encryption unavailable: %s", error)
    app.extensions["cipher"] = cipher

    database.init_app(app)

    register_hooks(app)  # loads g.user before the CSRF check runs
    csrf.init_app(app)
    register_auth_routes(app)
    register_note_routes(app)
    register_error_handlers(app)
    return app


# ---------- shared helpers ----------

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Log in to continue.", "info")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def register_hooks(app):
    @app.before_request
    def load_user():
        g.user = None
        g.key_ok = app.extensions["cipher"] is not None
        user_id = session.get("user_id")
        if user_id is None or request.endpoint == "static":
            return
        user = database.get_user(user_id)
        if user and user["session_version"] == session.get("version"):
            g.user = user
        else:
            session.clear()

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.endpoint != "static":
            # Stops decrypted notes being kept in the browser cache.
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.template_filter("pretty_date")
    def pretty_date(value):
        return datetime.fromisoformat(value).strftime("%d %b %Y, %H:%M UTC")


# ---------- authentication ----------

def start_session(user_id, version):
    session.clear()  # drop anything set before login
    session.permanent = True
    session["user_id"] = user_id
    session["version"] = version


def attempt_key(app, username):
    """Identify one visitor + username without storing either in readable form."""
    text = f"{request.remote_addr}|{username.lower()}"
    return hmac.new(app.config["SECRET_KEY"].encode(), text.encode(), hashlib.sha256).hexdigest()


def register_auth_routes(app):
    @app.route("/")
    def index():
        return redirect(url_for("dashboard" if g.user else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user:
            return redirect(url_for("dashboard"))
        username = ""
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            error = None
            if not USERNAME_RULE.fullmatch(username):
                error = "Username must be 3 to 30 letters, numbers or underscores."
            elif not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
                error = f"Password must be {PASSWORD_MIN} to {PASSWORD_MAX} characters."
            elif password != request.form.get("confirm_password", ""):
                error = "The two passwords do not match."
            elif database.create_user(username, generate_password_hash(password)) is None:
                error = "That username is taken. Choose another one."

            if error is None:
                flash("Account created. Log in to continue.", "success")
                return redirect(url_for("login"))
            flash(error, "danger")
        status = 400 if request.method == "POST" else 200
        return render_template("register.html", username=username), status

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("login.html", username="")

        username = request.form.get("username", "").strip()[:30]
        password = request.form.get("password", "")
        key = attempt_key(app, username)
        since = time.time() - app.config["LOGIN_WINDOW_SECONDS"]

        if database.count_failures(key, since) >= app.config["LOGIN_MAX_ATTEMPTS"]:
            flash("Too many failed attempts. Wait a few minutes, then try again.", "danger")
            return render_template("login.html", username=username), 429

        # Only well-formed names are looked up.
        user = database.find_user(username) if USERNAME_RULE.fullmatch(username) else None
        stored_hash = user["password_hash"] if user else DUMMY_HASH
        valid = len(password) <= PASSWORD_MAX and check_password_hash(stored_hash, password)

        if not (user and valid):
            database.add_failure(key, time.time(), since)
            flash("Wrong username or password.", "danger")
            return render_template("login.html", username=username), 401

        database.clear_failures(key)
        start_session(user["id"], user["session_version"])
        return redirect(url_for("dashboard"))

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        database.end_sessions(g.user["id"])
        session.clear()
        flash("You are logged out.", "success")
        return redirect(url_for("login"))


# ---------- notes ----------

def require_cipher(app):
    cipher = app.extensions["cipher"]
    if cipher is None:
        abort(503, "The encryption key is missing or invalid, so notes are locked. "
                   "Restore NOTES_ENCRYPTION_KEY in your .env file and restart the app.")
    return cipher


def context_for(user_id, field):
    return f"user:{user_id}|field:{field}"


def open_note(cipher, row):
    """Turn a database row into a dict with decrypted text (or mark it locked)."""
    note = {
        "id": row["id"], "created_at": row["created_at"], "updated_at": row["updated_at"],
        "title": "Locked note", "content": "", "locked": True,
    }
    if cipher:
        try:
            title = cipher.decrypt(row["encrypted_title"], context_for(row["user_id"], "title"))
            content = cipher.decrypt(row["encrypted_content"], context_for(row["user_id"], "content"))
            note.update(title=title, content=content, locked=False)
        except DecryptionError:
            pass
    return note


def seal_note(cipher, user_id, title, content):
    return (cipher.encrypt(title, context_for(user_id, "title")),
            cipher.encrypt(content, context_for(user_id, "content")))


def read_note_form():
    """Return (title, content, error_message)."""
    title = request.form.get("title", "").strip()
    content = request.form.get("content", "").replace("\r\n", "\n")
    error = None
    if not title:
        error = "Add a title for your note."
    elif len(title) > TITLE_MAX:
        error = f"Keep the title under {TITLE_MAX} characters."
    elif not content.strip():
        error = "Add a description for your note."
    elif len(content) > CONTENT_MAX:
        error = f"Keep the description under {CONTENT_MAX:,} characters."
    return title, content, error


def register_note_routes(app):
    def owned_note_or_404(note_id):
        row = database.get_note(note_id, g.user["id"])
        if row is None:
            abort(404)  # same answer for "not yours" and "does not exist"
        return row

    def render_dashboard(query=""):
        cipher = app.extensions["cipher"]
        notes = [open_note(cipher, row) for row in database.list_notes(g.user["id"])]
        locked = sum(n["locked"] for n in notes)
        if cipher is None:
            status = "missing"
        elif locked:
            status = "mismatch"
        else:
            status = "active"
        matches = notes
        if query:
            needle = query.casefold()
            matches = [n for n in notes if not n["locked"] and needle in n["title"].casefold()]
        recent = sorted(notes, key=lambda n: (n["created_at"], n["id"]), reverse=True)[:3]
        return render_template(
            "dashboard.html", notes=matches, recent=recent, total=len(notes),
            locked=locked, status=status, query=query,
        )

    @app.route("/dashboard")
    @login_required
    def dashboard():
        return render_dashboard()

    # POST keeps search words out of the address bar, history and server logs.
    @app.route("/search", methods=["POST"])
    @login_required
    def search():
        return render_dashboard(request.form.get("q", "").strip()[:TITLE_MAX])

    @app.route("/notes/new", methods=["GET", "POST"])
    @login_required
    def create_note():
        cipher = require_cipher(app)
        title = content = ""
        if request.method == "POST":
            title, content, error = read_note_form()
            if error is None:
                note_id = database.add_note(g.user["id"], *seal_note(cipher, g.user["id"], title, content))
                flash("Note encrypted and saved.", "success")
                return redirect(url_for("view_note", note_id=note_id))
            flash(error, "danger")
        status = 400 if request.method == "POST" else 200
        return render_template("create_note.html", title=title, content=content,
                               title_max=TITLE_MAX, content_max=CONTENT_MAX), status

    @app.route("/notes/<int:note_id>")
    @login_required
    def view_note(note_id):
        row = owned_note_or_404(note_id)
        note = open_note(app.extensions["cipher"], row)
        return render_template("view_note.html", note=note, stored=row)

    @app.route("/notes/<int:note_id>/edit", methods=["GET", "POST"])
    @login_required
    def edit_note(note_id):
        row = owned_note_or_404(note_id)
        cipher = require_cipher(app)
        note = open_note(cipher, row)
        if note["locked"]:
            # Never overwrite data we cannot read: the right key may still recover it.
            abort(409, "This note cannot be decrypted with the current key, so it cannot "
                       "be edited. Restore the original key to open it.")
        title, content = note["title"], note["content"]
        if request.method == "POST":
            title, content, error = read_note_form()
            if error is None:
                database.update_note(note_id, g.user["id"], *seal_note(cipher, g.user["id"], title, content))
                flash("Changes encrypted and saved.", "success")
                return redirect(url_for("view_note", note_id=note_id))
            flash(error, "danger")
        status = 400 if request.method == "POST" else 200
        return render_template("edit_note.html", note=note, title=title, content=content,
                               title_max=TITLE_MAX, content_max=CONTENT_MAX), status

    @app.route("/notes/<int:note_id>/delete", methods=["POST"])
    @login_required
    def delete_note(note_id):
        if not database.delete_note(note_id, g.user["id"]):
            abort(404)
        flash("Note deleted.", "success")
        return redirect(url_for("dashboard"))


# ---------- errors ----------

def register_error_handlers(app):
    def error_page(code, message):
        return render_template("error.html", code=code, message=message), code

    @app.errorhandler(CSRFError)
    def csrf_failed(_error):
        return error_page(400, "Your form expired or could not be verified. "
                               "Go back, reload the page and try again.")

    @app.errorhandler(HTTPException)
    def http_error(error):
        messages = {
            404: "That page or note does not exist.",
            405: "That action is not allowed from here.",
            413: "That submission is too large.",
        }
        return error_page(error.code, messages.get(error.code, error.description))

    @app.errorhandler(Exception)
    def unexpected_error(error):
        # Log the kind of error only, so note text and passwords never reach logs.
        app.logger.error("Unexpected %s on %s", type(error).__name__, request.endpoint)
        return error_page(500, "Something went wrong on our side. Please try again.")
