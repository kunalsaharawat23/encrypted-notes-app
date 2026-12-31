"""Application settings. Secrets come from the environment, never from code."""

import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent

# Variables already set in the operating system take priority over .env.
load_dotenv(BASE_DIR / ".env")


class Config:
    # Vercel sets these automatically.
    ON_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))
    # Postgres address. Leave unset to use the local SQLite file.
    DATABASE_URL = os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL")

    SECRET_KEY = os.environ.get("SECRET_KEY")
    NOTES_ENCRYPTION_KEY = os.environ.get("NOTES_ENCRYPTION_KEY")
    DATABASE = str(BASE_DIR / "instance" / "notes.db")

    # Session cookie: unreadable by JavaScript and not sent cross-site.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = ON_VERCEL or os.environ.get("SESSION_COOKIE_SECURE") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=1)  # idle timeout

    # The CSRF token lasts as long as the session, so a long edit still saves.
    WTF_CSRF_TIME_LIMIT = None

    MAX_CONTENT_LENGTH = 512 * 1024  # reject oversized requests

    # Failed-login throttling
    LOGIN_MAX_ATTEMPTS = 5
    LOGIN_WINDOW_SECONDS = 300
