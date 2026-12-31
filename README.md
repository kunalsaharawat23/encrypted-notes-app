# Encrypted Notes App

A Flask web app for private notes. Titles and descriptions are encrypted with
**AES-256-GCM** before they are written to SQLite, and decrypted only for the
signed-in owner.

## Features

- Register, log in and log out, with hashed passwords
- Create, view, edit and delete notes, with created and updated dates
- Search notes by title
- Dashboard with note count, recent notes and encryption status
- "See what the database actually stores" panel on each note
- Responsive dark-sidebar layout for desktop, tablet and phone
- CSRF protection, login throttling, security headers and safe error pages

## Technologies

| Part | Used |
|---|---|
| Language | Python 3.10 or newer |
| Backend | Flask, Flask-WTF (CSRF) |
| Database | SQLite on your computer, Postgres on Vercel (parameterised queries) |
| Encryption | `cryptography` library, `AESGCM` |
| Passwords | Werkzeug `generate_password_hash` (scrypt) |
| Frontend | HTML5, CSS3, JavaScript, Bootstrap 5.3 (bundled, works offline) |

## How AES encryption works here

1. `python encryption.py` generates a random 32-byte (256-bit) key and saves it in `.env`.
2. When you save a note, the title and description are encrypted separately.
   Each gets a new random 12-byte **nonce**, so the same text never looks the same twice.
3. The database stores `v1.` followed by base64 of `nonce + ciphertext + tag`.
4. The 16-byte **authentication tag** detects a wrong key or altered data.
   Decryption then fails instead of returning garbage.
5. The owner's ID and the field name are authenticated too, so a value copied to
   another user's row will not decrypt.

### Why not Fernet?

Fernet is also from the `cryptography` library and is authenticated, but it uses
**AES-128** in CBC mode with HMAC-SHA256. This project needs AES-256, so it uses
`AESGCM` from the same library. No algorithm is implemented by hand.

### What this protects, and what it does not

- **Protects:** a copied or leaked `notes.db` does not reveal note text.
- **Does not protect:** against someone who has both the database and `.env`, or who
  controls the running server. The server holds the key, so this is **not**
  end-to-end encryption.
- Usernames, dates, note counts and approximate note length are not hidden.

## Project structure

```
encrypted-notes-app/
├── app.py              Entry point
├── webapp.py           Routes, login, validation, errors
├── config.py           Settings read from the environment
├── encryption.py       AES-256-GCM and key generation
├── database.py         SQLite / Postgres tables and queries
├── requirements.txt    Needed to run the app
├── requirements-dev.txt  Adds the test tool
├── .python-version     Python version for Vercel
├── .vercelignore
├── README.md
├── .env.example
├── .gitignore
├── templates/
│   ├── base.html  login.html  register.html  dashboard.html
│   ├── create_note.html  edit_note.html  view_note.html  error.html
│   └── _note_fields.html  _delete_modal.html
├── public/static/
│   ├── css/style.css
│   ├── js/script.js
│   └── vendor/         Bootstrap files and licence
├── tests/test_app.py
├── docs/screenshots/
└── instance/
    └── notes.db        Created on first run
```

### Database tables

- `users`: id, username, password_hash, created_at, session_version
  (`session_version` makes logout cancel old session cookies)
- `notes`: id, user_id, encrypted_title, encrypted_content, created_at, updated_at
- `login_failures`: attempt_key (a keyed hash), attempted_at

## Installation (Windows, VS Code)

Install [Python](https://www.python.org/downloads/) and tick **Add python.exe to PATH**.
Unzip the project, open the `encrypted-notes-app` folder in VS Code
(**File > Open Folder**), then open **Terminal > New Terminal** (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python encryption.py
```

If activation says running scripts is disabled, run this and activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

## How to run

```powershell
python app.py
```

Open <http://127.0.0.1:5000>. Press `Ctrl+C` to stop.
Next time, only activate the environment and run `python app.py`.

## Testing

```powershell
pip install -r requirements-dev.txt
python -m pytest -v
```

The tests use temporary databases and keys, so your notes are not touched. They cover
registration, login and logout, create, edit, delete, encryption at rest, decryption,
tampering, wrong or missing keys, access between users, CSRF, search and logging.

## Looking after your key

- Back up `.env` privately. **If the key is lost, the notes cannot be recovered.**
- Never commit `.env` or share it. It is listed in `.gitignore`.
- For stronger separation, set `SECRET_KEY` and `NOTES_ENCRYPTION_KEY` as environment
  variables outside the project folder and delete `.env`.

## Deploy on Vercel

Vercel cannot keep a SQLite file, so the live site uses a Postgres database.

1. Push this project to GitHub.
2. On vercel.com choose **Add New > Project** and import the repository. Keep the default
   build settings.
3. Under **Environment Variables** add `SECRET_KEY` and `NOTES_ENCRYPTION_KEY`, copying the
   values from your `.env`. Never put them in GitHub. Then deploy.
   The first deployment may show an error until step 4 is done.
4. In the project's **Storage** tab, create a **Neon** Postgres database and connect it. This
   adds `DATABASE_URL`.
5. In **Deployments**, redeploy the latest one.

Notes saved on your computer stay in `instance/notes.db`; they are not copied to the live site.
Anyone who finds the site can register, so treat it as a demo.

## Known limitations

- Login throttling is per visitor address and username. It is not a full defence against
  a determined attacker.
- Registration is not rate limited, and it reports when a username is taken.
- Logging out ends your sessions on every device.
- Someone who can edit the database could swap or restore older encrypted values
  belonging to the same user.
- Search decrypts all of your titles each time, which is fine for hundreds of notes.

## Screenshots

| Dashboard | Note and stored ciphertext |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![View note](docs/screenshots/view-note.png) |

| Log in | Editor | Phone |
|---|---|---|
| ![Log in](docs/screenshots/login.png) | ![Editor](docs/screenshots/edit-note.png) | ![Phone](docs/screenshots/mobile-dashboard.png) |

## Future improvements

- Key rotation tool that re-encrypts every note
- Per-user keys derived from the password, so the server alone cannot read notes
- Two-factor authentication and password change
- Note tags, pagination and encrypted export
