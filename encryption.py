"""AES-256-GCM encryption for notes, using the `cryptography` library.

Run `python encryption.py` once to create a .env file with new random keys.

Stored format:  v1.<base64 of (12-byte nonce + ciphertext + 16-byte tag)>
"""

import base64
import binascii
import os
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "v1."
KEY_BYTES = 32  # 32 bytes = 256 bits
NONCE_BYTES = 12


class EncryptionKeyError(Exception):
    """The encryption key is missing or badly formed."""


class DecryptionError(Exception):
    """Wrong key, or the stored data was changed."""


def generate_key() -> str:
    """Return a new random 256-bit key as URL-safe base64 text."""
    return base64.urlsafe_b64encode(AESGCM.generate_key(bit_length=256)).decode()


class NoteCipher:
    """Encrypts and decrypts text with one AES-256 key."""

    def __init__(self, key_text):
        if not key_text:
            raise EncryptionKeyError("No encryption key is configured.")
        try:
            key = base64.b64decode(key_text.encode("ascii"), altchars=b"-_", validate=True)
        except (binascii.Error, UnicodeEncodeError, ValueError):
            raise EncryptionKeyError("The encryption key is not valid base64.") from None
        if len(key) != KEY_BYTES:
            raise EncryptionKeyError("The encryption key must be exactly 32 bytes.")
        self._aead = AESGCM(key)

    def encrypt(self, plaintext: str, context: str) -> str:
        """Encrypt text. `context` ties the result to one owner and one field.

        The context is authenticated but not secret: a value copied to another
        user's row, or from the title column to the content column, will fail
        to decrypt. A fresh random nonce is used every time.
        """
        nonce = os.urandom(NONCE_BYTES)
        sealed = self._aead.encrypt(nonce, plaintext.encode("utf-8"), context.encode())
        return PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode("ascii")

    def decrypt(self, token: str, context: str) -> str:
        """Reverse encrypt(). Raises DecryptionError if anything does not match."""
        try:
            if not token.startswith(PREFIX):
                raise ValueError("unknown format")
            raw = base64.urlsafe_b64decode(token[len(PREFIX):].encode("ascii"))
            nonce, sealed = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
            return self._aead.decrypt(nonce, sealed, context.encode()).decode("utf-8")
        except (InvalidTag, ValueError, binascii.Error, AttributeError):
            raise DecryptionError("This value could not be decrypted.") from None


def create_env_file(path: Path) -> bool:
    """Write new keys to `path`. Never overwrites an existing file."""
    text = (
        f"SECRET_KEY={secrets.token_hex(32)}\n"
        f"NOTES_ENCRYPTION_KEY={generate_key()}\n"
        "SESSION_COOKIE_SECURE=0\n"
    )
    try:
        # O_EXCL: fail if the file exists. 0o600: owner only (on Linux/macOS).
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(handle, "w", encoding="utf-8") as env_file:
        env_file.write(text)
    return True


if __name__ == "__main__":
    target = Path(__file__).resolve().parent / ".env"
    if create_env_file(target):
        print(f"Created {target}")
        print("Keep a private backup. Without this key your notes cannot be recovered.")
    else:
        print(f"{target} already exists, so it was left unchanged.")
        print("Replacing the key would make every saved note unreadable.")
        print("If it has no keys in it and you have no saved notes, delete it and run this again.")
