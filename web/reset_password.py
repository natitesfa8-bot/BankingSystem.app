import getpass
import hashlib
import os
import secrets
import sqlite3
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
PASSWORD_ITERATIONS = 200_000
PASSWORD_SALT_BYTES = 16
PASSWORD_HASH_BYTES = 32


def reset_password(database_path, username, password):
    database_path = Path(database_path)
    if not database_path.is_file():
        raise FileNotFoundError(f"Database not found: {database_path}")
    if not username or len(username) > 32:
        raise ValueError("Enter a valid username.")
    if not isinstance(password, str) or not 8 <= len(password) <= 256:
        raise ValueError("Password must be between 8 and 256 characters.")

    salt = secrets.token_bytes(PASSWORD_SALT_BYTES)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS,
        dklen=PASSWORD_HASH_BYTES,
    )
    db = sqlite3.connect(database_path, timeout=5)
    try:
        db.execute("PRAGMA busy_timeout = 5000")
        db.execute("BEGIN IMMEDIATE")
        user = db.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if user is None:
            raise ValueError(f"User not found: {username}")
        db.execute(
            "UPDATE users SET password_salt = ?, password_hash = ?, "
            "failed_login_attempts = 0, locked_until_epoch = 0 WHERE id = ?",
            (salt, password_hash, user[0]),
        )
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def main():
    database_path = Path(os.environ.get(
        "BANKING_WEB_DATABASE", str(ROOT / "banking_web.db")
    ))
    try:
        username = input("Username to reset [ashu_user]: ").strip() or "ashu_user"
        password = getpass.getpass("New password (input hidden): ")
        confirmation = getpass.getpass("Confirm new password: ")
        if password != confirmation:
            raise ValueError("Passwords do not match.")
        reset_password(database_path, username, password)
    except (EOFError, OSError, sqlite3.Error, ValueError) as error:
        print(f"Password reset failed: {error}", file=sys.stderr)
        return 1
    print(f"Password reset successfully for {username}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
