import hashlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from web.reset_password import PASSWORD_ITERATIONS, reset_password


class ResetPasswordTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "banking.sqlite"
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, "
                "password_salt BLOB NOT NULL, password_hash BLOB NOT NULL, "
                "failed_login_attempts INTEGER NOT NULL, locked_until_epoch INTEGER NOT NULL)"
            )
            db.execute(
                "INSERT INTO users VALUES (1, 'ashu_user', ?, ?, 5, 123)",
                (b"old salt", b"old hash"),
            )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_reset_updates_hash_and_clears_login_lockout(self):
        reset_password(self.database, "ashu_user", "a new private password")

        with closing(sqlite3.connect(self.database)) as db:
            salt, password_hash, failures, locked_until = db.execute(
                "SELECT password_salt, password_hash, failed_login_attempts, "
                "locked_until_epoch FROM users WHERE username = 'ashu_user'"
            ).fetchone()
        expected = hashlib.pbkdf2_hmac(
            "sha256", b"a new private password", salt, PASSWORD_ITERATIONS, dklen=32
        )
        self.assertEqual(password_hash, expected)
        self.assertEqual(failures, 0)
        self.assertEqual(locked_until, 0)

    def test_invalid_reset_does_not_change_credentials(self):
        with self.assertRaises(ValueError):
            reset_password(self.database, "unknown", "a new private password")
        with self.assertRaises(ValueError):
            reset_password(self.database, "ashu_user", "short")

        with closing(sqlite3.connect(self.database)) as db:
            salt, password_hash = db.execute(
                "SELECT password_salt, password_hash FROM users WHERE username = 'ashu_user'"
            ).fetchone()
        self.assertEqual(salt, b"old salt")
        self.assertEqual(password_hash, b"old hash")


if __name__ == "__main__":
    unittest.main()
