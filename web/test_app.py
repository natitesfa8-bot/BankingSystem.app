import csv
import hashlib
import io
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import date
from pathlib import Path
from unittest.mock import patch

from web.app import PASSWORD_ITERATIONS, create_app


class BankingWebTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        database = Path(self.temp_dir.name) / "test.sqlite"
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret",
                "DATABASE": str(database),
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_health_ready_and_security_headers(self):
        health = self.client.get("/health")
        ready = self.client.get("/ready")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json()["status"], "ok")
        self.assertEqual(ready.status_code, 200)
        self.assertEqual(ready.get_json()["status"], "ready")
        response = self.client.get("/")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertNotIn("Strict-Transport-Security", response.headers)

    def register(self, client=None, username="alice", email=None):
        client = client or self.client
        data = {
            "username": username,
            "password": "correct horse battery",
            "owner_name": "Alice Example",
        }
        if email is not None:
            data["email"] = email
        response = client.post(
            "/api/register",
            json=data,
        )
        self.assertEqual(response.status_code, 201, response.get_json())
        return response.get_json()

    def test_registration_stores_a_salted_password_hash(self):
        password = "correct horse battery"
        self.register()

        with closing(sqlite3.connect(self.app.config["DATABASE"])) as db:
            salt, stored_hash = db.execute(
                "SELECT password_salt, password_hash FROM users WHERE username = ?",
                ("alice",),
            ).fetchone()

        expected_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS, dklen=32
        )
        self.assertEqual(len(salt), 16)
        self.assertEqual(stored_hash, expected_hash)
        self.assertNotEqual(stored_hash, password.encode("utf-8"))

    def csrf_headers(self, user=None, client=None):
        client = client or self.client
        user = user or client.get("/api/session").get_json()
        return {"X-CSRF-Token": user["csrf_token"]}

    def account_numbers(self, client=None):
        response = (client or self.client).get("/api/dashboard")
        self.assertEqual(response.status_code, 200)
        return [account["account_number"] for account in response.get_json()["accounts"]]

    def test_brand_name_is_configurable(self):
        self.app.config["BANKING_NAME"] = "Harbor Credit Union"
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"<title>Harbor Credit Union</title>", response.data)
        self.assertIn(b"Harbor Credit Union home", response.data)
        self.assertNotIn(b"Northstar Banking", response.data)

    def test_pwa_manifest_and_service_worker_are_available(self):
        self.app.config["BANKING_NAME"] = "Harbor Credit Union"
        page = self.client.get("/")
        manifest_response = self.client.get("/manifest.webmanifest")
        manifest = manifest_response.get_json()
        service_worker = self.client.get("/service-worker.js")
        icons = [
            self.client.get("/static/icons/app-icon-192.png"),
            self.client.get("/static/icons/app-icon-512.png"),
        ]
        service_worker_body = service_worker.get_data()
        for icon in icons:
            icon.get_data()

        self.assertIn(b'rel="manifest" href="/manifest.webmanifest"', page.data)
        self.assertEqual(manifest_response.mimetype, "application/manifest+json")
        self.assertEqual(manifest["name"], "Harbor Credit Union")
        self.assertEqual(manifest["short_name"], "Harbor Credi")
        self.assertEqual(manifest["display"], "standalone")
        self.assertEqual(manifest["scope"], "/")
        self.assertEqual(
            {icon["sizes"] for icon in manifest["icons"]}, {"192x192", "512x512"}
        )
        self.assertEqual(service_worker.status_code, 200)
        self.assertIn(b'addEventListener("fetch"', service_worker_body)
        self.assertNotIn(b"caches.open", service_worker_body)
        self.assertTrue(all(icon.status_code == 200 for icon in icons))
        self.assertTrue(all(icon.mimetype == "image/png" for icon in icons))
        service_worker.close()
        for icon in icons:
            icon.close()

    def test_register_deposit_and_transfer_record_one_entry_per_side(self):
        user = self.register()
        source = self.account_numbers()[0]
        response = self.client.post(
            "/api/accounts",
            json={"account_type": "CHECKING"},
            headers=self.csrf_headers(user),
        )
        self.assertEqual(response.status_code, 201, response.get_json())
        target = response.get_json()["account_number"]

        response = self.client.post(
            "/api/transactions",
            json={"account_number": source, "type": "deposit", "amount": "125.50"},
            headers=self.csrf_headers(user),
        )
        self.assertEqual(response.status_code, 200, response.get_json())

        response = self.client.post(
            "/api/transfers",
            json={
                "from_account": source,
                "to_account": target,
                "amount": "25.25",
                "description": "Savings move",
            },
            headers=self.csrf_headers(user),
        )
        self.assertEqual(response.status_code, 200, response.get_json())

        source_data = self.client.get(f"/api/dashboard?account={source}").get_json()
        target_data = self.client.get(f"/api/dashboard?account={target}").get_json()
        self.assertEqual(source_data["selected_account"]["balance"], 100.25)
        self.assertEqual(target_data["selected_account"]["balance"], 25.25)
        self.assertEqual(
            [row["type"] for row in source_data["transactions"]],
            ["Transfer sent", "Deposit"],
        )
        self.assertEqual(
            [row["type"] for row in target_data["transactions"]],
            ["Transfer received"],
        )
        self.assertEqual(len(source_data["balances"]), 2)

    def test_insufficient_funds_and_frozen_account_do_not_mutate_balance(self):
        user = self.register()
        account = self.account_numbers()[0]
        headers = self.csrf_headers(user)

        response = self.client.post(
            "/api/transactions",
            json={"account_number": account, "type": "withdrawal", "amount": "1"},
            headers=headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Insufficient funds", response.get_json()["error"])

        response = self.client.patch(
            f"/api/accounts/{account}/status",
            json={"action": "freeze"},
            headers=headers,
        )
        self.assertEqual(response.status_code, 200)
        response = self.client.post(
            "/api/transactions",
            json={"account_number": account, "type": "deposit", "amount": "10"},
            headers=headers,
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            self.client.get(f"/api/dashboard?account={account}")
            .get_json()["selected_account"]["balance"],
            0,
        )

    def test_other_user_cannot_access_an_account(self):
        self.register(username="alice")
        account = self.account_numbers()[0]
        other = self.app.test_client()
        self.register(other, username="bob")
        headers = self.csrf_headers(client=other)

        response = other.post(
            "/api/transactions",
            json={"account_number": account, "type": "deposit", "amount": "10"},
            headers=headers,
        )
        self.assertEqual(response.status_code, 404)

    def test_avatar_upload_accepts_images_and_rejects_invalid_files(self):
        user = self.register()
        headers = self.csrf_headers(user)
        png = (b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)

        response = self.client.post(
            "/api/avatar",
            data={"avatar": (io.BytesIO(png), "profile.png")},
            headers=headers,
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        avatar_url = response.get_json()["avatar_url"]
        self.assertIn("/api/avatar/", avatar_url)
        avatar = self.client.get(avatar_url)
        self.assertEqual(avatar.status_code, 200)
        avatar.close()

        response = self.client.post(
            "/api/avatar",
            data={"avatar": (io.BytesIO(b"not an image"), "profile.txt")},
            headers=headers,
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("PNG", response.get_json()["error"])

    def test_logout_clears_authenticated_session(self):
        user = self.register()
        response = self.client.post(
            "/api/logout",
            headers=self.csrf_headers(user),
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["ok"])
        self.assertFalse(self.client.get("/api/session").get_json()["authenticated"])

        response = self.client.get("/api/dashboard")
        self.assertEqual(response.status_code, 401)

    def test_password_change_requires_csrf_and_current_password(self):
        user = self.register()
        endpoint = "/api/password"
        data = {
            "current_password": "correct horse battery",
            "new_password": "updated private test password",
        }

        response = self.client.post(endpoint, json=data)
        self.assertEqual(response.status_code, 403)

        headers = self.csrf_headers(user)
        response = self.client.post(
            endpoint,
            json={**data, "current_password": "incorrect password"},
            headers=headers,
        )
        self.assertEqual(response.status_code, 400)

        response = self.client.post(endpoint, json=data, headers=headers)
        self.assertEqual(response.status_code, 200, response.get_json())
        self.client.post("/api/logout", headers=headers)
        self.assertEqual(
            self.client.post(
                "/api/login",
                json={"username": "alice", "password": "correct horse battery"},
            ).status_code,
            401,
        )
        self.assertEqual(
            self.client.post(
                "/api/login",
                json={"username": "alice", "password": data["new_password"]},
            ).status_code,
            200,
        )

    def test_email_password_recovery_verifies_address_and_uses_reset_once(self):
        email = "alice@example.test"
        user = self.register(email=email)
        self.app.config.update(
            PUBLIC_URL="https://banking.example.test",
            SMTP_HOST="smtp.example.test",
            SMTP_PORT=587,
            SMTP_USERNAME="mailer",
            SMTP_PASSWORD="mail-secret",
            SMTP_FROM="Northstar <no-reply@example.test>",
            SMTP_STARTTLS=False,
        )

        with patch("web.app.smtplib.SMTP") as smtp_factory:
            mailer = smtp_factory.return_value.__enter__.return_value
            response = self.client.post(
                "/api/email/verification-request",
                json={"email": email},
                headers=self.csrf_headers(user),
            )
            self.assertEqual(response.status_code, 200, response.get_json())
            verification_message = mailer.send_message.call_args.args[0]
            verification_token = re.search(
                r"verify_email=([A-Za-z0-9_-]+)",
                verification_message.get_content(),
            ).group(1)

            response = self.client.post(
                "/api/email/verify", json={"token": verification_token}
            )
            self.assertEqual(response.status_code, 200, response.get_json())
            self.assertTrue(self.client.get("/api/session").get_json()["email_verified"])
            response = self.client.post(
                "/api/email/verify", json={"token": verification_token}
            )
            self.assertEqual(response.status_code, 400)

            response = self.client.post(
                "/api/password/reset/request", json={"email": email}
            )
            self.assertEqual(response.status_code, 200, response.get_json())
            reset_message = mailer.send_message.call_args.args[0]
            reset_token = re.search(
                r"reset_password=([A-Za-z0-9_-]+)", reset_message.get_content()
            ).group(1)
            generic_message = response.get_json()["message"]
            response = self.client.post(
                "/api/password/reset/request", json={"email": email}
            )
            self.assertEqual(response.get_json()["message"], generic_message)
            self.assertEqual(mailer.send_message.call_count, 2)

            token_hash = hashlib.sha256(reset_token.encode("utf-8")).hexdigest()
            with closing(sqlite3.connect(self.app.config["DATABASE"])) as db:
                db.execute(
                    "UPDATE account_tokens SET expires_epoch = 0 WHERE token_hash = ?",
                    (token_hash,),
                )
                db.execute("UPDATE email_send_limits SET last_sent_epoch = 0")
                db.commit()
            response = self.client.post(
                "/api/password/reset",
                json={"token": reset_token, "new_password": "updated private test pass"},
            )
            self.assertEqual(response.status_code, 400)

            response = self.client.post(
                "/api/password/reset/request", json={"email": email}
            )
            self.assertEqual(response.status_code, 200)
            reset_message = mailer.send_message.call_args.args[0]
            reset_token = re.search(
                r"reset_password=([A-Za-z0-9_-]+)", reset_message.get_content()
            ).group(1)

        new_password = "new private demo password"
        response = self.client.post(
            "/api/password/reset",
            json={"token": reset_token, "new_password": new_password},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertFalse(self.client.get("/api/session").get_json()["authenticated"])
        self.assertEqual(
            self.client.post(
                "/api/login",
                json={"username": "alice", "password": "correct horse battery"},
            ).status_code,
            401,
        )
        self.assertEqual(
            self.client.post(
                "/api/login",
                json={"username": "alice", "password": new_password},
            ).status_code,
            200,
        )
        response = self.client.post(
            "/api/password/reset",
            json={"token": reset_token, "new_password": "another private password"},
        )
        self.assertEqual(response.status_code, 400)

    def test_recovery_request_is_generic_and_email_service_must_be_configured(self):
        user = self.register(email="alice@example.test")
        response = self.client.post(
            "/api/email/verification-request",
            json={"email": "alice@example.test"},
            headers=self.csrf_headers(user),
        )
        self.assertEqual(response.status_code, 503)

        self.app.config.update(
            PUBLIC_URL="https://banking.example.test",
            SMTP_HOST="smtp.example.test",
            SMTP_FROM="no-reply@example.test",
        )
        response = self.client.post(
            "/api/password/reset/request",
            json={"email": "unknown@example.test"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("If a verified account", response.get_json()["message"])

    def test_only_admin_can_manage_customer_access(self):
        administrator = self.register(username="admin_user")
        customer = self.app.test_client()
        customer_user = self.register(customer, username="customer")
        self.assertEqual(administrator["role"], "ADMIN")
        self.assertEqual(customer_user["role"], "CUSTOMER")

        response = customer.get("/api/admin/customers")
        self.assertEqual(response.status_code, 403)
        response = self.client.get("/api/admin/customers")
        self.assertEqual(response.status_code, 200)
        customer_id = response.get_json()["customers"][0]["id"]
        response = self.client.patch(
            f"/api/admin/customers/{customer_id}",
            json={"active": False},
            headers=self.csrf_headers(administrator),
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(customer.get("/api/session").get_json()["authenticated"])

    def test_requires_csrf_and_exports_csv(self):
        user = self.register()
        account = self.account_numbers()[0]
        response = self.client.post(
            "/api/transactions",
            json={"account_number": account, "type": "deposit", "amount": "10"},
        )
        self.assertEqual(response.status_code, 403)

        response = self.client.post(
            "/api/transactions",
            json={"account_number": account, "type": "deposit", "amount": "10"},
            headers=self.csrf_headers(user),
        )
        self.assertEqual(response.status_code, 200)

        month = date.today().strftime("%Y-%m")
        response = self.client.get(
            f"/api/statements.csv?account={account}&month={month}"
        )
        self.assertEqual(response.status_code, 200)
        rows = list(csv.reader(response.data.decode("utf-8").splitlines()))
        self.assertEqual(rows[1][1], "Deposit")
        self.assertEqual(rows[1][2], "10.00")

    def test_five_failed_logins_trigger_lockout(self):
        self.register()
        self.client.post("/api/logout", headers=self.csrf_headers())
        for _ in range(5):
            response = self.client.post(
                "/api/login",
                json={"username": "alice", "password": "wrong password"},
            )
            self.assertEqual(response.status_code, 401)
        response = self.client.post(
            "/api/login",
            json={"username": "alice", "password": "correct horse battery"},
        )
        self.assertEqual(response.status_code, 429)

    def test_amount_validation_rejects_fractional_cents(self):
        user = self.register()
        account = self.account_numbers()[0]
        response = self.client.post(
            "/api/transactions",
            json={"account_number": account, "type": "deposit", "amount": "1.001"},
            headers=self.csrf_headers(user),
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("two decimal places", response.get_json()["error"])

    def test_loan_disbursement_creates_a_full_repayment_schedule(self):
        user = self.register()
        account = self.account_numbers()[0]
        response = self.client.post(
            "/api/loans",
            json={"account_number": account, "principal": "1200.00", "term_months": 12},
            headers=self.csrf_headers(user),
        )
        self.assertEqual(response.status_code, 201, response.get_json())
        dashboard = self.client.get(f"/api/dashboard?account={account}").get_json()
        self.assertEqual(dashboard["selected_account"]["balance"], 1200)
        self.assertEqual(len(dashboard["loans"]), 1)
        self.assertEqual(len(dashboard["loans"][0]["payments"]), 12)
        self.assertGreater(dashboard["loans"][0]["monthly_payment"], 100)

    def test_due_scheduled_transfer_is_processed_once(self):
        user = self.register()
        source = self.account_numbers()[0]
        account_response = self.client.post(
            "/api/accounts",
            json={"account_type": "CHECKING"},
            headers=self.csrf_headers(user),
        )
        target = account_response.get_json()["account_number"]
        headers = self.csrf_headers(user)
        self.client.post(
            "/api/transactions",
            json={"account_number": source, "type": "deposit", "amount": "100"},
            headers=headers,
        )
        response = self.client.post(
            "/api/scheduled-transfers",
            json={
                "from_account": source,
                "to_account": target,
                "amount": "40",
                "description": "Monthly saving",
                "next_due_date": date.today().isoformat(),
                "frequency_months": "0",
            },
            headers=headers,
        )
        self.assertEqual(response.status_code, 201, response.get_json())

        first = self.client.get(f"/api/dashboard?account={source}").get_json()
        second = self.client.get(f"/api/dashboard?account={source}").get_json()
        self.assertEqual(first["selected_account"]["balance"], 60)
        self.assertEqual(second["selected_account"]["balance"], 60)
        self.assertEqual(
            [row["type"] for row in second["transactions"]].count("Scheduled transfer sent"),
            1,
        )
        self.assertFalse(second["scheduled_transfers"][0]["active"])

    def test_monthly_interest_is_credited_once(self):
        user = self.register()
        account = self.account_numbers()[0]
        self.client.post(
            "/api/transactions",
            json={"account_number": account, "type": "deposit", "amount": "1000"},
            headers=self.csrf_headers(user),
        )
        month_index = date.today().month - 3
        year = date.today().year + month_index // 12
        month = month_index % 12 + 1
        previous_completed_month = f"{year:04d}-{month:02d}"
        db = sqlite3.connect(self.app.config["DATABASE"])
        try:
            with db:
                db.execute(
                    "UPDATE accounts SET last_interest_month = ? WHERE account_number = ?",
                    (previous_completed_month, account),
                )
        finally:
            db.close()
        first = self.client.get(f"/api/dashboard?account={account}").get_json()
        second = self.client.get(f"/api/dashboard?account={account}").get_json()
        self.assertEqual(first["selected_account"]["balance"], 1001.65)
        self.assertEqual(second["selected_account"]["balance"], 1001.65)
        self.assertEqual(
            [row["type"] for row in second["transactions"]].count("Interest"),
            1,
        )


if __name__ == "__main__":
    unittest.main()
