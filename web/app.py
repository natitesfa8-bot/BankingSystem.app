import csv
import calendar
import functools
import hashlib
import hmac
import io
import os
import re
import secrets
import sqlite3
import smtplib
import ssl
import uuid
from contextlib import contextmanager
from datetime import date, datetime, timezone
from email.message import EmailMessage
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path

from flask import (
    Flask,
    g,
    jsonify,
    make_response,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.exceptions import HTTPException


ROOT = Path(__file__).resolve().parent
PASSWORD_ITERATIONS = 200_000
PASSWORD_SALT_BYTES = 16
PASSWORD_HASH_BYTES = 32
LOCKOUT_SECONDS = 30
MAX_AMOUNT = Decimal("100000000.00")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ACCOUNT_TYPES = {"CHECKING", "SAVINGS", "BUSINESS"}
SAVINGS_APY = 0.02
LOAN_APR = 0.08
DEFAULT_LOAN_TERM_MONTHS = 12


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


def create_app(test_config=None):
    app = Flask(__name__, template_folder="templates", static_folder="static")
    environment = os.environ.get("BANKING_WEB_ENV", "development").lower()
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("BANKING_WEB_SECRET") or secrets.token_hex(32),
        DATABASE=os.environ.get("BANKING_WEB_DATABASE", str(ROOT / "banking_web.db")),
        BANKING_NAME=os.environ.get("BANKING_WEB_NAME", "Northstar Banking").strip(),
        PUBLIC_URL=os.environ.get(
            "BANKING_WEB_PUBLIC_URL", "http://127.0.0.1:5000"
        ).rstrip("/"),
        SMTP_HOST=os.environ.get("BANKING_WEB_SMTP_HOST", ""),
        SMTP_PORT=int(os.environ.get("BANKING_WEB_SMTP_PORT", "587")),
        SMTP_USERNAME=os.environ.get("BANKING_WEB_SMTP_USERNAME", ""),
        SMTP_PASSWORD=os.environ.get("BANKING_WEB_SMTP_PASSWORD", ""),
        SMTP_FROM=os.environ.get("BANKING_WEB_SMTP_FROM", ""),
        SMTP_STARTTLS=os.environ.get("BANKING_WEB_SMTP_STARTTLS", "true").lower()
        in {"1", "true", "yes"},
        SAVINGS_APY=float(os.environ.get("BANKING_WEB_SAVINGS_APY", SAVINGS_APY)),
        LOAN_APR=float(os.environ.get("BANKING_WEB_LOAN_APR", LOAN_APR)),
        ENVIRONMENT=environment,
        MAX_CONTENT_LENGTH=3 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=environment == "production",
        PERMANENT_SESSION_LIFETIME=60 * 60,
    )
    if test_config:
        app.config.update(test_config)
    if not 0 <= app.config["SAVINGS_APY"] <= 1:
        raise ValueError("SAVINGS_APY must be between 0 and 1.")
    if not 0 <= app.config["LOAN_APR"] <= 1:
        raise ValueError("LOAN_APR must be between 0 and 1.")
    if not app.config["BANKING_NAME"] or len(app.config["BANKING_NAME"]) > 80:
        raise ValueError("BANKING_WEB_NAME must contain 1 to 80 characters.")

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"], timeout=5)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
            g.db.execute("PRAGMA busy_timeout = 5000")
        return g.db

    @contextmanager
    def atomic():
        db = get_db()
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def require_login(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            user_id = session.get("user_id")
            user = load_user(get_db(), user_id) if user_id else None
            if (
                user is None
                or not user["active"]
                or session.get("password_changed_epoch")
                != user["password_changed_epoch"]
            ):
                session.clear()
                raise ApiError("Sign in to continue.", 401)
            return view(*args, **kwargs)

        return wrapped

    def require_csrf(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            expected = session.get("csrf_token", "")
            supplied = request.headers.get("X-CSRF-Token", "")
            if not expected or not hmac.compare_digest(expected, supplied):
                raise ApiError("Your session expired. Refresh and try again.", 403)
            return view(*args, **kwargs)

        return wrapped

    def json_body():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise ApiError("Send a valid JSON object.")
        return data

    def normalized_email(value):
        if not isinstance(value, str):
            raise ApiError("Enter a valid email address.")
        address = value.strip().lower()
        if len(address) > 254 or not EMAIL_RE.fullmatch(address):
            raise ApiError("Enter a valid email address.")
        return address

    def email_is_configured():
        return bool(
            app.config["PUBLIC_URL"]
            and app.config["SMTP_HOST"]
            and app.config["SMTP_FROM"]
            and (
                app.config["ENVIRONMENT"] != "production"
                or app.config["PUBLIC_URL"].startswith("https://")
            )
        )

    def send_account_email(recipient, subject, body):
        if not email_is_configured():
            raise ApiError(
                "Email recovery is not configured. Contact the app administrator.",
                503,
            )
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = app.config["SMTP_FROM"]
        message["To"] = recipient
        message.set_content(body)
        try:
            with smtplib.SMTP(
                app.config["SMTP_HOST"], app.config["SMTP_PORT"], timeout=10
            ) as mailer:
                if app.config["SMTP_STARTTLS"]:
                    mailer.starttls(context=ssl.create_default_context())
                if app.config["SMTP_USERNAME"]:
                    mailer.login(
                        app.config["SMTP_USERNAME"], app.config["SMTP_PASSWORD"]
                    )
                mailer.send_message(message)
        except (OSError, smtplib.SMTPException, ValueError):
            app.logger.exception("Account email delivery failed.")
            raise ApiError("Email delivery is temporarily unavailable.", 503)

    def send_limit_key(email, purpose):
        return hmac.new(
            str(app.config["SECRET_KEY"]).encode("utf-8"),
            f"{purpose}:{email}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def claim_email_send(db, email, purpose, now):
        key = send_limit_key(email, purpose)
        last_sent = db.execute(
            "SELECT last_sent_epoch FROM email_send_limits WHERE email_hash = ?",
            (key,),
        ).fetchone()
        if last_sent and now - last_sent["last_sent_epoch"] < 60:
            return False
        db.execute(
            "INSERT INTO email_send_limits (email_hash, last_sent_epoch) VALUES (?, ?) "
            "ON CONFLICT(email_hash) DO UPDATE SET last_sent_epoch = excluded.last_sent_epoch",
            (key, now),
        )
        return True

    def create_account_token(db, user_id, purpose, now):
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        db.execute(
            "DELETE FROM account_tokens WHERE user_id = ? AND purpose = ?",
            (user_id, purpose),
        )
        db.execute(
            "INSERT INTO account_tokens "
            "(token_hash, user_id, purpose, expires_epoch, created_epoch) "
            "VALUES (?, ?, ?, ?, ?)",
            (token_hash, user_id, purpose, now + 3600, now),
        )
        return token

    def account_token(db, token, purpose, now):
        if not isinstance(token, str) or not 32 <= len(token) <= 128:
            return None
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return db.execute(
            "SELECT account_tokens.user_id FROM account_tokens "
            "JOIN users ON users.id = account_tokens.user_id "
            "WHERE account_tokens.token_hash = ? AND account_tokens.purpose = ? "
            "AND account_tokens.expires_epoch > ? AND users.active = 1",
            (token_hash, purpose, now),
        ).fetchone()

    def parse_amount(value):
        try:
            amount = Decimal(str(value))
        except (InvalidOperation, ValueError, TypeError):
            raise ApiError("Enter a valid amount.")
        if not amount.is_finite() or amount <= 0 or amount > MAX_AMOUNT:
            raise ApiError("Amount must be greater than zero and at most $100,000,000.")
        if amount.as_tuple().exponent < -2:
            raise ApiError("Amounts can have at most two decimal places.")
        return amount.quantize(Decimal("0.01"))

    def amount_float(amount):
        return float(amount.quantize(Decimal("0.01")))

    def round_money(amount):
        return amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    def month_after(day, months):
        month_index = day.month - 1 + months
        year = day.year + month_index // 12
        month = month_index % 12 + 1
        return date(year, month, min(day.day, calendar.monthrange(year, month)[1]))

    def get_owned_account(db, account_number, user_id):
        account = db.execute(
            "SELECT account_number, owner_name, account_type, balance, status "
            "FROM accounts WHERE account_number = ? AND user_id = ?",
            (account_number, user_id),
        ).fetchone()
        if account is None:
            raise ApiError("Account not found.", 404)
        return account

    def require_active(account):
        if account["status"] != "ACTIVE":
            raise ApiError("This account is not active.")

    def record_transaction(db, account_number, kind, amount, balance, description):
        db.execute(
            "INSERT INTO transactions "
            "(account_number, occurred_at, type, amount, balance_after, description) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                account_number,
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
                kind,
                amount_float(amount),
                amount_float(balance),
                description,
            ),
        )

    def new_account_number(db):
        for _ in range(10):
            candidate = secrets.token_hex(5).upper()
            if db.execute(
                "SELECT 1 FROM accounts WHERE account_number = ?", (candidate,)
            ).fetchone() is None:
                return candidate
        raise ApiError("Could not allocate an account number. Try again.", 503)

    def load_user(db, user_id):
        return db.execute(
            "SELECT id, username, role, active, avatar_path, email, email_verified, "
            "password_changed_epoch "
            "FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()

    def accrue_monthly_interest(db):
        last_completed = month_after(date.today().replace(day=1), -1)
        monthly_rate = (1 + app.config["SAVINGS_APY"]) ** (1 / 12) - 1
        accounts = db.execute(
            "SELECT account_number, account_type, balance, status, last_interest_month "
            "FROM accounts"
        ).fetchall()
        for account in accounts:
            last_month = datetime.strptime(
                account["last_interest_month"], "%Y-%m"
            ).date().replace(day=1)
            while last_month < last_completed:
                last_month = month_after(last_month, 1)
                if account["account_type"] == "SAVINGS" and account["status"] != "CLOSED":
                    balance = Decimal(str(account["balance"]))
                    interest = round_money(balance * Decimal(str(monthly_rate)))
                    if interest > 0:
                        balance = round_money(balance + interest)
                        db.execute(
                            "UPDATE accounts SET balance = ? WHERE account_number = ?",
                            (amount_float(balance), account["account_number"]),
                        )
                        record_transaction(
                            db, account["account_number"], "Interest", interest, balance,
                            f"Monthly interest at {app.config['SAVINGS_APY'] * 100:.2f}% APY "
                            f"for {last_month:%Y-%m}",
                        )
                db.execute(
                    "UPDATE accounts SET last_interest_month = ? WHERE account_number = ?",
                    (last_month.strftime("%Y-%m"), account["account_number"]),
                )

    def process_due_loan_payments(db):
        today = date.today().isoformat()
        blocked_loans = set()
        due_payments = db.execute(
            "SELECT p.loan_id, p.payment_number, p.due_date, p.amount, p.principal, "
            "p.interest, l.account_number "
            "FROM loan_payments p JOIN loans l ON l.loan_id = p.loan_id "
            "WHERE p.paid = 0 AND p.due_date <= ? ORDER BY p.due_date, p.payment_number",
            (today,),
        ).fetchall()
        for payment in due_payments:
            if payment["loan_id"] in blocked_loans:
                continue
            account = db.execute(
                "SELECT balance, status FROM accounts WHERE account_number = ?",
                (payment["account_number"],),
            ).fetchone()
            if account is None or account["status"] != "ACTIVE":
                blocked_loans.add(payment["loan_id"])
                continue
            amount = Decimal(str(payment["amount"]))
            balance = Decimal(str(account["balance"]))
            if amount > balance:
                blocked_loans.add(payment["loan_id"])
                continue
            new_balance = round_money(balance - amount)
            db.execute(
                "UPDATE accounts SET balance = ? WHERE account_number = ?",
                (amount_float(new_balance), payment["account_number"]),
            )
            db.execute(
                "UPDATE loans SET outstanding_balance = MAX(0, outstanding_balance - ?) "
                "WHERE loan_id = ?",
                (payment["principal"], payment["loan_id"]),
            )
            db.execute(
                "UPDATE loan_payments SET paid = 1 "
                "WHERE loan_id = ? AND payment_number = ?",
                (payment["loan_id"], payment["payment_number"]),
            )
            record_transaction(
                db, payment["account_number"], "Loan repayment", amount, new_balance,
                f"Loan {payment['loan_id'][:8]}, installment {payment['payment_number']} "
                f"(principal {payment['principal']:.2f}, interest {payment['interest']:.2f})",
            )

    def process_due_transfers(db):
        today = date.today()
        transfers = db.execute(
            "SELECT transfer_id, from_account, to_account, amount, description, "
            "next_due_date, frequency_months FROM scheduled_transfers "
            "WHERE active = 1 AND next_due_date <= ? ORDER BY next_due_date",
            (today.isoformat(),),
        ).fetchall()
        for transfer in transfers:
            source = db.execute(
                "SELECT balance, status FROM accounts WHERE account_number = ?",
                (transfer["from_account"],),
            ).fetchone()
            target = db.execute(
                "SELECT balance, status FROM accounts WHERE account_number = ?",
                (transfer["to_account"],),
            ).fetchone()
            amount = Decimal(str(transfer["amount"]))
            if (
                source is None or target is None
                or source["status"] != "ACTIVE" or target["status"] != "ACTIVE"
            ):
                continue
            source_balance = Decimal(str(source["balance"]))
            target_balance = Decimal(str(target["balance"]))
            if amount > source_balance:
                continue
            new_source = round_money(source_balance - amount)
            new_target = round_money(target_balance + amount)
            db.execute(
                "UPDATE accounts SET balance = ? WHERE account_number = ?",
                (amount_float(new_source), transfer["from_account"]),
            )
            db.execute(
                "UPDATE accounts SET balance = ? WHERE account_number = ?",
                (amount_float(new_target), transfer["to_account"]),
            )
            record_transaction(
                db, transfer["from_account"], "Scheduled transfer sent", amount,
                new_source, f"{transfer['description']} to {transfer['to_account']}",
            )
            record_transaction(
                db, transfer["to_account"], "Scheduled transfer received", amount,
                new_target, f"{transfer['description']} from {transfer['from_account']}",
            )
            if transfer["frequency_months"] == 0:
                db.execute(
                    "UPDATE scheduled_transfers SET active = 0 WHERE transfer_id = ?",
                    (transfer["transfer_id"],),
                )
            else:
                due_date = date.fromisoformat(transfer["next_due_date"])
                while due_date <= today:
                    due_date = month_after(due_date, 1)
                db.execute(
                    "UPDATE scheduled_transfers SET next_due_date = ? WHERE transfer_id = ?",
                    (due_date.isoformat(), transfer["transfer_id"]),
                )

    def process_due_items(db):
        accrue_monthly_interest(db)
        process_due_loan_payments(db)
        process_due_transfers(db)

    @app.teardown_appcontext
    def close_db(_error=None):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.context_processor
    def inject_banking_name():
        return {"banking_name": app.config["BANKING_NAME"]}

    @app.errorhandler(ApiError)
    def handle_api_error(error):
        return jsonify(error=error.message), error.status

    @app.errorhandler(HTTPException)
    def handle_http_error(error):
        return jsonify(error=error.description), error.code

    @app.errorhandler(Exception)
    def handle_unexpected_error(error):
        app.logger.exception("Unhandled banking web request error", exc_info=error)
        return jsonify(error="The request could not be completed. Check the server log."), 500

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "img-src 'self' data: blob:; "
            "script-src 'self'; "
            "style-src 'self'; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        if app.config["ENVIRONMENT"] == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health")
    def health():
        return jsonify(status="ok", environment=app.config["ENVIRONMENT"])

    @app.get("/ready")
    def readiness():
        db = None
        try:
            db = sqlite3.connect(app.config["DATABASE"], timeout=2)
            with db:
                db.execute("SELECT 1").fetchone()
            return jsonify(status="ready")
        except sqlite3.Error:
            return jsonify(status="unavailable"), 503
        finally:
            if db is not None:
                db.close()

    def initialize_database():
        database_path = Path(app.config["DATABASE"])
        database_path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(database_path)
        try:
            db.execute("PRAGMA foreign_keys = ON")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('ADMIN', 'CUSTOMER')),
                    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
                    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until_epoch INTEGER NOT NULL DEFAULT 0,
                    email TEXT,
                    email_verified INTEGER NOT NULL DEFAULT 0 CHECK(email_verified IN (0, 1)),
                    password_changed_epoch INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS account_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    purpose TEXT NOT NULL
                        CHECK(purpose IN ('email_verification', 'password_reset')),
                    expires_epoch INTEGER NOT NULL,
                    created_epoch INTEGER NOT NULL,
                    UNIQUE(user_id, purpose)
                );
                CREATE TABLE IF NOT EXISTS email_send_limits (
                    email_hash TEXT PRIMARY KEY,
                    last_sent_epoch INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS accounts (
                    account_number TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    owner_name TEXT NOT NULL,
                    account_type TEXT NOT NULL
                        CHECK(account_type IN ('CHECKING', 'SAVINGS', 'BUSINESS')),
                    balance REAL NOT NULL DEFAULT 0 CHECK(balance >= 0),
                    status TEXT NOT NULL DEFAULT 'ACTIVE'
                        CHECK(status IN ('ACTIVE', 'FROZEN', 'CLOSED')),
                    opened_at TEXT NOT NULL,
                    last_interest_month TEXT NOT NULL DEFAULT '1970-01'
                );
                CREATE TABLE IF NOT EXISTS transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_number TEXT NOT NULL REFERENCES accounts(account_number)
                        ON DELETE CASCADE,
                    occurred_at TEXT NOT NULL,
                    type TEXT NOT NULL,
                    amount REAL NOT NULL CHECK(amount > 0),
                    balance_after REAL NOT NULL CHECK(balance_after >= 0),
                    description TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS transactions_by_account
                    ON transactions(account_number, id DESC);
                CREATE TABLE IF NOT EXISTS loans (
                    loan_id TEXT PRIMARY KEY,
                    account_number TEXT NOT NULL REFERENCES accounts(account_number),
                    principal REAL NOT NULL CHECK(principal > 0),
                    annual_rate REAL NOT NULL CHECK(annual_rate >= 0),
                    term_months INTEGER NOT NULL CHECK(term_months > 0),
                    monthly_payment REAL NOT NULL CHECK(monthly_payment > 0),
                    outstanding_balance REAL NOT NULL CHECK(outstanding_balance >= 0)
                );
                CREATE TABLE IF NOT EXISTS loan_payments (
                    loan_id TEXT NOT NULL REFERENCES loans(loan_id) ON DELETE CASCADE,
                    payment_number INTEGER NOT NULL,
                    due_date TEXT NOT NULL,
                    amount REAL NOT NULL CHECK(amount > 0),
                    principal REAL NOT NULL CHECK(principal > 0),
                    interest REAL NOT NULL CHECK(interest >= 0),
                    paid INTEGER NOT NULL CHECK(paid IN (0, 1)),
                    PRIMARY KEY(loan_id, payment_number)
                );
                CREATE TABLE IF NOT EXISTS scheduled_transfers (
                    transfer_id TEXT PRIMARY KEY,
                    from_account TEXT NOT NULL REFERENCES accounts(account_number),
                    to_account TEXT NOT NULL REFERENCES accounts(account_number),
                    amount REAL NOT NULL CHECK(amount > 0),
                    description TEXT NOT NULL,
                    next_due_date TEXT NOT NULL,
                    frequency_months INTEGER NOT NULL CHECK(frequency_months IN (0, 1)),
                    active INTEGER NOT NULL CHECK(active IN (0, 1))
                );
                """
            )
            user_columns = {
                row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()
            }
            if "avatar_path" not in user_columns:
                db.execute("ALTER TABLE users ADD COLUMN avatar_path TEXT")
            if "email" not in user_columns:
                db.execute("ALTER TABLE users ADD COLUMN email TEXT")
            if "email_verified" not in user_columns:
                db.execute(
                    "ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0"
                )
            if "password_changed_epoch" not in user_columns:
                db.execute(
                    "ALTER TABLE users ADD COLUMN password_changed_epoch "
                    "INTEGER NOT NULL DEFAULT 0"
                )
            db.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS users_by_email "
                "ON users(email COLLATE NOCASE) WHERE email IS NOT NULL"
            )
            account_columns = {
                row[1] for row in db.execute("PRAGMA table_info(accounts)").fetchall()
            }
            if "last_interest_month" not in account_columns:
                db.execute(
                    "ALTER TABLE accounts ADD COLUMN last_interest_month "
                    "TEXT NOT NULL DEFAULT '1970-01'"
                )
                db.execute(
                    "UPDATE accounts SET last_interest_month = ?",
                    (date.today().strftime("%Y-%m"),),
                )
            db.commit()
        finally:
            db.close()

    initialize_database()

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/manifest.webmanifest")
    def web_manifest():
        manifest = {
            "id": "/",
            "name": app.config["BANKING_NAME"],
            "short_name": app.config["BANKING_NAME"][:12],
            "description": "A local banking simulation.",
            "start_url": "/",
            "scope": "/",
            "display": "standalone",
            "background_color": "#f7f4ed",
            "theme_color": "#f7f4ed",
            "icons": [
                {
                    "src": url_for("static", filename="icons/app-icon-192.png"),
                    "sizes": "192x192",
                    "type": "image/png",
                    "purpose": "any maskable",
                },
                {
                    "src": url_for("static", filename="icons/app-icon-512.png"),
                    "sizes": "512x512",
                    "type": "image/png",
                    "purpose": "any maskable",
                },
            ],
        }
        response = make_response(jsonify(manifest))
        response.mimetype = "application/manifest+json"
        return response

    @app.get("/service-worker.js")
    def service_worker():
        return send_from_directory(
            app.static_folder, "service-worker.js", mimetype="application/javascript"
        )

    @app.post("/api/register")
    def register():
        data = json_body()
        username = str(data.get("username", "")).strip()
        password = data.get("password")
        owner_name = str(data.get("owner_name", "")).strip()
        email = data.get("email", "")
        if not USERNAME_RE.fullmatch(username):
            raise ApiError("Username must be 3–32 letters, numbers, or underscores.")
        if not isinstance(password, str) or len(password) < 8 or len(password) > 256:
            raise ApiError("Password must be between 8 and 256 characters.")
        if not owner_name or len(owner_name) > 80:
            raise ApiError("Enter a name between 1 and 80 characters.")
        if email:
            email = normalized_email(email)
        else:
            email = None

        salt = secrets.token_bytes(PASSWORD_SALT_BYTES)
        password_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS,
            dklen=PASSWORD_HASH_BYTES,
        )
        try:
            with atomic() as db:
                role = "ADMIN" if db.execute(
                    "SELECT 1 FROM users LIMIT 1"
                ).fetchone() is None else "CUSTOMER"
                cursor = db.execute(
                    "INSERT INTO users "
                    "(username, password_salt, password_hash, role, email) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (username, salt, password_hash, role, email),
                )
                user_id = cursor.lastrowid
                account_number = new_account_number(db)
                db.execute(
                    "INSERT INTO accounts "
                    "(account_number, user_id, owner_name, account_type, opened_at, "
                    "last_interest_month) VALUES (?, ?, ?, 'SAVINGS', ?, ?)",
                    (
                        account_number, user_id, owner_name, date.today().isoformat(),
                        date.today().strftime("%Y-%m"),
                    ),
                )
        except sqlite3.IntegrityError:
            raise ApiError("That username or email is already registered.", 409)

        session.clear()
        session.permanent = True
        session["user_id"] = user_id
        session["password_changed_epoch"] = 0
        session["csrf_token"] = secrets.token_urlsafe(32)
        return jsonify(username=username, role=role, avatar_url=None, email=email,
                       email_verified=False,
                       csrf_token=session["csrf_token"]), 201

    @app.post("/api/login")
    def login():
        data = json_body()
        username = str(data.get("username", "")).strip()
        password = data.get("password")
        if not username or not isinstance(password, str) or len(password) > 256:
            raise ApiError("Username or password is incorrect.", 401)

        with atomic() as db:
            user = db.execute(
                "SELECT id, username, password_salt, password_hash, role, active, avatar_path, "
                "failed_login_attempts, locked_until_epoch, email, email_verified, "
                "password_changed_epoch "
                "FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            now = int(datetime.now(timezone.utc).timestamp())
            if user is not None and user["locked_until_epoch"] > now:
                remaining = user["locked_until_epoch"] - now
                lock_error = f"Account locked. Try again in {remaining} seconds."
            else:
                lock_error = None
                if user is None:
                    hashlib.pbkdf2_hmac(
                        "sha256", password.encode("utf-8"),
                        b"banking-web-dummy", PASSWORD_ITERATIONS,
                    )
                    valid = False
                else:
                    calculated = hashlib.pbkdf2_hmac(
                        "sha256", password.encode("utf-8"), user["password_salt"],
                        PASSWORD_ITERATIONS, dklen=PASSWORD_HASH_BYTES,
                    )
                    valid = hmac.compare_digest(calculated, user["password_hash"])

                if user is None or not valid or not user["active"]:
                    if user is not None and user["active"]:
                        failures = user["failed_login_attempts"] + 1
                        locked_until = now + LOCKOUT_SECONDS if failures >= 5 else 0
                        if locked_until:
                            failures = 0
                        db.execute(
                            "UPDATE users SET failed_login_attempts = ?, "
                            "locked_until_epoch = ? WHERE id = ?",
                            (failures, locked_until, user["id"]),
                        )
                    login_error = True
                else:
                    db.execute(
                        "UPDATE users SET failed_login_attempts = 0, locked_until_epoch = 0 "
                        "WHERE id = ?",
                        (user["id"],),
                    )
                    login_error = False
                    user_id = user["id"]
                    role = user["role"]
                    username = user["username"]
                    process_due_items(db)

        if lock_error:
            raise ApiError(lock_error, 429)
        if login_error:
            raise ApiError("Username or password is incorrect.", 401)

        session.clear()
        session.permanent = True
        session["user_id"] = user_id
        session["password_changed_epoch"] = user["password_changed_epoch"]
        session["csrf_token"] = secrets.token_urlsafe(32)
        return jsonify(
            username=username,
            role=role,
            avatar_url=f"/api/avatar/{user['avatar_path']}" if user["avatar_path"] else None,
            email=user["email"],
            email_verified=bool(user["email_verified"]),
            password_changed_epoch=user["password_changed_epoch"],
            csrf_token=session["csrf_token"],
        )

    @app.post("/api/password")
    @require_login
    @require_csrf
    def change_password():
        data = json_body()
        current_password = data.get("current_password")
        new_password = data.get("new_password")
        if not isinstance(current_password, str) or len(current_password) > 256:
            raise ApiError("Current password is incorrect.", 400)
        if not isinstance(new_password, str) or not 8 <= len(new_password) <= 256:
            raise ApiError("New password must be between 8 and 256 characters.")
        if hmac.compare_digest(current_password, new_password):
            raise ApiError("Choose a password different from your current one.")

        with atomic() as db:
            user = db.execute(
                "SELECT password_salt, password_hash, password_changed_epoch "
                "FROM users WHERE id = ?",
                (session["user_id"],),
            ).fetchone()
            current_hash = hashlib.pbkdf2_hmac(
                "sha256", current_password.encode("utf-8"), user["password_salt"],
                PASSWORD_ITERATIONS, dklen=PASSWORD_HASH_BYTES,
            )
            if not hmac.compare_digest(current_hash, user["password_hash"]):
                raise ApiError("Current password is incorrect.", 400)

            salt = secrets.token_bytes(PASSWORD_SALT_BYTES)
            password_hash = hashlib.pbkdf2_hmac(
                "sha256", new_password.encode("utf-8"), salt, PASSWORD_ITERATIONS,
                dklen=PASSWORD_HASH_BYTES,
            )
            changed_epoch = max(
                int(datetime.now(timezone.utc).timestamp()),
                user["password_changed_epoch"] + 1,
            )
            db.execute(
                "UPDATE users SET password_salt = ?, password_hash = ?, "
                "password_changed_epoch = ? WHERE id = ?",
                (salt, password_hash, changed_epoch, session["user_id"]),
            )
        session["password_changed_epoch"] = changed_epoch
        return jsonify(ok=True)

    @app.post("/api/email/verification-request")
    @require_login
    @require_csrf
    def request_email_verification():
        if not email_is_configured():
            raise ApiError(
                "Email recovery is not configured. Contact the app administrator.",
                503,
            )
        data = json_body()
        email = normalized_email(data.get("email"))
        user_id = session["user_id"]
        now = int(datetime.now(timezone.utc).timestamp())
        try:
            with atomic() as db:
                user = db.execute(
                    "SELECT email, email_verified FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
                if user["email"] == email and user["email_verified"]:
                    return jsonify(ok=True, email_verified=True)
                duplicate = db.execute(
                    "SELECT 1 FROM users WHERE email = ? COLLATE NOCASE AND id != ?",
                    (email, user_id),
                ).fetchone()
                if duplicate:
                    raise ApiError("That email is already linked to another account.", 409)
                if not claim_email_send(db, email, "email_verification", now):
                    raise ApiError("Wait a minute before requesting another email.", 429)
                token = create_account_token(
                    db, user_id, "email_verification", now
                )
                db.execute(
                    "DELETE FROM account_tokens WHERE user_id = ? AND purpose = "
                    "'password_reset'",
                    (user_id,),
                )
                db.execute(
                    "UPDATE users SET email = ?, email_verified = 0 WHERE id = ?",
                    (email, user_id),
                )
        except sqlite3.IntegrityError:
            raise ApiError("That email is already linked to another account.", 409)

        link = f"{app.config['PUBLIC_URL']}/?verify_email={token}"
        send_account_email(
            email,
            f"Verify your {app.config['BANKING_NAME']} email",
            "Use this link to verify the recovery email for your demo account. "
            f"The link expires in one hour:\n\n{link}\n\n"
            "If you did not request this, you can ignore this message.",
        )
        return jsonify(ok=True, email_verified=False)

    @app.post("/api/email/verify")
    def verify_email():
        data = json_body()
        now = int(datetime.now(timezone.utc).timestamp())
        with atomic() as db:
            token_user = account_token(
                db, data.get("token"), "email_verification", now
            )
            if token_user is None:
                raise ApiError("This verification link is invalid or expired.", 400)
            user_id = token_user["user_id"]
            user = db.execute(
                "SELECT email FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if user["email"] is None:
                raise ApiError("This verification link is invalid or expired.", 400)
            db.execute(
                "UPDATE users SET email_verified = 1 WHERE id = ?", (user_id,)
            )
            db.execute(
                "DELETE FROM account_tokens WHERE user_id = ? AND purpose = "
                "'email_verification'",
                (user_id,),
            )
        return jsonify(ok=True)

    @app.post("/api/password/reset/request")
    def request_password_reset():
        response_message = (
            "If a verified account matches that email, a reset link has been sent."
        )
        if not email_is_configured():
            raise ApiError(
                "Email recovery is not configured. Contact the app administrator.",
                503,
            )
        data = json_body()
        email = normalized_email(data.get("email"))
        now = int(datetime.now(timezone.utc).timestamp())
        token = None
        with atomic() as db:
            allowed = claim_email_send(db, email, "password_reset", now)
            user = db.execute(
                "SELECT id FROM users WHERE email = ? COLLATE NOCASE "
                "AND email_verified = 1 AND active = 1",
                (email,),
            ).fetchone()
            if allowed and user is not None:
                token = create_account_token(
                    db, user["id"], "password_reset", now
                )
        if token:
            link = f"{app.config['PUBLIC_URL']}/?reset_password={token}"
            try:
                send_account_email(
                    email,
                    f"Reset your {app.config['BANKING_NAME']} password",
                    "Use this link to reset the password for your demo account. "
                    f"The link expires in one hour:\n\n{link}\n\n"
                    "If you did not request this, you can ignore this message.",
                )
            except ApiError:
                # Keep the response identical to avoid revealing whether an account exists.
                return jsonify(message=response_message)
        return jsonify(message=response_message)

    @app.post("/api/password/reset")
    def reset_password():
        data = json_body()
        new_password = data.get("new_password")
        if not isinstance(new_password, str) or not 8 <= len(new_password) <= 256:
            raise ApiError("New password must be between 8 and 256 characters.")

        now = int(datetime.now(timezone.utc).timestamp())
        with atomic() as db:
            token_user = account_token(db, data.get("token"), "password_reset", now)
            if token_user is None:
                raise ApiError("This reset link is invalid or expired.", 400)
            salt = secrets.token_bytes(PASSWORD_SALT_BYTES)
            password_hash = hashlib.pbkdf2_hmac(
                "sha256", new_password.encode("utf-8"), salt, PASSWORD_ITERATIONS,
                dklen=PASSWORD_HASH_BYTES,
            )
            user_id = token_user["user_id"]
            previous_epoch = db.execute(
                "SELECT password_changed_epoch FROM users WHERE id = ?", (user_id,)
            ).fetchone()["password_changed_epoch"]
            changed_epoch = max(now, previous_epoch + 1)
            db.execute(
                "UPDATE users SET password_salt = ?, password_hash = ?, "
                "password_changed_epoch = ? WHERE id = ?",
                (salt, password_hash, changed_epoch, user_id),
            )
            db.execute("DELETE FROM account_tokens WHERE user_id = ?", (user_id,))
        return jsonify(ok=True)

    @app.post("/api/logout")
    @require_login
    @require_csrf
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/api/session")
    def current_session():
        if not session.get("user_id"):
            return jsonify(authenticated=False)
        user = load_user(get_db(), session["user_id"])
        if (
            user is None
            or not user["active"]
            or session.get("password_changed_epoch")
            != user["password_changed_epoch"]
        ):
            session.clear()
            return jsonify(authenticated=False)
        return jsonify(
            authenticated=True,
            username=user["username"],
            role=user["role"],
            avatar_url=f"/api/avatar/{user['avatar_path']}" if user["avatar_path"] else None,
            email=user["email"],
            email_verified=bool(user["email_verified"]),
            csrf_token=session["csrf_token"],
        )

    @app.post("/api/avatar")
    @require_login
    @require_csrf
    def upload_avatar():
        upload = request.files.get("avatar")
        if upload is None or not upload.filename:
            raise ApiError("Choose an image to upload.")
        data = upload.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise ApiError("Profile photo must be 2 MB or smaller.")
        is_png = data.startswith(b"\x89PNG\r\n\x1a\n")
        is_jpeg = data.startswith(b"\xff\xd8\xff")
        is_gif = data.startswith((b"GIF87a", b"GIF89a"))
        is_webp = len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP"
        if not (is_png or is_jpeg or is_gif or is_webp):
            raise ApiError("Choose a PNG, JPEG, GIF, or WebP image.")

        extension = ".png" if is_png else ".jpg" if is_jpeg else ".gif" if is_gif else ".webp"
        filename = f"{uuid.uuid4().hex}{extension}"
        avatar_dir = ROOT / "avatars"
        avatar_dir.mkdir(parents=True, exist_ok=True)
        (avatar_dir / filename).write_bytes(data)

        with atomic() as db:
            previous = load_user(db, session["user_id"])["avatar_path"]
            db.execute(
                "UPDATE users SET avatar_path = ? WHERE id = ?",
                (filename, session["user_id"]),
            )
        if previous:
            previous_file = avatar_dir / Path(previous).name
            if previous_file.is_file():
                previous_file.unlink()
        return jsonify(avatar_url=f"/api/avatar/{filename}")

    @app.get("/api/avatar/<filename>")
    @require_login
    def get_avatar(filename):
        if Path(filename).name != filename:
            raise ApiError("Avatar not found.", 404)
        return send_from_directory(ROOT / "avatars", filename)

    @app.get("/api/admin/customers")
    @require_login
    def admin_customers():
        db = get_db()
        administrator = load_user(db, session["user_id"])
        if administrator["role"] != "ADMIN":
            raise ApiError("Administrator access is required.", 403)
        customers = db.execute(
            "SELECT u.id, u.username, u.active, COUNT(a.account_number) AS account_count "
            "FROM users u LEFT JOIN accounts a ON a.user_id = u.id "
            "WHERE u.role = 'CUSTOMER' GROUP BY u.id ORDER BY u.username COLLATE NOCASE"
        ).fetchall()
        return jsonify(customers=[dict(customer) for customer in customers])

    @app.patch("/api/admin/customers/<int:user_id>")
    @require_login
    @require_csrf
    def set_customer_status(user_id):
        data = json_body()
        active = data.get("active")
        if not isinstance(active, bool):
            raise ApiError("Customer status must be active or suspended.")
        with atomic() as db:
            administrator = load_user(db, session["user_id"])
            if administrator["role"] != "ADMIN":
                raise ApiError("Administrator access is required.", 403)
            customer = db.execute(
                "SELECT role FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if customer is None or customer["role"] != "CUSTOMER":
                raise ApiError("Customer not found.", 404)
            db.execute("UPDATE users SET active = ? WHERE id = ?", (int(active), user_id))
        return jsonify(active=active)

    @app.get("/api/dashboard")
    @require_login
    def dashboard():
        with atomic() as processing_db:
            process_due_items(processing_db)
        db = get_db()
        user_id = session["user_id"]
        accounts = db.execute(
            "SELECT account_number, owner_name, account_type, balance, status "
            "FROM accounts WHERE user_id = ? ORDER BY opened_at, account_number",
            (user_id,),
        ).fetchall()
        if not accounts:
            return jsonify(accounts=[], selected_account=None, transactions=[], months=[],
                           spending=[], balances=[], loans=[], scheduled_transfers=[],
                           savings_apy=app.config["SAVINGS_APY"],
                           loan_apr=app.config["LOAN_APR"])

        requested = request.args.get("account")
        selected = next(
            (account for account in accounts if account["account_number"] == requested),
            accounts[0],
        )
        account_number = selected["account_number"]
        transactions = db.execute(
            "SELECT occurred_at, type, amount, balance_after, description "
            "FROM transactions WHERE account_number = ? ORDER BY id DESC LIMIT 100",
            (account_number,),
        ).fetchall()
        recent = [dict(row) for row in transactions]
        month_keys = []
        current_month = date.today().replace(day=1)
        for offset in range(5, -1, -1):
            month_index = current_month.month - 1 - offset
            year = current_month.year + month_index // 12
            month = month_index % 12 + 1
            month_keys.append(f"{year:04d}-{month:02d}")
        monthly = {key: 0.0 for key in month_keys}
        all_transactions = db.execute(
            "SELECT occurred_at, type, amount, balance_after "
            "FROM transactions WHERE account_number = ? ORDER BY id",
            (account_number,),
        ).fetchall()
        balance_points = []
        for row in all_transactions:
            key = row["occurred_at"][:7]
            if row["type"] in {
                "Withdrawal", "Transfer sent", "Scheduled transfer sent", "Loan repayment"
            } and key in monthly:
                monthly[key] += row["amount"]
            balance_points.append(
                {"label": row["occurred_at"][:10], "value": row["balance_after"]}
            )
        loans = db.execute(
            "SELECT l.loan_id, l.account_number, l.principal, l.annual_rate, "
            "l.term_months, l.monthly_payment, l.outstanding_balance "
            "FROM loans l JOIN accounts a ON a.account_number = l.account_number "
            "WHERE a.user_id = ? ORDER BY l.rowid DESC",
            (user_id,),
        ).fetchall()
        loan_data = []
        for loan in loans:
            loan_item = dict(loan)
            loan_item["payments"] = [
                dict(payment) for payment in db.execute(
                    "SELECT payment_number, due_date, amount, principal, interest, paid "
                    "FROM loan_payments WHERE loan_id = ? ORDER BY payment_number",
                    (loan["loan_id"],),
                ).fetchall()
            ]
            loan_data.append(loan_item)
        scheduled = db.execute(
            "SELECT transfer_id, from_account, to_account, amount, description, "
            "next_due_date, frequency_months, active FROM scheduled_transfers "
            "WHERE from_account IN (SELECT account_number FROM accounts WHERE user_id = ?) "
            "ORDER BY next_due_date",
            (user_id,),
        ).fetchall()
        return jsonify(
            accounts=[dict(row) for row in accounts],
            selected_account=dict(selected),
            transactions=recent,
            months=month_keys,
            spending=[round(monthly[key], 2) for key in month_keys],
            balances=balance_points[-30:],
            loans=loan_data,
            scheduled_transfers=[dict(row) for row in scheduled],
            savings_apy=app.config["SAVINGS_APY"],
            loan_apr=app.config["LOAN_APR"],
        )

    @app.post("/api/accounts")
    @require_login
    @require_csrf
    def create_account():
        data = json_body()
        account_type = str(data.get("account_type", "")).upper()
        owner_name = str(data.get("owner_name", "")).strip()
        if account_type not in ACCOUNT_TYPES:
            raise ApiError("Choose Checking, Savings, or Business.")
        with atomic() as db:
            user = load_user(db, session["user_id"])
            if user is None or not user["active"]:
                raise ApiError("This user is not active.", 403)
            if not owner_name:
                owned = db.execute(
                    "SELECT owner_name FROM accounts WHERE user_id = ? LIMIT 1",
                    (session["user_id"],),
                ).fetchone()
                owner_name = owned["owner_name"] if owned else ""
            if not owner_name or len(owner_name) > 80:
                raise ApiError("Enter a name between 1 and 80 characters.")
            account_number = new_account_number(db)
            db.execute(
                "INSERT INTO accounts "
                "(account_number, user_id, owner_name, account_type, opened_at, "
                "last_interest_month) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    account_number, session["user_id"], owner_name,
                    account_type, date.today().isoformat(),
                    date.today().strftime("%Y-%m"),
                ),
            )
        return jsonify(account_number=account_number), 201

    @app.post("/api/loans")
    @require_login
    @require_csrf
    def apply_for_loan():
        data = json_body()
        account_number = str(data.get("account_number", ""))
        principal = parse_amount(data.get("principal"))
        try:
            term_months = int(data.get("term_months", DEFAULT_LOAN_TERM_MONTHS))
        except (TypeError, ValueError):
            raise ApiError("Loan term must be a whole number of months.")
        if term_months < 1 or term_months > 60:
            raise ApiError("Loan terms must be between 1 and 60 months.")
        term_months = min(term_months, int(principal * 100))
        annual_rate = Decimal(str(app.config["LOAN_APR"]))
        monthly_rate = float(annual_rate) / 12
        if monthly_rate == 0:
            payment_amount = round_money(principal / term_months)
        else:
            factor = (1 + monthly_rate) ** term_months
            payment_amount = round_money(
                Decimal(str(float(principal) * monthly_rate * factor / (factor - 1)))
            )
        if payment_amount <= 0:
            raise ApiError("Loan amount is too small for the selected term.")

        loan_id = str(uuid.uuid4())
        first_due = month_after(date.today(), 1)
        remaining = principal
        payments = []
        for payment_number in range(1, term_months + 1):
            interest = round_money(remaining * annual_rate / 12)
            payment = (
                round_money(remaining + interest)
                if payment_number == term_months
                else payment_amount
            )
            principal_payment = round_money(payment - interest)
            if principal_payment <= 0 or principal_payment > remaining:
                principal_payment = remaining
                payment = round_money(principal_payment + interest)
            payments.append(
                (
                    loan_id, payment_number,
                    month_after(first_due, payment_number - 1).isoformat(),
                    amount_float(payment), amount_float(principal_payment),
                    amount_float(interest), 0,
                )
            )
            remaining = round_money(remaining - principal_payment)

        with atomic() as db:
            account = get_owned_account(db, account_number, session["user_id"])
            require_active(account)
            new_balance = round_money(Decimal(str(account["balance"])) + principal)
            db.execute(
                "UPDATE accounts SET balance = ? WHERE account_number = ?",
                (amount_float(new_balance), account_number),
            )
            db.execute(
                "INSERT INTO loans "
                "(loan_id, account_number, principal, annual_rate, term_months, "
                "monthly_payment, outstanding_balance) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    loan_id, account_number, amount_float(principal),
                    float(annual_rate), term_months, amount_float(payment_amount),
                    amount_float(principal),
                ),
            )
            db.executemany(
                "INSERT INTO loan_payments "
                "(loan_id, payment_number, due_date, amount, principal, interest, paid) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                payments,
            )
            record_transaction(
                db, account_number, "Loan disbursement", principal, new_balance,
                f"Loan {loan_id[:8]} at {float(annual_rate) * 100:.2f}% APR",
            )
        return jsonify(loan_id=loan_id, term_months=term_months), 201

    @app.post("/api/scheduled-transfers")
    @require_login
    @require_csrf
    def create_scheduled_transfer():
        data = json_body()
        source_number = str(data.get("from_account", ""))
        target_number = str(data.get("to_account", ""))
        description = str(data.get("description", "Scheduled transfer")).strip()
        if not description or len(description) > 120:
            raise ApiError("Description must be between 1 and 120 characters.")
        if source_number == target_number:
            raise ApiError("Choose two different accounts.")
        try:
            due_date_text = str(data.get("next_due_date", ""))
            due_date = date.fromisoformat(due_date_text)
        except ValueError:
            raise ApiError("Choose a valid first transfer date.")
        if due_date.isoformat() != due_date_text:
            raise ApiError("Choose a valid first transfer date.")
        if due_date < date.today():
            raise ApiError("The first transfer date must be today or later.")
        frequency = data.get("frequency_months")
        if str(frequency) in {"0", "once"}:
            frequency_months = 0
        elif str(frequency) in {"1", "monthly"}:
            frequency_months = 1
        else:
            raise ApiError("Choose a one-time or monthly schedule.")
        amount = parse_amount(data.get("amount"))
        transfer_id = str(uuid.uuid4())
        with atomic() as db:
            source = get_owned_account(db, source_number, session["user_id"])
            target = get_owned_account(db, target_number, session["user_id"])
            require_active(source)
            require_active(target)
            db.execute(
                "INSERT INTO scheduled_transfers "
                "(transfer_id, from_account, to_account, amount, description, "
                "next_due_date, frequency_months, active) VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
                (
                    transfer_id, source_number, target_number, amount_float(amount),
                    description, due_date.isoformat(), frequency_months,
                ),
            )
        return jsonify(transfer_id=transfer_id), 201

    @app.patch("/api/scheduled-transfers/<transfer_id>")
    @require_login
    @require_csrf
    def cancel_scheduled_transfer(transfer_id):
        with atomic() as db:
            transfer = db.execute(
                "SELECT t.active FROM scheduled_transfers t "
                "JOIN accounts a ON a.account_number = t.from_account "
                "WHERE t.transfer_id = ? AND a.user_id = ?",
                (transfer_id, session["user_id"]),
            ).fetchone()
            if transfer is None:
                raise ApiError("Scheduled transfer not found.", 404)
            if not transfer["active"]:
                raise ApiError("This scheduled transfer is already complete or cancelled.")
            db.execute(
                "UPDATE scheduled_transfers SET active = 0 WHERE transfer_id = ?",
                (transfer_id,),
            )
        return jsonify(ok=True)

    @app.post("/api/transactions")
    @require_login
    @require_csrf
    def transact():
        data = json_body()
        account_number = str(data.get("account_number", ""))
        kind = str(data.get("type", "")).lower()
        amount = parse_amount(data.get("amount"))
        if kind not in {"deposit", "withdrawal"}:
            raise ApiError("Choose a deposit or withdrawal.")
        with atomic() as db:
            account = get_owned_account(db, account_number, session["user_id"])
            require_active(account)
            balance = Decimal(str(account["balance"]))
            if kind == "withdrawal" and amount > balance:
                raise ApiError("Insufficient funds.")
            new_balance = balance + amount if kind == "deposit" else balance - amount
            db.execute(
                "UPDATE accounts SET balance = ? WHERE account_number = ?",
                (amount_float(new_balance), account_number),
            )
            record_transaction(
                db, account_number, "Deposit" if kind == "deposit" else "Withdrawal",
                amount, new_balance, kind.title(),
            )
        return jsonify(balance=amount_float(new_balance))

    @app.post("/api/transfers")
    @require_login
    @require_csrf
    def transfer():
        data = json_body()
        source_number = str(data.get("from_account", ""))
        target_number = str(data.get("to_account", ""))
        description = str(data.get("description", "Transfer")).strip() or "Transfer"
        if len(description) > 120:
            raise ApiError("Transfer description must be 120 characters or fewer.")
        if source_number == target_number:
            raise ApiError("Choose two different accounts.")
        amount = parse_amount(data.get("amount"))
        with atomic() as db:
            source = get_owned_account(db, source_number, session["user_id"])
            target = get_owned_account(db, target_number, session["user_id"])
            require_active(source)
            require_active(target)
            source_balance = Decimal(str(source["balance"]))
            target_balance = Decimal(str(target["balance"]))
            if amount > source_balance:
                raise ApiError("Insufficient funds.")
            new_source = source_balance - amount
            new_target = target_balance + amount
            db.execute(
                "UPDATE accounts SET balance = ? WHERE account_number = ?",
                (amount_float(new_source), source_number),
            )
            db.execute(
                "UPDATE accounts SET balance = ? WHERE account_number = ?",
                (amount_float(new_target), target_number),
            )
            record_transaction(
                db, source_number, "Transfer sent", amount, new_source,
                f"To {target_number}: {description}",
            )
            record_transaction(
                db, target_number, "Transfer received", amount, new_target,
                f"From {source_number}: {description}",
            )
        return jsonify(ok=True)

    @app.patch("/api/accounts/<account_number>/status")
    @require_login
    @require_csrf
    def update_account_status(account_number):
        data = json_body()
        action = data.get("action")
        with atomic() as db:
            account = get_owned_account(db, account_number, session["user_id"])
            if account["status"] == "CLOSED":
                raise ApiError("This account is already closed.")
            if action == "freeze" and account["status"] == "ACTIVE":
                status = "FROZEN"
            elif action == "unfreeze" and account["status"] == "FROZEN":
                status = "ACTIVE"
            elif action == "close":
                if Decimal(str(account["balance"])) != 0:
                    raise ApiError("An account must have a zero balance before closing.")
                outstanding_loan = db.execute(
                    "SELECT 1 FROM loans WHERE account_number = ? "
                    "AND outstanding_balance > 0 LIMIT 1",
                    (account_number,),
                ).fetchone()
                active_transfer = db.execute(
                    "SELECT 1 FROM scheduled_transfers WHERE active = 1 "
                    "AND (from_account = ? OR to_account = ?) LIMIT 1",
                    (account_number, account_number),
                ).fetchone()
                if outstanding_loan or active_transfer:
                    raise ApiError(
                        "Close failed: account must have no outstanding loans "
                        "or active scheduled transfers."
                    )
                status = "CLOSED"
            else:
                raise ApiError("That account status change is not allowed.")
            db.execute(
                "UPDATE accounts SET status = ? WHERE account_number = ?",
                (status, account_number),
            )
        return jsonify(status=status)

    @app.get("/api/statements.csv")
    @require_login
    def statement_csv():
        account_number = request.args.get("account", "")
        month = request.args.get("month", "")
        try:
            parsed_month = datetime.strptime(month, "%Y-%m")
            if parsed_month.strftime("%Y-%m") != month:
                raise ValueError
        except ValueError:
            raise ApiError("Choose a valid statement month (YYYY-MM).")
        db = get_db()
        get_owned_account(db, account_number, session["user_id"])
        rows = db.execute(
            "SELECT occurred_at, type, amount, balance_after, description "
            "FROM transactions WHERE account_number = ? AND substr(occurred_at, 1, 7) = ? "
            "ORDER BY id",
            (account_number, month),
        ).fetchall()
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["Date (UTC)", "Type", "Amount", "Balance after", "Description"])
        for row in rows:
            description = row["description"]
            if description.startswith(("=", "+", "-", "@", "\t", "\r")):
                description = "'" + description
            writer.writerow(
                [row["occurred_at"], row["type"], f'{row["amount"]:.2f}',
                 f'{row["balance_after"]:.2f}', description]
            )
        response = make_response(output.getvalue())
        response.headers["Content-Type"] = "text/csv; charset=utf-8"
        response.headers["Content-Disposition"] = (
            f'attachment; filename="statement-{account_number}-{month}.csv"'
        )
        return response

    return app


if __name__ == "__main__":
    host = os.environ.get("BANKING_WEB_HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    create_app().run(host=host, port=port, debug=False)
