
from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import secrets
import smtplib
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.parser import BytesParser
from email.policy import default
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_ROOT", str(BASE_DIR / "data"))).resolve()
UPLOAD_DIR = DATA_DIR / "uploads"
STATIC_DIR = BASE_DIR / "static"
DB_PATH = DATA_DIR / "portal.db"

ENVIRONMENTS = ("DEV", "UAT", "PROD")
SESSION_COOKIE = "portal_session"
SESSION_HOURS = 12
RESET_MINUTES = 30
PBKDF2_ROUNDS = 240_000


def now_local() -> datetime:
    return datetime.now()


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return now_local().strftime("%Y-%m-%d %H:%M:%S")


def utc_iso(dt: datetime | None = None) -> str:
    actual = dt or now_utc()
    return actual.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slugify(value: str) -> str:
    clean = "".join(ch.lower() if ch.isalnum() else "-" for ch in value.strip())
    while "--" in clean:
        clean = clean.replace("--", "-")
    return clean.strip("-") or "bank"


def init_storage() -> None:
    DATA_DIR.mkdir(exist_ok=True)
    UPLOAD_DIR.mkdir(exist_ok=True)
    STATIC_DIR.mkdir(exist_ok=True)

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS banks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                code TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS apps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                bank_id INTEGER NOT NULL,
                environment TEXT NOT NULL,
                version_label TEXT NOT NULL,
                original_filename TEXT NOT NULL,
                stored_filename TEXT NOT NULL,
                relative_path TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                uploaded_at TEXT NOT NULL,
                FOREIGN KEY(bank_id) REFERENCES banks(id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS shares (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_id INTEGER NOT NULL,
                token TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                is_enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                FOREIGN KEY(app_id) REFERENCES apps(id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES admin_users(id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                used_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES admin_users(id)
            )
            """
        )
        conn.commit()


def db_connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        PBKDF2_ROUNDS,
    )
    return digest.hex()


def create_password_hash(password: str) -> tuple[str, str]:
    salt = secrets.token_hex(16)
    return salt, hash_password(password, salt)


def verify_password(password: str, salt: str, stored_hash: str) -> bool:
    candidate = hash_password(password, salt)
    return hmac.compare_digest(candidate, stored_hash)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def parse_multipart(headers, body: bytes) -> tuple[dict[str, str], dict[str, dict[str, object]]]:
    content_type = headers.get("Content-Type", "")
    if "multipart/form-data" not in content_type:
        return {}, {}

    raw_message = (
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + body
    )
    message = BytesParser(policy=default).parsebytes(raw_message)

    fields: dict[str, str] = {}
    files: dict[str, dict[str, object]] = {}

    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""

        if not name:
            continue

        if filename:
            files[name] = {
                "filename": os.path.basename(filename),
                "content": payload,
                "content_type": part.get_content_type(),
            }
        else:
            charset = part.get_content_charset() or "utf-8"
            fields[name] = payload.decode(charset, errors="replace")

    return fields, files


def human_size(size: int) -> str:
    units = ["B", "KB", "MB", "GB"]
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{size} B"


def render_layout(title: str, body: str, flash: str = "") -> bytes:
    flash_markup = ""
    if flash:
        flash_markup = f'<div class="flash">{html.escape(flash)}</div>'

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  <link rel="stylesheet" href="/static/styles.css">
</head>
<body>
  {flash_markup}
  {body}
  <script src="/static/app.js"></script>
</body>
</html>"""
    return page.encode("utf-8")


class PortalHandler(BaseHTTPRequestHandler):
    server_version = "SecurePortal"
    sys_version = ""

    def do_GET(self) -> None:
        parsed = urlparse(self.path)

        if parsed.path.startswith("/static/"):
            self.handle_static(parsed.path)
            return
        if parsed.path.startswith("/share/"):
            self.handle_public_share(parsed.path.split("/")[-1])
            return
        if parsed.path.startswith("/download/"):
            self.handle_download(parsed.path.split("/")[-1])
            return
        if parsed.path == "/setup":
            self.handle_setup_page()
            return
        if parsed.path == "/login":
            self.handle_login_page()
            return
        if parsed.path == "/forgot-password":
            self.handle_forgot_password_page()
            return
        if parsed.path == "/reset-password":
            self.handle_reset_password_page(parsed)
            return
        if parsed.path == "/logout":
            self.handle_logout()
            return
        if parsed.path in ("/", "/admin"):
            self.handle_dashboard(parsed)
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Page not found")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)

        if parsed.path == "/setup":
            self.handle_setup_submit()
            return
        if parsed.path == "/login":
            self.handle_login_submit()
            return
        if parsed.path == "/forgot-password":
            self.handle_forgot_password_submit()
            return
        if parsed.path == "/reset-password":
            self.handle_reset_password_submit()
            return

        if not self.require_admin_auth():
            return
        if parsed.path == "/banks":
            self.handle_create_bank()
            return
        if parsed.path == "/apps":
            self.handle_upload_app()
            return
        if parsed.path.startswith("/apps/") and parsed.path.endswith("/share"):
            app_id = parsed.path.split("/")[2]
            self.handle_create_share(app_id)
            return
        if parsed.path.startswith("/shares/") and parsed.path.endswith("/toggle"):
            share_id = parsed.path.split("/")[2]
            self.handle_toggle_share(share_id)
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Action not found")

    def handle_setup_page(self) -> None:
        if self.owner_exists():
            self.redirect("/login", "Owner account already created.")
            return

        body = """
        <main class="public-shell">
          <section class="public-card auth-card">
            <p class="eyebrow">Owner Setup</p>
            <h1>Create the portal owner account.</h1>
            <p class="hero-copy">This happens one time only. Passwords are stored as secure hashes on the server, never in page source.</p>
            <form method="post" action="/setup" class="stack-form">
              <label><span>Owner Username</span><input type="text" name="username" autocomplete="username" required></label>
              <label><span>Owner Email</span><input type="email" name="email" autocomplete="email" required></label>
              <label><span>Password</span><input type="password" name="password" autocomplete="new-password" required></label>
              <label><span>Confirm Password</span><input type="password" name="confirm_password" autocomplete="new-password" required></label>
              <button type="submit">Create Owner Account</button>
            </form>
          </section>
        </main>
        """
        self.respond_html(render_layout("Owner Setup", body, self.get_flash_message()))

    def handle_login_page(self) -> None:
        if not self.owner_exists():
            self.redirect("/setup")
            return
        if self.current_user():
            self.redirect("/admin")
            return

        body = """
        <main class="public-shell">
          <section class="public-card auth-card">
            <p class="eyebrow">Admin Login</p>
            <h1>Sign in to manage bank app sharing.</h1>
            <p class="hero-copy">Only the portal owner can access uploads, bank folders, and share-link controls.</p>
            <form method="post" action="/login" class="stack-form">
              <label><span>Username</span><input type="text" name="username" autocomplete="username" required></label>
              <label><span>Password</span><input type="password" name="password" autocomplete="current-password" required></label>
              <button type="submit">Sign In</button>
            </form>
            <p class="auth-link-row"><a class="text-link" href="/forgot-password">Forgot password?</a></p>
          </section>
        </main>
        """
        self.respond_html(render_layout("Admin Login", body, self.get_flash_message()))

    def handle_forgot_password_page(self) -> None:
        body = """
        <main class="public-shell">
          <section class="public-card auth-card">
            <p class="eyebrow">Password Reset</p>
            <h1>Request a secure reset link.</h1>
            <p class="hero-copy">If the account exists, the portal will create a one-time reset link for the owner email.</p>
            <form method="post" action="/forgot-password" class="stack-form">
              <label><span>Username</span><input type="text" name="username" autocomplete="username" required></label>
              <button type="submit">Send Reset Link</button>
            </form>
            <p class="auth-link-row"><a class="text-link" href="/login">Back to login</a></p>
          </section>
        </main>
        """
        self.respond_html(render_layout("Forgot Password", body, self.get_flash_message()))

    def handle_reset_password_page(self, parsed) -> None:
        token = parse_qs(parsed.query).get("token", [""])[0].strip()
        if not token or not self.get_valid_reset_token(token):
            body = """
            <main class="public-shell">
              <section class="public-card auth-card">
                <p class="eyebrow">Invalid Reset Link</p>
                <h1>This password reset link is invalid or expired.</h1>
                <p class="hero-copy">Please request a new reset link from the forgot-password page.</p>
                <p class="auth-link-row"><a class="text-link" href="/forgot-password">Request a new link</a></p>
              </section>
            </main>
            """
            self.respond_html(render_layout("Reset Password", body, self.get_flash_message()))
            return

        body = f"""
        <main class="public-shell">
          <section class="public-card auth-card">
            <p class="eyebrow">Reset Password</p>
            <h1>Create a new owner password.</h1>
            <p class="hero-copy">Choose a strong password. The reset link works once and expires automatically.</p>
            <form method="post" action="/reset-password" class="stack-form">
              <input type="hidden" name="token" value="{html.escape(token)}">
              <label><span>New Password</span><input type="password" name="password" autocomplete="new-password" required></label>
              <label><span>Confirm Password</span><input type="password" name="confirm_password" autocomplete="new-password" required></label>
              <button type="submit">Update Password</button>
            </form>
          </section>
        </main>
        """
        self.respond_html(render_layout("Reset Password", body, self.get_flash_message()))

    def handle_dashboard(self, parsed) -> None:
        if not self.owner_exists():
            self.redirect("/setup")
            return
        if not self.require_admin_auth():
            return

        filters = parse_qs(parsed.query)
        selected_bank = filters.get("bank", [""])[0].strip()
        selected_environment = filters.get("environment", [""])[0].strip().upper()
        selected_uploaded_on = filters.get("uploaded_on", [""])[0].strip()

        with db_connect() as conn:
            banks = conn.execute(
                """
                SELECT
                    b.id,
                    b.name,
                    b.code,
                    b.created_at,
                    COUNT(DISTINCT a.id) AS app_count
                FROM banks b
                LEFT JOIN apps a ON a.bank_id = b.id
                GROUP BY b.id
                ORDER BY b.name
                """
            ).fetchall()

            total_apps_count = conn.execute("SELECT COUNT(*) FROM apps").fetchone()[0]

            bank_filter_clause = ""
            bank_filter_params: list[object] = []
            if selected_bank:
                bank_filter_clause = " WHERE b.id = ?"
                bank_filter_params.append(selected_bank)

            selected_bank_apps_count = conn.execute(
                f"""
                SELECT COUNT(*)
                FROM apps a
                JOIN banks b ON b.id = a.bank_id
                {bank_filter_clause}
                """,
                bank_filter_params,
            ).fetchone()[0]

            app_filters = []
            app_params: list[object] = []
            if selected_bank:
                app_filters.append("b.id = ?")
                app_params.append(selected_bank)
            if selected_environment and selected_environment in ENVIRONMENTS:
                app_filters.append("a.environment = ?")
                app_params.append(selected_environment)
            if selected_uploaded_on:
                app_filters.append("substr(a.uploaded_at, 1, 10) = ?")
                app_params.append(selected_uploaded_on)

            app_where_clause = ""
            if app_filters:
                app_where_clause = "WHERE " + " AND ".join(app_filters)

            apps = conn.execute(
                f"""
                SELECT
                    a.id,
                    a.environment,
                    a.version_label,
                    a.original_filename,
                    a.relative_path,
                    a.file_size,
                    a.uploaded_at,
                    b.name AS bank_name,
                    b.code AS bank_code
                FROM apps a
                JOIN banks b ON b.id = a.bank_id
                {app_where_clause}
                ORDER BY a.uploaded_at DESC
                """,
                app_params,
            ).fetchall()

            shares = conn.execute(
                """
                SELECT
                    s.id,
                    s.title,
                    s.token,
                    s.is_enabled,
                    s.created_at,
                    a.id AS app_id,
                    a.environment,
                    a.version_label,
                    a.original_filename,
                    b.name AS bank_name
                FROM shares s
                JOIN apps a ON a.id = s.app_id
                JOIN banks b ON b.id = a.bank_id
                ORDER BY s.created_at DESC
                """
            ).fetchall()

        filtered_apps_count = len(apps)
        selected_bank_name = "All Banks"
        if selected_bank:
            selected_bank_row = next((row for row in banks if str(row["id"]) == selected_bank), None)
            if selected_bank_row:
                selected_bank_name = selected_bank_row["name"]
        bank_options = "".join(
            (
                f'<option value="{row["id"]}" '
                f'{"selected" if str(row["id"]) == selected_bank else ""}>'
                f'{html.escape(row["name"])} ({html.escape(row["code"])})</option>'
            )
            for row in banks
        )

        upload_bank_options = "".join(
            f'<option value="{row["id"]}">{html.escape(row["name"])} ({html.escape(row["code"])})</option>'
            for row in banks
        )

        app_cards = []
        for app in apps:
            share_form = f"""
            <form method="post" action="/apps/{app["id"]}/share" class="inline-form">
              <input type="text" name="title" placeholder="Share title (optional)">
              <button type="submit">Create Share Link</button>
            </form>
            """

            app_cards.append(
                f"""
                <article class="app-card">
                  <div class="app-header">
                    <div>
                      <p class="eyebrow">{html.escape(app["bank_name"])} | {html.escape(app["environment"])} </p>
                      <h3>{html.escape(app["version_label"])}</h3>
                    </div>
                    <span class="size-pill">{human_size(app["file_size"])}</span>
                  </div>
                  <p class="file-name">{html.escape(app["original_filename"])}</p>
                  <p class="muted">Stored in: {html.escape(app["relative_path"])}</p>
                  <p class="muted">Uploaded: {html.escape(app["uploaded_at"])}</p>
                  {share_form}
                </article>
                """
            )

        share_cards = []
        proto = self.headers.get("X-Forwarded-Proto", "http")
        host = self.headers.get("Host", "localhost:8000")
        for share in shares:
            share_url = f"{proto}://{host}/share/{share['token']}"
            button_label = "Disable Link" if share["is_enabled"] else "Enable Link"
            status = "Active" if share["is_enabled"] else "Disabled"
            share_cards.append(
                f"""
                <article class="share-card">
                  <div class="share-top">
                    <div>
                      <p class="eyebrow">{html.escape(share["bank_name"])} | {html.escape(share["environment"])} </p>
                      <h3>{html.escape(share["title"])}</h3>
                    </div>
                    <span class="status {'status-live' if share['is_enabled'] else 'status-off'}">{status}</span>
                  </div>
                  <p class="file-name">{html.escape(share["original_filename"])}</p>
                  <p class="share-link" data-copy-text="{html.escape(share_url)}">{html.escape(share_url)}</p>
                  <div class="share-actions">
                    <button type="button" class="ghost-button" data-copy-text="{html.escape(share_url)}">Copy Link</button>
                    <form method="post" action="/shares/{share["id"]}/toggle">
                      <button type="submit">{button_label}</button>
                    </form>
                  </div>
                </article>
                """
            )

        summary = f"""
        <section class="hero">
          <div>
            <p class="eyebrow">Bank App Sharing Portal</p>
            <h1>Manage client APKs bank-wise and share only the files you want.</h1>
            <p class="hero-copy">Create a bank folder, upload DEV/UAT/PROD builds, then generate a public download link for a single app. Bank users never need portal access.</p>
          </div>
          <div class="hero-stats">
            <div><strong>{len(banks)}</strong><span>Banks</span></div>
            <div><strong>{total_apps_count}</strong><span>Total Uploaded Apps</span></div>
            <div><strong>{selected_bank_apps_count if selected_bank else total_apps_count}</strong><span>{html.escape(selected_bank_name)} Apps</span></div>
            <div><strong>{filtered_apps_count}</strong><span>Filtered Results</span></div>
            <div><strong>{len(shares)}</strong><span>Share Links</span></div>
          </div>
        </section>
        """

        filter_panel = f"""
        <section class="panel">
          <div class="panel-head">
            <h2>Filter Uploaded Apps</h2>
            <p>See all apps, or filter by bank, environment, and upload date.</p>
          </div>
          <form method="get" action="/admin" class="filter-form">
            <label>
              <span>Bank</span>
              <select name="bank">
                <option value="">All Banks</option>
                {bank_options}
              </select>
            </label>
            <label>
              <span>Environment</span>
              <select name="environment">
                <option value="">All Environments</option>
                {"".join(f'<option value="{env}" {"selected" if env == selected_environment else ""}>{env}</option>' for env in ENVIRONMENTS)}
              </select>
            </label>
            <label>
              <span>Uploaded Date</span>
              <input type="date" name="uploaded_on" value="{html.escape(selected_uploaded_on)}">
            </label>
            <div class="filter-actions">
              <button type="submit">Apply Filter</button>
              <a class="ghost-link" href="/admin">Clear</a>
            </div>
          </form>
        </section>
        """

        admin_bar = """
        <header class="topbar">
          <div>
            <p class="eyebrow">Secure Admin Area</p>
            <h2 class="topbar-title">Owner dashboard</h2>
          </div>
          <a class="ghost-link" href="/logout">Logout</a>
        </header>
        """

        content = f"""
        <main class="shell">
          {admin_bar}
          {summary}
          {filter_panel}
          <section class="grid-two">
            <section class="panel">
              <div class="panel-head">
                <h2>Create Bank Folder</h2>
                <p>Add a bank once, then upload only that bank's apps inside it.</p>
              </div>
              <form method="post" action="/banks" class="stack-form">
                <label>
                  <span>Bank Name</span>
                  <input type="text" name="name" placeholder="Example: HDFC Bank" required>
                </label>
                <button type="submit">Create Bank</button>
              </form>
            </section>
            <section class="panel">
              <div class="panel-head">
                <h2>Upload App</h2>
                <p>Upload APKs or app files under the correct bank and environment.</p>
              </div>
              <form method="post" action="/apps" enctype="multipart/form-data" class="stack-form">
                <label>
                  <span>Bank</span>
                  <select name="bank_id" {"required" if banks else "disabled"}>
                    <option value="">Select bank</option>
                    {upload_bank_options}
                  </select>
                </label>
                <label>
                  <span>Environment</span>
                  <select name="environment" required>
                    {"".join(f'<option value="{env}">{env}</option>' for env in ENVIRONMENTS)}
                  </select>
                </label>
                <label>
                  <span>Version Label</span>
                  <input type="text" name="version_label" placeholder="Release 1.0.62" required>
                </label>
                <label>
                  <span>Select App File</span>
                  <input type="file" name="app_file" {"required" if banks else "disabled"}>
                </label>
                <button type="submit" {"disabled" if not banks else ""}>Upload App</button>
              </form>
            </section>
          </section>

          <section class="panel">
            <div class="panel-head">
              <h2>Uploaded Apps</h2>
              <p>Create a share link only for the app you want to send to a bank. Each card shows uploaded date and time.</p>
            </div>
            <div class="card-grid">
              {''.join(app_cards) or '<p class="empty">No apps uploaded yet.</p>'}
            </div>
          </section>

          <section class="panel">
            <div class="panel-head">
              <h2>Share Links</h2>
              <p>These public links open a simple download page for one app only.</p>
            </div>
            <div class="card-grid">
              {''.join(share_cards) or '<p class="empty">No share links created yet.</p>'}
            </div>
          </section>
        </main>
        """
        self.respond_html(render_layout("Sharing Portal Admin", content, self.get_flash_message()))

    def handle_public_share(self, token: str) -> None:
        with db_connect() as conn:
            row = conn.execute(
                """
                SELECT
                    s.title,
                    s.token,
                    s.is_enabled,
                    a.original_filename,
                    a.version_label,
                    a.environment,
                    a.file_size,
                    b.name AS bank_name
                FROM shares s
                JOIN apps a ON a.id = s.app_id
                JOIN banks b ON b.id = a.bank_id
                WHERE s.token = ?
                """,
                (token,),
            ).fetchone()

        if not row:
            self.send_error(HTTPStatus.NOT_FOUND, "Share link not found")
            return

        if not row["is_enabled"]:
            page = """
            <main class="public-shell">
              <section class="public-card">
                <p class="eyebrow">Link Disabled</p>
                <h1>This download link is no longer active.</h1>
                <p class="hero-copy">Please contact your app sharing team for a fresh link.</p>
              </section>
            </main>
            """
            self.respond_html(render_layout("Link Disabled", page))
            return
        page = f"""
        <main class="public-shell">
          <section class="public-card">
            <p class="eyebrow">{html.escape(row["bank_name"])} | {html.escape(row["environment"])} </p>
            <h1>{html.escape(row["title"])}</h1>
            <p class="hero-copy">Download the latest shared app package for your bank.</p>
            <dl class="details">
              <div><dt>Version</dt><dd>{html.escape(row["version_label"])}</dd></div>
              <div><dt>File</dt><dd>{html.escape(row["original_filename"])}</dd></div>
              <div><dt>Size</dt><dd>{human_size(row["file_size"])}</dd></div>
            </dl>
            <a class="download-button" href="/download/{html.escape(row["token"])}">Download App</a>
          </section>
        </main>
        """
        self.respond_html(render_layout("Shared App Download", page))

    def handle_download(self, token: str) -> None:
        with db_connect() as conn:
            row = conn.execute(
                """
                SELECT
                    s.is_enabled,
                    a.original_filename,
                    a.relative_path
                FROM shares s
                JOIN apps a ON a.id = s.app_id
                WHERE s.token = ?
                """,
                (token,),
            ).fetchone()

        if not row or not row["is_enabled"]:
            self.send_error(HTTPStatus.NOT_FOUND, "File not available")
            return

        file_path = DATA_DIR / row["relative_path"]
        if not file_path.exists():
            self.send_error(HTTPStatus.NOT_FOUND, "Stored file missing")
            return

        payload = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_security_headers()
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header(
            "Content-Disposition", f'attachment; filename="{row["original_filename"]}"'
        )
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def handle_static(self, path: str) -> None:
        file_path = STATIC_DIR / path.replace("/static/", "", 1)
        if not file_path.exists() or not file_path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Static file not found")
            return

        content_type = "text/plain; charset=utf-8"
        if file_path.suffix == ".css":
            content_type = "text/css; charset=utf-8"
        elif file_path.suffix == ".js":
            content_type = "application/javascript; charset=utf-8"

        payload = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def handle_setup_submit(self) -> None:
        if self.owner_exists():
            self.redirect("/login", "Owner account already created.")
            return

        form = self.read_urlencoded_form()
        username = form.get("username", "").strip()
        email = form.get("email", "").strip().lower()
        password = form.get("password", "")
        confirm_password = form.get("confirm_password", "")

        if not username or not email or not password:
            self.redirect("/setup", "All fields are required.")
            return
        if password != confirm_password:
            self.redirect("/setup", "Password and confirm password must match.")
            return
        if len(password) < 12:
            self.redirect("/setup", "Use a stronger password with at least 12 characters.")
            return

        salt, password_hash = create_password_hash(password)
        with db_connect() as conn:
            conn.execute(
                """
                INSERT INTO admin_users (username, email, password_hash, password_salt, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, email, password_hash, salt, now_iso()),
            )
            conn.commit()

        self.redirect("/login", "Owner account created. Please sign in.")

    def handle_login_submit(self) -> None:
        if not self.owner_exists():
            self.redirect("/setup")
            return

        form = self.read_urlencoded_form()
        username = form.get("username", "").strip()
        password = form.get("password", "")

        with db_connect() as conn:
            user = conn.execute(
                "SELECT * FROM admin_users WHERE username = ?",
                (username,),
            ).fetchone()

            if not user or not verify_password(password, user["password_salt"], user["password_hash"]):
                self.redirect("/login", "Invalid username or password.")
                return

            session_token = secrets.token_urlsafe(32)
            conn.execute(
                "DELETE FROM admin_sessions WHERE expires_at <= ?",
                (utc_iso(),),
            )
            conn.execute(
                """
                INSERT INTO admin_sessions (user_id, token_hash, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    user["id"],
                    sha256_hex(session_token),
                    utc_iso(),
                    utc_iso(now_utc() + timedelta(hours=SESSION_HOURS)),
                ),
            )
            conn.commit()

        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_security_headers()
        self.set_session_cookie(session_token)
        self.send_header("Location", "/admin?flash=Login+successful")
        self.end_headers()

    def handle_logout(self) -> None:
        token = self.get_session_cookie()
        if token:
            with db_connect() as conn:
                conn.execute("DELETE FROM admin_sessions WHERE token_hash = ?", (sha256_hex(token),))
                conn.commit()

        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_security_headers()
        self.clear_session_cookie()
        self.send_header("Location", "/login?flash=Logged+out")
        self.end_headers()

    def handle_forgot_password_submit(self) -> None:
        form = self.read_urlencoded_form()
        username = form.get("username", "").strip()

        with db_connect() as conn:
            user = conn.execute(
                "SELECT * FROM admin_users WHERE username = ?",
                (username,),
            ).fetchone()

            if user:
                raw_token = secrets.token_urlsafe(32)
                conn.execute("DELETE FROM password_reset_tokens WHERE user_id = ?", (user["id"],))
                conn.execute(
                    """
                    INSERT INTO password_reset_tokens (user_id, token_hash, expires_at, used_at, created_at)
                    VALUES (?, ?, ?, NULL, ?)
                    """,
                    (
                        user["id"],
                        sha256_hex(raw_token),
                        utc_iso(now_utc() + timedelta(minutes=RESET_MINUTES)),
                        utc_iso(),
                    ),
                )
                conn.commit()
                self.deliver_reset_link(user["email"], raw_token)

        self.redirect(
            "/forgot-password",
            "If the account exists, a reset link has been generated for the owner.",
        )
    def handle_reset_password_submit(self) -> None:
        form = self.read_urlencoded_form()
        token = form.get("token", "").strip()
        password = form.get("password", "")
        confirm_password = form.get("confirm_password", "")

        if password != confirm_password:
            self.redirect(f"/reset-password?token={token}", "Password and confirm password must match.")
            return
        if len(password) < 12:
            self.redirect(
                f"/reset-password?token={token}",
                "Use a stronger password with at least 12 characters.",
            )
            return

        valid_token = self.get_valid_reset_token(token)
        if not valid_token:
            self.redirect("/forgot-password", "Reset token is invalid or expired.")
            return

        salt, password_hash = create_password_hash(password)
        with db_connect() as conn:
            conn.execute(
                """
                UPDATE admin_users
                SET password_hash = ?, password_salt = ?
                WHERE id = ?
                """,
                (password_hash, salt, valid_token["user_id"]),
            )
            conn.execute(
                "UPDATE password_reset_tokens SET used_at = ? WHERE id = ?",
                (utc_iso(), valid_token["id"]),
            )
            conn.execute("DELETE FROM admin_sessions WHERE user_id = ?", (valid_token["user_id"],))
            conn.commit()

        self.redirect("/login", "Password updated. Please sign in again.")

    def handle_create_bank(self) -> None:
        form = self.read_urlencoded_form()
        name = form.get("name", "").strip()
        if not name:
            self.redirect("/admin", "Bank name is required.")
            return

        code = slugify(name)

        with db_connect() as conn:
            existing = conn.execute("SELECT 1 FROM banks WHERE code = ?", (code,)).fetchone()
            suffix = 2
            while existing:
                code = f"{slugify(name)}-{suffix}"
                existing = conn.execute("SELECT 1 FROM banks WHERE code = ?", (code,)).fetchone()
                suffix += 1

            conn.execute(
                "INSERT INTO banks (name, code, created_at) VALUES (?, ?, ?)",
                (name, code, now_iso()),
            )
            conn.commit()

        (UPLOAD_DIR / code).mkdir(exist_ok=True)
        self.redirect("/admin", "Bank folder created.")

    def handle_upload_app(self) -> None:
        content_length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(content_length)
        fields, files = parse_multipart(self.headers, body)

        bank_id = fields.get("bank_id", "").strip()
        environment = fields.get("environment", "").strip().upper()
        version_label = fields.get("version_label", "").strip()
        upload = files.get("app_file")

        if not bank_id or environment not in ENVIRONMENTS or not version_label or not upload:
            self.redirect("/admin", "Bank, environment, version, and file are required.")
            return

        with db_connect() as conn:
            bank = conn.execute(
                "SELECT id, code FROM banks WHERE id = ?",
                (bank_id,),
            ).fetchone()
            if not bank:
                self.redirect("/admin", "Selected bank was not found.")
                return

            original_filename = str(upload["filename"])
            content = bytes(upload["content"])
            unique_filename = f"{uuid.uuid4().hex}_{original_filename}"
            relative_path = Path("uploads") / bank["code"] / environment / unique_filename
            target_path = DATA_DIR / relative_path
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_bytes(content)

            conn.execute(
                """
                INSERT INTO apps (
                    bank_id,
                    environment,
                    version_label,
                    original_filename,
                    stored_filename,
                    relative_path,
                    file_size,
                    uploaded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bank["id"],
                    environment,
                    version_label,
                    original_filename,
                    unique_filename,
                    str(relative_path).replace("\\", "/"),
                    len(content),
                    now_iso(),
                ),
            )
            conn.commit()

        self.redirect("/admin", "App uploaded successfully.")

    def handle_create_share(self, app_id: str) -> None:
        form = self.read_urlencoded_form()
        title = form.get("title", "").strip()

        with db_connect() as conn:
            app = conn.execute(
                """
                SELECT a.id, a.environment, a.version_label, b.name AS bank_name
                FROM apps a
                JOIN banks b ON b.id = a.bank_id
                WHERE a.id = ?
                """,
                (app_id,),
            ).fetchone()
            if not app:
                self.redirect("/admin", "Selected app was not found.")
                return

            share_title = title or f"{app['bank_name']} {app['environment']} {app['version_label']}"
            conn.execute(
                """
                INSERT INTO shares (app_id, token, title, is_enabled, created_at)
                VALUES (?, ?, ?, 1, ?)
                """,
                (
                    app["id"],
                    secrets.token_urlsafe(24),
                    share_title,
                    now_iso(),
                ),
            )
            conn.commit()

        self.redirect("/admin", "Share link created.")

    def handle_toggle_share(self, share_id: str) -> None:
        self.read_urlencoded_form()

        with db_connect() as conn:
            share = conn.execute(
                "SELECT is_enabled FROM shares WHERE id = ?",
                (share_id,),
            ).fetchone()
            if share:
                conn.execute(
                    "UPDATE shares SET is_enabled = ? WHERE id = ?",
                    (0 if share["is_enabled"] else 1, share_id),
                )
                conn.commit()

        self.redirect("/admin", "Share link status updated.")

    def current_user(self):
        token = self.get_session_cookie()
        if not token:
            return None

        with db_connect() as conn:
            return conn.execute(
                """
                SELECT u.*
                FROM admin_sessions s
                JOIN admin_users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.expires_at > ?
                """,
                (sha256_hex(token), utc_iso()),
            ).fetchone()

    def require_admin_auth(self) -> bool:
        if self.current_user():
            return True
        self.redirect("/login", "Please sign in to continue.")
        return False

    def owner_exists(self) -> bool:
        with db_connect() as conn:
            return conn.execute("SELECT 1 FROM admin_users LIMIT 1").fetchone() is not None

    def get_valid_reset_token(self, token: str):
        with db_connect() as conn:
            return conn.execute(
                """
                SELECT *
                FROM password_reset_tokens
                WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL
                """,
                (sha256_hex(token), utc_iso()),
            ).fetchone()

    def deliver_reset_link(self, email_address: str, raw_token: str) -> None:
        proto = self.headers.get("X-Forwarded-Proto", "http")
        host = self.headers.get("Host", "localhost:8000")
        reset_url = f"{proto}://{host}/reset-password?token={raw_token}"

        smtp_host = os.getenv("SMTP_HOST", "").strip()
        smtp_port = os.getenv("SMTP_PORT", "587").strip()
        smtp_username = os.getenv("SMTP_USERNAME", "").strip()
        smtp_password = os.getenv("SMTP_PASSWORD", "").strip()
        smtp_sender = os.getenv("SMTP_SENDER", smtp_username).strip()

        if smtp_host and smtp_sender:
            try:
                msg = EmailMessage()
                msg["Subject"] = "Sharing Portal password reset"
                msg["From"] = smtp_sender
                msg["To"] = email_address
                msg.set_content(
                    "A password reset was requested for your Sharing Portal owner account.\n\n"
                    f"Reset link: {reset_url}\n\n"
                    f"This link expires in {RESET_MINUTES} minutes."
                )

                with smtplib.SMTP(smtp_host, int(smtp_port), timeout=15) as smtp:
                    smtp.starttls()
                    if smtp_username:
                        smtp.login(smtp_username, smtp_password)
                    smtp.send_message(msg)
                return
            except Exception as exc:
                print(json.dumps({"time": now_iso(), "message": f"SMTP send failed: {exc}"}))

        print(
            json.dumps(
                {
                    "time": now_iso(),
                    "message": "Password reset link generated",
                    "reset_url": reset_url,
                }
            )
        )

    def get_session_cookie(self) -> str:
        raw = self.headers.get("Cookie", "")
        jar = SimpleCookie()
        jar.load(raw)
        morsel = jar.get(SESSION_COOKIE)
        return morsel.value if morsel else ""
    def set_session_cookie(self, token: str) -> None:
        secure = self.headers.get("X-Forwarded-Proto", "http") == "https"
        cookie = (
            f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_HOURS * 3600}"
        )
        if secure:
            cookie += "; Secure"
        self.send_header("Set-Cookie", cookie)

    def clear_session_cookie(self) -> None:
        cookie = f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
        if self.headers.get("X-Forwarded-Proto", "http") == "https":
            cookie += "; Secure"
        self.send_header("Set-Cookie", cookie)

    def get_flash_message(self) -> str:
        parsed = urlparse(self.path)
        return parse_qs(parsed.query).get("flash", [""])[0].strip()

    def read_urlencoded_form(self) -> dict[str, str]:
        content_length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(content_length).decode("utf-8", errors="replace")
        parsed = parse_qs(raw, keep_blank_values=True)
        return {key: values[0] for key, values in parsed.items()}

    def respond_html(self, payload: bytes, status: HTTPStatus = HTTPStatus.OK) -> None:
        self.send_response(status)
        self.send_security_headers()
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def redirect(self, location: str, flash: str = "") -> None:
        target = location
        if flash:
            separator = "&" if "?" in target else "?"
            target = f"{target}{separator}flash={flash.replace(' ', '+')}"
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_security_headers()
        self.send_header("Location", target)
        self.end_headers()

    def send_security_headers(self) -> None:
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        )

    def log_message(self, format: str, *args) -> None:
        message = {
            "time": now_iso(),
            "client": self.address_string(),
            "message": format % args,
        }
        print(json.dumps(message))


def run() -> None:
    init_storage()
    port = int(os.getenv("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), PortalHandler)
    print(f"Sharing portal running at http://127.0.0.1:{port}")
    server.serve_forever()


if __name__ == "__main__":
    run()
