#!/usr/bin/env python3
"""Safe account portal for the existing templates.

Run: python web.py
Set WEB_SECRET and ADMIN_USERNAME/ADMIN_PASSWORD before deployment.
This portal manages website accounts only; it never accepts game credentials.
"""
import os
import re
import sqlite3
import secrets
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from flask import Flask, jsonify, render_template, request, redirect, session, url_for, abort

ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("WEB_DATABASE") or ("/data/web_users.sqlite3" if os.path.isdir("/data") and os.access("/data", os.W_OK) else os.path.join(ROOT, "web_users.sqlite3"))
app = Flask(__name__, template_folder=os.path.join(ROOT, "templates"))
WEB_SECRET = os.getenv("WEB_SECRET")
if not WEB_SECRET and os.getenv("RAILWAY_ENVIRONMENT"):
    raise RuntimeError("WEB_SECRET must be configured in Railway variables.")
app.secret_key = WEB_SECRET or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "1" if os.getenv("RAILWAY_ENVIRONMENT") else "0") == "1",
                  PERMANENT_SESSION_LIFETIME=60 * 60 * 12)

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")
        admin = os.getenv("ADMIN_USERNAME")
        password = os.getenv("ADMIN_PASSWORD")
        if admin and password:
            row = con.execute("SELECT id FROM users WHERE username=?", (admin,)).fetchone()
            if not row:
                con.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
                            (admin, generate_password_hash(password), "admin"))


        con.execute("""CREATE TABLE IF NOT EXISTS user_profiles (
            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            account_uid TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")

def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    with db() as con:
        row = con.execute("SELECT id,username,role,created_at FROM users WHERE id=?", (uid,)).fetchone()
    return dict(row) if row else None

def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapped

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        if user["role"] != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapped

@app.get("/")
def home():
    user = current_user()
    return redirect(url_for("admin") if user and user["role"] == "admin" else
                    (url_for("dashboard") if user else url_for("login")))

@app.get("/login")
def login():
    if current_user():
        return redirect(url_for("home"))
    return render_template("login.html")

@app.get("/admin-login")
def admin_login():
    user = current_user()
    if user and user["role"] == "admin":
        return redirect(url_for("admin"))
    return render_template("admin_login.html")

@app.get("/register")
def register():
    if current_user():
        return redirect(url_for("home"))
    return render_template("register.html")

@app.post("/api/login_auth")
def login_auth():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    with db() as con:
        row = con.execute("SELECT id,password_hash FROM users WHERE username=?", (username,)).fetchone()
    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify(status="error", message="Invalid username or password."), 401
    session.clear()
    session["user_id"] = row["id"]
    session.permanent = True
    return jsonify(status="success")

@app.post("/api/register")
def api_register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", username):
        return jsonify(status="error", message="Username must be 3–24 valid characters."), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify(status="error", message="Password must be 8–128 characters."), 400
    try:
        with db() as con:
            con.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
                        (username, generate_password_hash(password), "user"))
    except sqlite3.IntegrityError:
        return jsonify(status="error", message="That username is already taken."), 409
    return jsonify(status="success")

def render_safe_original_template(template_name, page_title):
    """Render the user's original design without executing legacy control scripts."""
    html = render_template(template_name)
    # Keep Tailwind's stylesheet generator; remove legacy scripts that call
    # unimplemented game-control, credential, broadcast, and server-file APIs.
    html = re.sub(
        r"<script(?![^>]*tailwindcss)[^>]*>.*?</script>",
        '',
        html,
        flags=re.IGNORECASE | re.DOTALL,
    )
    # Make all remaining controls inert; this is a visual/template integration.
    html = re.sub(r"<(button|input|select|textarea)(\s|>)",
                  lambda m: '<' + m.group(1) + ' disabled ' + m.group(2),
                  html, flags=re.IGNORECASE)
    notice = (
        '<div style="position:sticky;top:0;z-index:99999;padding:10px 16px;'
        'background:#24152f;color:#f3e8ff;border-bottom:1px solid #a855f7;'
        'font:14px system-ui;text-align:center">'
        + page_title +
        ' · Preview mode: legacy game-control, credential, and file-edit actions are disabled. '
        '<a href="/logout" style="color:#e9d5ff;text-decoration:underline;margin-left:12px">Sign out</a>'
        '</div>'
    )
    html = re.sub(r'(<body[^>]*>)', r"\1" + notice, html, count=1, flags=re.IGNORECASE)
    extra_css = (
        '<style>#uid,#pw,#adm-pw,#file-workspace{display:none!important}'
        '#file-explorer-toggle{display:none!important}'
        'button[disabled],input[disabled],select[disabled],textarea[disabled]{'
        'opacity:.55!important;cursor:not-allowed!important}</style>'
    )
    html = html.replace('</head>', extra_css + '</head>', 1)
    return html



@app.get("/api/me")
@login_required
def api_me():
    user = current_user()
    with db() as con:
        profile = con.execute(
            "SELECT account_uid FROM user_profiles WHERE user_id=?", (user["id"],)
        ).fetchone()
    return jsonify(status="success",
                   user={"id": user["id"], "username": user["username"], "role": user["role"]},
                   account={"uid": profile["account_uid"] if profile else ""})


@app.route("/api/account", methods=["GET", "POST"])
@login_required
def api_account():
    user = current_user()
    if request.method == "GET":
        with db() as con:
            row = con.execute(
                "SELECT account_uid FROM user_profiles WHERE user_id=?", (user["id"],)
            ).fetchone()
        return jsonify(status="success", account={"uid": row["account_uid"] if row else ""})

    data = request.get_json(silent=True) or {}
    account_uid = str(data.get("uid", "")).strip()
    if len(account_uid) > 64 or (account_uid and not re.fullmatch(r"[A-Za-z0-9_-]+", account_uid)):
        return jsonify(status="error", message="Invalid account UID."), 400
    with db() as con:
        con.execute("""
            INSERT INTO user_profiles(user_id,account_uid,updated_at)
            VALUES(?,?,CURRENT_TIMESTAMP)
            ON CONFLICT(user_id) DO UPDATE SET
                account_uid=excluded.account_uid, updated_at=CURRENT_TIMESTAMP
        """, (user["id"], account_uid))
    return jsonify(status="success", message="Your account profile was saved.")


@app.get("/api/admin/users")
@admin_required
def api_admin_users():
    with db() as con:
        rows = con.execute("""
            SELECT u.id,u.username,u.role,u.created_at,
                   COALESCE(p.account_uid,'') AS account_uid
            FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id
            ORDER BY u.id DESC LIMIT 200
        """).fetchall()
    return jsonify(status="success", users=[dict(row) for row in rows])


@app.get("/dashboard")
@login_required
def dashboard():
    return render_safe_original_template("index.html", "DIABLO dashboard")


@app.get("/admin")
@admin_required
def admin():
    return render_safe_original_template("admin.html", "DIABLO admin panel")


@app.post("/api/admin")
def admin_auth():
    data = request.get_json(silent=True) or {}
    if data.get("action") != "login":
        return jsonify(status="error", message="Unsupported action."), 400
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    with db() as con:
        row = con.execute("SELECT id,password_hash,role FROM users WHERE username=?", (username,)).fetchone()
    if not row or row["role"] != "admin" or not check_password_hash(row["password_hash"], password):
        return jsonify(status="error", message="Invalid administrator credentials."), 401
    session.clear()
    session["user_id"] = row["id"]
    session.permanent = True
    return jsonify(status="success")

@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.get("/health")
def health():
    return jsonify(ok=True, service="website-account-portal")

init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0",
            port=int(os.getenv("PORT", os.getenv("WEB_PORT", "8081"))), debug=False)
