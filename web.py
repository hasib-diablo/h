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
DB_PATH = os.getenv("WEB_DATABASE", os.path.join(ROOT, "web_users.sqlite3"))
app = Flask(__name__, template_folder=os.path.join(ROOT, "templates"))
app.secret_key = os.getenv("WEB_SECRET") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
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

@app.get("/dashboard")
@login_required
def dashboard():
    user = current_user()
    return render_template_string_safe_dashboard(user)

def render_template_string_safe_dashboard(user):
    # Keep this account portal read-only; do not expose game-control operations.
    from flask import render_template_string
    return render_template_string("""<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Workspace</title>
    <style>body{margin:0;background:#0b0911;color:#f8f5ff;font:16px system-ui;display:grid;place-items:center;min-height:100vh}
    main{width:min(520px,calc(100% - 40px));padding:28px;background:#171020;border:1px solid #49315e;border-radius:18px}
    a,button{color:#ddd;background:#34204a;border:0;border-radius:8px;padding:10px 14px;text-decoration:none}</style></head>
    <body><main><h1>Personal workspace</h1><p>Signed in as <b>{{ user.username }}</b>.</p>
    <p>Website account session is active. Game-account credentials and game-control actions are not handled here.</p>
    <a href="/logout">Sign out</a></main></body></html>""", user=user)

@app.get("/admin")
@admin_required
def admin():
    with db() as con:
        users = con.execute("SELECT id,username,role,created_at FROM users ORDER BY id").fetchall()
    from flask import render_template_string
    return render_template_string("""<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Admin</title>
    <style>body{margin:0;padding:24px;background:#0b0911;color:#f8f5ff;font:15px system-ui}main{max-width:850px;margin:auto}
    table{width:100%;border-collapse:collapse;background:#171020}td,th{padding:12px;border-bottom:1px solid #49315e;text-align:left}a{color:#c4b5fd}</style></head>
    <body><main><h1>Website user administration</h1><p>Admin: {{ current_user().username }} · <a href="/logout">Sign out</a></p>
    <table><tr><th>ID</th><th>Username</th><th>Role</th><th>Created</th></tr>
    {% for u in users %}<tr><td>{{u.id}}</td><td>{{u.username}}</td><td>{{u.role}}</td><td>{{u.created_at}}</td></tr>{% endfor %}
    </table><p>This panel manages website accounts only. Server files, game credentials and game-control actions are not exposed.</p></main></body></html>""", users=users)

@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.get("/health")
def health():
    return jsonify(ok=True, service="website-account-portal")

if __name__ == "__main__":
    init_db()
    app.run(host=os.getenv("WEB_HOST", "127.0.0.1"),
            port=int(os.getenv("WEB_PORT", "8081")), debug=False)
