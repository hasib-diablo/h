#!/usr/bin/env python3
"""DIABLO web panel. Single Gunicorn worker is required for the process manager."""
import os
import sys
import time
import json
import sqlite3
import hashlib
import secrets
import threading
import subprocess
import shutil
from pathlib import Path
from functools import wraps

from flask import Flask, request, jsonify, render_template, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("DIABLO_DATA_DIR", str(ROOT / "data"))).resolve()
USERS_DIR = DATA / "users"
DB = DATA / "diablo.sqlite3"
ENGINE = ROOT / "main.py"
DATA.mkdir(parents=True, exist_ok=True)
USERS_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1")

_lock = threading.RLock()
_workers = {}  # user id -> Popen; one web process only


def db():
    con = sqlite3.connect(DB, timeout=20)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
          credits INTEGER NOT NULL DEFAULT 4, created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS runtime(
          user_id INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT 'DIABLO BOT',
          running INTEGER NOT NULL DEFAULT 0, remaining INTEGER NOT NULL DEFAULT 0,
          expires_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS activity(
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
          created_at INTEGER NOT NULL, message TEXT NOT NULL
        );
        """)
        # Fixed DIABLO panel credentials requested by the owner.
        # Deliberately ignore stale Railway ADMIN_USERNAME / ADMIN_PASSWORD values.
        admin_name = "diablo"
        admin_password = "8012"
        admin_hash = generate_password_hash(admin_password)
        named_admin = con.execute("SELECT id FROM users WHERE username=?", (admin_name,)).fetchone()
        if named_admin:
            con.execute("UPDATE users SET password_hash=?,role='admin',credits=0 WHERE id=?",
                        (admin_hash, named_admin["id"]))
        else:
            existing_admin = con.execute("SELECT id FROM users WHERE role='admin' ORDER BY id LIMIT 1").fetchone()
            if existing_admin:
                con.execute("UPDATE users SET username=?,password_hash=?,role='admin',credits=0 WHERE id=?",
                            (admin_name, admin_hash, existing_admin["id"]))
            else:
                con.execute("INSERT INTO users(username,password_hash,role,credits,created_at) VALUES(?,?,'admin',0,?)",
                            (admin_name, admin_hash, int(time.time())))
        con.commit()


init_db()


def log_event(uid, message):
    with db() as con:
        con.execute("INSERT INTO activity(user_id,created_at,message) VALUES(?,?,?)",
                    (uid, int(time.time()), str(message)[:1000]))
        con.commit()


def current_user():
    uid = session.get("user_id")
    if not uid: return None
    with db() as con:
        return con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not current_user():
            return jsonify(status="error", message="Please sign in first"), 401
        return fn(*args, **kwargs)
    return wrapped


def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        u = current_user()
        if not u or u["role"] != "admin":
            return jsonify(status="error", message="Admin access required"), 403
        return fn(*args, **kwargs)
    return wrapped


def user_dir(uid):
    p = USERS_DIR / str(int(uid))
    p.mkdir(parents=True, exist_ok=True)
    return p


def runtime_row(uid):
    with db() as con:
        row = con.execute("SELECT * FROM runtime WHERE user_id=?", (uid,)).fetchone()
        if not row:
            con.execute("INSERT INTO runtime(user_id,updated_at) VALUES(?,?)", (uid, int(time.time())))
            con.commit()
            row = con.execute("SELECT * FROM runtime WHERE user_id=?", (uid,)).fetchone()
        return dict(row)


def stop_worker(uid, pause=True):
    with _lock:
        proc = _workers.pop(uid, None)
        rt = runtime_row(uid)
        now = int(time.time())
        remaining = max(0, int(rt["expires_at"]) - now) if rt["running"] else int(rt["remaining"])
        if proc and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
        with db() as con:
            con.execute("UPDATE runtime SET running=0,remaining=?,expires_at=0,updated_at=? WHERE user_id=?",
                        (remaining if pause else 0, now, uid))
            con.commit()
        log_event(uid, "Bot stopped; remaining runtime paused." if pause and remaining else "Bot stopped.")
        return remaining


def runtime_watchdog():
    """Stop expired workers even when the user has closed the dashboard."""
    while True:
        try:
            now = int(time.time())
            with db() as con:
                expired = [row["user_id"] for row in con.execute(
                    "SELECT user_id FROM runtime WHERE running=1 AND expires_at>0 AND expires_at<=?",
                    (now,)
                ).fetchall()]
            for uid in expired:
                stop_worker(uid, pause=False)
        except Exception:
            app.logger.exception("Runtime watchdog failed")
        time.sleep(1)


def start_worker(uid, name, game_uid, password):
    if not ENGINE.is_file():
        raise RuntimeError("main.py engine file is missing")
    if not game_uid or not password:
        raise ValueError("Enter your own game UID and password")
    folder = user_dir(uid)
    # Each worker runs with its own user directory as cwd. Copy shared, read-only
    # emote configuration files there so relative JSON loads in main.py keep working.
    for config_name in ("DIABLO_EmoteVault.json", "DIABLO_EmoteMenu.json"):
        source_config = ROOT / config_name
        target_config = folder / config_name
        if source_config.is_file():
            shutil.copy2(source_config, target_config)
        elif not target_config.is_file():
            raise RuntimeError(f"Required configuration file is missing: {config_name}")
    account_file = folder / "bot.txt"
    account_file.write_text(f"bot_uid={game_uid.strip()}\nbot_password={password}\n", encoding="utf-8")
    try: os.chmod(account_file, 0o600)
    except OSError: pass
    log_file = folder / "worker.log"
    rt = runtime_row(uid)
    now = int(time.time())
    # Every fresh run gets a fixed two-hour runtime. Paused sessions resume
    # with their saved remaining seconds, so restarts cannot reset the timer.
    remaining = int(rt["remaining"])
    if remaining <= 0:
        remaining = 2 * 60 * 60
    with db() as con:
        expires = now + remaining
        con.execute("UPDATE runtime SET name=?,running=1,remaining=?,expires_at=?,updated_at=? WHERE user_id=?",
                    (name[:60] or "DIABLO BOT", remaining, expires, now, uid))
        con.commit()
    env = os.environ.copy()
    env["BOT_ACCOUNTS_FILE"] = str(account_file)
    env["PYTHONUNBUFFERED"] = "1"
    with _lock:
        old = _workers.get(uid)
        if old and old.poll() is None:
            raise ValueError("Your bot is already running")
        out = open(log_file, "a", encoding="utf-8")
        proc = subprocess.Popen([sys.executable, str(ENGINE)], cwd=str(folder),
                                env=env, stdout=out, stderr=subprocess.STDOUT,
                                start_new_session=True)
        _workers[uid] = proc
    log_event(uid, f"Worker started for account ending {game_uid[-4:]}.")
    return remaining, expires


# The deployment must use one web worker because worker processes are kept in memory.
_watchdog_thread = threading.Thread(target=runtime_watchdog, name="runtime-watchdog", daemon=True)
_watchdog_thread.start()


@app.get("/")
def home():
    if not current_user(): return redirect("/login")
    return render_template("index.html")


@app.get("/login")
def login_page():
    u = current_user()
    if u:
        return redirect("/admin" if u["role"] == "admin" else "/")
    return render_template("login.html")


@app.get("/register")
def register_page():
    if current_user(): return redirect("/")
    return render_template("register.html")


@app.get("/admin-login")
def admin_login_page():
    return redirect("/login")


@app.get("/admin")
def admin_page():
    u = current_user()
    if not u:
        return redirect("/login?next=/admin")
    if u["role"] != "admin":
        # A normal user session must not silently send /admin to the dashboard.
        # Clear it so the visitor can sign in with the configured admin account.
        session.clear()
        return redirect("/login?next=/admin")
    return render_template("admin.html")


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    if not 3 <= len(username) <= 32 or not username.replace("_", "").isalnum():
        return jsonify(status="error", message="Username must be 3–32 letters, numbers or underscores"), 400
    if not 8 <= len(password) <= 128:
        return jsonify(status="error", message="Password must be 8–128 characters"), 400
    try:
        with db() as con:
            cur = con.execute("INSERT INTO users(username,password_hash,credits,created_at) VALUES(?,?,4,?)",
                              (username, generate_password_hash(password), int(time.time())))
            uid = cur.lastrowid
            con.execute("INSERT INTO runtime(user_id,updated_at) VALUES(?,?)", (uid, int(time.time())))
            con.commit()
        session["user_id"] = uid
        return jsonify(status="success", message="Account created")
    except sqlite3.IntegrityError:
        return jsonify(status="error", message="Username already exists"), 409


@app.post("/api/login_auth")
def login_auth():
    data = request.get_json(silent=True) or {}
    username, password = str(data.get("username", "")).strip(), str(data.get("password", ""))
    with db() as con:
        user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify(status="error", message="Invalid username or password"), 401
    session.clear()
    session["user_id"] = user["id"]
    return jsonify(status="success", message="Signed in")


@app.post("/api/logout")
def logout():
    u = current_user()
    if u and u["role"] != "admin":
        # Logging out does not stop a paid worker or expose another user's process.
        pass
    session.clear()
    return jsonify(status="success")


@app.get("/api/me")
@login_required
def me():
    u = current_user()
    rt = runtime_row(u["id"])
    return jsonify(status="success", username=u["username"], credits=u["credits"],
                   role=u["role"], running=bool(rt["running"]),
                   rem_sec=max(0, rt["expires_at"]-int(time.time())) if rt["running"] else rt["remaining"])


@app.post("/api/control")
@login_required
def control():
    u = current_user()
    data = request.get_json(silent=True) or {}
    action = str(data.get("action", "")).lower()
    rt = runtime_row(u["id"])
    if action in ("stop", "pause"):
        rem = stop_worker(u["id"], pause=True)
        return jsonify(status="success", message="Bot stopped; runtime paused", running=False, rem_sec=rem)
    if action == "restart":
        stop_worker(u["id"], pause=True)
        rt = runtime_row(u["id"])
    elif action != "start":
        return jsonify(status="error", message="Unknown action"), 400
    if rt["running"] and rt["expires_at"] > int(time.time()):
        return jsonify(status="success", message="Bot is already running", running=True,
                       expires_at=rt["expires_at"], rem_sec=rt["expires_at"]-int(time.time()))
    try:
        rem, expires = start_worker(u["id"], str(data.get("name") or "DIABLO BOT"),
                                    str(data.get("uid") or ""), str(data.get("password") or data.get("pw") or ""))
        return jsonify(status="success", message="Your private bot worker started",
                       running=True, started_at=int(time.time()), expires_at=expires, rem_sec=rem)
    except ValueError as exc:
        return jsonify(status="error", message=str(exc)), 400
    except Exception:
        app.logger.exception("Worker start failed")
        return jsonify(status="error", message="Could not start your bot worker; check your private worker log"), 500


@app.get("/api/control/status")
@login_required
def control_status():
    u = current_user()
    rt = runtime_row(u["id"])
    now = int(time.time())
    proc = _workers.get(u["id"])
    alive = bool(proc and proc.poll() is None and rt["running"] and rt["expires_at"] > now)
    if rt["running"] and rt["expires_at"] <= now:
        stop_worker(u["id"], pause=False)
        rt = runtime_row(u["id"])
    return jsonify(status="success", running=alive, started_at=None,
                   expires_at=rt["expires_at"] if alive else None,
                   rem_sec=max(0, rt["expires_at"]-now) if alive else rt["remaining"])


@app.get("/api/user/logs")
@login_required
def user_logs():
    u = current_user()
    try:
        limit = min(10000, max(1, int(request.args.get("limit", "5000"))))
    except (TypeError, ValueError):
        limit = 5000
    path = user_dir(u["id"]) / "worker.log"
    lines = []
    if path.is_file():
        # Read a large tail instead of clipping every log line to 1,000 chars.
        with path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - 5 * 1024 * 1024))
            raw = stream.read().decode("utf-8", errors="replace")
        lines = raw.splitlines()[-limit:]
    return jsonify(status="success", logs=[{"created_at": "", "message": line} for line in lines])


@app.post("/api/admin")
def admin_api():
    data = request.get_json(silent=True) or {}
    if data.get("action") == "login":
        u = current_user()
        if not u or u["role"] != "admin":
            return jsonify(status="error", message="Sign in with the admin account first"), 403
        return jsonify(status="success", users=admin_active_users())
    return jsonify(status="error", message="Unsupported admin action"), 400


def admin_active_users():
    with db() as con:
        users = con.execute("SELECT id,username,credits,role FROM users ORDER BY id").fetchall()
    out = []
    for u in users:
        rt = runtime_row(u["id"])
        rem = max(0, rt["expires_at"]-int(time.time())) if rt["running"] else rt["remaining"]
        out.append({"id":u["id"],"name":u["username"],"username":u["username"],
                    "credits":u["credits"],"role":u["role"],"running":bool(rt["running"]),
                    "rem_min":rem//60})
    return out


@app.post("/api/admin/action")
@admin_required
def admin_file_action():
    data = request.get_json(silent=True) or {}
    action = str(data.get("action", "")).lower()

    # Keep the explorer inside the application source tree and exclude secrets,
    # databases, user data, virtual environments and repository metadata.
    blocked_dirs = {".git", ".venv", "venv", "__pycache__", "data", "users", "node_modules"}
    blocked_names = {".env", ".env.local", ".env.production", "admin_credentials.txt"}
    allowed_suffixes = {".py", ".html", ".css", ".js", ".json", ".txt", ".md", ".toml", ".yml", ".yaml"}

    def safe_file_path(raw):
        rel = Path(str(raw or "").replace("\\", "/"))
        if rel.is_absolute() or not rel.parts or any(part in ("", ".", "..") for part in rel.parts):
            raise ValueError("Invalid file path")
        if any(part in blocked_dirs for part in rel.parts) or rel.name.lower() in blocked_names:
            raise ValueError("Access to this path is blocked")
        if rel.suffix.lower() not in allowed_suffixes:
            raise ValueError("This file type is not editable")
        target = (ROOT / rel).resolve()
        if ROOT not in target.parents or target.is_symlink():
            raise ValueError("Invalid file path")
        return target, rel.as_posix()

    if action == "list_files":
        files = []
        for path in ROOT.rglob("*"):
            try:
                rel = path.relative_to(ROOT)
                if any(part in blocked_dirs for part in rel.parts) or path.is_symlink():
                    continue
                if path.is_file() and path.name.lower() not in blocked_names and path.suffix.lower() in allowed_suffixes:
                    files.append(rel.as_posix())
            except (OSError, ValueError):
                continue
        return jsonify(status="success", files=sorted(files)[:1000])

    if action == "read":
        try:
            path, rel = safe_file_path(data.get("filename"))
            if not path.is_file():
                return jsonify(status="error", message="File not found"), 404
            if path.stat().st_size > 1_000_000:
                return jsonify(status="error", message="File is too large to open"), 413
            return jsonify(status="success", content=path.read_text(encoding="utf-8", errors="replace"))
        except ValueError as exc:
            return jsonify(status="error", message=str(exc)), 400
        except OSError:
            return jsonify(status="error", message="Unable to read file"), 500

    if action == "write":
        try:
            path, rel = safe_file_path(data.get("filename"))
            content = data.get("content")
            if not isinstance(content, str) or len(content.encode("utf-8")) > 1_000_000:
                return jsonify(status="error", message="Invalid content or file exceeds 1 MB"), 400
            if not path.is_file():
                return jsonify(status="error", message="File not found"), 404
            path.write_text(content, encoding="utf-8")
            return jsonify(status="success", message=f"Saved {rel}")
        except ValueError as exc:
            return jsonify(status="error", message=str(exc)), 400
        except OSError:
            app.logger.exception("Admin file write failed")
            return jsonify(status="error", message="Unable to save file"), 500

    if action == "broadcast":
        return jsonify(status="error", message="Broadcast is not configured"), 501
    return jsonify(status="error", message="Unsupported file action"), 400


@app.get("/api/admin/user-logs")
@admin_required
def admin_user_logs():
    try: uid = int(request.args.get("user_id", "0"))
    except ValueError: return jsonify(status="error",message="Invalid user"),400
    try:
        limit = min(10000, max(1, int(request.args.get("limit", "5000"))))
    except (TypeError, ValueError):
        limit = 5000
    with db() as con:
        user = con.execute("SELECT id,username FROM users WHERE id=?", (uid,)).fetchone()
    if not user: return jsonify(status="error",message="User not found"),404
    path = user_dir(uid) / "worker.log"
    lines = []
    if path.is_file():
        # Preserve complete lines and long tracebacks; cap the response at 5 MiB.
        with path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - 5 * 1024 * 1024))
            raw = stream.read().decode("utf-8", errors="replace")
        lines = raw.splitlines()[-limit:]
    return jsonify(status="success", user=dict(user), logs=[{"created_at":"","session_name":"bot","message":x} for x in lines])


@app.post("/api/admin/credit")
@admin_required
def admin_credit():
    data = request.get_json(silent=True) or {}
    action = data.get("action")
    if action == "overview":
        with db() as con:
            users = [dict(x) for x in con.execute("SELECT id,username,credits,role FROM users ORDER BY id")]
        return jsonify(status="success", users=users, coupons=[], audits=[], activity=[],
                       credit_service={"configured":False})
    if action in ("grant","adjust"):
        try: uid, amount = int(data.get("user_id")), int(data.get("amount",0))
        except (TypeError,ValueError): return jsonify(status="error",message="Invalid user or amount"),400
        if amount == 0 or abs(amount)>100000: return jsonify(status="error",message="Invalid credit amount"),400
        with db() as con:
            con.execute("UPDATE users SET credits=MAX(0,credits+?) WHERE id=? AND role!='admin'",(amount,uid))
            con.commit()
        return jsonify(status="success",message="Credits updated")
    if action == "unlimited_time":
        try:
            uid = int(data.get("user_id", 0))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Invalid user"), 400
        # A far-future expiry represents unlimited runtime in this expiry-based
        # runtime system (year 9999); the admin can still stop/revoke it.
        unlimited_until = 253402300799
        now = int(time.time())
        with db() as con:
            target = con.execute("SELECT id FROM users WHERE id=? AND role!='admin'", (uid,)).fetchone()
            if not target:
                return jsonify(status="error", message="User not found"), 404
            rt = con.execute("SELECT * FROM runtime WHERE user_id=?", (uid,)).fetchone()
            if not rt:
                con.execute("INSERT INTO runtime(user_id,running,expires_at,remaining,updated_at) VALUES(?,0,0,?,?)",
                            (uid, unlimited_until-now, now))
            elif rt["running"]:
                con.execute("UPDATE runtime SET expires_at=?,remaining=?,updated_at=? WHERE user_id=?",
                            (unlimited_until, unlimited_until-now, now, uid))
            else:
                con.execute("UPDATE runtime SET remaining=?,updated_at=? WHERE user_id=?",
                            (unlimited_until-now, now, uid))
            con.commit()
        log_event(uid, "Administrator granted unlimited runtime.")
        return jsonify(status="success", message="Unlimited runtime granted.")
    if action == "extend_time":
        try:
            uid = int(data.get("user_id", 0))
            minutes = int(data.get("minutes", 0))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Invalid user or time"), 400
        if minutes < 1 or minutes > 2147483647:
            return jsonify(status="error", message="Enter a positive runtime in minutes."), 400
        now = int(time.time())
        seconds = minutes * 60
        with db() as con:
            target = con.execute("SELECT id FROM users WHERE id=? AND role!='admin'", (uid,)).fetchone()
            if not target:
                return jsonify(status="error", message="User not found"), 404
            rt = con.execute("SELECT * FROM runtime WHERE user_id=?", (uid,)).fetchone()
            if not rt:
                return jsonify(status="error", message="Runtime record not found"), 404
            if rt["running"] and rt["expires_at"] > now:
                con.execute("UPDATE runtime SET expires_at=expires_at+?,remaining=remaining+?,updated_at=? WHERE user_id=?",
                            (seconds, seconds, now, uid))
            else:
                con.execute("UPDATE runtime SET remaining=remaining+?,updated_at=? WHERE user_id=?",
                            (seconds, now, uid))
            con.commit()
        log_event(uid, f"Administrator extended runtime by {minutes} minute(s).")
        return jsonify(status="success", message=f"Added {minutes} minutes to the user's runtime.")
    if action == "assign_bot":
        try: target_id = int(data.get("user_id", 0))
        except (TypeError, ValueError): return jsonify(status="error", message="Invalid user"), 400
        bot_uid = str(data.get("uid", "")).strip()
        bot_password = str(data.get("password", ""))
        if not bot_uid or not bot_password or len(bot_uid) > 64 or len(bot_password) > 256:
            return jsonify(status="error", message="Valid UID and password are required"), 400
        with db() as con:
            target = con.execute("SELECT id FROM users WHERE id=? AND role!='admin'", (target_id,)).fetchone()
        if not target: return jsonify(status="error", message="User not found"), 404
        account = user_dir(target_id) / "bot.txt"
        account.write_text(f"bot_uid={bot_uid}\\nbot_password={bot_password}\\n", encoding="utf-8")
        try: os.chmod(account, 0o600)
        except OSError: pass
        log_event(target_id, "A private bot account was assigned by an administrator.")
        return jsonify(status="success", message="Private bot account assigned; password will not be displayed.")
    if action == "reset_password":
        uid, pw = int(data.get("user_id",0)), str(data.get("new_password",""))
        if not 8 <= len(pw) <= 128: return jsonify(status="error",message="Password must be 8–128 characters"),400
        with db() as con:
            con.execute("UPDATE users SET password_hash=? WHERE id=? AND role!='admin'",(generate_password_hash(pw),uid)); con.commit()
        return jsonify(status="success",message="Password reset")
    if action == "delete_user":
        try:
            uid = int(data.get("user_id", 0))
        except (TypeError, ValueError):
            return jsonify(status="error", message="Invalid user"), 400
        with db() as con:
            target = con.execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
            if not target:
                return jsonify(status="error", message="User not found"), 404
            if target["role"] == "admin":
                return jsonify(status="error", message="Admin accounts are protected and cannot be deleted here."), 403
        stop_worker(uid, pause=False)
        with db() as con:
            con.execute("DELETE FROM activity WHERE user_id=?", (uid,))
            con.execute("DELETE FROM runtime WHERE user_id=?", (uid,))
            con.execute("DELETE FROM users WHERE id=? AND role!='admin'", (uid,))
            con.commit()
        return jsonify(status="success", message="User deleted")
    return jsonify(status="error",message="Unsupported admin action"),400


@app.get("/health")
def health():
    return jsonify(status="ok", web="ready", engine_file=ENGINE.is_file())


@app.get("/status")
@login_required
def status():
    u = current_user()
    rt = runtime_row(u["id"])
    proc = _workers.get(u["id"])
    online = bool(proc and proc.poll() is None)
    return jsonify(total=1, online=int(online), busy=int(online), free=int(not online))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "25067")),
            debug=False, use_reloader=False)
