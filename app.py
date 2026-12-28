#!/usr/bin/env python3
"""DIABLO web entry point.

Run with: gunicorn --workers 1 --bind 0.0.0.0:$PORT app:app
The game/account engine remains in main.py and runs in its own asyncio loop.
"""
import asyncio
import os
import threading
from flask import Flask, jsonify, render_template, request

import main as engine

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32).hex()

_engine_lock = threading.Lock()
_engine_thread = None
_engine_ready = threading.Event()
_engine_error = None


def _engine_thread_main():
    global _engine_error
    try:
        engine.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(engine.loop)
        engine.manager = engine.AccountManager(
            os.environ.get("BOT_ACCOUNTS_FILE", "bot.txt")
        )
        engine.loop.run_until_complete(engine.manager.start_all())
        _engine_ready.set()
        engine.loop.run_forever()
    except Exception as exc:
        _engine_error = str(exc)
        _engine_ready.set()
        app.logger.exception("DIABLO engine failed to start")


def start_engine_once():
    global _engine_thread
    with _engine_lock:
        if _engine_thread is None or not _engine_thread.is_alive():
            _engine_ready.clear()
            _engine_thread = threading.Thread(
                target=_engine_thread_main, name="diablo-engine", daemon=True
            )
            _engine_thread.start()


@app.before_request
def ensure_engine_started():
    start_engine_once()


@app.get("/")
def home():
    return render_template("index.html")


@app.get("/login")
def login_page():
    return render_template("login.html")


@app.get("/register")
def register_page():
    return render_template("register.html")


@app.get("/health")
def health():
    return jsonify({
        "web": "ok",
        "engine": "error" if _engine_error else (
            "ready" if _engine_ready.is_set() else "starting"
        ),
    })


@app.get("/status")
def status():
    if not _engine_ready.is_set():
        return jsonify({"total": 0, "online": 0, "busy": 0, "free": 0,
                        "engine": "starting"}), 503
    if _engine_error or engine.manager is None:
        return jsonify({"error": "Engine unavailable"}), 503
    return jsonify(engine.manager.status())


@app.get("/join")
def join():
    team_code = request.args.get("tc", "").strip()
    if not team_code.isdigit():
        return jsonify({"success": False,
                        "message": "Missing or invalid tc parameter"}), 400
    if not _engine_ready.is_set() or engine.loop is None or engine.manager is None:
        return jsonify({"success": False, "message": "Engine is starting"}), 503
    try:
        future = asyncio.run_coroutine_threadsafe(
            engine.manager.invite_and_host(team_code), engine.loop
        )
        return jsonify(future.result(timeout=30))
    except Exception:
        app.logger.exception("Join request failed")
        return jsonify({"success": False, "message": "Engine request failed"}), 500


if __name__ == "__main__":
    start_engine_once()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "25067")),
            debug=False, use_reloader=False)
