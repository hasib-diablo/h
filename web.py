#!/usr/bin/env python3
"""Read-only web dashboard for the bot service.

Run main.py first, then run: python web.py
The dashboard only reads the backend status endpoint. It does not accept
game-account credentials or send game-control commands.
"""
import os
from flask import Flask, jsonify, render_template_string
import requests

app = Flask(__name__)
BACKEND_STATUS_URL = os.getenv("BACKEND_STATUS_URL", "http://127.0.0.1:8080/status")

PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Bot Dashboard</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center;
      padding: 24px; background: #10131b; color: #eef2ff;
      font: 16px/1.5 system-ui, sans-serif; }
    main { width: min(620px, 100%); padding: 28px; border: 1px solid #30384a;
      border-radius: 18px; background: #191f2c; }
    h1 { margin: 0 0 6px; font-size: 1.7rem; }
    p { color: #aab4c8; }
    .grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; margin: 22px 0; }
    .stat { padding: 18px; border-radius: 12px; background: #242d3e; }
    .stat strong { display: block; font-size: 1.8rem; }
    .stat span { color: #aab4c8; font-size: .9rem; }
    button { border: 0; border-radius: 9px; padding: 11px 16px;
      color: #10131b; background: #a8c7fa; font-weight: 700; cursor: pointer; }
    #message { min-height: 24px; }
    @media (max-width: 420px) { .grid { grid-template-columns: 1fr 1fr; } }
  </style>
</head>
<body>
<main>
  <h1>Bot Dashboard</h1>
  <p>Read-only service overview</p>
  <div class="grid">
    <div class="stat"><strong id="total">—</strong><span>Total</span></div>
    <div class="stat"><strong id="online">—</strong><span>Online</span></div>
    <div class="stat"><strong id="busy">—</strong><span>Busy</span></div>
    <div class="stat"><strong id="free">—</strong><span>Available</span></div>
  </div>
  <button type="button" onclick="refreshStatus()">Refresh status</button>
  <p id="message" role="status">Loading status…</p>
</main>
<script>
async function refreshStatus() {
  const message = document.getElementById("message");
  try {
    const response = await fetch("/api/status", {cache: "no-store"});
    if (!response.ok) throw new Error("Backend unavailable");
    const data = await response.json();
    for (const key of ["total", "online", "busy", "free"]) {
      document.getElementById(key).textContent = data[key] ?? 0;
    }
    message.textContent = "Last updated: " + new Date().toLocaleTimeString();
  } catch (error) {
    message.textContent = "Could not reach the bot backend. Start main.py first.";
  }
}
refreshStatus();
setInterval(refreshStatus, 10000);
</script>
</body>
</html>"""

@app.get("/")
def dashboard():
    return render_template_string(PAGE)

@app.get("/api/status")
def status():
    try:
        response = requests.get(BACKEND_STATUS_URL, timeout=4)
        response.raise_for_status()
        return jsonify(response.json())
    except requests.RequestException:
        return jsonify({"error": "Backend unavailable"}), 503

@app.get("/health")
def health():
    return jsonify({"ok": True, "service": "read-only-dashboard"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("WEB_PORT", "8081")), debug=False)
