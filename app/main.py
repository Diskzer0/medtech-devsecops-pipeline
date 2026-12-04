"""Device Telemetry API -- a DELIBERATELY VULNERABLE demo service.

This app exists only so the DevSecOps pipeline has real findings to catch.
It runs inside CI on localhost. Do not deploy it anywhere reachable.

Planted issues (see REMEDIATION.md for the fixes):
  * SQL injection            -> /devices/<device_id>
  * OS command injection     -> /diagnostics/ping
  * Unsafe YAML loading      -> /config
  * Hardcoded secrets        -> SECRET_KEY, TELEMETRY_API_KEY
  * Missing security headers -> every response (caught by DAST)
"""

import os
import sqlite3
import subprocess

import yaml
from flask import Flask, jsonify, request

app = Flask(__name__)

DB_PATH = os.environ.get("DB_PATH", "/tmp/telemetry.db")

# PLANTED: hardcoded secrets (should come from a secrets manager / env vars)
app.config["SECRET_KEY"] = "dev-secret-change-me"
TELEMETRY_API_KEY = "tk_live_7Qm2vX9pL4sR8nB3cW6yH1zK5dF0gJ2t"


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS devices ("
        "id TEXT PRIMARY KEY, model TEXT, firmware TEXT, last_reading REAL)"
    )
    conn.executemany(
        "INSERT OR IGNORE INTO devices VALUES (?, ?, ?, ?)",
        [
            ("dev-001", "InfusionPump-X2", "4.1.7", 98.6),
            ("dev-002", "GlucoseMonitor-G5", "2.3.0", 112.0),
            ("dev-003", "CardiacPatch-C1", "1.9.4", 72.0),
        ],
    )
    conn.commit()
    conn.close()


init_db()


@app.route("/")
def index():
    # Simple landing page so the DAST spider has links to crawl.
    return (
        "<html><head><title>Device Telemetry API</title></head><body>"
        "<h1>Device Telemetry API</h1><ul>"
        '<li><a href="/health">/health</a></li>'
        '<li><a href="/devices/dev-001">/devices/dev-001</a></li>'
        '<li><a href="/diagnostics/ping?host=127.0.0.1">/diagnostics/ping</a></li>'
        "</ul></body></html>"
    )


@app.route("/health")
def health():
    return jsonify(status="ok")


@app.route("/devices/<device_id>")
def get_device(device_id):
    conn = sqlite3.connect(DB_PATH)
    # PLANTED: SQL injection -- user input is formatted straight into the query.
    query = (
        "SELECT id, model, firmware, last_reading FROM devices "
        f"WHERE id = '{device_id}'"
    )
    row = conn.execute(query).fetchone()
    conn.close()
    if row is None:
        return jsonify(error="device not found"), 404
    return jsonify(id=row[0], model=row[1], firmware=row[2], last_reading=row[3])


@app.route("/diagnostics/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # PLANTED: OS command injection -- shell=True with user input.
    result = subprocess.run(
        f"ping -c 1 {host}", shell=True, capture_output=True, text=True, timeout=5
    )
    return jsonify(returncode=result.returncode, output=result.stdout)


@app.route("/config", methods=["POST"])
def load_config():
    # PLANTED: unsafe deserialization -- yaml.Loader can build arbitrary objects.
    cfg = yaml.load(request.data, Loader=yaml.Loader)
    keys = sorted(cfg.keys()) if isinstance(cfg, dict) else []
    return jsonify(loaded_keys=keys)


if __name__ == "__main__":
    # PLANTED: debug mode exposes the interactive Werkzeug debugger.
    app.run(host="0.0.0.0", port=8080, debug=True)
