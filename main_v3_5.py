from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.middleware.cors import CORSMiddleware
import os
import re
import secrets
from fastapi.responses import HTMLResponse, StreamingResponse
from contextlib import asynccontextmanager
from urllib.parse import urlparse
import requests
import sqlite3
import threading
import time
import statistics
import csv
import io
import json
from datetime import datetime, timezone, timedelta

DB = "qms_pulse_v3.db"
EXPECTED_CHAIN = 19480
stop_event = threading.Event()
worker = None
worker_lock = threading.Lock()
monitor_started_at = None
last_cycle_at = None
last_success_at = None
last_error = None
consecutive_failures = 0
runtime_lock = threading.Lock()
auth_attempts = {}
auth_lock = threading.Lock()
AUTH_MAX_FAILURES = 5
AUTH_LOCK_SECONDS = 300
AUTH_MAX_TRACKED_IPS = 4096
EVENTS_CACHE_TTL_SECONDS = 15
events_cache_lock = threading.Lock()
events_cache_payload = None
events_cache_at = 0.0
MAX_MONITORED_ENDPOINTS = 10
MAX_EXPORT_RECORDS_PER_TABLE = 10000


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def redact_sensitive_text(value, limit=500):
    """Remove full URLs and common credential-like values before public exposure."""
    if value is None:
        return None
    text = str(value)
    text = re.sub(r"https?://[^\s\"'<>]+", "[RPC URL redacted]", text, flags=re.IGNORECASE)
    text = re.sub(
        r"(?i)\bauthorization\b(\s*[:=]\s*)(?:bearer|basic)\s+[^\s,;]+",
        r"authorization\1[REDACTED]",
        text,
    )
    text = re.sub(
        r"(?i)\b(api[_-]?key|access[_-]?token|token|secret|password)\b(\s*[:=]\s*)([^&\s,;]+)",
        r"\1\2[REDACTED]",
        text,
    )
    return text[:limit]


def safe_csv_cell(value):
    """Prevent spreadsheet formula execution from user-controlled text fields."""
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


class SafeCSVWriter:
    def __init__(self, writer):
        self.writer = writer

    def writerow(self, row):
        self.writer.writerow([safe_csv_cell(value) for value in row])


def rpc_post(url, payload, timeout=10, attempts=3):
    """Retry transient transport/HTTP failures with bounded exponential backoff."""
    last_exc = None
    for attempt in range(attempts):
        try:
            response = requests.post(
                url,
                json=payload,
                timeout=timeout,
                headers={"Content-Type": "application/json"},
                allow_redirects=False,
            )
            response.raise_for_status()
            data = response.json()
            if "error" in data:
                raise Exception(str(data["error"]))
            return data
        except (requests.RequestException, ValueError) as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(0.5 * (2 ** attempt))
    raise last_exc


class HybridRow(dict):
    """SQLite Row-like mapping with both named and positional access for psycopg."""
    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


def postgres_row_factory(cursor):
    # DDL and other commands without result columns have no description.
    if cursor.description is None:
        return tuple
    columns = [column.name for column in cursor.description]
    def make_row(values):
        return HybridRow(zip(columns, values))
    return make_row


class PostgresConnection:
    """Small adapter preserving the execute/row access pattern used by the app."""
    def __init__(self, connection):
        self.connection = connection

    def execute(self, sql, parameters=()):
        return self.connection.execute(sql.replace("?", "%s"), parameters)

    def commit(self):
        self.connection.commit()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type is None:
                self.connection.commit()
            else:
                self.connection.rollback()
        finally:
            self.connection.close()


def connect_db():
    database_url = os.getenv("DATABASE_URL")
    if database_url:
        import psycopg
        connection = psycopg.connect(database_url, row_factory=postgres_row_factory)
        return PostgresConnection(connection)

    # Local development and backward compatibility use the existing SQLite file.
    db = sqlite3.connect(DB, timeout=10)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    id_definition = "BIGSERIAL PRIMARY KEY" if os.getenv("DATABASE_URL") else "INTEGER PRIMARY KEY AUTOINCREMENT"
    with connect_db() as db:
        db.execute(f"""
        CREATE TABLE IF NOT EXISTS endpoints (
            id {id_definition},
            name TEXT NOT NULL,
            url TEXT NOT NULL UNIQUE,
            active INTEGER DEFAULT 1
        )
        """)

        db.execute(f"""
        CREATE TABLE IF NOT EXISTS measurements (
            id {id_definition},
            endpoint_id INTEGER,
            checked_at TEXT,
            online INTEGER,
            latency_ms REAL,
            block_height INTEGER,
            chain_id INTEGER,
            error TEXT
        )
        """)

        db.execute(f"""
        CREATE TABLE IF NOT EXISTS block_observations (
            id {id_definition},
            endpoint_id INTEGER NOT NULL,
            block_height INTEGER NOT NULL,
            block_timestamp INTEGER NOT NULL,
            observed_at TEXT NOT NULL,
            UNIQUE(endpoint_id, block_height)
        )
        """)

        db.execute(f"""
        CREATE TABLE IF NOT EXISTS finality_observations (
            id {id_definition},
            endpoint_id INTEGER NOT NULL,
            observed_at TEXT NOT NULL,
            latest_height INTEGER NOT NULL,
            finalized_height INTEGER NOT NULL,
            latest_timestamp INTEGER,
            finalized_timestamp INTEGER,
            lag_blocks INTEGER NOT NULL,
            lag_seconds REAL,
            UNIQUE(endpoint_id, observed_at)
        )
        """)

        db.execute(f"""
        CREATE TABLE IF NOT EXISTS block_times (
            id {id_definition},
            endpoint_id INTEGER NOT NULL,
            from_block INTEGER NOT NULL,
            to_block INTEGER NOT NULL,
            interval_seconds REAL NOT NULL,
            measured_at TEXT NOT NULL,
            UNIQUE(endpoint_id, to_block)
        )
        """)

        db.execute(f"""
        CREATE TABLE IF NOT EXISTS health_score_snapshots (
            id {id_definition},
            recorded_at TEXT NOT NULL,
            score INTEGER NOT NULL,
            status TEXT NOT NULL
        )
        """)

        db.execute("""
        INSERT INTO endpoints (name, url)
        VALUES (?, ?) ON CONFLICT(url) DO NOTHING
        """, ("QMS Testnet", "https://rpc.testnet.qms.finance"))

        db.commit()


def rpc_call(url, method):
    payload = {
        "jsonrpc": "2.0",
        "method": method,
        "params": [],
        "id": 1
    }

    start = time.perf_counter()

    data = rpc_post(url, payload, timeout=10, attempts=3)
    latency = (time.perf_counter() - start) * 1000
    return data["result"], round(latency, 2)


def rpc_call_with_params(url, method, params):
    payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": 2}
    data = rpc_post(url, payload, timeout=10, attempts=3)
    return data["result"]


def record_block_time(endpoint, block_height):
    # Use the block's own timestamp, not the local polling interval.
    block_hex = hex(block_height)
    block = rpc_call_with_params(endpoint["url"], "eth_getBlockByNumber", [block_hex, False])
    if not block or not block.get("timestamp"):
        return
    block_timestamp = int(block["timestamp"], 16)
    observed_at = datetime.now(timezone.utc).isoformat()
    with connect_db() as db:
        previous = db.execute(
            "SELECT block_height, block_timestamp FROM block_observations "
            "WHERE endpoint_id=? ORDER BY block_height DESC LIMIT 1",
            (endpoint["id"],)
        ).fetchone()
        db.execute(
            "INSERT INTO block_observations "
            "(endpoint_id, block_height, block_timestamp, observed_at) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (endpoint["id"], block_height, block_timestamp, observed_at)
        )
        # Only calculate an interval when two directly consecutive blocks were observed.
        if previous and block_height == previous["block_height"] + 1:
            interval = block_timestamp - previous["block_timestamp"]
            if interval > 0:
                db.execute(
                    "INSERT INTO block_times "
                    "(endpoint_id, from_block, to_block, interval_seconds, measured_at) "
                    "VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                    (endpoint["id"], previous["block_height"], block_height, interval, observed_at)
                )
        db.commit()



def record_finality(endpoint, latest_height):
    """Sample QMS latest/finalized heads through standard Ethereum JSON-RPC tags."""
    latest = rpc_call_with_params(endpoint["url"], "eth_getBlockByNumber", ["latest", False])
    finalized = rpc_call_with_params(endpoint["url"], "eth_getBlockByNumber", ["finalized", False])
    if not latest or not finalized or not latest.get("number") or not finalized.get("number"):
        raise Exception("RPC returned an empty latest/finalized block")

    latest_number = int(latest["number"], 16)
    finalized_number = int(finalized["number"], 16)
    if finalized_number > latest_number:
        raise Exception("Finalized head is ahead of latest head")

    latest_ts = int(latest["timestamp"], 16) if latest.get("timestamp") else None
    finalized_ts = int(finalized["timestamp"], 16) if finalized.get("timestamp") else None
    lag_seconds = (latest_ts - finalized_ts) if latest_ts is not None and finalized_ts is not None else None
    if lag_seconds is not None and lag_seconds < 0:
        lag_seconds = None

    observed_at = datetime.now(timezone.utc).isoformat()
    with connect_db() as db:
        db.execute("""INSERT INTO finality_observations
            (endpoint_id, observed_at, latest_height, finalized_height,
             latest_timestamp, finalized_timestamp, lag_blocks, lag_seconds)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (endpoint["id"], observed_at, latest_number, finalized_number,
             latest_ts, finalized_ts, latest_number-finalized_number, lag_seconds))
        db.commit()


def test_endpoint(endpoint):
    checked = datetime.now(timezone.utc).isoformat()

    try:
        chain, t1 = rpc_call(endpoint["url"], "eth_chainId")
        block, t2 = rpc_call(endpoint["url"], "eth_blockNumber")

        chain_id = int(chain, 16)
        block_height = int(block, 16)

        if chain_id != EXPECTED_CHAIN:
            raise Exception(f"Wrong Chain ID: {chain_id}")

        return (
            endpoint["id"], checked, 1,
            round((t1 + t2) / 2, 2),
            block_height, chain_id, None
        )

    except Exception as error:
        return (
            endpoint["id"], checked, 0,
            None, None, None, redact_sensitive_text(error, limit=500)
        )


def monitor_loop():
    global last_cycle_at, last_success_at, last_error, consecutive_failures
    while not stop_event.is_set():
        cycle_had_success = False
        try:
            with connect_db() as db:
                endpoints = [dict(row) for row in db.execute(
                    "SELECT * FROM endpoints WHERE active=1").fetchall()]
            for endpoint in endpoints:
                if stop_event.is_set():
                    break
                result = test_endpoint(endpoint)
                with connect_db() as db:
                    db.execute("""INSERT INTO measurements
                        (endpoint_id, checked_at, online, latency_ms, block_height, chain_id, error)
                        VALUES (?, ?, ?, ?, ?, ?, ?)""", result)
                    db.commit()
                if result[2] == 1 and result[4] is not None:
                    cycle_had_success = True
                    try:
                        record_block_time(endpoint, result[4])
                        record_finality(endpoint, result[4])
                    except Exception as exc:
                        with runtime_lock:
                            last_error = redact_sensitive_text(f"Supplementary block/finality collection: {exc}", limit=300)
                elif result[6]:
                    with runtime_lock:
                        last_error = redact_sensitive_text(result[6], limit=300)
            with runtime_lock:
                last_cycle_at = utc_now()
                if cycle_had_success:
                    last_success_at = last_cycle_at
                    consecutive_failures = 0
                elif endpoints:
                    consecutive_failures += 1
            if cycle_had_success:
                try:
                    persist_health_score_snapshot()
                except Exception as exc:
                    with runtime_lock:
                        last_error = f"Health score snapshot: {str(exc)[:250]}"
        except Exception as exc:
            with runtime_lock:
                last_cycle_at = utc_now()
                last_error = redact_sensitive_text(exc, limit=300)
                consecutive_failures += 1
        stop_event.wait(10)


def start_monitoring_worker():
    """Start the single in-process monitor worker if it is not already running."""
    global worker, monitor_started_at, last_cycle_at, last_error, consecutive_failures

    with worker_lock:
        if worker and worker.is_alive():
            return False

        stop_event.clear()
        with runtime_lock:
            monitor_started_at = utc_now()
            last_cycle_at = None
            last_error = None
            consecutive_failures = 0
        worker = threading.Thread(target=monitor_loop, daemon=True, name="qms-pulse-monitor")
        worker.start()
        return True


@asynccontextmanager
async def lifespan(app):
    init_db()
    autostart = os.getenv("QMS_AUTOSTART_MONITORING", "false").strip().lower()
    if autostart in {"1", "true", "yes", "on"}:
        started = start_monitoring_worker()
        if started:
            print("QMS Pulse monitoring worker auto-started.")
    yield
    stop_event.set()


app = FastAPI(title="QMS Pulse Reliability", lifespan=lifespan)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Apply baseline browser security headers to dashboard and API responses."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()",
    )
    return response


# Admin mutations are sent directly to Railway, bypassing the public Vercel proxy.
# Restrict browser access to the official production dashboard.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://qms-pulse-monitor.vercel.app",
        "https://qms-pulse-monitor-fuats-projects-4fecffba.vercel.app",
    ],
    allow_credentials=False,
    allow_methods=["POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

# Do not emit WWW-Authenticate: Basic. The frontend owns the login UI and
# should receive a JSON 401 rather than triggering the browser's native auth dialog.
security = HTTPBasic(auto_error=False)

def require_admin(request: Request, credentials: HTTPBasicCredentials | None = Depends(security)):
    """Protect state-changing routes and temporarily throttle repeated failed logins."""
    expected_username = os.getenv("QMS_ADMIN_USERNAME")
    expected_password = os.getenv("QMS_ADMIN_PASSWORD")
    if not expected_username or not expected_password:
        raise HTTPException(status_code=503, detail="Admin authentication is not configured on the server")
    if credentials is None:
        raise HTTPException(status_code=401, detail="Admin credentials required")

    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with auth_lock:
        state = auth_attempts.get(client_ip)
        if state is None:
            # Bound memory use if many distinct source IPs submit invalid credentials.
            if len(auth_attempts) >= AUTH_MAX_TRACKED_IPS:
                oldest_ip = min(
                    auth_attempts,
                    key=lambda tracked_ip: auth_attempts[tracked_ip].get("last_seen", 0),
                )
                auth_attempts.pop(oldest_ip, None)
            state = {"failures": 0, "locked_until": 0, "last_seen": now}
            auth_attempts[client_ip] = state
        state["last_seen"] = now
        if state["locked_until"] > now:
            raise HTTPException(status_code=429, detail="Too many failed login attempts. Try again in 5 minutes.")

    username_ok = secrets.compare_digest(credentials.username, expected_username)
    password_ok = secrets.compare_digest(credentials.password, expected_password)
    if not (username_ok and password_ok):
        with auth_lock:
            state = auth_attempts[client_ip]
            state["last_seen"] = now
            state["failures"] += 1
            if state["failures"] >= AUTH_MAX_FAILURES:
                state["locked_until"] = now + AUTH_LOCK_SECONDS
                state["failures"] = 0
            auth_attempts[client_ip] = state
        raise HTTPException(status_code=401, detail="Invalid admin credentials")

    with auth_lock:
        auth_attempts.pop(client_ip, None)
    return credentials


@app.get("/api/endpoints")
def list_endpoints():
    with connect_db() as db:
        rows = db.execute("""
        SELECT e.*,
        (SELECT online FROM measurements m
         WHERE m.endpoint_id=e.id ORDER BY m.id DESC LIMIT 1) AS online,
        (SELECT latency_ms FROM measurements m
         WHERE m.endpoint_id=e.id ORDER BY m.id DESC LIMIT 1) AS latency,
        (SELECT block_height FROM measurements m
         WHERE m.endpoint_id=e.id ORDER BY m.id DESC LIMIT 1) AS block
        FROM endpoints e ORDER BY e.id
        """).fetchall()

    public_rows = [dict(row) for row in rows]
    # Endpoint URLs may contain provider API keys in their path or query string.
    # The public dashboard only needs status/metrics, never the upstream secret URL.
    for row in public_rows:
        row["url"] = "Configured RPC endpoint (URL hidden)"
    return public_rows


@app.post("/api/endpoints")
def add_endpoint(data: dict, credentials: HTTPBasicCredentials = Depends(require_admin)):
    name = str(data.get("name", "")).strip()
    url = str(data.get("url", "")).strip()

    if not name or not url:
        raise HTTPException(400, "Name and URL are required")
    if len(name) > 80:
        raise HTTPException(400, "Endpoint name must be 80 characters or fewer")
    if len(url) > 2048:
        raise HTTPException(400, "Endpoint URL is too long")

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        _ = parsed.port  # Validate malformed port values.
    except ValueError:
        raise HTTPException(400, "Use a valid HTTPS RPC URL")

    if parsed.scheme.lower() != "https" or not hostname:
        raise HTTPException(400, "Use a valid HTTPS RPC URL")
    if parsed.username or parsed.password or parsed.fragment:
        raise HTTPException(400, "RPC URLs must not contain embedded credentials or fragments")

    try:
        with connect_db() as db:
            endpoint_count = db.execute(
                "SELECT COUNT(*) FROM endpoints WHERE active=1"
            ).fetchone()[0]
            if endpoint_count >= MAX_MONITORED_ENDPOINTS:
                raise HTTPException(
                    400,
                    f"A maximum of {MAX_MONITORED_ENDPOINTS} active RPC endpoints is allowed",
                )
            if os.getenv("DATABASE_URL"):
                cursor = db.execute(
                    "INSERT INTO endpoints (name, url) VALUES (?, ?) RETURNING id",
                    (name, url)
                )
                endpoint_id = cursor.fetchone()["id"]
            else:
                cursor = db.execute(
                    "INSERT INTO endpoints (name, url) VALUES (?, ?)",
                    (name, url)
                )
                endpoint_id = cursor.lastrowid
            db.commit()
            return {"success": True, "id": endpoint_id}

    except Exception as exc:
        if isinstance(exc, sqlite3.IntegrityError) or getattr(exc, "sqlstate", None) == "23505":
            raise HTTPException(409, "This endpoint already exists")
        raise


@app.delete("/api/endpoints/{endpoint_id}")
def delete_endpoint(endpoint_id: int, credentials: HTTPBasicCredentials = Depends(require_admin)):
    with connect_db() as db:
        db.execute("DELETE FROM measurements WHERE endpoint_id=?", (endpoint_id,))
        db.execute("DELETE FROM block_times WHERE endpoint_id=?", (endpoint_id,))
        db.execute("DELETE FROM block_observations WHERE endpoint_id=?", (endpoint_id,))
        db.execute("DELETE FROM finality_observations WHERE endpoint_id=?", (endpoint_id,))
        cursor = db.execute(
            "DELETE FROM endpoints WHERE id=?",
            (endpoint_id,)
        )
        db.commit()

        if cursor.rowcount == 0:
            raise HTTPException(404, "Endpoint not found")

    return {"success": True}


@app.post("/api/benchmark/start")
def start_benchmark(credentials: HTTPBasicCredentials = Depends(require_admin)):
    started = start_monitoring_worker()
    return {
        "running": True,
        "message": "Benchmark started" if started else "Already running"
    }


@app.post("/api/benchmark/stop")
def stop_benchmark(credentials: HTTPBasicCredentials = Depends(require_admin)):
    stop_event.set()
    return {"running": False, "message": "Stop requested"}


@app.get("/api/benchmark/status")
def benchmark_status():
    return {
        "running": bool(worker and worker.is_alive())
    }


@app.get("/api/reliability")
def reliability_status():
    running = bool(worker and worker.is_alive() and not stop_event.is_set())
    with runtime_lock:
        started = monitor_started_at
        last_cycle = last_cycle_at
        last_success = last_success_at
        error = last_error
        failures = consecutive_failures
    with connect_db() as db:
        latest = db.execute("SELECT checked_at FROM measurements ORDER BY id DESC LIMIT 1").fetchone()
        total = db.execute("SELECT COUNT(*) FROM measurements").fetchone()[0]
        failed = db.execute("SELECT COUNT(*) FROM measurements WHERE online=0").fetchone()[0]
    latest_db_check = latest["checked_at"] if latest else None
    age_seconds = None
    if latest_db_check:
        try:
            age_seconds = max(0, round((datetime.now(timezone.utc) - datetime.fromisoformat(latest_db_check)).total_seconds(), 1))
        except ValueError:
            pass
    return {
        "monitoring_active": running,
        "monitor_started_at": started,
        "last_cycle_at": last_cycle,
        "last_success_at": last_success,
        "last_persisted_check_at": latest_db_check,
        "seconds_since_last_check": age_seconds,
        "consecutive_failed_cycles": failures,
        "last_error": redact_sensitive_text(error),
        "stored_measurements": total,
        "sampling_interval_seconds": 10,
        "retry_policy": {"attempts": 3, "backoff_seconds": [0.5, 1.0]},
        "note": "Process uptime is measured only from the current monitoring session; historical availability is derived from persisted checks."
    }


@app.get("/api/stats")
def stats():
    with connect_db() as db:
        totals = db.execute("""
            SELECT
                COUNT(*) AS total_checks,
                SUM(CASE WHEN online=1 THEN 1 ELSE 0 END) AS successful,
                SUM(CASE WHEN online=0 THEN 1 ELSE 0 END) AS failed
            FROM measurements
        """).fetchone()
        rows = db.execute("""
            SELECT online, latency_ms FROM measurements
            ORDER BY id DESC LIMIT 500
        """).fetchall()

    successful_sample = [r for r in rows if r["online"]]
    values = sorted(
        r["latency_ms"] for r in successful_sample
        if r["latency_ms"] is not None
    )

    p95 = None
    median = None
    average = None

    if values:
        p95 = values[max(0, int(len(values) * 0.95 + 0.999999)-1)]
        median = round(statistics.median(values), 2)
        average = round(statistics.mean(values), 2)

    return {
        "total_checks": int(totals["total_checks"] or 0),
        "successful": int(totals["successful"] or 0),
        "failed": int(totals["failed"] or 0),
        "latency_sample_size": len(rows),
        "latency_window": "Latest 500 checks",
        "average_ms": average,
        "median_ms": median,
        "p95_ms": p95
    }


@app.get("/api/block-times")
def block_time_stats():
    with connect_db() as db:
        rows = db.execute("""
            SELECT bt.interval_seconds, bt.to_block, e.name AS endpoint_name
            FROM block_times bt JOIN endpoints e ON e.id=bt.endpoint_id
            ORDER BY bt.id DESC LIMIT 500
        """).fetchall()
    values = sorted(float(row["interval_seconds"]) for row in rows)
    if not values:
        return {"samples": 0, "average_seconds": None, "median_seconds": None,
                "p95_seconds": None, "delayed_blocks": 0, "target_seconds": 10.0}
    p95 = values[max(0, int(len(values) * 0.95 + 0.999999) - 1)]
    return {"samples": len(values),
            "average_seconds": round(statistics.mean(values), 2),
            "median_seconds": round(statistics.median(values), 2),
            "p95_seconds": round(p95, 2),
            "delayed_blocks": sum(1 for value in values if value > 10),
            "target_seconds": 10.0}


@app.get("/api/finality")
def finality_stats():
    with connect_db() as db:
        latest = db.execute("""SELECT f.*, e.name AS endpoint_name
            FROM finality_observations f JOIN endpoints e ON e.id=f.endpoint_id
            ORDER BY f.id DESC LIMIT 1""").fetchone()
        samples = db.execute("SELECT COUNT(*) AS n FROM finality_observations").fetchone()["n"]
        history = db.execute("""SELECT lag_blocks, lag_seconds FROM finality_observations
            ORDER BY id DESC LIMIT 100""").fetchall()
    if not latest:
        return {"supported": None, "samples": samples, "message": "Waiting for first finalized-head sample"}
    lag_values = [r["lag_seconds"] for r in history if r["lag_seconds"] is not None]
    return {
        "supported": True,
        "samples": samples,
        "endpoint_name": latest["endpoint_name"],
        "observed_at": latest["observed_at"],
        "latest_height": latest["latest_height"],
        "finalized_height": latest["finalized_height"],
        "lag_blocks": latest["lag_blocks"],
        "lag_seconds": latest["lag_seconds"],
        "average_lag_seconds": round(statistics.mean(lag_values), 2) if lag_values else None,
        "max_lag_seconds": round(max(lag_values), 2) if lag_values else None
    }


@app.get("/api/intelligence")
def intelligence():
    """Return bounded histories and transparent rule-based anomaly flags."""
    with connect_db() as db:
        blocks = db.execute("""SELECT measured_at, from_block, to_block, interval_seconds
            FROM block_times ORDER BY id DESC LIMIT 120""").fetchall()
        finality = db.execute("""SELECT observed_at, latest_height, finalized_height,
            lag_blocks, lag_seconds FROM finality_observations
            ORDER BY id DESC LIMIT 120""").fetchall()
        rpc = db.execute("""SELECT checked_at, online, latency_ms FROM measurements
            ORDER BY id DESC LIMIT 120""").fetchall()
    blocks = list(reversed([dict(r) for r in blocks]))
    finality = list(reversed([dict(r) for r in finality]))
    rpc = list(reversed([dict(r) for r in rpc]))
    anomalies = []
    for r in blocks:
        if r["interval_seconds"] > 20:
            anomalies.append({"type":"block_interval", "severity":"warning",
                "timestamp":r["measured_at"], "message":f"Block interval {r['interval_seconds']:.0f}s exceeded 20s (blocks {r['from_block']} → {r['to_block']})."})
    for r in finality:
        if r["lag_blocks"] >= 5:
            anomalies.append({"type":"finality_lag", "severity":"warning",
                "timestamp":r["observed_at"], "message":f"Finality lag reached {r['lag_blocks']} blocks."})
        if r["lag_seconds"] is not None and r["lag_seconds"] >= 40:
            anomalies.append({"type":"timestamp_gap", "severity":"warning",
                "timestamp":r["observed_at"], "message":f"Latest/finalized timestamp gap reached {r['lag_seconds']:.0f}s; this is not wall-clock finalization time."})
    latency_values = [float(r["latency_ms"]) for r in rpc
                      if r["online"] and r["latency_ms"] is not None]
    latency_baseline = statistics.median(latency_values) if latency_values else None
    latency_warning = max(500.0, latency_baseline * 2.5) if latency_baseline is not None else 500.0
    for r in rpc:
        if not r["online"]:
            anomalies.append({"type":"rpc_failure", "severity":"error",
                "timestamp":r["checked_at"], "message":"RPC check failed."})
        elif r["latency_ms"] is not None and r["latency_ms"] >= latency_warning:
            anomalies.append({"type":"rpc_latency_spike", "severity":"warning",
                "timestamp":r["checked_at"], "message":f"RPC latency {r['latency_ms']:.1f}ms exceeded the adaptive warning threshold of {latency_warning:.1f}ms (2.5× recent median, minimum 500ms)."})
    latest_rpc = list(reversed(rpc))
    failure_streak = 0
    for sample in latest_rpc:
        if not sample["online"]:
            failure_streak += 1
        else:
            failure_streak = 0
    if failure_streak >= 3:
        anomalies.append({"type":"rpc_failure_streak", "severity":"critical",
            "timestamp":latest_rpc[-1]["checked_at"],
            "message":f"{failure_streak} consecutive RPC checks have failed."})
    anomalies.sort(key=lambda x:x["timestamp"], reverse=True)
    return {"block_history":blocks, "finality_history":finality,
            "anomalies":anomalies[:50], "rules":{
                "block_interval_warning_seconds":20,
                "finality_lag_warning_blocks":5,
                "timestamp_gap_warning_seconds":40,
                "rpc_latency_warning_ms":round(latency_warning, 1),
                "rpc_latency_rule":"max(500ms, 2.5 × recent median of successful checks)",
                "rpc_failure_streak_critical_checks":3}}



@app.get("/api/events")
def network_events():
    """Build a recent event timeline from persisted observations; no synthetic samples are created."""
    global events_cache_payload, events_cache_at
    cache_now = time.monotonic()
    with events_cache_lock:
        if events_cache_payload is not None and cache_now - events_cache_at < EVENTS_CACHE_TTL_SECONDS:
            return events_cache_payload
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=24)

    with connect_db() as db:
        measurements = db.execute("""SELECT m.id, m.endpoint_id, m.checked_at, m.online,
                m.latency_ms, COALESCE(e.name, 'RPC endpoint') AS endpoint_name
            FROM measurements m LEFT JOIN endpoints e ON e.id=m.endpoint_id
            ORDER BY m.id DESC LIMIT 10000""").fetchall()
        blocks = db.execute("""SELECT bt.id, bt.measured_at, bt.from_block, bt.to_block,
                bt.interval_seconds, COALESCE(e.name, 'RPC endpoint') AS endpoint_name
            FROM block_times bt LEFT JOIN endpoints e ON e.id=bt.endpoint_id
            ORDER BY bt.id DESC LIMIT 10000""").fetchall()
        finality = db.execute("""SELECT f.id, f.endpoint_id, f.observed_at, f.latest_height, f.finalized_height,
                f.lag_blocks, f.lag_seconds, COALESCE(e.name, 'RPC endpoint') AS endpoint_name
            FROM finality_observations f LEFT JOIN endpoints e ON e.id=f.endpoint_id
            ORDER BY f.id DESC LIMIT 10000""").fetchall()

    measurements = list(reversed([dict(row) for row in measurements]))
    blocks = list(reversed([dict(row) for row in blocks]))
    finality = list(reversed([dict(row) for row in finality]))
    events = []
    event_index = {}

    def parse_event_time(value):
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            return datetime.min.replace(tzinfo=timezone.utc)

    def add_event(event_id, timestamp, category, severity, status, title, description):
        if parse_event_time(timestamp) < cutoff:
            return
        item = {
            "id": str(event_id),
            "timestamp": timestamp,
            "category": category,
            "severity": severity,
            "status": status,
            "title": title,
            "description": description,
        }
        events.append(item)
        event_index[str(event_id)] = item

    def resolve_event(event_id):
        item = event_index.get(str(event_id))
        if item:
            item["severity"] = "resolved"
            item["status"] = "resolved"

    def elapsed_label(start, end):
        seconds = max(0, int((parse_event_time(end) - parse_event_time(start)).total_seconds()))
        if seconds < 60:
            return f"{seconds}s"
        minutes, remainder = divmod(seconds, 60)
        if minutes < 60:
            return f"{minutes}m {remainder}s"
        hours, minutes = divmod(minutes, 60)
        return f"{hours}h {minutes}m"

    # Reuse the dashboard's adaptive latency rule.
    recent_success = [
        float(row["latency_ms"]) for row in reversed(measurements)
        if row["online"] and row["latency_ms"] is not None
    ][:120]
    latency_baseline = statistics.median(recent_success) if recent_success else None
    latency_threshold = max(500.0, latency_baseline * 2.5) if latency_baseline is not None else 500.0

    rpc_state = {}
    for row in measurements:
        endpoint_id = row["endpoint_id"]
        state = rpc_state.setdefault(endpoint_id, {
            "failed": None, "failure_started": None, "failure_event_id": None,
            "latency_high": None, "latency_event_id": None
        })
        timestamp = row["checked_at"]
        endpoint_name = row["endpoint_name"]
        failed = not bool(row["online"])

        if failed and state["failed"] is not True:
            add_event(
                f"rpc-down-{row['id']}", timestamp, "RPC", "error", "active",
                "RPC became unavailable",
                f"{endpoint_name} failed its RPC health check."
            )
            state["failure_started"] = timestamp
            state["failure_event_id"] = f"rpc-down-{row['id']}"
        elif not failed and state["failed"] is True:
            duration = elapsed_label(state["failure_started"], timestamp) if state["failure_started"] else "unknown"
            resolve_event(state.get("failure_event_id"))
            add_event(
                f"rpc-up-{row['id']}", timestamp, "RPC", "resolved", "resolved",
                "RPC recovered",
                f"{endpoint_name} responded successfully again. Observed outage window: {duration}."
            )
            state["failure_started"] = None
            state["failure_event_id"] = None
        state["failed"] = failed

        latency = row["latency_ms"]
        high_latency = bool(
            not failed and latency is not None and float(latency) >= latency_threshold
        )
        if high_latency and state["latency_high"] is not True:
            state["latency_event_id"] = f"latency-high-{row['id']}"
            add_event(
                state["latency_event_id"], timestamp, "LATENCY", "warning", "active",
                "RPC latency spike detected",
                f"{endpoint_name} latency reached {float(latency):.1f} ms; adaptive warning threshold is {latency_threshold:.1f} ms."
            )
        elif not high_latency and state["latency_high"] is True and not failed:
            resolve_event(state.get("latency_event_id"))
            add_event(
                f"latency-normal-{row['id']}", timestamp, "LATENCY", "resolved", "resolved",
                "RPC latency normalized",
                f"{endpoint_name} latency returned below the {latency_threshold:.1f} ms warning threshold."
            )
            state["latency_event_id"] = None
        if not failed:
            state["latency_high"] = high_latency

    for row in blocks:
        interval = float(row["interval_seconds"])
        if interval > 20:
            add_event(
                f"block-slow-{row['id']}", row["measured_at"], "BLOCK PRODUCTION", "warning", "observed",
                "Slow block interval observed",
                f"{row['endpoint_name']} recorded {interval:.2f}s between blocks {row['from_block']} and {row['to_block']} (warning threshold: 20s)."
            )

    finality_state = {}
    for row in finality:
        endpoint_id = row["endpoint_id"]
        state = finality_state.setdefault(endpoint_id, {
            "lag_high": None, "lag_event_id": None,
            "gap_high": None, "gap_event_id": None
        })
        timestamp = row["observed_at"]
        lag_high = int(row["lag_blocks"]) >= 5
        gap = row["lag_seconds"]
        gap_high = gap is not None and float(gap) >= 40

        if lag_high and state["lag_high"] is not True:
            state["lag_event_id"] = f"finality-lag-high-{row['id']}"
            add_event(
                state["lag_event_id"], timestamp, "FINALITY", "warning", "active",
                "Finality lag elevated",
                f"{row['endpoint_name']} reported {row['lag_blocks']} blocks between latest and finalized heads (warning threshold: 5 blocks)."
            )
        elif not lag_high and state["lag_high"] is True:
            resolve_event(state.get("lag_event_id"))
            add_event(
                f"finality-lag-normal-{row['id']}", timestamp, "FINALITY", "resolved", "resolved",
                "Finality lag returned to normal",
                f"{row['endpoint_name']} reported fewer than 5 blocks between latest and finalized heads."
            )
        if not lag_high:
            state["lag_event_id"] = None
        state["lag_high"] = lag_high

        if gap_high and state["gap_high"] is not True:
            state["gap_event_id"] = f"timestamp-gap-high-{row['id']}"
            add_event(
                state["gap_event_id"], timestamp, "FINALITY", "warning", "active",
                "Finalized timestamp gap elevated",
                f"{row['endpoint_name']} reported a {float(gap):.1f}s on-chain timestamp gap (warning threshold: 40s; not wall-clock finalization time)."
            )
        elif not gap_high and state["gap_high"] is True:
            resolve_event(state.get("gap_event_id"))
            add_event(
                f"timestamp-gap-normal-{row['id']}", timestamp, "FINALITY", "resolved", "resolved",
                "Finalized timestamp gap returned to normal",
                f"{row['endpoint_name']} reported an on-chain timestamp gap below 40s."
            )
        if not gap_high:
            state["gap_event_id"] = None
        state["gap_high"] = gap_high

    events.sort(key=lambda item: parse_event_time(item["timestamp"]), reverse=True)
    total_events = len(events)
    active_count = sum(1 for item in events if item["status"] == "active")
    events = events[:50]
    payload = {
        "generated_at": now.isoformat(),
        "window_hours": 24,
        "events": events,
        "total_events": total_events,
        "displayed_events": len(events),
        "has_more": total_events > len(events),
        "active_incidents": active_count,
        "note": "Events are derived from persisted RPC, block and finality observations. The timeline does not fabricate samples; it shows threshold crossings and observed recoveries."
    }
    with events_cache_lock:
        events_cache_payload = payload
        events_cache_at = time.monotonic()
    return payload


@app.get("/api/health-score")
def network_health_score():
    """Explainable 0-100 score from recent RPC, latency, block and finality samples."""
    with connect_db() as db:
        checks = db.execute("""SELECT online, latency_ms FROM measurements
            ORDER BY id DESC LIMIT 100""").fetchall()
        blocks = db.execute("""SELECT interval_seconds FROM block_times
            ORDER BY id DESC LIMIT 100""").fetchall()
        finals = db.execute("""SELECT lag_blocks, lag_seconds FROM finality_observations
            ORDER BY id DESC LIMIT 100""").fetchall()

    components = {}
    weights = {"rpc_availability": 35, "rpc_latency": 20,
               "block_production": 25, "finality": 20}

    if checks:
        successful = [x for x in checks if x["online"] and x["latency_ms"] is not None]
        components["rpc_availability"] = {
            "score": round(len(successful) / len(checks) * 100, 1),
            "weight": weights["rpc_availability"],
            "samples": len(checks),
            "detail": f'{len(successful)} of {len(checks)} recent RPC checks succeeded.'
        }
        if successful:
            avg_latency = statistics.mean(float(x["latency_ms"]) for x in successful)
            if avg_latency <= 200:
                latency_score = 100.0
            elif avg_latency <= 500:
                latency_score = 100 - (avg_latency - 200) * (30 / 300)
            elif avg_latency <= 1000:
                latency_score = 70 - (avg_latency - 500) * (40 / 500)
            else:
                latency_score = max(0.0, 30 - (avg_latency - 1000) * (30 / 1000))
            components["rpc_latency"] = {
                "score": round(max(0.0, min(100.0, latency_score)), 1),
                "weight": weights["rpc_latency"],
                "samples": len(successful),
                "detail": f"Average successful-check latency: {avg_latency:.1f} ms."
            }

    if blocks:
        intervals = [float(x["interval_seconds"]) for x in blocks]
        average_interval = statistics.mean(intervals)
        delayed_share = sum(1 for x in intervals if x > 20) / len(intervals)
        block_score = max(0.0, min(100.0,
            100 - max(0.0, average_interval - 10) * 8 - delayed_share * 40))
        components["block_production"] = {
            "score": round(block_score, 1),
            "weight": weights["block_production"],
            "samples": len(intervals),
            "detail": f"Average interval: {average_interval:.2f} s; {sum(1 for x in intervals if x > 20)} intervals exceeded 20 s."
        }

    if finals:
        latest = finals[0]
        avg_gap_values = [float(x["lag_seconds"]) for x in finals if x["lag_seconds"] is not None]
        avg_lag = statistics.mean(int(x["lag_blocks"]) for x in finals)
        if avg_lag <= 1:
            lag_score = 100.0
        elif avg_lag <= 2:
            lag_score = 90.0 - (avg_lag - 1) * 10
        elif avg_lag <= 5:
            lag_score = 80.0 - (avg_lag - 2) * (50 / 3)
        else:
            lag_score = max(0.0, 30.0 - (avg_lag - 5) * 6)
        gap_score = None
        if avg_gap_values:
            avg_gap = statistics.mean(avg_gap_values)
            if avg_gap <= 10:
                gap_score = 100.0
            elif avg_gap <= 20:
                gap_score = 100 - (avg_gap - 10) * 1.5
            elif avg_gap <= 40:
                gap_score = 85 - (avg_gap - 20) * 2
            else:
                gap_score = max(0.0, 45 - (avg_gap - 40) * 1.125)
        finality_score = 0.7 * lag_score + 0.3 * gap_score if gap_score is not None else lag_score
        components["finality"] = {
            "score": round(max(0.0, min(100.0, finality_score)), 1),
            "weight": weights["finality"],
            "samples": len(finals),
            "detail": f"Average lag: {avg_lag:.2f} blocks; latest lag: {latest['lag_blocks']} blocks."
                       + (f" Average timestamp gap: {statistics.mean(avg_gap_values):.1f} s." if avg_gap_values else "")
        }

    available_weight = sum(weights[k] for k in components)
    if not components or available_weight == 0:
        return {"score": None, "status": "INSUFFICIENT DATA", "components": components,
                "method": "Weighted average of available component scores; missing components are excluded."}

    score = round(sum(components[k]["score"] * weights[k] for k in components) / available_weight)
    status = "EXCELLENT" if score >= 90 else "HEALTHY" if score >= 75 else "DEGRADED" if score >= 50 else "CRITICAL"
    return {
        "score": score,
        "status": status,
        "components": components,
        "available_weight_percent": round(available_weight / 100 * 100, 1),
        "method": "Weighted average of available component scores. RPC availability 35%, RPC latency 20%, block production 25%, finality 20%; weights are renormalized when a component has no samples.",
        "window": "latest up to 100 samples per measurement type",
        "caveat": "Heuristic observability indicator, not an official QMS score or protocol-level diagnosis. Finality timestamp gap is an on-chain timestamp difference, not wall-clock finalization duration."
    }


def persist_health_score_snapshot():
    """Persist one score per successful monitoring cycle, not per browser refresh."""
    health = network_health_score()
    if health.get("score") is None:
        return
    with connect_db() as db:
        db.execute("""INSERT INTO health_score_snapshots (recorded_at, score, status)
            VALUES (?, ?, ?)""", (utc_now(), health["score"], health["status"]))
        db.commit()


@app.get("/api/health-score/history")
def health_score_history():
    """Return the last 24 hours of persisted scores and compare with the prior 24 hours."""
    now = datetime.now(timezone.utc)
    current_start = (now - timedelta(hours=24)).isoformat()
    previous_start = (now - timedelta(hours=48)).isoformat()
    with connect_db() as db:
        current = db.execute("""SELECT recorded_at, score, status
            FROM health_score_snapshots WHERE recorded_at >= ?
            ORDER BY id""", (current_start,)).fetchall()
        previous = db.execute("""SELECT score FROM health_score_snapshots
            WHERE recorded_at >= ? AND recorded_at < ? ORDER BY id""",
            (previous_start, current_start)).fetchall()
    current_scores = [int(row["score"]) for row in current]
    previous_scores = [int(row["score"]) for row in previous]
    average = round(statistics.mean(current_scores), 1) if current_scores else None
    previous_average = round(statistics.mean(previous_scores), 1) if previous_scores else None
    change = round(average - previous_average, 1) if average is not None and previous_average is not None else None
    return {
        "generated_at": now.isoformat(),
        "window": "last 24 hours",
        "history": [dict(row) for row in current],
        "samples": len(current_scores),
        "average": average,
        "minimum": min(current_scores) if current_scores else None,
        "maximum": max(current_scores) if current_scores else None,
        "previous_24h_average": previous_average,
        "change_vs_previous_24h": change,
        "previous_24h_samples": len(previous_scores),
        "note": "Scores are persisted once per successful monitoring cycle (nominally every 10 seconds). Historical data begins after this feature is deployed; no past scores are reconstructed."
    }


@app.get("/api/history")
def historical_comparison():
    """Compare the latest 60-minute window with the preceding 60 minutes."""
    now = datetime.now(timezone.utc)
    current_start = (now - timedelta(hours=1)).isoformat()
    previous_start = (now - timedelta(hours=2)).isoformat()
    with connect_db() as db:
        latency_history = db.execute("""SELECT checked_at, latency_ms FROM measurements
            WHERE online=1 AND latency_ms IS NOT NULL ORDER BY id DESC LIMIT 120""").fetchall()
        current_rpc = db.execute("""SELECT latency_ms FROM measurements
            WHERE online=1 AND latency_ms IS NOT NULL AND checked_at >= ?""", (current_start,)).fetchall()
        previous_rpc = db.execute("""SELECT latency_ms FROM measurements
            WHERE online=1 AND latency_ms IS NOT NULL AND checked_at >= ? AND checked_at < ?""",
            (previous_start, current_start)).fetchall()
        current_blocks = db.execute("SELECT interval_seconds FROM block_times WHERE measured_at >= ?", (current_start,)).fetchall()
        previous_blocks = db.execute("SELECT interval_seconds FROM block_times WHERE measured_at >= ? AND measured_at < ?",
            (previous_start, current_start)).fetchall()
    latency_history = list(reversed([dict(r) for r in latency_history]))
    def compare(current, previous, key):
        a = [float(row[key]) for row in current if row[key] is not None]
        b = [float(row[key]) for row in previous if row[key] is not None]
        avg_a = round(statistics.mean(a), 2) if a else None
        avg_b = round(statistics.mean(b), 2) if b else None
        change = round((avg_a - avg_b) / avg_b * 100, 1) if avg_a is not None and avg_b not in (None, 0) else None
        return {"current_average": avg_a, "previous_average": avg_b, "change_percent": change,
                "current_samples": len(a), "previous_samples": len(b)}
    return {"generated_at": now.isoformat(), "window_minutes": 60,
        "latency_history": latency_history,
        "latency_comparison": compare(current_rpc, previous_rpc, "latency_ms"),
        "block_interval_comparison": compare(current_blocks, previous_blocks, "interval_seconds")}

@app.get("/api/report")
def network_health_report():
    """A reproducible snapshot report; thresholds are heuristic, not protocol verdicts."""
    with connect_db() as db:
        checks = db.execute("SELECT online, latency_ms FROM measurements ORDER BY id DESC LIMIT 500").fetchall()
        blocks = db.execute("SELECT interval_seconds FROM block_times ORDER BY id DESC LIMIT 500").fetchall()
        finals = db.execute("SELECT lag_blocks, lag_seconds FROM finality_observations ORDER BY id DESC LIMIT 500").fetchall()
    good = [r["latency_ms"] for r in checks if r["online"] and r["latency_ms"] is not None]
    intervals = [float(r["interval_seconds"]) for r in blocks]
    gaps = [float(r["lag_seconds"]) for r in finals if r["lag_seconds"] is not None]
    ordered = sorted(good)
    p95 = ordered[max(0, int(len(ordered)*.95 + .999999)-1)] if ordered else None
    return {"generated_at":datetime.now(timezone.utc).isoformat(),
        "window":"latest up to 500 records per measurement type",
        "rpc":{"checks":len(checks),"successful":sum(1 for r in checks if r["online"]),
               "failed":sum(1 for r in checks if not r["online"]),
               "average_latency_ms":round(statistics.mean(good),2) if good else None,
               "p95_latency_ms":round(p95,2) if p95 is not None else None},
        "block_production":{"samples":len(intervals),
            "average_interval_seconds":round(statistics.mean(intervals),2) if intervals else None,
            "over_10_seconds":sum(1 for x in intervals if x>10),
            "over_20_seconds":sum(1 for x in intervals if x>20)},
        "finality":{"samples":len(finals),
            "latest_lag_blocks":finals[-1]["lag_blocks"] if finals else None,
            "average_timestamp_gap_seconds":round(statistics.mean(gaps),2) if gaps else None,
            "max_timestamp_gap_seconds":max(gaps) if gaps else None,
            "interpretation":"Timestamp gap is the difference between latest and finalized on-chain timestamps, not measured wall-clock finalization duration."}}


@app.get("/api/integrity")
def data_integrity():
    """Read-only integrity checks. Unobserved block heights are not labelled missing."""
    with connect_db() as db:
        duplicate_rpc = db.execute("""SELECT COUNT(*) FROM (
            SELECT endpoint_id, checked_at, COUNT(*) n FROM measurements
            GROUP BY endpoint_id, checked_at HAVING COUNT(*) > 1)""").fetchone()[0]
        duplicate_blocks = db.execute("""SELECT COUNT(*) FROM (
            SELECT endpoint_id, block_height, COUNT(*) n FROM block_observations
            GROUP BY endpoint_id, block_height HAVING COUNT(*) > 1)""").fetchone()[0]
        duplicate_intervals = db.execute("""SELECT COUNT(*) FROM (
            SELECT endpoint_id, to_block, COUNT(*) n FROM block_times
            GROUP BY endpoint_id, to_block HAVING COUNT(*) > 1)""").fetchone()[0]
        invalid_intervals = db.execute("SELECT COUNT(*) FROM block_times WHERE interval_seconds <= 0").fetchone()[0]
        orphan_measurements = db.execute("""SELECT COUNT(*) FROM measurements m
            LEFT JOIN endpoints e ON e.id=m.endpoint_id WHERE e.id IS NULL""").fetchone()[0]
        orphan_blocks = db.execute("""SELECT COUNT(*) FROM block_observations b
            LEFT JOIN endpoints e ON e.id=b.endpoint_id WHERE e.id IS NULL""").fetchone()[0]
        timestamp_regressions = db.execute("""SELECT COUNT(*) FROM (
            SELECT endpoint_id, block_height, block_timestamp,
            LAG(block_timestamp) OVER (PARTITION BY endpoint_id ORDER BY block_height) prev_ts
            FROM block_observations) WHERE prev_ts IS NOT NULL AND block_timestamp <= prev_ts""").fetchone()[0]
        skipped_heights = db.execute("""SELECT COUNT(*) FROM (
            SELECT endpoint_id, block_height,
            LAG(block_height) OVER (PARTITION BY endpoint_id ORDER BY block_height) prev_height
            FROM block_observations) WHERE prev_height IS NOT NULL AND block_height > prev_height + 1""").fetchone()[0]
        totals = {
            "rpc_measurements": db.execute("SELECT COUNT(*) FROM measurements").fetchone()[0],
            "block_observations": db.execute("SELECT COUNT(*) FROM block_observations").fetchone()[0],
            "block_intervals": db.execute("SELECT COUNT(*) FROM block_times").fetchone()[0],
            "finality_observations": db.execute("SELECT COUNT(*) FROM finality_observations").fetchone()[0]
        }
    checks = [
        {"name":"Duplicate RPC checks", "count":duplicate_rpc, "status":"warning" if duplicate_rpc else "pass"},
        {"name":"Duplicate block observations", "count":duplicate_blocks, "status":"warning" if duplicate_blocks else "pass"},
        {"name":"Duplicate block intervals", "count":duplicate_intervals, "status":"warning" if duplicate_intervals else "pass"},
        {"name":"Non-positive block intervals", "count":invalid_intervals, "status":"error" if invalid_intervals else "pass"},
        {"name":"Block timestamp regressions", "count":timestamp_regressions, "status":"error" if timestamp_regressions else "pass"},
        {"name":"Orphan RPC measurements", "count":orphan_measurements, "status":"error" if orphan_measurements else "pass"},
        {"name":"Orphan block observations", "count":orphan_blocks, "status":"error" if orphan_blocks else "pass"},
        {"name":"Gaps between observed block heights", "count":skipped_heights, "status":"info" if skipped_heights else "pass",
         "note":"These are unobserved heights between sampled blocks, not proof that blocks are missing from the chain."}
    ]
    return {"generated_at":datetime.now(timezone.utc).isoformat(), "totals":totals,
            "checks":checks,
            "summary":"Read-only checks on locally stored records. Sampling gaps are not treated as missing chain blocks."}


@app.get("/api/export")
def export_csv():
    """Export RPC checks and block-time evidence in one auditable CSV."""
    output = io.StringIO()
    writer = SafeCSVWriter(csv.writer(output))
    writer.writerow([
        "Record type", "Endpoint ID", "Endpoint name", "Timestamp",
        "Online", "Latency ms", "Block height", "Chain ID", "Error",
        "From block", "To block", "Block timestamp (Unix)",
        "Block interval seconds", "Observed at", "Latest height",
        "Finalized height", "Finality lag blocks", "Finality lag seconds"
    ])

    with connect_db() as db:
        measurements = db.execute("""
            SELECT m.endpoint_id, e.name AS endpoint_name, m.checked_at,
                   m.online, m.latency_ms, m.block_height, m.chain_id, m.error
            FROM measurements m
            LEFT JOIN endpoints e ON e.id=m.endpoint_id
            ORDER BY m.id DESC LIMIT 10000
        """).fetchall()
        observations = db.execute("""
            SELECT b.endpoint_id, e.name AS endpoint_name, b.block_height,
                   b.block_timestamp, b.observed_at
            FROM block_observations b
            LEFT JOIN endpoints e ON e.id=b.endpoint_id
            ORDER BY b.id DESC LIMIT 10000
        """).fetchall()
        finality_rows = db.execute("""SELECT f.*, e.name AS endpoint_name
            FROM finality_observations f LEFT JOIN endpoints e ON e.id=f.endpoint_id
            ORDER BY f.id DESC LIMIT 10000""").fetchall()
        intervals = db.execute("""
            SELECT bt.endpoint_id, e.name AS endpoint_name, bt.from_block,
                   bt.to_block, bt.interval_seconds, bt.measured_at
            FROM block_times bt
            LEFT JOIN endpoints e ON e.id=bt.endpoint_id
            ORDER BY bt.id DESC LIMIT 10000
        """).fetchall()

    for row in measurements:
        writer.writerow([
            "rpc_check", row["endpoint_id"], row["endpoint_name"],
            row["checked_at"], row["online"], row["latency_ms"],
            row["block_height"], row["chain_id"], redact_sensitive_text(row["error"]),
            "", "", "", "", "", "", "", ""
        ])

    for row in observations:
        writer.writerow([
            "block_observation", row["endpoint_id"], row["endpoint_name"],
            "", "", "", row["block_height"], "", "", "", "",
            row["block_timestamp"], "", row["observed_at"], "", "", "", ""
        ])

    for row in intervals:
        writer.writerow([
            "block_interval", row["endpoint_id"], row["endpoint_name"],
            row["measured_at"], "", "", "", "", "",
            row["from_block"], row["to_block"], "",
            row["interval_seconds"], row["measured_at"], "", "", "", ""
        ])

    for row in finality_rows:
        writer.writerow([
            "finality_snapshot", row["endpoint_id"], row["endpoint_name"],
            row["observed_at"], "", "", "", "", "", "", "", "", "",
            row["observed_at"], row["latest_height"], row["finalized_height"],
            row["lag_blocks"], row["lag_seconds"]
        ])

    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition":
                 "attachment; filename=qms_pulse_full_export.csv"}
    )


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='15' fill='%23292a27'/%3E%3Cpath d='M8 34h12l7-16 10 29 8-17h11' fill='none' stroke='%23b6cfbd' stroke-width='4' stroke-linecap='round' stroke-linejoin='round'/%3E%3Ccircle cx='56' cy='30' r='3' fill='%239fc2b5'/%3E%3C/svg%3E">
<meta name="theme-color" content="#292a27">
<title>QMS Pulse</title>
<script>
(()=>{try{const saved=localStorage.getItem('qms-pulse-theme-v2');document.documentElement.dataset.theme=saved==='dark'?'dark':'light';}catch(e){document.documentElement.dataset.theme='light';}})();
</script>
<style>
:root{--bg:#e8e8e3;--surface:#f3f2ed;--ink:#292a27;--muted:#73736d;--line:#d8d8d0;--soft:#e3e3dc;--good:#28734f;--bad:#a83227;--chart-grid:#c9d4cb;--chart-axis:#46564b;--chart-series:#216b43}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font-family:Inter,Arial,sans-serif}
main{max-width:1180px;margin:auto;padding:34px 28px 60px}header{display:flex;justify-content:space-between;align-items:center;gap:18px;border-bottom:1px solid var(--line);padding-bottom:24px}
.logo{font-size:27px;font-weight:800;letter-spacing:1.5px}.logo span{font-weight:400}.muted{color:var(--muted);font-size:13px;margin-top:7px}
.pill{border:1px solid var(--line);border-radius:999px;padding:8px 12px;font-size:12px;color:var(--muted);background:var(--surface)}
.section{font-size:10px;font-weight:750;letter-spacing:1.55px;color:#77766e;margin:25px 0 9px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:16px;box-shadow:0 2px 8px rgba(48,42,30,.035)}
.actions{display:flex;align-items:center;flex-wrap:wrap;gap:8px}.status{margin-right:auto;color:var(--muted);font-size:13px}
button,.export{border:1px solid var(--ink);border-radius:7px;padding:10px 14px;background:var(--ink);color:#fff;font-weight:650;cursor:pointer;text-decoration:none;font-size:13px}
button.secondary,.export{background:#eeeeea;color:var(--ink);border-color:#d8d8d0}button.danger{background:#fff;color:var(--bad);border-color:#e5c7c4}
.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.metric{min-height:112px}.label{font-size:10px;letter-spacing:1.3px;color:var(--muted);font-weight:700}.value{font-size:27px;font-weight:750;letter-spacing:-.6px;margin-top:17px}.sub{font-size:11px;color:var(--muted);margin-top:5px}
.form{display:grid;grid-template-columns:1fr 2fr auto;gap:8px;margin-bottom:10px}input{background:#f0f0eb;border:1px solid var(--line);border-radius:7px;padding:11px;color:var(--ink);min-width:0}
.endpoint{display:flex;justify-content:space-between;align-items:center;gap:12px;border-top:1px solid var(--line);padding:15px 0}.endpoint small{display:block;color:var(--muted);margin-top:6px;overflow-wrap:anywhere}.good{color:var(--good)}.bad{color:var(--bad)}
.note{font-size:12px;color:var(--muted);line-height:1.6}.two{display:grid;grid-template-columns:1fr 1fr;gap:12px}.history-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
#anomalies{max-height:190px;overflow:auto;padding-right:6px}
#integrity,#report{max-height:170px;overflow:auto;background:#e7e7e1;border:1px solid var(--line);border-radius:8px;padding:10px 12px;font-size:11px;line-height:1.45;margin-top:10px!important}
#anomalies>div{padding:7px 0!important}
.card .actions .status{font-size:12px}
body{background:var(--bg)}
.pill{background:var(--surface)}
.auth-dialog{background:var(--surface)}
.auth-dialog input{background:#eee8da}
.auth-backdrop{position:fixed;inset:0;background:rgba(12,18,20,.58);display:none;align-items:center;justify-content:center;padding:20px;z-index:9999}
.auth-backdrop.open{display:flex}.auth-dialog{width:min(100%,390px);background:#f3f2ed;border:1px solid var(--line);border-radius:14px;padding:24px;box-shadow:0 20px 70px rgba(0,0,0,.22)}
.auth-dialog h2{font-size:19px;margin:0 0 7px}.auth-dialog p{font-size:13px;color:var(--muted);line-height:1.5;margin:0 0 18px}
.auth-dialog label{display:block;font-size:12px;font-weight:700;color:#50565c;margin:12px 0 6px}
.auth-dialog input{width:100%;font-size:14px}.auth-error{display:none;background:#fff1f0;border:1px solid #f2c5c1;color:#a32118;padding:10px 12px;border-radius:7px;font-size:12px;margin:12px 0}
.auth-error.show{display:block}.auth-actions{display:flex;justify-content:flex-end;gap:8px;margin-top:20px}
*{scrollbar-color:#c4c5bf #e7e7e1;scrollbar-width:thin}*::-webkit-scrollbar{width:9px;height:9px}*::-webkit-scrollbar-track{background:#e7e7e1;border-radius:8px}*::-webkit-scrollbar-thumb{background:#c4c5bf;border:2px solid #e7e7e1;border-radius:8px}*::-webkit-scrollbar-thumb:hover{background:#aeb0a9}
@media(max-width:900px){.history-grid{grid-template-columns:1fr 1fr}}
@media(max-width:760px){main{padding:22px 15px 40px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.two,.history-grid{grid-template-columns:1fr}.form{grid-template-columns:1fr}header{align-items:flex-start;flex-direction:column}}
@media(max-width:420px){.grid{grid-template-columns:1fr}.value{font-size:24px}}
/* QMS Pulse masthead refresh */
.masthead{display:flex;justify-content:space-between;align-items:center;gap:28px;padding:4px 0 27px;margin-bottom:2px;border-bottom:1px solid var(--line)}
.brand-lockup{display:flex;align-items:center;gap:15px;min-width:0}
.brand-mark{width:54px;height:54px;flex:0 0 54px;display:grid;place-items:center;background:#292a27;color:#f3f2ed;border-radius:13px;box-shadow:0 5px 14px rgba(41,42,39,.10)}
.brand-mark svg{width:37px;height:37px}
.brand-copy{min-width:0}
.brand-eyebrow{font-size:9px;font-weight:800;letter-spacing:2px;color:#7a7a72;margin-bottom:5px}
.brand-title{display:flex;align-items:baseline;gap:9px;font-size:34px;line-height:1;font-weight:850;letter-spacing:-1.25px;color:var(--ink);white-space:nowrap}
.brand-title .brand-qms{font-weight:900;letter-spacing:-1.8px;color:var(--ink)}
.brand-title .brand-pulse{font-weight:560;letter-spacing:-1.35px;color:#496b53}
.brand-title-dot{width:6px;height:6px;flex:0 0 6px;border-radius:50%;background:#82ae8d;transform:translate(-4px,-1px);box-shadow:0 0 0 3px rgba(130,174,141,.13)}
.brand-subtitle{font-size:13px;line-height:1.45;color:var(--muted);margin-top:8px;letter-spacing:.05px}
.header-right{display:flex;align-items:center;gap:16px;flex:0 1 auto;flex-wrap:wrap;justify-content:flex-end;min-width:0}.header-right .actions{gap:10px;flex:0 0 auto}.theme-toggle{display:inline-flex;align-items:center;justify-content:center;gap:9px;min-width:116px;min-height:38px;padding:9px 13px;white-space:nowrap;flex:0 0 auto;line-height:1}.theme-toggle-icon{display:inline-flex;align-items:center;justify-content:center;width:17px;height:17px;flex:0 0 17px}.theme-toggle-icon svg{display:block;width:16px;height:16px}
.environment-chip{display:inline-flex;align-items:center;gap:7px;border:1px solid var(--line);border-radius:7px;padding:9px 11px;background:rgba(243,242,237,.72);font-size:10px;font-weight:800;letter-spacing:1.1px;color:#5f625c;white-space:nowrap}
.environment-dot{width:7px;height:7px;border-radius:50%;background:#9fc2b5;box-shadow:0 0 0 3px rgba(159,194,181,.18)}
.status-pill{display:inline-flex;align-items:center;gap:8px;white-space:nowrap;font-size:10px;font-weight:750;letter-spacing:.8px;padding:9px 12px}
.status-pill:before{content:"";width:7px;height:7px;border-radius:50%;background:var(--good);box-shadow:0 0 0 3px rgba(40,115,79,.12)}
.status-pill.is-error:before{background:var(--bad);box-shadow:0 0 0 3px rgba(168,50,39,.12)}
@media(max-width:760px){header.masthead{align-items:flex-start;flex-direction:column;gap:16px;padding-bottom:20px}.header-right{width:100%;justify-content:flex-start;gap:12px 16px;flex-wrap:wrap}.header-right .actions{margin-left:0}.brand-title{font-size:31px}}
@media(max-width:420px){.brand-mark{width:46px;height:46px;flex-basis:46px;border-radius:11px}.brand-mark svg{width:32px;height:32px}.brand-lockup{gap:12px}.brand-title{font-size:27px;gap:8px}.brand-title-dot{width:5px;height:5px;flex-basis:5px}.brand-eyebrow{font-size:9px;letter-spacing:1.15px}.brand-subtitle{font-size:11.5px}}

/* Network Health premium panel */
.health-panel{padding:24px;border-radius:16px;overflow:hidden}
.health-panel-head{display:flex;justify-content:space-between;align-items:flex-start;gap:20px}
.health-kicker{font-size:9px;font-weight:800;letter-spacing:1.8px;color:#85857d}
.health-heading{font-size:24px;font-weight:800;letter-spacing:-.55px;margin-top:7px}
.health-intro{font-size:12px;color:var(--muted);margin-top:6px;line-height:1.5}
.health-status-badge{display:inline-flex;align-items:center;gap:8px;padding:9px 12px;border:1px solid var(--line);border-radius:999px;background:#eeeee8;color:#62635d;font-size:10px;font-weight:800;letter-spacing:1px;white-space:nowrap}
.health-status-dot{width:7px;height:7px;border-radius:50%;background:#93948c}
.health-status-badge.excellent{color:#246746;background:#e7efe9;border-color:#cbdccf}.health-status-badge.excellent .health-status-dot{background:#28734f;box-shadow:0 0 0 3px rgba(40,115,79,.12)}
.health-status-badge.healthy{color:#7b642e;background:#f4efdf;border-color:#e7ddbd}.health-status-badge.healthy .health-status-dot{background:#b28d39}
.health-status-badge.degraded{color:#9b4038;background:#f5e9e6;border-color:#e8cbc6}.health-status-badge.degraded .health-status-dot{background:#a83227}
.health-overview{display:grid;grid-template-columns:220px minmax(0,1fr);gap:16px;margin-top:20px}
.health-score-block{display:flex;flex-direction:column;align-items:center;justify-content:center;min-height:300px;padding:20px 14px;background:#292a27;color:#f3f2ed;border-radius:13px}
.health-score-caption{font-size:9px;font-weight:800;letter-spacing:1.4px;color:#b7b8b0;text-align:center}
.health-ring{position:relative;width:174px;height:174px;margin:17px auto 12px}
.health-ring svg{display:block;width:100%;height:100%;overflow:visible}
.health-ring-track{fill:none;stroke:rgba(255,255,255,.13);stroke-width:10}
.health-ring-progress{fill:none;stroke:#9fc2b5;stroke-width:10;stroke-linecap:round;transition:stroke-dashoffset .7s ease}
.health-ring-progress.healthy{stroke:#d3ba75}.health-ring-progress.degraded{stroke:#d8877d}.health-ring-progress.neutral{stroke:#92958d}
.health-ring-center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.health-score-number{display:flex;align-items:baseline;gap:4px;font-size:48px;line-height:1;font-weight:800;letter-spacing:-2px;font-variant-numeric:tabular-nums}
.health-score-number small{font-size:13px;font-weight:600;letter-spacing:0;color:#b7b8b0}
.health-score-label{margin-top:9px;font-size:8px;font-weight:800;letter-spacing:1.4px;color:#b7b8b0}
.health-coverage{font-size:10px;color:#c3c5bd;text-align:center}
.health-trend-block{min-width:0;padding:18px 19px 16px;border:1px solid var(--line);border-radius:13px;background:#fafaf7}
.health-trend-head{display:flex;align-items:center;justify-content:space-between;gap:12px}
.health-trend-title{font-size:16px;font-weight:750;letter-spacing:-.2px;margin-top:5px}
.health-sample-count{font-size:10px;color:var(--muted);border:1px solid var(--line);padding:7px 9px;border-radius:6px;white-space:nowrap}
.health-chart{display:block;width:100%;height:auto;aspect-ratio:1000/250;margin-top:14px;overflow:visible}
.chart-card-heading{display:flex;align-items:center;justify-content:space-between;gap:10px;min-height:16px}
.chart-threshold{flex:0 0 auto;font-size:9px;font-weight:800;letter-spacing:.1px;color:#455a4a;background:#e8eee8;border:1px solid #cbd9cd;border-radius:5px;padding:4px 7px;white-space:nowrap}
html[data-theme="dark"] .chart-threshold{color:#d0e4d4;background:#263a2d;border-color:#49664f}
@media(max-width:420px){.chart-card-heading{align-items:flex-start;flex-wrap:wrap}.chart-threshold{font-size:8px}}
.health-chart-axis{display:flex;justify-content:space-between;gap:10px;margin-top:1px;font-size:10px;font-weight:800;letter-spacing:.35px;color:#46564b}
.health-stat-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-top:17px}
.health-stat{min-width:0;padding:11px 12px;background:#eeeee8;border:1px solid #dfdfd7;border-radius:9px}
.health-stat-label{font-size:8px;font-weight:800;letter-spacing:1.1px;color:#77776f}
.health-stat-value{font-size:22px;font-weight:800;letter-spacing:-.6px;margin-top:8px;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.health-stat:nth-child(3) .health-stat-value{font-size:15px;letter-spacing:-.2px}
.health-stat-sub{font-size:9px;color:var(--muted);margin-top:4px;line-height:1.35}
.health-components-heading{display:flex;justify-content:space-between;gap:12px;margin:22px 0 10px;font-size:9px;font-weight:800;letter-spacing:1.3px;color:#77776e}
.grid.health-components{grid-template-columns:repeat(4,minmax(0,1fr));gap:9px}
.health-component{min-width:0;padding:13px 13px 14px;background:#efeee8;border:1px solid #dfdfd7;border-radius:10px}
.health-component-head{display:flex;justify-content:space-between;align-items:center;gap:8px}
.health-component .label{font-size:8px;letter-spacing:.8px;line-height:1.4}
.health-component-score{font-size:19px;font-weight:800;font-variant-numeric:tabular-nums}
.health-component-meter{height:4px;background:#dcdcd4;border-radius:999px;margin:10px 0 9px;overflow:hidden}
.health-component-meter span{display:block;height:100%;background:#54836b;border-radius:999px}
.health-component .sub{font-size:10px;line-height:1.45;margin-top:0}
.health-method{border-top:1px solid var(--line);padding-top:13px;margin-top:17px;font-size:10px;line-height:1.55;color:var(--muted)}
.health-history-note{font-size:10px;line-height:1.5;color:#85857d;margin-top:5px}
@media(max-width:900px){.health-overview{grid-template-columns:190px minmax(0,1fr)}.health-score-block{min-height:275px}.health-ring{width:154px;height:154px}.grid.health-components{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:650px){.health-panel{padding:16px}.health-panel-head{align-items:flex-start;flex-direction:column;gap:12px}.health-overview{grid-template-columns:1fr}.health-score-block{min-height:240px}.health-ring{width:150px;height:150px}.health-trend-block{padding:14px}.health-stat-grid{gap:6px}.health-stat{padding:9px}.health-stat-value{font-size:18px}.health-stat:nth-child(3) .health-stat-value{font-size:13px}.health-components-heading{font-size:8px}}
@media(max-width:400px){.grid.health-components{grid-template-columns:1fr}.health-stat-label{font-size:7px}.health-stat-value{font-size:16px}}


/* Methodology and attribution footer */
.methodology-panel{margin-top:30px;padding:24px 25px;background:#f3f2ed;border:1px solid #d8d8d0;border-radius:15px;box-shadow:0 2px 8px rgba(48,42,30,.025)}
.methodology-heading{display:flex;align-items:flex-start;justify-content:space-between;gap:18px;margin-bottom:19px}
.methodology-eyebrow{font-size:9px;font-weight:800;letter-spacing:1.7px;color:#77776e}
.methodology-heading h2{font-size:20px;line-height:1.2;letter-spacing:-.45px;margin:7px 0 0;font-weight:800;color:#292a27}
.methodology-heading p{font-size:12px;line-height:1.5;color:#73736d;margin:7px 0 0}
.methodology-chip{flex:0 0 auto;padding:7px 10px;border:1px solid #d8d8d0;border-radius:7px;background:#ebeae4;font-size:9px;font-weight:800;letter-spacing:1px;color:#66675f}
.methodology-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.methodology-item{display:flex;align-items:flex-start;gap:13px;padding:15px 15px 14px;border:1px solid #e0dfd8;border-radius:10px;background:#f8f7f3;min-width:0}
.methodology-index{display:grid;place-items:center;flex:0 0 29px;width:29px;height:29px;border-radius:8px;background:#292a27;color:#b6cfbd;font-size:9px;font-weight:800;letter-spacing:.3px}
.methodology-label{font-size:9px;font-weight:800;letter-spacing:1.2px;color:#62635c;margin:1px 0 7px}
.methodology-item p{font-size:11px;line-height:1.65;color:#62635d;margin:0;overflow-wrap:anywhere}
.methodology-item code,.methodology-footnote code{font-size:.95em;padding:2px 5px;background:#ebeae4;border:1px solid #e0dfd8;border-radius:4px;color:#343630}
.methodology-footnote{margin-top:14px;padding-top:12px;border-top:1px solid #deddd6;font-size:10px;line-height:1.65;color:#77776e}
.methodology-footnote a{color:#3e6651;font-weight:700;text-decoration:none}
.methodology-footnote a:hover,.site-footer a:hover{text-decoration:underline;text-underline-offset:3px}
.site-footer{width:100%;max-width:1180px;margin:0 auto;padding:0 28px 28px}
.site-footer-inner{display:flex;align-items:center;justify-content:space-between;gap:14px;border-top:1px solid #d8d8d0;padding-top:17px}
.footer-context{font-size:10px;line-height:1.5;color:#85857d}
.footer-separator{padding:0 5px;color:#aaa99f}
.site-footer a{color:#536f5d;text-decoration:none;font-weight:750}
.footer-credit{flex:0 0 auto;font-size:11px;color:#77776e;letter-spacing:.1px}
.footer-credit a{font-weight:850;color:#292a27;letter-spacing:.2px}
@media(max-width:650px){.methodology-panel{margin-top:23px;padding:17px 15px}.methodology-heading{flex-direction:column;gap:12px}.methodology-heading h2{font-size:18px}.methodology-grid{grid-template-columns:1fr;gap:8px}.methodology-item{padding:13px}.site-footer{padding:0 15px 22px}.site-footer-inner{align-items:flex-start;flex-direction:column;gap:9px}.footer-credit{align-self:flex-end}}


/* Accessible dark theme: keep the data hierarchy, soften contrast, and preserve status colours. */
html[data-theme="dark"] button:not(.secondary):not(.danger){background:#c8e2cf;color:#17221b;border-color:#c8e2cf}
html[data-theme="dark"] button:not(.secondary):not(.danger):hover{background:#d9ecde;border-color:#d9ecde}
html[data-theme="dark"] svg text{fill:var(--chart-axis)!important}

html[data-theme="dark"]{
 color-scheme:dark;
 --bg:#101612;--surface:#19221c;--ink:#e7eee8;--muted:#a1ada4;--line:#344139;--soft:#263129;
 --good:#86c99d;--bad:#ef9287;--surface-raised:#202b24;--surface-soft:#253128;--surface-inset:#131b16;
 --chart-grid:#52675a;--chart-axis:#cad8ce;--chart-series:#a4e0b2;
}
html[data-theme="light"]{color-scheme:light}
html[data-theme="dark"] body{background:var(--bg);color:var(--ink)}
html[data-theme="dark"] .section{color:#a1aea5}
html[data-theme="dark"] .card{box-shadow:0 3px 14px rgba(0,0,0,.16)}
html[data-theme="dark"] .pill{background:var(--surface)}
html[data-theme="dark"] .environment-chip{background:#1d2922;color:#c0cec4;border-color:var(--line)}
html[data-theme="dark"] .status-pill{background:#1c2921;color:#dce8df;border-color:#3a4a3e}
html[data-theme="dark"] button.secondary,
html[data-theme="dark"] .export,
html[data-theme="dark"] .theme-toggle{background:var(--surface-raised);color:var(--ink);border-color:#435247}
html[data-theme="dark"] button.secondary:hover,
html[data-theme="dark"] .export:hover,
html[data-theme="dark"] .theme-toggle:hover{background:#2a392f;border-color:#627466}
html[data-theme="dark"] button.danger{background:#2b1e1c;color:#f1a097;border-color:#65403b}
html[data-theme="dark"] input{background:var(--surface-raised);color:var(--ink);border-color:var(--line)}
html[data-theme="dark"] input::placeholder{color:#829087}
html[data-theme="dark"] #integrity,
html[data-theme="dark"] #report{background:var(--surface-inset)!important;color:#c5d0c8;border-color:var(--line)}
html[data-theme="dark"] #anomalies>div{border-color:#344139!important}
html[data-theme="dark"] .brand-mark{background:#25332a;color:#e4eee6;box-shadow:0 5px 16px rgba(0,0,0,.24)}
html[data-theme="dark"] .brand-title .brand-qms{color:#eef4ef}
html[data-theme="dark"] .brand-title .brand-pulse{color:#a4d0ae}
html[data-theme="dark"] .brand-title-dot{background:#9dccaa;box-shadow:0 0 0 3px rgba(157,204,170,.14)}

html[data-theme="dark"] .brand-eyebrow,
html[data-theme="dark"] .health-kicker,
html[data-theme="dark"] .health-components-heading,
html[data-theme="dark"] .health-history-note{color:#a0aea4}
html[data-theme="dark"] .health-score-block{background:#0b130e;color:#edf4ee}
html[data-theme="dark"] .health-trend-block{background:#202b24;border-color:#3b493f}
html[data-theme="dark"] .health-trend-block{background:#1c2921;border-color:#45594b}
html[data-theme="dark"] .health-chart-axis{color:#cad8ce}
html[data-theme="dark"] .health-stat{background:#26352b;border-color:#45594b}
html[data-theme="dark"] .health-stat-label{color:#c0cec4}
html[data-theme="dark"] .health-stat-sub{color:#aebdb3}
html[data-theme="dark"] .health-stat-value{color:#f0f5f1}
html[data-theme="dark"] .health-status-badge{background:#253129;color:#d1ddd4;border-color:#465448}
html[data-theme="dark"] .health-status-badge.excellent{background:#1c3325;color:#a4ddb4;border-color:#365b40}
html[data-theme="dark"] .health-status-badge.healthy{background:#332d1e;color:#e2ca88;border-color:#625333}
html[data-theme="dark"] .health-status-badge.degraded{background:#382321;color:#f0a59b;border-color:#69413c}
html[data-theme="dark"] .health-stat{background:#263229;border-color:#3a493f}
html[data-theme="dark"] .health-stat-label,
html[data-theme="dark"] .health-component .label{color:#aab7ad}
html[data-theme="dark"] .health-component{background:#222e26;border-color:#3a493f}
html[data-theme="dark"] .health-component-meter{background:#3a493f}
html[data-theme="dark"] .health-component-meter span{background:#83bd96}
html[data-theme="dark"] .health-method{border-color:var(--line)}
html[data-theme="dark"] .health-ring-track{stroke:rgba(255,255,255,.12)}
html[data-theme="dark"] .methodology-panel{background:#18221b;border-color:#344139;box-shadow:0 3px 14px rgba(0,0,0,.14)}
html[data-theme="dark"] .methodology-eyebrow{color:#a4b1a8}
html[data-theme="dark"] .methodology-heading h2{color:#e7eee8}
html[data-theme="dark"] .methodology-heading p,
html[data-theme="dark"] .methodology-footnote{color:#a3afa6}
html[data-theme="dark"] .methodology-chip{background:#243128;border-color:#3c4a40;color:#c4d1c7}
html[data-theme="dark"] .methodology-item{background:#202b24;border-color:#39473d}
html[data-theme="dark"] .methodology-index{background:#314438;color:#c4e2cb}
html[data-theme="dark"] .methodology-label{color:#c0cdc3}
html[data-theme="dark"] .methodology-item p{color:#c0cbc2}
html[data-theme="dark"] .methodology-item code,
html[data-theme="dark"] .methodology-footnote code{background:#2b382f;border-color:#445348;color:#dce8de}
html[data-theme="dark"] .methodology-footnote{border-color:#354239}
html[data-theme="dark"] .methodology-footnote a,
html[data-theme="dark"] .site-footer a{color:#9bcfa8}
html[data-theme="dark"] .site-footer-inner{border-color:#344139}
html[data-theme="dark"] .footer-context,
html[data-theme="dark"] .footer-credit{color:#9ca99f}
html[data-theme="dark"] .footer-credit a{color:#e1ece3}
html[data-theme="dark"] .endpoint{border-color:#344139}
html[data-theme="dark"] .auth-dialog{background:var(--surface);border-color:var(--line);color:var(--ink)}
html[data-theme="dark"] .auth-dialog label{color:#c4d0c7}
html[data-theme="dark"] .auth-dialog input{background:var(--surface-raised)}
html[data-theme="dark"] .auth-error{background:#382321;border-color:#69413c;color:#f2b0a7}
html[data-theme="dark"] *{scrollbar-color:#536257 #1a241d}
html[data-theme="dark"] *::-webkit-scrollbar-track{background:#1a241d}
html[data-theme="dark"] *::-webkit-scrollbar-thumb{background:#536257;border-color:#1a241d}
html[data-theme="dark"] *::-webkit-scrollbar-thumb:hover{background:#718175}
@media(prefers-reduced-motion:no-preference){body,.card,button,.export,.methodology-panel,.methodology-item,.health-trend-block{transition:background-color .2s ease,border-color .2s ease,color .2s ease}}


/* Network event timeline */
.event-card{padding:18px 19px 14px}
.event-head{display:flex;align-items:center;justify-content:space-between;gap:16px;padding-bottom:14px;border-bottom:1px solid var(--line)}
.event-title{font-size:19px;font-weight:800;letter-spacing:-.35px;margin-top:6px}
.event-summary{font-size:10px;font-weight:750;color:var(--muted);text-align:right}
.event-summary .event-active-count{color:var(--bad)}
.event-list{display:flex;flex-direction:column}
.event-list.is-expanded{max-height:440px;overflow-y:auto;overscroll-behavior:contain;padding-right:8px}
.event-row{display:grid;grid-template-columns:12px minmax(0,1fr) auto;align-items:start;gap:13px;padding:12px 2px;border-bottom:1px solid var(--line)}
.event-controls{display:flex;justify-content:center;padding-top:12px}
.event-toggle{font-size:10px!important;padding:8px 13px!important;min-height:34px}
.event-toggle[hidden]{display:none!important}
.event-marker{width:9px;height:9px;margin-top:5px;border-radius:50%;background:#7b897e;box-shadow:0 0 0 3px rgba(123,137,126,.13)}
.event-row.severity-error .event-marker{background:#b34b40;box-shadow:0 0 0 3px rgba(179,75,64,.14)}
.event-row.severity-warning .event-marker{background:#b18a35;box-shadow:0 0 0 3px rgba(177,138,53,.15)}
.event-row.severity-resolved .event-marker{background:#39815a;box-shadow:0 0 0 3px rgba(57,129,90,.14)}
.event-row-main{min-width:0}
.event-row-heading{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.event-row-title{font-size:12px;font-weight:800;color:var(--ink)}
.event-category{font-size:8px;font-weight:800;letter-spacing:.8px;color:var(--muted);padding:3px 6px;border:1px solid var(--line);border-radius:4px}
.event-row-description{font-size:11px;line-height:1.55;color:var(--muted);margin-top:5px;overflow-wrap:anywhere}
.event-row-time{font-size:9px;font-weight:700;color:var(--muted);white-space:nowrap;text-align:right;padding-top:2px}
.event-row-status{display:inline-flex;align-items:center;justify-content:center;margin-top:6px;padding:3px 6px;border-radius:4px;font-size:8px;font-weight:800;letter-spacing:.65px;background:#eeeae0;color:#766335}
.event-row.severity-error .event-row-status{background:#f4e8e5;color:#9d4036}
.event-row.severity-resolved .event-row-status{background:#e6efe8;color:#326c49}
.event-empty{padding:24px 4px;text-align:center;font-size:12px;line-height:1.6;color:var(--muted)}
.event-footnote{padding-top:12px;font-size:9px;line-height:1.55;color:var(--muted)}
html[data-theme="dark"] .event-head{border-color:var(--line)}
html[data-theme="dark"] .event-row{border-color:#344139}
html[data-theme="dark"] .event-row-title{color:#e7eee8}
html[data-theme="dark"] .event-category{background:#26332a;border-color:#45594b;color:#c1cec5}
html[data-theme="dark"] .event-row-status{background:#3a321f;color:#e3cc8a}
html[data-theme="dark"] .event-row.severity-error .event-row-status{background:#3b2522;color:#f0a49a}
html[data-theme="dark"] .event-row.severity-resolved .event-row-status{background:#20382a;color:#a9d8b6}
@media(max-width:600px){.event-card{padding:15px 13px}.event-head{align-items:flex-start;flex-direction:column;gap:7px}.event-summary{text-align:left}.event-row{grid-template-columns:10px minmax(0,1fr);gap:10px}.event-row-time{grid-column:2;text-align:left;padding:0}.event-row-status{margin-top:5px}}


/* Compact technical panels: retain full data, hide raw output until requested. */
.compact-card{padding:14px 16px}
.anomaly-summary-row{min-height:34px}
.anomaly-details{margin-top:7px}
.anomaly-details[open] #anomalies{
  position:static;
  display:block;
  width:100%;
  max-height:250px;
  overflow:auto;
  overscroll-behavior:contain;
  padding:4px 12px;
  margin:7px 0 0;
  background:var(--surface);
  color:var(--ink);
  border:1px solid var(--line);
  border-radius:8px;
}
.anomaly-details[open] #anomalies>div{padding:8px 0!important}
html[data-theme="dark"] .anomaly-details[open] #anomalies{
  background:#131b16;
  border-color:#45594b;
  color:#d9e4dc;
}
@media(max-width:620px){
  .anomaly-details[open] #anomalies{max-height:230px;padding:4px 9px}
}
.compact-intro{font-size:10px;line-height:1.45;color:var(--muted);margin-bottom:9px}
.compact-panel-row{display:flex;align-items:center;justify-content:space-between;gap:14px;min-height:38px}
.compact-summary{font-size:11px;font-weight:750;color:var(--ink);display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.compact-summary-count{display:inline-flex;align-items:center;gap:5px;padding:5px 8px;border:1px solid var(--line);border-radius:6px;background:var(--soft);font-size:9px;font-weight:800;color:var(--muted)}
.compact-summary-count.warning{color:#806323;background:#f1ead8;border-color:#e1d4b5}
.compact-summary-count.error{color:#9d4036;background:#f4e8e5;border-color:#e8c9c3}
.compact-summary-count.success{color:#326c49;background:#e6efe8;border-color:#cfdfd3}
.compact-panel-copy{min-width:0}
.compact-panel-title{font-size:12px;font-weight:800;color:var(--ink)}
.compact-panel-sub{font-size:10px;color:var(--muted);line-height:1.45;margin-top:3px}
.compact-card .actions{justify-content:space-between}
.compact-card button{white-space:nowrap}
.compact-details{margin-top:9px;border-top:1px solid var(--line);padding-top:8px}
.compact-details>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:7px;width:max-content;max-width:100%;font-size:10px;font-weight:750;color:var(--muted);padding:4px 0;user-select:none}
.compact-details>summary::-webkit-details-marker{display:none}
.compact-details>summary:before{content:"+";display:grid;place-items:center;width:17px;height:17px;border:1px solid var(--line);border-radius:5px;font-size:12px;line-height:1;color:var(--muted)}
.compact-details[open]>summary:before{content:"−"}
.compact-details[open]>summary{color:var(--ink);margin-bottom:7px}
.anomaly-item{padding:8px 0;border-bottom:1px solid var(--line)}
.anomaly-item:last-child{border-bottom:0}
.anomaly-item-heading{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.anomaly-item-heading strong{font-size:10px;color:var(--ink)}
.anomaly-time{font-size:9px;font-weight:700;color:var(--muted);white-space:nowrap}
.anomaly-message{font-size:10px;line-height:1.5;color:var(--muted);margin-top:3px}
.compact-details #integrity,.compact-details #report{display:block;max-height:220px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;background:var(--surface-inset,var(--soft));border:1px solid var(--line);border-radius:8px;padding:10px 12px;font-size:10px;line-height:1.5;margin:7px 0 0}
html[data-theme="dark"] .compact-summary-count{background:#26332a;border-color:#45594b;color:#c1cec5}
html[data-theme="dark"] .compact-summary-count.warning{background:#3a321f;border-color:#625332;color:#e3cc8a}
html[data-theme="dark"] .compact-summary-count.error{background:#3b2522;border-color:#69413c;color:#f0a49a}
html[data-theme="dark"] .compact-summary-count.success{background:#20382a;border-color:#3c6147;color:#a9d8b6}
html[data-theme="dark"] .compact-panel-title{color:#e7eee8}
html[data-theme="dark"] .compact-details{border-color:var(--line)}
html[data-theme="dark"] .compact-details>summary{color:#bdc9c0}
html[data-theme="dark"] .compact-details[open]>summary{color:#eef4ef}
@media(max-width:620px){.compact-card{padding:12px}.compact-panel-row{align-items:flex-start;flex-direction:column;gap:10px}.compact-panel-row button{width:100%}.compact-summary{align-items:flex-start}}


/* Readability pass: bring secondary copy and metadata up to a comfortable size. */
.section{font-size:11.5px;letter-spacing:1.35px;color:#5e665f}
.label{font-size:11px;letter-spacing:1.05px;color:#626a63}
.sub,.note{font-size:13px;line-height:1.6;color:#5f6961}
.card .actions .status{font-size:13px}
.brand-eyebrow{font-size:10px;letter-spacing:1.7px}
.brand-subtitle{font-size:13px}
.environment-chip,.status-pill{font-size:11px}
.health-kicker,.health-score-caption{font-size:10.5px;letter-spacing:1.4px}
.health-intro{font-size:13px}
.health-status-badge{font-size:11px}
.health-score-label{font-size:9.5px}
.health-coverage{font-size:11px}
.health-sample-count{font-size:11px}
.chart-threshold{font-size:11px;padding:5px 8px}
.health-chart-axis{font-size:11.5px}
.health-stat-label{font-size:10px;letter-spacing:.9px}
.health-stat-sub{font-size:11px;line-height:1.45}
.health-components-heading{font-size:10px}
.health-component .label{font-size:9.5px;letter-spacing:.65px}
.health-component .sub{font-size:11.5px;line-height:1.5}
.health-method,.health-history-note{font-size:11.5px;line-height:1.6}
.methodology-eyebrow,.methodology-chip{font-size:10px;letter-spacing:1.2px}
.methodology-label{font-size:10.5px;letter-spacing:1px}
.methodology-item p{font-size:12.5px;line-height:1.65}
.methodology-heading p{font-size:13px}
.methodology-footnote{font-size:11.5px;line-height:1.65}
.footer-context,.footer-credit{font-size:11.5px}
.event-summary{font-size:11.5px}
.event-row-title{font-size:13px}
.event-category{font-size:9.5px;letter-spacing:.65px;padding:4px 7px}
.event-row-description{font-size:12.5px;line-height:1.6}
.event-row-time{font-size:10.5px}
.event-row-status{font-size:9.5px;letter-spacing:.5px;padding:4px 7px}
.event-footnote{font-size:11px;line-height:1.6}
.event-toggle{font-size:11.5px!important}
.compact-intro{font-size:12px;line-height:1.55}
.compact-summary{font-size:12.5px}
.compact-summary-count{font-size:10.5px;padding:6px 9px}
.compact-panel-title{font-size:13px}
.compact-panel-sub{font-size:12px;line-height:1.55}
.compact-details>summary{font-size:11.5px;padding:5px 0}
.compact-details>summary:before{width:19px;height:19px;font-size:13px}
.anomaly-item-heading strong{font-size:12px}
.anomaly-time{font-size:10.5px}
.anomaly-message{font-size:12px;line-height:1.6}
.compact-details #integrity,.compact-details #report{font-size:12px;line-height:1.6}
.auth-dialog label{font-size:13px}
.auth-error{font-size:13px}
html[data-theme="dark"] .section{color:#c0cdc4}
html[data-theme="dark"] .label{color:#c0ccc3}
html[data-theme="dark"] .sub,html[data-theme="dark"] .note{color:#b8c5bc}
html[data-theme="dark"] .health-kicker,
html[data-theme="dark"] .health-score-caption,
html[data-theme="dark"] .health-stat-label,
html[data-theme="dark"] .health-components-heading{color:#c0cdc4}
html[data-theme="dark"] .health-stat-sub,
html[data-theme="dark"] .health-method,
html[data-theme="dark"] .health-history-note{color:#b8c5bc}
html[data-theme="dark"] .methodology-label{color:#d0dbd2}
html[data-theme="dark"] .methodology-item p,
html[data-theme="dark"] .methodology-heading p,
html[data-theme="dark"] .methodology-footnote{color:#c3cfc6}
html[data-theme="dark"] .event-summary,
html[data-theme="dark"] .event-row-description,
html[data-theme="dark"] .event-row-time,
html[data-theme="dark"] .event-footnote{color:#bcc9c0}
html[data-theme="dark"] .compact-intro,
html[data-theme="dark"] .compact-panel-sub,
html[data-theme="dark"] .compact-details>summary,
html[data-theme="dark"] .anomaly-time,
html[data-theme="dark"] .anomaly-message{color:#c0cdc4}
@media(max-width:650px){
  .section{font-size:11px;letter-spacing:1.1px}
  .label{font-size:10.5px}
  .sub,.note{font-size:12.5px}
  .event-row-description{font-size:12px}
  .methodology-item p{font-size:12px}
}
@media(max-width:420px){
  .health-chart-axis{font-size:10.5px}
  .health-stat-label{font-size:9px}
  .health-components-heading{font-size:9.5px}
}


/* RPC endpoint manager */
.endpoint-manager{padding:18px}
.endpoint-form-heading{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-bottom:15px}
.endpoint-form-title{font-size:15px;font-weight:800;letter-spacing:-.2px;color:var(--ink)}
.endpoint-form-sub{font-size:12px;line-height:1.5;color:var(--muted);margin-top:4px}
.endpoint-capacity{flex:0 0 auto;padding:6px 9px;border:1px solid var(--line);border-radius:6px;background:var(--soft);font-size:10px;font-weight:800;letter-spacing:.8px;color:var(--muted)}
.endpoint-form{grid-template-columns:minmax(155px,.85fr) minmax(240px,1.7fr) auto;align-items:end;gap:11px;margin:0;padding:0 0 17px;border-bottom:1px solid var(--line)}
.endpoint-field{display:flex;flex-direction:column;gap:7px;min-width:0}
.endpoint-field>span{font-size:10px;font-weight:800;letter-spacing:1.05px;color:#646d65}
.endpoint-form input{width:100%;height:43px;padding:10px 12px;font-family:Inter,Arial,sans-serif;font-size:13px;font-weight:550;color:var(--ink);background:#f8f8f4;border:1px solid #d2d7cf;border-radius:8px;outline:none;transition:border-color .15s ease,box-shadow .15s ease}
.endpoint-form input::placeholder{font-size:12px;font-weight:450;color:#899189}
.endpoint-form input:focus{border-color:#6f9579;box-shadow:0 0 0 3px rgba(83,128,95,.13)}
.endpoint-add-button{height:43px;display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:0 16px;white-space:nowrap;font-size:12px;font-weight:750;letter-spacing:.1px;border-radius:8px}
.endpoint-add-button svg,.endpoint-remove svg{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
.endpoint-list{display:flex;flex-direction:column;gap:9px;padding-top:13px}
.endpoint{display:grid;grid-template-columns:minmax(260px,1fr) minmax(340px,auto) 92px;align-items:center;gap:22px;margin:0;padding:15px 18px;background:#f8f8f4;border:1px solid #dce0d9;border-radius:9px;transition:border-color .15s ease,background-color .15s ease}
.endpoint:hover{border-color:#b9c8bb;background:#fbfbf8}
.endpoint-identity{display:flex;align-items:center;gap:12px;min-width:0}
.endpoint-icon{display:grid;place-items:center;width:39px;height:39px;flex:0 0 39px;border:1px solid #d7e0d8;border-radius:9px;background:#edf2ed;color:#436b4e}
.endpoint-icon svg{width:21px;height:21px;fill:none;stroke:currentColor;stroke-width:1.5;stroke-linecap:round;stroke-linejoin:round}
.endpoint-copy{min-width:0}
.endpoint-name-line{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.endpoint-name{font-size:14px;font-weight:800;letter-spacing:-.15px;line-height:1.3;color:#2a302b}
.endpoint-protocol{font-size:9px;font-weight:800;letter-spacing:.7px;color:#627265;background:#e9eee9;border:1px solid #d6dfd7;border-radius:4px;padding:3px 6px}
.endpoint-address{display:flex;align-items:center;gap:6px;min-width:0;margin-top:6px;font-size:11.5px;line-height:1.4;font-weight:550;color:#717b72;overflow-wrap:anywhere}
.endpoint-address svg{width:13px;height:13px;flex:0 0 13px;fill:none;stroke:currentColor;stroke-width:1.35;stroke-linecap:round;stroke-linejoin:round}
.endpoint-metrics{display:grid;grid-template-columns:104px 82px 126px;align-items:center;justify-content:end;gap:18px;min-width:0}
.endpoint-status{display:inline-flex;align-items:center;justify-content:center;gap:7px;min-width:96px;min-height:33px;padding:6px 9px;border:1px solid #d7e2d8;border-radius:6px;background:#edf4ee;color:#326b47;font-size:10px;font-weight:800;letter-spacing:.55px;white-space:nowrap}
.endpoint-status-dot{width:7px;height:7px;border-radius:50%;background:currentColor;box-shadow:0 0 0 3px rgba(50,107,71,.12)}
.endpoint-status.offline{background:#f7ecea;border-color:#ebd4d0;color:#a34238}
.endpoint-status.pending{background:#f0efe9;border-color:#deddd4;color:#77786e}
.endpoint-metric{display:flex;flex-direction:column;align-items:flex-start;gap:5px;min-width:0}
.endpoint-metric>span{font-size:10px;font-weight:750;letter-spacing:.7px;color:#788078;white-space:nowrap}
.endpoint-metric>strong{display:flex;align-items:baseline;gap:3px;font-size:14px;font-weight:750;letter-spacing:-.2px;line-height:1.15;font-variant-numeric:tabular-nums;color:#303832;white-space:nowrap}
.endpoint-metric>strong small{font-size:11px;font-weight:600;color:#778278}
.endpoint-remove{width:92px;height:35px;display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:0 9px;font-size:11px;font-weight:650;border-radius:7px}
html[data-theme="dark"] .endpoint-form{border-color:var(--line)}
html[data-theme="dark"] .endpoint-form-title{color:#e7eee8}
html[data-theme="dark"] .endpoint-field>span{color:#bdc9c0}
html[data-theme="dark"] .endpoint-form input{background:#202b24;color:#e7eee8;border-color:#435247}
html[data-theme="dark"] .endpoint-form input::placeholder{color:#93a197}
html[data-theme="dark"] .endpoint-form input:focus{border-color:#8bcba1;box-shadow:0 0 0 3px rgba(139,203,161,.13)}
html[data-theme="dark"] .endpoint-capacity{background:#26332a;border-color:#45594b;color:#bdc9c0}
html[data-theme="dark"] .endpoint{background:#1c2921;border-color:#39483e}
html[data-theme="dark"] .endpoint:hover{background:#202e25;border-color:#526958}
html[data-theme="dark"] .endpoint-icon{background:#26382b;border-color:#435c48;color:#a4d0ae}
html[data-theme="dark"] .endpoint-name{color:#edf4ee}
html[data-theme="dark"] .endpoint-protocol{background:#26372b;border-color:#435747;color:#bdd6c2}
html[data-theme="dark"] .endpoint-address{color:#b2c0b6}
html[data-theme="dark"] .endpoint-status{background:#20382a;border-color:#3c6147;color:#a9d8b6}
html[data-theme="dark"] .endpoint-status.offline{background:#3b2522;border-color:#69413c;color:#f0a49a}
html[data-theme="dark"] .endpoint-status.pending{background:#30352f;border-color:#535b53;color:#c5cec6}
html[data-theme="dark"] .endpoint-metric>span{color:#aab8ad}
html[data-theme="dark"] .endpoint-metric>strong{color:#edf4ee}
html[data-theme="dark"] .endpoint-metric>strong small{color:#b0beb4}
@media(max-width:1000px){
  .endpoint{grid-template-columns:minmax(0,1fr) auto;gap:14px 18px}
  .endpoint-metrics{grid-column:1;grid-row:2;grid-template-columns:104px 82px 126px;justify-content:start;gap:16px}
  .endpoint-remove{grid-column:2;grid-row:1/3;align-self:center}
}
@media(max-width:620px){
  .endpoint-manager{padding:13px}
  .endpoint-form-heading{align-items:flex-start}
  .endpoint-form{grid-template-columns:1fr;gap:10px}
  .endpoint-add-button{width:100%}
  .endpoint{grid-template-columns:minmax(0,1fr) auto;padding:12px;gap:12px}
  .endpoint-metrics{grid-column:1/-1;grid-row:2;grid-template-columns:repeat(3,minmax(0,1fr));gap:9px;justify-content:stretch}
  .endpoint-status{min-width:0;width:max-content;max-width:100%;font-size:9px;padding:6px 7px}
  .endpoint-metric>span{font-size:9px;letter-spacing:.4px}
  .endpoint-metric>strong{font-size:12px}
  .endpoint-remove{grid-column:2;grid-row:1;width:auto;min-width:84px;font-size:10px;padding:0 8px}
}
@media(max-width:380px){
  .endpoint{grid-template-columns:minmax(0,1fr);gap:10px}
  .endpoint-remove{grid-column:1;grid-row:3;justify-self:start}
  .endpoint-metrics{grid-column:1;grid-row:2}
}


/* Soft charcoal dark mode: neutral surfaces with restrained semantic accents. */
html[data-theme="dark"]{
  --bg:#141414;
  --surface:#1d1d1d;
  --ink:#eeeeee;
  --muted:#b1b1b1;
  --line:#393939;
  --soft:#282828;
  --good:#9bc9a2;
  --bad:#e59a91;
  --surface-raised:#282828;
  --surface-soft:#292929;
  --surface-inset:#151515;
  --chart-grid:#505050;
  --chart-axis:#d4d4d4;
  --chart-series:#a9d7b5;
  color-scheme:dark;
}
html[data-theme="dark"] body{background:#141414;color:#eeeeee}
html[data-theme="dark"] .card,
html[data-theme="dark"] .methodology-panel{background:#1d1d1d;border-color:#393939}
html[data-theme="dark"] .section{color:#c5c5c5}
html[data-theme="dark"] .environment-chip,
html[data-theme="dark"] .status-pill{background:#242424;color:#dedede;border-color:#414141}
html[data-theme="dark"] button.secondary,
html[data-theme="dark"] .export,
html[data-theme="dark"] .theme-toggle,
html[data-theme="dark"] .endpoint-remove{background:#282828;color:#ededed;border-color:#484848}
html[data-theme="dark"] button.secondary:hover,
html[data-theme="dark"] .export:hover,
html[data-theme="dark"] .theme-toggle:hover,
html[data-theme="dark"] .endpoint-remove:hover{background:#333333;border-color:#5a5a5a}
html[data-theme="dark"] button:not(.secondary):not(.danger){background:#dedede;color:#191919;border-color:#dedede}
html[data-theme="dark"] button:not(.secondary):not(.danger):hover{background:#f0f0f0;border-color:#f0f0f0}
html[data-theme="dark"] input{background:#252525;color:#eeeeee;border-color:#444444}
html[data-theme="dark"] input::placeholder{color:#a0a0a0}
html[data-theme="dark"] input:focus{border-color:#9a9a9a;box-shadow:0 0 0 3px rgba(220,220,220,.10)}
html[data-theme="dark"] .brand-mark{background:#292929;color:#efefef;box-shadow:0 5px 16px rgba(0,0,0,.28)}
html[data-theme="dark"] .brand-title .brand-qms{color:#f0f0f0}
html[data-theme="dark"] .brand-title .brand-pulse{color:#a6d2ae}
html[data-theme="dark"] .brand-title-dot{background:#a6d2ae;box-shadow:0 0 0 3px rgba(166,210,174,.18)}
html[data-theme="dark"] .health-score-block{background:#111111;color:#f0f0f0}
html[data-theme="dark"] .health-trend-block{background:#222222;border-color:#414141}
html[data-theme="dark"] .health-stat,
html[data-theme="dark"] .health-component{background:#262626;border-color:#414141}
html[data-theme="dark"] .health-component-meter{background:#444444}
html[data-theme="dark"] .health-component-meter span{background:#bdbdbd}
html[data-theme="dark"] .health-status-badge{background:#292929;color:#dedede;border-color:#494949}
html[data-theme="dark"] .health-status-badge.excellent{background:#292929;color:#e1e1e1;border-color:#555555}
html[data-theme="dark"] .health-status-badge.healthy{background:#302d25;color:#e4d4a5;border-color:#62583d}
html[data-theme="dark"] .health-status-badge.degraded{background:#382523;color:#f0aaa1;border-color:#69413c}
html[data-theme="dark"] .chart-threshold{background:#292929;color:#dedede;border-color:#4a4a4a}
html[data-theme="dark"] .methodology-panel{background:#1c1c1c;border-color:#3a3a3a}
html[data-theme="dark"] .methodology-chip,
html[data-theme="dark"] .methodology-item{background:#252525;border-color:#414141;color:#dddddd}
html[data-theme="dark"] .methodology-index{background:#343434;color:#eeeeee}
html[data-theme="dark"] .methodology-item code,
html[data-theme="dark"] .methodology-footnote code{background:#303030;border-color:#4b4b4b;color:#e5e5e5}
html[data-theme="dark"] .methodology-footnote a,
html[data-theme="dark"] .site-footer a{color:#d0d0d0}
html[data-theme="dark"] .site-footer-inner{border-color:#3a3a3a}
html[data-theme="dark"] .footer-credit a{color:#ededed}
html[data-theme="dark"] .endpoint-manager{background:#1d1d1d;border-color:#3b3b3b}
html[data-theme="dark"] .endpoint-form{border-color:#3b3b3b}
html[data-theme="dark"] .endpoint-form input{background:#262626;color:#eeeeee;border-color:#484848}
html[data-theme="dark"] .endpoint-form input:focus{border-color:#a0a0a0;box-shadow:0 0 0 3px rgba(220,220,220,.10)}
html[data-theme="dark"] .endpoint-capacity{background:#292929;border-color:#484848;color:#d4d4d4}
html[data-theme="dark"] .endpoint{background:#222222;border-color:#414141}
html[data-theme="dark"] .endpoint:hover{background:#292929;border-color:#5a5a5a}
html[data-theme="dark"] .endpoint-icon{background:#2d2d2d;border-color:#4a4a4a;color:#d0d0d0}
html[data-theme="dark"] .endpoint-name{color:#eeeeee}
html[data-theme="dark"] .endpoint-protocol{background:#303030;border-color:#4a4a4a;color:#dedede}
html[data-theme="dark"] .endpoint-address{color:#bdbdbd}
html[data-theme="dark"] .endpoint-status{background:#29322b;border-color:#48564a;color:#b8d3bc}
html[data-theme="dark"] .endpoint-status.offline{background:#382523;border-color:#69413c;color:#f0aaa1}
html[data-theme="dark"] .endpoint-status.pending{background:#303030;border-color:#505050;color:#d0d0d0}
html[data-theme="dark"] .endpoint-metric>span{color:#b5b5b5}
html[data-theme="dark"] .endpoint-metric>strong{color:#f0f0f0}
html[data-theme="dark"] .endpoint-metric>strong small{color:#bdbdbd}
html[data-theme="dark"] .event-row{border-color:#3a3a3a}
html[data-theme="dark"] .event-row-title{color:#ededed}
html[data-theme="dark"] .event-category{background:#2c2c2c;border-color:#484848;color:#dedede}
html[data-theme="dark"] .event-row-status{background:#34312a;color:#e3d4ad}
html[data-theme="dark"] .event-row.severity-error .event-row-status{background:#382523;color:#f0aaa1}
html[data-theme="dark"] .event-row.severity-resolved .event-row-status{background:#29322b;color:#c4d5c7}
html[data-theme="dark"] .compact-summary-count{background:#292929;border-color:#484848;color:#dedede}
html[data-theme="dark"] .compact-summary-count.warning{background:#343024;border-color:#62583d;color:#e3d4a5}
html[data-theme="dark"] .compact-summary-count.error{background:#382523;border-color:#69413c;color:#f0aaa1}
html[data-theme="dark"] .compact-summary-count.success{background:#29322b;border-color:#48564a;color:#c4d5c7}
html[data-theme="dark"] .anomaly-details[open] #anomalies{background:#1d1d1d;border-color:#484848;color:#ededed}
html[data-theme="dark"] .compact-details #integrity,
html[data-theme="dark"] .compact-details #report{background:#151515;border-color:#414141;color:#dedede}
html[data-theme="dark"] .auth-dialog{background:#1d1d1d;border-color:#414141;color:#ededed}
html[data-theme="dark"] .auth-dialog input{background:#282828;color:#eeeeee}
html[data-theme="dark"] *{scrollbar-color:#666666 #1a1a1a}
html[data-theme="dark"] *::-webkit-scrollbar-track{background:#1a1a1a}
html[data-theme="dark"] *::-webkit-scrollbar-thumb{background:#666666;border-color:#1a1a1a}
html[data-theme="dark"] *::-webkit-scrollbar-thumb:hover{background:#858585}


/* Monitoring reliability: align the three readings like a quiet operational scorecard. */
.reliability-card{padding:18px 20px 13px}
.reliability-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0}
.reliability-metric{min-width:0;padding:2px 22px 14px}
.reliability-metric:first-child{padding-left:0}
.reliability-metric+.reliability-metric{border-left:1px solid var(--line)}
.reliability-metric .label{font-size:10.5px;letter-spacing:.85px;line-height:1.4}
.reliability-value{margin-top:11px!important;font-size:28px;line-height:1.15;letter-spacing:-.65px;font-weight:750;font-variant-numeric:tabular-nums}
#relStatus{color:var(--good)}
#relFailures{color:var(--ink)}
.reliability-footnote{border-top:1px solid var(--line);margin:0!important;padding-top:10px;font-size:12px;line-height:1.5}
html[data-theme="dark"] .reliability-metric+.reliability-metric{border-color:#414141}
html[data-theme="dark"] .reliability-footnote{border-color:#414141}
html[data-theme="dark"] #relStatus{color:#c3d4c6}
@media(max-width:680px){
 .reliability-card{padding:15px}
 .reliability-metric{padding:2px 12px 12px}
 .reliability-value{font-size:24px}
 .reliability-metric .label{font-size:9.5px}
 .reliability-footnote{font-size:11.5px}
}
@media(max-width:480px){
 .reliability-grid{grid-template-columns:1fr;gap:0}
 .reliability-metric,.reliability-metric:first-child{padding:11px 0}
 .reliability-metric+.reliability-metric{border-left:0;border-top:1px solid var(--line)}
 .reliability-value{margin-top:7px!important;font-size:23px}
 .reliability-footnote{margin-top:2px!important}
}



/* Softer charcoal theme: lifted graphite surfaces, warm grey text and muted sage accents. */
html[data-theme="dark"]{
  --bg:#1b1e1b;
  --surface:#252925;
  --ink:#e0e5df;
  --muted:#b2bbb2;
  --line:#444c44;
  --soft:#303730;
  --good:#a6c9ad;
  --bad:#e2a39a;
  --surface-raised:#303730;
  --surface-soft:#323932;
  --surface-inset:#202520;
  --chart-grid:#505950;
  --chart-axis:#c4cdc3;
  --chart-series:#a5d4ae;
  color-scheme:dark;
}
html[data-theme="dark"] body{background:#1b1e1b;color:#e0e5df}
html[data-theme="dark"] .card,
html[data-theme="dark"] .methodology-panel{background:#252925;border-color:#444c44}
html[data-theme="dark"] .section{color:#c1c9c1}
html[data-theme="dark"] .environment-chip,
html[data-theme="dark"] .status-pill{background:#2a302a;color:#d8ded7;border-color:#4a514a}
html[data-theme="dark"] button.secondary,
html[data-theme="dark"] .export,
html[data-theme="dark"] .theme-toggle,
html[data-theme="dark"] .endpoint-remove{background:#303730;color:#e0e5df;border-color:#515a51}
html[data-theme="dark"] button.secondary:hover,
html[data-theme="dark"] .export:hover,
html[data-theme="dark"] .theme-toggle:hover,
html[data-theme="dark"] .endpoint-remove:hover{background:#3a423a;border-color:#626c62}
html[data-theme="dark"] button:not(.secondary):not(.danger){background:#a9c2ad;color:#222a23;border-color:#a9c2ad}
html[data-theme="dark"] button:not(.secondary):not(.danger):hover{background:#b9cfbc;border-color:#b9cfbc}
html[data-theme="dark"] input{background:#2b312b;color:#e0e5df;border-color:#4a534a}
html[data-theme="dark"] input::placeholder{color:#a5afa5}
html[data-theme="dark"] input:focus{border-color:#91b899;box-shadow:0 0 0 3px rgba(145,184,153,.13)}
html[data-theme="dark"] .brand-mark{background:#303830;color:#e0e5df;box-shadow:0 5px 16px rgba(0,0,0,.18)}
html[data-theme="dark"] .brand-title .brand-qms{color:#e3e8e2}
html[data-theme="dark"] .brand-title .brand-pulse{color:#a5d4ae}
html[data-theme="dark"] .brand-title-dot{background:#a5d4ae;box-shadow:0 0 0 3px rgba(165,212,174,.16)}
html[data-theme="dark"] .health-score-block{background:#202620;color:#e4e9e3}
html[data-theme="dark"] .health-trend-block{background:#292e29;border-color:#4a524a}
html[data-theme="dark"] .health-stat,
html[data-theme="dark"] .health-component{background:#303630;border-color:#4a524a}
html[data-theme="dark"] .health-component-meter{background:#4a524a}
html[data-theme="dark"] .health-component-meter span{background:#a5d4ae}
html[data-theme="dark"] .health-status-badge{background:#303730;color:#dce3dc;border-color:#525b52}
html[data-theme="dark"] .health-status-badge.excellent{background:#303a32;color:#c8dfcc;border-color:#5c705f}
html[data-theme="dark"] .health-status-badge.healthy{background:#39352b;color:#e2d2a3;border-color:#6b6042}
html[data-theme="dark"] .health-status-badge.degraded{background:#3b2a27;color:#e6b0a7;border-color:#76504a}
html[data-theme="dark"] .chart-threshold{background:#303830;color:#dce4dc;border-color:#505950}
html[data-theme="dark"] .methodology-panel{background:#252a25;border-color:#454d45}
html[data-theme="dark"] .methodology-chip,
html[data-theme="dark"] .methodology-item{background:#303630;border-color:#4a534a;color:#dce3dc}
html[data-theme="dark"] .methodology-index{background:#424b42;color:#e1e8e0}
html[data-theme="dark"] .methodology-item code,
html[data-theme="dark"] .methodology-footnote code{background:#3a423a;border-color:#555f55;color:#e0e6df}
html[data-theme="dark"] .methodology-footnote a,
html[data-theme="dark"] .site-footer a{color:#b5d6bc}
html[data-theme="dark"] .site-footer-inner{border-color:#444c44}
html[data-theme="dark"] .footer-credit a{color:#e0e5df}
html[data-theme="dark"] .endpoint-manager{background:#252925;border-color:#444c44}
html[data-theme="dark"] .endpoint-form{border-color:#444c44}
html[data-theme="dark"] .endpoint-form input{background:#2b312b;color:#e0e5df;border-color:#4a534a}
html[data-theme="dark"] .endpoint-form input:focus{border-color:#91b899;box-shadow:0 0 0 3px rgba(145,184,153,.13)}
html[data-theme="dark"] .endpoint-capacity{background:#303730;border-color:#515a51;color:#cbd4cb}
html[data-theme="dark"] .endpoint{background:#292f29;border-color:#454e45}
html[data-theme="dark"] .endpoint:hover{background:#303730;border-color:#596659}
html[data-theme="dark"] .endpoint-icon{background:#343d34;border-color:#536453;color:#b9d5bd}
html[data-theme="dark"] .endpoint-name{color:#e0e5df}
html[data-theme="dark"] .endpoint-protocol{background:#363f36;border-color:#535f53;color:#d1ded2}
html[data-theme="dark"] .endpoint-address{color:#b9c3b9}
html[data-theme="dark"] .endpoint-status{background:#334035;border-color:#526653;color:#bdd7c1}
html[data-theme="dark"] .endpoint-status.offline{background:#3b2a27;border-color:#76504a;color:#e6b0a7}
html[data-theme="dark"] .endpoint-status.pending{background:#343934;border-color:#565e56;color:#ccd3cc}
html[data-theme="dark"] .endpoint-metric>span{color:#b6c0b6}
html[data-theme="dark"] .endpoint-metric>strong{color:#e0e5df}
html[data-theme="dark"] .endpoint-metric>strong small{color:#b9c3b9}
html[data-theme="dark"] .event-row{border-color:#444c44}
html[data-theme="dark"] .event-row-title{color:#e0e5df}
html[data-theme="dark"] .event-category{background:#343b34;border-color:#515b51;color:#d4ddd4}
html[data-theme="dark"] .event-row-status{background:#39362d;color:#e0d2ac}
html[data-theme="dark"] .event-row.severity-error .event-row-status{background:#3b2a27;color:#e6b0a7}
html[data-theme="dark"] .event-row.severity-resolved .event-row-status{background:#303b32;color:#c6ddca}
html[data-theme="dark"] .compact-summary-count{background:#303730;border-color:#515a51;color:#d5ddd5}
html[data-theme="dark"] .compact-summary-count.warning{background:#39352b;border-color:#6b6042;color:#e2d2a3}
html[data-theme="dark"] .compact-summary-count.error{background:#3b2a27;border-color:#76504a;color:#e6b0a7}
html[data-theme="dark"] .compact-summary-count.success{background:#303b32;border-color:#526653;color:#c6ddca}
html[data-theme="dark"] .anomaly-details[open] #anomalies{background:#252925;border-color:#505950;color:#e0e5df}
html[data-theme="dark"] .compact-details #integrity,
html[data-theme="dark"] .compact-details #report{background:#202520;border-color:#4a524a;color:#d9e0d9}
html[data-theme="dark"] .auth-dialog{background:#252925;border-color:#4a524a;color:#e0e5df}
html[data-theme="dark"] .auth-dialog input{background:#303730;color:#e0e5df}
html[data-theme="dark"] *{scrollbar-color:#737e73 #232823}
html[data-theme="dark"] *::-webkit-scrollbar-track{background:#232823}
html[data-theme="dark"] *::-webkit-scrollbar-thumb{background:#737e73;border-color:#232823}
html[data-theme="dark"] *::-webkit-scrollbar-thumb:hover{background:#899589}
html[data-theme="dark"] .reliability-metric+.reliability-metric,
html[data-theme="dark"] .reliability-footnote{border-color:#444c44}
html[data-theme="dark"] #relStatus{color:#b9d2bd}
html[data-theme="dark"] .health-chart-axis{color:#c4cdc3}

/* Final dark graph tuning: clearer mint signal, readable neutral grid. */
html[data-theme="dark"] .health-trend-block{background:#202020;border-color:#494949}
html[data-theme="dark"] .health-chart-axis{color:#d4d4d4}
html[data-theme="dark"] .health-trend-title{color:#f0f0f0}


/* Graphite night palette: smooth charcoal layering, low-saturation highlights. */
html[data-theme="dark"]{
  --bg:#191c1e;
  --surface:#222628;
  --ink:#dce1de;
  --muted:#aeb7b2;
  --line:#3b4244;
  --soft:#2b3032;
  --good:#9db6a3;
  --bad:#d9a09a;
  --surface-raised:#2a3032;
  --surface-soft:#2d3335;
  --surface-inset:#1e2325;
  --chart-grid:#41494b;
  --chart-axis:#c0c8c4;
  --chart-series:#b9c3be;
  color-scheme:dark;
}
html[data-theme="dark"] body{background:#191c1e;color:#dce1de}
html[data-theme="dark"] .card,
html[data-theme="dark"] .methodology-panel,
html[data-theme="dark"] .endpoint-manager{background:#222628;border-color:#3b4244}
html[data-theme="dark"] .section{color:#b9c1bd}
html[data-theme="dark"] .environment-chip,
html[data-theme="dark"] .status-pill{background:#292f31;color:#d5dcd8;border-color:#41494b}
html[data-theme="dark"] button.secondary,
html[data-theme="dark"] .export,
html[data-theme="dark"] .theme-toggle,
html[data-theme="dark"] .endpoint-remove{background:#2b3133;color:#dce1de;border-color:#454d4f}
html[data-theme="dark"] button.secondary:hover,
html[data-theme="dark"] .export:hover,
html[data-theme="dark"] .theme-toggle:hover,
html[data-theme="dark"] .endpoint-remove:hover{background:#343b3d;border-color:#525b5d}
html[data-theme="dark"] button:not(.secondary):not(.danger){background:#b9c1bd;color:#242a2b;border-color:#b9c1bd}
html[data-theme="dark"] button:not(.secondary):not(.danger):hover{background:#c7ceca;border-color:#c7ceca}
html[data-theme="dark"] input{background:#292f31;color:#dce1de;border-color:#444c4e}
html[data-theme="dark"] input::placeholder{color:#9da8a3}
html[data-theme="dark"] input:focus{border-color:#899b90;box-shadow:0 0 0 3px rgba(153,171,160,.11)}
html[data-theme="dark"] .brand-mark{background:#2b3133;color:#dce1de;box-shadow:0 5px 16px rgba(0,0,0,.18)}
html[data-theme="dark"] .brand-title .brand-qms{color:#e0e4e1}
html[data-theme="dark"] .brand-title .brand-pulse{color:#9fb4a4}
html[data-theme="dark"] .brand-title-dot{background:#9fb4a4;box-shadow:0 0 0 3px rgba(159,180,164,.12)}
html[data-theme="dark"] .health-score-block{background:#202527;color:#dce1de}
html[data-theme="dark"] .health-ring-progress{stroke:#aab8b0}
html[data-theme="dark"] .health-ring-progress.healthy{stroke:#c4b58e}
html[data-theme="dark"] .health-ring-progress.degraded{stroke:#ca9189}
html[data-theme="dark"] .health-ring-track{stroke:rgba(220,225,222,.13)}
html[data-theme="dark"] .health-trend-block{background:#262c2e;border-color:#41494b}
html[data-theme="dark"] .health-stat,
html[data-theme="dark"] .health-component{background:#2b3133;border-color:#424a4c}
html[data-theme="dark"] .health-component-meter{background:#454d4f}
html[data-theme="dark"] .health-component-meter span{background:#aebbb3}
html[data-theme="dark"] .health-status-badge{background:#2d3335;color:#d4dbd6;border-color:#485052}
html[data-theme="dark"] .health-status-badge.excellent{background:#303935;color:#c2d0c6;border-color:#53635a}
html[data-theme="dark"] .health-status-badge.healthy{background:#38352d;color:#dfd1a9;border-color:#635b47}
html[data-theme="dark"] .health-status-badge.degraded{background:#392b29;color:#e2b1a9;border-color:#684b47}
html[data-theme="dark"] .chart-threshold{background:#2c3234;color:#d5dcd8;border-color:#485052}
html[data-theme="dark"] .methodology-panel{background:#23282a;border-color:#3e4648}
html[data-theme="dark"] .methodology-chip,
html[data-theme="dark"] .methodology-item{background:#2b3133;border-color:#444d4f;color:#d5dcd8}
html[data-theme="dark"] .methodology-index{background:#394143;color:#dce1de}
html[data-theme="dark"] .methodology-item code,
html[data-theme="dark"] .methodology-footnote code{background:#333a3c;border-color:#4a5355;color:#dce1de}
html[data-theme="dark"] .methodology-footnote a,
html[data-theme="dark"] .site-footer a{color:#aebeb2}
html[data-theme="dark"] .site-footer-inner{border-color:#3b4244}
html[data-theme="dark"] .footer-credit a{color:#dce1de}
html[data-theme="dark"] .endpoint-form{border-color:#3b4244}
html[data-theme="dark"] .endpoint-form input{background:#292f31;color:#dce1de;border-color:#444c4e}
html[data-theme="dark"] .endpoint-form input:focus{border-color:#899b90;box-shadow:0 0 0 3px rgba(153,171,160,.11)}
html[data-theme="dark"] .endpoint-capacity{background:#2b3133;border-color:#454d4f;color:#c4ccc7}
html[data-theme="dark"] .endpoint{background:#262c2e;border-color:#424a4c}
html[data-theme="dark"] .endpoint:hover{background:#2c3234;border-color:#50595b}
html[data-theme="dark"] .endpoint-icon{background:#303739;border-color:#4a5551;color:#b4c1b9}
html[data-theme="dark"] .endpoint-name{color:#dce1de}
html[data-theme="dark"] .endpoint-protocol{background:#323a3b;border-color:#4d5757;color:#ced6d1}
html[data-theme="dark"] .endpoint-address{color:#b4bdb8}
html[data-theme="dark"] .endpoint-status{background:#303833;border-color:#4b5b50;color:#b9cbbd}
html[data-theme="dark"] .endpoint-status.offline{background:#392b29;border-color:#684b47;color:#e2b1a9}
html[data-theme="dark"] .endpoint-status.pending{background:#32383a;border-color:#50595b;color:#c8cfcb}
html[data-theme="dark"] .endpoint-metric>span{color:#adb7b2}
html[data-theme="dark"] .endpoint-metric>strong{color:#dce1de}
html[data-theme="dark"] .endpoint-metric>strong small{color:#b4bdb8}
html[data-theme="dark"] .event-row{border-color:#3b4244}
html[data-theme="dark"] .event-row-title{color:#dce1de}
html[data-theme="dark"] .event-category{background:#303638;border-color:#485153;color:#d0d7d3}
html[data-theme="dark"] .event-row-status{background:#38352d;color:#ddd0ad}
html[data-theme="dark"] .event-row.severity-error .event-row-status{background:#392b29;color:#e2b1a9}
html[data-theme="dark"] .event-row.severity-resolved .event-row-status{background:#303833;color:#c3d0c6}
html[data-theme="dark"] .compact-summary-count{background:#2b3133;border-color:#454d4f;color:#d0d7d3}
html[data-theme="dark"] .compact-summary-count.warning{background:#38352d;border-color:#635b47;color:#dfd1a9}
html[data-theme="dark"] .compact-summary-count.error{background:#392b29;border-color:#684b47;color:#e2b1a9}
html[data-theme="dark"] .compact-summary-count.success{background:#303833;border-color:#4b5b50;color:#c3d0c6}
html[data-theme="dark"] .anomaly-details[open] #anomalies{background:#222628;border-color:#485052;color:#dce1de}
html[data-theme="dark"] .compact-details #integrity,
html[data-theme="dark"] .compact-details #report{background:#1e2325;border-color:#41494b;color:#d3dad6}
html[data-theme="dark"] .auth-dialog{background:#222628;border-color:#41494b;color:#dce1de}
html[data-theme="dark"] .auth-dialog input{background:#2b3133;color:#dce1de}
html[data-theme="dark"] *{scrollbar-color:#626b6d #202527}
html[data-theme="dark"] *::-webkit-scrollbar-track{background:#202527}
html[data-theme="dark"] *::-webkit-scrollbar-thumb{background:#626b6d;border-color:#202527}
html[data-theme="dark"] *::-webkit-scrollbar-thumb:hover{background:#7a8587}
html[data-theme="dark"] .reliability-metric+.reliability-metric,
html[data-theme="dark"] .reliability-footnote{border-color:#3b4244}
html[data-theme="dark"] #relStatus{color:#b4c3b7}
html[data-theme="dark"] .health-chart-axis{color:#c0c8c4}


/* Color-wheel refinement: cool analogous blue/cyan accents with restrained warm complements. */
html[data-theme="dark"]{
  --bg:#1b2025;
  --surface:#252d34;
  --ink:#e2e8ec;
  --muted:#acb8c1;
  --line:#414c55;
  --soft:#2d363e;
  --good:#9abdae;
  --bad:#d69a91;
  --surface-raised:#2d363e;
  --surface-soft:#303a42;
  --surface-inset:#20272d;
  --chart-grid:#4c5963;
  --chart-axis:#c5d0d7;
  --chart-series:#91bad2;
  color-scheme:dark;
}
html[data-theme="dark"] body{background:#1b2025;color:#e2e8ec}
html[data-theme="dark"] .card,
html[data-theme="dark"] .methodology-panel,
html[data-theme="dark"] .endpoint-manager{background:#252d34;border-color:#414c55}
html[data-theme="dark"] .section{color:#bdc8cf}
html[data-theme="dark"] .environment-chip,
html[data-theme="dark"] .status-pill{background:#2b343c;color:#d9e1e6;border-color:#46535e}
html[data-theme="dark"] button.secondary,
html[data-theme="dark"] .export,
html[data-theme="dark"] .theme-toggle,
html[data-theme="dark"] .endpoint-remove{background:#303a42;color:#e0e7eb;border-color:#4b5862}
html[data-theme="dark"] button.secondary:hover,
html[data-theme="dark"] .export:hover,
html[data-theme="dark"] .theme-toggle:hover,
html[data-theme="dark"] .endpoint-remove:hover{background:#39454e;border-color:#5d6b76}
html[data-theme="dark"] button:not(.secondary):not(.danger){background:#aec4cf;color:#202a31;border-color:#aec4cf}
html[data-theme="dark"] button:not(.secondary):not(.danger):hover{background:#bed1da;border-color:#bed1da}
html[data-theme="dark"] input{background:#2b343c;color:#e2e8ec;border-color:#46525c}
html[data-theme="dark"] input::placeholder{color:#a0adb6}
html[data-theme="dark"] input:focus{border-color:#87b4cd;box-shadow:0 0 0 3px rgba(135,180,205,.14)}
html[data-theme="dark"] .brand-mark{background:#303a42;color:#e2e8ec;box-shadow:0 5px 16px rgba(0,0,0,.18)}
html[data-theme="dark"] .brand-title .brand-qms{color:#e2e8ec}
html[data-theme="dark"] .brand-title .brand-pulse{color:#a1c4c0}
html[data-theme="dark"] .brand-title-dot{background:#a1c4c0;box-shadow:0 0 0 3px rgba(161,196,192,.14)}
html[data-theme="dark"] .health-score-block{background:linear-gradient(150deg,#27343d 0%,#222c33 100%);color:#e2e8ec;border:1px solid #465762}
html[data-theme="dark"] .health-ring-track{stroke:rgba(197,211,220,.16)}
html[data-theme="dark"] .health-ring-progress{stroke:#91bad2}
html[data-theme="dark"] .health-ring-progress.excellent{stroke:#91bad2}
html[data-theme="dark"] .health-ring-progress.healthy{stroke:#c4ad82}
html[data-theme="dark"] .health-ring-progress.degraded{stroke:#d69a91}
html[data-theme="dark"] .health-trend-block{background:#29333b;border-color:#485762}
html[data-theme="dark"] .health-trend-title{color:#e5ebef}
html[data-theme="dark"] .health-kicker{color:#a9c0cd}
html[data-theme="dark"] .health-chart-axis{color:#c5d0d7}
html[data-theme="dark"] .health-stat,
html[data-theme="dark"] .health-component{background:#2d3740;border-color:#46535e}
html[data-theme="dark"] .health-stat-label,
html[data-theme="dark"] .health-components-heading{color:#b8c6ce}
html[data-theme="dark"] .health-stat-value{color:#e6edf1}
html[data-theme="dark"] .health-stat-sub,
html[data-theme="dark"] .health-component .sub{color:#bac6cd}
html[data-theme="dark"] .health-component{border-top:2px solid #53616b}
html[data-theme="dark"] .health-component:nth-child(1){border-top-color:#82b8b0}
html[data-theme="dark"] .health-component:nth-child(2){border-top-color:#8fbad5}
html[data-theme="dark"] .health-component:nth-child(3){border-top-color:#aaa3ce}
html[data-theme="dark"] .health-component:nth-child(4){border-top-color:#c7ad7b}
html[data-theme="dark"] .health-component-meter{background:#46535d}
html[data-theme="dark"] .health-component:nth-child(1) .health-component-meter span{background:#82b8b0}
html[data-theme="dark"] .health-component:nth-child(2) .health-component-meter span{background:#8fbad5}
html[data-theme="dark"] .health-component:nth-child(3) .health-component-meter span{background:#aaa3ce}
html[data-theme="dark"] .health-component:nth-child(4) .health-component-meter span{background:#c7ad7b}
html[data-theme="dark"] .health-status-badge{background:#303a42;color:#dbe4e9;border-color:#4b5862}
html[data-theme="dark"] .health-status-badge.excellent{background:#2e3b3d;color:#b5d4d0;border-color:#54716f}
html[data-theme="dark"] .health-status-badge.healthy{background:#3b372d;color:#e0cd9e;border-color:#695d43}
html[data-theme="dark"] .health-status-badge.degraded{background:#3c2e2c;color:#e8b4aa;border-color:#72514b}
html[data-theme="dark"] .chart-threshold{background:#303b44;color:#d0dce3;border-color:#4d5b66}
html[data-theme="dark"] .methodology-panel{background:#252e35;border-color:#414e57}
html[data-theme="dark"] .methodology-chip,
html[data-theme="dark"] .methodology-item{background:#2d3740;border-color:#46535e;color:#d9e2e7}
html[data-theme="dark"] .methodology-index{background:#3b4953;color:#dce8ed}
html[data-theme="dark"] .methodology-item code,
html[data-theme="dark"] .methodology-footnote code{background:#35414a;border-color:#4d5b65;color:#dce6eb}
html[data-theme="dark"] .methodology-footnote a,
html[data-theme="dark"] .site-footer a{color:#a9c9d4}
html[data-theme="dark"] .site-footer-inner{border-color:#414c55}
html[data-theme="dark"] .footer-credit a{color:#e2e8ec}
html[data-theme="dark"] .endpoint-form{border-color:#414c55}
html[data-theme="dark"] .endpoint-form input{background:#2b343c;color:#e2e8ec;border-color:#46525c}
html[data-theme="dark"] .endpoint-form input:focus{border-color:#87b4cd;box-shadow:0 0 0 3px rgba(135,180,205,.14)}
html[data-theme="dark"] .endpoint-capacity{background:#303a42;border-color:#4b5862;color:#cbd6dc}
html[data-theme="dark"] .endpoint{background:#29333b;border-color:#45525c}
html[data-theme="dark"] .endpoint:hover{background:#303b44;border-color:#53636f}
html[data-theme="dark"] .endpoint-icon{background:#34414a;border-color:#50616c;color:#b2cbd7}
html[data-theme="dark"] .endpoint-name{color:#e2e8ec}
html[data-theme="dark"] .endpoint-protocol{background:#35414a;border-color:#4e5b65;color:#d2dfe5}
html[data-theme="dark"] .endpoint-address{color:#bcc8ce}
html[data-theme="dark"] .endpoint-status{background:#303e3d;border-color:#4c6663;color:#b8d2cb}
html[data-theme="dark"] .endpoint-status.offline{background:#3c2e2c;border-color:#72514b;color:#e8b4aa}
html[data-theme="dark"] .endpoint-status.pending{background:#343d43;border-color:#515f68;color:#cbd5db}
html[data-theme="dark"] .endpoint-metric>span{color:#b6c3ca}
html[data-theme="dark"] .endpoint-metric>strong{color:#e2e8ec}
html[data-theme="dark"] .endpoint-metric>strong small{color:#bdc9cf}
html[data-theme="dark"] .event-row{border-color:#414c55}
html[data-theme="dark"] .event-row-title{color:#e2e8ec}
html[data-theme="dark"] .event-category{background:#303b43;border-color:#4a5862;color:#d3dde2}
html[data-theme="dark"] .event-row-status{background:#3b372d;color:#e0cd9e}
html[data-theme="dark"] .event-row.severity-error .event-row-status{background:#3c2e2c;color:#e8b4aa}
html[data-theme="dark"] .event-row.severity-resolved .event-row-status{background:#303e3d;color:#b8d2cb}
html[data-theme="dark"] .compact-summary-count{background:#303a42;border-color:#4b5862;color:#d7e0e5}
html[data-theme="dark"] .compact-summary-count.warning{background:#3b372d;border-color:#695d43;color:#e0cd9e}
html[data-theme="dark"] .compact-summary-count.error{background:#3c2e2c;border-color:#72514b;color:#e8b4aa}
html[data-theme="dark"] .compact-summary-count.success{background:#303e3d;border-color:#4c6663;color:#b8d2cb}
html[data-theme="dark"] .anomaly-details[open] #anomalies{background:#252d34;border-color:#4a5862;color:#e2e8ec}
html[data-theme="dark"] .compact-details #integrity,
html[data-theme="dark"] .compact-details #report{background:#20272d;border-color:#46535e;color:#d9e2e7}
html[data-theme="dark"] .auth-dialog{background:#252d34;border-color:#46535e;color:#e2e8ec}
html[data-theme="dark"] .auth-dialog input{background:#2d363e;color:#e2e8ec}
html[data-theme="dark"] *{scrollbar-color:#64727c #20272d}
html[data-theme="dark"] *::-webkit-scrollbar-track{background:#20272d}
html[data-theme="dark"] *::-webkit-scrollbar-thumb{background:#64727c;border-color:#20272d}
html[data-theme="dark"] *::-webkit-scrollbar-thumb:hover{background:#81919b}
html[data-theme="dark"] .reliability-metric+.reliability-metric,
html[data-theme="dark"] .reliability-footnote{border-color:#414c55}
html[data-theme="dark"] #relStatus{color:#b5d0c9}


/* Neutral near-black graphite theme: remove the cool blue cast and keep soft tonal depth. */
html[data-theme="dark"]{
  --bg:#171717;
  --surface:#202020;
  --ink:#e4e2de;
  --muted:#aaa8a2;
  --line:#393939;
  --soft:#292929;
  --good:#aebcaf;
  --bad:#d4a19a;
  --surface-raised:#292929;
  --surface-soft:#2d2d2d;
  --surface-inset:#1a1a1a;
  --chart-grid:#414141;
  --chart-axis:#c2c0bb;
  --chart-series:#c2c0bb;
  color-scheme:dark;
}
html[data-theme="dark"] body{background:#171717;color:#e4e2de}
html[data-theme="dark"] .card,
html[data-theme="dark"] .methodology-panel,
html[data-theme="dark"] .endpoint-manager{background:#202020;border-color:#393939}
html[data-theme="dark"] .section{color:#bcbab4}
html[data-theme="dark"] .environment-chip,
html[data-theme="dark"] .status-pill{background:#262626;color:#dedcd7;border-color:#444444}
html[data-theme="dark"] button.secondary,
html[data-theme="dark"] .export,
html[data-theme="dark"] .theme-toggle,
html[data-theme="dark"] .endpoint-remove{background:#292929;color:#e1dfda;border-color:#484848}
html[data-theme="dark"] button.secondary:hover,
html[data-theme="dark"] .export:hover,
html[data-theme="dark"] .theme-toggle:hover,
html[data-theme="dark"] .endpoint-remove:hover{background:#333333;border-color:#595959}
html[data-theme="dark"] button:not(.secondary):not(.danger){background:#c2c0ba;color:#242424;border-color:#c2c0ba}
html[data-theme="dark"] button:not(.secondary):not(.danger):hover{background:#d0cec8;border-color:#d0cec8}
html[data-theme="dark"] input{background:#262626;color:#e4e2de;border-color:#454545}
html[data-theme="dark"] input::placeholder{color:#999791}
html[data-theme="dark"] input:focus{border-color:#8e9c91;box-shadow:0 0 0 3px rgba(142,156,145,.11)}
html[data-theme="dark"] .brand-mark{background:#292929;color:#e4e2de;box-shadow:0 5px 16px rgba(0,0,0,.2)}
html[data-theme="dark"] .brand-title .brand-qms{color:#e4e2de}
html[data-theme="dark"] .brand-title .brand-pulse{color:#aab8ab}
html[data-theme="dark"] .brand-title-dot{background:#aab8ab;box-shadow:0 0 0 3px rgba(170,184,171,.12)}
html[data-theme="dark"] .health-score-block{background:linear-gradient(155deg,#242424 0%,#1e1e1e 100%);color:#e4e2de;border:1px solid #3f3f3f}
html[data-theme="dark"] .health-ring-track{stroke:rgba(226,224,218,.13)}
html[data-theme="dark"] .health-ring-progress,
html[data-theme="dark"] .health-ring-progress.excellent{stroke:#b7b9b2}
html[data-theme="dark"] .health-ring-progress.healthy{stroke:#c2b18b}
html[data-theme="dark"] .health-ring-progress.degraded{stroke:#cc938a}
html[data-theme="dark"] .health-ring-progress.neutral{stroke:#898983}
html[data-theme="dark"] .health-trend-block{background:#242424;border-color:#414141}
html[data-theme="dark"] .health-trend-title{color:#e4e2de}
html[data-theme="dark"] .health-kicker{color:#bcbab4}
html[data-theme="dark"] .health-chart-axis{color:#c2c0bb}
html[data-theme="dark"] .health-stat,
html[data-theme="dark"] .health-component{background:#292929;border-color:#414141}
html[data-theme="dark"] .health-stat-label,
html[data-theme="dark"] .health-components-heading{color:#bcbab4}
html[data-theme="dark"] .health-stat-value{color:#e4e2de}
html[data-theme="dark"] .health-stat-sub,
html[data-theme="dark"] .health-component .sub{color:#b8b6b0}
html[data-theme="dark"] .health-component{border-top:2px solid #66645e}
html[data-theme="dark"] .health-component:nth-child(1){border-top-color:#8da99a}
html[data-theme="dark"] .health-component:nth-child(2){border-top-color:#929b9f}
html[data-theme="dark"] .health-component:nth-child(3){border-top-color:#a49ba8}
html[data-theme="dark"] .health-component:nth-child(4){border-top-color:#b6a47e}
html[data-theme="dark"] .health-component-meter{background:#414141}
html[data-theme="dark"] .health-component:nth-child(1) .health-component-meter span{background:#8da99a}
html[data-theme="dark"] .health-component:nth-child(2) .health-component-meter span{background:#929b9f}
html[data-theme="dark"] .health-component:nth-child(3) .health-component-meter span{background:#a49ba8}
html[data-theme="dark"] .health-component:nth-child(4) .health-component-meter span{background:#b6a47e}
html[data-theme="dark"] .health-status-badge{background:#292929;color:#d8d6d0;border-color:#484848}
html[data-theme="dark"] .health-status-badge.excellent{background:#2b302b;color:#c1cec2;border-color:#505c51}
html[data-theme="dark"] .health-status-badge.healthy{background:#332f27;color:#d7c69b;border-color:#5f553e}
html[data-theme="dark"] .health-status-badge.degraded{background:#382927;color:#e0aaa1;border-color:#674842}
html[data-theme="dark"] .chart-threshold{background:#2a2a2a;color:#d8d6d0;border-color:#484848}
html[data-theme="dark"] .methodology-panel{background:#202020;border-color:#3b3b3b}
html[data-theme="dark"] .methodology-chip,
html[data-theme="dark"] .methodology-item{background:#292929;border-color:#444444;color:#d8d6d0}
html[data-theme="dark"] .methodology-index{background:#383838;color:#e1dfda}
html[data-theme="dark"] .methodology-item code,
html[data-theme="dark"] .methodology-footnote code{background:#333333;border-color:#4a4a4a;color:#e0ded8}
html[data-theme="dark"] .methodology-footnote a,
html[data-theme="dark"] .site-footer a{color:#b2c0b3}
html[data-theme="dark"] .site-footer-inner{border-color:#393939}
html[data-theme="dark"] .footer-credit a{color:#e4e2de}
html[data-theme="dark"] .endpoint-form{border-color:#393939}
html[data-theme="dark"] .endpoint-form input{background:#262626;color:#e4e2de;border-color:#454545}
html[data-theme="dark"] .endpoint-form input:focus{border-color:#8e9c91;box-shadow:0 0 0 3px rgba(142,156,145,.11)}
html[data-theme="dark"] .endpoint-capacity{background:#292929;border-color:#484848;color:#cbc9c2}
html[data-theme="dark"] .endpoint{background:#242424;border-color:#414141}
html[data-theme="dark"] .endpoint:hover{background:#2b2b2b;border-color:#555555}
html[data-theme="dark"] .endpoint-icon{background:#303030;border-color:#4a4a4a;color:#b9c1b7}
html[data-theme="dark"] .endpoint-name{color:#e4e2de}
html[data-theme="dark"] .endpoint-protocol{background:#333333;border-color:#4a4a4a;color:#d6d4ce}
html[data-theme="dark"] .endpoint-address{color:#b8b6b0}
html[data-theme="dark"] .endpoint-status{background:#2c332d;border-color:#4d5b4e;color:#bacbbb}
html[data-theme="dark"] .endpoint-status.offline{background:#382927;border-color:#674842;color:#e0aaa1}
html[data-theme="dark"] .endpoint-status.pending{background:#303030;border-color:#505050;color:#ceccc6}
html[data-theme="dark"] .endpoint-metric>span{color:#b7b5af}
html[data-theme="dark"] .endpoint-metric>strong{color:#e4e2de}
html[data-theme="dark"] .endpoint-metric>strong small{color:#b8b6b0}
html[data-theme="dark"] .event-row{border-color:#3d3d3d}
html[data-theme="dark"] .event-row-title{color:#e4e2de}
html[data-theme="dark"] .event-category{background:#303030;border-color:#484848;color:#d6d4ce}
html[data-theme="dark"] .event-row-status{background:#332f27;color:#d7c69b}
html[data-theme="dark"] .event-row.severity-error .event-row-status{background:#382927;color:#e0aaa1}
html[data-theme="dark"] .event-row.severity-resolved .event-row-status{background:#2c332d;color:#c1cec2}
html[data-theme="dark"] .compact-summary-count{background:#292929;border-color:#484848;color:#d6d4ce}
html[data-theme="dark"] .compact-summary-count.warning{background:#332f27;border-color:#5f553e;color:#d7c69b}
html[data-theme="dark"] .compact-summary-count.error{background:#382927;border-color:#674842;color:#e0aaa1}
html[data-theme="dark"] .compact-summary-count.success{background:#2c332d;border-color:#4d5b4e;color:#c1cec2}
html[data-theme="dark"] .anomaly-details[open] #anomalies{background:#202020;border-color:#484848;color:#e4e2de}
html[data-theme="dark"] .compact-details #integrity,
html[data-theme="dark"] .compact-details #report{background:#1a1a1a;border-color:#414141;color:#d8d6d0}
html[data-theme="dark"] .auth-dialog{background:#202020;border-color:#414141;color:#e4e2de}
html[data-theme="dark"] .auth-dialog input{background:#292929;color:#e4e2de}
html[data-theme="dark"] *{scrollbar-color:#626262 #202020}
html[data-theme="dark"] *::-webkit-scrollbar-track{background:#202020}
html[data-theme="dark"] *::-webkit-scrollbar-thumb{background:#626262;border-color:#202020}
html[data-theme="dark"] *::-webkit-scrollbar-thumb:hover{background:#7a7a7a}
html[data-theme="dark"] .reliability-metric+.reliability-metric,
html[data-theme="dark"] .reliability-footnote{border-color:#3d3d3d}
html[data-theme="dark"] #relStatus{color:#b9c6b9}


/* Network health panel: a restrained color hierarchy for dark mode. */
html[data-theme="dark"] .health-panel{
  background:
    radial-gradient(ellipse at 82% 0%,rgba(151,174,158,.075),transparent 38%),
    linear-gradient(145deg,#242724 0%,#202220 58%,#222421 100%);
  border-color:#454a43;
  box-shadow:0 12px 34px rgba(0,0,0,.14),inset 0 1px 0 rgba(255,255,255,.025);
}
html[data-theme="dark"] .health-panel-head .health-kicker{color:#b5c2b6}
html[data-theme="dark"] .health-heading{color:#f0f0eb}
html[data-theme="dark"] .health-intro{color:#bdc2ba}
html[data-theme="dark"] .health-score-block{
  position:relative;
  overflow:hidden;
  background:
    radial-gradient(circle at 50% 42%,rgba(143,177,151,.12),transparent 48%),
    linear-gradient(160deg,#2d342e 0%,#242824 65%,#20231f 100%);
  border:1px solid #505b50;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.035),0 8px 22px rgba(0,0,0,.12);
}
html[data-theme="dark"] .health-score-caption{color:#c2cec2}
html[data-theme="dark"] .health-ring-track{stroke:rgba(206,216,204,.16)}
html[data-theme="dark"] .health-ring-progress,
html[data-theme="dark"] .health-ring-progress.excellent{
  stroke:#a8c9af;
  filter:drop-shadow(0 0 5px rgba(168,201,175,.22));
}
html[data-theme="dark"] .health-ring-progress.healthy{stroke:#c5ad7e}
html[data-theme="dark"] .health-ring-progress.degraded{stroke:#d39a90}
html[data-theme="dark"] .health-score-number{color:#f3f3ee}
html[data-theme="dark"] .health-score-label,
html[data-theme="dark"] .health-coverage{color:#c2c9c0}
html[data-theme="dark"] .health-trend-block{
  background:linear-gradient(150deg,#2b302b 0%,#252925 100%);
  border-color:#4a5149;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.025);
}
html[data-theme="dark"] .health-trend-title{color:#f0f0eb}
html[data-theme="dark"] .health-kicker{color:#c1c9c0}
html[data-theme="dark"] .health-sample-count{
  color:#d2d7d0;
  background:#303630;
  border-color:#505a50;
}
html[data-theme="dark"]{
  --chart-grid:#4b514a;
  --chart-axis:#c8cec5;
  --chart-series:#c0d0c2;
}
html[data-theme="dark"] .health-chart-axis{color:#c9cfc7}
html[data-theme="dark"] .health-stat-grid{gap:9px}
html[data-theme="dark"] .health-stat{
  background:linear-gradient(145deg,#303530 0%,#292d29 100%);
  border:1px solid #4b534a;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.025);
}
html[data-theme="dark"] .health-stat:nth-child(1){
  background:linear-gradient(145deg,#2d3730 0%,#292e2a 100%);
  border-color:#506052;
}
html[data-theme="dark"] .health-stat:nth-child(2){
  background:linear-gradient(145deg,#343039 0%,#2b292f 100%);
  border-color:#5b5362;
}
html[data-theme="dark"] .health-stat:nth-child(3){
  background:linear-gradient(145deg,#373329 0%,#2c2a25 100%);
  border-color:#625740;
}
html[data-theme="dark"] .health-stat-label{color:#c4cbc2}
html[data-theme="dark"] .health-stat-value{color:#f0f1eb}
html[data-theme="dark"] .health-stat-sub{color:#c0c6bd}
html[data-theme="dark"] .health-components-heading{color:#c5ccc3}
html[data-theme="dark"] .health-component{
  position:relative;
  overflow:hidden;
  background:linear-gradient(155deg,#303530 0%,#282c29 100%);
  border:1px solid #485048;
  border-top:2px solid #777d74;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.025),0 4px 12px rgba(0,0,0,.08);
  transition:background .18s ease,border-color .18s ease,transform .18s ease;
}
html[data-theme="dark"] .health-component:nth-child(1){
  border-top-color:#8fb6a0;
  background:linear-gradient(155deg,#2e3831 0%,#292e2a 100%);
}
html[data-theme="dark"] .health-component:nth-child(2){
  border-top-color:#b39eae;
  background:linear-gradient(155deg,#353039 0%,#2b292e 100%);
}
html[data-theme="dark"] .health-component:nth-child(3){
  border-top-color:#aaa0bd;
  background:linear-gradient(155deg,#34313b 0%,#2a2930 100%);
}
html[data-theme="dark"] .health-component:nth-child(4){
  border-top-color:#c1aa7b;
  background:linear-gradient(155deg,#38342b 0%,#2c2a25 100%);
}
html[data-theme="dark"] .health-component:hover{
  transform:translateY(-1px);
  border-color:#62695f;
}
html[data-theme="dark"] .health-component .label{color:#c3cbc2}
html[data-theme="dark"] .health-component-score{color:#f0f1eb}
html[data-theme="dark"] .health-component .sub{color:#c4c9c1}
html[data-theme="dark"] .health-component-meter{
  height:6px;
  background:#4a5049;
  border-radius:999px;
}
html[data-theme="dark"] .health-component:nth-child(1) .health-component-meter span{
  background:linear-gradient(90deg,#739b84,#a5cbb1);
  box-shadow:0 0 8px rgba(143,182,160,.18);
}
html[data-theme="dark"] .health-component:nth-child(2) .health-component-meter span{
  background:linear-gradient(90deg,#968295,#c4adbe);
  box-shadow:0 0 8px rgba(179,158,174,.15);
}
html[data-theme="dark"] .health-component:nth-child(3) .health-component-meter span{
  background:linear-gradient(90deg,#8f84a7,#b9aed0);
  box-shadow:0 0 8px rgba(170,160,189,.15);
}
html[data-theme="dark"] .health-component:nth-child(4) .health-component-meter span{
  background:linear-gradient(90deg,#9c875d,#d0b77f);
  box-shadow:0 0 8px rgba(193,170,123,.16);
}
html[data-theme="dark"] .health-method{
  color:#c1c7be;
  border-color:#454c44;
}
html[data-theme="dark"] .health-history-note{color:#adb5ab}
html[data-theme="dark"] .health-status-badge.excellent{
  color:#c6ddca;
  background:linear-gradient(135deg,#303a32,#2a302b);
  border-color:#566b59;
  box-shadow:0 0 14px rgba(143,182,160,.08);
}
@media(max-width:650px){
  html[data-theme="dark"] .health-stat-grid{gap:7px}
  html[data-theme="dark"] .health-component{box-shadow:inset 0 1px 0 rgba(255,255,255,.02)}
}


/* Refined monitoring state indicator */
.reliability-state{display:flex;align-items:center;margin-top:10px;min-height:37px}
.reliability-state-pill{display:inline-flex;align-items:center;gap:9px;min-height:34px;padding:6px 12px;border:1px solid #cbd8ce;border-radius:7px;background:#edf3ed;color:#42654b;font-size:14px;font-weight:800;letter-spacing:.8px;line-height:1;font-variant-numeric:tabular-nums}
.reliability-state-dot{width:8px;height:8px;flex:0 0 8px;border-radius:50%;background:#5b8a68;box-shadow:0 0 0 3px rgba(91,138,104,.13)}
.reliability-state-pill.is-active .reliability-state-dot{background:#4f9364;box-shadow:0 0 0 3px rgba(79,147,100,.14)}
.reliability-state-pill.is-stopped{background:#f1efeb;border-color:#dedbd4;color:#77736b}
.reliability-state-pill.is-stopped .reliability-state-dot{background:#99948a;box-shadow:0 0 0 3px rgba(153,148,138,.13)}
html[data-theme="dark"] .reliability-state-pill{background:#303831;border-color:#566357;color:#c8d6ca}
html[data-theme="dark"] .reliability-state-pill.is-active .reliability-state-dot{background:#a8c6ad;box-shadow:0 0 0 3px rgba(168,198,173,.14)}
html[data-theme="dark"] .reliability-state-pill.is-stopped{background:#30302d;border-color:#55534d;color:#c5c1b8}
html[data-theme="dark"] .reliability-state-pill.is-stopped .reliability-state-dot{background:#a39e92;box-shadow:0 0 0 3px rgba(163,158,146,.12)}
@media(max-width:480px){.reliability-state{margin-top:7px;min-height:32px}.reliability-state-pill{min-height:31px;font-size:13px}}


.rpc-stats-note{
  display:block;
  box-sizing:border-box;
  width:100%;
  margin:12px 0 22px;
  padding:10px 13px;
  border:1px solid var(--line);
  border-radius:8px;
  background:var(--soft);
  color:var(--muted);
  font-size:11.5px;
  line-height:1.55;
  clear:both;
}
html[data-theme="dark"] .rpc-stats-note{
  background:#292929;
  border-color:#414141;
  color:#c2c0ba;
}


/* Stronger hierarchy for operational section headings and metric labels. */
.section{
  display:flex;
  align-items:center;
  min-height:17px;
  margin:28px 0 11px;
  padding-left:10px;
  border-left:3px solid #849b88;
  color:#414840;
  font-size:12px;
  font-weight:850;
  letter-spacing:1.25px;
  line-height:1.35;
}
.card.metric .label{
  color:#525a52;
  font-size:12px;
  font-weight:800;
  letter-spacing:1px;
  line-height:1.4;
}
.card.metric .value{margin-top:15px}
.card.metric .sub{
  color:#60685f;
  font-size:12px;
  line-height:1.5;
}
html[data-theme="dark"] .section{
  color:#d0d3cc;
  border-left-color:#8f9c90;
}
html[data-theme="dark"] .card.metric .label{
  color:#d0d3cc;
}
html[data-theme="dark"] .card.metric .sub{
  color:#b9beb6;
}
@media(max-width:650px){
  .section{font-size:11.5px;letter-spacing:1.05px;margin:24px 0 10px;padding-left:9px}
  .card.metric .label{font-size:11.5px}
}

</style></head><body><main>
<header class="masthead"><div class="brand-lockup">
  <div class="brand-mark" aria-hidden="true">
    <svg viewBox="0 0 48 48" role="presentation">
      <circle cx="24" cy="24" r="17.5" fill="none" stroke="currentColor" stroke-width="2.8" opacity=".24"/>
      <path d="M34.8 32.4A13.5 13.5 0 1 1 37.4 24" fill="none" stroke="currentColor" stroke-width="3.1" stroke-linecap="round"/>
      <path d="M13 25h6l3.8-8 5.5 14 4.1-8H39" fill="none" stroke="#9fc2b5" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
  </div>
  <div class="brand-copy">
    <div class="brand-eyebrow">INDEPENDENT NETWORK OBSERVABILITY</div>
    <div class="brand-title" aria-label="QMS Pulse"><span class="brand-qms">QMS</span><span class="brand-pulse">Pulse</span><span class="brand-title-dot"></span></div>
    <div class="brand-subtitle">Live RPC, block production &amp; finality intelligence</div>
  </div>
</div><div class="header-right"><div class="environment-chip"><span class="environment-dot"></span> TESTNET 2</div><button class="secondary theme-toggle" id="themeToggle" type="button" aria-label="Switch to dark mode" aria-pressed="false"><span id="themeToggleIcon" class="theme-toggle-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20.2 15.2A8.4 8.4 0 0 1 8.8 3.8 8.6 8.6 0 1 0 20.2 15.2Z"/></svg></span><span id="themeToggleLabel">Dark mode</span></button><div class="actions"><div class="pill status-pill" id="connection" aria-live="polite">SYSTEM READY</div><button class="secondary" id="adminLogout" type="button" style="display:none" onclick="logoutAdmin()">Admin logout</button></div></div></header>
<div class="section">MONITORING CONTROL</div><div class="card actions"><div id="benchmarkStatus" class="status">Benchmark stopped</div><button onclick="control('start')">Start monitoring</button><button class="danger" onclick="control('stop')">Stop</button><a class="export" href="/api/export">Export CSV</a></div>
<div class="section">NETWORK INTELLIGENCE</div>
<div class="card health-panel">
  <div class="health-panel-head">
    <div><div class="health-kicker">QMS TESTNET 2 / LIVE OBSERVABILITY</div><div class="health-heading">Network health</div><div class="health-intro">A live view of RPC reliability, block production and finality signals.</div></div>
    <div class="health-status-badge neutral" id="healthStatusBadge"><span class="health-status-dot"></span><span id="healthStatus">CALCULATING</span></div>
  </div>
  <div class="health-overview">
    <div class="health-score-block">
      <div class="health-score-caption">COMPOSITE HEALTH SCORE</div>
      <div class="health-ring">
        <svg viewBox="0 0 180 180" role="img" aria-label="Composite network health score">
          <circle class="health-ring-track" cx="90" cy="90" r="78"></circle>
          <circle class="health-ring-progress neutral" id="healthRingProgress" cx="90" cy="90" r="78" transform="rotate(-90 90 90)" stroke-dasharray="490.09" stroke-dashoffset="490.09"></circle>
        </svg>
        <div class="health-ring-center"><div class="health-score-number"><span id="healthScore">--</span><small>/100</small></div><div class="health-score-label">NETWORK SCORE</div></div>
      </div>
      <div class="health-coverage" id="healthCoverage">0% of scoring weight available</div>
    </div>
    <div class="health-trend-block">
      <div class="health-trend-head"><div><div class="health-kicker">PERFORMANCE OVER TIME</div><div class="health-trend-title">Recorded score history</div></div><div class="health-sample-count" id="healthSamples">0 samples</div></div>
      <svg id="healthHistoryChart" class="health-chart" viewBox="0 0 1000 250" role="img" aria-label="Network health score history over the last 24 hours"><text x="52" y="34" fill=""+axisColor+"" font-size="16">Waiting for persisted score samples</text></svg>
      <div class="health-chart-axis"><span id="healthFirstAt">FIRST SAMPLE</span><span id="healthLastAt">LATEST SAMPLE</span></div>
      <div class="health-stat-grid">
        <div class="health-stat"><div class="health-stat-label">RECORDED AVERAGE</div><div class="health-stat-value" id="health24Average">--</div><div class="health-stat-sub">Score / 100</div></div>
        <div class="health-stat"><div class="health-stat-label">LOW · HIGH</div><div class="health-stat-value" id="health24Range">--</div><div class="health-stat-sub">Observed score range</div></div>
        <div class="health-stat"><div class="health-stat-label">PREVIOUS WINDOW</div><div class="health-stat-value" id="health24Change">Building baseline</div><div class="health-stat-sub" id="health24Note">A full comparison window is not available yet.</div></div>
      </div>
    </div>
  </div>
  <div class="health-components-heading"><span>HEALTH DIMENSIONS</span><span>WEIGHTED PERFORMANCE</span></div>
  <div class="grid health-components" id="healthComponents"></div>
  <div class="health-method" id="healthMethod">Weighted score from RPC availability, RPC latency, block production and finality. Heuristic indicator, not an official QMS score.</div>
  <div class="health-history-note" id="healthHistoryNote">Scores are stored once per successful monitoring cycle. Historical tracking starts with this feature; earlier scores are not backfilled.</div>
</div>
<div class="section">RPC PERFORMANCE</div><div class="grid">
<div class="card metric"><div class="label">TOTAL CHECKS</div><div class="value" id="checks">--</div></div><div class="card metric"><div class="label">AVERAGE LATENCY</div><div class="value" id="average">--</div></div><div class="card metric"><div class="label">MEDIAN LATENCY</div><div class="value" id="median">--</div></div><div class="card metric"><div class="label">P95 LATENCY</div><div class="value" id="p95">--</div></div><div class="card metric"><div class="label">SUCCESSFUL</div><div class="value" id="success">--</div></div><div class="card metric"><div class="label">FAILED</div><div class="value" id="failed">--</div></div></div>
<div class="rpc-stats-note note" id="rpcStatsNote">Total check counts include all stored measurements. Latency statistics use the latest 500 checks.</div>
<div class="section">BLOCK PRODUCTION</div><div class="grid">
<div class="card metric"><div class="label">AVERAGE BLOCK TIME</div><div class="value" id="blockAverage">--</div><div class="sub">Consecutive block timestamps</div></div><div class="card metric"><div class="label">MEDIAN BLOCK TIME</div><div class="value" id="blockMedian">--</div></div><div class="card metric"><div class="label">P95 BLOCK TIME</div><div class="value" id="blockP95">--</div></div><div class="card metric"><div class="label">DELAYED INTERVALS (&gt;10s)</div><div class="value" id="delayedBlocks">--</div></div><div class="card metric"><div class="label">VALID INTERVALS</div><div class="value" id="blockSamples">--</div></div><div class="card metric"><div class="label">TARGET</div><div class="value">10 sec</div></div></div>
<div class="section">FINALITY INTELLIGENCE</div><div class="grid">
<div class="card metric"><div class="label">LATEST BLOCK</div><div class="value" id="latestHeight">--</div></div><div class="card metric"><div class="label">FINALIZED BLOCK</div><div class="value" id="finalizedHeight">--</div></div><div class="card metric"><div class="label">FINALITY LAG</div><div class="value" id="lagBlocks">--</div><div class="sub">Blocks behind latest</div></div><div class="card metric"><div class="label">TIMESTAMP GAP</div><div class="value" id="lagSeconds">--</div><div class="sub">Latest timestamp minus finalized timestamp</div></div><div class="card metric"><div class="label">FINALITY SAMPLES</div><div class="value" id="finalitySamples">--</div></div><div class="card metric"><div class="label">MAX TIMESTAMP GAP</div><div class="value" id="maxLag">--</div></div></div>
<div class="section">NETWORK INTELLIGENCE · HISTORY</div>
<div class="history-grid">
<div class="card"><div class="chart-card-heading"><div class="label">RPC LATENCY HISTORY · LAST 120 SAMPLES</div><span class="chart-threshold">Threshold · 500 ms</span></div><svg id="latencyChart" viewBox="0 0 600 180" role="img" aria-label="RPC latency history chart" style="width:100%;height:auto;margin-top:14px"><text x="12" y="28" fill="#70757b" font-size="14">Waiting for latency samples</text></svg><div class="note">Successful RPC checks only · milliseconds</div></div>
<div class="card"><div class="chart-card-heading"><div class="label">BLOCK INTERVAL HISTORY · LAST 120 SAMPLES</div><span class="chart-threshold">Threshold · 20 s</span></div><svg id="blockChart" viewBox="0 0 600 180" role="img" aria-label="Block interval history chart" style="width:100%;height:auto;margin-top:14px"><text x="12" y="28" fill="#70757b" font-size="13">Waiting for block interval samples</text></svg><div class="note">Rule-based warning threshold: intervals above 20 seconds.</div></div>
<div class="card"><div class="chart-card-heading"><div class="label">FINALITY TIMESTAMP GAP · LAST 120 SAMPLES</div><span class="chart-threshold">Threshold · 40 s</span></div><svg id="finalityChart" viewBox="0 0 600 180" role="img" aria-label="Finality timestamp gap history chart" style="width:100%;height:auto;margin-top:14px"><text x="12" y="28" fill="#70757b" font-size="13">Waiting for finality samples</text></svg><div class="note">Timestamp gap is not exact wall-clock finalization duration.</div></div>
</div>
<div class="section">NETWORK EVENT TIMELINE · LAST 24 HOURS</div>
 <div class="card event-card">
   <div class="event-head">
     <div><div class="label">OBSERVED NETWORK EVENTS</div><div class="event-title" id="eventCount">Loading event history…</div></div>
     <div class="event-summary" id="eventSummary">Reading persisted observations</div>
   </div>
   <div class="event-list" id="networkEvents" aria-live="polite"><div class="event-empty">Loading recent network events…</div></div>
   <div class="event-controls"><button class="secondary event-toggle" id="eventToggle" type="button" hidden>Show all events</button></div>
   <div class="event-footnote" id="eventFootnote">Events are derived from observed RPC checks, block intervals and finality samples. Threshold crossings and recoveries are shown; repeated samples within the same incident are grouped.</div>
 </div>
 <div class="section">HISTORICAL COMPARISON · LAST 60 MIN VS PREVIOUS 60 MIN</div><div class="two"><div class="card"><div class="label">AVERAGE RPC LATENCY</div><div class="value" id="latencyCompare">--</div><div class="sub" id="latencyCompareNote">Waiting for samples</div></div><div class="card"><div class="label">AVERAGE BLOCK INTERVAL</div><div class="value" id="blockCompare">--</div><div class="sub" id="blockCompareNote">Waiting for samples</div></div></div>
<div class="section">ANOMALY DETECTION</div>
<div class="card compact-card">
  <div class="compact-intro">Transparent heuristic flags · not protocol-level fault diagnosis</div>
  <div class="compact-panel-row anomaly-summary-row">
    <div class="compact-summary" id="anomalySummary">Checking recent network observations…</div>
  </div>
  <details class="compact-details anomaly-details">
    <summary id="anomalyDetailsLabel">View anomaly details</summary>
    <div id="anomalies" class="note">Loading anomaly checks…</div>
  </details>
</div>
<div class="section">DATA INTEGRITY</div>
<div class="card compact-card">
  <div class="compact-panel-row">
    <div class="compact-panel-copy"><div class="compact-panel-title">Read-only database consistency checks</div><div class="compact-panel-sub">Review check results or download the full JSON.</div></div>
    <button class="secondary" onclick="downloadIntegrity()">Download integrity JSON</button>
  </div>
  <details class="compact-details json-details">
    <summary>View integrity details</summary>
    <pre id="integrity" class="note">Running integrity checks…</pre>
  </details>
</div>
<div class="section">NETWORK HEALTH REPORT</div>
<div class="card compact-card">
  <div class="compact-panel-row">
    <div class="compact-panel-copy"><div class="compact-panel-title">Latest network measurements</div><div class="compact-panel-sub">Up to 500 records per measurement type · JSON export available.</div></div>
    <button class="secondary" onclick="downloadReport()">Download JSON report</button>
  </div>
  <details class="compact-details json-details">
    <summary>View raw report</summary>
    <pre id="report" class="note">Generating report…</pre>
  </details>
</div>
<div class="section">RPC ENDPOINTS</div>
<div class="card endpoint-manager">
  <div class="endpoint-form-heading">
    <div><div class="endpoint-form-title">Add RPC endpoint</div><div class="endpoint-form-sub">Connect an HTTPS JSON-RPC source. Adding or removing endpoints requires administrator access.</div></div>
    <span class="endpoint-capacity">UP TO 10 SOURCES</span>
  </div>
  <form class="form endpoint-form" id="endpointForm">
    <label class="endpoint-field"><span>ENDPOINT NAME</span><input id="name" placeholder="e.g. QMS Testnet" required></label>
    <label class="endpoint-field"><span>RPC URL</span><input id="url" type="url" placeholder="https://your-rpc-endpoint" required></label>
    <button type="submit" class="endpoint-add-button"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 4v12M4 10h12"/></svg>Add endpoint</button>
  </form>
  <div class="endpoint-list" id="endpoints"></div>
</div>
<div class="section">MONITORING RELIABILITY</div>
<div class="card reliability-card">
  <div class="reliability-grid">
    <div class="reliability-metric">
      <div class="label">MONITORING STATUS</div>
      <div class="reliability-value" id="relStatus">
        <span class="reliability-state-pill" id="relStatusPill">
          <span class="reliability-state-dot" aria-hidden="true"></span>
          <span id="relStatusText">--</span>
        </span>
      </div>
    </div>
    <div class="reliability-metric">
      <div class="label">LAST PERSISTED CHECK</div>
      <div class="value reliability-value" id="relAge">--</div>
    </div>
    <div class="reliability-metric">
      <div class="label">CONSECUTIVE FAILED CYCLES</div>
      <div class="value reliability-value" id="relFailures">--</div>
    </div>
  </div>
  <div class="reliability-footnote note" id="relNote">Retry policy: up to 3 attempts with bounded backoff. A failed RPC check is still recorded.</div>
</div>
<section class="methodology-panel" aria-labelledby="methodologyTitle">
  <div class="methodology-heading">
    <div>
      <div class="methodology-eyebrow">MEASUREMENT NOTES</div>
      <h2 id="methodologyTitle">How the metrics are measured</h2>
      <p>Definitions behind the network signals shown in this dashboard.</p>
    </div>
    <span class="methodology-chip">QMS TESTNET 2</span>
  </div>
  <div class="methodology-grid">
    <article class="methodology-item">
      <span class="methodology-index">01</span>
      <div>
        <div class="methodology-label">FINALITY SOURCE</div>
        <p>Finality is queried through the standard <code>eth_getBlockByNumber</code> RPC method using the <code>finalized</code> tag.</p>
      </div>
    </article>
    <article class="methodology-item">
      <span class="methodology-index">02</span>
      <div>
        <div class="methodology-label">FINALITY LAG</div>
        <p>Calculated as the latest block height minus the finalized block height. It represents the distance between the two observed heads.</p>
      </div>
    </article>
    <article class="methodology-item">
      <span class="methodology-index">03</span>
      <div>
        <div class="methodology-label">TIMESTAMP GAP</div>
        <p>The difference between the latest and finalized blocks' on-chain timestamps. It is not an exact wall-clock finalization duration.</p>
      </div>
    </article>
    <article class="methodology-item">
      <span class="methodology-index">04</span>
      <div>
        <div class="methodology-label">SAMPLING INTERVAL</div>
        <p>Measurements are collected every 10 seconds while monitoring is active. Gaps can occur during service restarts or RPC interruptions.</p>
      </div>
    </article>
  </div>
  <div class="methodology-footnote">On QMS Testnet 2, the <code>safe</code> and <code>finalized</code> tags both resolve to the latest finalized block, as described in the <a href="https://docs.qms.finance" target="_blank" rel="noopener noreferrer">QMS documentation</a>.</div>
</section>
</main>
<footer class="site-footer">
  <div class="site-footer-inner">
    <div class="footer-context">Independent community-built tool for QMS Testnet 2 <span class="footer-separator">·</span> <a href="https://qms.finance" target="_blank" rel="noopener noreferrer">QMS Network ↗</a></div>
    <div class="footer-credit">Built by <a href="https://x.com/0xFAlpha" target="_blank" rel="noopener noreferrer">@0xFAlpha</a></div>
  </div>
</footer>
<div class="auth-backdrop" id="authBackdrop" role="dialog" aria-modal="true" aria-labelledby="authTitle">
  <div class="auth-dialog">
    <h2 id="authTitle">Admin sign in</h2>
    <p>Enter your QMS Pulse administrator credentials to continue.</p>
    <form id="authForm">
      <label for="authUsername">Username</label>
      <input id="authUsername" name="username" autocomplete="username" required>
      <label for="authPassword">Password</label>
      <input id="authPassword" name="password" type="password" autocomplete="current-password" required>
      <div class="auth-error" id="authError" role="alert">Username or password is incorrect. Please try again.</div>
      <div class="auth-actions"><button type="button" class="secondary" id="authCancel">Cancel</button><button type="submit">Sign in</button></div>
    </form>
  </div>
</div>
<script>
function applyTheme(theme,save=true){
  const next=theme==='dark'?'dark':'light';
  document.documentElement.dataset.theme=next;
  const dark=next==='dark';
  const toggle=document.getElementById('themeToggle');
  const label=document.getElementById('themeToggleLabel');
  const icon=document.getElementById('themeToggleIcon');
  if(toggle){toggle.setAttribute('aria-pressed',String(dark));toggle.setAttribute('aria-label',dark?'Switch to light mode':'Switch to dark mode');}
  if(label)label.textContent=dark?'Light mode':'Dark mode';
  if(icon)icon.innerHTML=dark
    ? '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3.5"/><path d="M12 2v2M12 20v2M4.93 4.93l1.42 1.42M17.65 17.65l1.42 1.42M2 12h2M20 12h2M4.93 19.07l1.42-1.42M17.65 6.35l1.42-1.42"/></svg>'
    : '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.2 15.2A8.4 8.4 0 0 1 8.8 3.8 8.6 8.6 0 1 0 20.2 15.2Z"/></svg>';
  const meta=document.querySelector('meta[name="theme-color"]');
  if(meta)meta.setAttribute('content',dark?'#141414':'#292a27');
  if(save){try{localStorage.setItem('qms-pulse-theme-v2',next);}catch(e){}}
  if(window.__qmsHealthHistoryRows)drawHealthHistory(window.__qmsHealthHistoryRows);
  Object.entries(window.__qmsChartCache||{}).forEach(([id,chart])=>drawChart(id,chart.values,chart.threshold,chart.unit));
}
document.getElementById('themeToggle')?.addEventListener('click',()=>applyTheme(document.documentElement.dataset.theme==='dark'?'light':'dark'));
applyTheme(document.documentElement.dataset.theme||'light',false);
let adminAuth=null;
function logoutAdmin(){adminAuth=null;document.getElementById('adminLogout').style.display='none';alert('Admin session cleared in this browser tab.');}
function adminLogin(error=false){
  return new Promise(resolve=>{
    const backdrop=document.getElementById('authBackdrop');
    const form=document.getElementById('authForm');
    const username=document.getElementById('authUsername');
    const password=document.getElementById('authPassword');
    const errorBox=document.getElementById('authError');
    errorBox.classList.toggle('show',error);
    form.reset();
    backdrop.classList.add('open');
    username.focus();
    const cleanup=()=>{backdrop.classList.remove('open');form.removeEventListener('submit',submit);document.getElementById('authCancel').removeEventListener('click',cancel);};
    const cancel=()=>{cleanup();resolve(null);};
    const submit=e=>{e.preventDefault();const value={username:username.value,password:password.value};cleanup();resolve(value);};
    form.addEventListener('submit',submit);
    document.getElementById('authCancel').addEventListener('click',cancel);
  });
}
async function api(url,options={}){
  const protectedRoute=['/api/benchmark/start','/api/benchmark/stop'].includes(url) || url==='/api/endpoints' || url.startsWith('/api/endpoints/');
  // Admin mutations go straight to Railway; public read APIs stay on Vercel.
  const requestUrl=protectedRoute?'https://qms-pulse-api-production.up.railway.app'+url:url;
  let r=await fetch(requestUrl,options);
  if(r.status===401 && protectedRoute){
    for(let attempt=0;attempt<2 && r.status===401;attempt++){
      const credentials=await adminLogin(attempt>0);
      if(!credentials)throw new Error('Admin login cancelled');
      adminAuth='Basic '+btoa(unescape(encodeURIComponent(credentials.username+':'+credentials.password)));
      document.getElementById('adminLogout').style.display='inline-block';
      const headers=new Headers(options.headers||{});
      headers.set('Authorization',adminAuth);
      r=await fetch(requestUrl,{...options,headers});
      if(r.status===401){adminAuth=null;document.getElementById('adminLogout').style.display='none';}
    }
    if(r.status===401)throw new Error('Incorrect username or password. Please try again.');
  }
  const d=await r.json();
  if(!r.ok)throw new Error(d.detail||'Request failed');
  return d
}
function set(id,v){const el=document.getElementById(id);el.textContent=v;if(id==='connection')el.classList.toggle('is-error',v==='API ERROR')}
function showActionError(error){if(error?.message==='Admin login cancelled')return;alert(error?.message||'Request failed')}
async function control(a){try{await api('/api/benchmark/'+a,{method:'POST'});await refresh()}catch(e){showActionError(e)}}
async function addEndpoint(e){e.preventDefault();try{await api('/api/endpoints',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:name.value,url:url.value})});e.target.reset();await refresh()}catch(x){showActionError(x)}}
async function removeEndpoint(id){if(!confirm('Remove this RPC endpoint? This permanently deletes its stored RPC checks, block interval observations and finality observations. This action cannot be undone.'))return;try{await api('/api/endpoints/'+id,{method:'DELETE'});await refresh()}catch(e){showActionError(e)}}
document.getElementById('endpointForm').addEventListener('submit',addEndpoint);
function esc(v){return String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}

function renderNetworkEvents(payload){
  window.__qmsEventsPayload=payload||{};
  window.__qmsEventsExpanded=Boolean(window.__qmsEventsExpanded);
  const items=Array.isArray(payload?.events)?payload.events:[];
  const list=document.getElementById('networkEvents');
  const active=Number(payload?.active_incidents||0);
  const total=Number(payload?.total_events??items.length);
  set('eventCount',total+' event'+(total===1?'':'s')+' in the last 24 hours');
  const summary=document.getElementById('eventSummary');
  if(summary){
    summary.innerHTML=active
      ? '<span class="event-active-count">'+active+' active incident'+(active===1?'':'s')+'</span> · '+Math.max(0,total-active)+' resolved / observed'
      : 'No active incidents · '+total+' resolved / observed';
  }
  set('eventFootnote',payload?.note||'Timeline derived from persisted network observations.');
  const toggle=document.getElementById('eventToggle');
  if(!items.length){
    list.classList.remove('is-expanded');
    list.innerHTML='<div class="event-empty">No threshold crossings or RPC outages were recorded in the last 24 hours.</div>';
    if(toggle)toggle.hidden=true;
    return;
  }
  const expanded=window.__qmsEventsExpanded;
  const visible=expanded?items:items.slice(0,3);
  list.classList.toggle('is-expanded',expanded);
  list.innerHTML=visible.map(item=>{
    const severity=['error','warning','resolved'].includes(item.severity)?item.severity:'info';
    const status=item.status==='active'?'ACTIVE':item.status==='resolved'?'RESOLVED':'OBSERVED';
    let time='Time unavailable';
    if(item.timestamp){
      const date=new Date(item.timestamp);
      if(!Number.isNaN(date.getTime()))time=date.toLocaleString('en-GB',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit',second:'2-digit',timeZone:'UTC'})+' UTC';
    }
    return '<article class="event-row severity-'+severity+'"><span class="event-marker" aria-hidden="true"></span><div class="event-row-main"><div class="event-row-heading"><span class="event-row-title">'+esc(item.title||'Network event')+'</span><span class="event-category">'+esc(item.category||'NETWORK')+'</span></div><div class="event-row-description">'+esc(item.description||'No additional details.')+'</div><span class="event-row-status">'+status+'</span></div><time class="event-row-time">'+esc(time)+'</time></article>';
  }).join('');
  if(toggle){
    const canExpand=items.length>6;
    toggle.hidden=!canExpand;
    toggle.textContent=expanded?'Show fewer events':'Show all '+items.length+' available events';
    toggle.onclick=()=>{
      window.__qmsEventsExpanded=!window.__qmsEventsExpanded;
      renderNetworkEvents(window.__qmsEventsPayload);
    };
  }
}

// Native inline accordion: details stay inside their own card and never cover other sections.
function initAnomalyDetails(){
  const details=document.querySelector('.anomaly-details');
  if(!details || details.dataset.bound==='1')return;
  details.dataset.bound='1';
  document.addEventListener('keydown',event=>{
    if(event.key==='Escape' && details.open)details.open=false;
  });
}
initAnomalyDetails();

function drawHealthHistory(rows){
  window.__qmsHealthHistoryRows=rows||[];
  const theme=getComputedStyle(document.documentElement);
  const gridColor=theme.getPropertyValue('--chart-grid').trim();
  const axisColor=theme.getPropertyValue('--chart-axis').trim();
  const seriesColor=theme.getPropertyValue('--chart-series').trim();
  const markerColor=theme.getPropertyValue('--surface').trim();
  const svg=document.getElementById('healthHistoryChart');
  const samples=(rows||[]).filter(x=>Number.isFinite(Number(x.score)));
  if(!samples.length){
    svg.innerHTML='<text x="52" y="34" fill="'+axisColor+'" font-size="16">Waiting for persisted score samples</text>';
    document.getElementById('healthFirstAt').textContent='FIRST SAMPLE';
    document.getElementById('healthLastAt').textContent='LATEST SAMPLE';
    return;
  }
  const w=1000,h=250,left=52,right=20,top=20,bottom=30,plotH=h-top-bottom,plotW=w-left-right;
  const coords=samples.map((x,i)=>({x:left+(i/Math.max(1,samples.length-1))*plotW,y:top+((100-Math.max(0,Math.min(100,Number(x.score))))/100)*plotH}));
  const points=coords.map(p=>p.x.toFixed(1)+','+p.y.toFixed(1)).join(' ');
  const area='M '+coords[0].x.toFixed(1)+' '+(h-bottom)+' L '+coords.map(p=>p.x.toFixed(1)+' '+p.y.toFixed(1)).join(' L ')+' L '+coords[coords.length-1].x.toFixed(1)+' '+(h-bottom)+' Z';
  const grid=[100,75,50,25,0].map(v=>{
    const y=top+((100-v)/100)*plotH;
    return '<line x1="'+left+'" y1="'+y+'" x2="'+(w-right)+'" y2="'+y+'" stroke="'+gridColor+'" stroke-dasharray="4 7"/><text x="8" y="'+(y+5)+'" fill="'+axisColor+'" font-size="13">'+v+'</text>';
  }).join('');
  svg.innerHTML='<defs><linearGradient id="healthAreaFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="'+seriesColor+'" stop-opacity=".30"/><stop offset="100%" stop-color="'+seriesColor+'" stop-opacity=".06"/></linearGradient></defs>'+grid+'<path d="'+area+'" fill="url(#healthAreaFill)"/><polyline points="'+points+'" fill="none" stroke="'+seriesColor+'" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="'+coords[coords.length-1].x+'" cy="'+coords[coords.length-1].y+'" r="7" fill="'+seriesColor+'" stroke="'+markerColor+'" stroke-width="4"/>';
  const formatTime=value=>{if(!value)return '--';const d=new Date(value);return Number.isNaN(d.getTime())?'--':d.toLocaleString('en-GB',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit',timeZone:'UTC'})+' UTC';};
  document.getElementById('healthFirstAt').textContent=formatTime(samples[0].recorded_at);
  document.getElementById('healthLastAt').textContent=formatTime(samples[samples.length-1].recorded_at);
}
function drawChart(id,values,threshold,unit='s'){
  window.__qmsChartCache=window.__qmsChartCache||{};
  window.__qmsChartCache[id]={values,threshold,unit};
  const theme=getComputedStyle(document.documentElement);
  const axisColor=theme.getPropertyValue('--chart-axis').trim();
  const seriesColor=theme.getPropertyValue('--chart-series').trim();
  const thresholdColor=theme.getPropertyValue('--chart-grid').trim();
  const svg=document.getElementById(id);
  const samples=(values||[]).map(Number).filter(Number.isFinite);
  if(!samples.length){
    svg.innerHTML='<text x="12" y="28" fill="'+axisColor+'" font-size="16" font-weight="600">Waiting for samples</text>';
    return;
  }
  const w=600,h=180,p=24,max=Math.max(threshold,...samples,1)*1.12;
  const pts=samples.map((v,i)=>(p+(i/Math.max(1,samples.length-1))*(w-2*p))+','+(h-p-(v/max)*(h-2*p))).join(' ');
  const y=h-p-(threshold/max)*(h-2*p);
  svg.innerHTML='<line x1="'+p+'" y1="'+y+'" x2="'+(w-p)+'" y2="'+y+'" stroke="'+thresholdColor+'" stroke-width="1.5" stroke-dasharray="5 5"/><polyline points="'+pts+'" fill="none" stroke="'+seriesColor+'" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/><text x="'+p+'" y="21" fill="'+axisColor+'" font-size="18" font-weight="700" letter-spacing=".15">'+max.toFixed(0)+unit+' scale</text>';
}
async function downloadIntegrity(){try{const data=await api('/api/integrity');const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='qms_pulse_integrity_report.json';a.click();URL.revokeObjectURL(a.href)}catch(e){alert(e.message)}}
async function downloadReport(){try{const data=await api('/api/report');const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='qms_pulse_health_report.json';a.click();URL.revokeObjectURL(a.href)}catch(e){alert(e.message)}}
async function refresh(){try{const [eps,s,st,b,f,i,r,d,rel,hist,health,healthHistory,events]=await Promise.all([api('/api/endpoints'),api('/api/stats'),api('/api/benchmark/status'),api('/api/block-times'),api('/api/finality'),api('/api/intelligence'),api('/api/report'),api('/api/integrity'),api('/api/reliability'),api('/api/history'),api('/api/health-score'),api('/api/health-score/history'),api('/api/events')]);set('connection','SYSTEM READY');set('healthScore',health.score===null?'--':health.score);const scoreNumber=Number(health.score);const scoreAvailable=health.score!==null&&Number.isFinite(scoreNumber);const ring=document.getElementById('healthRingProgress');const circumference=2*Math.PI*78;ring.style.strokeDasharray=String(circumference);ring.style.strokeDashoffset=String(scoreAvailable?circumference*(1-Math.max(0,Math.min(100,scoreNumber))/100):circumference);const healthTone=!scoreAvailable?'neutral':scoreNumber>=90?'excellent':scoreNumber>=75?'healthy':'degraded';ring.setAttribute('class','health-ring-progress '+healthTone);document.getElementById('healthStatusBadge').className='health-status-badge '+healthTone;set('health24Average',healthHistory.average===null?'--':healthHistory.average);set('health24Range',healthHistory.minimum===null?'--':healthHistory.minimum+' – '+healthHistory.maximum);set('health24Change',healthHistory.change_vs_previous_24h===null?'Building baseline':(healthHistory.change_vs_previous_24h>0?'+':'')+healthHistory.change_vs_previous_24h);set('health24Note',healthHistory.previous_24h_average===null?'A full previous 24-hour baseline is not available yet.':'Previous average '+healthHistory.previous_24h_average+'/100 · '+healthHistory.previous_24h_samples+' samples');set('healthHistoryNote',healthHistory.note+' Recorded samples in the rolling 24-hour window: '+healthHistory.samples+'.');set('healthSamples',(healthHistory.samples??0)+' recorded samples');drawHealthHistory(healthHistory.history||[]);renderNetworkEvents(events);set('healthStatus',health.status||'INSUFFICIENT DATA');set('healthCoverage',Math.round(health.available_weight_percent??0)+'% of scoring weight available');set('healthMethod',health.method+' '+health.caveat);document.getElementById('healthComponents').innerHTML=Object.entries(health.components||{}).map(([key,item])=>{const value=Math.max(0,Math.min(100,Number(item.score)||0));return '<div class="health-component"><div class="health-component-head"><div class="label">'+esc(key.replaceAll('_',' ').toUpperCase())+'</div><div class="health-component-score">'+Math.round(value)+'</div></div><div class="health-component-meter"><span style="width:'+value+'%"></span></div><div class="sub">'+esc(item.detail)+'</div></div>'}).join('');set('checks',s.total_checks);set('rpcStatsNote','All-time totals across '+Number(s.total_checks||0).toLocaleString('en-US')+' stored checks. Latency statistics are calculated from the latest '+Number(s.latency_sample_size||0).toLocaleString('en-US')+' checks.');set('average',s.average_ms===null?'--':s.average_ms+' ms');set('median',s.median_ms===null?'--':s.median_ms+' ms');set('p95',s.p95_ms===null?'--':s.p95_ms+' ms');set('success',s.successful);set('failed',s.failed);set('benchmarkStatus',st.running?'Monitoring active':'Monitoring stopped');set('relStatusText',rel.monitoring_active?'ACTIVE':'STOPPED');const relStatusPill=document.getElementById('relStatusPill');if(relStatusPill){relStatusPill.classList.toggle('is-active',!!rel.monitoring_active);relStatusPill.classList.toggle('is-stopped',!rel.monitoring_active);}set('relAge',rel.seconds_since_last_check===null?'No data':rel.seconds_since_last_check+' sec ago');set('relFailures',rel.consecutive_failed_cycles);set('relNote','Retry policy: '+rel.retry_policy.attempts+' attempts; stored checks: '+rel.stored_measurements+(rel.last_error?' · Last issue: '+rel.last_error:''));set('blockAverage',b.average_seconds===null?'--':b.average_seconds+' sec');set('blockMedian',b.median_seconds===null?'--':b.median_seconds+' sec');set('blockP95',b.p95_seconds===null?'--':b.p95_seconds+' sec');set('delayedBlocks',b.delayed_blocks);set('blockSamples',b.samples);set('latestHeight',f.latest_height??'--');set('finalizedHeight',f.finalized_height??'--');set('lagBlocks',f.lag_blocks??'--');set('lagSeconds',f.lag_seconds===null||f.lag_seconds===undefined?'--':f.lag_seconds+' sec');set('finalitySamples',f.samples??0);set('maxLag',f.max_lag_seconds===null||f.max_lag_seconds===undefined?'--':f.max_lag_seconds+' sec');drawChart('latencyChart',hist.latency_history.map(x=>x.latency_ms),500,'ms');drawChart('blockChart',i.block_history.map(x=>x.interval_seconds),20);drawChart('finalityChart',i.finality_history.map(x=>x.lag_seconds).filter(x=>x!==null),40);set('latencyCompare',hist.latency_comparison.current_average===null?'--':hist.latency_comparison.current_average+' ms');set('latencyCompareNote',hist.latency_comparison.change_percent===null?'Previous-hour comparison unavailable':'vs previous hour: '+(hist.latency_comparison.change_percent>0?'+':'')+hist.latency_comparison.change_percent+'% · '+hist.latency_comparison.current_samples+' samples');set('blockCompare',hist.block_interval_comparison.current_average===null?'--':hist.block_interval_comparison.current_average+' sec');set('blockCompareNote',hist.block_interval_comparison.change_percent===null?'Previous-hour comparison unavailable':'vs previous hour: '+(hist.block_interval_comparison.change_percent>0?'+':'')+hist.block_interval_comparison.change_percent+'% · '+hist.block_interval_comparison.current_samples+' samples');const anomalyCounts=(i.anomalies||[]).reduce((counts,item)=>{const key=String(item.severity||'info').toLowerCase();counts[key]=(counts[key]||0)+1;return counts;},{});
const anomalySummary=document.getElementById('anomalySummary');
if(anomalySummary){
  anomalySummary.innerHTML=(i.anomalies||[]).length
    ? '<strong>'+i.anomalies.length+' recent flags</strong>'
      +(anomalyCounts.critical?'<span class="compact-summary-count error">'+anomalyCounts.critical+' critical</span>':'')
      +(anomalyCounts.error?'<span class="compact-summary-count error">'+anomalyCounts.error+' error</span>':'')
      +(anomalyCounts.warning?'<span class="compact-summary-count warning">'+anomalyCounts.warning+' warning</span>':'')
    : '<span class="compact-summary-count success">No recent anomaly flags</span>';
}
set('anomalyDetailsLabel',(i.anomalies||[]).length?'View anomaly details ('+(i.anomalies||[]).length+')':'View anomaly details');
document.getElementById('anomalies').innerHTML=i.anomalies.length?i.anomalies.map(x=>{
  const severity=String(x.severity||'info').toLowerCase();
  const when=x.timestamp?new Date(x.timestamp):null;
  const formatted=when&&!Number.isNaN(when.getTime())?when.toLocaleString('en-GB',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit',second:'2-digit',timeZone:'UTC'})+' UTC':'Time unavailable';
  return `<div class="anomaly-item"><div class="anomaly-item-heading"><strong>${esc(severity.toUpperCase())} · ${esc(x.type)}</strong><span class="anomaly-time">${esc(formatted)}</span></div><div class="anomaly-message">${esc(x.message)}</div></div>`;
}).join(''):'No rule-based anomalies in the retained history.';set('report',JSON.stringify(r,null,2));set('integrity',JSON.stringify(d,null,2));document.getElementById('endpoints').innerHTML=eps.map(e=>{
  const state=e.online===1?'online':e.online===0?'offline':'pending';
  const stateLabel=e.online===1?'ONLINE':e.online===0?'OFFLINE':'NOT TESTED';
  const latency=e.latency===null||e.latency===undefined?'--':Number(e.latency).toFixed(1);
  const block=e.block===null||e.block===undefined?'--':Number(e.block).toLocaleString('en-US');
  return `<article class="endpoint">
    <div class="endpoint-identity">
      <div class="endpoint-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="6" rx="1.5"/><rect x="4" y="14" width="16" height="6" rx="1.5"/><path d="M8 7h.01M8 17h.01M12 7h4M12 17h4"/></svg></div>
      <div class="endpoint-copy">
        <div class="endpoint-name-line"><strong class="endpoint-name">${esc(e.name)}</strong><span class="endpoint-protocol">JSON-RPC</span></div>
        <div class="endpoint-address"><svg viewBox="0 0 16 16" aria-hidden="true"><rect x="3" y="7" width="10" height="7" rx="1.5"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2"/></svg>${esc(e.url||'Configured endpoint · URL hidden')}</div>
      </div>
    </div>
    <div class="endpoint-metrics">
      <div class="endpoint-status ${state}"><span class="endpoint-status-dot"></span>${stateLabel}</div>
      <div class="endpoint-metric"><span>LATENCY</span><strong>${latency}<small> ms</small></strong></div>
      <div class="endpoint-metric"><span>BLOCK HEIGHT</span><strong>${block}</strong></div>
    </div>
    <button class="secondary endpoint-remove" type="button" onclick="removeEndpoint(${e.id})" aria-label="Remove ${esc(e.name)} endpoint"><svg viewBox="0 0 18 18" aria-hidden="true"><path d="M3.5 5h11M7 5V3.5h4V5m-6.5 0 .7 9h7.6l.7-9M7.5 7.5v4.5m3-4.5v4.5"/></svg>Remove</button>
  </article>`;
}).join('')}catch(e){set('connection','API ERROR')}}
refresh();setInterval(refresh,5000);
</script></body></html>
"""


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)