from pathlib import Path
import hashlib
import shutil
import uuid
import time
import requests
import json
import io
from contextlib import redirect_stdout
from datetime import datetime, timezone

from fastapi import FastAPI,BackgroundTasks, HTTPException, UploadFile, File, Form
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

from backend.ingestion import HyperionIngestionPipeline
from backend.database.db import (
    clear_database,
    initialize_database,
    read_db,
    write_db,
)


# ============================================================
# PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parents[2]

DATABASE_PATH = BASE_DIR / "data" / "hyperion_veloce.db"

UPLOAD_DIR = BASE_DIR / "uploaded_logs"

UPLOAD_DIR.mkdir(
    parents=True,
    exist_ok=True
)


# ============================================================
# APPLICATION
# ============================================================

app = FastAPI(
    title="Hyperion Veloce",
    description="Security Information and Event Management API",
    version="1.0.0"
)

# Initialize database tables on startup
initialize_database()


# ============================================================
# FRONTEND
# ============================================================

FRONTEND_DIR = BASE_DIR / "frontend"

app.mount(
    "/dashboard",
    StaticFiles(
        directory=FRONTEND_DIR,
        html=True
    ),
    name="dashboard"
)


# ============================================================
# CORS
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# HEALTH
# ============================================================

@app.get("/api/health")
def health():

    return {
        "status": "online",
        "service": "Hyperion Veloce",
        "version": "1.0.0"
    }


# ============================================================
# STATISTICS
# ============================================================

@app.get("/api/stats")
def statistics():

    with read_db() as connection:
        cursor = connection.cursor()

        total_events = cursor.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

        total_alerts = cursor.execute(
            "SELECT COUNT(*) FROM alerts"
        ).fetchone()[0]

        critical_alerts = cursor.execute(
            """
            SELECT COUNT(*)
            FROM alerts
            WHERE risk_level = 'Critical'
            """
        ).fetchone()[0]

        high_alerts = cursor.execute(
            """
            SELECT COUNT(*)
            FROM alerts
            WHERE risk_level = 'High'
            """
        ).fetchone()[0]

        average_risk = cursor.execute(
            """
            SELECT AVG(risk_score)
            FROM alerts
            """
        ).fetchone()[0]

    return {
        "total_events": total_events,
        "total_alerts": total_alerts,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "average_risk_score": round(
            average_risk or 0,
            2
        )
    }


# ============================================================
# EVENTS
# ============================================================

@app.get("/api/events")
def get_events(limit: int = 100):

    if limit < 1 or limit > 1000:

        raise HTTPException(
            status_code=400,
            detail="limit must be between 1 and 1000"
        )

    with read_db() as connection:
        rows = connection.execute(
            """
            SELECT
                id,
                timestamp,
                host,
                username,
                source_ip,
                source,
                event_type,
                action,
                result,
                created_at
            FROM events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,)
        ).fetchall()

    return {
        "count": len(rows),
        "events": [dict(row) for row in rows]
    }


# ============================================================
# ALERTS
# ============================================================

@app.get("/api/alerts")
def get_alerts(limit: int = 100):

    if limit < 1 or limit > 1000:

        raise HTTPException(
            status_code=400,
            detail="limit must be between 1 and 1000"
        )

    with read_db() as connection:
        rows = connection.execute(
            """
            SELECT
                id,
                alert_id,
                rule_id,
                rule_name,
                source_ip,
                severity,
                risk_score,
                risk_level,
                description,
                event_count,
                status,
                created_at
            FROM alerts
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,)
        ).fetchall()

    return {
        "count": len(rows),
        "alerts": [dict(row) for row in rows]
    }


# ============================================================
# SINGLE ALERT
# ============================================================

@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str):

    with read_db() as connection:
        row = connection.execute(
            """
            SELECT
                id,
                alert_id,
                rule_id,
                rule_name,
                source_ip,
                severity,
                risk_score,
                risk_level,
                description,
                status,
                created_at
            FROM alerts
            WHERE alert_id = ?
            """,
            (alert_id,)
        ).fetchone()

    if row is None:

        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    return dict(row)


# ============================================================
# TOP SOURCE IPs
# ============================================================

@app.get("/api/top-ips")
def top_ips():

    with read_db() as connection:
        rows = connection.execute(
            """
            SELECT
                source_ip,
                COUNT(*) AS event_count
            FROM events
            WHERE source_ip IS NOT NULL
            GROUP BY source_ip
            ORDER BY event_count DESC
            LIMIT 10
            """
        ).fetchall()

    return {
        "sources": [dict(row) for row in rows]
    }


# ============================================================
# RISK DISTRIBUTION
# ============================================================

@app.get("/api/risk-distribution")
def risk_distribution():

    with read_db() as connection:
        rows = connection.execute(
            """
            SELECT
                risk_level,
                COUNT(*) AS count
            FROM alerts
            GROUP BY risk_level
            """
        ).fetchall()

    return {
        "distribution": [dict(row) for row in rows]
    }


# ============================================================
# LOG UPLOAD
# ============================================================

from backend.parser import list_parsers

@app.get("/api/parsers")
def get_parsers():
    return {"parsers": list_parsers()}

@app.post("/api/logs/upload")
async def upload_log(
    file: UploadFile = File(...),
    parser_id: str = Form(None)
):

    # --------------------------------------------------------
    # Validate filename
    # --------------------------------------------------------

    if not file.filename:

        raise HTTPException(
            status_code=400,
            detail="No file was selected."
        )

    original_filename = Path(
        file.filename
    ).name

    extension = Path(
        original_filename
    ).suffix.lower()

    allowed_extensions = {
        ".log",
        ".txt"
    }

    if extension not in allowed_extensions:

        raise HTTPException(
            status_code=400,
            detail=(
                "Unsupported file type. "
                "Only .log and .txt files are currently supported."
            )
        )

    # --------------------------------------------------------
    # Create a unique stored filename
    # --------------------------------------------------------

    stored_filename = (
        f"{uuid.uuid4().hex[:12]}_"
        f"{original_filename}"
    )

    destination = UPLOAD_DIR / stored_filename

    # --------------------------------------------------------
    # Save uploaded file
    # --------------------------------------------------------

    try:

        with destination.open("wb") as buffer:

            shutil.copyfileobj(
                file.file,
                buffer
            )

    except Exception as error:

        if destination.exists():
            destination.unlink()

        raise HTTPException(
            status_code=500,
            detail=f"Unable to save uploaded file: {error}"
        )

    finally:

        await file.close()

    # --------------------------------------------------------
    # Process uploaded log
    # --------------------------------------------------------

    try:

        pipeline = HyperionIngestionPipeline(
            destination,
            parser_id=parser_id
        )

        result = pipeline.run()

        if result is None:

            return {
                "status": "success",
                "filename": original_filename,
                "message": "No supported events were found.",
                "events_parsed": 0,
                "new_events": 0,
                "duplicate_events": 0,
                "alerts_generated": 0
            }

        events = result.get(
            "events",
            []
        )

        alerts = result.get(
            "alerts",
            []
        )

        return {
            "status": "success",
            "filename": original_filename,
            "message": "Log processed successfully.",
            "events_parsed": len(events),
            "new_events": len(events),
            "alerts_generated": len(alerts),
            "alerts": [
                {
                    "alert_id": item.get("alert_id"),
                    "rule_name": item.get(
                        "alert",
                        {}
                    ).get("rule_name"),
                    "risk_score": item.get(
                        "risk",
                        {}
                    ).get("risk_score"),
                    "risk_level": item.get(
                        "risk",
                        {}
                    ).get("risk_level")
                }
                for item in alerts
            ]
        }

    except Exception as error:

        # Remove failed upload so the upload
        # directory does not fill with invalid files.

        if destination.exists():
            destination.unlink()

        raise HTTPException(
            status_code=500,
            detail=(
                "Log processing failed: "
                f"{str(error)}"
            )
        )


# ============================================================
# UPLOAD DIRECTORY INFORMATION
# ============================================================

@app.get("/api/logs/uploads")
def get_uploaded_logs():

    files = []

    for path in UPLOAD_DIR.iterdir():

        if not path.is_file():
            continue

        files.append(
            {
                "filename": path.name,
                "size_bytes": path.stat().st_size
            }
        )

    files.sort(
        key=lambda item: item["filename"],
        reverse=True
    )

    return {
        "count": len(files),
        "files": files
    }


# ============================================================
# RESET DATABASE (fresh start / zero everything)
# ============================================================

@app.post("/api/reset")
def reset_database():
    clear_database()
    return {"status": "success", "message": "Database cleared. Fresh start."}


# ============================================================
# LIVE ATTACK MONITOR PAGE
# ============================================================

from fastapi.responses import HTMLResponse

LIVE_PAGE_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Hyperion Veloce | Live Attack Monitor</title>
    <link rel="stylesheet" href="/dashboard/style.css">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body { margin:0; font-family: 'Segoe UI', sans-serif; background:#0f172a; color:#e2e8f0; }
        .container { padding:24px; max-width:1400px; margin:0 auto; }
        .header { display:flex; justify-content:space-between; align-items:center; margin-bottom:24px; }
        .h1 { font-size:28px; font-weight:800; letter-spacing:-0.5px; color:#fff; margin:0; }
        .badge { padding:6px 12px; border-radius:20px; font-size:13px; font-weight:700; background:#1e293b; color:#94a3b8; border:1px solid #334155; }
        .badge.live { background:#dc2626; color:#fff; box-shadow:0 0 16px rgba(220,38,38,0.4); animation:pulse 2s infinite; }
        @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:0.7} }
        .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:16px; margin-bottom:24px; }
        .card { background:#1e293b; border:1px solid #334155; border-radius:12px; padding:20px; }
        .card .label { font-size:12px; text-transform:uppercase; letter-spacing:1px; color:#64748b; margin-bottom:8px; font-weight:700; }
        .card .value { font-size:32px; font-weight:800; color:#fff; }
        .card .sub { font-size:13px; color:#94a3b8; margin-top:4px; }
        .section { background:#1e293b; border:1px solid #334155; border-radius:12px; overflow:hidden; margin-bottom:16px; }
        .section-header { background:#0f172a; padding:14px 20px; border-bottom:1px solid #334155; display:flex; justify-content:space-between; align-items:center; }
        .section-title { font-size:16px; font-weight:700; color:#fff; }
        .section-sub { font-size:12px; color:#64748b; }
        table { width:100%; border-collapse:collapse; font-size:13px; }
        th, td { text-align:left; padding:10px 16px; border-bottom:1px solid #334155; }
        th { color:#94a3b8; font-size:11px; text-transform:uppercase; font-weight:700; }
        tr:hover { background:#334155; }
        .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; color:#cbd5e1; }
        .ip-danger { color:#f87171; font-weight:700; }
        .risk-critical { color:#f87171; font-weight:700; }
        .risk-high { color:#fb923c; font-weight:700; }
        .risk-medium { color:#fbbf24; font-weight:700; }
        .btn-refresh { background:#2563eb; color:#fff; border:none; padding:8px 16px; border-radius:6px; font-weight:700; cursor:pointer; }
        .btn-refresh:hover { background:#3b82f6; }
        canvas { width:100% !important; height:200px !important; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1 class="h1">🔴 LIVE ATTACK MONITOR</h1>
            <div class="badge live">● LIVE</div>
        </div>

        <div class="grid">
            <div class="card">
                <div class="label">Total Events</div>
                <div class="value" id="total-events">--</div>
                <div class="sub">parsed from all log sources</div>
            </div>
            <div class="card">
                <div class="label">Total Alerts</div>
                <div class="value" id="total-alerts">--</div>
                <div class="sub">threats detected</div>
            </div>
            <div class="card">
                <div class="label">Critical Alerts</div>
                <div class="value" id="critical-alerts" class="risk-critical">--</div>
                <div class="sub">immediate attention</div>
            </div>
            <div class="card">
                <div class="label">Average Risk</div>
                <div class="value" id="average-risk" class="risk-medium">--</div>
                <div class="sub">/ 10</div>
            </div>
        </div>

        <div class="section">
            <div class="section-header">
                <div>
                    <div class="section-title">Recent Security Alerts</div>
                    <div class="section-sub">Brute force and correlation detections</div>
                </div>
                <button class="btn-refresh" onclick="loadAlerts()">Refresh</button>
            </div>
            <div style="padding:16px 20px; overflow-x:auto;">
                <table id="alerts-table">
                    <thead>
                        <tr>
                            <th>Alert ID</th><th>Rule</th><th>Source IP</th><th>Risk</th><th>Severity</th><th>Status</th><th>Created</th>
                        </tr>
                    </thead>
                    <tbody id="alerts-tbody">
                        <tr><td colspan="7" class="mono" style="color:#64748b;">Loading alerts...</td></tr>
                    </tbody>
                </table>
            </div>
        </div>

        <div class="section" style="display:grid; grid-template-columns:1fr 1fr; gap:16px;">
            <div style="background:#1e293b; border:1px solid #334155; border-radius:12px; padding:16px;">
                <div class="section-title" style="margin-bottom:12px;">Risk Distribution</div>
                <canvas id="riskChart"></canvas>
            </div>
            <div style="background:#1e293b; border:1px solid #334155; border-radius:12px; padding:16px;">
                <div class="section-title" style="margin-bottom:12px;">Top Attacker IPs</div>
                <canvas id="ipChart"></canvas>
            </div>
        </div>

        <div style="padding:16px 20px; color:#64748b; font-size:12px; text-align:center;">
            Hyperion Veloce SIEM — Live Attack Monitor • Auto-refreshing • Brute force attempts appear here live
        </div>
    </div>

    <script>
        async function apiRequest(endpoint){
            const r = await fetch(endpoint);
            if(!r.ok) throw new Error("API error "+r.status);
            return await r.json();
        }

        async function loadStats(){
            const d = await apiRequest("/api/stats");
            document.getElementById("total-events").textContent = d.total_events;
            document.getElementById("total-alerts").textContent = d.total_alerts;
            document.getElementById("critical-alerts").textContent = d.critical_alerts;
            document.getElementById("average-risk").textContent = Number(d.average_risk_score||0).toFixed(1);
        }

        async function loadAlerts(){
            const d = await apiRequest("/api/alerts?limit=50");
            const tbody = document.getElementById("alerts-tbody");
            if(!d.alerts.length){ tbody.innerHTML = '<tr><td colspan="7" class="mono" style="color:#64748b;">No alerts yet. Run a brute force attack against this server to see detections appear live.</td></tr>'; return; }
            tbody.innerHTML = d.alerts.map(a => {
                const riskCls = (a.risk_level||"").toLowerCase()==="critical"?"risk-critical":(a.risk_level||"").toLowerCase()==="high"?"risk-high":"risk-medium";
                return `<tr>
                    <td class="mono"><strong>${escapeHtml(a.alert_id||"")}</strong></td>
                    <td>${escapeHtml(a.rule_name||"Unknown")}</td>
                    <td class="mono ip-danger">${escapeHtml(a.source_ip||"N/A")}</td>
                    <td class="${riskCls}">${Number(a.risk_score||0).toFixed(1)}/10</td>
                    <td class="${riskCls}">${escapeHtml(a.severity||"Unknown")}</td>
                    <td class="mono">${escapeHtml(a.status||"New")}</td>
                    <td class="mono">${escapeHtml(a.created_at||"")}</td>
                </tr>`;
            }).join("");
        }

        function escapeHtml(v){
            const d=document.createElement("div"); d.textContent=String(v); return d.innerHTML;
        }

        let riskChart=null, ipChart=null;
        async function loadCharts(){
            const rd = await apiRequest("/api/risk-distribution");
            const rc = document.getElementById("riskChart");
            if(rc && rd.distribution.length){
                if(riskChart) riskChart.destroy();
                riskChart = new Chart(rc.getContext("2d"),{
                    type:"doughnut",
                    data:{labels: rd.distribution.map(x=>x.risk_level), datasets:[{data: rd.distribution.map(x=>x.count)}]},
                    options:{responsive:true, maintainAspectRatio:false, plugins:{legend:{position:"bottom", labels:{color:"#94a3b8"}}}}
                });
            }
            const ti = await apiRequest("/api/top-ips?limit=10");
            const ic = document.getElementById("ipChart");
            if(ic && ti.sources.length){
                if(ipChart) ipChart.destroy();
                ipChart = new Chart(ic.getContext("2d"),{
                    type:"bar",
                    data:{labels: ti.sources.map(x=>x.source_ip), datasets:[{label:"Events", data: ti.sources.map(x=>x.event_count), backgroundColor:"#ef4444"}]},
                    options:{responsive:true, maintainAspectRatio:false, scales:{x:{ticks:{color:"#94a3b8"}}, y:{beginAtZero:true, ticks:{color:"#94a3b8"}}}, plugins:{legend:{display:false}}}
                });
            }
        }

        async function init(){
            try{
                await Promise.all([loadStats(), loadAlerts(), loadCharts()]);
            }catch(e){ console.error(e); }
        }
        init();
        setInterval(init, 10000);
    </script>
</body>
</html>
"""

@app.get("/live", response_class=HTMLResponse)
def live_monitor():
    return HTMLResponse(content=LIVE_PAGE_HTML)

# ============================================================
# HYPERION-VELOCE: MULTI-SOURCE LOG RECEIVER
# Receives Apache, SSH, and Firewall logs from the shipper
# ============================================================

SIEM_DATA_DIR = BASE_DIR / "siem_data"
RAW_LOG_FILE = SIEM_DATA_DIR / "raw_logs.jsonl"
SIEM_DATA_DIR.mkdir(parents=True, exist_ok=True)

# Live event buffer for batch detection
import threading
_live_event_buffer = []
_live_event_count = 0
_live_buffer_lock = threading.Lock()

# Dictionary to map source tags to their respective parsers
SOURCE_TO_PARSER_MAP = {
    "apache_server": "apache_access",
    "ssh_auth": "linux_auth",
    "network_firewall": "network_firewall"
}

def process_single_log_line(log_line: str, source_tag: str):
    """
    Silently processes a single log line in the background with its respective parser.
    Processes the line in memory without creating a temp file on disk.
    Accumulates events and runs detection when a batch threshold is reached.
    """
    global _live_event_buffer, _live_event_count

    # Select parser ID based on source tag (defaults to apache_access)
    parser_id = SOURCE_TO_PARSER_MAP.get(source_tag, "apache_access")

    try:
        # Parse the single log line in memory
        from backend.parser import get_parser
        parser_info = get_parser(parser_id)
        if not parser_info:
            return

        parse_line = parser_info["parse_line"]
        event = parse_line(log_line.strip())
        if not event:
            return

        # Store the event directly (deduplication by fingerprint)
        fingerprint_data = "|".join([
            str(event.get("timestamp", "")),
            str(event.get("host", "")),
            str(event.get("username", "")),
            str(event.get("source_ip", "")),
            str(event.get("action", "")),
            str(event.get("result", "")),
            str(event.get("raw_log", ""))
        ])
        fingerprint = hashlib.sha256(fingerprint_data.encode("utf-8")).hexdigest()

        with write_db() as connection:
            cursor = connection.cursor()

            cursor.execute(
                "SELECT id FROM events WHERE fingerprint = ?",
                (fingerprint,)
            )
            existing = cursor.fetchone()

            if not existing:
                cursor.execute(
                    """
                    INSERT INTO events (
                        fingerprint, timestamp, host, username,
                        source_ip, source, event_type, action, result, http_status, raw_log
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fingerprint,
                        event.get("timestamp"),
                        event.get("host"),
                        event.get("username"),
                        event.get("source_ip"),
                        event.get("source"),
                        event.get("event_type"),
                        event.get("action"),
                        event.get("result"),
                        event.get("http_status"),
                        event.get("raw_log")
                    )
                )
                event_id = cursor.lastrowid
            else:
                event_id = existing["id"]

            event["id"] = event_id

        # Accumulate event in the live buffer for batch detection
        with _live_buffer_lock:
            _live_event_buffer.append(event)
            _live_event_count += 1

        # Run detection immediately (batch threshold = 1)
        if _live_event_count >= 1:
            _run_live_detection_batch()

    except Exception as e:
        import logging
        logging.error(f"Error processing log line: {e}")


def _run_live_detection_batch():
    """Run detection on accumulated live events and store alerts."""
    global _live_event_buffer, _live_event_count

    with _live_buffer_lock:
        events_to_process = _live_event_buffer[:]
        _live_event_buffer = []
        _live_event_count = 0

    if not events_to_process:
        return

    try:
        from backend.detection.detection_engine import run_detection
        from backend.risk.risk_engine import RiskEngine

        # Get unique source IPs from new events
        source_ips = list({e.get("source_ip") for e in events_to_process if e.get("source_ip")})

        # Fetch ALL events for these IPs from DB for proper detection context
        all_context_events = []
        if source_ips:
            placeholders = ",".join("?" * len(source_ips))
            with read_db() as conn:
                rows = conn.execute(
                    f"SELECT * FROM events WHERE source_ip IN ({placeholders}) ORDER BY id",
                    source_ips
                ).fetchall()
            all_context_events = [dict(r) for r in rows]

        # Run detection on FULL context (not just new events) so detectors see patterns
        alerts = run_detection(all_context_events)
        if alerts:
            risk_engine = RiskEngine()
            for alert in alerts:
                # Use full context for risk scoring
                risk_result = risk_engine.calculate_score(alert, all_context_events)
                _store_alert_inline(alert, risk_result)
    except Exception as e:
        import logging
        logging.error(f"Error in live detection batch: {e}")
        import traceback
        traceback.print_exc()


def _store_alert_inline(alert, risk_result):
    """Store an alert directly without using the pipeline class."""

    rule_id = alert.get("rule_id", "HV-RULE-001")
    source_ip = alert.get("source_ip")

    with write_db() as connection:
        cursor = connection.cursor()

        # Check for existing active alert
        cursor.execute(
            """
            SELECT alert_id, event_count
            FROM alerts
            WHERE rule_name = ?
              AND source_ip = ?
              AND status IN ('New', 'Investigating', 'OPEN')
            ORDER BY id DESC
            LIMIT 1
            """,
            (alert.get("rule_name"), source_ip)
        )

        existing = cursor.fetchone()

        if existing:
            new_count = (existing["event_count"] or 0) + alert.get("event_count", 1)
            cursor.execute(
                """
                UPDATE alerts
                SET event_count = ?,
                    severity = ?,
                    risk_score = ?,
                    risk_level = ?,
                    description = ?
                WHERE alert_id = ?
                """,
                (
                    new_count,
                    alert.get("severity"),
                    risk_result.get("risk_score", alert.get("score", 50)),
                    risk_result.get("risk_level", alert.get("severity", "MEDIUM")),
                    alert.get("evidence") or alert.get("description", "Security alert triggered"),
                    existing["alert_id"]
                )
            )
        else:
            alert_id = f"HV-{uuid.uuid4().hex[:12].upper()}"
            cursor.execute(
                """
                INSERT INTO alerts (
                    alert_id, rule_id, rule_name, source_ip,
                    severity, risk_score, risk_level, description,
                    event_count, status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    rule_id,
                    alert.get("rule_name"),
                    source_ip,
                    alert.get("severity"),
                    risk_result.get("risk_score", alert.get("score", 50)),
                    risk_result.get("risk_level", alert.get("severity", "MEDIUM")),
                    alert.get("evidence") or alert.get("description", "Security alert triggered"),
                    alert.get("event_count", 1),
                    "OPEN"
                )
            )


@app.post("/api/v1/logs")
async def receive_logs(payload: dict, background_tasks: BackgroundTasks):
    """
    Receive logs from multiple sources (Apache, SSH, Firewall) and process them silently.
    """
    raw_logs = payload.get("log")
    source_tag = payload.get("source", "apache_server")

    if not isinstance(raw_logs, str) or not raw_logs.strip():
        raise HTTPException(status_code=400, detail="Missing or empty log payload")

    # If multiple lines arrived in a batch (separated by \n), split and process them
    log_lines = raw_logs.strip().split("\n")

    record = {
        "received_at": datetime.now(timezone.utc).isoformat(),
        "source": source_tag,
        "siem_host": payload.get("siem_host", "127.0.0.1:8000"),
        "count": len(log_lines)
    }

    # Save raw logs to JSONL file silently
    try:
        with RAW_LOG_FILE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(record, ensure_ascii=False) + " | Logs: " + raw_logs.strip() + "\n")
    except OSError as exc:
        raise HTTPException(status_code=500, detail="Failed to save raw log") from exc

    # Push every line into background tasks for fast API response
    for line in log_lines:
        if line.strip():
            background_tasks.add_task(process_single_log_line, line.strip(), source_tag)

    return {
        "status": "received",
        "source": source_tag,
        "processed_lines": len(log_lines),
        "message": "Success"
    }
