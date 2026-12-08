from pathlib import Path
import uuid
import hashlib

from backend.parser import get_parser, detect_parser, list_parsers
from backend.detection.detection_engine import run_detection
from backend.risk.risk_engine import RiskEngine
from backend.database.db import write_db


class HyperionIngestionPipeline:

    def __init__(self, log_file, parser_id: str = None):

        self.log_file = Path(log_file)

        if parser_id:
            self.parser_id = parser_id
        else:
            # Read first 500 chars for auto-detection
            try:
                with self.log_file.open("r", encoding="utf-8", errors="ignore") as f:
                    content_sample = f.read(500)
            except Exception:
                content_sample = ""
            try:
                self.parser_id = detect_parser(str(log_file), content_sample)
            except Exception:
                self.parser_id = "generic"

        parser_info = get_parser(self.parser_id)
        if not parser_info:
            self.parser_id = "generic"
            parser_info = get_parser(self.parser_id)

        self.parse_file = parser_info["parse_file"]
        self.parser_name = parser_info["name"]

        self.risk_engine = RiskEngine()

    # =========================================================
    # STORE EVENTS
    # =========================================================

    def store_events(self, events):

        event_ids = []
        inserted_events = []
        skipped = 0

        with write_db() as connection:
            cursor = connection.cursor()

            for event in events:

                fingerprint_data = "|".join([
                    str(event.get("timestamp", "")),
                    str(event.get("host", "")),
                    str(event.get("username", "")),
                    str(event.get("source_ip", "")),
                    str(event.get("action", "")),
                    str(event.get("result", "")),
                    str(event.get("raw_log", ""))
                ])

                fingerprint = hashlib.sha256(
                    fingerprint_data.encode("utf-8")
                ).hexdigest()

                cursor.execute(
                    """
                    SELECT id
                    FROM events
                    WHERE fingerprint = ?
                    """,
                    (fingerprint,)
                )

                existing = cursor.fetchone()

                if existing:
                    skipped += 1
                    continue

                cursor.execute(
                    """
                    INSERT INTO events (
                        fingerprint,
                        timestamp,
                        host,
                        username,
                        source_ip,
                        source,
                        event_type,
                        action,
                        result,
                        http_status,
                        raw_log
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

                event_ids.append(cursor.lastrowid)
                inserted_events.append(event)

        return event_ids, skipped, inserted_events

    # =========================================================
    # STORE ALERT
    # =========================================================

    def store_alert(self, alert, risk_result):

        rule_id = alert.get("rule_id", "HV-RULE-001")
        source_ip = alert.get("source_ip")

        with write_db() as connection:
            cursor = connection.cursor()

            # -----------------------------------------------------
            # Check for an existing active alert
            # -----------------------------------------------------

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
                (
                    alert.get("rule_name"),
                    source_ip
                )
            )

            existing = cursor.fetchone()

            if existing:
                # Update the existing alert instead of returning early.
                # This lets repeated attacks from the same IP stack up
                # event_count and escalate risk on the same alert row.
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
                return existing["alert_id"]

            # -----------------------------------------------------
            # Create a new alert
            # -----------------------------------------------------

            alert_id = f"HV-{uuid.uuid4().hex[:12].upper()}"

            cursor.execute(
                """
                INSERT INTO alerts (
                    alert_id,
                    rule_id,
                    rule_name,
                    source_ip,
                    severity,
                    risk_score,
                    risk_level,
                    description,
                    event_count,
                    status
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

        return alert_id

    # =========================================================
    # RUN PIPELINE
    # =========================================================

    def run(self):

        events = self.parse_file(self.log_file)
        parsed_events = len(events)

        if not events:
            return {
                "events": [],
                "alerts": [],
                "events_parsed": 0,
                "new_events": 0,
                "duplicate_events": 0,
                "alerts_generated": 0,
                "alerts_stored": 0
            }

        # -----------------------------------------------------
        # Store events
        # -----------------------------------------------------

        event_ids, skipped_events, inserted_events = self.store_events(events)
        new_event_count = len(event_ids)

        # -----------------------------------------------------
        # Detection & Correlation Engine
        # -----------------------------------------------------

        if not event_ids:
            alerts = []
        else:
            # Only run detection on newly stored events, not duplicates.
            # This prevents re-analyzing historical data on every upload.
            alerts = run_detection(inserted_events)

        # -----------------------------------------------------
        # Risk scoring & Storing Alerts
        # -----------------------------------------------------

        stored_alerts = []

        for alert in alerts:
            risk_result = self.risk_engine.calculate_score(alert, events)
            alert_id = self.store_alert(alert, risk_result)
            stored_alerts.append(
                {
                    "alert_id": alert_id,
                    "alert": alert,
                    "risk": risk_result
                }
            )

        # -----------------------------------------------------
        # Complete
        # -----------------------------------------------------

        return {
            "events": events,
            "alerts": stored_alerts,
            "events_parsed": parsed_events,
            "new_events": new_event_count,
            "duplicate_events": skipped_events,
            "alerts_generated": len(alerts),
            "alerts_stored": len(stored_alerts)
        }


# =============================================================
# DIRECT EXECUTION
# =============================================================

if __name__ == "__main__":

    import sys

    base_dir = Path(__file__).resolve().parents[1]

    if len(sys.argv) > 1:
        log_file = Path(sys.argv[1])
        parser_id = sys.argv[2] if len(sys.argv) > 2 else None
    else:
        log_file = base_dir / "sample_logs" / "linux" / "auth.log"
        parser_id = "linux_auth"

    pipeline = HyperionIngestionPipeline(
        log_file,
        parser_id=parser_id
    )

    pipeline.run()

