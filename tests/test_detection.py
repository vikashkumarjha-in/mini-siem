from backend.parser.auth_parser import parse_auth_file
from backend.detection.correlation_engine import CorrelationEngine


LOG_FILE = "sample_logs/linux/auth.log"


def test_parse_auth_file_reads_expected_events():
    events = parse_auth_file(LOG_FILE)

    assert len(events) == 11
    assert sum(event["action"] == "login_failed" for event in events) == 8
    assert sum(event["action"] == "login_success" for event in events) == 3


def test_correlation_engine_detects_expected_alerts():
    events = parse_auth_file(LOG_FILE)
    engine = CorrelationEngine(
        failed_login_threshold=5,
        multi_account_threshold=3,
    )

    alerts = engine.analyze(events)

    assert len(alerts) == 1
    assert {alert["rule_id"] for alert in alerts} == {
        "HV-AUTH-001",
    }
    assert any(alert["source_ip"] == "192.168.1.50" for alert in alerts)
