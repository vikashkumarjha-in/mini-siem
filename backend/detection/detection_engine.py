# ============================================================
# HYPERION-VELOCE DETECTION ENGINE
# ============================================================

from backend.detection.brute_force_detector import detect_brute_force
from backend.detection.web_404_detector import detect_404_scan
from backend.detection.time_based_detector import detect_off_hours
from backend.detection.correlation_engine import CorrelationEngine
from backend.risk.risk_engine import RiskEngine


def run_detection(events):
    """
    Main detection pipeline combining all security detectors
    and correlation logic.
    """
    all_detections = []

    # 1. Run individual security rule detectors
    all_detections.extend(detect_brute_force(events))
    all_detections.extend(detect_404_scan(events))
    all_detections.extend(detect_off_hours(events))

    # 2. Run correlation engine (includes SYN flood and multi-vector checks)
    correlator = CorrelationEngine()
    correlated_results = correlator.analyze(events)
    
    # Combine individual detections with correlation results
    all_detections.extend(correlated_results)

    # 3. Calculate Risk Scoring using RiskEngine (single source of truth)
    risk_engine = RiskEngine()
    alerts = []
    for detection in all_detections:
        risk_result = risk_engine.calculate_score(detection, events)
        
        alert = {
            "rule_name": detection.get("rule_name", "UNKNOWN_RULE"),
            "source_ip": detection.get("source_ip") or detection.get("ip"),
            "username": detection.get("username"),
            "targeted_usernames": detection.get("targeted_usernames", []),
            "event_count": detection.get("event_count", 1),
            "evidence": str(detection.get("evidence", "")),
            "correlated": detection.get("correlated", False),
            "correlated_rules": detection.get("correlated_rules", [detection.get("rule_name")]),
            "risk_score": risk_result["risk_score"],
            "risk_level": risk_result["risk_level"],
            "severity": risk_result["risk_level"],
            "status": "OPEN"
        }
        alerts.append(alert)

    # Deduplicate by (source_ip, rule_name) — keep highest risk
    seen = {}
    for alert in alerts:
        key = (alert["source_ip"], alert["rule_name"])
        if key not in seen or alert["risk_score"] > seen[key]["risk_score"]:
            seen[key] = alert
    return list(seen.values())