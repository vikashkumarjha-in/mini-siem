from backend.detection.correlation_engine import CorrelationEngine
from backend.parser.auth_parser import parse_auth_file
from backend.risk.risk_engine import RiskEngine


LOG_FILE = "sample_logs/linux/auth.log"


def test_risk_engine_scores_alerts_as_critical():
    events = parse_auth_file(LOG_FILE)
    alerts = CorrelationEngine(
        failed_login_threshold=5,
        multi_account_threshold=3,
    ).analyze(events)

    risk_result = RiskEngine().calculate_score(alerts[0], events)

    assert risk_result["risk_level"] == "Critical"
    assert risk_result["risk_score"] >= 7.0
    assert any(
        factor["factor"] == "Successful login after failures"
        for factor in risk_result["factors"]
    )
