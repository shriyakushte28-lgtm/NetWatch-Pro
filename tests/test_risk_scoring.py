
from detection.risk_scoring import (
    calculate_risk_score,
    get_risk_level,
    score_alert,
    score_alerts
)


def test_high_severity_score():
    alert = {"severity": "High"}
    assert calculate_risk_score(alert) == 80


def test_medium_severity_score():
    alert = {"severity": "Medium"}
    assert calculate_risk_score(alert) == 50


def test_low_severity_score():
    alert = {"severity": "Low"}
    assert calculate_risk_score(alert) == 20


def test_risk_levels():
    assert get_risk_level(80) == "High"
    assert get_risk_level(50) == "Medium"
    assert get_risk_level(20) == "Low"


def test_score_alert_preserves_evidence():
    alert = {
        "alert_id": "NW-0001",
        "severity": "High",
        "evidence": {"port_count": 5}
    }

    result = score_alert(alert)

    assert result["risk_score"] == 80
    assert result["risk_level"] == "High"
    assert result["evidence"] == {"port_count": 5}
    assert "risk_score" not in alert


def test_score_multiple_alerts():
    alerts = [
        {"severity": "High"},
        {"severity": "Medium"},
        {"severity": "Low"}
    ]

    results = score_alerts(alerts)

    assert len(results) == 3
    assert [a["risk_score"] for a in results] == [80, 50, 20]


def test_unknown_severity():
    alert = {"severity": "Unknown"}

    assert calculate_risk_score(alert) == 0
