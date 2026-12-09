
from detection.mitre_mapping import (
    map_alert_to_mitre,
    map_alerts_to_mitre
)


def test_port_scan_mitre_mapping():
    alert = {
        "alert_type": "Possible Port Scan",
        "severity": "High"
    }

    result = map_alert_to_mitre(alert)

    assert result["mitre"]["technique_id"] == "T1046"
    assert result["mitre"]["tactic"] == "Discovery"


def test_dns_mitre_mapping():
    alert = {
        "alert_type": "Unusually Long DNS Query",
        "severity": "Medium"
    }

    result = map_alert_to_mitre(alert)

    assert result["mitre"]["technique_id"] == "T1071.004"


def test_unmapped_alert():
    alert = {
        "alert_type": "High Connection Volume",
        "severity": "Medium"
    }

    result = map_alert_to_mitre(alert)

    assert result["mitre"] is None


def test_multiple_alerts_mapping():
    alerts = [
        {"alert_type": "Possible Port Scan"},
        {"alert_type": "High Connection Volume"}
    ]

    results = map_alerts_to_mitre(alerts)

    assert len(results) == 2
    assert results[0]["mitre"]["technique_id"] == "T1046"
    assert results[1]["mitre"] is None


def test_original_alert_is_preserved():
    alert = {
        "alert_type": "Possible Port Scan",
        "severity": "High"
    }

    result = map_alert_to_mitre(alert)

    assert "mitre" not in alert
    assert result["severity"] == "High"
