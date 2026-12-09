
"""
Risk scoring module for NetWatch Pro.

Assigns a numerical risk score and risk level
to each security alert based on its severity.
"""

SEVERITY_SCORES = {
    "High": 80,
    "Medium": 50,
    "Low": 20
}


def calculate_risk_score(alert):
    """
    Calculate the risk score for a single alert.
    """

    severity = alert.get("severity", "").capitalize()

    return SEVERITY_SCORES.get(severity, 0)


def get_risk_level(score):
    """
    Convert a numerical score into a risk category.
    """

    if score >= 70:
        return "High"

    elif score >= 40:
        return "Medium"

    return "Low"


def score_alert(alert):
    """
    Add risk score and risk level to an alert.
    Preserves all existing alert fields and evidence.
    """

    scored_alert = alert.copy()

    risk_score = calculate_risk_score(scored_alert)

    scored_alert["risk_score"] = risk_score
    scored_alert["risk_level"] = get_risk_level(risk_score)

    return scored_alert


def score_alerts(alerts):
    """
    Calculate risk scores for a list of alerts.
    """

    return [
        score_alert(alert)
        for alert in alerts
    ]
