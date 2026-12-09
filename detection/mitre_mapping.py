
"""
MITRE ATT&CK mapping module for NetWatch Pro.

Maps detected network activity to relevant MITRE ATT&CK techniques.
These mappings indicate possible relationships, not confirmed attacks.
"""

MITRE_MAPPINGS = {
    "Possible Port Scan": {
        "tactic": "Discovery",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "description": (
            "An actor may scan network services to identify "
            "available ports and services."
        )
    },

    "Unusually Long DNS Query": {
        "tactic": "Command and Control",
        "technique_id": "T1071.004",
        "technique_name": "DNS",
        "description": (
            "DNS can be used as an application-layer protocol "
            "for command and control communication."
        )
    },

    "High DNS Query Volume": {
        "tactic": "Command and Control",
        "technique_id": "T1071.004",
        "technique_name": "DNS",
        "description": (
            "High DNS query volume may warrant investigation "
            "for unusual DNS communication patterns."
        )
    }
}


def map_alert_to_mitre(alert):
    """Add potential MITRE ATT&CK mapping to an alert."""

    mapped_alert = alert.copy()

    mapping = MITRE_MAPPINGS.get(alert.get("alert_type"))

    if mapping:
        mapped_alert["mitre"] = mapping.copy()
    else:
        mapped_alert["mitre"] = None

    return mapped_alert


def map_alerts_to_mitre(alerts):
    """Map a list of security alerts to MITRE ATT&CK."""

    return [
        map_alert_to_mitre(alert)
        for alert in alerts
    ]
