
import pandas as pd

from detection.baseline_detection import detect_baseline_anomalies



def test_detects_high_traffic_source():
    packets = pd.DataFrame({
        "source_ip": (
            ["192.168.1.1"] * 2
            + ["192.168.1.2"] * 2
            + ["192.168.1.3"] * 2
            + ["192.168.1.4"] * 2
            + ["192.168.1.5"] * 2
            + ["192.168.1.6"] * 20
        )
    })

    alerts = detect_baseline_anomalies(packets)

    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "192.168.1.6"
    assert alerts[0]["alert_type"] == "Baseline Traffic Anomaly"



def test_empty_packet_data():
    packets = pd.DataFrame(columns=["source_ip"])

    alerts = detect_baseline_anomalies(packets)

    assert alerts == []


def test_insufficient_sources():
    packets = pd.DataFrame({
        "source_ip": ["192.168.1.1"] * 20
    })

    alerts = detect_baseline_anomalies(packets)

    assert alerts == []


def test_equal_traffic_generates_no_alert():
    packets = pd.DataFrame({
        "source_ip": (
            ["192.168.1.1"] * 5
            + ["192.168.1.2"] * 5
            + ["192.168.1.3"] * 5
        )
    })

    alerts = detect_baseline_anomalies(packets)

    assert alerts == []


def test_missing_source_ip_column():
    packets = pd.DataFrame({
        "destination_ip": ["192.168.1.1"]
    })

    try:
        detect_baseline_anomalies(packets)
        assert False, "Expected ValueError"
    except ValueError:
        assert True
