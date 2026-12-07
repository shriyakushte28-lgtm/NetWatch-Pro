
import pandas as pd

from detection.detection_engine import detect_port_scans

from detection.detection_engine import detect_unusual_connections

from detection.detection_engine import run_all_detections

def test_detects_possible_port_scan():

    packets = pd.DataFrame([
        {
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "destination_port": port,
            "protocol": "TCP"
        }
        for port in [22, 80, 443, 3306, 8080]
    ])

    alerts = detect_port_scans(packets)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "Possible Port Scan"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["evidence"]["port_count"] == 5


def test_does_not_alert_below_threshold():

    packets = pd.DataFrame([
        {
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "destination_port": port,
            "protocol": "TCP"
        }
        for port in [80, 443]
    ])

    alerts = detect_port_scans(packets)

    assert alerts == []


def test_empty_packet_data():

    packets = pd.DataFrame()

    alerts = detect_port_scans(packets)

    assert alerts == []


from detection.detection_engine import detect_suspicious_dns


def test_detects_unusually_long_dns_query():

    packets = pd.DataFrame([
        {
            "source_ip": "192.168.1.10",
            "destination_ip": "8.8.8.8",
            "dns_query": "a" * 55 + ".example.com"
        }
    ])

    alerts = detect_suspicious_dns(packets)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "Unusually Long DNS Query"
    assert alerts[0]["severity"] == "Medium"


def test_detects_high_dns_query_volume():

    packets = pd.DataFrame([
        {
            "source_ip": "192.168.1.10",
            "destination_ip": "8.8.8.8",
            "dns_query": f"host{i}.example.com"
        }
        for i in range(21)
    ])

    alerts = detect_suspicious_dns(packets)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "High DNS Query Volume"


def test_normal_dns_queries_generate_no_alert():

    packets = pd.DataFrame([
        {
            "source_ip": "192.168.1.10",
            "destination_ip": "8.8.8.8",
            "dns_query": "google.com"
        },
        {
            "source_ip": "192.168.1.10",
            "destination_ip": "8.8.8.8",
            "dns_query": "example.com"
        }
    ])

    alerts = detect_suspicious_dns(packets)

    assert alerts == []


def test_detects_multiple_destination_connections():

    packets = pd.DataFrame([
        {
            "source_ip": "192.168.1.10",
            "destination_ip": f"192.168.1.{i}",
            "protocol": "TCP",
            "timestamp": f"2026-12-08T10:00:{i:02d}+00:00"
        }
        for i in range(1, 11)
    ])

    alerts = detect_unusual_connections(
        packets,
        destination_threshold=10
    )

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "Multiple Destination Connections"


def test_detects_high_connection_volume():

    packets = pd.DataFrame([
        {
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "protocol": "TCP",
            "timestamp": f"2026-12-08T10:00:{i:02d}+00:00"
        }
        for i in range(30)
    ])

    alerts = detect_unusual_connections(
        packets,
        connection_threshold=30
    )

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "High Connection Volume"


def test_normal_connection_activity_generates_no_alert():

    packets = pd.DataFrame([
        {
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "protocol": "TCP",
            "timestamp": f"2026-12-08T10:00:{i:02d}+00:00"
        }
        for i in range(5)
    ])

    alerts = detect_unusual_connections(packets)

    assert alerts == []


def test_run_all_detections():

    packets = pd.DataFrame([
        {
            "source_ip": "192.168.1.10",
            "destination_ip": "192.168.1.20",
            "destination_port": port,
            "protocol": "TCP",
            "timestamp": "2026-12-08T10:00:00+00:00",
            "dns_query": None
        }
        for port in [22, 80, 443, 3306, 8080]
    ])

    alerts = run_all_detections(packets)

    assert len(alerts) >= 1
    assert alerts[0]["alert_type"] == "Possible Port Scan"
    assert alerts[0]["alert_id"] == "NW-0001"


def test_run_all_detections_with_empty_data():

    packets = pd.DataFrame()

    alerts = run_all_detections(packets)

    assert alerts == []
