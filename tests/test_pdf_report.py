from reports.pdf_report import create_pdf_report


def test_pdf_report_with_alerts():
    analysis = {
        "id": 1,
        "file_name": "attack_traffic.pcap",
        "analyzed_at": "2026-12-09T10:00:00Z",
        "packet_count": 67
    }

    alerts = [{
        "alert_id": "NW-0001",
        "alert_type": "Possible Port Scan",
        "severity": "High",
        "risk_score": 80,
        "risk_level": "High",
        "source_ip": "192.168.1.50",
        "destination_ip": "192.168.1.20",
        "description": "Possible port scanning activity.",
        "evidence": {"port_count": 5}
    }]

    pdf = create_pdf_report(analysis, alerts)

    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 0


def test_pdf_report_without_alerts():
    analysis = {
        "id": 2,
        "file_name": "sample_traffic.pcap",
        "analyzed_at": "2026-12-09T10:00:00Z",
        "packet_count": 4
    }

    pdf = create_pdf_report(analysis, [])

    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 0