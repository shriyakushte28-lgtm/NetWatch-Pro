
import pytest

import database.db as db


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    """Create an isolated temporary database for testing."""

    test_db_path = tmp_path / "test_netwatch.db"

    monkeypatch.setattr(db, "DB_PATH", test_db_path)

    db.initialize_database()

    return test_db_path


@pytest.fixture
def sample_alerts():
    """Provide sample security alerts."""

    return [
        {
            "alert_id": "NW-0001",
            "alert_type": "Possible Port Scan",
            "severity": "High",
            "risk_score": 80,
            "risk_level": "High",
            "source_ip": "192.168.1.50",
            "destination_ip": "192.168.1.20",
            "description": "Multiple destination ports detected.",
            "evidence": {
                "unique_ports": 5,
                "ports": [21, 22, 23, 80, 443]
            }
        }
    ]


def test_save_analysis(test_database, sample_alerts):
    """Verify that a new analysis is saved."""

    run_id = db.save_analysis(
        file_name="sample.pcap",
        packet_count=10,
        alerts=sample_alerts,
        file_hash="test_hash_001"
    )

    history = db.get_analysis_history()

    assert run_id == 1
    assert len(history) == 1
    assert history[0]["file_name"] == "sample.pcap"
    assert history[0]["packet_count"] == 10


def test_get_analysis_alerts(test_database, sample_alerts):
    """Verify that saved alerts can be retrieved."""

    run_id = db.save_analysis(
        file_name="sample.pcap",
        packet_count=10,
        alerts=sample_alerts,
        file_hash="test_hash_002"
    )

    alerts = db.get_analysis_alerts(run_id)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "Possible Port Scan"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["evidence"]["unique_ports"] == 5


def test_duplicate_analysis_prevention(test_database, sample_alerts):
    """Verify that identical PCAP hashes do not create duplicates."""

    first_run_id = db.save_analysis(
        file_name="sample.pcap",
        packet_count=10,
        alerts=sample_alerts,
        file_hash="duplicate_hash"
    )

    second_run_id = db.save_analysis(
        file_name="sample.pcap",
        packet_count=10,
        alerts=sample_alerts,
        file_hash="duplicate_hash"
    )

    history = db.get_analysis_history()

    assert first_run_id == second_run_id
    assert len(history) == 1


def test_analysis_history_preserves_separate_files(
    test_database,
    sample_alerts
):
    """Verify that different PCAP hashes create separate records."""

    db.save_analysis(
        file_name="sample1.pcap",
        packet_count=10,
        alerts=sample_alerts,
        file_hash="hash_001"
    )

    db.save_analysis(
        file_name="sample2.pcap",
        packet_count=20,
        alerts=[],
        file_hash="hash_002"
    )

    history = db.get_analysis_history()

    assert len(history) == 2
    assert history[0]["file_name"] == "sample2.pcap"
    assert history[1]["file_name"] == "sample1.pcap"
