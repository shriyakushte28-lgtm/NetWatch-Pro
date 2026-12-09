
import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone


# Database file location
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "netwatch.db"


def get_connection():
    """Create and return a SQLite database connection."""

    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():
    """Create database tables and apply required schema updates."""

    connection = get_connection()

    try:
        cursor = connection.cursor()

        # Create analysis_runs table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS analysis_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_name TEXT NOT NULL,
                packet_count INTEGER NOT NULL,
                analyzed_at TEXT NOT NULL,
                file_hash TEXT
            )
        """)

        # Create security_alerts table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL,
                alert_id TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                description TEXT,
                evidence TEXT,
                mitre TEXT,
                FOREIGN KEY (run_id)
                    REFERENCES analysis_runs(id)
            )
        """)

        # Check whether file_hash already exists
        cursor.execute("PRAGMA table_info(analysis_runs)")
        columns = [column["name"] for column in cursor.fetchall()]

        # Add file_hash to existing databases if missing
        if "file_hash" not in columns:
            cursor.execute("""
                ALTER TABLE analysis_runs
                ADD COLUMN file_hash TEXT
            """)

        # Add MITRE mapping column to existing databases if missing
        cursor.execute("PRAGMA table_info(security_alerts)")
        alert_columns = [
            column["name"] for column in cursor.fetchall()
        ]

        if "mitre" not in alert_columns:
            cursor.execute("""
                ALTER TABLE security_alerts
                ADD COLUMN mitre TEXT
            """)

        # Prevent the same PCAP content from being saved twice
        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_analysis_runs_file_hash
            ON analysis_runs(file_hash)
        """)

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

def save_analysis(file_name, packet_count, alerts, file_hash):
    """Save an analysis, avoiding duplicate PCAP files."""

    connection = get_connection()

    try:
        cursor = connection.cursor()

        # Check whether this PCAP has already been analyzed
        cursor.execute("""
            SELECT id
            FROM analysis_runs
            WHERE file_hash = ?
        """, (file_hash,))

        existing_run = cursor.fetchone()

        if existing_run:
            return existing_run["id"]

        analyzed_at = datetime.now(timezone.utc).isoformat()

        cursor.execute("""
            INSERT INTO analysis_runs (
                file_name,
                packet_count,
                analyzed_at,
                file_hash
            )
            VALUES (?, ?, ?, ?)
        """, (
            file_name,
            packet_count,
            analyzed_at,
            file_hash
        ))

        run_id = cursor.lastrowid

        for alert in alerts:
            cursor.execute("""
            INSERT INTO security_alerts (
                run_id,
                alert_id,
                alert_type,
                severity,
                risk_score,
                risk_level,
                source_ip,
                destination_ip,
                description,
                evidence,
                mitre
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            run_id,
            alert["alert_id"],
            alert["alert_type"],
            alert["severity"],
            alert["risk_score"],
            alert["risk_level"],
            alert.get("source_ip"),
            alert.get("destination_ip"),
            alert.get("description"),
            json.dumps(alert.get("evidence", {})),
            json.dumps(alert.get("mitre"))
        ))

        connection.commit()
        return run_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

def get_analysis_history():
    connection = get_connection()
    try:
        cursor = connection.cursor()

        rows = cursor.execute("""
            SELECT
                ar.id,
                ar.file_name,
                ar.packet_count,
                ar.analyzed_at,
                COUNT(sa.id) AS alert_count,
                COALESCE(SUM(sa.risk_score), 0) AS total_risk_score
            FROM analysis_runs ar
            LEFT JOIN security_alerts sa
                ON ar.id = sa.run_id
            GROUP BY ar.id
            ORDER BY ar.id DESC
        """).fetchall()

        return [dict(row) for row in rows]
    finally:
        connection.close()


def get_analysis_alerts(run_id):
    connection = get_connection()
    try:
        cursor = connection.cursor()

        rows = cursor.execute("""
            SELECT *
            FROM security_alerts
            WHERE run_id = ?
            ORDER BY id
        """, (run_id,)).fetchall()

        alerts = [dict(row) for row in rows]

        for alert in alerts:
            alert["evidence"] = json.loads(
                alert["evidence"] or "{}"
            )

            alert["mitre"] = json.loads(
                alert["mitre"] or "null"
            )

        return alerts
    finally:
        connection.close()