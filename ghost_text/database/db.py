"""
Ghost Text - SQLite Database Engine
Stores operational telemetry, steganography records, detection alerts, and network logs.
Adheres strictly to zero-knowledge key security (never stores encryption keys or plaintexts).
"""

import json
import os
import sqlite3
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple


DB_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(DB_DIR, "ghost_text.db")


def get_db_connection(db_path: str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Get a thread-safe connection to the SQLite database."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_database(db_path: str = DEFAULT_DB_PATH) -> None:
    """Initialize database tables with appropriate schemas and indexes."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()

        # 1. Cryptographic operations telemetry (NO KEYS STORED)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS crypto_operations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                operation TEXT NOT NULL,
                payload_size INTEGER NOT NULL,
                nonce_b64 TEXT NOT NULL,
                ciphertext_hash TEXT NOT NULL,
                tag_length INTEGER DEFAULT 16,
                status TEXT NOT NULL,
                error_message TEXT
            )
        """)

        # 2. Steganography operations records
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS stego_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                carrier_type TEXT NOT NULL,
                filename TEXT NOT NULL,
                carrier_size_bytes INTEGER NOT NULL,
                payload_size_bytes INTEGER NOT NULL,
                payload_hash TEXT NOT NULL,
                psnr REAL,
                status TEXT NOT NULL
            )
        """)

        # 3. Security detection and exfiltration incident events
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS detection_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_name TEXT NOT NULL,
                carrier_type TEXT NOT NULL,
                file_hash TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL,
                risk_score REAL NOT NULL,
                severity TEXT NOT NULL,
                destination_ip TEXT,
                findings_summary TEXT NOT NULL,
                findings_json TEXT NOT NULL
            )
        """)

        # 4. Simulated and ingested network file transfer logs
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS network_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                filename TEXT NOT NULL,
                file_size_bytes INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                risk_score REAL NOT NULL,
                severity TEXT NOT NULL,
                flagged INTEGER DEFAULT 0
            )
        """)

        # 5. Configuration & detection settings
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS system_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        conn.commit()


# --- Telemetry Logging Functions ---

def log_crypto_operation(
    operation: str,
    payload_size: int,
    nonce_b64: str,
    ciphertext_hash: str,
    status: str = "SUCCESS",
    error_message: Optional[str] = None,
    db_path: str = DEFAULT_DB_PATH
) -> int:
    """Record cryptographic telemetry. Never records plaintext key or message."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO crypto_operations (
                timestamp, operation, payload_size, nonce_b64,
                ciphertext_hash, status, error_message
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC'),
            operation,
            payload_size,
            nonce_b64,
            ciphertext_hash,
            status,
            error_message
        ))
        conn.commit()
        return cursor.lastrowid


def log_stego_operation(
    carrier_type: str,
    filename: str,
    carrier_size_bytes: int,
    payload_size_bytes: int,
    payload_hash: str,
    psnr: Optional[float] = None,
    status: str = "SUCCESS",
    db_path: str = DEFAULT_DB_PATH
) -> int:
    """Record steganographic carrier generation."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO stego_records (
                timestamp, carrier_type, filename, carrier_size_bytes,
                payload_size_bytes, payload_hash, psnr, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC'),
            carrier_type,
            filename,
            carrier_size_bytes,
            payload_size_bytes,
            payload_hash,
            psnr,
            status
        ))
        conn.commit()
        return cursor.lastrowid


def log_detection_event(
    source_name: str,
    carrier_type: str,
    file_hash: str,
    file_size_bytes: int,
    risk_score: float,
    severity: str,
    findings_summary: str,
    findings_json: Dict[str, Any],
    destination_ip: Optional[str] = None,
    db_path: str = DEFAULT_DB_PATH
) -> int:
    """Record a security analysis detection event."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO detection_events (
                timestamp, source_name, carrier_type, file_hash,
                file_size_bytes, risk_score, severity, destination_ip,
                findings_summary, findings_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC'),
            source_name,
            carrier_type,
            file_hash,
            file_size_bytes,
            risk_score,
            severity,
            destination_ip or "INTERNAL_ANALYSIS",
            findings_summary,
            json.dumps(findings_json)
        ))
        conn.commit()
        return cursor.lastrowid


def insert_network_log(
    src_ip: str,
    dst_ip: str,
    filename: str,
    file_size_bytes: int,
    protocol: str,
    risk_score: float,
    severity: str,
    flagged: bool,
    timestamp: Optional[str] = None,
    db_path: str = DEFAULT_DB_PATH
) -> int:
    """Insert network file transfer log entry."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO network_logs (
                timestamp, src_ip, dst_ip, filename, file_size_bytes,
                protocol, risk_score, severity, flagged
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            timestamp or datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC'),
            src_ip,
            dst_ip,
            filename,
            file_size_bytes,
            protocol,
            risk_score,
            severity,
            1 if flagged else 0
        ))
        conn.commit()
        return cursor.lastrowid


# --- Query Functions ---

def get_dashboard_metrics(db_path: str = DEFAULT_DB_PATH) -> Dict[str, Any]:
    """Retrieve aggregated metrics for the executive dashboard."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM crypto_operations WHERE operation='ENCRYPT' AND status='SUCCESS'")
        total_encrypted = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM stego_records WHERE status='SUCCESS'")
        total_stego = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM detection_events")
        total_analyzed = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM detection_events WHERE severity IN ('HIGH', 'CRITICAL')")
        suspicious_detected = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM network_logs WHERE flagged=1")
        total_exfil_alerts = cursor.fetchone()[0]

        # Carrier distribution
        cursor.execute("""
            SELECT carrier_type, COUNT(*) as cnt
            FROM stego_records
            GROUP BY carrier_type
        """)
        carrier_dist = {row['carrier_type']: row['cnt'] for row in cursor.fetchall()}

        # Severity distribution
        cursor.execute("""
            SELECT severity, COUNT(*) as cnt
            FROM detection_events
            GROUP BY severity
        """)
        severity_dist = {row['severity']: row['cnt'] for row in cursor.fetchall()}

        return {
            "total_encrypted": total_encrypted,
            "total_stego": total_stego,
            "total_analyzed": total_analyzed,
            "suspicious_detected": suspicious_detected,
            "total_exfil_alerts": total_exfil_alerts,
            "carrier_dist": carrier_dist,
            "severity_dist": severity_dist
        }


def get_recent_detection_events(limit: int = 15, db_path: str = DEFAULT_DB_PATH) -> List[Dict[str, Any]]:
    """Fetch recent security detection events."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, timestamp, source_name, carrier_type, file_hash,
                   file_size_bytes, risk_score, severity, destination_ip,
                   findings_summary, findings_json
            FROM detection_events
            ORDER BY id DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in cursor.fetchall()]


def get_network_logs(limit: int = 50, flagged_only: bool = False, db_path: str = DEFAULT_DB_PATH) -> List[Dict[str, Any]]:
    """Fetch network transfer logs."""
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        if flagged_only:
            cursor.execute("""
                SELECT * FROM network_logs WHERE flagged=1 ORDER BY id DESC LIMIT ?
            """, (limit,))
        else:
            cursor.execute("""
                SELECT * FROM network_logs ORDER BY id DESC LIMIT ?
            """, (limit,))
        return [dict(row) for row in cursor.fetchall()]


def seed_demo_data(db_path: str = DEFAULT_DB_PATH, force: bool = False) -> None:
    """Populate database with realistic demonstration events for academic capstone presentation."""
    init_database(db_path)
    with get_db_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM detection_events")
        count = cursor.fetchone()[0]
        if count > 0 and not force:
            return  # Already seeded

        # Clear existing if force
        if force:
            cursor.execute("DELETE FROM detection_events")
            cursor.execute("DELETE FROM stego_records")
            cursor.execute("DELETE FROM crypto_operations")
            cursor.execute("DELETE FROM network_logs")

        base_time = datetime.utcnow()

        # Seed crypto operations
        sample_ops = [
            ("ENCRYPT", 248, "a1b2c3d4e5f6g7h8", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SUCCESS"),
            ("ENCRYPT", 512, "f9e8d7c6b5a41234", "7d1a54127b222502f5b79b5fb0803061152a44f92b37e23c65dd0e336d10e808", "SUCCESS"),
            ("DECRYPT", 248, "a1b2c3d4e5f6g7h8", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SUCCESS"),
            ("ENCRYPT", 1024, "3c4d5e6f7a8b9c0d", "1b4f0e9851971998e732078544c96b36c3d01cedf7caa332359d6f1d83567014", "SUCCESS"),
        ]
        for op, size, nonce, chash, status in sample_ops:
            cursor.execute("""
                INSERT INTO crypto_operations (timestamp, operation, payload_size, nonce_b64, ciphertext_hash, status)
                VALUES (?, ?, ?, ?, ?, ?)
            """, ((base_time - timedelta(hours=2)).strftime('%Y-%m-%d %H:%M:%S UTC'), op, size, nonce, chash, status))

        # Seed stego records
        sample_stego = [
            ("TEXT", "quarterly_audit_memo.txt", 4200, 248, "hash_stego_01", None, "SUCCESS"),
            ("IMAGE_PNG", "datacenter_topology.png", 1845200, 512, "hash_stego_02", 72.4, "SUCCESS"),
            ("IMAGE_PNG", "network_blueprint.png", 2314500, 1024, "hash_stego_03", 68.9, "SUCCESS"),
            ("TEXT", "compliance_report_draft.txt", 3890, 180, "hash_stego_04", None, "SUCCESS"),
        ]
        for ctype, fname, csize, psize, phash, psnr, status in sample_stego:
            cursor.execute("""
                INSERT INTO stego_records (timestamp, carrier_type, filename, carrier_size_bytes, payload_size_bytes, payload_hash, psnr, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, ((base_time - timedelta(hours=1, minutes=40)).strftime('%Y-%m-%d %H:%M:%S UTC'), ctype, fname, csize, psize, phash, psnr, status))

        # Seed detection events
        sample_detections = [
            (
                "quarterly_audit_memo.txt", "TEXT", "d8578edf8458ce06fbc5bb76a58c5ca4", 4448, 78.5, "HIGH",
                "185.220.101.5", "High concentration of invisible Unicode Zero-Width characters detected (842 ZW chars).",
                {"zero_width_chars": 842, "zw_ratio": 0.189, "entropy": 7.42, "heuristic": "Zero-Width Unicode Steganography"}
            ),
            (
                "datacenter_topology.png", "IMAGE", "b2a6378e85741b22e1b123654f5c90b8", 1845200, 85.0, "CRITICAL",
                "45.33.32.156", "LSB Chi-Square statistical anomaly (p < 0.001) with elevated LSB entropy (0.994).",
                {"chi_square_p_val": 0.0001, "lsb_entropy": 0.994, "heuristic": "LSB Bit-plane Randomness Anomaly"}
            ),
            (
                "employee_handbook.pdf", "DOCUMENT", "f138e4a90821c97a530906201e8557c6", 450200, 12.0, "LOW",
                "10.0.4.12", "Standard document transfer. No steganographic signatures or entropy spikes found.",
                {"entropy": 5.12, "heuristic": "Benign"}
            ),
            (
                "marketing_banner.png", "IMAGE", "c9120e83b48f95c2e1713488d55a123a", 920400, 18.5, "LOW",
                "10.0.12.80", "Clean PNG image. Natural LSB distribution and expected color variance.",
                {"chi_square_p_val": 0.42, "lsb_entropy": 0.81, "heuristic": "Benign"}
            ),
            (
                "server_config_export.txt", "TEXT", "77180bc1a8f9435b690184b423985112", 21500, 62.0, "HIGH",
                "91.108.4.1", "Suspicious destination in high-risk foreign range. Rapid burst transfer frequency.",
                {"zw_chars": 0, "volume_anomaly": True, "beaconing": True, "heuristic": "Exfiltration Velocity Alert"}
            )
        ]
        for sname, ctype, fhash, fsize, rscore, sev, dip, summary, fjson in sample_detections:
            cursor.execute("""
                INSERT INTO detection_events (
                    timestamp, source_name, carrier_type, file_hash, file_size_bytes,
                    risk_score, severity, destination_ip, findings_summary, findings_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                (base_time - timedelta(minutes=45)).strftime('%Y-%m-%d %H:%M:%S UTC'),
                sname, ctype, fhash, fsize, rscore, sev, dip, summary, json.dumps(fjson)
            ))

        # Seed network logs
        sample_logs = [
            ("192.168.1.104", "185.220.101.5", "quarterly_audit_memo.txt", 4448, "HTTPS", 78.5, "HIGH", 1),
            ("192.168.1.104", "45.33.32.156", "datacenter_topology.png", 1845200, "HTTPS", 85.0, "CRITICAL", 1),
            ("192.168.1.88", "10.0.4.12", "employee_handbook.pdf", 450200, "SMB", 12.0, "LOW", 0),
            ("192.168.1.92", "10.0.12.80", "marketing_banner.png", 920400, "HTTP", 18.5, "LOW", 0),
            ("192.168.1.104", "91.108.4.1", "server_config_export.txt", 21500, "SFTP", 62.0, "HIGH", 1),
            ("192.168.1.115", "142.250.190.46", "analytics_sync.json", 12400, "HTTPS", 8.0, "LOW", 0),
            ("192.168.1.104", "185.220.101.5", "financial_forecast.png", 3210000, "HTTPS", 92.0, "CRITICAL", 1),
        ]
        for src, dst, fn, sz, proto, score, sev, flag in sample_logs:
            cursor.execute("""
                INSERT INTO network_logs (timestamp, src_ip, dst_ip, filename, file_size_bytes, protocol, risk_score, severity, flagged)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, ((base_time - timedelta(minutes=25)).strftime('%Y-%m-%d %H:%M:%S UTC'), src, dst, fn, sz, proto, score, sev, flag))

        conn.commit()


# Initialize on import
init_database()
