"""Durable SQLite storage for investigations, evidence, audit logs, and tombstones.

Provides ACID-compliant append-only persistence with cryptographic hash verification
and permanent tombstone retention across application restarts.
"""
from datetime import datetime, timezone
import json
import logging
import os
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("email_threat_platform.database")

DEFAULT_DB_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data"))
DEFAULT_DB_PATH = os.path.join(DEFAULT_DB_DIR, "threat_platform.db")


def get_db_path() -> str:
    path = os.environ.get("DB_PATH", DEFAULT_DB_PATH)
    if path != ":memory:":
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    return path


class DatabaseManager:
    """Manages SQLite connections and tables for investigations and audit history."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or get_db_path()
        self._is_memory = (self.db_path == ":memory:")
        self._shared_conn = None
        if self._is_memory:
            self._shared_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._shared_conn.row_factory = sqlite3.Row
            self._shared_conn.execute("PRAGMA foreign_keys = ON;")
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        if self._is_memory and self._shared_conn is not None:
            return self._shared_conn
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _init_db(self) -> None:
        """Create tables if they do not exist."""
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # 1. Investigations Table (Active investigations)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS investigations (
                    investigation_id TEXT PRIMARY KEY,
                    email_sha256 TEXT NOT NULL,
                    receipt_time_utc TEXT NOT NULL,
                    source TEXT NOT NULL,
                    parser_version TEXT NOT NULL,
                    from_address TEXT,
                    from_masked TEXT,
                    state_json TEXT NOT NULL,
                    state_hash TEXT NOT NULL,
                    final_verdict TEXT,
                    confidence REAL,
                    risk_indicator REAL,
                    evidence_count INTEGER DEFAULT 0,
                    reports_count INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_inv_receipt ON investigations(receipt_time_utc);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_inv_sha256 ON investigations(email_sha256);")

            # 2. Audit Trail Table (Append-only history)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    investigation_id TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    state_hash TEXT,
                    timestamp TEXT NOT NULL
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_inv_id ON audit_log(investigation_id);")

            # 3. Deletion Tombstones Table (Preserved across restarts)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS tombstones (
                    investigation_id TEXT PRIMARY KEY,
                    deleted_at TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    last_state_hash TEXT,
                    email_sha256 TEXT
                );
            """)

            # 4. Local Blocklist Table (IPs and Domains)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS blocklist_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator_type TEXT NOT NULL, -- 'ip' or 'domain'
                    indicator TEXT NOT NULL,
                    source_filename TEXT NOT NULL,
                    imported_at TEXT NOT NULL,
                    comment TEXT
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_blocklist_ind ON blocklist_items(indicator);")

            # 5. Sessions Table (Single-user session management)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    session_token TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    client_ip TEXT
                );
            """)

            # 6. Normalized Indicators Table (Cross-investigation correlation)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS indicators (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    investigation_id TEXT NOT NULL,
                    indicator_type TEXT NOT NULL,
                    indicator_value TEXT NOT NULL,
                    first_seen_utc TEXT NOT NULL,
                    last_seen_utc TEXT NOT NULL,
                    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_type_val ON indicators(indicator_type, indicator_value);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_indicators_inv_id ON indicators(investigation_id);")

            # 7. Cases & Case Management Tables
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    updated_at_utc TEXT NOT NULL,
                    suggested_campaign_name TEXT,
                    campaign_confirmed INTEGER DEFAULT 0
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);")

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS case_investigations (
                    case_id TEXT NOT NULL,
                    investigation_id TEXT NOT NULL,
                    attached_at_utc TEXT NOT NULL,
                    PRIMARY KEY (case_id, investigation_id),
                    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE,
                    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
                );
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS case_notes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL,
                    analyst_id TEXT NOT NULL,
                    note_text TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_case_notes_case ON case_notes(case_id);")

            # 8. In-App Alerts Table (Persisted across restarts)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    acknowledged INTEGER DEFAULT 0,
                    created_at_utc TEXT NOT NULL,
                    acknowledged_at_utc TEXT,
                    FOREIGN KEY (investigation_id) REFERENCES investigations(investigation_id) ON DELETE CASCADE
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ack ON alerts(acknowledged);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_inv ON alerts(investigation_id);")

            conn.commit()
            logger.info(f"Database initialized at: {self.db_path}")

    # =========================================================================
    # Investigation Persistence
    # =========================================================================

    def save_investigation(
        self,
        investigation_id: str,
        email_sha256: str,
        receipt_time_utc: str,
        source: str,
        parser_version: str,
        from_address: Optional[str],
        from_masked: Optional[str],
        state_json: str,
        state_hash: str,
        final_verdict: Optional[str],
        confidence: Optional[float],
        risk_indicator: Optional[float],
        evidence_count: int,
        reports_count: int,
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO investigations (
                    investigation_id, email_sha256, receipt_time_utc, source,
                    parser_version, from_address, from_masked, state_json, state_hash,
                    final_verdict, confidence, risk_indicator, evidence_count,
                    reports_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(investigation_id) DO UPDATE SET
                    state_json = excluded.state_json,
                    state_hash = excluded.state_hash,
                    final_verdict = excluded.final_verdict,
                    confidence = excluded.confidence,
                    risk_indicator = excluded.risk_indicator,
                    evidence_count = excluded.evidence_count,
                    reports_count = excluded.reports_count,
                    updated_at = excluded.updated_at;
            """, (
                investigation_id, email_sha256, receipt_time_utc, source,
                parser_version, from_address, from_masked, state_json, state_hash,
                final_verdict, confidence, risk_indicator, evidence_count,
                reports_count, now, now
            ))
            conn.commit()

    def get_investigation_raw(self, investigation_id: str) -> Optional[sqlite3.Row]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM investigations WHERE investigation_id = ?", (investigation_id,))
            return cursor.fetchone()

    def get_investigation(self, investigation_id: str) -> Optional[Dict[str, Any]]:
        row = self.get_investigation_raw(investigation_id)
        if not row:
            return None
        res = dict(row)
        try:
            state = json.loads(res.get("state_json", "{}"))
            res["subject"] = state.get("parsed_metadata", {}).get("subject", "")
        except Exception:
            res["subject"] = ""
        return res

    def list_investigations(self) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT investigation_id, email_sha256, receipt_time_utc, source,
                       from_address, from_masked, final_verdict, confidence,
                       risk_indicator, evidence_count, state_hash
                FROM investigations
                ORDER BY receipt_time_utc DESC
            """)
            rows = cursor.fetchall()
            return [dict(r) for r in rows]

    def delete_investigation(self, investigation_id: str, reason: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT email_sha256, state_hash FROM investigations WHERE investigation_id = ?", (investigation_id,))
            row = cursor.fetchone()
            if not row:
                return False

            email_sha256 = row["email_sha256"]
            last_state_hash = row["state_hash"]

            # 1. Remove from investigations, indicators, case linkages, and alerts
            cursor.execute("DELETE FROM investigations WHERE investigation_id = ?", (investigation_id,))
            cursor.execute("DELETE FROM indicators WHERE investigation_id = ?", (investigation_id,))
            cursor.execute("DELETE FROM case_investigations WHERE investigation_id = ?", (investigation_id,))
            cursor.execute("DELETE FROM alerts WHERE investigation_id = ?", (investigation_id,))

            # 2. Record Tombstone (preserves across restarts)
            cursor.execute("""
                INSERT OR REPLACE INTO tombstones (investigation_id, deleted_at, reason, last_state_hash, email_sha256)
                VALUES (?, ?, ?, ?, ?)
            """, (investigation_id, now, reason, last_state_hash, email_sha256))

            # 3. Log deletion action
            cursor.execute("""
                INSERT INTO audit_log (action, investigation_id, details_json, state_hash, timestamp)
                VALUES (?, ?, ?, ?, ?)
            """, ("INVESTIGATION_DELETED", investigation_id, json.dumps({"reason": reason}), last_state_hash, now))

            conn.commit()
            return True

    def get_tombstones(self) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM tombstones ORDER BY deleted_at DESC")
            return [dict(r) for r in cursor.fetchall()]

    def is_tombstone(self, investigation_id: str) -> bool:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM tombstones WHERE investigation_id = ?", (investigation_id,))
            return cursor.fetchone() is not None

    # =========================================================================
    # Audit Trail Persistence
    # =========================================================================

    def record_audit(
        self,
        action: str,
        investigation_id: str,
        details: Dict[str, Any],
        state_hash: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> None:
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO audit_log (action, investigation_id, details_json, state_hash, timestamp)
                VALUES (?, ?, ?, ?, ?)
            """, (action, investigation_id, json.dumps(details), state_hash, ts))
            conn.commit()

    def get_audit_trail(self, investigation_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if investigation_id:
                cursor.execute(
                    "SELECT * FROM audit_log WHERE investigation_id = ? ORDER BY id ASC",
                    (investigation_id,)
                )
            else:
                cursor.execute("SELECT * FROM audit_log ORDER BY id ASC")
            rows = cursor.fetchall()
            results = []
            for r in rows:
                item = dict(r)
                item["details"] = json.loads(item["details_json"])
                del item["details_json"]
                results.append(item)
            return results

    # =========================================================================
    # Retention Purge
    # =========================================================================

    def purge_older_than(self, cutoff_utc: str, reason: str = "Retention period expired") -> int:
        """Purge investigations older than cutoff_utc, recording permanent deletion tombstones."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT investigation_id FROM investigations WHERE receipt_time_utc < ?", (cutoff_utc,))
            ids_to_purge = [r["investigation_id"] for r in cursor.fetchall()]

        purged_count = 0
        for inv_id in ids_to_purge:
            if self.delete_investigation(inv_id, reason=reason):
                purged_count += 1
        return purged_count

    # =========================================================================
    # Session Management
    # =========================================================================

    def create_session(self, token: str, expires_at: str, client_ip: Optional[str] = None) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO sessions (session_token, created_at, expires_at, client_ip)
                VALUES (?, ?, ?, ?)
            """, (token, now, expires_at, client_ip))
            conn.commit()

    def get_session(self, token: str) -> Optional[sqlite3.Row]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM sessions WHERE session_token = ?", (token,))
            return cursor.fetchone()

    def delete_session(self, token: str) -> None:
        with self._get_connection() as conn:
            conn.execute("DELETE FROM sessions WHERE session_token = ?", (token,))
            conn.commit()

    def purge_expired_sessions(self) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            conn.commit()

    # =========================================================================
    # Local Blocklist Management
    # =========================================================================

    def clear_blocklist(self) -> None:
        with self._get_connection() as conn:
            conn.execute("DELETE FROM blocklist_items;")
            conn.commit()

    def add_blocklist_items(self, items: List[Tuple[str, str, str, str, Optional[str]]]) -> None:
        """Bulk insert items: (indicator_type, indicator, source_filename, imported_at, comment)."""
        with self._get_connection() as conn:
            conn.executemany("""
                INSERT INTO blocklist_items (indicator_type, indicator, source_filename, imported_at, comment)
                VALUES (?, ?, ?, ?, ?)
            """, items)
            conn.commit()

    def find_blocklist_matches(self, indicators: List[str]) -> List[Dict[str, Any]]:
        if not indicators:
            return []
        with self._get_connection() as conn:
            cursor = conn.cursor()
            placeholders = ",".join("?" for _ in indicators)
            cursor.execute(f"""
                SELECT indicator_type, indicator, source_filename, imported_at, comment
                FROM blocklist_items
                WHERE indicator IN ({placeholders})
            """, tuple(indicators))
            return [dict(r) for r in cursor.fetchall()]

    def get_blocklist_summary(self) -> Dict[str, Any]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) AS total FROM blocklist_items;")
            total = cursor.fetchone()["total"]
            cursor.execute("SELECT DISTINCT source_filename, imported_at FROM blocklist_items;")
            sources = [dict(r) for r in cursor.fetchall()]
            return {
                "configured": total > 0,
                "total_indicators": total,
                "sources": sources,
            }

    # =========================================================================
    # Indicator Index & Cross-Investigation Correlation
    # =========================================================================

    def save_indicators(
        self,
        investigation_id: str,
        indicators: List[Tuple[str, str]],  # (indicator_type, indicator_value)
        timestamp: str,
    ) -> None:
        if not indicators:
            return
        with self._get_connection() as conn:
            cursor = conn.cursor()
            for ind_type, ind_val in indicators:
                clean_val = ind_val.strip().lower()
                if not clean_val:
                    continue
                # Check if this indicator already exists for this investigation
                cursor.execute(
                    "SELECT id FROM indicators WHERE investigation_id = ? AND indicator_type = ? AND indicator_value = ?",
                    (investigation_id, ind_type, clean_val),
                )
                existing = cursor.fetchone()
                if existing:
                    cursor.execute(
                        "UPDATE indicators SET last_seen_utc = ? WHERE id = ?",
                        (timestamp, existing["id"]),
                    )
                else:
                    cursor.execute(
                        """
                        INSERT INTO indicators (investigation_id, indicator_type, indicator_value, first_seen_utc, last_seen_utc)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (investigation_id, ind_type, clean_val, timestamp, timestamp),
                    )
            conn.commit()

    def get_indicators(self, investigation_id: str) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT indicator_type, indicator_value, first_seen_utc, last_seen_utc FROM indicators WHERE investigation_id = ?",
                (investigation_id,),
            )
            return [dict(r) for r in cursor.fetchall()]

    def find_matching_investigations(
        self,
        target_investigation_id: str,
    ) -> List[Dict[str, Any]]:
        """Find other investigations sharing indicators with target_investigation_id."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT 
                    i2.investigation_id AS other_id,
                    i2.indicator_type,
                    i2.indicator_value
                FROM indicators i1
                JOIN indicators i2 
                    ON i1.indicator_type = i2.indicator_type 
                    AND i1.indicator_value = i2.indicator_value
                WHERE i1.investigation_id = ? 
                  AND i2.investigation_id != ?
            """, (target_investigation_id, target_investigation_id))
            return [dict(r) for r in cursor.fetchall()]

    # =========================================================================
    # Cases & Case Management
    # =========================================================================

    def create_case(
        self,
        case_id: str,
        title: str,
        status: str = "open",
        suggested_campaign_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO cases (case_id, title, status, created_at_utc, updated_at_utc, suggested_campaign_name, campaign_confirmed)
                VALUES (?, ?, ?, ?, ?, ?, 0)
            """, (case_id, title, status, now, now, suggested_campaign_name))
            conn.commit()
        return self.get_case(case_id)

    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,))
            row = cursor.fetchone()
            if not row:
                return None
            res = dict(row)
            cursor.execute("SELECT investigation_id, attached_at_utc FROM case_investigations WHERE case_id = ? ORDER BY attached_at_utc ASC", (case_id,))
            res["investigations"] = [dict(r) for r in cursor.fetchall()]
            cursor.execute("SELECT id, analyst_id, note_text, created_at_utc FROM case_notes WHERE case_id = ? ORDER BY created_at_utc ASC", (case_id,))
            res["notes"] = [dict(r) for r in cursor.fetchall()]
            return res

    def list_cases(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if status:
                cursor.execute("SELECT * FROM cases WHERE status = ? ORDER BY updated_at_utc DESC", (status,))
            else:
                cursor.execute("SELECT * FROM cases ORDER BY updated_at_utc DESC")
            cases = [dict(r) for r in cursor.fetchall()]
            for c in cases:
                cursor.execute("SELECT COUNT(*) AS count FROM case_investigations WHERE case_id = ?", (c["case_id"],))
                c["investigation_count"] = cursor.fetchone()["count"]
                cursor.execute("SELECT COUNT(*) AS count FROM case_notes WHERE case_id = ?", (c["case_id"],))
                c["note_count"] = cursor.fetchone()["count"]
            return cases

    def update_case_status(self, case_id: str, new_status: str) -> bool:
        if new_status not in {"open", "investigating", "closed"}:
            raise ValueError(f"Invalid case status: {new_status}")
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE cases SET status = ?, updated_at_utc = ? WHERE case_id = ?", (new_status, now, case_id))
            conn.commit()
            return cursor.rowcount > 0

    def attach_investigation_to_case(self, case_id: str, investigation_id: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR IGNORE INTO case_investigations (case_id, investigation_id, attached_at_utc)
                VALUES (?, ?, ?)
            """, (case_id, investigation_id, now))
            cursor.execute("UPDATE cases SET updated_at_utc = ? WHERE case_id = ?", (now, case_id))
            conn.commit()
            return cursor.rowcount > 0

    def detach_investigation_from_case(self, case_id: str, investigation_id: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM case_investigations WHERE case_id = ? AND investigation_id = ?", (case_id, investigation_id))
            cursor.execute("UPDATE cases SET updated_at_utc = ? WHERE case_id = ?", (now, case_id))
            conn.commit()
            return cursor.rowcount > 0

    def add_case_note(self, case_id: str, analyst_id: str, note_text: str) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO case_notes (case_id, analyst_id, note_text, created_at_utc)
                VALUES (?, ?, ?, ?)
            """, (case_id, analyst_id, note_text, now))
            cursor.execute("UPDATE cases SET updated_at_utc = ? WHERE case_id = ?", (now, case_id))
            conn.commit()
            note_id = cursor.lastrowid
            return {
                "id": note_id,
                "case_id": case_id,
                "analyst_id": analyst_id,
                "note_text": note_text,
                "created_at_utc": now,
            }

    def confirm_case_campaign(self, case_id: str, campaign_name: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE cases 
                SET suggested_campaign_name = ?, campaign_confirmed = 1, updated_at_utc = ?
                WHERE case_id = ?
            """, (campaign_name, now, case_id))
            conn.commit()
            return cursor.rowcount > 0

    # =========================================================================
    # In-App Alerts (Persisted across restarts)
    # =========================================================================

    def create_alert(
        self,
        alert_id: str,
        investigation_id: str,
        severity: str,
        title: str,
        description: str,
    ) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO alerts (alert_id, investigation_id, severity, title, description, acknowledged, created_at_utc)
                VALUES (?, ?, ?, ?, ?, 0, ?)
            """, (alert_id, investigation_id, severity, title, description, now))
            conn.commit()
        return {
            "alert_id": alert_id,
            "investigation_id": investigation_id,
            "severity": severity,
            "title": title,
            "description": description,
            "acknowledged": False,
            "created_at_utc": now,
        }

    def list_alerts(self, acknowledged: Optional[bool] = None) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if acknowledged is None:
                cursor.execute("SELECT * FROM alerts ORDER BY created_at_utc DESC")
            else:
                ack_val = 1 if acknowledged else 0
                cursor.execute("SELECT * FROM alerts WHERE acknowledged = ? ORDER BY created_at_utc DESC", (ack_val,))
            rows = cursor.fetchall()
            alerts = []
            for r in rows:
                item = dict(r)
                item["acknowledged"] = bool(item["acknowledged"])
                alerts.append(item)
            return alerts

    def acknowledge_alert(self, alert_id: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE alerts
                SET acknowledged = 1, acknowledged_at_utc = ?
                WHERE alert_id = ?
            """, (now, alert_id))
            conn.commit()
            return cursor.rowcount > 0


# Default global DatabaseManager instance
db_manager = DatabaseManager()
