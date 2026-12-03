"""Audit log and investigation lifecycle management.

Supports durable SQLite persistence, append-only recording, cryptographic verification,
structured JSON export, retention purges, and permanent deletion tombstones across restarts.
"""
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from typing import Any, Dict, List, Optional

from core.database import DatabaseManager
from core.geoip import geoip_manager
from core.privacy import mask_email_address
from core.state import InvestigationState

logger = logging.getLogger("email_threat_platform.audit")


class AuditEntry:
    def __init__(
        self,
        action: str,
        investigation_id: str,
        details: Dict[str, Any],
        state_hash: Optional[str] = None,
        timestamp: Optional[str] = None,
    ):
        self.action = action
        self.investigation_id = investigation_id
        self.details = details
        self.state_hash = state_hash
        self.timestamp = timestamp or datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "investigation_id": self.investigation_id,
            "details": self.details,
            "state_hash": self.state_hash,
            "timestamp": self.timestamp,
        }


class InvestigationAuditStore:
    """Manages active investigations, durable SQLite storage, exports, and tombstones."""

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db or DatabaseManager()
        self._cache: Dict[str, InvestigationState] = {}

    def store(self, state: InvestigationState, action: Optional[str] = None) -> None:
        """Store or update an investigation state and record durable audit log entry."""
        if not state.verify_integrity():
            raise ValueError(f"Cannot store investigation {state.investigation_id}: State integrity verification failed.")

        # Determine if new or update
        existing_raw = self.db.get_investigation_raw(state.investigation_id)
        is_new = existing_raw is None
        action = action or ("INVESTIGATION_CREATED" if is_new else "INVESTIGATION_UPDATED")

        # Extract From address if available from evidence items
        from_addr = None
        for ev in state.evidence:
            if ev.category.value == "HEADER_MISMATCH" and ev.raw_data and "from" in ev.raw_data:
                from_addr = ev.raw_data.get("from")
                break
        from_masked = mask_email_address(from_addr) if from_addr else None

        # Serialize full state
        state_json = state.model_dump_json()

        # Save to SQLite
        self.db.save_investigation(
            investigation_id=state.investigation_id,
            email_sha256=state.email_sha256,
            receipt_time_utc=state.receipt_time_utc,
            source=state.source,
            parser_version=state.parser_version,
            from_address=from_addr,
            from_masked=from_masked,
            state_json=state_json,
            state_hash=state.state_hash or "",
            final_verdict=state.final_result.final_verdict.value if state.final_result else None,
            confidence=state.final_result.confidence if state.final_result else None,
            risk_indicator=state.final_result.risk_indicator if state.final_result else None,
            evidence_count=len(state.evidence),
            reports_count=len(state.reports),
        )

        # Record Audit Log in SQLite
        audit_details = {
            "email_sha256": state.email_sha256,
            "evidence_count": len(state.evidence),
            "reports_count": len(state.reports),
            "verdict": state.final_result.final_verdict.value if state.final_result else None,
        }
        self.db.record_audit(
            action=action,
            investigation_id=state.investigation_id,
            details=audit_details,
            state_hash=state.state_hash,
        )

        # Index normalized indicators for cross-investigation correlation
        try:
            from core.correlation import correlation_engine
            correlation_engine.index_investigation(state.investigation_id, state.model_dump())
        except Exception as e:
            logger.warning(f"Failed to index correlation indicators for {state.investigation_id}: {e}")

        # Dispatch in-app threat alerts and privacy-safe outbound webhook
        try:
            from core.alerts import alert_service
            if state.final_result:
                alert_service.dispatch_investigation_alert(
                    investigation_id=state.investigation_id,
                    verdict=state.final_result.final_verdict.value,
                    confidence=state.final_result.confidence,
                    partial=state.final_result.partial,
                    evidence=state.evidence,
                )
        except Exception as e:
            logger.warning(f"Failed to dispatch alert for {state.investigation_id}: {e}")

        self._cache[state.investigation_id] = state
        logger.info(f"Audit log: {action} id={state.investigation_id} hash={(state.state_hash or '')[:12]}...")

    def get(self, investigation_id: str) -> Optional[InvestigationState]:
        """Retrieve an investigation, verifying its cryptographic integrity on access."""
        # Check cache first
        state = self._cache.get(investigation_id)

        if not state:
            # Load from SQLite
            row = self.db.get_investigation_raw(investigation_id)
            if not row:
                return None
            try:
                state = InvestigationState.model_validate_json(row["state_json"])
                self._cache[investigation_id] = state
            except Exception as e:
                raise ValueError(f"Failed to deserialize investigation {investigation_id}: {e}")

        # Mandatory cryptographic integrity check
        if not state.verify_integrity():
            raise ValueError(f"Investigation {investigation_id} integrity corrupted: Hash mismatch.")

        # Record access in audit log
        self.db.record_audit(
            action="INVESTIGATION_ACCESSED",
            investigation_id=investigation_id,
            details={"verified": True},
            state_hash=state.state_hash,
        )
        return state

    def list_all(self) -> List[Dict[str, Any]]:
        """List summary of active investigations from durable SQLite store."""
        rows = self.db.list_investigations()
        summaries = []
        for r in rows:
            summaries.append({
                "investigation_id": r["investigation_id"],
                "email_sha256": r["email_sha256"],
                "receipt_time_utc": r["receipt_time_utc"],
                "source": r["source"],
                "from_address": r.get("from_address"),
                "from_masked": r.get("from_masked") or mask_email_address(r.get("from_address") or ""),
                "final_verdict": r["final_verdict"],
                "confidence": r["confidence"],
                "risk_indicator": r["risk_indicator"],
                "evidence_count": r["evidence_count"],
                "state_hash": r["state_hash"],
            })
        return summaries

    def export_json(self, investigation_id: str) -> str:
        """Export full investigation state as formatted JSON string."""
        state = self.get(investigation_id)
        if not state:
            raise KeyError(f"Investigation {investigation_id} not found")

        caveat_str = (
            state.geo_status.caveat if state.geo_status and getattr(state.geo_status, "caveat", None)
            else geoip_manager.get_caveat()
        )
        export_data = {
            "export_metadata": {
                "exported_at": datetime.now(timezone.utc).isoformat(),
                "format_version": "1.0.0",
                "state_hash_verified": state.verify_integrity(),
                "geoip_caveat": caveat_str,
            },
            "investigation": state.model_dump(),
        }

        self.db.record_audit(
            action="INVESTIGATION_EXPORTED",
            investigation_id=investigation_id,
            details={"format": "json"},
            state_hash=state.state_hash,
        )

        return json.dumps(export_data, indent=2, default=str)

    def delete(self, investigation_id: str, reason: str = "User initiated delete") -> bool:
        """User-initiated deletion of an investigation state.

        Removes active payload from SQLite while permanently preserving tombstone and audit trail.
        """
        self._cache.pop(investigation_id, None)
        success = self.db.delete_investigation(investigation_id, reason=reason)
        if success:
            logger.info(f"Audit log: INVESTIGATION_DELETED id={investigation_id} reason='{reason}'")
        return success

    def purge_expired(self, retention_days: int) -> int:
        """Purge investigations older than retention_days, writing permanent tombstones."""
        if retention_days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        purged = self.db.purge_older_than(cutoff, reason=f"Retention policy exceeded: {retention_days} days")
        if purged > 0:
            logger.info(f"Retention purge: removed {purged} investigation(s) older than {retention_days} days.")
            self._cache.clear()
        return purged

    def is_tombstone(self, investigation_id: str) -> bool:
        return self.db.is_tombstone(investigation_id)

    def get_tombstones(self) -> List[Dict[str, Any]]:
        return self.db.get_tombstones()

    def get_audit_trail(self, investigation_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieve audit log entries from durable SQLite storage."""
        return self.db.get_audit_trail(investigation_id)


# Global default audit store instance
audit_store = InvestigationAuditStore()
