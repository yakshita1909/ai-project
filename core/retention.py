"""Investigation Retention and Lifecycle Management.

Configured with RETENTION_DAYS environment variable.
Purges expired investigations while preserving cryptographic tombstones in SQLite.
"""
from datetime import datetime, timezone
import logging
import os
from typing import Any, Dict, Optional

from core.audit import audit_store

logger = logging.getLogger("email_threat_platform.retention")

DEFAULT_RETENTION_DAYS = 30


def get_configured_retention_days() -> int:
    val = os.environ.get("RETENTION_DAYS", str(DEFAULT_RETENTION_DAYS)).strip()
    try:
        return max(0, int(val))
    except ValueError:
        return DEFAULT_RETENTION_DAYS


def run_retention_purge(retention_days: Optional[int] = None) -> int:
    """Purge investigations older than retention_days, writing permanent tombstones."""
    days = retention_days if retention_days is not None else get_configured_retention_days()
    if days <= 0:
        logger.info("Retention purge skipped: RETENTION_DAYS is set to 0 (indefinite retention).")
        return 0

    purged = audit_store.purge_expired(days)
    return purged


def get_retention_status() -> Dict[str, Any]:
    days = get_configured_retention_days()
    tombstones = audit_store.get_tombstones()
    return {
        "retention_days": days,
        "enabled": days > 0,
        "tombstones_recorded": len(tombstones),
        "status_label": f"Enforcing {days}-day retention period" if days > 0 else "Indefinite retention (0 days)",
    }
