"""In-App Alert Center and Outbound Security Webhooks.

Strictly follows .agent/rules/project-rules.md:
- In-app alerts: severity, acknowledge state, link to investigation, persisted in SQLite across restarts.
- Outbound webhook behind ENABLE_WEBHOOK=false by default and WEBHOOK_URL.
- Webhook payload: strictly investigation ID, verdict, partial flag, and time.
  NEVER sends email content, headers, body, or sender information.
- Bounded retries and timeouts (5.0s max).
"""
import asyncio
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from typing import Any, Callable, Dict, List, Optional
import urllib.request
import urllib.error

from core.database import DatabaseManager, db_manager

logger = logging.getLogger("email_threat_platform.alerts")

DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_WEBHOOK_RETRIES = 2


def is_webhook_enabled() -> bool:
    """Check whether outbound webhook delivery is enabled."""
    return os.environ.get("ENABLE_WEBHOOK", "false").strip().lower() in {"1", "true", "yes"}


def get_webhook_url() -> Optional[str]:
    """Get the configured destination webhook URL."""
    url = os.environ.get("WEBHOOK_URL", "").strip()
    return url if url else None


class AlertService:
    """Manages in-app alerts and outbound webhook notifications."""

    def __init__(self, db: Optional[DatabaseManager] = None, webhook_poster: Optional[Callable[[Dict[str, Any]], bool]] = None):
        self.db = db or db_manager
        self._custom_poster = webhook_poster

    def create_alert(
        self,
        investigation_id: str,
        severity: str,
        title: str,
        description: str,
    ) -> Dict[str, Any]:
        """Create a persistent in-app alert."""
        alert_id = f"ALT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{hashlib.sha256(os.urandom(8)).hexdigest()[:6].upper()}"
        return self.db.create_alert(
            alert_id=alert_id,
            investigation_id=investigation_id,
            severity=severity,
            title=title,
            description=description,
        )

    def list_alerts(self, acknowledged: Optional[bool] = None) -> List[Dict[str, Any]]:
        """List in-app alerts, optionally filtered by acknowledgment status."""
        return self.db.list_alerts(acknowledged=acknowledged)

    def acknowledge_alert(self, alert_id: str) -> bool:
        """Mark an alert as acknowledged by analyst."""
        return self.db.acknowledge_alert(alert_id)

    def dispatch_investigation_alert(
        self,
        investigation_id: str,
        verdict: str,
        confidence: float,
        partial: bool,
        evidence: List[Any],
    ) -> Optional[Dict[str, Any]]:
        """Automatically evaluate and record in-app alerts for notable threat findings."""
        # Check severity of findings
        has_critical = any(getattr(e, "severity", "") == "CRITICAL" for e in evidence)
        has_injection = any(getattr(e, "category", "") == "PROMPT_INJECTION" or getattr(e, "category", "") == getattr(getattr(e, "category", None), "value", None) == "PROMPT_INJECTION" for e in evidence)
        has_bec = any(getattr(e, "category", "") == "BEC_IMPERSONATION" or getattr(e, "category", "") == getattr(getattr(e, "category", None), "value", None) == "BEC_IMPERSONATION" for e in evidence)

        if verdict in {"PHISHING", "SUSPICIOUS"} or has_critical or has_injection or has_bec:
            severity = "CRITICAL" if (verdict == "PHISHING" or has_critical or has_injection) else "HIGH"
            title = f"Threat Alert: {verdict}"
            if has_injection:
                title = "Security Alert: Adversarial Prompt Injection Detected"
            elif has_bec:
                title = "BEC Alert: Executive/Vendor Impersonation"

            desc = f"Investigation {investigation_id} concluded with verdict {verdict} (Confidence: {confidence:.2f})."
            alert = self.create_alert(
                investigation_id=investigation_id,
                severity=severity,
                title=title,
                description=desc,
            )

            # Trigger background webhook if enabled
            if is_webhook_enabled():
                self.trigger_webhook(
                    investigation_id=investigation_id,
                    verdict=verdict,
                    partial=partial,
                )

            return alert
        return None

    def trigger_webhook(
        self,
        investigation_id: str,
        verdict: str,
        partial: bool,
        timestamp_utc: Optional[str] = None,
    ) -> bool:
        """Send bounded, privacy-safe outbound webhook notification.
        
        Strict constraint: NEVER sends email content, headers, subject, body, or sender!
        """
        if not is_webhook_enabled():
            return False

        webhook_url = get_webhook_url()
        if not webhook_url:
            logger.warning("ENABLE_WEBHOOK is true but WEBHOOK_URL is not configured.")
            return False

        ts = timestamp_utc or datetime.now(timezone.utc).isoformat()
        # Strict privacy-safe minimal payload
        payload = {
            "investigation_id": investigation_id,
            "verdict": verdict,
            "partial": partial,
            "timestamp_utc": ts,
        }

        if self._custom_poster:
            return self._custom_poster(payload)

        # Dispatch with bounded retries and timeout
        for attempt in range(1, MAX_WEBHOOK_RETRIES + 1):
            try:
                data_bytes = json.dumps(payload).encode("utf-8")
                req = urllib.request.Request(
                    webhook_url,
                    data=data_bytes,
                    headers={"Content-Type": "application/json", "User-Agent": "EmailThreatPlatform-Webhook/1.0"},
                )
                with urllib.request.urlopen(req, timeout=DEFAULT_TIMEOUT_SECONDS) as resp:
                    if 200 <= resp.status < 300:
                        logger.info(f"Webhook delivered for {investigation_id} (Attempt {attempt})")
                        return True
            except Exception as e:
                logger.warning(f"Webhook delivery attempt {attempt} failed for {investigation_id}: {e}")
        return False


alert_service = AlertService()
