"""Authentication, single-user access control, and rate limiting.

Implements:
- Single-user access password configured via APP_PASSWORD environment variable
- Cryptographic PBKDF2 hashing with salt (never plaintext in memory or frontend)
- Constant-time comparison (hmac.compare_digest) to prevent timing attacks
- Login rate limiting (max 5 failed attempts per 60s per client IP)
- Cryptographically random session tokens (32 bytes urlsafe) stored in SQLite
- Automatic expiration and logout revocation
"""
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
import os
import secrets
import time
from typing import Dict, List, Optional, Tuple

from core.database import DatabaseManager

logger = logging.getLogger("email_threat_platform.auth")

SESSION_DURATION_HOURS = 24
RATE_LIMIT_WINDOW_SECONDS = 60
MAX_FAILED_ATTEMPTS = 5


class AuthManager:
    """Manages password hashing, login verification, rate-limiting, and sessions."""

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db or DatabaseManager()
        self._raw_password = os.environ.get("APP_PASSWORD", "").strip()
        self._salt = secrets.token_bytes(16)
        self._password_hash: Optional[bytes] = None

        if self._raw_password:
            self._password_hash = self._hash_password(self._raw_password, self._salt)
            logger.info("Authentication is ENABLED via APP_PASSWORD configuration.")
        else:
            logger.warning("No APP_PASSWORD configured. Running in unauthenticated local-only mode (127.0.0.1).")

        # In-memory rate limiting: client_ip -> list of failure timestamps
        self._failed_attempts: Dict[str, List[float]] = {}

    def _hash_password(self, password: str, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)

    def is_auth_enabled(self) -> bool:
        """Return True if APP_PASSWORD is configured, False otherwise."""
        return self._password_hash is not None

    def check_rate_limit(self, client_ip: str) -> Tuple[bool, int]:
        """Check if client IP is currently rate-limited.

        Returns (is_limited, retry_after_seconds).
        """
        now = time.time()
        attempts = self._failed_attempts.get(client_ip, [])
        # Filter attempts within the window
        valid_attempts = [t for t in attempts if now - t < RATE_LIMIT_WINDOW_SECONDS]
        self._failed_attempts[client_ip] = valid_attempts

        if len(valid_attempts) >= MAX_FAILED_ATTEMPTS:
            oldest = valid_attempts[0]
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - oldest)))
            return True, retry_after

        return False, 0

    def record_failure(self, client_ip: str) -> None:
        now = time.time()
        attempts = self._failed_attempts.get(client_ip, [])
        attempts.append(now)
        self._failed_attempts[client_ip] = attempts

    def clear_failures(self, client_ip: str) -> None:
        self._failed_attempts.pop(client_ip, None)

    def verify_password(self, provided_password: str, client_ip: str) -> Tuple[bool, Optional[str]]:
        """Verify password using constant-time comparison.

        Returns (success, error_message).
        """
        if not self.is_auth_enabled():
            return True, None

        # Check rate limit first
        is_limited, retry_after = self.check_rate_limit(client_ip)
        if is_limited:
            return False, f"Too many failed login attempts. Please wait {retry_after} seconds."

        provided_hash = self._hash_password(provided_password, self._salt)
        # Constant-time comparison
        is_correct = hmac.compare_digest(provided_hash, self._password_hash)

        if is_correct:
            self.clear_failures(client_ip)
            return True, None
        else:
            self.record_failure(client_ip)
            return False, "Invalid access password."

    def create_session(self, client_ip: Optional[str] = None) -> str:
        """Generate a cryptographically random session token and store in SQLite."""
        token = secrets.token_urlsafe(32)
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=SESSION_DURATION_HOURS)).isoformat()
        self.db.create_session(token, expires_at, client_ip)
        return token

    def validate_session(self, token: Optional[str]) -> bool:
        """Validate session token against database and check expiration."""
        if not self.is_auth_enabled():
            return True  # If auth is disabled, requests are authorized on 127.0.0.1

        if not token:
            return False

        row = self.db.get_session(token)
        if not row:
            return False

        expires_at_str = row["expires_at"]
        try:
            expires_at = datetime.fromisoformat(expires_at_str)
            if datetime.now(timezone.utc) > expires_at:
                self.db.delete_session(token)
                return False
            return True
        except Exception:
            return False

    def revoke_session(self, token: Optional[str]) -> None:
        if token:
            self.db.delete_session(token)


# Global auth manager instance
auth_manager = AuthManager()
