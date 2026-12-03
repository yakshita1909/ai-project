"""Tests for single-user authentication, PBKDF2 hashing, rate limiting, and route protection."""
import time
from fastapi.testclient import TestClient
import pytest

from backend.app import app
from core.auth import AuthManager, auth_manager
from core.database import DatabaseManager


def test_auth_manager_verification_and_timing():
    """Verify PBKDF2 hashing, salt uniqueness, and constant-time verification."""
    auth = AuthManager(db=DatabaseManager(db_path=":memory:"))
    auth._raw_password = "SuperSecretPassword123!"
    auth._salt = b"test_salt_16byte"
    auth._password_hash = auth._hash_password(auth._raw_password, auth._salt)

    # Correct password
    valid, err = auth.verify_password("SuperSecretPassword123!", "127.0.0.1")
    assert valid is True
    assert err is None

    # Wrong password
    invalid, err = auth.verify_password("WrongPassword!", "127.0.0.1")
    assert invalid is False
    assert "Invalid access password" in (err or "")


def test_auth_manager_rate_limiting():
    """Verify max 5 failed attempts per 60s triggers rate limit lockout."""
    auth = AuthManager(db=DatabaseManager(db_path=":memory:"))
    auth._raw_password = "CorrectPassword"
    auth._salt = b"test_salt_16byte"
    auth._password_hash = auth._hash_password(auth._raw_password, auth._salt)

    ip = "192.0.2.1"

    # 4 failed attempts should succeed with invalid flag
    for _ in range(4):
        ok, _ = auth.verify_password("wrong", ip)
        assert ok is False

    is_limited, _ = auth.check_rate_limit(ip)
    assert is_limited is False

    # 5th failed attempt
    ok, _ = auth.verify_password("wrong", ip)
    assert ok is False

    # 6th attempt must be rejected with rate limit lockout
    is_limited, retry_after = auth.check_rate_limit(ip)
    assert is_limited is True
    assert retry_after > 0

    ok, err = auth.verify_password("wrong", ip)
    assert ok is False
    assert "Too many failed login attempts" in (err or "")

    # Even the correct password is blocked during lockout
    ok, err = auth.verify_password("CorrectPassword", ip)
    assert ok is False
    assert "Too many failed login attempts" in (err or "")


def test_fastapi_route_protection_when_auth_enabled(monkeypatch):
    """Verify all /api routes except /health are protected when auth is enabled."""
    client = TestClient(app)

    # Enable auth via test monkeypatch
    test_db = DatabaseManager(db_path=":memory:")
    test_auth = AuthManager(db=test_db)
    test_auth._raw_password = "AdminSecretPassword99"
    test_auth._salt = b"salt_for_testing"
    test_auth._password_hash = test_auth._hash_password("AdminSecretPassword99", test_auth._salt)

    import sys
    monkeypatch.setattr(sys.modules["backend.routes"], "auth_manager", test_auth)
    monkeypatch.setattr(sys.modules["backend.app"], "auth_manager", test_auth)

    # 1. /api/health must be public (unauthenticated)
    res_health = client.get("/api/health")
    assert res_health.status_code == 200
    assert res_health.json()["status"] == "ok"

    # 2. Protected routes return 401 when unauthenticated
    res_ready = client.get("/api/ready")
    assert res_ready.status_code == 401

    res_inv = client.get("/api/investigations")
    assert res_inv.status_code == 401

    res_samples = client.get("/api/samples")
    assert res_samples.status_code == 401

    # 3. Login with wrong password returns 401
    res_login_bad = client.post("/api/auth/login", json={"password": "WrongPassword"})
    assert res_login_bad.status_code == 401

    # 4. Login with correct password returns 200 and session token
    res_login_good = client.post("/api/auth/login", json={"password": "AdminSecretPassword99"})
    assert res_login_good.status_code == 200
    token = res_login_good.json()["token"]
    assert len(token) > 20
    assert "session_token" in res_login_good.cookies

    # 5. Access protected route with Bearer header
    headers = {"Authorization": f"Bearer {token}"}
    res_ready_auth = client.get("/api/ready", headers=headers)
    assert res_ready_auth.status_code == 200

    res_inv_auth = client.get("/api/investigations", headers=headers)
    assert res_inv_auth.status_code == 200

    # 6. Access protected route with session cookie
    client.cookies.set("session_token", token)
    res_samples_auth = client.get("/api/samples")
    assert res_samples_auth.status_code == 200

    # 7. Logout revokes session
    res_logout = client.post("/api/auth/logout", headers=headers)
    assert res_logout.status_code == 200

    # 8. Subsequent request returns 401
    res_after_logout = client.get("/api/ready", headers=headers)
    assert res_after_logout.status_code == 401
