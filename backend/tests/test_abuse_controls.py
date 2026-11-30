import os
import tempfile
import pytest
from fastapi import HTTPException
from app.abuse_control import (
    check_scan_rate_limit,
    check_chat_rate_limit,
    check_login_rate_limit,
    check_directory_size,
    cleanup_temp_clones_dir,
    reset_rate_limiters,
    SCAN_RATE_LIMIT_MAX,
    CHAT_RATE_LIMIT_MAX,
    LOGIN_RATE_LIMIT_MAX,
)


@pytest.fixture(autouse=True)
def clean_limits():
    reset_rate_limiters()
    yield
    reset_rate_limiters()


def test_scan_rate_limiting():
    user_id = 99991
    # Up to limit should pass
    for _ in range(SCAN_RATE_LIMIT_MAX):
        check_scan_rate_limit(user_id)

    # Next call exceeds rate limit
    with pytest.raises(HTTPException) as exc_info:
        check_scan_rate_limit(user_id)
    assert exc_info.value.status_code == 429
    assert "Scan rate limit exceeded" in exc_info.value.detail


def test_chat_rate_limiting():
    user_id = 99992
    for _ in range(CHAT_RATE_LIMIT_MAX):
        check_chat_rate_limit(user_id)

    with pytest.raises(HTTPException) as exc_info:
        check_chat_rate_limit(user_id)
    assert exc_info.value.status_code == 429
    assert "Chat rate limit exceeded" in exc_info.value.detail


def test_login_rate_limiting():
    identifier = "test_ip_192_168_1_50"
    for _ in range(LOGIN_RATE_LIMIT_MAX):
        check_login_rate_limit(identifier)

    with pytest.raises(HTTPException) as exc_info:
        check_login_rate_limit(identifier)
    assert exc_info.value.status_code == 429
    assert "Too many login attempts" in exc_info.value.detail


def test_directory_size_check_passes_small_directory():
    with tempfile.TemporaryDirectory() as tmp_dir:
        file_path = os.path.join(tmp_dir, "file.txt")
        with open(file_path, "wb") as f:
            f.write(b"A" * 1024)  # 1 KB
        
        # Max 10 KB limit
        total = check_directory_size(tmp_dir, max_bytes=10 * 1024)
        assert total == 1024


def test_directory_size_check_fails_oversized_directory():
    with tempfile.TemporaryDirectory() as tmp_dir:
        file_path = os.path.join(tmp_dir, "large_file.bin")
        with open(file_path, "wb") as f:
            f.write(b"0" * 5000)

        with pytest.raises(HTTPException) as exc_info:
            check_directory_size(tmp_dir, max_bytes=2000)
        assert exc_info.value.status_code == 400
        assert "exceeds maximum limit" in exc_info.value.detail


def test_cleanup_temp_clones_dir():
    with tempfile.TemporaryDirectory() as parent_dir:
        sub_clone = os.path.join(parent_dir, "clone_uuid_1234")
        os.makedirs(sub_clone, exist_ok=True)
        file_in_clone = os.path.join(sub_clone, "code.py")
        with open(file_in_clone, "w") as f:
            f.write("print('hello')")

        stray_file = os.path.join(parent_dir, "stray.txt")
        with open(stray_file, "w") as f:
            f.write("stray")

        assert os.path.exists(sub_clone)
        assert os.path.exists(stray_file)

        cleanup_temp_clones_dir(parent_dir)

        # Directory contents should be wiped clean
        assert not os.path.exists(sub_clone)
        assert not os.path.exists(stray_file)
        assert os.path.exists(parent_dir)


def test_get_real_client_ip_from_x_forwarded_for(monkeypatch):
    from app.main import get_real_client_ip
    from unittest.mock import Mock

    # Untrusted client appends "1.1.1.1", but reverse proxy appends real client IP "150.172.238.178" at rightmost
    req_with_xff = Mock()
    req_with_xff.headers = {"x-forwarded-for": "1.1.1.1, 70.41.3.18, 150.172.238.178"}
    req_with_xff.client = Mock(host="10.0.0.1")
    assert get_real_client_ip(req_with_xff) == "150.172.238.178"

    # Default mode (xff-rightmost): rightmost XFF wins over client-supplied True-Client-IP
    req_with_true_ip = Mock()
    req_with_true_ip.headers = {
        "true-client-ip": "198.51.100.42",
        "x-forwarded-for": "1.1.1.1, 150.172.238.178"
    }
    req_with_true_ip.client = Mock(host="10.0.0.1")
    assert get_real_client_ip(req_with_true_ip) == "150.172.238.178"

    # In true-client-ip mode, True-Client-IP takes precedence
    monkeypatch.setenv("CLIENT_IP_HEADER", "true-client-ip")
    assert get_real_client_ip(req_with_true_ip) == "198.51.100.42"

    req_without_xff = Mock()
    req_without_xff.headers = {}
    req_without_xff.client = Mock(host="192.168.1.55")
    assert get_real_client_ip(req_without_xff) == "192.168.1.55"


def test_single_value_client_supplied_true_client_ip(monkeypatch):
    """
    Requirement 5: Add a test for a single-value client-supplied True-Client-IP.
    Verifies that a single IP address with no trailing/leading whitespace or commas
    is correctly extracted and prioritized by get_real_client_ip.
    """
    from app.main import get_real_client_ip
    from unittest.mock import Mock

    monkeypatch.setenv("CLIENT_IP_HEADER", "true-client-ip")
    req = Mock()
    req.headers = {
        "true-client-ip": "198.51.100.99",
        "x-forwarded-for": "10.0.0.1, 10.0.0.2",
    }
    req.client = Mock(host="127.0.0.1")

    resolved_ip = get_real_client_ip(req)
    assert resolved_ip == "198.51.100.99"

    # Also test with whitespace surrounding single value
    req.headers["true-client-ip"] = "   203.0.113.77   "
    assert get_real_client_ip(req) == "203.0.113.77"



def test_client_ip_header_modes_and_debug_logging(monkeypatch, caplog):
    import logging
    from app.main import get_real_client_ip
    from unittest.mock import Mock

    req = Mock()
    req.headers = {
        "cf-connecting-ip": "198.51.100.1, 198.51.100.2",
        "true-client-ip": "203.0.113.1, 203.0.113.2",
        "x-forwarded-for": "10.0.0.1, 10.0.0.2",
    }
    req.client = Mock(host="127.0.0.1")

    # Mode 1: cf-connecting-ip
    monkeypatch.setenv("CLIENT_IP_HEADER", "cf-connecting-ip")
    monkeypatch.setenv("DEBUG_CLIENT_IP", "1")
    with caplog.at_level(logging.INFO):
        caplog.clear()
        assert get_real_client_ip(req) == "198.51.100.2"
        assert any("CF-Connecting-IP" in msg and "198.51.100.2" in msg for msg in caplog.messages)
        # Ensure full headers are NOT leaked
        assert not any("x-forwarded-for" in msg for msg in caplog.messages)

    # Mode 2: xff-rightmost
    monkeypatch.setenv("CLIENT_IP_HEADER", "xff-rightmost")
    with caplog.at_level(logging.INFO):
        caplog.clear()
        assert get_real_client_ip(req) == "10.0.0.2"
        assert any("X-Forwarded-For" in msg and "10.0.0.2" in msg for msg in caplog.messages)

    # Mode 3: true-client-ip (default)
    monkeypatch.setenv("CLIENT_IP_HEADER", "true-client-ip")
    with caplog.at_level(logging.INFO):
        caplog.clear()
        assert get_real_client_ip(req) == "203.0.113.2"
        assert any("True-Client-IP" in msg and "203.0.113.2" in msg for msg in caplog.messages)


def test_login_rate_limiting_with_spoofed_true_client_ip():
    """
    Verifies that when a client sends a spoofed True-Client-IP along with a proxy-set one,
    the proxy-set rightmost IP is enforced and used for rate limiting.
    """
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    real_proxy_ip = "198.51.100.55"

    for i in range(5):
        # Client spoofed IP is on the left; proxy appends real IP on the right
        header_val = f"10.0.0.{i+1}, {real_proxy_ip}"
        resp = client.post(
            "/api/auth/login",
            json={"username": f"user_spoof_tcip_{i}", "password": "wrong_password"},
            headers={"True-Client-IP": header_val}
        )
        assert resp.status_code == 400

    # 6th attempt with another spoofed IP must still be blocked under real_proxy_ip's bucket
    resp_blocked = client.post(
        "/api/auth/login",
        json={"username": "user_blocked_tcip", "password": "wrong_password"},
        headers={"True-Client-IP": f"10.0.0.99, {real_proxy_ip}"}
    )
    assert resp_blocked.status_code == 429
    assert "Too many login attempts" in resp_blocked.json()["detail"]


def test_login_rate_limiting_with_spoofed_x_forwarded_for():
    """
    Verifies that an attacker attempting to rotate leftmost X-Forwarded-For headers
    cannot bypass the rate limiter, because the rightmost proxy-appended IP is enforced.
    """
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    real_client_ip = "203.0.113.99"

    # Attacker rotates spoofed client IPs on leftmost, but proxy appends real_client_ip on the right
    for i in range(5):
        spoofed_xff = f"10.0.0.{i+1}, 172.16.0.5, {real_client_ip}"
        resp = client.post(
            "/api/auth/login",
            json={"username": f"user_spoof_{i}", "password": "wrong_password"},
            headers={"X-Forwarded-For": spoofed_xff}
        )
        assert resp.status_code == 400

    # 6th attempt with a new spoofed leftmost IP must still hit the rate limit for real_client_ip
    resp_blocked = client.post(
        "/api/auth/login",
        json={"username": "user_spoof_next", "password": "wrong_password"},
        headers={"X-Forwarded-For": f"10.0.0.99, {real_client_ip}"}
    )
    assert resp_blocked.status_code == 429
    assert "Too many login attempts" in resp_blocked.json()["detail"]

    # Different genuine client IP should still be allowed
    resp_other = client.post(
        "/api/auth/login",
        json={"username": "legit_user", "password": "wrong_password"},
        headers={"X-Forwarded-For": "198.51.100.77"}
    )
    assert resp_other.status_code == 400


def test_login_rate_limiting_with_x_forwarded_for():
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    ip_a = "198.51.100.25"
    ip_b = "203.0.113.50"

    # Make 5 failed attempts from IP A
    for _ in range(5):
        resp = client.post(
            "/api/auth/login",
            json={"username": "random_user_1", "password": "wrong_password"},
            headers={"X-Forwarded-For": ip_a}
        )
        assert resp.status_code == 400

    # 6th attempt from IP A should trigger rate limit (429)
    resp_blocked = client.post(
        "/api/auth/login",
        json={"username": "random_user_1", "password": "wrong_password"},
        headers={"X-Forwarded-For": ip_a}
    )
    assert resp_blocked.status_code == 429
    assert "Too many login attempts" in resp_blocked.json()["detail"]

    # Attempt from IP B should NOT be blocked (independent rate limiting per IP)
    resp_ip_b = client.post(
        "/api/auth/login",
        json={"username": "random_user_2", "password": "wrong_password"},
        headers={"X-Forwarded-For": ip_b}
    )
    assert resp_ip_b.status_code == 400


@pytest.mark.asyncio
async def test_check_github_repo_size_api_rejects_oversized_repo(monkeypatch):
    from app.main import check_github_repo_size_api
    import httpx

    class MockResp:
        status_code = 200
        def json(self):
            return {"size": 250000}  # 250 MB in KB

    class MockAsyncClient:
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            pass
        async def get(self, *args, **kwargs):
            return MockResp()

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: MockAsyncClient())

    with pytest.raises(HTTPException) as exc_info:
        await check_github_repo_size_api("owner", "oversized-repo", max_kb=100000)
    assert exc_info.value.status_code == 400
    assert "exceeds maximum allowed limit" in exc_info.value.detail


def test_per_username_lockout_blocks_regardless_of_spoofed_ip_headers():
    """
    Requirement 5: Add a per-username login lockout independent of IP,
    and a test that a spoofed header cannot bypass the limits.
    An attacker rotating spoofed X-Forwarded-For IPs on every attempt must still
    be locked out after 5 attempts on the target username.
    """
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    target_username = "victim_admin_user"

    for i in range(5):
        # Attacker rotates to a new IP on every request to try bypassing IP rate limits
        fake_ip = f"198.51.100.{10 + i}"
        resp = client.post(
            "/api/auth/login",
            json={"username": target_username, "password": "wrong_password_attempt"},
            headers={"X-Forwarded-For": fake_ip}
        )
        assert resp.status_code == 400

    # 6th attempt from yet another completely new IP must be BLOCKED (429) due to username lockout
    resp_blocked = client.post(
        "/api/auth/login",
        json={"username": target_username, "password": "another_wrong_password"},
        headers={"X-Forwarded-For": "203.0.113.250"}
    )
    assert resp_blocked.status_code == 429
    assert "Too many login attempts" in resp_blocked.json()["detail"]

