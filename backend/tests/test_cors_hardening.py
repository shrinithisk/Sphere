import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_cors_options_preflight_allowed_headers():
    response = client.options(
        "/api/scans/history",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "Authorization, Content-Type, X-GitHub-Token",
        }
    )
    assert response.status_code == 200
    allow_origin = response.headers.get("access-control-allow-origin")
    assert allow_origin in ("http://localhost:5173", "*")
    allow_headers = response.headers.get("access-control-allow-headers", "")
    assert "x-github-token" in allow_headers.lower() or "*" in allow_headers


def test_cors_disallowed_origin_rejected():
    response = client.get(
        "/health",
        headers={"Origin": "https://malicious-phishing-site.example.com"}
    )
    assert response.status_code == 200
    # The Access-Control-Allow-Origin header must NOT reflect the untrusted malicious origin
    assert response.headers.get("access-control-allow-origin") != "https://malicious-phishing-site.example.com"
