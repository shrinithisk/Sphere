import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.auth import create_access_token

client = TestClient(app)


def test_public_health_endpoint_returns_only_status():
    """
    Item 6: Public /health returns only status; internal tool availability is hidden.
    """
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data == {"status": "healthy"}
    assert "tools" not in data


def test_public_health_endpoint_does_not_leak_secrets_or_env():
    response = client.get("/health")
    content = response.text
    forbidden_substrings = ["JWT_SECRET", "GROQ_API_KEY", "GEMINI_API_KEY", "password", "/Users/", "/home/", "gitleaks", "semgrep"]
    for s in forbidden_substrings:
        assert s not in content


def test_authenticated_scanners_status_requires_auth():
    """
    Item 6: Tool availability is strictly protected behind user authentication.
    """
    response = client.get("/api/scanners/status")
    assert response.status_code in (401, 403)


def test_authenticated_scanners_status_returns_tool_telemetry():
    token = create_access_token(data={"sub": "test_user", "user_id": 1234})
    response = client.get("/api/scanners/status", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    tools = response.json()

    for expected_tool in ("git", "node", "npm", "gitleaks", "hadolint", "actionlint", "semgrep", "osv"):
        assert expected_tool in tools
        assert isinstance(tools[expected_tool], bool)
