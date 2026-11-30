import pytest
from app import app


def test_health_check():
    status, data = app.handle_request("/health", {})
    assert status == 200
    assert data == {"status": "healthy"}


def test_user_lookup():
    status, data = app.handle_request("/user", {"username": "admin"})
    assert status == 200
    assert data["username"] == "admin"
    assert data["role"] == "superuser"


def test_user_not_found():
    status, data = app.handle_request("/user", {"username": "nonexistent"})
    assert status == 404
    assert "error" in data
