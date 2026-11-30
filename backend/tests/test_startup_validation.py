import os
import pytest
from app.startup_validation import validate_production_environment


def test_production_startup_fails_without_jwt_secret(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET_KEY", "")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sphere-app.vercel.app")

    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY must be provided"):
        validate_production_environment()


def test_production_startup_fails_with_insecure_default_jwt_secret(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET_KEY", "secureflow_ai_development_secret_key_change_in_production")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sphere-app.vercel.app")

    with pytest.raises(RuntimeError, match="insecure default placeholder"):
        validate_production_environment()


def test_production_startup_fails_with_short_jwt_secret(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET_KEY", "short_secret_under_32_chars")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sphere-app.vercel.app")

    with pytest.raises(RuntimeError, match="at least 32 characters"):
        validate_production_environment()


def test_production_startup_fails_with_wildcard_cors(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET_KEY", "a" * 32)
    monkeypatch.setenv("ALLOWED_ORIGINS", "*")

    with pytest.raises(RuntimeError, match="Wildcard '\\*' or empty ALLOWED_ORIGINS is prohibited"):
        validate_production_environment()


def test_production_startup_fails_with_empty_cors(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET_KEY", "a" * 32)
    monkeypatch.setenv("ALLOWED_ORIGINS", "")

    with pytest.raises(RuntimeError, match="ALLOWED_ORIGINS must be explicitly configured"):
        validate_production_environment()


def test_production_startup_succeeds_with_valid_config(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("JWT_SECRET_KEY", "cryptographically_strong_random_secret_key_exceeding_32_characters")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sphere-security.vercel.app,http://localhost:5173")

    # Should not raise
    validate_production_environment()


def test_development_mode_allows_defaults(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.delenv("RENDER_SERVICE_ID", raising=False)
    monkeypatch.setenv("JWT_SECRET_KEY", "secret")
    monkeypatch.setenv("ALLOWED_ORIGINS", "*")

    # In development mode, validation does not block startup
    validate_production_environment()


def test_check_gitleaks_flags_fails_on_missing_flags(monkeypatch):
    from app.startup_validation import check_gitleaks_flags
    import subprocess

    class MockProcess:
        stdout = "gitleaks detect [flags] --verbose"
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: MockProcess())
    monkeypatch.setattr("shutil.which", lambda cmd: "/usr/local/bin/gitleaks")

    with pytest.raises(RuntimeError, match="lacks required flags"):
        check_gitleaks_flags()


def test_check_gitleaks_flags_succeeds_when_flags_present(monkeypatch):
    from app.startup_validation import check_gitleaks_flags
    import subprocess

    class MockProcess:
        stdout = "gitleaks detect [flags] --gitleaks-ignore-path string --ignore-gitleaks-allow"
        stderr = ""

    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: MockProcess())
    monkeypatch.setattr("shutil.which", lambda cmd: "/usr/local/bin/gitleaks")

    # Should not raise
    check_gitleaks_flags()


def test_check_gitleaks_flags_fails_in_production_when_gitleaks_missing(monkeypatch):
    from app.startup_validation import check_gitleaks_flags

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setattr("shutil.which", lambda cmd: None)

    with pytest.raises(RuntimeError, match="'gitleaks' binary is not installed"):
        check_gitleaks_flags()
