import os
from typing import List, Set

INSECURE_SECRET_KEYS: Set[str] = {
    "secureflow_ai_development_secret_key_change_in_production",
    "your-secret-key-change-this-in-production",
    "secret",
    "changeme",
    "password",
    "default",
    "12345678",
    "test_jwt_secret",
}

def is_production() -> bool:
    env = os.environ.get("ENVIRONMENT", "development").strip().lower()
    is_render = os.environ.get("RENDER", "false").strip().lower() == "true" or "RENDER_SERVICE_ID" in os.environ
    return env == "production" or is_render

def validate_production_environment() -> None:
    """
    Task 4 Startup Validation:
    Enforces strict production environment safeguards before binding listeners.
    Refuses to start in production (ENVIRONMENT=production or RENDER=true) if:
    - JWT_SECRET_KEY is missing, too short (< 32 chars), or matches an insecure default placeholder.
    - ALLOWED_ORIGINS is empty, unset, or set to wildcard '*'.
    """
    if not is_production():
        return

    # 1. Validate JWT_SECRET_KEY
    jwt_secret = os.environ.get("JWT_SECRET_KEY", "").strip()
    if not jwt_secret:
        raise RuntimeError(
            "CRITICAL STARTUP FAILURE: JWT_SECRET_KEY must be provided in production environments."
        )
    if jwt_secret.lower() in INSECURE_SECRET_KEYS:
        raise RuntimeError(
            f"CRITICAL STARTUP FAILURE: JWT_SECRET_KEY is set to an insecure default placeholder ('{jwt_secret}'). "
            "Generate a strong 256-bit secret (e.g. `openssl rand -hex 32`)."
        )
    if len(jwt_secret) < 32:
        raise RuntimeError(
            f"CRITICAL STARTUP FAILURE: JWT_SECRET_KEY must be at least 32 characters in production (got {len(jwt_secret)})."
        )

    # 2. Validate ALLOWED_ORIGINS
    origins_raw = os.environ.get("ALLOWED_ORIGINS", "").strip()
    if not origins_raw:
        raise RuntimeError(
            "CRITICAL STARTUP FAILURE: ALLOWED_ORIGINS must be explicitly configured in production (e.g. https://sphere-security.vercel.app)."
        )
    origins = [o.strip() for o in origins_raw.split(",") if o.strip()]
    if not origins or "*" in origins:
        raise RuntimeError(
            "CRITICAL STARTUP FAILURE: Wildcard '*' or empty ALLOWED_ORIGINS is prohibited in production."
        )

    # 3. Validate Gitleaks binary supports required security isolation flags
    check_gitleaks_flags()


def check_gitleaks_flags() -> None:
    """
    Item 2: Verifies that the installed gitleaks binary supports
    both --gitleaks-ignore-path and --ignore-gitleaks-allow.
    Fails loudly at startup if either flag is unsupported.
    """
    import shutil
    import subprocess

    env = os.environ.get("ENVIRONMENT", "development").lower()
    gitleaks_bin = shutil.which("gitleaks")
    if not gitleaks_bin:
        if env == "production":
            raise RuntimeError(
                "CRITICAL STARTUP FAILURE: 'gitleaks' binary is not installed or not found on PATH in production environment."
            )
        return

    try:
        res = subprocess.run([gitleaks_bin, "detect", "--help"], capture_output=True, text=True, timeout=5)
        help_text = res.stdout + res.stderr
        missing = []
        if "--gitleaks-ignore-path" not in help_text:
            missing.append("--gitleaks-ignore-path")
        if "--ignore-gitleaks-allow" not in help_text:
            missing.append("--ignore-gitleaks-allow")
        if missing:
            raise RuntimeError(
                f"CRITICAL STARTUP FAILURE: Installed gitleaks binary at '{gitleaks_bin}' lacks required flags: {', '.join(missing)}. "
                "Sphere requires Gitleaks v8.24+ (pinned v8.30.1) for tamper-proof scanning."
            )
    except subprocess.SubprocessError as e:
        raise RuntimeError(f"CRITICAL STARTUP FAILURE: Failed checking gitleaks flags: {e}")
