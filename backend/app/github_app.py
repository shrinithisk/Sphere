from __future__ import annotations

import hashlib
import hmac
import os
import time
from typing import Any, Dict, Optional

import httpx
import jwt

from app.governance import record_audit_log


def get_github_app_status() -> Dict[str, Any]:
    app_id = os.getenv("GITHUB_APP_ID", "").strip()
    webhook_secret = os.getenv("GITHUB_WEBHOOK_SECRET", "").strip()
    private_key = os.getenv("GITHUB_APP_PRIVATE_KEY", "").strip()
    return {
        "configured": bool(app_id and private_key),
        "app_id": app_id or None,
        "webhook_secret_configured": bool(webhook_secret),
        "permissions": {
            "contents": "write",
            "pull_requests": "write",
            "checks": "write",
        },
        "auth_mode": "github_app" if (app_id and private_key) else "pat_fallback",
    }


def verify_github_webhook_signature(payload: bytes, signature_header: str, secret: str) -> bool:
    if not secret:
        return True
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def handle_pull_request_webhook(event: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    action = payload.get("action", "unknown")
    pr = payload.get("pull_request") or {}
    repo = (payload.get("repository") or {}).get("full_name", "unknown")
    sender = (payload.get("sender") or {}).get("login", "github-webhook")

    if event == "pull_request" and action in ("opened", "synchronize", "reopened"):
        record_audit_log(
            user_id=None,
            username=sender,
            action=f"GITHUB_PR_{action.upper()}",
            resource=repo,
            details={"pr_number": pr.get("number"), "head_sha": (pr.get("head") or {}).get("sha")},
        )
        return {
            "handled": True,
            "event": event,
            "action": action,
            "repo": repo,
            "pr_number": pr.get("number"),
        }

    return {"handled": False, "event": event, "action": action, "repo": repo}


def get_installation_token_for_repo(owner: str, repo: str) -> Optional[str]:
    """
    Exchanges the GitHub App's RS256 JWT for a short-lived installation access
    token for `owner/repo` so PRs can be created without any user PAT.
    """
    app_id = os.getenv("GITHUB_APP_ID", "").strip()
    raw_key = os.getenv("GITHUB_APP_PRIVATE_KEY", "").strip()
    if not app_id or not raw_key:
        return None

    private_key = raw_key.replace("\\n", "\n")
    now = int(time.time())
    payload = {"iat": now - 60, "exp": now + 540, "iss": app_id}
    app_jwt = jwt.encode(payload, private_key, algorithm="RS256")
    if isinstance(app_jwt, bytes):
        app_jwt = app_jwt.decode("utf-8")

    headers = {
        "Authorization": f"Bearer {app_jwt}",
        "Accept": "application/vnd.github.v3+json",
    }
    with httpx.Client() as client:
        inst_resp = client.get(
            f"https://api.github.com/repos/{owner}/{repo}/installation",
            headers=headers,
            timeout=10.0,
        )
        if inst_resp.status_code != 200:
            return None
        inst_id = inst_resp.json().get("id")
        if not inst_id:
            return None

        tok_resp = client.post(
            f"https://api.github.com/app/installations/{inst_id}/access_tokens",
            headers=headers,
            timeout=10.0,
        )
        if tok_resp.status_code in (200, 201):
            return tok_resp.json().get("token")
    return None
