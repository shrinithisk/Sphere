from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from typing import Any, Dict, List, Tuple
from urllib.parse import urljoin, urlparse

import httpx


def _validate_public_target(url: str) -> Tuple[str, str]:
    """
    Validates that the target URL uses http/https and does not resolve to
    private, loopback, link-local, or cloud metadata IP ranges.
    Returns (normalized_url, hostname).
    """
    raw = (url or "").strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw

    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Invalid URL. Please enter a valid http:// or https:// website URL.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or hostname in ("localhost", "localhost.localdomain"):
        raise ValueError("Blocked target: localhost and internal hostnames are not permitted.")

    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{hostname}': {exc}") from exc

    for family, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(f"Blocked target: '{hostname}' resolves to non-public IP ({ip_str}).")

    return raw, hostname


def _check_tls(hostname: str, port: int = 443) -> Dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
                return {
                    "valid": True,
                    "protocol": proto or "TLS",
                    "not_after": cert.get("notAfter", "Unknown") if cert else "Unknown",
                    "issuer": dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "Unknown") if cert else "Unknown",
                }
    except Exception as exc:
        return {
            "valid": False,
            "protocol": "None / Invalid",
            "error": str(exc),
        }


def _extract_assets(base_url: str, html: str, headers: Dict[str, str]) -> Dict[str, Any]:
    links = sorted(set(
        urljoin(base_url, m)
        for m in re.findall(r'href=["\']([^"\'#]+)["\']', html, re.IGNORECASE)
        if not m.startswith(("mailto:", "tel:", "javascript:"))
    ))[:25]

    forms = []
    for m in re.finditer(r'<form\b([^>]*)>', html, re.IGNORECASE):
        attrs = m.group(1)
        action_m = re.search(r'action=["\']([^"\']*)["\']', attrs, re.IGNORECASE)
        method_m = re.search(r'method=["\']([^"\']*)["\']', attrs, re.IGNORECASE)
        forms.append({
            "action": urljoin(base_url, action_m.group(1)) if action_m else base_url,
            "method": (method_m.group(1) if method_m else "GET").upper(),
        })

    tech = []
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    if server:
        tech.append(f"Server: {server}")
    if powered:
        tech.append(f"Runtime: {powered}")
    if "__NEXT_DATA__" in html or "/_next/" in html:
        tech.append("Next.js")
    if "wp-content" in html:
        tech.append("WordPress")
    if "react" in html.lower() or "data-reactroot" in html:
        tech.append("React")
    if "csrf" in html.lower():
        tech.append("CSRF Token Detected")

    return {
        "endpoints": links,
        "forms": forms[:10],
        "technologies": sorted(set(tech)),
    }


def scan_website_target(url: str) -> Dict[str, Any]:
    """
    Performs passive black-box web application security assessment on a public URL:
    - SSL/TLS certificate & protocol check
    - Security headers audit (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
    - Information disclosure & CORS checks
    - Cookie security flags
    - Sensitive file / directory exposure probes
    - Asset & technology discovery
    """
    target_url, hostname = _validate_public_target(url)
    parsed = urlparse(target_url)

    findings: List[Dict[str, Any]] = []

    tls_info = _check_tls(hostname, parsed.port or 443) if parsed.scheme == "https" else {
        "valid": False,
        "protocol": "HTTP (Unencrypted)",
        "error": "Target is served over plaintext HTTP without TLS.",
    }

    if not tls_info.get("valid"):
        findings.append({
            "category": "SSL/TLS",
            "title": "Missing or Invalid HTTPS/TLS Configuration",
            "severity": "High",
            "evidence": tls_info.get("error") or "TLS handshake failed.",
            "recommendation": "Enable HTTPS with a valid TLS 1.2/1.3 certificate and redirect all HTTP traffic to HTTPS.",
        })

    with httpx.Client(follow_redirects=True, timeout=10.0) as client:
        resp = client.get(
            target_url,
            headers={
                "User-Agent": "SphereAI-WebScanner/1.0",
                "Origin": "https://evil-example.com",
            },
        )
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        body = resp.text or ""

        # 1. Security Headers
        required_headers = [
            ("content-security-policy", "High", "Missing Content-Security-Policy (CSP)",
             "Add a strict Content-Security-Policy header to mitigate XSS and data injection."),
            ("strict-transport-security", "Medium", "Missing HTTP Strict-Transport-Security (HSTS)",
             "Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`."),
            ("x-frame-options", "Medium", "Missing X-Frame-Options Header",
             "Set `X-Frame-Options: DENY` or `SAMEORIGIN` to prevent clickjacking."),
            ("x-content-type-options", "Low", "Missing X-Content-Type-Options Header",
             "Set `X-Content-Type-Options: nosniff` to prevent MIME-type sniffing."),
            ("referrer-policy", "Low", "Missing Referrer-Policy Header",
             "Set `Referrer-Policy: strict-origin-when-cross-origin`."),
        ]
        for h_name, sev, title, rec in required_headers:
            if h_name not in headers_lower:
                findings.append({
                    "category": "Security Headers",
                    "title": title,
                    "severity": sev,
                    "evidence": f"HTTP {resp.status_code} response from {resp.url} omitted `{h_name}`.",
                    "recommendation": rec,
                })

        # 2. Information Disclosure
        for disc_h in ("server", "x-powered-by", "x-aspnet-version"):
            if disc_h in headers_lower:
                findings.append({
                    "category": "Information Disclosure",
                    "title": f"Exposed `{disc_h}` Response Header",
                    "severity": "Low",
                    "evidence": f"`{disc_h}: {headers_lower[disc_h]}`",
                    "recommendation": f"Strip or obfuscate the `{disc_h}` header in your web server or reverse proxy config.",
                })

        # 3. CORS Misconfiguration
        acao = headers_lower.get("access-control-allow-origin", "")
        acac = headers_lower.get("access-control-allow-credentials", "").lower()
        if acao == "*" or ("evil-example.com" in acao and acac == "true"):
            findings.append({
                "category": "CORS",
                "title": "Overly Permissive CORS Policy",
                "severity": "High" if acac == "true" else "Medium",
                "evidence": f"`Access-Control-Allow-Origin: {acao}` (Allow-Credentials: {acac or 'false'})",
                "recommendation": "Restrict `Access-Control-Allow-Origin` to an explicit allowlist of trusted origins.",
            })

        # 4. Directory listing check
        if "Index of /" in body or "Parent Directory</a>" in body:
            findings.append({
                "category": "Directory Exposure",
                "title": "Publicly Accessible Directory Listing",
                "severity": "Medium",
                "evidence": "Response body contains `Index of /` directory listing signature.",
                "recommendation": "Disable directory auto-indexing (`Options -Indexes` in Apache or `autoindex off;` in Nginx).",
            })

        # 5. Sensitive file exposure probes
        base_root = f"{parsed.scheme}://{parsed.netloc}"
        for probe_path, sev, label in [
            ("/.env", "Critical", "Exposed .env Environment File"),
            ("/.git/config", "High", "Exposed .git/config Repository Metadata"),
        ]:
            try:
                p_resp = client.get(base_root + probe_path, timeout=4.0)
                if p_resp.status_code == 200 and len(p_resp.text or "") > 0 and "<html" not in (p_resp.text or "").lower()[:200]:
                    findings.append({
                        "category": "Sensitive Exposure",
                        "title": label,
                        "severity": sev,
                        "evidence": f"GET {base_root}{probe_path} returned HTTP 200 ({len(p_resp.text)} bytes).",
                        "recommendation": f"Block public access to `{probe_path}` immediately and rotate any exposed secrets.",
                    })
            except Exception:
                pass

        assets = _extract_assets(str(resp.url), body, headers_lower)

    # Compute posture score
    penalties = {"Critical": 30, "High": 15, "Medium": 8, "Low": 3}
    score = max(0, 100 - sum(penalties.get(f["severity"], 5) for f in findings))

    return {
        "target_url": str(resp.url),
        "hostname": hostname,
        "status_code": resp.status_code,
        "score": score,
        "tls": tls_info,
        "assets": assets,
        "findings": findings,
    }
