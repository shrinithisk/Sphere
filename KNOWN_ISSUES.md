# Sphere - Known Issues and Operational Notes

This document explicitly details known constraints, unverified production behaviors, and recent test suite changes in Sphere.

---

### 1. No Real GitHub Smoke Test Yet
- **Status**: Smoke testing against live remote GitHub repositories has not yet been executed in automated CI/CD.
- **Details**:
  - All GitHub integration points—including clone operations via `build_clone_env` with temporary in-memory credentials, branch creation, commit pushing, and pull request creation (draft vs ready-for-review via GraphQL/REST)—have been tested extensively with mocked HTTP clients (`httpx.AsyncClient`) and local Git subprocesses.
  - End-to-end verification against a live GitHub account with active personal access tokens (PATs) and live webhook triggers remains to be executed in a dedicated staging environment prior to customer production onboarding.

---

### 2. No Production Docker Run Yet
- **Status**: The application container has been validated locally in Docker but has not been deployed to a remote production cluster (e.g., Render Web Service).
- **Details**:
  - The multi-stage `Dockerfile` (`python:3.11-slim`), non-root `appuser` (UID 10001), privilege-dropping `entrypoint.sh` via `setpriv`, and required CLI tools (`gitleaks`, `hadolint`, `actionlint`, `semgrep`, `node`, `npm`) were tested on local Docker daemon instances.
  - However, live deployment on Render's managed container infrastructure—specifically persistent volume mounting at `/var/data`, ingress proxy TLS termination, and auto-restart policies—remains to be exercised on live cloud servers.

---

### 3. Client-IP Header Unverified on Render
- **Status**: Reverse proxy client IP resolution is configured to default to `xff-rightmost` (or socket peer fallback) and supports `true-client-ip` and `cf-connecting-ip`, but the live header topology on Render's edge proxies has not been verified in production.
- **Details**:
  - When requests pass through Render's ingress load balancers, the proxy appends the egress IP to `X-Forwarded-For`.
  - To verify the edge behavior on initial production deployment, operators must enable `DEBUG_CLIENT_IP=1` and execute the egress probe documented in Section 8 of `DEPLOYMENT.md`:
    ```bash
    MY_IP=$(curl -s https://ifconfig.me)
    curl -X POST https://sphere-backend.onrender.com/api/auth/login \
      -H "X-Forwarded-For: 10.0.0.1, 172.16.0.2" \
      -H "True-Client-IP: 203.0.113.88" \
      -d '{"username":"probe","password":"wrong_password"}'
    ```
    The application logs must confirm that the resolved client IP matches `$MY_IP` and ignores the spoofed leftmost `X-Forwarded-For` and `True-Client-IP` values. Once verified, set `DEBUG_CLIENT_IP=0`.

---

### 4. Explanation of the 142 -> 161 Test Count Jump
- **Status**: Resolved and documented.
- **Details**:
  - The previous jump in test count from 142 to 161 (and subsequent growth to 175+) was caused entirely by the addition of 19 new security, resilience, and operational test suites across milestones, rather than duplicate or rewritten existing tests:
    1. `test_abuse_controls.py`: Added 10 tests covering per-user scan rate limiting, chat rate limiting, per-IP and per-username login lockout, directory size limits, orphan clone cleanup, and rightmost proxy IP resolution.
    2. `test_startup_validation.py`: Added 10 tests verifying production environment requirements (`JWT_SECRET_KEY` entropy, disallowed CORS wildcards, and Gitleaks required flag support).
    3. `test_timeout_startup.py`: Added tests for Git clone process-group timeout termination, fake Git child killing, and bounded duration across retry attempts.
    4. `test_logging_scrubber.py` and `test_cors_hardening.py`: Added tests verifying secret token scrubbing and HTTP OPTIONS preflight headers.
  - No legacy tests were deleted; all 142 historical tests continue to run and pass.

---

### 5. Grouped CVEs Now Count Once
- **Status**: Implemented and verified.
- **Details**:
  - In earlier versions of the scoring engine, multiple CVE advisories affecting the same package (e.g., Flask 1.1.1 having 3 distinct GitHub Security Advisories) deducted points individually, causing excessive health score penalization.
  - The deduplication and grouping engine (`app/planner/deduper.py`) now groups all advisories for a single package into exactly one consolidated fix recommendation.
  - The group assumes the highest severity among the individual advisories and is deducted exactly once from the repository health score. Similarly, the fix gain is credited once upon remediating the package.
