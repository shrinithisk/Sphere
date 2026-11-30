# Sphere Demo Vulnerable Repository

This repository is intentionally configured with security vulnerabilities and anti-patterns across multiple domains to demonstrate and test **Sphere** — the autonomous DevSecOps scanner, planner, sandboxed verifier, and GitHub Pull Request orchestrator.

> [!IMPORTANT]
> **Safety Notice**: All credentials in this repository (e.g. `AKIAIOSFODNN7EXAMPLE`) are standard, well-known public documentation dummy strings and do not represent active or private cloud secrets.
> 
> **GitHub Actions Setup Requirement**:
> To test GitHub Actions CI workflows (`.github/workflows/ci.yml`), **the contents of this folder (`demo_vulnerable_repo/`) must be copied to the root of a newly created GitHub repository** (or initialized as its own repository root via `git init`). GitHub Actions strictly ignores workflows located in subdirectories and will only execute when `.github/workflows/` resides at the top-level repository root.

---

## 🧪 Verification Scenarios (Static Verification & Major Bumps)

> [!NOTE]
> **Static Server Verification**:
> The Sphere backend host performs static-only verification (syntax compilation with `py_compile`, lockfile reconciliation with `--ignore-scripts`, and 5-scanner rescan). It **NEVER executes the scanned repo's build or test scripts on the backend host**. Real build/test execution is delegated strictly to GitHub Actions CI runners.

This repository includes two demonstration scenarios:

### Scenario (a): Static Verification Failure & Automated Reversion
- **File Target**: `breaking_fix_demo.py`
- **Mechanism**: If an automated fix introduces a syntax error (e.g. unclosed parentheses or broken structure) or introduces a new scanner finding, Sphere's static compiler check (`py_compile`) immediately catches it.
- **Outcome**: The sandbox immediately runs `git checkout -- <file>` to revert the file, sets finding status to `REVERTED`, logs the diagnostic error, and excludes the fix from being published.

### Scenario (b): Major Dependency Bump (Static-Verified, Draft-Only PR)
- **File Target**: `requirements.txt` (`flask==1.1.1` → `flask==3.1.3`, a real major bump verified against Google OSV)
- **Mechanism**: The dependency update passes static manifest validation (`requirements.txt` syntax is valid). However, because upgrading from `flask 1.1.1` to `3.1.3` (1.x → 3.x) introduces major breaking changes in WSGI request handling and removed deprecated helpers that would break CI, Sphere marks the finding with `is_major_bump = True` and `draft_pr_only = True`.
- **Outcome**: It is segregated into a dedicated branch (`sphere/fix-dependencies-major-flask`) and published strictly as a **Draft Pull Request**. Promotion guardrails prevent it from being marked ready automatically even if initial CI checks pass, guaranteeing mandatory human developer review.

---

## 🔍 Included Vulnerabilities by Tool

| Domain | Tool | File Target | Insecurity Pattern | Sphere Fix Class & Action |
| :--- | :--- | :--- | :--- | :--- |
| **Secrets** | **Gitleaks** | `app.py:8` | Hardcoded AWS Key `AKIAIOSFODNN7EXAMPLE` | `MANUAL_ONLY` (Quarantined, rotation instructions provided, never auto-committed) |
| **Docker** | **Hadolint** | `Dockerfile:2,15` | `FROM python:latest` (unpinned tag) and running as `root` (missing `USER`) | `AUTO_VERIFIED` (Pins stable hash/version tag, adds non-root user) |
| **Workflows** | **Actionlint** | `.github/workflows/ci.yml` | Floating tags `@v2`, missing `permissions: { contents: read }` | `SAFE_AUTO` (Pins 40-char commit SHAs, sets read-only permissions) |
| **SAST** | **Semgrep** | `app.py:27,43` | SQL Injection string concatenation (`f"SELECT ... {username}"`), Flask `debug=True` | `AUTO_VERIFIED` (Draft PR only until CI passes; parameterizes query) |
| **Dependencies** | **Google OSV** | `requirements.txt`, `package.json` | Outdated packages (`requests==2.20.0`, `flask==1.1.1`, `lodash: 4.17.15`) | `AUTO_VERIFIED` (Reconciles lockfile with `--package-lock-only --ignore-scripts`; isolates major bumps) |

---

## 🚀 End-to-End Walkthrough Guide

### Step 1: Initiate a Scan
1. Open the Sphere Web UI at `http://localhost:5173`.
2. To scan locally:
   - Compress this `demo_vulnerable_repo` folder into `demo.zip`:
     ```bash
     zip -r demo.zip demo_vulnerable_repo/
     ```
   - In the Sphere UI sidebar under **"Upload Code ZIP"**, select `demo.zip` and click **"Upload & Scan Package"**.
3. To scan via GitHub:
   - Push this demo repo to a public or private GitHub repository.
   - Enter your GitHub Personal Access Token in the sidebar PAT box.
   - Enter your repository URL (e.g. `https://github.com/your-username/sphere-demo`) and click **"Scan URL"**.

---

### Step 2: Inspect the Structured Plan Stepper
Once the scan completes, navigate to **Security Overview** or **Vulnerability Audit**:
- Notice the **6-Phase Remediation Plan Stepper**:
  - **Phase 1: Secrets Quarantine**: The AWS Key is isolated as `MANUAL_ONLY`. Sphere explains that rotation is required and never pushes automated commits for secret credentials.
  - **Phase 2: Baseline Capture**: Captures baseline compile, syntax, and test status of untouched repository.
  - **Phase 3: Dependencies**: Minor and patch version upgrades are safely bundled. Major version bumps (like `flask 1.1.1 → 3.1.3`) are automatically routed to a separate isolated PR.
  - **Phase 4: Code & SAST**: Semgrep SAST patches are queued for validation. Always kept as Draft PRs for developer review.
  - **Phase 5: Dockerfile Hardening**: Hadolint container hardening and non-root USER directives.
  - **Phase 6: CI/CD Workflows & Hygiene**: Actionlint workflow SHA pinning and least-privilege permissions.

---

### Step 3: Run Sandboxed Static Verification
1. Click the green **"Verify Plan"** button.
2. The backend server:
   - Creates an isolated sandbox clone (or unpacks the persistent ZIP).
   - Applies each fix sequentially in a temporary Git worktree.
   - Runs syntax checkers (`ast.parse`, YAML `safe_load`, Actionlint, Hadolint) and runs lockfile reconciliation with `npm install --package-lock-only --ignore-scripts`.
   - Runs a full 5-scanner rescan using stable fingerprint comparison (`rule_id + file + normalized snippet`).
   - If any fix causes a regression (syntax break or reintroduced finding), Sphere automatically reverts that individual commit and attaches the failure log.
   - Marks the scan result with:
     ```
     STATIC-VERIFIED (tests not run)
     ```
3. Click **"View Logs & Diff"** to inspect:
   - The syntax-highlighted **Unified Diff**.
   - Verified applied fixes.
   - Any reverted regressions with explicit reason strings.
   - Raw sandbox execution logs.
4. For ZIP uploads, click **"Download .patch"** to download the consolidated, statically verified unified diff directly to your machine.

---

### Step 4: Publish Grouped Draft PRs to GitHub
*(Requires GitHub repository URL scan and valid GitHub Personal Access Token)*

1. Click **"Publish Draft PRs"**:
   - Sphere checks that remote blob SHAs on the default branch still match the baseline (preventing race conditions if upstream code changed).
   - Fixes are grouped into distinct pull requests:
     - `sphere-fix/dependencies-minor`
     - `sphere-fix/dependencies-major-flask` (isolated major bump)
     - `sphere-fix/workflows`
     - `sphere-fix/docker`
     - `sphere-fix/code`
   - Each fix is committed via the GitHub Git Data API (never executing scripts locally).
   - Every Pull Request is opened strictly in **Draft Mode** (`draft: true`).

---

### Step 5: Background CI Polling & Auto-Promotion
1. After publishing, the frontend displays live **Published Pull Requests Cards** with real-time CI status badges.
2. The frontend polls `POST /api/scans/{id}/prs/refresh-ci` every 30 seconds for up to 15 minutes.
3. CI status badges update automatically:
   - `✓ CI Passing`: GitHub Actions test run succeeded.
   - `✗ CI Failing`: GitHub Actions check failed.
   - `⚡ CI Running`: Workflow jobs currently executing on GitHub.
   - `⌛ Pending`: Checks queued by GitHub.
   - `○ Never Started`: No CI check runs triggered.
4. **Promotion Guardrails**:
   - When CI passes (`all_passed: true` and checks > 0) on clean dependency/linter PRs, Sphere executes a GraphQL mutation to promote the PR from Draft to **Ready for Review**.
   - **Safety rules**:
     - Semgrep / LLM code patches **always remain Draft** for mandatory human developer review.
     - Major version bumps **always remain Draft** for human developer review.
     - A failing default branch baseline strictly blocks any PR from being marked ready.

---

### Step 6: Ask the AI Security Assistant
1. Switch to the **AI Security Assistant** tab.
2. Notice that the AI Context Profile is enriched with:
   - Scanned findings count.
   - Live Verification state (`STATIC-VERIFIED (tests not run)`).
   - Applied vs reverted counts.
   - Active Draft PR count.
3. Try asking:
   - *"Why are Semgrep code patches opened as draft only?"*
   - *"How should I rotate the exposed AWS key detected in app.py?"*
   - *"Why does Sphere use --package-lock-only and --ignore-scripts during dependency updates?"*
4. The AI assistant responds with actionable, context-aware security remediation guidance.
