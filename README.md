<div align="center">

# Sphere AI

**Intelligent Application Security Intelligence & Test-Verified Automated Remediation Platform**

[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React%20%2B%20Vite-61DAFB?style=flat-square&logo=react&logoColor=black)](https://vitejs.dev/)
[![LangGraph](https://img.shields.io/badge/Agents-LangGraph-1C3C3C?style=flat-square)](https://langchain-ai.github.io/langgraph/)
[![Tests](https://img.shields.io/badge/Verification-17%2F17%20Passing-22C55E?style=flat-square)](#testing--verification)

*Discover → Assess → Correlate → Prioritize → Investigate → Remediate → Verify*

![Sphere AI Walkthrough](demo/sphere-demo.gif)

</div>

---

## Overview

**Sphere AI** is a full-stack DevSecOps and Application Security platform that unifies **white-box repository auditing** (SAST, SCA, secrets, containers, CI/CD) with **SSRF-safe black-box web application assessment**, **reachability-filtered Attack Surface Intelligence**, and **test-verified automated Pull Request remediation**.

Unlike naive LLM-only auto-fixers that push broken syntax or prose into repositories, Sphere AI routes supported findings through a **Deterministic Patcher**, validates every candidate patch through a **6-Stage Patch Verification Engine** and **Ephemeral Sandbox** test runner, and pairs deterministic test evidence with **ML CI Safety Predictions** before opening a Pull Request on a dedicated feature branch.

---

## Key Capabilities

| Module | What It Does |
| :--- | :--- |
| **Repository & ZIP Auditing** | Orchestrates **Semgrep**, **OSV-Scanner**, **Gitleaks**, **Hadolint**, and **Actionlint** via LangGraph. |
| **Black-Box Web Assessment** | SSRF-safe passive scanner checking **TLS/SSL**, **Security Headers**, **CORS**, **Info Disclosure**, **Sensitive Files**, and **Asset Discovery**. |
| **Attack Surface Intelligence** | Interactive 3-tier `Target → Asset → Vulnerability` SVG graph with **Reachable Only** noise filtering (`reachability.py`). |
| **Hybrid Automated Remediation** | Deterministic codemods (`deterministic_patcher.py`), inline **Edit Diff** before PR, and automated CI/CD workflow PRs. |
| **6-Stage & Ephemeral Sandbox** | Runs `pytest` / `npm test` / `go test` in isolated containers/subprocesses (`ephemeral_sandbox.py`) + ML CI pass prediction. |
| **Enterprise Governance** | Multi-tenant workspaces, **RBAC** (`Admin`, `Security Lead`, `Developer`), **Immutable Audit Logs**, **Secret/PII Redaction**, and **VPC Runner** (`deploy/`). |

---

## Architecture

```mermaid
flowchart LR
    UI["React + Vite Frontend"] -->|HTTPS / JWT| API["FastAPI Backend"]
    API --> GOV["RBAC & Audit Logs"]
    API --> WEB["SSRF-Safe Web Scanner"]
    API --> REPO["LangGraph Orchestrator"]
    REPO --> SCANNERS["Semgrep · OSV · Gitleaks · Hadolint · Actionlint"]
    REPO --> PATCH["Deterministic Patcher & Inline Diff"]
    PATCH --> VERIFY["6-Stage Verifier & Ephemeral Sandbox"]
    VERIFY -->|Feature Branch| GH["GitHub Pull Request"]
```

---

## Product Screenshots

### 1. Workspace Sign-In & Landing
![Sphere AI Login](docs/screenshots/01-login.png)

### 2. Security Overview & Top Findings
![Sphere AI Overview](docs/screenshots/02-overview.png)

### 3. Remediation & Scanner Tool Coverage
![Sphere AI Remediation](docs/screenshots/03-remediation.png)

### 4. Attack Surface Intelligence Graph (with Reachability Filter)
![Sphere AI Attack Surface](docs/screenshots/04-attack-surface.png)

### 5. Black-Box Web Application Assessment & Intelligence Graph
![Sphere AI Web Scanner](docs/screenshots/05-web-scanner.png)

### 6. Verified Automated GitHub Pull Requests
![Sphere AI GitHub PRs](docs/screenshots/06-github-prs.jpg)

---

## Quickstart (Local Development)

### 1. Backend (FastAPI)
```bash
cd backend
./venv311/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 2. Frontend (React + Vite)
```bash
cd frontend
npm install
npm run dev -- --port 5174
```

Open **http://localhost:5174/** in your browser.

---

## Testing & Verification

Run the backend unit, syntax-guard, deterministic-patcher, and ephemeral-sandbox test suites:
```bash
cd backend
./venv311/bin/pytest tests/test_deterministic_and_verifier.py tests/test_patch_syntax_guard.py tests/test_api_security.py
```
