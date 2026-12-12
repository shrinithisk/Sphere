import pytest

from app.deterministic_patcher import deterministic_patch_for_finding
from app.verifier.patch_verifier import select_remediation_strategy, verify_patch_content


def test_deterministic_python_sqli_patch():
    code = (
        "def get_user(cursor, username):\n"
        "    query = f\"SELECT id, username FROM users WHERE username = '{username}'\"\n"
        "    cursor.execute(query)\n"
        "    return cursor.fetchall()\n"
    )
    finding = {
        "tool": "semgrep",
        "rule_id": "python.flask.security.injection.tainted-sql-string.tainted-sql-string",
        "file": "app.py",
        "line": 2,
    }
    patch = deterministic_patch_for_finding(finding, code)
    assert patch is not None
    assert "f\"" not in patch["patched"]
    assert "cursor.execute(" in patch["patched"]
    assert "(username,)" in patch["patched"]


def test_deterministic_python_host_bind_patch():
    code = "if __name__ == '__main__':\n    app.run(host='0.0.0.0', port=5000)\n"
    finding = {
        "tool": "semgrep",
        "rule_id": "python.flask.security.audit.app-run-param-config.avoid_app_run_with_bad_host",
        "file": "app.py",
        "line": 2,
    }
    patch = deterministic_patch_for_finding(finding, code)
    assert patch is not None
    assert "127.0.0.1" in patch["patched"]


def test_deterministic_dockerfile_dl3007_and_dl3042():
    dockerfile = "FROM python:3.11-slim\nRUN pip install -r requirements.txt\n"
    finding_dl3042 = {
        "tool": "hadolint",
        "rule_id": "DL3042",
        "file": "Dockerfile",
        "line": 2,
    }
    patch = deterministic_patch_for_finding(finding_dl3042, dockerfile)
    assert patch is not None
    assert "--no-cache-dir" in patch["patched"]

    dockerfile_latest = "FROM node:latest\n"
    finding_dl3007 = {
        "tool": "hadolint",
        "rule_id": "DL3007",
        "file": "Dockerfile",
        "line": 1,
    }
    patch_latest = deterministic_patch_for_finding(finding_dl3007, dockerfile_latest)
    assert patch_latest is not None
    assert ":latest" not in patch_latest["patched"]


def test_deterministic_actionlint_sha_pin():
    ci_yml = "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
    finding = {
        "tool": "actionlint",
        "rule_id": "actionlint",
        "file": ".github/workflows/ci.yml",
        "line": 5,
    }
    patch = deterministic_patch_for_finding(finding, ci_yml)
    assert patch is not None
    assert "actions/checkout@" in patch["patched"]
    assert "@v4" not in patch["patched"]


def test_verify_patch_content_passes_and_rejects_prose():
    finding = {
        "tool": "semgrep",
        "rule_id": "tainted-sql-string",
        "file": "app.py",
    }
    strat = select_remediation_strategy(finding)
    assert strat["strategy"] == "deterministic_ast"

    orig_file = "query = f\"SELECT * FROM users WHERE id = {uid}\"\ncursor.execute(query)\n"
    patched_file = "query = \"SELECT * FROM users WHERE id = ?\"\ncursor.execute(query, (uid,))\n"
    report = verify_patch_content(
        finding=finding,
        file_path="app.py",
        original_file_content=orig_file,
        patched_file_content=patched_file,
        original_block=orig_file,
        patched_block=patched_file,
    )
    assert report.decision == "pass"
    assert report.patch_integrity.status == "passed"
    assert report.syntax_validation.status == "passed"
    assert report.security_validation.status == "passed"

    bad_report = verify_patch_content(
        finding=finding,
        file_path="app.py",
        original_file_content=orig_file,
        patched_file_content="Review security policy for this programming language",
        original_block=orig_file,
        patched_block="Review security policy for this programming language",
    )
    assert bad_report.decision == "reject"
    assert bad_report.patch_integrity.status == "failed"
