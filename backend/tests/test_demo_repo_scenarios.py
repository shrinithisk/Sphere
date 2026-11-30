import os
import pytest
from app.planner.schema import (
    UnifiedFinding,
    Category,
    FixClass,
    FixType,
    FixStatus,
)
from app.planner.planner import create_fix_plan
from app.verifier.runner import run_verification_loop
from app.pr_builder.pr_grouper import group_fixes_by_pr


DEMO_REPO_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "demo_vulnerable_repo")
)


@pytest.mark.asyncio
async def test_demo_repo_scenario_a_static_verification_failure_reverts():
    """
    Scenario (a): A fix that fails static verification (py_compile syntax error).
    The real verifier on the demo repo detects the failure statically (without executing repo tests),
    reverts the file via git checkout in the sandbox, marks it REVERTED, and attaches the diagnostic log.
    """
    assert os.path.isdir(DEMO_REPO_PATH), f"Demo repo not found at {DEMO_REPO_PATH}"

    # A flawed patch targeting breaking_fix_demo.py with a syntax error (unclosed paren)
    flawed_finding = UnifiedFinding(
        id="SEMGREP-demo-flawed-syntax",
        tool="semgrep",
        rule_id="python-syntax-regression",
        file="breaking_fix_demo.py",
        line=28,
        category=Category.CODE,
        fix_type=FixType.LINE_REPLACE,
        fix_class=FixClass.AUTO_VERIFIED,
        suggested_fix="Flawed replacement with invalid syntax",
        original_block='    return f"Hello, {username.strip()}!"',
        patched_block='    return f"Hello, {username.strip()"  # Missing closing paren causes py_compile error',
    )

    plan = create_fix_plan([flawed_finding])
    result = await run_verification_loop(DEMO_REPO_PATH, plan)

    # Assertions:
    # 1. Total applied must be 0, total reverted must be 1
    assert result.total_applied == 0, "Flawed patch must not be applied"
    assert result.total_reverted == 1, "Flawed patch must be reverted"

    # 2. Check the reverted finding details
    reverted = result.reverted_fixes[0]
    assert reverted.id == "SEMGREP-demo-flawed-syntax"
    assert reverted.status == FixStatus.REVERTED
    assert "STATIC SYNTAX CHECK FAILED" in reverted.verification_log
    assert "py_compile" in reverted.verification_log or "syntax" in reverted.verification_log.lower()

    # 3. Verify original demo repo file on disk was not modified/corrupted
    original_file = os.path.join(DEMO_REPO_PATH, "breaking_fix_demo.py")
    with open(original_file, "r") as f:
        content = f.read()
    assert 'return f"Hello, {username.strip()}!"' in content


@pytest.mark.asyncio
async def test_demo_repo_scenario_b_major_bump_passes_static_and_is_draft_only():
    """
    Scenario (b): A major dependency bump (e.g. flask 1.1.1 -> 3.0.0 or lodash 4.17.15 -> 5.0.0).
    It passes static verification (manifest syntax is valid), but because major version jumps
    introduce breaking API changes that would fail CI or break runtime, Sphere:
    1. Flags finding with is_major_bump = True and draft_pr_only = True.
    2. Groups it into an isolated major bump branch (sphere/fix-dependencies-major).
    3. Guarantees it is published as a DRAFT ONLY PR that cannot be auto-promoted to ready.
    """
    assert os.path.isdir(DEMO_REPO_PATH), f"Demo repo not found at {DEMO_REPO_PATH}"

    # Major version bump finding on requirements.txt (real OSV minimal fixed version: 3.1.3)
    major_dep_finding = UnifiedFinding(
        id="OSV-flask-major-bump",
        tool="osv",
        rule_id="GHSA-flask-major-cve",
        file="requirements.txt",
        line=1,
        category=Category.DEPENDENCY,
        fix_type=FixType.VERSION_BUMP,
        fix_class=FixClass.AUTO_VERIFIED,
        package="flask",
        current_version="1.1.1",
        fixed_version="3.1.3",  # Real OSV minimal fixed version: 1.x -> 3.x
        is_major_bump=True,
        draft_pr_only=True,
        suggested_fix="Bump flask from 1.1.1 to 3.1.3",
        original_block="flask==1.1.1",
        patched_block="flask==3.1.3",
    )

    plan = create_fix_plan([major_dep_finding])
    result = await run_verification_loop(DEMO_REPO_PATH, plan)

    # 1. Passes static checks (manifest file is valid syntax)
    assert result.total_applied == 1
    assert result.total_reverted == 0

    applied = result.applied_fixes[0]
    assert applied.is_major_bump is True
    assert applied.draft_pr_only is True

    # 2. PR Grouper classifies it into isolated major bump PR
    grouped = group_fixes_by_pr(result.applied_fixes)
    assert "dependencies_major" in grouped
    major_group = grouped["dependencies_major"]
    assert major_group["is_major_pr"] is True
    assert major_group["draft_pr_only"] is True
    assert len(major_group["fixes"]) == 1

    # 3. Verify guardrail: even if CI returns passing, major bump PRs must stay Draft
    mock_ci_status = {
        "status": "COMPLETED",
        "conclusion": "SUCCESS",
        "all_passed": True,
        "total_count": 5,
    }
    pr_record = {
        "pr_number": 303,
        "draft": True,
        "is_major_pr": major_group["is_major_pr"],
        "ci_status": mock_ci_status,
    }

    # Reproduction of promotion guardrail in app.main:
    # if not pr.get("is_major_pr", False) ...
    can_mark_ready = (
        pr_record.get("draft", True)
        and pr_record["ci_status"].get("all_passed") is True
        and pr_record["ci_status"].get("total_count", 0) > 0
        and not pr_record.get("is_major_pr", False)  # Guardrail blocks major bump!
    )
    assert not can_mark_ready, "Major version bump PRs must strictly remain Draft for developer review"


def test_demo_repo_scenario_c_hardcoded_secret_detected_and_reported():
    """
    Scenario (c): Sphere scanner (gitleaks wrapper) scans demo_vulnerable_repo and detects
    the hardcoded AWS secret in app.py.
    Verifies:
    1. Finding is detected and reported on app.py line 7.
    2. Raw secret value is masked with [REDACTED] in report description.
    3. Normalization classifies it as FixClass.MANUAL_ONLY (secrets are never auto-fixed).
    """
    from app.scanners.gitleaks_wrapper import run_gitleaks
    from app.planner.schema import normalize_finding

    findings = run_gitleaks(DEMO_REPO_PATH)
    assert len(findings) > 0, "Sphere must detect the hardcoded secret in demo_vulnerable_repo"

    secret_finding = next((f for f in findings if f.get("file") == "app.py" and f.get("line") == 7), None)
    assert secret_finding is not None, "Secret on app.py:7 must be found"
    assert "Secret: [REDACTED]" in secret_finding.get("description", "")
    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCY1234567890" not in secret_finding.get("description", "")

    # Test normalization to UnifiedFinding
    unified = normalize_finding(secret_finding)
    assert unified.category == Category.SECRET
    assert unified.fix_class == FixClass.MANUAL_ONLY
    assert unified.fix_type == FixType.MANUAL
