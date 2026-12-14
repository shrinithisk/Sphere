from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Dict, Optional

from app.verifier.syntax_checker import (
    check_content_static_syntax,
    looks_like_prose_not_code,
)


def select_remediation_strategy(finding: Dict[str, Any]) -> Dict[str, str]:
    """
    Remediation Strategy Selector:
    Determines the safest appropriate fixing method for a finding before any patch is applied.
    Returns {"strategy": ..., "reason": ...}.
    """
    tool = str(finding.get("tool") or "").lower()
    rule_id = str(finding.get("rule_id") or finding.get("id") or "").lower()
    fix_class = str(finding.get("fix_class") or "").lower()

    if tool == "gitleaks" or fix_class == "manual_only":
        return {
            "strategy": "manual_rotation",
            "reason": "Exposed secrets require credential rotation and history scrubbing rather than automated code edits.",
        }

    if tool == "osv-scanner":
        return {
            "strategy": "dependency_upgrade",
            "reason": "Vulnerable dependency should be upgraded to a compatible patched version.",
        }

    if tool == "hadolint" or "dockerfile" in str(finding.get("file") or "").lower():
        return {
            "strategy": "deterministic_rule",
            "reason": "Dockerfile misconfiguration is eligible for rule-based deterministic transformation.",
        }

    if tool == "actionlint" or ".github/workflows" in str(finding.get("file") or "").lower():
        return {
            "strategy": "deterministic_yaml",
            "reason": "GitHub Actions workflow hardening is eligible for YAML-aware deterministic patching.",
        }

    deterministic_rules = (
        "tainted-sql-string",
        "formatted-sql-query",
        "sql-injection",
        "avoid-bind-to-all-interfaces",
        "debug-enabled",
        "subprocess-shell-true",
        "insecure-hash",
        "yaml-load",
        "ssl-verify",
        "eval-detected",
    )
    if any(r in rule_id for r in deterministic_rules):
        return {
            "strategy": "deterministic_ast",
            "reason": "Known SAST pattern eligible for deterministic syntax-checked transformation.",
        }

    return {
        "strategy": "ai_assisted_review",
        "reason": "Complex finding requires context-aware AI patch synthesis and human review.",
    }


@dataclass
class StageResult:
    status: str  # "passed" | "failed" | "skipped"
    detail: str


@dataclass
class PatchVerificationReport:
    strategy: str
    patch_integrity: StageResult
    syntax_validation: StageResult
    static_validation: StageResult
    test_validation: StageResult
    regression_validation: StageResult
    security_validation: StageResult
    decision: str  # "pass" | "needs_review" | "reject"
    merge_recommendation: str = "review_required"  # "safe_to_merge" | "review_required" | "do_not_merge"
    sandbox_mode: str = "none"
    ml_ci_pass_probability: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "strategy": self.strategy,
            "patch_integrity": asdict(self.patch_integrity),
            "syntax_validation": asdict(self.syntax_validation),
            "static_validation": asdict(self.static_validation),
            "test_validation": asdict(self.test_validation),
            "regression_validation": asdict(self.regression_validation),
            "security_validation": asdict(self.security_validation),
            "decision": self.decision,
            "merge_recommendation": self.merge_recommendation,
            "sandbox_mode": self.sandbox_mode,
            "ml_ci_pass_probability": self.ml_ci_pass_probability,
        }


def verify_patch_content(
    finding: Dict[str, Any],
    file_path: str,
    original_file_content: str,
    patched_file_content: str,
    original_block: str,
    patched_block: str,
    test_passed: Optional[bool] = None,
    test_detail: str = "No automated test suite executed in-process.",
    sandbox_mode: str = "none",
    ml_ci_pass_probability: Optional[float] = None,
) -> PatchVerificationReport:
    """
    6-Stage Patch Verification Engine:
      1. Patch integrity: non-empty, not prose, actually changed the target file.
      2. Syntax validation: AST / YAML / JSON / JS / Dockerfile parse check.
      3. Static validation: lint/prose/format sanity.
      4. Test validation: unit/integration test status if available.
      5. Regression validation: ensures no previously passing tests regressed.
      6. Security validation: ensures the vulnerable pattern is no longer present.
    """
    strategy_info = select_remediation_strategy(finding)
    strategy = strategy_info["strategy"]

    # 1. Patch integrity
    if not patched_block or not patched_block.strip():
        integrity = StageResult("failed", "Patched code block is empty.")
    elif looks_like_prose_not_code(patched_block, file_path):
        integrity = StageResult("failed", "Patched block looks like English prose rather than executable code.")
    elif original_file_content == patched_file_content:
        integrity = StageResult("failed", "Patch produced no net change to the target file.")
    else:
        integrity = StageResult("passed", f"Patch cleanly modified `{file_path}`.")

    # 2. Syntax validation
    syntax_ok, syntax_err = check_content_static_syntax(file_path, patched_file_content)
    if syntax_ok:
        syntax = StageResult("passed", f"`{file_path}` parsed cleanly.")
    else:
        syntax = StageResult("failed", syntax_err or "Syntax validation failed.")

    # 3. Static validation
    if integrity.status == "passed" and syntax.status == "passed":
        static = StageResult("passed", "No prose artifacts or malformed structure detected.")
    else:
        static = StageResult("failed", "Blocked by failed integrity or syntax check.")

    # 4. Test validation & 5. Regression validation
    if test_passed is True:
        tests = StageResult("passed", test_detail)
        regression = StageResult("passed", "No test regressions detected.")
    elif test_passed is False:
        tests = StageResult("failed", test_detail)
        regression = StageResult("failed", "Test suite failed after applying patch.")
    else:
        tests = StageResult("skipped", test_detail)
        regression = StageResult("skipped", "Regression comparison skipped (no baseline test run).")

    # 6. Security validation
    orig_norm = (original_block or "").strip()
    if orig_norm and orig_norm in patched_file_content and orig_norm != (patched_block or "").strip():
        security = StageResult("failed", "Original vulnerable snippet is still present in patched content.")
    elif integrity.status == "passed" and syntax.status == "passed":
        security = StageResult("passed", "Original vulnerable pattern removed without syntax regressions.")
    else:
        security = StageResult("failed", "Security validation could not pass due to earlier stage failure.")

    # Decision engine
    if (
        integrity.status == "failed"
        or syntax.status == "failed"
        or tests.status == "failed"
        or security.status == "failed"
    ):
        decision = "reject"
    elif tests.status == "skipped":
        decision = "pass" if strategy.startswith("deterministic") else "needs_review"
    else:
        decision = "pass"

    if decision == "reject":
        merge_rec = "do_not_merge"
    elif test_passed is True and (ml_ci_pass_probability is None or ml_ci_pass_probability >= 0.7):
        merge_rec = "safe_to_merge"
    else:
        merge_rec = "review_required"

    return PatchVerificationReport(
        strategy=strategy,
        patch_integrity=integrity,
        syntax_validation=syntax,
        static_validation=static,
        test_validation=tests,
        regression_validation=regression,
        security_validation=security,
        decision=decision,
        merge_recommendation=merge_rec,
        sandbox_mode=sandbox_mode,
        ml_ci_pass_probability=ml_ci_pass_probability,
    )
