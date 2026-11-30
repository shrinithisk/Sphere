import pytest
from app.planner.schema import (
    UnifiedFinding,
    Severity,
    Category,
    FixClass,
    FixType,
    normalize_gitleaks_finding,
    normalize_hadolint_finding,
    normalize_actionlint_finding,
    normalize_semgrep_finding,
    normalize_osv_finding,
    build_validated_cve_link,
    build_validated_cwe_link,
    sanitize_external_url,
)
from app.planner.deduper import (
    SEVERITY_WEIGHTS,
    calculate_health_score,
    deduplicate_and_group,
)
from app.planner.planner import create_fix_plan


def test_score_gain_calculation_single_findings():
    """
    Module P3: Assert score gain calculation for individual findings matches SEVERITY_WEIGHTS.
    Critical = 25, High = 15, Medium = 5, Low = 1.
    """
    findings = [
        UnifiedFinding(
            id="CRIT-1",
            tool="semgrep",
            rule_id="r-crit",
            file="app.py",
            line=10,
            severity=Severity.CRITICAL,
            category=Category.CODE,
            fix_class=FixClass.AUTO_VERIFIED,
            suggested_fix="Fix SQL injection",
        ),
        UnifiedFinding(
            id="HIGH-1",
            tool="semgrep",
            rule_id="r-high",
            file="utils.py",
            line=20,
            severity=Severity.HIGH,
            category=Category.CODE,
            fix_class=FixClass.AUTO_VERIFIED,
            suggested_fix="Fix SSRF",
        ),
        UnifiedFinding(
            id="MED-1",
            tool="hadolint",
            rule_id="DL3008",
            file="Dockerfile",
            line=5,
            severity=Severity.MEDIUM,
            category=Category.DOCKER,
            fix_class=FixClass.AUTO_VERIFIED,
            suggested_fix="Pin apt-get versions",
        ),
        UnifiedFinding(
            id="LOW-1",
            tool="actionlint",
            rule_id="syntax-check",
            file=".github/workflows/ci.yml",
            line=15,
            severity=Severity.LOW,
            category=Category.WORKFLOW,
            fix_class=FixClass.SAFE_AUTO,
            suggested_fix="Pin action SHA",
        ),
    ]

    deduped, score_summary = deduplicate_and_group(findings)

    # Verify score summary formula and weights
    assert score_summary["weights"] == {"Critical": 25, "High": 15, "Medium": 5, "Low": 1}
    assert "Critical*25 + High*15 + Medium*5 + Low*1" in score_summary["formula"]
    assert score_summary["counts"]["Critical"] == 1
    assert score_summary["counts"]["High"] == 1
    assert score_summary["counts"]["Medium"] == 1
    assert score_summary["counts"]["Low"] == 1
    assert score_summary["deduction"] == (25 + 15 + 5 + 1)
    assert score_summary["repo_score"] == 100 - 46
    assert score_summary["total_auto_fix_gain"] == 46

    # Verify individual score_gain attributes on findings
    gain_by_id = {f.id: f.score_gain for f in deduped}
    assert gain_by_id["CRIT-1"] == 25
    assert gain_by_id["HIGH-1"] == 15
    assert gain_by_id["MED-1"] == 5
    assert gain_by_id["LOW-1"] == 1


def test_grouped_fixes_counted_once_with_combined_gain():
    """
    Module P3: When multiple CVEs for a single dependency are grouped into 1 fix,
    the fix is counted ONCE toward repository health and score gain calculation.
    """
    raw_osv_advisories = [
        {
            "tool": "osv",
            "package": "flask",
            "id": "GHSA-1",
            "cve": "CVE-2018-18074",
            "file": "requirements.txt",
            "line": 4,
            "severity": "High",
            "current_version": "0.12.0",
            "fixed_version": "2.0.0",
            "description": "Flask session signature denial of service",
        },
        {
            "tool": "osv",
            "package": "flask",
            "id": "GHSA-2",
            "cve": "CVE-2019-1010083",
            "file": "requirements.txt",
            "line": 4,
            "severity": "Medium",
            "current_version": "0.12.0",
            "fixed_version": "1.1.1",
            "description": "Flask unexpected memory usage",
        },
        {
            "tool": "osv",
            "package": "flask",
            "id": "GHSA-3",
            "cve": "CVE-2020-28493",
            "file": "requirements.txt",
            "line": 4,
            "severity": "Medium",
            "current_version": "0.12.0",
            "fixed_version": "1.1.2",
            "description": "Flask open redirect vulnerability",
        },
    ]

    deduped, score_summary = deduplicate_and_group(raw_osv_advisories)

    # 3 raw advisories MUST be consolidated into exactly 1 grouped fix
    assert len(deduped) == 1
    grouped_fix = deduped[0]
    assert grouped_fix.resolved_issue_count == 3
    assert grouped_fix.severity == Severity.HIGH
    assert grouped_fix.score_gain == 15

    # Health score must reflect exactly 1 High deduction (-15), not 15 + 5 + 5 = 25
    assert score_summary["counts"]["High"] == 1
    assert score_summary["counts"]["Medium"] == 0
    assert score_summary["deduction"] == 15
    assert score_summary["repo_score"] == 85
    assert score_summary["total_auto_fix_gain"] == 15


def test_manual_only_findings_excluded_from_auto_fix_gain():
    """
    Module P3: Findings marked MANUAL_ONLY (secrets, unpatched vulns) have score_gain=0
    and are excluded from total_auto_fix_gain and projected_score.
    """
    findings = [
        UnifiedFinding(
            id="SEC-1",
            tool="gitleaks",
            rule_id="generic-api-key",
            file="server.py",
            line=12,
            severity=Severity.CRITICAL,
            category=Category.SECRET,
            fix_class=FixClass.MANUAL_ONLY,
            suggested_fix="Rotate compromised token",
        ),
        UnifiedFinding(
            id="DEP-NO-FIX",
            tool="osv",
            package="legacy-lib",
            rule_id="GHSA-999",
            file="requirements.txt",
            line=2,
            severity=Severity.HIGH,
            category=Category.DEPENDENCY,
            fix_class=FixClass.MANUAL_ONLY,
            suggested_fix="No upstream fix available",
        ),
        UnifiedFinding(
            id="CODE-AUTO",
            tool="semgrep",
            rule_id="r-xss",
            file="views.py",
            line=40,
            severity=Severity.HIGH,
            category=Category.CODE,
            fix_class=FixClass.AUTO_VERIFIED,
            suggested_fix="Escape HTML output",
        ),
    ]

    deduped, score_summary = deduplicate_and_group(findings)

    # Health score deduction: Critical (25) + High (15) + High (15) = 55
    assert score_summary["deduction"] == 55
    assert score_summary["repo_score"] == 45

    by_id = {f.id: f for f in deduped}
    secret_fix = by_id["SEC-1"]
    unpatched_fix = by_id["DEP-NO-FIX"]
    auto_fix = by_id["CODE-AUTO"]

    assert secret_fix.score_gain == 0
    assert secret_fix.auto_fixable is False

    assert unpatched_fix.score_gain == 0
    assert unpatched_fix.auto_fixable is False

    assert auto_fix.score_gain == 15
    assert auto_fix.auto_fixable is True

    # Total auto-fix gain must exclude MANUAL_ONLY findings
    assert score_summary["total_auto_fix_gain"] == 15
    assert score_summary["projected_score"] == 45 + 15  # 60


def test_projected_score_uses_unclamped_deduction_with_deduction_greater_than_100():
    """
    Requirement A.1: projected_score uses unclamped deduction when deduction > 100.
    Example: 5 Critical findings -> deduction = 125, repo_score clamped to 0.
    If 1 Critical is auto-fixed (gain = 25):
      remaining_deduction = 125 - 25 = 100
      projected_score = max(0, 100 - 100) = 0 (NOT 0 + 25 = 25).
    If 2 Criticals are auto-fixed (gain = 50):
      remaining_deduction = 125 - 50 = 75
      projected_score = max(0, 100 - 75) = 25.
    """
    findings_1_fix = [
        UnifiedFinding(
            id=f"CRIT-{i}",
            tool="semgrep",
            rule_id=f"r-{i}",
            file=f"file{i}.py",
            line=10,
            severity=Severity.CRITICAL,
            category=Category.CODE,
            # Only CRIT-0 is auto-fixable; rest are manual
            fix_class=FixClass.AUTO_VERIFIED if i == 0 else FixClass.MANUAL_ONLY,
            suggested_fix="Fix vulnerability",
        )
        for i in range(5)
    ]

    score_1 = calculate_health_score(findings_1_fix)
    assert score_1["counts"]["Critical"] == 5
    assert score_1["deduction"] == 125
    assert score_1["repo_score"] == 0  # Clamped to 0
    assert score_1["auto_fix_gain"] == 25
    # Unclamped deduction: 125 - 25 = 100 -> projected_score = max(0, 100 - 100) = 0
    assert score_1["projected_score"] == 0

    # Now with 2 auto-fixable critical findings (gain = 50)
    findings_2_fixes = [
        UnifiedFinding(
            id=f"CRIT-{i}",
            tool="semgrep",
            rule_id=f"r-{i}",
            file=f"file{i}.py",
            line=10,
            severity=Severity.CRITICAL,
            category=Category.CODE,
            fix_class=FixClass.AUTO_VERIFIED if i < 2 else FixClass.MANUAL_ONLY,
            suggested_fix="Fix vulnerability",
        )
        for i in range(5)
    ]

    score_2 = calculate_health_score(findings_2_fixes)
    assert score_2["deduction"] == 125
    assert score_2["repo_score"] == 0
    assert score_2["auto_fix_gain"] == 50
    # Unclamped deduction: 125 - 50 = 75 -> projected_score = max(0, 100 - 75) = 25
    assert score_2["projected_score"] == 25


def test_hadolint_dl3008_has_no_cwe_250_and_only_scanner_data():
    """
    Requirement A.2: Replace hardcoded per-tool CWE/CVSS/why-it-matters with per-finding scanner data only.
    Test: Hadolint DL3008 has NO CWE-250 fabricated. Hadolint per-rule wiki link is present.
    Gitleaks and Actionlint have none unless the scanner provides it.
    """
    # 1. Hadolint DL3008
    hl = normalize_hadolint_finding({
        "id": "DL3008",
        "file": "Dockerfile",
        "line": 4,
        "severity": "High",
        "description": "Pin versions in apt get install",
    })
    assert hl.cwe is None, "Hadolint DL3008 must NOT have fabricated CWE-250"
    assert hl.cwe_link is None
    assert "https://github.com/hadolint/hadolint/wiki/DL3008" in hl.references

    # 2. Gitleaks finding without scanner CWE
    gl = normalize_gitleaks_finding({
        "rule_id": "generic-api-key",
        "file": "app.py",
        "line": 10,
        "description": "Found secret token",
        "secret": "my-secret-key-12345",
    })
    assert gl.cwe is None, "Gitleaks finding must not fabricate CWE-798"
    assert gl.cwe_link is None

    # 3. Actionlint finding without scanner CWE
    al = normalize_actionlint_finding({
        "id": "unpinned-action",
        "file": ".github/workflows/deploy.yml",
        "line": 12,
        "severity": "Medium",
        "description": "Action is not pinned to commit SHA",
    })
    assert al.cwe is None, "Actionlint finding must not fabricate CWE-829"
    assert al.cwe_link is None


def test_semgrep_and_osv_use_real_metadata_only():
    """
    Requirement A.2: Semgrep extra.metadata, OSV advisory CWE ids and CVSS vector where present.
    """
    # 1. Semgrep with metadata
    sg = normalize_semgrep_finding({
        "rule_id": "rules.python.security.sqli",
        "file": "db.py",
        "line": 25,
        "severity": "High",
        "description": "SQL Injection in execute()",
        "extra": {
            "metadata": {
                "cwe": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"],
                "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "references": ["https://semgrep.dev/r/rules.python.security.sqli"],
            }
        }
    })
    assert "CWE-89" in sg.cwe
    assert sg.cwe_link == "https://cwe.mitre.org/data/definitions/89.html"
    assert sg.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert "https://semgrep.dev/r/rules.python.security.sqli" in sg.references

    # 2. OSV with database_specific CWE and CVSS
    osv = normalize_osv_finding({
        "package": "cryptography",
        "id": "GHSA-jfhm-5ghh-2f97",
        "cve": "CVE-2023-49083",
        "file": "requirements.txt",
        "severity": "Medium",
        "current_version": "41.0.0",
        "fixed_version": "41.0.6",
        "description": "NULL-dereference when loading PKCS7 certificates",
        "database_specific": {
            "cwe_ids": ["CWE-476"],
        },
        "severity_info": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}
        ],
    })
    assert osv.cve == "CVE-2023-49083"
    assert osv.cve_link == "https://nvd.nist.gov/vuln/detail/CVE-2023-49083"
    assert osv.cwe == "CWE-476"
    assert osv.cwe_link == "https://cwe.mitre.org/data/definitions/476.html"
    assert osv.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"


def test_cve_and_cwe_link_validation_and_javascript_dropped():
    """
    Requirement A.3: Build cve_link/cwe_link server-side from validated IDs with an https domain allowlist;
    test that javascript: values are dropped.
    """
    # 1. Valid links
    assert build_validated_cve_link("CVE-2023-45803") == "https://nvd.nist.gov/vuln/detail/CVE-2023-45803"
    assert build_validated_cwe_link("CWE-79") == "https://cwe.mitre.org/data/definitions/79.html"
    assert build_validated_cwe_link("CWE-89: SQL Injection") == "https://cwe.mitre.org/data/definitions/89.html"

    # 2. Invalid or malicious IDs return None
    assert build_validated_cve_link("javascript:alert(1)") is None
    assert build_validated_cve_link("CVE-INVALID-CHARS$<script>") is None
    assert build_validated_cwe_link("javascript:void(0)") is None
    assert build_validated_cwe_link("CWE-999999999") is None

    # 3. sanitize_external_url rejects non-https, non-allowlisted domains and javascript: schemes
    assert sanitize_external_url("javascript:alert(document.cookie)") is None
    assert sanitize_external_url("http://nvd.nist.gov/vuln/detail/CVE-2023-1") is None  # http rejected
    assert sanitize_external_url("https://malicious-domain.com/cve") is None  # domain not allowlisted
    assert sanitize_external_url("https://nvd.nist.gov/vuln/detail/CVE-2023-1") == "https://nvd.nist.gov/vuln/detail/CVE-2023-1"
    assert sanitize_external_url("https://github.com/hadolint/hadolint/wiki/DL3008") == "https://github.com/hadolint/hadolint/wiki/DL3008"


def test_phase_first_preserved_and_score_gain_ranks_within_phase():
    """
    Requirement A.4: Confirm fixes still apply phase-first; gain ranking only orders within a phase.
    Phase order: Phase 1 (Secrets) -> Phase 2 (Baseline) -> Phase 3 (Deps) -> Phase 4 (Code) -> Phase 5 (Docker) -> Phase 6 (Workflows)
    """
    findings = [
        # Phase 4 Code: Medium (+5)
        UnifiedFinding(
            id="CODE-MED",
            tool="semgrep",
            rule_id="r-med",
            file="views.py",
            line=20,
            severity=Severity.MEDIUM,
            category=Category.CODE,
            fix_class=FixClass.AUTO_VERIFIED,
            suggested_fix="Fix medium",
        ),
        # Phase 4 Code: Critical (+25)
        UnifiedFinding(
            id="CODE-CRIT",
            tool="semgrep",
            rule_id="r-crit",
            file="auth.py",
            line=10,
            severity=Severity.CRITICAL,
            category=Category.CODE,
            fix_class=FixClass.AUTO_VERIFIED,
            suggested_fix="Fix critical",
        ),
        # Phase 3 Deps: High (+15)
        UnifiedFinding(
            id="DEP-HIGH",
            tool="osv",
            package="requests",
            rule_id="GHSA-req",
            file="requirements.txt",
            line=1,
            severity=Severity.HIGH,
            category=Category.DEPENDENCY,
            fix_class=FixClass.AUTO_VERIFIED,
            suggested_fix="Bump requests",
        ),
        # Phase 5 Docker: Medium (+5)
        UnifiedFinding(
            id="DOCKER-MED",
            tool="hadolint",
            rule_id="DL3008",
            file="Dockerfile",
            line=5,
            severity=Severity.MEDIUM,
            category=Category.DOCKER,
            fix_class=FixClass.AUTO_VERIFIED,
            suggested_fix="Pin packages",
        ),
    ]

    plan = create_fix_plan(findings)

    # 1. Phase order must strictly be Phase 1 -> 2 -> 3 -> 4 -> 5 -> 6
    phase_numbers = [p.phase_number for p in plan.phases]
    assert phase_numbers == [1, 2, 3, 4, 5, 6]

    p3 = next(p for p in plan.phases if p.phase_number == 3)
    p4 = next(p for p in plan.phases if p.phase_number == 4)
    p5 = next(p for p in plan.phases if p.phase_number == 5)

    # Phase 3 executes BEFORE Phase 4, even though Phase 4 has a higher gain fix (+25 vs +15)
    assert len(p3.findings) == 1
    assert p3.findings[0].id == "DEP-HIGH"

    # Within Phase 4, gain ranking orders items: CODE-CRIT (+25) comes before CODE-MED (+5)
    assert len(p4.findings) == 2
    assert p4.findings[0].id == "CODE-CRIT"
    assert p4.findings[0].score_gain == 25
    assert p4.findings[1].id == "CODE-MED"
    assert p4.findings[1].score_gain == 5

    # Phase 5 executes AFTER Phase 4
    assert len(p5.findings) == 1
    assert p5.findings[0].id == "DOCKER-MED"
