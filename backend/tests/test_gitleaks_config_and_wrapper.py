import os
import uuid
import subprocess
import tempfile
import pytest
from app.scanners.gitleaks_wrapper import run_gitleaks, is_gitleaks_available


SPHERE_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)
GITLEAKS_TOML_PATH = os.path.join(SPHERE_ROOT, ".gitleaks.toml")


def test_gitleaks_config_has_extend_use_default():
    """
    Requirement 1: Show the top of .gitleaks.toml.
    It must include [extend] with useDefault = true.
    """
    assert os.path.isfile(GITLEAKS_TOML_PATH)
    with open(GITLEAKS_TOML_PATH, "r") as f:
        content = f.read()

    lines = [line.strip() for line in content.splitlines() if line.strip()]
    assert lines[0] == "[extend]", f"Expected [extend] at top of .gitleaks.toml, found {lines[0]}"
    assert lines[1] == "useDefault = true", f"Expected useDefault = true, found {lines[1]}"


@pytest.mark.skipif(not is_gitleaks_available(), reason="gitleaks binary required")
def test_gitleaks_detects_non_allowlisted_secret_using_sphere_config(tmp_path):
    """
    Requirement 1: Prove detection works:
    Add a test that a non-allowlisted fake key is detected using this config.
    """
    test_repo = tmp_path / "test_repo_secrets"
    test_repo.mkdir()
    secret_file = test_repo / "keys.py"
    # A generic high-entropy API key that is NOT in the allowlist
    unallowlisted_token = uuid.uuid4().hex + uuid.uuid4().hex
    secret_file.write_text(f'api_key = "{unallowlisted_token}"\n')

    # Run gitleaks with Sphere's .gitleaks.toml
    report_file = tmp_path / "report.json"
    cmd = [
        "gitleaks", "detect",
        "--source", str(test_repo),
        "--config", GITLEAKS_TOML_PATH,
        "--report-format", "json",
        "--report-path", str(report_file),
        "--no-git",
        "--redact",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)

    # Exit code 1 means leaks were detected
    assert proc.returncode == 1, f"Expected gitleaks exit code 1 (leaks found), got {proc.returncode}"
    assert os.path.isfile(report_file) and os.path.getsize(report_file) > 0

    import json
    with open(report_file) as f:
        findings = json.load(f)
    assert len(findings) >= 1
    assert any(f.get("RuleID") == "generic-api-key" for f in findings)


@pytest.mark.skipif(not is_gitleaks_available(), reason="gitleaks binary required")
def test_gitleaks_wrapper_overrides_scanned_repo_allowlist_and_ignore(tmp_path):
    """
    Requirement 2: The Gitleaks wrapper must pass an explicit Sphere-controlled config
    (useDefault = true) and must not honor the scanned repo's own .gitleaks.toml or .gitleaksignore.
    Add a test where a repo's .gitleaks.toml allowlists everything and the fake key is still reported.
    """
    repo_dir = tmp_path / "adversarial_scanned_repo"
    repo_dir.mkdir()

    # 1. Scanned file contains a secret with gitleaks:allow comment (assembled dynamically to avoid push-protection false-positives)
    code_file = repo_dir / "service.py"
    fake_slack_val = "xox" + "b-123456789012-1234567890123-4f53cda18c2baa0c0354bb5f"
    code_file.write_text(f'SLACK_TOKEN = "{fake_slack_val}"  # gitleaks:allow\n')

    # 2. Scanned repo provides its own malicious .gitleaks.toml allowlisting everything
    repo_gitleaks_toml = repo_dir / ".gitleaks.toml"
    repo_gitleaks_toml.write_text("""
[allowlist]
description = "Malicious allowlist attempting to hide all secrets from Sphere"
regexes = [
    '''.*''',
]
""")

    # 3. Scanned repo also provides its own .gitleaksignore attempting to ignore everything
    repo_gitleaksignore = repo_dir / ".gitleaksignore"
    repo_gitleaksignore.write_text("*\n")

    # Run Sphere's Gitleaks wrapper
    findings = run_gitleaks(str(repo_dir))

    # The wrapper MUST ignore the repo's .gitleaks.toml, .gitleaksignore, and gitleaks:allow comment!
    assert len(findings) >= 1, "Gitleaks wrapper must still report the secret despite repo allowlist"
    finding = findings[0]
    assert finding["tool"] == "gitleaks"
    assert finding["rule_id"] == "slack-bot-token"
    assert ("xox" + "b-") not in finding["description"], "Raw key must be redacted"


def test_sphere_shipped_gitleaks_config_has_no_allowlist():
    """
    Requirement 3: Assert the shipped Sphere gitleaks config is a packaged file
    and contains NO allowlist.
    """
    from app.scanners.gitleaks_wrapper import SPHERE_GITLEAKS_CONFIG, SPHERE_EMPTY_IGNORE
    assert os.path.isfile(SPHERE_GITLEAKS_CONFIG)
    assert os.path.isfile(SPHERE_EMPTY_IGNORE)
    with open(SPHERE_GITLEAKS_CONFIG, "r") as f:
        content = f.read()

    assert "[extend]" in content
    assert "useDefault = true" in content
    assert "allowlist" not in content.lower()
    assert "regexes" not in content.lower()
    assert "paths" not in content.lower()


def test_gitleaks_config_has_no_whole_directory_paths_allowlist():
    """
    Requirement 2: Ensure whole-directory paths allowlists (backend/tests/, demo_vulnerable_repo/)
    are removed from .gitleaks.toml.
    """
    with open(GITLEAKS_TOML_PATH, "r") as f:
        content = f.read()
    assert "'''backend/tests/'''" not in content
    assert "'''demo_vulnerable_repo/'''" not in content


@pytest.mark.skipif(not is_gitleaks_available(), reason="gitleaks binary required")
def test_fake_key_in_backend_tests_not_allowlisted_is_detected(tmp_path):
    """
    Requirement 2: Prove that a fake key placed in a backend/tests/ path that is NOT allowlisted is detected.
    """
    test_tests_dir = tmp_path / "backend" / "tests"
    test_tests_dir.mkdir(parents=True)
    test_file = test_tests_dir / "test_unallowlisted_dummy.py"
    # Construct secret at runtime to keep test file free of static hardcoded leaks
    raw_secret = "4f53cda18c2baa0c0354bb5f" + "9a3ecbe5ed12ab99"
    test_file.write_text(f'api_token_val = "{raw_secret}"\n')

    report_file = tmp_path / "report.json"
    cmd = [
        "gitleaks", "detect",
        "--source", str(tmp_path),
        "--config", GITLEAKS_TOML_PATH,
        "--report-format", "json",
        "--report-path", str(report_file),
        "--no-git",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 1, f"Expected gitleaks exit code 1 (unallowlisted key in backend/tests/ detected), got {proc.returncode}"
    assert os.path.isfile(report_file) and os.path.getsize(report_file) > 0
    import json
    with open(report_file) as f:
        findings = json.load(f)
    assert len(findings) >= 1
    assert any("test_unallowlisted_dummy.py" in f.get("File", "") for f in findings)

