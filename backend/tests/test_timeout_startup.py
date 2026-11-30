import os
import json
import time
import pytest
from unittest.mock import patch, MagicMock

from app.database import init_db, get_db_connection
from app.verifier.runner import VerificationCancelToken, run_verification_loop
from app.planner.schema import UnifiedFinding, Category, FixType, FixClass, FixStatus
from app.planner.planner import FixPlan, PhasePlan
from app.main import cleanup_stale_running_jobs, cleanup_expired_zip_archives, UPLOADS_DIR


@pytest.mark.asyncio
async def test_verification_cancel_token_stops_execution(tmp_path):
    """
    Requirement 2 & Note 3:
    1. Assert fixes after cancellation are never applied to disk.
    2. Assert that nothing is written to the DB after TIMEOUT.
    """
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "file1.py").write_text("x = 1\n")
    (repo_dir / "file2.py").write_text("y = 1\n")
    import git
    r = git.Repo.init(repo_dir)
    r.index.add(["file1.py", "file2.py"])
    r.index.commit("Initial commit")

    cancel_token = VerificationCancelToken()
    cancel_token.cancel()  # Signal cancellation before fixes are executed

    f1 = UnifiedFinding(
        id="FIND-1",
        tool="semgrep",
        rule_id="rule-1",
        file="file1.py",
        category=Category.CODE,
        fix_type=FixType.LINE_REPLACE,
        fix_class=FixClass.AUTO_VERIFIED,
        suggested_fix="Fix x",
        original_block="x = 1\n",
        patched_block="x = 2\n",
    )
    f2 = UnifiedFinding(
        id="FIND-2",
        tool="semgrep",
        rule_id="rule-2",
        file="file2.py",
        category=Category.CODE,
        fix_type=FixType.LINE_REPLACE,
        fix_class=FixClass.AUTO_VERIFIED,
        suggested_fix="Fix y",
        original_block="y = 1\n",
        patched_block="y = 2\n",
    )
    from app.planner.planner import create_fix_plan

    plan = create_fix_plan([f1, f2])

    result = await run_verification_loop(str(repo_dir), plan, cancel_token=cancel_token)
    assert result.status == "CANCELLED"
    assert result.total_applied == 0
    assert result.verification_label == "UNVERIFIED"

    # Assert fixes after cancellation were NEVER applied to disk
    assert (repo_dir / "file1.py").read_text() == "x = 1\n"
    assert (repo_dir / "file2.py").read_text() == "y = 1\n"

    # Part 2: Assert nothing is written to the DB after TIMEOUT
    from app.main import run_scan_verification_background
    db_file = tmp_path / "test_timeout.db"
    init_db(str(db_file))

    conn = get_db_connection(str(db_file))
    cursor = conn.cursor()
    cursor.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", ("tuser", "thash"))
    uid = cursor.lastrowid

    timeout_state = {
        "status": "TIMEOUT",
        "verification_label": "UNVERIFIED",
        "message": "Verification timed out after 300s.",
    }
    cursor.execute("""
        INSERT INTO scans (user_id, repo_url, repo_name, status, report_json, verification_json)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        uid,
        "https://github.com/test/repo",
        "repo",
        "Completed",
        json.dumps({"findings": [f1.model_dump(), f2.model_dump()]}),
        json.dumps(timeout_state),
    ))
    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()

    # When the worker thread finishes, it checks the DB or cancel token
    scan_row = {
        "id": scan_id,
        "user_id": uid,
        "repo_url": "https://github.com/test/repo",
        "repo_name": "repo",
        "commit_sha": None,
        "report_json": json.dumps({"findings": [f1.model_dump(), f2.model_dump()]}),
        "source_type": "github",
    }

    # Mock git clone and verification runner to simulate delayed finish after timeout
    mock_result = MagicMock()
    mock_result.status = "COMPLETED"
    mock_result.verification_label = "STATIC-VERIFIED (tests not run)"
    mock_result.total_applied = 2
    mock_result.total_reverted = 0
    mock_result.commit_count = 2
    mock_result.unified_diff = "diff --git"
    mock_result.applied_fixes = [f1, f2]
    mock_result.reverted_fixes = []
    mock_result.manual_only_fixes = []
    mock_result.major_bump_fixes = []
    mock_result.logs = ["applied"]

    def mock_worker(target_path, plan_obj, deadline=None, cancel_token=None):
        # Simulate that while worker was executing, a timeout occurred and marked DB as TIMEOUT
        c = get_db_connection(str(db_file))
        c.cursor().execute("UPDATE scans SET verification_json = ? WHERE id = ?", (json.dumps(timeout_state), scan_id))
        c.commit()
        c.close()
        if cancel_token:
            cancel_token.cancel()
        return mock_result

    with patch("app.main.get_db_connection", side_effect=lambda: get_db_connection(str(db_file))):
        with patch("app.main.clone_repo_with_timeout"):
            with patch("app.main._execute_verification_in_worker", side_effect=mock_worker):
                await run_scan_verification_background(scan_id, scan_row, uid)

    # Assert that DB still contains TIMEOUT, never overwritten by delayed thread
    conn = get_db_connection(str(db_file))
    cursor = conn.cursor()
    cursor.execute("SELECT verification_json FROM scans WHERE id = ?", (scan_id,))
    final_row = cursor.fetchone()
    conn.close()

    final_v = json.loads(final_row["verification_json"])
    assert final_v["status"] == "TIMEOUT", "DB verification_json must NOT be overwritten after TIMEOUT"
    assert "Verification timed out" in final_v["message"]



def test_startup_marks_stale_running_jobs_interrupted(tmp_path):
    """
    Requirement 2: On startup, mark any stale RUNNING rows as FAILED (interrupted)
    so Render restart mid-run does not leave orphaned RUNNING records.
    """
    db_file = tmp_path / "test_startup.db"
    init_db(str(db_file))

    conn = get_db_connection(str(db_file))
    cursor = conn.cursor()
    cursor.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", ("testuser", "hash"))
    user_id = cursor.lastrowid

    # Insert a scan stuck in RUNNING
    cursor.execute("""
        INSERT INTO scans (user_id, repo_url, repo_name, status, verification_json)
        VALUES (?, ?, ?, ?, ?)
    """, (
        user_id,
        "https://github.com/test/repo",
        "repo",
        "RUNNING",
        json.dumps({"status": "RUNNING", "verification_label": "UNVERIFIED", "message": "In progress"}),
    ))
    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()

    # Run startup cleanup
    cleanup_stale_running_jobs(str(db_file))

    # Verify rows were marked as FAILED (interrupted)
    conn = get_db_connection(str(db_file))
    cursor = conn.cursor()
    cursor.execute("SELECT status, verification_json FROM scans WHERE id = ?", (scan_id,))
    row = cursor.fetchone()
    conn.close()

    assert row["status"] == "FAILED (interrupted)"
    v_data = json.loads(row["verification_json"])
    assert v_data["status"] == "FAILED (interrupted)"
    assert "interrupted by backend server restart" in v_data["message"]


def test_cleanup_expired_zip_archives(tmp_path, monkeypatch):
    """
    Requirement 6: Retention limit for ZIP scans (delete after 24h).
    """
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    monkeypatch.setattr("app.main.UPLOADS_DIR", str(uploads))

    # 1. Old zip (48 hours ago)
    old_zip = uploads / "scan_1.zip"
    old_zip.write_text("dummy zip content")
    old_time = time.time() - (48 * 3600)
    os.utime(old_zip, (old_time, old_time))

    # 2. Fresh zip (1 hour ago)
    fresh_zip = uploads / "scan_2.zip"
    fresh_zip.write_text("fresh zip content")

    # Run cleanup with 24h retention
    cleanup_expired_zip_archives(max_age_hours=24)

    assert not old_zip.exists(), "Old zip (>24h) should have been pruned."
    assert fresh_zip.exists(), "Fresh zip (<24h) must be preserved."


def test_clone_repo_with_timeout_terminates_child_and_cleans_dir_on_fake_git(tmp_path, monkeypatch):
    """
    Requirement 1: Clone timeout replaces GitPython kill_after_timeout.
    Creates a fake `git` executable on PATH that creates a partial directory and sleeps.
    Asserts clone_repo_with_timeout returns within timeout + 2s with the child gone and the directory cleaned.
    """
    import stat
    from fastapi import HTTPException
    from app.main import clone_repo_with_timeout

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_git = fake_bin / "git"
    pid_file = tmp_path / "fake_git.pid"

    # The fake git writes its PID, creates partial clone dir, and sleeps
    fake_git.write_text(f"""#!/bin/bash
echo $$ > "{pid_file}"
TARGET_DIR="${{@: -1}}"
mkdir -p "$TARGET_DIR"
touch "$TARGET_DIR/partial_file.txt"
exec sleep 30
""")
    fake_git.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)

    monkeypatch.setenv("PATH", f"{fake_bin}:{os.environ.get('PATH', '')}")

    clone_target = tmp_path / "partial_clone_target"
    timeout_sec = 1.0

    t0 = time.time()
    with pytest.raises(HTTPException) as exc_info:
        clone_repo_with_timeout(
            "https://github.com/example/repo.git",
            str(clone_target),
            env=os.environ.copy(),
            timeout=timeout_sec,
        )
    elapsed = time.time() - t0

    assert exc_info.value.status_code == 504
    assert "Repository clone timed out" in exc_info.value.detail

    # Must return within timeout + 2.0s
    assert elapsed <= timeout_sec + 2.0, f"Expected return within {timeout_sec + 2.0}s, took {elapsed:.2f}s"

    # Directory must be cleaned
    assert not clone_target.exists(), "Partial clone directory was not deleted after timeout"

    # Child process must be gone
    assert pid_file.exists(), "Fake git process never started"
    child_pid = int(pid_file.read_text().strip())
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def test_clone_repo_bounds_total_time_across_attempts(tmp_path, monkeypatch):
    """
    Item D.2: Verify clone_repo_with_timeout strictly bounds TOTAL duration across retry attempts.
    Simulates a fake git executable that runs for 0.4s and fails on attempt 1.
    With a total timeout of 0.6s and max_attempts=3, attempt 2 only receives remaining time (~0.2s)
    and the total operation must abort within timeout + 1.5s.
    """
    import stat
    from fastapi import HTTPException
    from app.main import clone_repo_with_timeout

    fake_bin = tmp_path / "bin2"
    fake_bin.mkdir()
    fake_git = fake_bin / "git"

    # Fake git script that sleeps for 0.4s then exits with error code 1
    fake_git.write_text("""#!/bin/bash
sleep 0.4
exit 1
""")
    fake_git.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
    monkeypatch.setenv("PATH", f"{fake_bin}:{os.environ.get('PATH', '')}")

    clone_target = tmp_path / "bounded_clone_target"
    total_timeout = 0.6

    t0 = time.time()
    with pytest.raises(HTTPException) as exc_info:
        clone_repo_with_timeout(
            "https://github.com/example/repo.git",
            str(clone_target),
            env=os.environ.copy(),
            timeout=total_timeout,
            max_attempts=3,
        )
    elapsed = time.time() - t0

    # Total duration must not exceed total_timeout + 1.5s
    assert elapsed <= total_timeout + 1.5, f"Total clone duration across attempts ({elapsed:.2f}s) exceeded bound"
    assert exc_info.value.status_code in (504, 400)
    assert not clone_target.exists()

