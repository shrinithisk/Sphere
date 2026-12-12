import base64
import json
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.database import get_db_connection, init_db
from app.auth import create_access_token
from app.verifier.syntax_checker import check_content_static_syntax, looks_like_prose_not_code


@pytest.fixture(scope="module", autouse=True)
def setup_database():
    init_db()


def test_looks_like_prose_blocks_non_code_advice():
    assert looks_like_prose_not_code("Review security policy for this programming language", "app.py") is not None
    assert looks_like_prose_not_code("Remediate SAST flaw (sql-injection)", "app.py") is not None
    assert looks_like_prose_not_code('cursor.execute("SELECT id FROM users WHERE username = ?", (username,))', "app.py") is None


def test_check_content_static_syntax_blocks_python_prose_replacement():
    broken_py = (
        "def login(cursor, username):\n"
        "    Review security policy for this programming language\n"
        "    return cursor.fetchall()\n"
    )
    ok, err = check_content_static_syntax("app.py", broken_py)
    assert ok is False
    assert "SyntaxError" in (err or "")

    valid_py = (
        "def login(cursor, username):\n"
        "    cursor.execute('SELECT id FROM users WHERE username = ?', (username,))\n"
        "    return cursor.fetchall()\n"
    )
    ok_valid, err_valid = check_content_static_syntax("app.py", valid_py)
    assert ok_valid is True
    assert err_valid is None


def test_apply_fix_blocks_prose_patch_before_branch_creation():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("INSERT OR IGNORE INTO users (id, username, password_hash) VALUES (105, 'guard_user', 'hash')")
    report = {
        "findings": [
            {
                "id": "SEMGREP-sqli-app.py-2",
                "tool": "semgrep",
                "rule_id": "python.flask.security.injection.tainted-sql-string",
                "file": "app.py",
                "line": 2,
                "severity": "High",
                "code_snippet": 'query = f"SELECT * FROM users WHERE username = \'{username}\'"',
                "fix_suggestion": "Review security policy for this programming language",
                "description": "SQL string concatenation flaw",
            }
        ],
        "health_scores": {"repo_score": 85, "pipeline_score": None},
    }
    cursor.execute("DELETE FROM scans WHERE id = 995")
    cursor.execute(
        """
        INSERT INTO scans (id, user_id, repo_url, repo_name, status, score, pipeline_score, report_json)
        VALUES (995, 105, 'https://github.com/owner/repo', 'repo', 'Completed', 85, NULL, ?)
        """,
        (json.dumps(report),),
    )
    conn.commit()
    conn.close()

    token = create_access_token({"sub": "guard_user", "user_id": 105})
    client = TestClient(app)

    src_code = (
        "def find_user(cursor, username):\n"
        "    query = f\"SELECT * FROM users WHERE username = '{username}'\"\n"
        "    cursor.execute(query)\n"
    )
    encoded_src = base64.b64encode(src_code.encode("utf-8")).decode("utf-8")

    mock_repo_resp = MagicMock(status_code=200)
    mock_repo_resp.json.return_value = {"default_branch": "main"}

    mock_file_resp = MagicMock(status_code=200)
    mock_file_resp.json.return_value = {"sha": "abc123", "content": encoded_src}

    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.get.side_effect = [mock_repo_resp, mock_file_resp]

    with patch("httpx.Client", return_value=mock_client), patch(
        "app.main.synthesize_code_patch_for_finding", return_value=None
    ):
        resp = client.post(
            "/api/scans/995/apply-fix",
            json={"finding_index": 0},
            headers={"Authorization": f"Bearer {token}", "X-GitHub-Token": "ghp_testpat1234567890"},
        )

    assert resp.status_code == 422
    assert "prose substitution was blocked" in resp.json()["detail"].lower()
    # Confirm zero branch/commit/PR POST calls were made to GitHub
    assert mock_client.post.call_count == 0
    assert mock_client.put.call_count == 0

    # Confirm DB finding stayed unfixed
    conn = get_db_connection()
    saved = json.loads(conn.execute("SELECT report_json FROM scans WHERE id = 995").fetchone()["report_json"])
    conn.close()
    assert saved["findings"][0].get("fixed") is not True


def test_apply_fix_auto_heals_broken_cached_patch_via_llm():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("INSERT OR IGNORE INTO users (id, username, password_hash) VALUES (106, 'heal_user', 'hash')")
    report = {
        "findings": [
            {
                "id": "SEMGREP-sqli-app.py-2",
                "tool": "semgrep",
                "rule_id": "python.flask.security.injection.tainted-sql-string",
                "file": "app.py",
                "line": 2,
                "severity": "High",
                "original_block": 'query = f"SELECT * FROM users WHERE username = \'{username}\'"\n    cursor.execute(query)',
                # Broken cached patch (unclosed parenthesis syntax error)
                "patched_block": 'cursor.execute("SELECT * FROM users WHERE username = ?", (username,)',
                "description": "SQL string concatenation flaw",
                "draft_pr_only": True,
            }
        ],
        "health_scores": {"repo_score": 85, "pipeline_score": None},
    }
    cursor.execute("DELETE FROM scans WHERE id = 996")
    cursor.execute(
        """
        INSERT INTO scans (id, user_id, repo_url, repo_name, status, score, pipeline_score, report_json)
        VALUES (996, 106, 'https://github.com/owner/repo', 'repo', 'Completed', 85, NULL, ?)
        """,
        (json.dumps(report),),
    )
    conn.commit()
    conn.close()

    token = create_access_token({"sub": "heal_user", "user_id": 106})
    client = TestClient(app)

    src_code = (
        "def find_user(cursor, username):\n"
        "    query = f\"SELECT * FROM users WHERE username = '{username}'\"\n"
        "    cursor.execute(query)\n"
    )
    encoded_src = base64.b64encode(src_code.encode("utf-8")).decode("utf-8")

    mock_repo_resp = MagicMock(status_code=200)
    mock_repo_resp.json.return_value = {"default_branch": "main"}

    mock_file_resp = MagicMock(status_code=200)
    mock_file_resp.json.return_value = {"sha": "abc123", "content": encoded_src}

    mock_ref_resp = MagicMock(status_code=200)
    mock_ref_resp.json.return_value = {"object": {"sha": "baseheadsha"}}

    mock_create_branch = MagicMock(status_code=201)
    mock_create_pr = MagicMock(status_code=201)
    mock_create_pr.json.return_value = {"html_url": "https://github.com/owner/repo/pull/7", "number": 7}

    mock_put_resp = MagicMock(status_code=201)

    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.get.side_effect = [mock_repo_resp, mock_file_resp, mock_ref_resp]
    mock_client.post.side_effect = [mock_create_branch, mock_create_pr]
    mock_client.put.return_value = mock_put_resp

    healed_fix = {
        "original": 'query = f"SELECT * FROM users WHERE username = \'{username}\'"\n    cursor.execute(query)',
        "patched": 'cursor.execute("SELECT * FROM users WHERE username = ?", (username,))',
        "explanation": "Use parameterized SQL query execution.",
    }

    with patch("httpx.Client", return_value=mock_client), patch(
        "app.main.synthesize_code_patch_for_finding", return_value=healed_fix
    ) as synth_mock:
        resp = client.post(
            "/api/scans/996/apply-fix",
            json={"finding_index": 0},
            headers={"Authorization": f"Bearer {token}", "X-GitHub-Token": "ghp_testpat1234567890"},
        )

    assert resp.status_code == 200
    assert synth_mock.called
    body = resp.json()
    assert body["findings"][0]["fixed"] is True
    assert body["findings"][0]["pr_number"] == 7
    assert '(username,))' in body["findings"][0]["patched_block"]
