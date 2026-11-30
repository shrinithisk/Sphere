import os
import sys
import pytest
from app.verifier.subprocess_runner import safe_subprocess_run, get_scrubbed_env, SENSITIVE_ENV_KEYS


def test_gemini_api_key_not_visible_to_child_processes():
    # Requirement B8 & 6: Extend env test to GROQ_API_KEY and the JWT secret
    os.environ["GEMINI_API_KEY"] = "super-secret-gemini-key-9999"
    os.environ["GROQ_API_KEY"] = "super-secret-groq-key-8888"
    os.environ["JWT_SECRET_KEY"] = "secret-jwt-token-signing-key"
    os.environ["GITHUB_TOKEN"] = "ghp_leakedtoken12345"
    os.environ["DATABASE_URL"] = "postgres://user:pass@db.example.com/dbname"

    try:
        # Run a child process executing python and querying os.environ
        python_bin = sys.executable
        code, stdout, stderr = safe_subprocess_run(
            [python_bin, "-c", "import os; print('GEMINI=' + str(os.environ.get('GEMINI_API_KEY'))); print('GROQ=' + str(os.environ.get('GROQ_API_KEY'))); print('JWT=' + str(os.environ.get('JWT_SECRET_KEY'))); print('GITHUB=' + str(os.environ.get('GITHUB_TOKEN'))); print('DB=' + str(os.environ.get('DATABASE_URL')) )"],
        )

        assert code == 0
        assert "GEMINI=None" in stdout
        assert "GROQ=None" in stdout
        assert "JWT=None" in stdout
        assert "GITHUB=None" in stdout
        assert "DB=None" in stdout
        assert "super-secret-gemini-key" not in stdout
        assert "super-secret-groq-key" not in stdout
        assert "secret-jwt-token-signing-key" not in stdout
        assert "ghp_leakedtoken" not in stdout
    finally:
        os.environ.pop("GEMINI_API_KEY", None)
        os.environ.pop("GROQ_API_KEY", None)
        os.environ.pop("JWT_SECRET_KEY", None)
        os.environ.pop("GITHUB_TOKEN", None)
        os.environ.pop("DATABASE_URL", None)


def test_scrubbed_env_npm_clean_isolation():
    # Requirement: clean config that ignores repo's and user's .npmrc
    # Created via mkdtemp with 0700 dir and 0600 file permissions (not shared fixed names)
    env = get_scrubbed_env()
    userconfig = env.get("npm_config_userconfig")
    globalconfig = env.get("npm_config_globalconfig")
    assert userconfig is not None and os.path.isfile(userconfig)
    assert globalconfig is not None and os.path.isfile(globalconfig)
    assert userconfig != globalconfig, "userconfig and globalconfig must be distinct empty files to prevent double-loading error in npm"
    assert os.path.getsize(userconfig) == 0, "userconfig must point to an empty file"
    assert os.path.getsize(globalconfig) == 0, "globalconfig must point to an empty file"

    # Verify 0600 permissions on files
    user_stat = os.stat(userconfig)
    global_stat = os.stat(globalconfig)
    assert (user_stat.st_mode & 0o777) == 0o600, f"Expected 0600 file permissions, got {oct(user_stat.st_mode)}"
    assert (global_stat.st_mode & 0o777) == 0o600, f"Expected 0600 file permissions, got {oct(global_stat.st_mode)}"

    # Verify enclosing directory was created via mkdtemp with 0700 permissions
    parent_dir = os.path.dirname(userconfig)
    assert "sphere_npm_iso_" in parent_dir
    parent_stat = os.stat(parent_dir)
    assert (parent_stat.st_mode & 0o777) == 0o700, f"Expected 0700 dir permissions, got {oct(parent_stat.st_mode)}"

    assert env.get("GIT_TERMINAL_PROMPT") == "0"
    assert env.get("CI") == "1"

    # Verify no sensitive keys present
    for key in SENSITIVE_ENV_KEYS:
        assert key not in env


def test_empty_npmrc_recreated_if_either_file_missing():
    # Requirement 4: re-create the empty config files if either file is missing,
    # not only if the directory is missing.
    from app.verifier.subprocess_runner import get_empty_npmrc_paths

    user_path, global_path = get_empty_npmrc_paths()
    assert os.path.isfile(user_path)
    assert os.path.isfile(global_path)

    # 1. Delete userconfig file specifically
    os.remove(user_path)
    assert not os.path.isfile(user_path)

    # Calling get_empty_npmrc_paths must re-create user_path with 0600
    new_user, new_global = get_empty_npmrc_paths()
    assert os.path.isfile(new_user)
    assert os.path.getsize(new_user) == 0
    assert (os.stat(new_user).st_mode & 0o777) == 0o600

    # 2. Delete globalconfig file specifically
    os.remove(global_path)
    assert not os.path.isfile(global_path)

    # Calling get_empty_npmrc_paths must re-create global_path with 0600
    new_user2, new_global2 = get_empty_npmrc_paths()
    assert os.path.isfile(new_global2)
    assert os.path.getsize(new_global2) == 0
    assert (os.stat(new_global2).st_mode & 0o777) == 0o600


def test_subprocess_timeout():
    # Requirement B8: Timeout handling
    python_bin = sys.executable
    code, stdout, stderr = safe_subprocess_run(
        [python_bin, "-c", "import time; time.sleep(5)"],
        timeout=1,
    )
    assert code == -1
    assert "timed out" in stderr.lower()


def test_subprocess_output_cap():
    # Requirement B8: Output capping
    python_bin = sys.executable
    code, stdout, stderr = safe_subprocess_run(
        [python_bin, "-c", "print('X' * 5000)"],
        max_bytes=100,
    )
    assert code == 0
    assert len(stdout) == 100
