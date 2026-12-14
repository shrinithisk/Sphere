from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional


def _detect_test_command(repo_dir: str) -> Optional[List[str]]:
    if os.path.isfile(os.path.join(repo_dir, "pytest.ini")) or os.path.isdir(os.path.join(repo_dir, "tests")):
        return ["pytest", "-q"]
    if os.path.isfile(os.path.join(repo_dir, "package.json")):
        return ["npm", "test", "--", "--watchAll=false"]
    if os.path.isfile(os.path.join(repo_dir, "go.mod")):
        return ["go", "test", "./..."]
    return None


def _docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        res = subprocess.run(["docker", "info"], capture_output=True, timeout=3)
        return res.returncode == 0
    except Exception:
        return False


def run_ephemeral_sandbox(
    repo_dir: str,
    rel_file: str,
    patched_content: str,
    timeout_seconds: int = 30,
) -> Dict[str, Any]:
    """
    Executes the repository's actual test suite inside a disposable, isolated
    sandbox (Docker with `--network=none --cpus=1 --memory=512m` when available,
    or a stripped-env temporary directory subprocess fallback).
    """
    if not repo_dir or not os.path.isdir(repo_dir):
        return {
            "executed": False,
            "passed": None,
            "sandbox_mode": "none",
            "detail": "Repository workspace not available on disk for sandbox execution.",
        }

    with tempfile.TemporaryDirectory(prefix="sphere_sandbox_") as tmp_dir:
        work_dir = os.path.join(tmp_dir, "repo")
        shutil.copytree(repo_dir, work_dir, ignore=shutil.ignore_patterns(".git", "node_modules", "venv*", "__pycache__"))

        target_path = os.path.realpath(os.path.join(work_dir, rel_file.lstrip("/")))
        if not target_path.startswith(os.path.realpath(work_dir) + os.sep):
            return {
                "executed": False,
                "passed": False,
                "sandbox_mode": "blocked",
                "detail": "Path traversal blocked in sandbox.",
            }
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        with open(target_path, "w", encoding="utf-8") as fp:
            fp.write(patched_content)

        cmd = _detect_test_command(work_dir)
        if not cmd:
            return {
                "executed": False,
                "passed": None,
                "sandbox_mode": "none",
                "detail": "No test runner (pytest, npm test, go test) detected in repository.",
            }

        if _docker_available():
            image = "python:3.11-slim" if cmd[0] == "pytest" else "node:20-alpine" if cmd[0] == "npm" else "golang:1.22-alpine"
            docker_cmd = [
                "docker", "run", "--rm",
                "--network=none",
                "--cpus=1",
                "--memory=512m",
                "--pids-limit=64",
                "-v", f"{work_dir}:/workspace:rw",
                "-w", "/workspace",
                image,
                *cmd,
            ]
            try:
                proc = subprocess.run(docker_cmd, capture_output=True, text=True, timeout=timeout_seconds)
                return {
                    "executed": True,
                    "passed": proc.returncode == 0,
                    "sandbox_mode": "docker",
                    "command": " ".join(cmd),
                    "detail": (proc.stdout + "\n" + proc.stderr).strip()[-600:] or f"Exit code {proc.returncode}",
                }
            except subprocess.TimeoutExpired:
                return {
                    "executed": True,
                    "passed": False,
                    "sandbox_mode": "docker",
                    "command": " ".join(cmd),
                    "detail": f"Sandbox test execution timed out after {timeout_seconds}s.",
                }

        # Stripped-env isolated subprocess fallback
        sub_cmd = [sys.executable, "-m", "pytest", "-q"] if cmd[0] == "pytest" else cmd
        safe_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp_dir}
        try:
            proc = subprocess.run(sub_cmd, cwd=work_dir, env=safe_env, capture_output=True, text=True, timeout=timeout_seconds)
            return {
                "executed": True,
                "passed": proc.returncode == 0,
                "sandbox_mode": "isolated_subprocess",
                "command": " ".join(cmd),
                "detail": (proc.stdout + "\n" + proc.stderr).strip()[-600:] or f"Exit code {proc.returncode}",
            }
        except FileNotFoundError:
            return {
                "executed": False,
                "passed": None,
                "sandbox_mode": "none",
                "detail": f"Test runner `{cmd[0]}` not installed on host.",
            }
        except subprocess.TimeoutExpired:
            return {
                "executed": True,
                "passed": False,
                "sandbox_mode": "isolated_subprocess",
                "command": " ".join(cmd),
                "detail": f"Sandbox test execution timed out after {timeout_seconds}s.",
            }
