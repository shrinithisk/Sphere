from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional, Set


_TAINT_SOURCES = (
    "request.",
    "req.",
    "input(",
    "sys.argv",
    "os.environ",
    "params",
    "query",
    "form",
    "json",
    "args",
)


def _collect_imported_packages(repo_path: str) -> Set[str]:
    imported: Set[str] = set()
    if not repo_path or not os.path.isdir(repo_path):
        return imported

    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__") and not d.startswith("venv")]
        for fname in files:
            if not fname.endswith((".py", ".js", ".ts", ".jsx", ".tsx")):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fp:
                    text = fp.read()
            except Exception:
                continue

            for m in re.findall(r'^\s*(?:import|from)\s+([a-zA-Z0-9_\-]+)', text, re.MULTILINE):
                imported.add(m.lower().replace("-", "_"))
            for m in re.findall(r'(?:require|from)\s*\(?[\'"]([a-zA-Z0-9_@/\-]+)[\'"]', text):
                pkg = m.split("/")[0].lstrip("@").lower().replace("-", "_")
                imported.add(pkg)
    return imported


def classify_finding_reachability(
    finding: Dict[str, Any],
    imported_packages: Optional[Set[str]] = None,
) -> Dict[str, str]:
    """
    Classifies whether a vulnerability finding is reachable in production code:
    - Dependency (OSV) findings: checks if the package is actually imported/required.
    - SAST findings: checks for tainted user-input sources or entrypoint handlers.
    """
    tool = str(finding.get("tool") or "").lower()
    snippet = str(finding.get("code_snippet") or finding.get("original_block") or "").lower()
    fpath = str(finding.get("file") or "").lower()

    parts = fpath.split("/")
    base = parts[-1] if parts else ""
    if "test" in parts or "tests" in parts or base.startswith("test_") or "/tests/" in fpath:
        return {
            "reachability": "unreachable",
            "reachable_reason": "Located in test directory/file; not executed in production.",
        }

    if tool == "osv":
        pkg = str(finding.get("package") or finding.get("cve") or "").lower().replace("-", "_")
        if not pkg and finding.get("description"):
            m = re.search(r'package\s+\*\*([^*]+)\*\*', str(finding.get("description")))
            if m:
                pkg = m.group(1).lower().replace("-", "_")
        if imported_packages is not None and len(imported_packages) > 0 and pkg:
            if pkg in imported_packages:
                return {
                    "reachability": "reachable",
                    "reachable_reason": f"Package `{pkg}` is directly imported in application source.",
                }
            return {
                "reachability": "unreachable",
                "reachable_reason": f"Package `{pkg}` is not directly imported in scanned source files.",
            }
        return {
            "reachability": "unknown",
            "reachable_reason": "Transitive dependency reachability requires full call-graph resolution.",
        }

    if any(src in snippet for src in _TAINT_SOURCES):
        return {
            "reachability": "reachable",
            "reachable_reason": "Tainted user input source detected in vulnerable code path.",
        }

    if tool in ("gitleaks", "hadolint", "actionlint"):
        return {
            "reachability": "reachable",
            "reachable_reason": f"Configuration/secret exposure in `{fpath or 'repository'}` is directly active.",
        }

    return {
        "reachability": "unknown",
        "reachable_reason": "Static pattern detected; no direct user-input source observed in snippet.",
    }
