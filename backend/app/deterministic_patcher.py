import os
import re
from typing import Any, Dict, List, Optional, Tuple
from app.verifier.syntax_checker import check_content_static_syntax

# Verified immutable GitHub Action commit SHAs
VERIFIED_ACTION_SHAS = {
    "actions/checkout": ("34e114876b0b11c390a56381ad16ebd13914f8d5", "v4"),
    "actions/setup-python": ("a26af69be951a213d495a4c3e4e4022e16d87065", "v5"),
    "actions/setup-node": ("49933ea5288caeca8642d1e84afbd3f7d6820020", "v4"),
    "actions/cache": ("0057852bfaa89a56745cba8c7296529d2fc39830", "v4"),
    "gitleaks/gitleaks-action": ("ff98106e4c7b2bc287b24eaf42907196329070c7", "v2"),
    "zricethezav/gitleaks-action": ("ff98106e4c7b2bc287b24eaf42907196329070c7", "v2"),
    "semgrep/semgrep-action": ("713efdd345f3035192eaa63f56867b88e63e4e5d", "v1"),
    "returntocorp/semgrep-action": ("713efdd345f3035192eaa63f56867b88e63e4e5d", "v1"),
}

PINNED_DOCKER_TAGS = {
    "python": "3.11-slim",
    "node": "20-alpine",
    "ubuntu": "22.04",
    "debian": "bookworm-slim",
    "alpine": "3.19",
    "golang": "1.22-alpine",
    "nginx": "1.27-alpine",
    "redis": "7-alpine",
    "postgres": "16-alpine",
}


def _detect_sql_placeholder(file_content: str) -> str:
    """Chooses %s for MySQL/Postgres drivers and ? for sqlite3/standard DB-API."""
    lower = file_content.lower()
    if any(driver in lower for driver in ("psycopg2", "pymysql", "mysql.connector", "MySQLdb".lower())):
        return "%s"
    return "?"


def _parameterize_fstring_sql(fstring_body: str, placeholder: str) -> Optional[Tuple[str, List[str]]]:
    """
    Converts an interpolated SQL string like:
      SELECT id FROM users WHERE username = '{username}'
    into:
      ("SELECT id FROM users WHERE username = ?", ["username"])
    Returns None if interpolation expressions are unsafe or malformed.
    """
    vars_found: List[str] = []

    def _sub_expr(match: re.Match) -> str:
        expr = match.group(1).strip()
        if not expr:
            raise ValueError("Empty expression")
        vars_found.append(expr)
        return placeholder

    # Handle quoted placeholders `'{var}'` or `"{var}"` cleanly so quotes are removed
    pattern = re.compile(r"""['"]?\{([^{}]+)\}['"]?""")
    if not pattern.search(fstring_body):
        return None
    try:
        param_sql = pattern.sub(_sub_expr, fstring_body)
    except ValueError:
        return None
    return param_sql, vars_found


def _patch_python_sql_injection(
    lines: List[str],
    target_idx: int,
    file_content: str,
) -> Optional[Tuple[str, str, str]]:
    """
    Detects f-string SQL assignment + cursor.execute(query) pairs or inline execute(f"...")
    within a tight window around target_idx and converts them into parameterized SQL calls.
    """
    placeholder = _detect_sql_placeholder(file_content)
    search_start = max(0, target_idx - 2)
    search_end = min(len(lines), target_idx + 10)

    # 1. Paired pattern: `var = f"...{x}..."` followed by `<cursor>.execute(var)`
    assign_re = re.compile(r'^([ \t]*)([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*f(["\'])(.+)\3\s*(?:#.*)?$')
    for i in range(search_start, search_end):
        m_assign = assign_re.match(lines[i])
        if not m_assign:
            continue
        indent, var_name, _, sql_body = m_assign.groups()
        parsed = _parameterize_fstring_sql(sql_body, placeholder)
        if not parsed:
            continue
        param_sql, args = parsed
        args_tuple = f"({args[0]},)" if len(args) == 1 else f"({', '.join(args)})"

        exec_re = re.compile(rf'^([ \t]*)([a-zA-Z_][a-zA-Z0-9_\.]*)\.execute\(\s*{re.escape(var_name)}\s*\)\s*(?:#.*)?$')
        for j in range(i + 1, min(len(lines), i + 6)):
            m_exec = exec_re.match(lines[j])
            if m_exec:
                exec_indent, cursor_obj = m_exec.groups()
                orig_block = "".join(lines[i : j + 1]).rstrip("\n")
                # Preserve any intermediate non-empty lines between assignment and execute
                middle = "".join(lines[i + 1 : j])
                quote = '"' if '"' not in param_sql else "'"
                patched_call = f"{exec_indent}{cursor_obj}.execute({quote}{param_sql}{quote}, {args_tuple})"
                patched_block = f"{middle}{patched_call}"
                return (
                    orig_block,
                    patched_block,
                    f"Replaced f-string SQL construction with parameterized `{cursor_obj}.execute(..., {args_tuple})` to prevent SQL injection.",
                )

    # 2. Inline pattern: `<cursor>.execute(f"...{x}...")`
    inline_re = re.compile(r'^([ \t]*)([a-zA-Z_][a-zA-Z0-9_\.]*)\.execute\(\s*f(["\'])(.+)\3\s*\)\s*(?:#.*)?$')
    for i in range(search_start, search_end):
        m_inline = inline_re.match(lines[i])
        if not m_inline:
            continue
        indent, cursor_obj, _, sql_body = m_inline.groups()
        parsed = _parameterize_fstring_sql(sql_body, placeholder)
        if not parsed:
            continue
        param_sql, args = parsed
        args_tuple = f"({args[0]},)" if len(args) == 1 else f"({', '.join(args)})"
        quote = '"' if '"' not in param_sql else "'"
        orig_block = lines[i].rstrip("\n")
        patched_block = f"{indent}{cursor_obj}.execute({quote}{param_sql}{quote}, {args_tuple})"
        return (
            orig_block,
            patched_block,
            f"Converted inline formatted query to parameterized `{cursor_obj}.execute(..., {args_tuple})`.",
        )

    return None


def _patch_python_finding(
    finding: Dict[str, Any],
    file_content: str,
) -> Optional[Dict[str, str]]:
    lines = file_content.splitlines(keepends=True)
    if not lines:
        return None

    line_num = max(1, min(len(lines), int(finding.get("line") or 1)))
    idx = line_num - 1
    target_line = lines[idx].rstrip("\n")
    rule_id = str(finding.get("rule_id") or finding.get("id") or "").lower()
    desc = str(finding.get("description") or "").lower()

    # 1. SQL injection rules (covers source taint line, query build line, and execute sink line)
    if any(k in rule_id or k in desc for k in ("sql", "tainted-sql", "formatted-sql")):
        sql_res = _patch_python_sql_injection(lines, idx, file_content)
        if sql_res:
            return {"original": sql_res[0], "patched": sql_res[1], "explanation": sql_res[2]}

    # 2. Flask/App binding to all interfaces (0.0.0.0)
    if "bad_host" in rule_id or "bind-to-all" in rule_id or "0.0.0.0" in target_line:
        if "0.0.0.0" in target_line:
            patched_line = target_line.replace("'0.0.0.0'", "'127.0.0.1'").replace('"0.0.0.0"', '"127.0.0.1"')
            if patched_line != target_line:
                return {
                    "original": target_line,
                    "patched": patched_line,
                    "explanation": "Bound development server interface to localhost (`127.0.0.1`) instead of all public interfaces (`0.0.0.0`).",
                }

    # 3. Flask debug=True
    if "debug" in rule_id or re.search(r'\bdebug\s*=\s*True\b', target_line):
        patched_line = re.sub(r'\bdebug\s*=\s*True\b', 'debug=False', target_line)
        if patched_line != target_line:
            return {
                "original": target_line,
                "patched": patched_line,
                "explanation": "Disabled `debug=False` in application runtime configuration to prevent interactive debugger exposure.",
            }

    # 4. subprocess shell=True
    if "shell=true" in target_line.lower() or "subprocess" in rule_id:
        patched_line = re.sub(r'\bshell\s*=\s*True\b', 'shell=False', target_line)
        if patched_line != target_line:
            return {
                "original": target_line,
                "patched": patched_line,
                "explanation": "Replaced `shell=True` with `shell=False` to avoid shell command injection.",
            }

    # 5. Unsafe yaml.load(...) -> yaml.safe_load(...)
    if "yaml" in rule_id and "yaml.load(" in target_line:
        patched_line = re.sub(r'yaml\.load\(([^,)]+)(?:,\s*Loader\s*=[^)]+)?\)', r'yaml.safe_load(\1)', target_line)
        if patched_line != target_line:
            return {
                "original": target_line,
                "patched": patched_line,
                "explanation": "Replaced unsafe `yaml.load` with `yaml.safe_load` to prevent arbitrary object deserialization.",
            }

    # 6. verify=False TLS validation bypass
    if "verify=false" in target_line.lower() or "cert" in rule_id:
        patched_line = re.sub(r'\bverify\s*=\s*False\b', 'verify=True', target_line)
        if patched_line != target_line:
            return {
                "original": target_line,
                "patched": patched_line,
                "explanation": "Enabled TLS certificate verification (`verify=True`).",
            }

    # 7. Weak hash functions (md5 / sha1)
    if "md5" in rule_id or "hashlib.md5(" in target_line:
        patched_line = target_line.replace("hashlib.md5(", "hashlib.sha256(")
        if patched_line != target_line:
            return {
                "original": target_line,
                "patched": patched_line,
                "explanation": "Upgraded weak MD5 hash call to SHA-256.",
            }
    if "sha1" in rule_id or "hashlib.sha1(" in target_line:
        patched_line = target_line.replace("hashlib.sha1(", "hashlib.sha256(")
        if patched_line != target_line:
            return {
                "original": target_line,
                "patched": patched_line,
                "explanation": "Upgraded weak SHA-1 hash call to SHA-256.",
            }

    # 8. eval() -> ast.literal_eval() when ast is already imported
    if "eval(" in target_line and "import ast" in file_content:
        patched_line = re.sub(r'\beval\(', 'ast.literal_eval(', target_line)
        if patched_line != target_line:
            return {
                "original": target_line,
                "patched": patched_line,
                "explanation": "Replaced `eval()` with `ast.literal_eval()` to safely evaluate literals.",
            }

    return None


def _patch_dockerfile_finding(
    finding: Dict[str, Any],
    file_content: str,
) -> Optional[Dict[str, str]]:
    lines = file_content.splitlines()
    if not lines:
        return None

    line_num = max(1, min(len(lines), int(finding.get("line") or 1)))
    target_line = lines[line_num - 1]
    rule_id = str(finding.get("rule_id") or finding.get("id") or "").upper()

    # DL3006 / DL3007: Unpinned or :latest base image
    if rule_id in ("DL3006", "DL3007") or target_line.strip().upper().startswith("FROM "):
        m_from = re.match(r'^(\s*FROM\s+(?:--platform=\S+\s+)?)([a-zA-Z0-9_.\-/]+)(?::([^\s]+))?(.*)$', target_line, re.IGNORECASE)
        if m_from:
            prefix, image, tag, suffix = m_from.groups()
            if not tag or tag.lower() == "latest":
                base_img = image.split("/")[-1].lower()
                pinned_tag = PINNED_DOCKER_TAGS.get(base_img, "stable-slim")
                if "/" in image or base_img in PINNED_DOCKER_TAGS:
                    patched_line = f"{prefix}{image}:{pinned_tag}{suffix}"
                    return {
                        "original": target_line,
                        "patched": patched_line,
                        "explanation": f"Pinned mutable base image `{image}:{tag or 'untagged'}` to `{image}:{pinned_tag}` ({rule_id}).",
                    }

    # DL3042 / DL3013: pip install --no-cache-dir
    if rule_id in ("DL3042", "DL3013") or "pip install" in target_line or "pip3 install" in target_line:
        if "--no-cache-dir" not in target_line:
            patched_line = re.sub(r'\b(pip3?\s+install)\b', r'\1 --no-cache-dir', target_line, count=1)
            if patched_line != target_line:
                return {
                    "original": target_line,
                    "patched": patched_line,
                    "explanation": "Added `--no-cache-dir` to `pip install` to keep Docker image layers minimal and clean.",
                }

    # DL3008 / DL3009 / DL3015: apt-get install hardening
    if rule_id in ("DL3008", "DL3009", "DL3015") or "apt-get install" in target_line:
        patched_line = target_line
        if "--no-install-recommends" not in patched_line:
            patched_line = re.sub(r'\b(apt-get\s+install)\b', r'\1 --no-install-recommends', patched_line, count=1)
        if "rm -rf /var/lib/apt/lists" not in patched_line:
            patched_line = f"{patched_line.rstrip()} && rm -rf /var/lib/apt/lists/*"
        if patched_line != target_line:
            return {
                "original": target_line,
                "patched": patched_line,
                "explanation": "Hardened `apt-get install` with `--no-install-recommends` and cleaned apt cache.",
            }

    # DL3018: apk add --no-cache
    if rule_id == "DL3018" or "apk add" in target_line:
        if "--no-cache" not in target_line:
            patched_line = re.sub(r'\b(apk\s+add)\b', r'\1 --no-cache', target_line, count=1)
            if patched_line != target_line:
                return {
                    "original": target_line,
                    "patched": patched_line,
                    "explanation": "Added `--no-cache` to `apk add`.",
                }

    # DL3020: COPY instead of ADD
    if rule_id == "DL3020" or target_line.lstrip().upper().startswith("ADD "):
        patched_line = re.sub(r'^(\s*)ADD\b', r'\1COPY', target_line, count=1, flags=re.IGNORECASE)
        if patched_line != target_line:
            return {
                "original": target_line,
                "patched": patched_line,
                "explanation": "Replaced `ADD` with `COPY` for deterministic local file copies (DL3020).",
            }

    # DL3025: JSON array notation for CMD / ENTRYPOINT
    if rule_id == "DL3025":
        m_cmd = re.match(r'^(\s*)(CMD|ENTRYPOINT)\s+([^\[\n]+)$', target_line.strip(), re.IGNORECASE)
        if m_cmd:
            indent_match = re.match(r'^(\s*)', target_line)
            indent = indent_match.group(1) if indent_match else ""
            _, keyword, args_str = m_cmd.groups()
            tokens = args_str.strip().split()
            if tokens:
                json_arr = ", ".join(f'"{t}"' for t in tokens)
                patched_line = f"{indent}{keyword.upper()} [{json_arr}]"
                return {
                    "original": target_line,
                    "patched": patched_line,
                    "explanation": f"Converted shell-form `{keyword.upper()}` to exec JSON array form (DL3025).",
                }

    return None


def _patch_workflow_finding(
    finding: Dict[str, Any],
    file_content: str,
) -> Optional[Dict[str, str]]:
    lines = file_content.splitlines()
    if not lines:
        return None

    line_num = max(1, min(len(lines), int(finding.get("line") or 1)))
    target_line = lines[line_num - 1]

    # Pin outdated/mutable GitHub Action tags (`uses: owner/repo@tag # ...`) to verified SHAs
    m_uses = re.match(r'^(\s*-?\s*uses:\s*)([a-zA-Z0-9_\-]+/[a-zA-Z0-9_\-]+)@([^\s#]+)(.*)$', target_line)
    if m_uses:
        prefix, action_name, current_ref, trailing = m_uses.groups()
        key = action_name.lower()
        if key in VERIFIED_ACTION_SHAS:
            sha, ver_comment = VERIFIED_ACTION_SHAS[key]
            if current_ref != sha:
                patched_line = f"{prefix}{action_name}@{sha}  # {ver_comment}"
                return {
                    "original": target_line,
                    "patched": patched_line,
                    "explanation": f"Upgraded and pinned `{action_name}@{current_ref}` to verified commit SHA (`{ver_comment}`).",
                }
        elif current_ref in ("v1", "v2", "v3", "main", "master"):
            # Safe minor-major bump for common runner-deprecated v1/v2/v3 GitHub actions
            patched_line = f"{prefix}{action_name}@v4"
            return {
                "original": target_line,
                "patched": patched_line,
                "explanation": f"Upgraded deprecated `{action_name}@{current_ref}` to `@v4`.",
            }

    # Deprecated ::set-output / ::set-env commands
    m_out = re.search(r'echo\s+"::set-output\s+name=([^:]+)::([^"]+)"', target_line)
    if m_out:
        k, v = m_out.groups()
        patched_line = target_line[:m_out.start()] + f'echo "{k}={v}" >> "$GITHUB_OUTPUT"' + target_line[m_out.end():]
        return {
            "original": target_line,
            "patched": patched_line,
            "explanation": "Migrated deprecated `::set-output` syntax to `$GITHUB_OUTPUT`.",
        }

    return None


def deterministic_patch_for_finding(
    finding: Dict[str, Any],
    file_content: str,
) -> Optional[Dict[str, str]]:
    """
    Produces a verified, language-valid code patch without requiring external LLM calls
    for common SAST, Dockerfile, and GitHub Actions security issues.
    Always verifies the patched full file passes check_content_static_syntax before returning.
    """
    if not file_content or not isinstance(finding, dict):
        return None

    file_path = str(finding.get("file") or "").strip()
    tool = str(finding.get("tool") or "").lower()
    lower_path = file_path.lower()

    if tool == "gitleaks" or finding.get("fix_class") == "manual_only":
        return None

    candidate: Optional[Dict[str, str]] = None
    if tool == "semgrep" or lower_path.endswith(".py"):
        candidate = _patch_python_finding(finding, file_content)
    elif tool == "hadolint" or "dockerfile" in os.path.basename(lower_path):
        candidate = _patch_dockerfile_finding(finding, file_content)
    elif tool == "actionlint" or ".github/workflows/" in lower_path:
        candidate = _patch_workflow_finding(finding, file_content)

    if not candidate:
        return None

    orig = candidate.get("original", "")
    patched = candidate.get("patched", "")
    if not orig or not patched or orig == patched or orig not in file_content:
        return None

    updated = file_content.replace(orig, patched, 1)
    ok, _ = check_content_static_syntax(file_path, updated)
    if not ok:
        return None

    return candidate
