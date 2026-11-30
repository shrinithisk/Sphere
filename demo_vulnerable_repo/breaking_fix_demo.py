"""
Sphere Demo: Verification Scenarios (Static Verification & Major Bumps)

NOTE: The Sphere backend host performs static-only verification (syntax compilation,
lockfile reconciliation with --ignore-scripts, and 5-scanner rescan). It NEVER executes
the scanned repository's build/test scripts on the backend server.

This file provides two demonstration scenarios:

Scenario (a): Static Verification Failure / Regression Revert
- A code patch that introduces invalid syntax or fails static compilation (py_compile).
- The verifier detects the syntax break statically, executes `git checkout -- <file>`
  to restore the file, marks the fix as REVERTED, and logs the static failure.

Scenario (b): Major Bump Passing Static Checks but Requiring Draft PR
- A major version jump (e.g. Flask 1.x -> 3.x or Lodash 4.x -> 5.x).
- Static checks pass (manifest is valid syntax), but major breaking API changes
  would fail runtime CI.
- Sphere isolates major bumps into dedicated branches and publishes them strictly
  as DRAFT PRs that cannot be automatically promoted to ready.
"""


def format_user_greeting(username: str) -> str:
    """
    Scenario (a) Target Function:
    Baseline implementation is syntactically valid.
    A flawed patch that introduces invalid syntax (e.g. unclosed parenthesis)
    is caught by py_compile static syntax verification and safely REVERTED.
    """
    if not username:
        return "Hello, Guest!"
    return f"Hello, {username.strip()}!"


def parse_payload_data(raw_data: str) -> dict:
    """
    Scenario (b) Consumer Function:
    Demonstrates dependence on third-party package APIs that change across major versions.
    Static verification succeeds on the dependency manifest, but Sphere flags the
    major bump for isolated Draft PR publication to protect against CI breakage.
    """
    import json
    return json.loads(raw_data) if raw_data else {}
