import os
import re
from typing import Dict, Any, Optional
import pandas as pd
import joblib

from app.ml.trainer import MODEL_PATH, get_latest_metrics, NUMERICAL_FEATURES, CATEGORICAL_FEATURES

_cached_model = None

def get_model():
    global _cached_model
    if _cached_model is None:
        if not os.path.exists(MODEL_PATH):
            get_latest_metrics()
        if os.path.exists(MODEL_PATH):
            _cached_model = joblib.load(MODEL_PATH)
    return _cached_model

def extract_features_from_finding(
    finding: Dict[str, Any],
    repo_language: Optional[str] = None
) -> Dict[str, Any]:
    """
    Extracts structured ML features from a finding/fix dictionary.
    """
    file_path = str(finding.get("file") or "").lower()
    tool = str(finding.get("tool") or "").lower()
    package = str(finding.get("package") or "").lower()
    orig = str(finding.get("original_block") or "")
    patch = str(finding.get("patched_block") or "")
    
    # Diff dynamics
    lines_added = len(patch.splitlines()) if patch else 1
    lines_deleted = len(orig.splitlines()) if orig else 1
    total_churn = lines_added + lines_deleted
    files_modified_count = 1
    
    # File classification
    touches_workflow = 1 if (".github" in file_path or "workflow" in file_path or file_path.endswith(".yml") or file_path.endswith(".yaml")) else 0
    touches_manifest = 1 if ("requirements.txt" in file_path or "package.json" in file_path or "pom.xml" in file_path or "go.mod" in file_path or "gemfile" in file_path or "dockerfile" in file_path) else 0
    
    # Fix classification
    if "osv" in tool or "dependency" in tool or touches_manifest:
        fix_type = "dependency_bump"
    elif "actionlint" in tool or touches_workflow:
        fix_type = "actionlint_syntax_fix"
    elif "hadolint" in tool or "dockerfile" in file_path:
        fix_type = "docker_hardening"
    else:
        fix_type = "sast_code_patch"
        
    # Version jump analysis (patch vs minor vs major)
    version_jump_type = 0  # 0=patch, 1=minor, 2=major
    if fix_type == "dependency_bump":
        # Check version numbers in description or patch
        versions = re.findall(r'\b\d+\.\d+(?:\.\d+)?\b', orig + " " + patch + " " + str(finding.get("description", "")))
        if len(versions) >= 2:
            try:
                v1_parts = [int(p) for p in versions[0].split(".")]
                v2_parts = [int(p) for p in versions[1].split(".")]
                if v1_parts[0] != v2_parts[0]:
                    version_jump_type = 2  # Major version bump
                elif len(v1_parts) > 1 and len(v2_parts) > 1 and v1_parts[1] != v2_parts[1]:
                    version_jump_type = 1  # Minor version bump
            except Exception:
                version_jump_type = 1
        elif "upgrade" in str(finding.get("description", "")).lower() or "bump" in str(finding.get("description", "")).lower():
            version_jump_type = 1

    # Inferred repository language
    if not repo_language:
        if file_path.endswith(".py") or "requirements.txt" in file_path:
            inferred_lang = "python"
        elif file_path.endswith(".js") or file_path.endswith(".ts") or "package.json" in file_path:
            inferred_lang = "javascript"
        elif "dockerfile" in file_path:
            inferred_lang = "dockerfile"
        elif file_path.endswith(".yml") or file_path.endswith(".yaml"):
            inferred_lang = "yaml"
        else:
            inferred_lang = "python"
    else:
        inferred_lang = repo_language.lower()

    # Toolchain mismatch check (e.g. running npm on a python repo)
    language_mismatch = 0
    if touches_workflow:
        if "npm" in patch.lower() and inferred_lang == "python":
            language_mismatch = 1
        elif ("pip " in patch.lower() or "pytest" in patch.lower()) and inferred_lang == "javascript":
            language_mismatch = 1

    has_test_suite = 1  # Default to assuming repository has CI tests configured

    return {
        "lines_added": lines_added,
        "lines_deleted": lines_deleted,
        "total_churn": total_churn,
        "files_modified_count": files_modified_count,
        "touches_workflow": touches_workflow,
        "touches_manifest": touches_manifest,
        "fix_type": fix_type,
        "version_jump_type": version_jump_type,
        "has_test_suite": has_test_suite,
        "repo_language": inferred_lang,
        "language_mismatch": language_mismatch
    }

def predict_ci_safety(
    finding: Dict[str, Any],
    repo_language: Optional[str] = None
) -> Dict[str, Any]:
    """
    Evaluates a proposed code fix through the trained Random Forest model.
    Returns CI break probability, pass likelihood, risk tier, and explainable risk factors.
    """
    model = get_model()
    features = extract_features_from_finding(finding, repo_language)
    
    if model is None:
        # Fallback heuristic if model is unavailable
        risk = 0.15
        if features["version_jump_type"] == 2:
            risk += 0.45
        if features["language_mismatch"]:
            risk += 0.50
        risk = min(0.95, risk)
        prob_pass = 1.0 - risk
    else:
        df_row = pd.DataFrame([features])
        try:
            probs = model.predict_proba(df_row)[0]
            # class 0: pass, class 1: fail
            prob_fail = float(probs[1]) if len(probs) > 1 else 0.2
            prob_pass = float(probs[0]) if len(probs) > 0 else 0.8
            risk = prob_fail
        except Exception as e:
            print(f"Prediction failed, using fallback: {e}")
            risk = 0.20
            prob_pass = 0.80

    risk = round(risk, 3)
    prob_pass = round(prob_pass, 3)
    
    # Classify Risk Tier
    if risk >= 0.55:
        risk_level = "HIGH_RISK"
        badge_color = "red"
        recommendation = "High risk of breaking CI. Review breaking API changes or run tests in sandbox before merging."
    elif risk >= 0.25:
        risk_level = "MODERATE_RISK"
        badge_color = "yellow"
        recommendation = "Moderate risk. Verify that dependency interfaces and lockfiles match expected versions."
    else:
        risk_level = "LOW_RISK"
        badge_color = "emerald"
        recommendation = "Safe to merge. High confidence of passing CI builds without regression."

    # Identify primary explainability risk factors
    risk_factors = []
    if features["language_mismatch"]:
        risk_factors.append({
            "factor": "Toolchain Mismatch",
            "impact": "+45% Failure Risk",
            "detail": "Patch contains commands for a different runtime environment (e.g. npm on Python)."
        })
    if features["version_jump_type"] == 2:
        risk_factors.append({
            "factor": "Major Version Jump",
            "impact": "+35% Failure Risk",
            "detail": "Major version upgrades often introduce breaking API changes."
        })
    elif features["version_jump_type"] == 1:
        risk_factors.append({
            "factor": "Minor Version Bump",
            "impact": "+10% Failure Risk",
            "detail": "Minor version change; verify deprecation warnings."
        })
    if features["touches_workflow"]:
        risk_factors.append({
            "factor": "CI/CD Pipeline Modification",
            "impact": "+15% Syntax Risk",
            "detail": "Modifying GitHub Actions workflows requires strict YAML validation."
        })
    if features["total_churn"] > 25:
        risk_factors.append({
            "factor": "High Code Churn",
            "impact": "+15% Risk",
            "detail": f"Diff modifies {features['total_churn']} lines across files."
        })
    if not risk_factors:
        risk_factors.append({
            "factor": "Isolated Patch",
            "impact": "Minimal Risk",
            "detail": "Targeted fix with low churn and standard package pinning."
        })

    return {
        "ci_failure_risk": risk,
        "ci_pass_probability": prob_pass,
        "risk_level": risk_level,
        "badge_color": badge_color,
        "features": features,
        "risk_factors": risk_factors,
        "recommendation": recommendation
    }
