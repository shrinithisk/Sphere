import io
import re
import json
from typing import Any, Dict, List
from app.scanners.aggregator import mask_credentials_in_text
from app.planner.schema import clean_file_path

SECRET_PATTERNS = [
    re.compile(r"ghp_[A-Za-z0-9_]{30,255}"),
    re.compile(r"gho_[A-Za-z0-9_]{30,255}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{60,255}"),
    re.compile(r"AIza[0-9A-Za-z-_]{35}"),
    re.compile(r"gsk_[A-Za-z0-9]{40,64}"),
    re.compile(r"bearer\s+[A-Za-z0-9\._\-]{30,}", re.IGNORECASE),
]

SENSITIVE_KEYS = {"secret", "password", "token", "access_token", "github_token", "pat"}


def redact_obj_secrets(obj: Any) -> Any:
    """Recursively redacts API keys, tokens, and credentials from string values and dictionaries."""
    if isinstance(obj, str):
        masked = obj
        for p in SECRET_PATTERNS:
            masked = p.sub("[REDACTED]", masked)
        return mask_credentials_in_text(masked)
    if isinstance(obj, list):
        return [redact_obj_secrets(x) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k.lower() in SENSITIVE_KEYS and isinstance(v, str):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_obj_secrets(v)
        return out
    return obj


def generate_sarif_report(scan_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generates a valid SARIF 2.1.0 schema document for static analysis results.
    Enforces secret redaction on all message and description fields.
    """
    findings = scan_data.get("findings", [])
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    severity_to_level = {
        "Critical": "error",
        "High": "error",
        "Medium": "warning",
        "Low": "note",
    }

    for f in findings:
        rule_id = str(f.get("rule_id") or f.get("id") or "SPHERE001")
        if rule_id not in rules:
            rule_entry = {
                "id": rule_id,
                "name": rule_id.replace("-", "_"),
                "shortDescription": {
                    "text": redact_obj_secrets(str(f.get("description") or rule_id)[:120])
                },
                "defaultConfiguration": {
                    "level": severity_to_level.get(str(f.get("severity")), "warning")
                },
            }
            if f.get("cwe_link"):
                rule_entry["helpUri"] = f["cwe_link"]
            elif f.get("references") and len(f["references"]) > 0:
                rule_entry["helpUri"] = f["references"][0]
            rules[rule_id] = rule_entry

        line_num = int(f.get("line")) if f.get("line") is not None else 1
        file_path = clean_file_path(f.get("file", "unknown"))

        result_entry = {
            "ruleId": rule_id,
            "level": severity_to_level.get(str(f.get("severity")), "warning"),
            "message": {
                "text": redact_obj_secrets(str(f.get("description") or f.get("suggested_fix") or "Issue detected"))
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_path},
                        "region": {"startLine": max(1, line_num)}
                    }
                }
            ]
        }
        results.append(result_entry)

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Sphere DevSecOps Engine",
                        "semanticVersion": "1.0.0",
                        "informationUri": "https://github.com/shrinithisk/Sphere",
                        "rules": list(rules.values())
                    }
                },
                "results": results
            }
        ]
    }
    return redact_obj_secrets(sarif_doc)


def generate_pdf_report(scan_data: Dict[str, Any]) -> bytes:
    """
    Generates a PDF audit report using reportlab with findings and health scores.
    All strings are redacted of secrets before inclusion.
    """
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib import colors

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36,
    )
    styles = getSampleStyleSheet()
    story = []

    title_style = ParagraphStyle(
        'SphereTitle',
        parent=styles['Heading1'],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor('#0f172a'),
    )
    story.append(Paragraph("Sphere Security Audit Report", title_style))
    story.append(Spacer(1, 10))

    repo_name = mask_credentials_in_text(str(scan_data.get("repo_name", "Repository")))
    repo_url = mask_credentials_in_text(str(scan_data.get("repo_url", "N/A")))
    score = scan_data.get("score")
    if score is None:
        score = scan_data.get("health_scores", {}).get("repo_score", 100)
    created = str(scan_data.get("created_at", "N/A"))

    meta_text = (
        f"<b>Repository:</b> {repo_name} ({repo_url})<br/>"
        f"<b>Date:</b> {created}<br/>"
        f"<b>Health Score:</b> {score}/100"
    )
    story.append(Paragraph(meta_text, styles['Normal']))
    story.append(Spacer(1, 14))

    findings = scan_data.get("findings", [])
    story.append(Paragraph(f"<b>Detected Vulnerabilities & Findings ({len(findings)} total)</b>", styles['Heading2']))
    story.append(Spacer(1, 8))

    table_data = [["Tool", "Severity", "Rule ID", "Location", "Description"]]
    for f in findings[:60]:
        tool = mask_credentials_in_text(str(f.get("tool", "")).upper())
        sev = mask_credentials_in_text(str(f.get("severity", "Medium")))
        rule = mask_credentials_in_text(str(f.get("rule_id", "rule")))
        loc = mask_credentials_in_text(f"{f.get('file', '')}:{f.get('line', '')}")
        desc = mask_credentials_in_text(str(f.get("description", ""))[:110])
        table_data.append([
            Paragraph(tool, styles['Normal']),
            Paragraph(sev, styles['Normal']),
            Paragraph(rule, styles['Normal']),
            Paragraph(loc, styles['Normal']),
            Paragraph(desc, styles['Normal']),
        ])

    t = Table(table_data, colWidths=[60, 55, 95, 110, 220])
    t.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e293b')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 5),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
    ]))
    story.append(t)

    doc.build(story)
    buffer.seek(0)
    return buffer.getvalue()
