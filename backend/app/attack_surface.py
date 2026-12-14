from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.reachability import classify_finding_reachability


def build_attack_surface_graph(
    scan_data: Optional[Dict[str, Any]] = None,
    web_scan_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Constructs an evidence-backed Attack Surface Intelligence graph from
    real repository scan findings and/or black-box web scan results.
    Never invents nodes or relationships.
    """
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    node_ids = set()

    def add_node(
        node_id: str,
        label: str,
        node_type: str,
        risk: str = "Info",
        source: str = "Sphere",
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        if node_id in node_ids:
            return
        node_ids.add(node_id)
        nodes.append({
            "id": node_id,
            "label": label,
            "type": node_type,  # "target" | "asset" | "vulnerability"
            "risk": risk,
            "source": source,
            "details": details or {},
        })

    if scan_data:
        repo_name = scan_data.get("repo_name") or "Repository Target"
        repo_url = scan_data.get("repo_url") or ""
        root_id = f"repo:{repo_name}"
        score = (scan_data.get("health_scores") or {}).get("repo_score", 100)
        root_risk = "Critical" if score < 40 else "High" if score < 70 else "Medium" if score < 90 else "Low"

        add_node(
            root_id,
            repo_name,
            "target",
            risk=root_risk,
            source="Repository Scanner",
            details={
                "url": repo_url,
                "score": score,
                "total_findings": len(scan_data.get("findings") or []),
            },
        )

        findings = scan_data.get("findings") or []
        file_groups: Dict[str, List[Dict[str, Any]]] = {}
        for idx, f in enumerate(findings):
            fpath = str(f.get("file") or "unknown").strip()
            file_groups.setdefault(fpath, []).append({**f, "_index": idx})

        sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

        for fpath, flist in list(file_groups.items())[:12]:
            asset_id = f"asset:{fpath}"
            max_sev = max(flist, key=lambda x: sev_rank.get(x.get("severity", "Low"), 1)).get("severity", "Low")
            add_node(
                asset_id,
                fpath,
                "asset",
                risk=max_sev,
                source="Static / SCA Analysis",
                details={
                    "file": fpath,
                    "finding_count": len(flist),
                    "tools": sorted(set(str(x.get("tool") or "").upper() for x in flist if x.get("tool"))),
                },
            )
            edges.append({
                "id": f"e:{root_id}->{asset_id}",
                "source": root_id,
                "target": asset_id,
                "label": "contains",
            })

            for f in flist[:5]:
                vuln_id = f"vuln:{f.get('_index')}"
                title = f.get("cve") if f.get("cve") and f.get("cve") != "N/A" else (f.get("rule_id") or f.get("type") or "Finding")
                reach = classify_finding_reachability(f)
                add_node(
                    vuln_id,
                    str(title)[:42],
                    "vulnerability",
                    risk=f.get("severity", "Medium"),
                    source=str(f.get("tool") or "Scanner").upper(),
                    details={
                        "finding_index": f.get("_index"),
                        "title": title,
                        "severity": f.get("severity", "Medium"),
                        "file": fpath,
                        "line": f.get("line"),
                        "description": f.get("description") or "",
                        "fixed": bool(f.get("fixed")),
                        "pr_url": f.get("pr_url"),
                        "remediation": f.get("fix_suggestion") or f.get("recommendation") or "",
                        "reachability": reach["reachability"],
                        "reachable_reason": reach["reachable_reason"],
                    },
                )
                edges.append({
                    "id": f"e:{asset_id}->{vuln_id}",
                    "source": asset_id,
                    "target": vuln_id,
                    "label": "exposes" if not f.get("fixed") else "resolved",
                })

    if web_scan_data:
        web_url = web_scan_data.get("target_url") or web_scan_data.get("hostname") or "Web Target"
        web_root_id = f"web:{web_url}"
        add_node(
            web_root_id,
            web_scan_data.get("hostname") or web_url,
            "target",
            risk="High" if (web_scan_data.get("score", 100) < 70) else "Medium",
            source="Web Scanner",
            details={
                "url": web_url,
                "status_code": web_scan_data.get("status_code"),
                "score": web_scan_data.get("score"),
                "tls": web_scan_data.get("tls"),
            },
        )
        for idx, wf in enumerate((web_scan_data.get("findings") or [])[:8]):
            wf_id = f"webvuln:{idx}"
            add_node(
                wf_id,
                str(wf.get("title") or "Web Finding")[:42],
                "vulnerability",
                risk=wf.get("severity", "Medium"),
                source="Web Scanner",
                details=wf,
            )
            edges.append({
                "id": f"e:{web_root_id}->{wf_id}",
                "source": web_root_id,
                "target": wf_id,
                "label": "exposes",
            })

    return {
        "nodes": nodes,
        "edges": edges,
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "targets": sum(1 for n in nodes if n["type"] == "target"),
            "assets": sum(1 for n in nodes if n["type"] == "asset"),
            "vulnerabilities": sum(1 for n in nodes if n["type"] == "vulnerability"),
        },
    }
