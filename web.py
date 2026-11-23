"""Load web-application assessment findings and enrich them like scan findings."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

WEB_DIR = Path(__file__).resolve().parent / "data" / "web"

SEVERITY_SCORE = {"CRITICAL": 95, "HIGH": 80, "MEDIUM": 55, "LOW": 25, "INFO": 0}

# Suggested NIST CSF 2.0 subcategories per OWASP Top 10 2021 category.
OWASP_NIST = {
    "A01": [("PR.AA-05", "Access permissions and authorizations are managed, enforced, and reviewed"),
            ("PR.DS-01", "The confidentiality, integrity, and availability of data-at-rest are protected")],
    "A02": [("PR.DS-01", "The confidentiality, integrity, and availability of data-at-rest are protected"),
            ("PR.DS-02", "The confidentiality, integrity, and availability of data-in-transit are protected")],
    "A03": [("PR.PS-06", "Secure software development practices are integrated and their performance is monitored")],
    "A04": [("PR.PS-06", "Secure software development practices are integrated and their performance is monitored")],
    "A05": [("PR.PS-01", "Configuration management practices are established and applied")],
    "A07": [("PR.AA-01", "Identities and credentials are managed by the organization"),
            ("PR.AA-03", "Users, services, and hardware are authenticated")],
}


def band(score: int) -> str:
    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Moderate"
    return "Low"


def enrich_finding(finding: dict[str, Any]) -> dict[str, Any]:
    result = dict(finding)
    score = SEVERITY_SCORE.get(str(result.get("severity", "INFO")).upper(), 0)
    result["priority_score"] = score
    result["priority_band"] = band(score)
    category = str(result.get("owasp_2021", ""))[:3]
    result["nist_csf_suggestions"] = [
        {"code": code, "outcome": outcome} for code, outcome in OWASP_NIST.get(category, [])
    ]
    return result


def load_web_assessments() -> list[dict[str, Any]]:
    """All web assessments, newest first (by assessed_at), findings enriched."""
    runs = []
    for path in WEB_DIR.glob("*.json"):
        try:
            run = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(run, dict) and run.get("source") == "web_assessment":
            run["_file"] = path.name
            run["findings"] = [enrich_finding(f) for f in run.get("findings", [])]
            rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
            run["findings"].sort(key=lambda f: rank.get(str(f.get("severity")).upper(), 5))
            counts = {s: sum(1 for f in run["findings"] if str(f.get("severity")).upper() == s)
                      for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
            run["severity_counts"] = counts
            runs.append(run)
    return sorted(runs, key=lambda r: r.get("assessed_at") or "", reverse=True)


def latest_web_assessment() -> dict[str, Any] | None:
    runs = load_web_assessments()
    return runs[0] if runs else None
