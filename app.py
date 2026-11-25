"""Local dashboard for imported Nessus HTML scan reports."""
from __future__ import annotations

from collections import Counter
import csv
from datetime import datetime
import io
import json
from pathlib import Path
import re

from flask import Flask, abort, make_response, render_template, request

from correlation import correlate, load_nmap_scans
from risk_analysis import ISO_REFERENCE, NIST_CSF_REFERENCE, apply_context, enrich_report
from validation import apply_validation, load_validations
from compare import compare_reports
from web import latest_web_assessment

ROOT = Path(__file__).resolve().parent
IMPORTS = ROOT / "data" / "imports"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
app = Flask(__name__)
app.config["TEMPLATES_AUTO_RELOAD"] = True


@app.after_request
def disable_dashboard_cache(response):
    """Make local dashboard/template changes visible after a refresh."""
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


def scan_time(report: dict) -> float:
    """Scan start as a timestamp, e.g. from 'Sat Nov  7 13:41:37 2026'."""
    text = " ".join(str(report.get("scan_start") or "").split())
    try:
        return datetime.strptime(text, "%a %b %d %H:%M:%S %Y").timestamp()
    except ValueError:
        return report.get("_mtime", 0.0)


def load_reports() -> list[dict]:
    reports = []
    for path in sorted(IMPORTS.glob("*.json"), key=lambda item: item.stat().st_mtime, reverse=True):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(report, dict) and isinstance(report.get("findings"), list):
            report["_file"] = path.name
            report["_mtime"] = path.stat().st_mtime
            reports.append(enrich_report(report))
    # Newest scan first, by the scan start time in the report (import time if absent).
    reports.sort(key=scan_time, reverse=True)
    # Merge the newest Nmap results for the same host into each scan's service inventory.
    nmap_scans = load_nmap_scans()
    validations = load_validations()
    for report in reports:
        correlation = correlate(report, nmap_scans)
        report["services"] = correlation.pop("services")
        report["correlation"] = correlation
        # Attach Metasploit validation, then fold it into each finding's priority.
        report["validation_run"] = apply_validation(report, validations)
        for finding in report["findings"]:
            apply_context(finding)
        run = report.get("validation_run") or {}
        report["validated_count"] = sum(
            1 for r in run.get("results", []) if r.get("status") == "validated")
    # Number scans of the same target oldest-first: "Metasploitable2-Basic-1", "-2", ...
    # The list is newest-first, so count from the end.
    totals: dict[str, int] = {}
    for report in reversed(reports):
        base = re.sub(r"-\d{4}-\d{2}-\d{2}$", "", report.get("scan_name") or Path(report["_file"]).stem)
        totals[base] = totals.get(base, 0) + 1
        report["display_name"] = f"{base}-{totals[base]}"
    return reports


@app.get("/")
def dashboard():
    reports = load_reports()
    if not reports:
        return render_template("index.html", report=None, reports=[]), 200

    selected = request.args.get("scan", reports[0]["_file"])
    report = next((item for item in reports if item["_file"] == selected), None)
    if report is None:
        abort(404)

    severity = request.args.get("severity", "ALL").upper()
    if severity not in ("ALL", *SEVERITIES):
        severity = "ALL"
    query = request.args.get("q", "").strip().casefold()
    findings = report["findings"]
    if severity != "ALL":
        findings = [item for item in findings if item.get("severity") == severity]
    if query:
        findings = [item for item in findings if query in " ".join((
            str(item.get("name", "")), str(item.get("plugin_id", "")),
            str(item.get("severity", "")),
        )).casefold()]

    per_page = 25
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    page_count = max(1, (len(findings) + per_page - 1) // per_page)
    page = min(page, page_count)
    visible = findings[(page - 1) * per_page: page * per_page]
    counts = report.get("severity_counts", {})
    return render_template(
        "index.html", report=report, reports=reports, counts=counts,
        severities=SEVERITIES, selected_severity=severity, query=query,
        findings=visible, result_count=len(findings), page=page,
        page_count=page_count, web=latest_web_assessment(),
    )


def selected_report() -> dict:
    """Return the report named by ?scan= (default: newest), or 404."""
    reports = load_reports()
    if not reports:
        abort(404)
    selected = request.args.get("scan", reports[0]["_file"])
    report = next((item for item in reports if item["_file"] == selected), None)
    if report is None:
        abort(404)
    return report


def download_name(report: dict, suffix: str) -> str:
    name = report.get("display_name") or Path(report["_file"]).stem
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", name) or "scan"
    return f"assessment-{stem}{suffix}"


def ordered_findings(report: dict) -> list[dict]:
    rank = {name: index for index, name in enumerate(SEVERITIES)}
    return sorted(report["findings"], key=lambda item: (
        rank.get(item.get("severity"), len(rank)), -item.get("priority_score", 0), item.get("name", "")))


@app.get("/report")
def assessment_report():
    """Printable assessment summary; ?download=1 saves it as an HTML file."""
    report = selected_report()
    findings = ordered_findings(report)
    actionable = [item for item in findings if item.get("severity") != "INFO"]
    nist_counts = Counter(
        (item["code"], item["category"], item.get("outcome", "")) for finding in actionable
        for item in finding.get("nist_csf_suggestions", []))
    page = render_template(
        "report.html", report=report, severities=SEVERITIES,
        counts=report.get("severity_counts", {}), actionable=actionable,
        informational=[item for item in findings if item.get("severity") == "INFO"],
        nist_counts=sorted(nist_counts.items(), key=lambda pair: (-pair[1], pair[0][0])),
        generated=datetime.now().strftime("%d %B %Y, %H:%M"),
        nist_reference=NIST_CSF_REFERENCE, iso_reference=ISO_REFERENCE,
        web=latest_web_assessment(),
    )
    response = make_response(page)
    if request.args.get("download") == "1":
        response.headers["Content-Disposition"] = (
            f'attachment; filename="{download_name(report, ".html")}"')
    return response


@app.get("/export.csv")
def export_csv():
    """All findings of one scan, one row per affected port, for spreadsheets."""
    report = selected_report()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([
        "host", "severity", "priority_score", "priority_band", "priority_basis", "cvss_v3", "cvss_v2",
        "plugin_id", "name", "protocol", "port", "service", "validated", "validation_module",
        "nist_csf_suggestions", "iso_27002", "seta", "synopsis", "solution",
    ])
    for finding in ordered_findings(report):
        nist = "; ".join(f"{item['code']} {item['category']}" for item in finding.get("nist_csf_suggestions", []))
        iso = "; ".join(f"{c['code']} {c['name']}" for c in finding.get("iso_controls", []))
        seta = "yes" if finding.get("seta") else ""
        affected = finding.get("affected") or [{
            "protocol": finding.get("protocol"), "port": finding.get("port"), "service": finding.get("service")}]
        for place in affected:
            writer.writerow([
                finding.get("asset_host") or "", finding.get("severity"), finding.get("priority_score"),
                finding.get("priority_band"), finding.get("priority_basis"),
                "" if finding.get("cvss_v3") is None else finding["cvss_v3"],
                "" if finding.get("cvss_v2") is None else finding["cvss_v2"],
                finding.get("plugin_id"), finding.get("name"), place.get("protocol") or "",
                place.get("port") or "", place.get("service") or "",
                "yes" if finding.get("validation") else "", (finding.get("validation") or {}).get("module", ""),
                nist, iso, seta, finding.get("synopsis") or "", finding.get("solution") or "",
            ])
    response = make_response("﻿" + buffer.getvalue())  # BOM so Excel reads UTF-8
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = f'attachment; filename="{download_name(report, ".csv")}"'
    return response


@app.get("/compare")
def compare():
    """Before/after comparison of two scans of the same host (NIST CSF Recover)."""
    reports = load_reports()
    if len(reports) < 2:
        return render_template("compare.html", diff=None, reports=reports), 200
    current_file = request.args.get("current", reports[0]["_file"])
    current = next((r for r in reports if r["_file"] == current_file), reports[0])
    host = current["hosts"][0] if current.get("hosts") else None
    same_host = [r for r in reports if r.get("hosts") == current.get("hosts") and r["_file"] != current["_file"]]
    base_file = request.args.get("base")
    base = next((r for r in reports if r["_file"] == base_file), None) if base_file else None
    if base is None:
        # Default base: the newest OTHER scan of the same host that is older than current.
        older = [r for r in same_host if scan_time(r) <= scan_time(current)]
        base = (older or same_host or [r for r in reports if r["_file"] != current["_file"]])[0]
    diff = compare_reports(base, current)
    return render_template("compare.html", diff=diff, reports=reports, host=host)


@app.get("/healthz")
def health():
    return {"status": "ok", "imports": len(load_reports())}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
