"""Load Metasploit validation results and attach them to findings and services."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

VALIDATION_DIR = Path(__file__).resolve().parent / "data" / "validation"


def load_validations() -> list[dict[str, Any]]:
    """All validation runs, newest first."""
    runs = []
    for path in VALIDATION_DIR.glob("*.json"):
        try:
            run = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(run, dict) and run.get("source") == "metasploit":
            run["_file"] = path.name
            runs.append(run)
    return sorted(runs, key=lambda r: r.get("run_at") or "", reverse=True)


def latest_for_host(host: str | None, runs: list[dict[str, Any]]) -> dict[str, Any] | None:
    return next((r for r in runs if host and r.get("target") == host), None)


# Nessus plugin IDs that report the same vulnerability a module exploits. The
# three Metasploitable exploits used here were not individually flagged by Nessus,
# so this map is empty; it lets a future scan that does flag them link up.
PLUGIN_FOR_MODULE: dict[str, set[str]] = {
    "exploit/unix/ftp/vsftpd_234_backdoor": {"55523"},
    "exploit/unix/misc/distcc_exec": {"20108"},
    "exploit/multi/samba/usermap_script": {"25217"},
}


def matches(finding: dict[str, Any], result: dict[str, Any]) -> bool:
    """True when the finding is the same vulnerability the module confirmed.

    Matched by Nessus plugin id or by the finding naming the module's CVE, not by
    port: other findings sharing a port are different issues.
    """
    if str(finding.get("plugin_id")) in PLUGIN_FOR_MODULE.get(result["module"], set()):
        return True
    cve = (result.get("cve") or "").upper()
    return bool(cve) and cve in str(finding.get("name", "")).upper()


def apply_validation(report: dict[str, Any], runs: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Attach a validated exploit to the finding it confirms, and mark exploited ports.

    A finding is flagged validated only when it is the same vulnerability (by plugin
    id or CVE). Service rows on an exploited port are marked so the inventory shows
    which ports were proven exploitable.
    """
    hosts = report.get("hosts") or []
    host = hosts[0] if len(hosts) == 1 else None
    run = latest_for_host(host, runs)
    if run is None:
        for finding in report.get("findings", []):
            finding["validation"] = None
        return None

    validated = [r for r in run.get("results", []) if r.get("status") == "validated"]
    for finding in report.get("findings", []):
        hit = next((r for r in validated if matches(finding, r)), None)
        finding["validation"] = {
            "status": "validated", "module": hit["module"],
            "title": hit["title"], "proof": hit.get("proof"),
        } if hit else None

    exploited = {(r["port"], r["protocol"]) for r in validated}
    for row in report.get("services") or []:
        row["exploited"] = (row.get("port"), row.get("protocol")) in exploited
    return run
