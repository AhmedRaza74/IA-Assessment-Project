"""Compare two scans of the same host to verify remediation (NIST CSF Recover)."""
from __future__ import annotations

from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _by_plugin(report: dict[str, Any]) -> dict[str, dict]:
    return {str(f.get("plugin_id")): f for f in report.get("findings", [])}


def compare_reports(base: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Classify findings as resolved, new or unchanged between two scans.

    `base` is the earlier (pre-remediation) scan, `current` the later (post-
    remediation) one. A finding is keyed by Nessus plugin id.
    """
    base_f, cur_f = _by_plugin(base), _by_plugin(current)
    resolved = [base_f[p] for p in base_f.keys() - cur_f.keys()]
    new = [cur_f[p] for p in cur_f.keys() - base_f.keys()]
    unchanged = [cur_f[p] for p in base_f.keys() & cur_f.keys()]

    def rank(f: dict) -> tuple:
        return (SEVERITIES.index(f.get("severity")) if f.get("severity") in SEVERITIES else 9,
                -f.get("priority_score", 0))
    resolved.sort(key=rank)
    new.sort(key=rank)

    def counts(items: list[dict]) -> dict[str, int]:
        return {s: sum(1 for f in items if f.get("severity") == s) for s in SEVERITIES}

    actionable = [s for s in SEVERITIES if s != "INFO"]
    return {
        "base": base, "current": current,
        "resolved": resolved, "new": new, "unchanged_count": len(unchanged),
        "resolved_counts": counts(resolved), "new_counts": counts(new),
        "resolved_actionable": sum(1 for f in resolved if f.get("severity") in actionable),
        "new_actionable": sum(1 for f in new if f.get("severity") in actionable),
    }
