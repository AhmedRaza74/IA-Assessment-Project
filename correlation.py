"""Correlate Nmap discovery/service results with an imported Nessus scan."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

NMAP_DIR = Path(__file__).resolve().parent / "data" / "nmap"


def load_nmap_scans() -> list[dict[str, Any]]:
    """All imported Nmap scans, newest first."""
    scans = []
    for path in NMAP_DIR.glob("*.json"):
        try:
            scan = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(scan, dict) and scan.get("source_format") == "nmap_xml":
            scan["_file"] = path.name
            scans.append(scan)
    return sorted(scans, key=lambda s: s.get("scan_start_epoch") or 0, reverse=True)


def nmap_version_text(port: dict[str, Any]) -> str | None:
    parts = [port.get("product"), port.get("version"), f"({port['extrainfo']})" if port.get("extrainfo") else None]
    text = " ".join(p for p in parts if p)
    return text or None


def correlate(report: dict[str, Any], scans: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge the newest Nmap results for the report's host into its service inventory.

    Returns the merged service rows, the Nmap host record used, and the asset list
    from the newest discovery scan of the same network.
    """
    hosts = report.get("hosts") or []
    host = hosts[0] if len(hosts) == 1 else None
    service_scan, nmap_host = None, None
    for scan in scans:
        if scan.get("scan_type") != "services":
            continue
        match = next((h for h in scan["hosts"] if h.get("address") == host and h.get("status") == "up"), None)
        if match:
            service_scan, nmap_host = scan, match
            break

    nmap_ports = {(p["port"], p["protocol"]): p for p in (nmap_host or {}).get("ports", [])}
    rows: list[dict[str, Any]] = []
    for item in report.get("services") or []:
        row = dict(item)
        key = (row.get("port"), row.get("protocol"))
        nmap_port = nmap_ports.pop(key, None)
        row["nmap_service"] = nmap_port.get("service") if nmap_port else None
        row["nmap_version"] = nmap_version_text(nmap_port) if nmap_port else None
        # A name that was only assumed from the port number is confirmed when Nmap's
        # version probe (not its port table) identified the service.
        if (row.get("service_source") == "well_known" and nmap_port
                and nmap_port.get("method") == "probed" and nmap_version_text(nmap_port)):
            row["service_source"] = "nmap_probe"
            row["service_source_label"] = "Confirmed by Nmap probe"
            row["service_evidence"] = f"Nmap -sV: {nmap_version_text(nmap_port)}"
        if nmap_host is None:
            row["seen_by"] = "Nessus"
        elif nmap_port:
            row["seen_by"] = "Nessus + Nmap"
        elif row.get("protocol") != "tcp":
            row["seen_by"] = "Nessus (Nmap scanned TCP only)"
        else:
            row["seen_by"] = "Nessus only"
        rows.append(row)
    for (port, protocol), nmap_port in nmap_ports.items():
        rows.append({
            "port": port, "protocol": protocol,
            "service": nmap_port.get("service") or "Not identified",
            "service_source": "nmap", "service_source_label": "Nmap",
            "service_evidence": nmap_version_text(nmap_port),
            "finding_count": 0,
            "nmap_service": nmap_port.get("service"), "nmap_version": nmap_version_text(nmap_port),
            "seen_by": "Nmap only",
        })
    rows.sort(key=lambda r: (r.get("port") or 0, r.get("protocol") or ""))

    discovery = next((s for s in scans if s.get("scan_type") == "discovery"
                      and any(h.get("address") == host for h in s["hosts"])), None)
    assets = []
    if discovery:
        for item in discovery["hosts"]:
            if item.get("status") != "up":
                continue
            is_target = item.get("address") == host
            assets.append({
                "address": item.get("address"),
                "status_reason": item.get("status_reason"),
                "role": "Assessed target" if is_target else ("Gateway (pfSense)" if str(item.get("address", "")).endswith(".1") else "Discovered host"),
                "os_guess": (nmap_host["os_matches"][0] if is_target and nmap_host and nmap_host.get("os_matches") else None),
                "open_tcp_ports": len(nmap_host["ports"]) if is_target and nmap_host else None,
                "in_nessus_scan": is_target,
            })

    counts = {
        "both": sum(1 for r in rows if r["seen_by"] == "Nessus + Nmap"),
        "nessus_only": sum(1 for r in rows if r["seen_by"].startswith("Nessus") and r["seen_by"] != "Nessus + Nmap"),
        "nmap_only": sum(1 for r in rows if r["seen_by"] == "Nmap only"),
    }
    return {
        "services": rows,
        "nmap_scan": service_scan,
        "nmap_host": nmap_host,
        "discovery_scan": discovery,
        "assets": assets,
        "counts": counts,
    }
