"""Convert an Nmap XML report into normalized JSON for the IA project."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_DIR = ROOT / "data" / "nmap"


def parse_nmap_xml(source: Path) -> dict:
    """Read hosts, open ports, service versions and OS guesses from Nmap -oX output.

    The XML is produced by our own scan runner against the isolated lab, so the
    standard-library parser is used. Only open (or open|filtered) ports are kept.
    """
    root = ET.parse(source).getroot()
    if root.tag != "nmaprun":
        raise ValueError("Not an Nmap XML report (root element is not <nmaprun>).")
    finished = root.find("runstats/finished")
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        addresses = {a.get("addrtype"): a.get("addr") for a in host.findall("address")}
        vendor = next((a.get("vendor") for a in host.findall("address") if a.get("vendor")), None)
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or not state.get("state", "").startswith("open"):
                continue
            service = port.find("service")
            svc = service.attrib if service is not None else {}
            ports.append({
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "state": state.get("state"),
                "reason": state.get("reason"),
                "service": svc.get("name"),
                "product": svc.get("product"),
                "version": svc.get("version"),
                "extrainfo": svc.get("extrainfo"),
                "method": svc.get("method"),          # "probed" or "table" (port-number guess)
                "confidence": int(svc["conf"]) if svc.get("conf") else None,
                "cpe": [c.text for c in service.findall("cpe")] if service is not None else [],
            })
        os_matches = [
            {"name": m.get("name"), "accuracy": int(m.get("accuracy", 0))}
            for m in host.findall("os/osmatch")[:3]
        ]
        hosts.append({
            "address": addresses.get("ipv4") or addresses.get("ipv6"),
            "mac": addresses.get("mac"),
            "mac_vendor": vendor,
            "status": status.get("state") if status is not None else None,
            "status_reason": status.get("reason") if status is not None else None,
            "hostnames": [h.get("name") for h in host.findall("hostnames/hostname")],
            "os_matches": os_matches,
            "ports": sorted(ports, key=lambda p: (p["port"], p["protocol"])),
        })
    return {
        "schema_version": 1,
        "source_format": "nmap_xml",
        "scan_type": "discovery" if "-sn" in (root.get("args") or "").split() else "services",
        "nmap_version": root.get("version"),
        "args": root.get("args"),
        "scan_start": root.get("startstr"),
        "scan_start_epoch": int(root.get("start")) if root.get("start") else None,
        "scan_end": finished.get("timestr") if finished is not None else None,
        "summary": finished.get("summary") if finished is not None else None,
        "hosts_up": sum(1 for h in hosts if h["status"] == "up"),
        "hosts": hosts,
    }


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report", type=Path, help="Nmap XML file (nmap -oX)")
    cli.add_argument("--output", type=Path, help="JSON destination (default: data/nmap/<name>.json)")
    args = cli.parse_args()
    try:
        result = parse_nmap_xml(args.report)
        output = args.output or DEFAULT_OUTPUT_DIR / f"{args.report.stem}.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, ET.ParseError) as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        return 1
    ports = sum(len(h["ports"]) for h in result["hosts"])
    print(f"Imported Nmap {result['scan_type']} scan: {result['hosts_up']} host(s) up, {ports} open port(s).")
    print(f"JSON saved to {output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
