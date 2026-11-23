"""Convert a Nessus HTML scan report into normalized JSON for the IA project."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import html
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys


@dataclass
class Finding:
    severity: str
    plugin_id: str
    name: str
    cvss_v3: float | None
    service: str | None = None
    port: int | None = None
    protocol: str | None = None
    plugin_output: str | None = None
    cvss_v2: float | None = None


class NessusReportParser(HTMLParser):
    """Read the finding table in a Nessus HTML report, ignoring markup and scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: list[str] = []
        self.in_title = False
        self.in_host = False
        self.host_text: list[str] = []
        self.in_report = False
        self.in_row = False
        self.in_cell = False
        self.cell_text: list[str] = []
        self.row: list[str] = []
        self.finding_header: dict[str, int] | None = None
        self.findings: list[Finding] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "title":
            self.in_title = True
        if tag == "div" and attributes.get("id") == "id2":
            self.in_host = True
        if tag == "div" and attributes.get("id") == "report":
            self.in_report = True
        if self.in_report and tag == "tr":
            self.in_row = True
            self.row = []
        if self.in_report and self.in_row and tag in ("td", "th"):
            self.in_cell = True
            self.cell_text = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False
        if tag == "div" and self.in_host:
            self.in_host = False
        if self.in_report and self.in_cell and tag in ("td", "th"):
            self.row.append(" ".join("".join(self.cell_text).split()))
            self.in_cell = False
        if self.in_report and tag == "tr" and self.in_row:
            self._consume_row(self.row)
            self.row = []
            self.in_row = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title.append(data)
        if self.in_host:
            self.host_text.append(data)
        if self.in_cell:
            self.cell_text.append(data)

    def _consume_row(self, cells: list[str]) -> None:
        normalized = [" ".join(cell.split()) for cell in cells]
        labels = {value.casefold(): index for index, value in enumerate(normalized) if value}
        if {"severity", "plugin", "name"}.issubset(labels):
            self.finding_header = labels
            return
        if not self.finding_header:
            return
        header = self.finding_header

        def column(*labels: str) -> str:
            for label in labels:
                index = header.get(label)
                if index is not None and index < len(normalized):
                    return normalized[index].strip()
            return ""

        severity = column("severity").upper()
        plugin_id = column("plugin")
        name = column("name")
        if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "INFORMATIONAL"}:
            return
        if not plugin_id.isdigit() or not name:
            return
        cvss_text = column("cvss v3.0", "cvss v3", "cvss3").strip()
        # A trailing "*" marks a score Nessus derived from CVSS v2 because no
        # v3 vector exists, so it is not stored as a CVSS v3 score.
        try:
            score = float(cvss_text.rstrip("*"))
        except ValueError:
            score = None
        cvss = None if cvss_text.endswith("*") else score
        cvss_v2 = score if cvss_text.endswith("*") else None
        if severity == "INFORMATIONAL":
            severity = "INFO"
        port_text = column("port", "port/protocol").strip()
        port = None
        protocol = None
        if port_text:
            match = re.search(r"\b(\d{1,5})(?:\s*/\s*(tcp|udp))?\b", port_text, re.IGNORECASE)
            if match and int(match.group(1)) <= 65535:
                port = int(match.group(1))
                protocol = match.group(2).lower() if match.group(2) else None
        self.findings.append(Finding(
            severity, plugin_id, name, cvss,
            column("service", "svc") or None, port, protocol,
            column("plugin output", "output", "evidence") or None,
            cvss_v2,
        ))


# Header background colours used by the "Detailed Vulnerabilities By Host" HTML export.
DETAIL_SEVERITY_COLOURS = {
    "#91243E": "CRITICAL", "#DD4B50": "HIGH", "#F18C43": "MEDIUM",
    "#F8C851": "LOW", "#67ACE1": "INFO",
}
DETAIL_HEADER = re.compile(
    r'<div[^>]*?style="[^"]*?background:\s*(#[0-9A-Fa-f]{6})[^"]*"[^>]*'
    r'onclick="toggleSection[^>]*>\s*(\d+)\s+-\s+([^<]*)<'
)
DETAIL_LABEL = re.compile(r'<div class="details-header">(.*?)<div class="clear"></div>\s*</div>', re.S)
DETAIL_PORT = re.compile(r"<h2>\s*(tcp|udp|icmp)/(\d+)(?:/([^<]*))?\s*</h2>", re.I)
MAX_OUTPUT_CHARS = 4000


def html_to_text(fragment: str) -> str:
    """Convert a small report fragment to plain text, keeping line breaks."""
    text = re.sub(r"<br\s*/?>", "\n", fragment, flags=re.I)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    lines = [" ".join(line.split()) for line in text.splitlines()]
    return "\n".join(line for line in lines if line).strip()


def parse_detailed(text: str) -> tuple[list[dict], str | None]:
    """Parse a "Detailed Vulnerabilities By Host" export.

    That export repeats a plugin section once per affected port, so sections are
    merged into one finding per plugin with an ``affected`` list of ports.
    """
    headers = list(DETAIL_HEADER.finditer(text))
    by_plugin: dict[str, dict] = {}
    for index, match in enumerate(headers):
        colour, plugin_id, name = match.group(1).upper(), match.group(2), html.unescape(match.group(3)).strip()
        severity = DETAIL_SEVERITY_COLOURS.get(colour)
        if severity is None:
            continue
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        chunk = text[match.end():end]
        parts = DETAIL_LABEL.split(chunk)
        sections = {parts[i].strip(): parts[i + 1] for i in range(1, len(parts) - 1, 2)}

        finding = by_plugin.setdefault(plugin_id, {
            "severity": severity, "plugin_id": plugin_id, "name": name, "cvss_v3": None, "cvss_v2": None,
            "synopsis": html_to_text(sections.get("Synopsis", "")) or None,
            "solution": html_to_text(sections.get("Solution", "")) or None,
            "affected": [],
        })
        cvss_match = re.match(r"\s*(\d+(?:\.\d+)?)", html_to_text(sections.get("CVSS v3.0 Base Score", "")))
        if cvss_match and finding["cvss_v3"] is None:
            finding["cvss_v3"] = float(cvss_match.group(1))
        cvss2_match = re.match(r"\s*(\d+(?:\.\d+)?)", html_to_text(sections.get("CVSS v2.0 Base Score", "")))
        if cvss2_match and finding["cvss_v2"] is None:
            finding["cvss_v2"] = float(cvss2_match.group(1))

        output_html = sections.get("Plugin Output", "")
        port_matches = list(DETAIL_PORT.finditer(output_html))
        for p_index, port_match in enumerate(port_matches):
            p_end = port_matches[p_index + 1].start() if p_index + 1 < len(port_matches) else len(output_html)
            port = int(port_match.group(2))
            finding["affected"].append({
                "protocol": port_match.group(1).lower(),
                "port": port if 0 < port <= 65535 else None,
                "service": (port_match.group(3) or "").strip() or None,
                "output": html_to_text(output_html[port_match.end():p_end])[:MAX_OUTPUT_CHARS] or None,
            })

    findings = []
    for item in by_plugin.values():
        first = next((a for a in item["affected"] if a["port"]), item["affected"][0] if item["affected"] else None)
        outputs = [
            (f"{a['protocol']}/{a['port'] or 0}/{a['service'] or '-'}:\n{a['output']}")
            for a in item["affected"] if a["output"]
        ]
        findings.append({
            "severity": item["severity"], "plugin_id": item["plugin_id"], "name": item["name"],
            "cvss_v3": item["cvss_v3"], "cvss_v2": item["cvss_v2"],
            "service": first["service"] if first else None,
            "port": first["port"] if first else None,
            "protocol": first["protocol"] if first else None,
            "plugin_output": "\n\n".join(outputs)[:MAX_OUTPUT_CHARS] or None,
            "synopsis": item["synopsis"], "solution": item["solution"],
            "affected": item["affected"],
        })
    host_match = re.search(r">IP:</td>\s*<td[^>]*>\s*([^<\s]+)\s*<", text)
    return findings, host_match.group(1) if host_match else None


def host_detail(text: str, label: str) -> str | None:
    """Read a "Label:" row from the report's scan/host information tables."""
    match = re.search(rf">{re.escape(label)}:</td>\s*<td[^>]*>\s*([^<]+?)\s*<", text)
    return html.unescape(match.group(1)) if match else None


def services_from(findings: list[dict]) -> list[dict]:
    """Port/service inventory from every finding's affected ports.

    The service name reported by Service Detection (plugin 22964) wins when present.
    """
    inventory: dict[tuple[int, str], dict] = {}
    for finding in findings:
        for item in finding.get("affected", []):
            if not item["port"]:
                continue
            entry = inventory.setdefault((item["port"], item["protocol"]), {
                "port": item["port"], "protocol": item["protocol"], "service": item["service"],
                "finding_count": 0, "detected_by_22964": False,
            })
            entry["finding_count"] += 1
            if finding["plugin_id"] == "22964":
                entry["service"], entry["detected_by_22964"] = item["service"], True
            elif not entry["service"]:
                entry["service"] = item["service"]
    return sorted(inventory.values(), key=lambda s: (s["port"], s["protocol"]))


def parse_report(source: Path) -> dict:
    text = source.read_text(encoding="utf-8-sig", errors="replace")
    parser = NessusReportParser()
    parser.feed(text)
    detailed, detailed_host = parse_detailed(text)
    if detailed:
        findings, source_format = detailed, "nessus_html_detailed"
        hosts = [detailed_host] if detailed_host else []
    else:
        findings, source_format = [asdict(f) for f in parser.findings], "nessus_html"
        hosts = ["".join(parser.host_text).strip()] if parser.host_text else []
    if not findings:
        raise ValueError("No Nessus finding rows found. Supply a completed Nessus HTML report.")
    counts = Counter(finding["severity"] for finding in findings)
    return {
        "schema_version": 3,
        "source_format": source_format,
        "scan_name": "".join(parser.title).strip(),
        "hosts": hosts,
        "scan_start": host_detail(text, "Start time"),
        "scan_end": host_detail(text, "End time"),
        "host_os": host_detail(text, "OS"),
        "finding_count": len(findings),
        "severity_counts": {name: counts.get(name, 0) for name in
                             ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
        "scan_authentication": (
            "not_authenticated"
            if any(f["plugin_id"] == "110723" or "no credentials provided" in f["name"].casefold()
                   for f in findings)
            else "not_established"
        ),
        "services": services_from(findings),
        "findings": findings,
    }


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report", type=Path, help="Completed Nessus HTML report")
    cli.add_argument("--output", type=Path,
                     help="JSON destination (default: data/imports/<report-name>.json)")
    args = cli.parse_args()
    try:
        result = parse_report(args.report)
        output = args.output or Path("data/imports") / f"{args.report.stem}.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        return 1
    print(f"Imported {result['finding_count']} Nessus rows from {result['scan_name']}.")
    print("Severity counts: " + ", ".join(
        f"{severity.lower()}={count}" for severity, count in result["severity_counts"].items()))
    print(f"JSON saved to {output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
