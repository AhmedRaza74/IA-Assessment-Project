"""Convert a Burp Suite issues XML export into the project's web_assessment JSON.

Burp Suite Professional can export scanner issues as XML (right-click issues ->
"Report selected issues" -> XML). Burp Community has no automated scanner, so for
the Community edition the web findings are recorded manually in a JSON of the same
shape (see data/web/). This importer covers the Professional export path.

    .venv\\Scripts\\python.exe scripts\\import_burp_xml.py burp-issues.xml
"""
from __future__ import annotations

import argparse
import base64
import html
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_DIR = ROOT / "data" / "web"
SEVERITY_MAP = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW",
                "information": "INFO", "informational": "INFO", "critical": "CRITICAL"}


def text_of(node: ET.Element | None) -> str:
    if node is None:
        return ""
    raw = node.text or ""
    if node.get("base64") == "true":
        try:
            raw = base64.b64decode(raw).decode("utf-8", "replace")
        except (ValueError, UnicodeDecodeError):
            pass
    return re.sub(r"<[^>]+>", "", html.unescape(raw)).strip()


def parse_burp_xml(source: Path) -> dict:
    root = ET.parse(source).getroot()
    if root.tag != "issues":
        raise ValueError("Not a Burp issues XML export (root element is not <issues>).")
    findings = []
    for index, issue in enumerate(root.findall("issue"), start=1):
        host = issue.find("host")
        rr = issue.find("requestresponse")
        req = text_of(rr.find("request")) if rr is not None else ""
        resp = text_of(rr.find("response")) if rr is not None else ""
        findings.append({
            "id": f"WEB-{index:02d}",
            "title": text_of(issue.find("name")),
            "severity": SEVERITY_MAP.get(text_of(issue.find("severity")).lower(), "INFO"),
            "owasp_2021": "",
            "cwe": "",
            "endpoint": f"{(host.text or '').strip() if host is not None else ''}{text_of(issue.find('path'))}",
            "evidence_request": req[:1000],
            "evidence_response": resp[:1000],
            "impact": text_of(issue.find("issueBackground")),
            "remediation": text_of(issue.find("remediationBackground")),
            "confidence": text_of(issue.find("confidence")),
        })
    return {
        "schema_version": 1, "source": "web_assessment",
        "tool": "Burp Suite Professional (scanner export)",
        "target": findings[0]["endpoint"].split("/")[0] if findings else "",
        "application": "", "assessed_at": "",
        "note": "Imported from a Burp Suite issues XML export. Set owasp_2021/cwe per finding for NIST mapping.",
        "findings": findings,
    }


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("report", type=Path, help="Burp issues XML export")
    cli.add_argument("--output", type=Path)
    args = cli.parse_args()
    try:
        result = parse_burp_xml(args.report)
        out = args.output or OUTPUT_DIR / f"{args.report.stem}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, ET.ParseError) as exc:
        print(f"Import failed: {exc}", file=sys.stderr)
        return 1
    print(f"Imported {len(result['findings'])} Burp issue(s). JSON saved to {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
