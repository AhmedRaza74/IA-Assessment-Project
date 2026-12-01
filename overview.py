"""Project overview: prints what the platform does and what data it currently holds.

Run it any time to see, at a glance, every module and how many findings each produced.
    .venv\\Scripts\\python.exe overview.py
"""
from __future__ import annotations

import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def _count(pattern: str) -> int:
    return len(glob.glob(os.path.join(HERE, pattern)))


def line(char: str = "-", n: int = 62) -> None:
    print(char * n)


def main() -> None:
    line("=")
    print(" AUTOMATED CYBERSECURITY ASSESSMENT & RISK ANALYSIS PLATFORM")
    print(" Information Assurance - Semester Project overview")
    line("=")

    print("\nWHAT THIS PLATFORM DOES (pipeline):")
    steps = [
        ("1. Discovery  ", "Nmap scans the lab network to find live hosts/ports"),
        ("2. Scanning   ", "Nessus scans each host for known vulnerabilities (CVSS)"),
        ("3. Correlation", "Nmap + Nessus results are matched by host/port"),
        ("4. Validation ", "Metasploit safely confirms a few exploitable findings"),
        ("5. Web test   ", "Burp/Juice Shop web-application findings (OWASP Top 10)"),
        ("6. Risk + maps", "Every finding gets a priority score + NIST CSF 2.0,"),
        ("              ", "    ISO/IEC 27002 control(s) and a SETA recommendation"),
        ("7. Dashboard  ", "Flask web dashboard + downloadable report + CSV + compare"),
    ]
    for label, desc in steps:
        print(f"   {label}  {desc}")

    line()
    print("CURRENT DATA IN THE PROJECT:")

    # Nessus imports
    imports = sorted(glob.glob(os.path.join(HERE, "data", "imports", "*.json")))
    print(f"\n  Nessus scans imported : {len(imports)}")
    for p in imports:
        data = _load(p)
        findings = data.get("findings", data.get("vulnerabilities", []))
        hosts = data.get("hosts", [])
        print(f"     - {os.path.basename(p)}")
        print(f"         host(s): {', '.join(hosts) if hosts else 'n/a'} | "
              f"findings: {len(findings)}")

    # Nmap
    nmap = _count(os.path.join("data", "nmap", "*.json"))
    print(f"\n  Nmap discovery files  : {nmap}")

    # Validation
    val = sorted(glob.glob(os.path.join(HERE, "data", "validation", "*.json")))
    print(f"  Metasploit validations: {len(val)}")
    for p in val:
        data = _load(p)
        exploits = data.get("validated", data.get("results", data.get("exploits", [])))
        print(f"     - {os.path.basename(p)} | confirmed: {len(exploits)}")

    # Web
    web = sorted(glob.glob(os.path.join(HERE, "data", "web", "*.json")))
    print(f"  Web assessments       : {len(web)}")
    for p in web:
        data = _load(p)
        wf = data.get("findings", [])
        print(f"     - {os.path.basename(p)} | web findings: {len(wf)}")

    line()
    print("STANDARDS USED:")
    print("   - NIST CSF 2.0  (subcategory mapping per finding)")
    print("   - CVSS v2/v3    (vulnerability severity scoring)")
    print("   - ISO/IEC 27002:2022 (security control mapping)")
    print("   - SETA          (Security Education, Training & Awareness)")
    print("   - OWASP Top 10 2021 (web-application findings)")

    line()
    print("HOW TO RUN THE DASHBOARD:")
    print("   Double-click  Start-Dashboard.bat")
    print("   Then open     http://127.0.0.1:5000/")
    line("=")


if __name__ == "__main__":
    main()
