# Automated Cybersecurity Assessment & Risk Analysis Platform

Information Assurance semester project (team project, FAST NUCES Karachi).

We built an isolated lab, ran a full vulnerability assessment against deliberately vulnerable targets, confirmed the findings, and built a Python platform that brings all the results together, ranks the risk and produces a report.

## What we found

| Area | Tools | Result |
| --- | --- | --- |
| Network discovery | Nmap | Full TCP scan of the target (all 65,535 ports): 29 open services with versions and OS detection. Two ports were found by Nmap only. |
| Vulnerability scanning | Nessus Essentials | Two scans of Metasploitable2 (104 and 102 findings), imported and compared to check what changed. |
| Exploit validation | Metasploit | 3 remote code execution flaws confirmed: vsftpd 2.3.4 backdoor (root), Samba usermap script (root), distccd (daemon). Nessus had not flagged any of the three. |
| Web application | Burp Suite (manual testing) | OWASP Juice Shop: SQL injection login bypass (Critical), sensitive file exposure / broken access control (High), null-byte filter bypass (High), missing security headers (Low). |

Every finding has its evidence, impact and remediation advice in the report.

## What the platform does

- Imports Nessus, Nmap and Burp results into one format
- Correlates findings by host, port and service across tools
- Gives each finding a 0–100 priority from CVSS and context (validated exploits rank higher)
- Maps findings to NIST CSF 2.0 subcategories and OWASP Top 10 2021
- Compares two scans to show resolved, new and unchanged issues
- Shows everything in a local Flask dashboard, with a downloadable report and CSV export

## Lab

pfSense firewall, VirtualBox and GNS3, with the target network fully isolated from the internet and from the management network (verified with pfSense logs). All testing stayed inside this lab and on our own Juice Shop instance. Exploit validation used read-only proof commands only.

## Deliverables

- [Final report (PDF)](IA-Final-ProjectReport.pdf)
- [Final presentation](IA-Final-Presentation.pptx)

## Documentation

- [Setup instructions](SETUP.md)
- [Installation status](INSTALLATION_STATUS.md)
- [Lab topology (VirtualBox + GNS3)](LAB_TOPOLOGY.md)
- [pfSense setup](PFSENSE_SETUP.md)
- [Nessus VM](NESSUS_VM.md)
- [Nessus report import](NESSUS_IMPORT.md)
- [Nmap discovery and correlation](NMAP_MODULE.md)
- [Controlled validation with Metasploit](VALIDATION.md)
- [Web application assessment (Juice Shop + Burp)](WEB_APPLICATION.md)
- [NIST CSF 2.0 mapping](NIST_MAPPING.md)
- [Recover: re-scan and compare](RECOVER.md)

## Running it

```powershell
.\.venv\Scripts\python.exe .\app.py
```

Then open `http://127.0.0.1:5000`. The dashboard only listens on the local computer. Press Ctrl+C to stop it.

For a quick summary of every module and its data, run `Show-Overview.bat`.

Dependencies: [requirements.in](requirements.in) (exact versions in [requirements.lock.txt](requirements.lock.txt)).
