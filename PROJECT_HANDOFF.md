# IA semester project handoff

Use this note to continue the Automated Cybersecurity Assessment & Risk Analysis Platform in another ChatGPT/Codex account. The active project folder is `C:\Users\ahmed\OneDrive\Documents\ChatGPT\IA Final Project`.

## Project goal

Build a local platform that imports scanner reports, groups findings by host/service, prioritizes risk using CVSS and context, maps results to NIST CSF 2.0, and shows a dashboard and assessment report.

## Current project code

- `scripts/import_nessus_html.py` parses a Nessus Essentials HTML report into normalized JSON schema version 2, retaining service/port/protocol/output when available and noting the no-credentials plugin when present.
- `risk_analysis.py` derives an explainable 0–100 priority from CVSS v3 (or a labelled severity estimate when CVSS is absent) and offers rule-based NIST CSF 2.0 category suggestions.
- `scripts/run_nmap_scan.py` runs scope-checked Nmap discovery/service scans of the lab from the scanner VM; `scripts/import_nmap_xml.py` converts Nmap XML; `correlation.py` matches Nmap and Nessus results by host and port (see [NMAP_MODULE.md](NMAP_MODULE.md)).
- `scripts/run_validation.py` runs Metasploit command-execution modules (read-only commands only) against the lab target from the scanner VM; `validation.py` attaches confirmed exploits to findings and services (see [VALIDATION.md](VALIDATION.md)). 3 vulnerabilities confirmed: vsftpd backdoor and Samba usermap (root), distcc (daemon).
- `compare.py` and the `/compare` page compare two scans of a host (resolved / new / unchanged) to verify remediation — the NIST CSF Recover view (see [RECOVER.md](RECOVER.md)).
- `app.py` serves a local Flask dashboard at `http://127.0.0.1:5000`.
- `templates/index.html` displays severity totals, scan authentication status, priority, asset/service evidence, suggested NIST CSF areas, and filterable/paginated findings.
- `data/imports/` holds local, git-ignored scan data: `Metasploitable2-Basic_jts6mp.json` (Basic-1, 7 Nov, 104 findings) and `Metasploitable2-Basic-2026-11-24_x256vr.json` (Basic-2, 24 Nov, 102 findings), both for host `10.77.20.100` and imported from detailed HTML exports with ports, services and evidence.
- Nessus Essentials does not offer `.nessus` exports for this account; use the HTML "Detailed Vulnerabilities By Host" export for ingestion (see [NESSUS_IMPORT.md](NESSUS_IMPORT.md)).
- NIST CSF category mappings in the dashboard are analyst suggestions based on finding-title rules, not definitive control mappings or a compliance assessment. Review them against report evidence.

## Lab state

- Hybrid lab, verified 23 November 2026: VirtualBox NAT/host-only adapters carry management traffic, and the GNS3 project `IA-Project` (`Switch1`, local compute) carries the isolated target segment. Full adapter mapping and checks are in [LAB_TOPOLOGY.md](LAB_TOPOLOGY.md).
- pfSense CE 2.9.0 VM: `IA-pfSense`, files on `D:\IA-Lab\VMs\IA-pfSense`. WAN em0 NAT, LAN em2 `192.168.56.2/24` (host-only), TARGETS em1 `10.77.20.1/24` via GNS3, DHCP `10.77.20.100-199`. Web UI: `https://192.168.56.2` from Windows.
- Nessus VM: `IA-Nessus-Ubuntu24`, management IP `192.168.56.10`, route to `10.77.20.0/24` through pfSense. Reaches Metasploitable (ping and TCP 21/22/23/25/80/5900).
- Metasploitable2: `IA-Metasploitable2`, DHCP host `10.77.20.100`, on GNS3 `Switch1` only. Nessus Basic Network Scans completed and found vulnerabilities; on 24 November, controlled Metasploit validation confirmed 3 of them using read-only command execution only (see [VALIDATION.md](VALIDATION.md)).
- Nessus web UI: `https://localhost:8844`. On 23 November the service was restarted after a stale PID file blocked startup, and plugin compilation started again; a fresh scan has not been run yet.
- In GNS3, keep "Allow GNS3 to use any configured VirtualBox adapter" off on every VirtualBox node, and shut guests down from inside before using GNS3 Stop.
- Credentials and private keys are stored under `D:\IA-Lab\Secrets`; do not copy those files into chat or source control.
- OWASP Juice Shop runs as a Docker container (`docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop`) at `http://127.0.0.1:3000`. A manual web assessment (Burp Community) confirmed 4 findings; see [WEB_APPLICATION.md](WEB_APPLICATION.md). `web.py` loads them; `scripts/import_burp_xml.py` imports a Burp Pro XML export.

## Run locally

```powershell
.\.venv\Scripts\python.exe .\scripts\import_nessus_html.py "D:\Downloads\Metasploitable2-Basic-2026-11-24_x256vr.html"
.\.venv\Scripts\python.exe .\app.py
```

Open `http://127.0.0.1:5000` on the same computer. Stop the server with Ctrl+C in its terminal.

## Next implementation steps

1. Done 24 November 2026: fresh scan `Metasploitable2-Basic-2026-11-24` (102 plugins) imported from the "Detailed Vulnerabilities By Host" HTML export, with ports, services and evidence. See [NESSUS_IMPORT.md](NESSUS_IMPORT.md). Tomcat AJP findings from the 7 November scan did not reappear.
2. Done 24 November 2026: isolation verified with pfSense filter logs. All target-initiated ICMP/TCP to management and the Internet was blocked by the "Block other target traffic" rule, and the pfSense web UI is reachable from Windows at `https://192.168.56.2`. See [LAB_TOPOLOGY.md](LAB_TOPOLOGY.md).
3. Done 24 November 2026: NIST CSF 2.0 suggestions reviewed against Nessus evidence and moved to subcategory level, with plugin-specific mappings for all Low-or-higher findings. See [NIST_MAPPING.md](NIST_MAPPING.md). Remaining: independent check by a team member.
4. Done 24 November 2026: printable/downloadable assessment report (`/report`) and CSV export (`/export.csv`), linked from the dashboard. See [NESSUS_IMPORT.md](NESSUS_IMPORT.md). Remaining: add analyst validation notes and references before submission.

## Starting a new chat

Open this project folder in the new account and attach or link `PROJECT_HANDOFF.md`. Tell the assistant to continue the IA project from this handoff and the existing workspace. The original chat itself will not be recreated by this file.
