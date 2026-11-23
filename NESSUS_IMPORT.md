# Nessus report import

Nessus Essentials reports that `.nessus` exports are unavailable in this edition, so the importer reads Nessus HTML reports and converts them to a versioned JSON document.

## Which HTML export to use

In Nessus, open the completed scan, then choose **Report → HTML → "Detailed Vulnerabilities By Host"**.

| Export | What the importer gets |
| --- | --- |
| Detailed Vulnerabilities By Host (recommended) | Severity, plugin ID, name, CVSS v3, synopsis, solution, and every affected protocol/port/service with its plugin output |
| Complete List of Vulnerabilities by Host | Summary table only: severity, plugin ID, name, CVSS. No ports, services or evidence |

## Run the import

From the project root:

```powershell
.\.venv\Scripts\python.exe .\scripts\import_nessus_html.py "D:\Downloads\Metasploitable2-Basic-2026-11-24_x256vr.html"
```

The output is written to `data/imports/<report-file-name>.json`. `data/` is git-ignored, so scan results stay local. Use `--output` to choose another path.

## JSON format (schema version 3)

- `source_format`: `nessus_html_detailed` or `nessus_html` (summary table).
- One finding per Nessus plugin. The detailed export repeats a plugin once per affected port; those sections are merged into the finding's `affected` list (`protocol`, `port`, `service`, `output`). `port`/`protocol`/`service` on the finding hold the first affected port; `plugin_output` joins the outputs (truncated to 4,000 characters).
- `cvss_v3` is only set when Nessus gives a real CVSS v3.0 score. In the summary export, a value with a trailing `*` is a CVSS v2-derived score and is stored as unavailable; the dashboard then uses a labelled severity estimate for priority.
- `services`: port inventory built from all affected ports, with the service name from Service Detection (plugin 22964) when available, and how many findings mention each port.
- `scan_authentication`: whether Nessus reported that no credentials were provided (plugin 110723).

Verified on 24 November 2026: the detailed and summary exports of the same scan gave the same 102 plugins and severity counts (6 Critical, 4 High, 17 Medium, 6 Low, 69 Info). The detailed export added ports for 89 findings and an inventory of 34 port/protocol pairs.

## Service names Nessus did not identify

Nessus left eight open ports on `10.77.20.100` without a service name: its SYN scanner only reported them open, and Unknown Service Detection could not identify 512, 514 and 8787. [service_hints.json](service_hints.json) fills these in when the dashboard loads a scan, and the dashboard and report show where each name came from:

| Port | Shown as | Source | Evidence (24 November 2026, from the Nessus VM) |
| --- | --- | --- | --- |
| 2121/tcp | ftp (ProFTPD 1.3.1) | Banner check | `220 ProFTPD 1.3.1 Server (Debian)` |
| 3306/tcp | mysql (MySQL 5.0.51a) | Banner check | MySQL greeting `5.0.51a-3ubuntu5` |
| 512/tcp | exec (rexec) | Assumed from port number | No banner (r-services do not send one) |
| 513/tcp | login (rlogin) | Assumed from port number | No banner |
| 514/tcp | shell (rsh) | Assumed from port number | No banner |
| 3632/tcp | distccd | Assumed from port number | No banner |
| 8180/tcp | http (Apache Tomcat 5.5, not responding) | Confirmed on host | `/etc/tomcat5.5/server.xml`: `<Connector port="8180">`; Tomcat 5.5 runs under `jsvc` as `tomcat55`. Accepts TCP but sent no HTTP reply within 60 s |
| 8787/tcp | drb (Ruby DRb time server) | Confirmed on host | `ruby /usr/sbin/druby_timeserver.rb` runs as root with `URI="druby://0.0.0.0:8787"`. DRb sends no banner |

For 8180 and 8787, network probes from the Nessus VM got no reply even after 60 seconds, so the services were identified on Metasploitable itself from the already logged-in `msfadmin` shell, without `sudo`: `netstat -tln`, `ps`, and the Tomcat and DRb config files.

**Tomcat and the missing Ghostcat finding.** `server.xml` defines four connectors (8180, 8443, 8009 AJP, 8082), but only 8180 was listening, about two hours after boot, and it did not answer HTTP. Most likely Tomcat's startup did not complete. That explains why the 24 November scan has no AJP Connector Detection (21186) or Ghostcat (134862) finding, while the 7 November scan had both. The vulnerable AJP connector is still configured, so the Ghostcat risk remains whenever Tomcat starts normally. The detailed export of the 7 November scan (imported 24 November as `Metasploitable2-Basic_jts6mp.json`) confirms it: Ghostcat (134862) and AJP Connector Detection (21186) are both reported on `tcp/8009/ajp13`.

## Imported scans

| Dashboard name | Scan time | Source file | Findings |
| --- | --- | --- | --- |
| Metasploitable2-Basic-1 | 7 Nov 2026, 13:41–14:51 | `Metasploitable2-Basic_jts6mp.html` (detailed) | 104 (7 Critical, 4 High, 17 Medium, 6 Low, 70 Info); 35 port/protocol pairs |
| Metasploitable2-Basic-2 | 24 Nov 2026, 00:15–00:54 | `Metasploitable2-Basic-2026-11-24_x256vr.html` (detailed) | 102 (6 Critical, 4 High, 17 Medium, 6 Low, 69 Info); 34 port/protocol pairs |

The dashboard numbers scans of the same target by scan start time, oldest first. The earlier summary-only import of the 7 November scan (`Metasploitable2-Basic_zms9ik.json`) was removed after the detailed import matched its 104 plugins and severities exactly. Apart from 8009/tcp (AJP), the port differences between the two scans are dynamic RPC ports (rpc-status, rpc-nlockmgr, rpc-mountd), which change on each boot.

The 2121 and 3306 banners took several seconds to arrive, most likely because those services look up the connecting address in DNS and the target cannot reach a DNS server. Banners were read with `nc` only; nothing was sent to the services beyond a newline or an HTTP HEAD request.

## Dashboard

The dashboard adds a transparent CVSS-based priority score, a clearly labelled severity estimate when CVSS is absent, asset context for single-host scans, a Port / Service column, the service inventory, and suggested NIST CSF 2.0 category areas. NIST mappings are analyst suggestions and must be reviewed against the actual evidence; they are not compliance claims. If a report has no port/evidence data, the dashboard shows it as unavailable instead of guessing.

## Assessment report and CSV

Each scan on the dashboard has three buttons:

- **View report** (`/report?scan=<file>`): a printable assessment report with scan details, a summary, scope and method, exposed services, every Low-or-higher finding (priority, CVSS, affected ports, synopsis, Nessus solution, suggested NIST CSF areas and up to 1,200 characters of evidence), a NIST CSF category count, informational findings and limitations. Use **Print / Save as PDF** in the report's toolbar to make a PDF.
- **Download report** (`/report?scan=<file>&download=1`): the same report as a standalone `.html` file.
- **Download CSV** (`/export.csv?scan=<file>`): every finding, one row per affected port, for Excel or further analysis.

The report text is generated from the imported data only. Add your own analysis, validation notes and references in the final submission.

Keep scans scoped to the isolated project lab.
