# Web application assessment

Added on 24 November 2026 (proposal objective: "Assess a controlled web application using Burp Suite or Caido").

## Target

OWASP Juice Shop, run as a Docker container on the project host:

```powershell
docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop
```

It serves at `http://127.0.0.1:3000`. This is the team's own intentionally-vulnerable test application; no third-party site was tested. Stop it with `docker stop juice-shop`.

## Tool note: Burp Suite Community

The installed edition is **Burp Suite Community 2026.3.3**, which has no automated scanner, so web findings are produced by **manual testing** (proxy, intercept, Repeater) rather than an automated scan export. The findings below were confirmed by sending the requests directly and are recorded in `data/web/juiceshop-manual-20261124.json`. To reproduce in Burp: set the browser's proxy to Burp, browse Juice Shop, then replay each request in Repeater.

If Burp Suite **Professional** is used later, its scanner issues can be exported as XML and imported with [scripts/import_burp_xml.py](scripts/import_burp_xml.py), which writes the same JSON shape the dashboard reads.

## Findings (24 November 2026)

| # | Finding | Severity | OWASP 2021 | Evidence |
| --- | --- | --- | --- | --- |
| WEB-01 | SQL injection authentication bypass | Critical | A03 Injection (CWE-89) | `POST /rest/user/login` with email `' OR 1=1--` returns an admin JWT; a normal wrong login returns 401 |
| WEB-02 | Sensitive data exposure via `/ftp` listing | High | A01 Broken Access Control (CWE-548) | `GET /ftp` lists confidential files; `GET /ftp/acquisitions.md` returns a document marked "confidential". A KeePass database (`incident-support.kdbx`) is exposed |
| WEB-03 | File-type filter bypass with a poison null byte | High | A01 Broken Access Control (CWE-158) | `GET /ftp/coupons_2013.md.bak%2500.md` returns HTTP 200, serving a restricted `.bak` file |
| WEB-04 | Missing security headers (CSP, HSTS) | Low | A05 Security Misconfiguration (CWE-693) | `GET /` has no Content-Security-Policy and no Strict-Transport-Security (X-Frame-Options and X-Content-Type-Options are present) |

Each finding records the request, the response evidence, the impact and a remediation in the JSON, and is shown in the dashboard's **Web Application Findings** panel and the report's web section.

## How it fits the platform

- `web.py` loads the web assessment, assigns a priority from the severity, and maps each OWASP 2021 category to suggested NIST CSF 2.0 subcategories (`web.py` `OWASP_NIST`).
- The dashboard shows a Web Application Findings panel with severity counts, OWASP category, CWE, endpoint, evidence and NIST mapping.
- The downloadable report includes a web application section with full request/response evidence and remediation per finding.
- Web findings are a separate asset from the network (Nessus/Nmap) findings, so they are shown in their own section rather than mixed into the host scan.

## Scope and safety

Testing was limited to the team's own Juice Shop instance on `127.0.0.1`. The requests were read-only proofs (authentication attempt, file reads, header inspection); no data was modified and no account was altered.
