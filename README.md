# Automated Cybersecurity Assessment & Risk Analysis Platform

Information Assurance semester project. Environment setup and the first isolated Nessus scan are complete. The first implementation feature imports Nessus HTML reports into normalized JSON.

- [Setup instructions](SETUP.md)
- [Verified installation status and remaining lab setup](INSTALLATION_STATUS.md)
- [Nessus VM on D: and management commands](NESSUS_VM.md)
- [pfSense installation and VM network details](PFSENSE_SETUP.md)
- [Verified lab topology (VirtualBox + GNS3)](LAB_TOPOLOGY.md)
- [Nessus report import](NESSUS_IMPORT.md)
- [NIST CSF 2.0 mapping review](NIST_MAPPING.md)
- [Nmap discovery and correlation](NMAP_MODULE.md)
- [Controlled validation with Metasploit](VALIDATION.md)
- [Web application assessment (Juice Shop + Burp)](WEB_APPLICATION.md)
- [Recover: re-scan and compare](RECOVER.md)

Start the local dashboard from PowerShell:

```powershell
.\.venv\Scripts\python.exe .\app.py
```

Then open `http://127.0.0.1:5000`. The dashboard only listens on the local computer. Press Ctrl+C in its terminal to stop it. Each scan has **View report**, **Download report** and **Download CSV** buttons (see [Nessus report import](NESSUS_IMPORT.md)).
- [Python runtime dependencies](requirements.in)
- [Exact installed Python dependency versions](requirements.lock.txt)

The planned platform will import assessment results, correlate findings by asset/service, prioritize risk using CVSS and contextual factors, map activities to NIST CSF 2.0, and provide a dashboard and consolidated assessment reports.

Development follows the team's proposal. Assessment and validation will use the isolated project lab.
