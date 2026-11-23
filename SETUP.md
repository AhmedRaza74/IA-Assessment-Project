# Information Assurance project setup

The current phase is dependency installation only. Application development and lab assessments have not started.

## Host and storage

- Windows 11 Home, x64; Intel Core i7-12650H; approximately 32 GB RAM.
- VirtualBox 7.2.22 and Ubuntu on WSL2 were already installed.
- An existing Mininet-VM was detected and has not been changed.
- New installers and most tools use `D:\IA-Lab` because C: has limited free space. GNS3 installed to `C:\Program Files\GNS3` despite the requested D: destination.
- Existing VirtualBox defaults and VM locations have not been changed.

## Python project environment

Python 3.13 is installed at `D:\IA-Lab\Tools\Python313\python.exe`.
This workspace has its own `.venv`; packages are not installed globally.

Libraries selected for the proposed implementation:

| Library | Purpose |
| --- | --- |
| Flask | Local backend and dashboard routes |
| requests | Scanner API integration |
| defusedxml | Parse scanner XML without external-entity expansion |
| reportlab | Generate assessment PDFs |
| python-dotenv | Local configuration |
| pytest | Parser, risk scoring, and integration tests |
| sqlite3 (Python standard library) | Local assessment storage |

`requirements.in` records direct runtime dependencies; `requirements-dev.in` adds the test dependency. `requirements.lock.txt` records the exact installed runtime and development versions, including transitive dependencies.

To use the environment without changing PowerShell execution policy:

```powershell
.\.venv\Scripts\python.exe --version
.\.venv\Scripts\python.exe -m pip check
```

To recreate it using the installed Python:

```powershell
& 'D:\IA-Lab\Tools\Python313\python.exe' -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock.txt
```

Environment verification:

```powershell
& .\scripts\check_environment.ps1
# Include Docker client/server connectivity once Docker Desktop is running:
& .\scripts\check_environment.ps1 -CheckDockerEngine
```

The installed Metasploit image was verified as Framework 6.5.9-dev. Repeat its offline version check without downloading a different image:

```powershell
docker run --pull never --rm --network none metasploitframework/metasploit-framework@sha256:8096709486bce8b5f35980f2aea42dc7cd83e34ebbeb4d56eab3339847de258d ./msfconsole --version
```

## External project tools

Installation outcomes are recorded in `INSTALLATION_STATUS.md` after verification.

| Requirement | Intended setup |
| --- | --- |
| Git / GitHub | Git for Windows; GitHub account and repository connection later |
| Nmap | Windows scanner plus Npcap driver |
| GNS3 | Windows GUI/server; isolated topology and matching GNS3 VM later |
| VirtualBox / VMware | Reuse existing VirtualBox; a second hypervisor is unnecessary |
| Burp Suite / Caido | Use Burp Community for manual web assessment; Caido is an alternative |
| Nessus | Scanner installation, followed by user activation and plugin setup |
| Docker | Docker Desktop using WSL2, with its data disk on D: |
| Metasploit | Docker image; version check runs with networking disabled |
| pfSense | CE 2.9.0 installed and disk boot verified on D:; isolated lab network configuration next |
| Vulnerable target | Isolated VM or container selected during lab setup |
| NIST CSF 2.0 / CVSS | Framework and severity inputs, not programs to install |

Burp Community is a manual toolkit: do not assume that automated scanning or professional reporting features are available. Report ingestion will need to match the edition and export formats actually available in the lab.

## Account and lab setup steps

- Nessus requires activation and plugin initialization before scanning. A dedicated Ubuntu VM now stores the OS and scanner data on a 60 GB dynamic disk on D:. Use `https://localhost:8844` and see [the VM guide](NESSUS_VM.md). The original Windows installation separately retains its default `C:\ProgramData\Tenable\Nessus\nessus` data directory.
- The user obtained the Netgate Installer. Its checksum was verified and pfSense CE 2.9.0 was installed on D:. See [the firewall VM guide](PFSENSE_SETUP.md) for verified interfaces and remaining management access setup.
- No paid license, account registration, VM download, public-target assessment, or vulnerable container deployment is part of the completed Python setup.
- Docker first-run setup and client/server connectivity have been verified. Its optional account sign-in was skipped.
- GNS3 GUI installation does not by itself establish a working VM, packet-capture integration, or isolated network.

## Official references

- [Nmap Windows installation](https://nmap.org/book/inst-windows.html)
- [Nmap unattended installation and Npcap limitation](https://nmap.org/nmap-silent-install)
- [GNS3 Windows installation](https://docs.gns3.com/docs/getting-started/installation/windows)
- [GNS3 stable releases](https://github.com/GNS3/gns3-gui/releases)
- [Docker Windows installation and data-directory flags](https://docs.docker.com/desktop/setup/install/windows-install/)
- [Burp installation](https://portswigger.net/burp/documentation/desktop/getting-started/download-and-install)
- [Nessus installation](https://docs.tenable.com/nessus/Content/InstallNessusEssentialsProfessionalExpertOrManager.htm)
- [Nessus data directories](https://docs.tenable.com/nessus/10_8/Content/DataDirectories.htm)
- [pfSense installation media](https://docs.netgate.com/pfsense/en/latest/install/download-installer-image.html)
