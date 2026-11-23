# Installation status

Updated on 24 November 2026; initial installation was verified on 6 November. The lab, both Nessus scans and the platform's import, dashboard and report features are working. Network details are in [LAB_TOPOLOGY.md](LAB_TOPOLOGY.md); scan imports in [NESSUS_IMPORT.md](NESSUS_IMPORT.md).

| Component | Result | Location / evidence |
| --- | --- | --- |
| Python | Installed, 3.13.17 | `D:\IA-Lab\Tools\Python313\python.exe --version` |
| Project virtual environment | Ready | `.venv\Scripts\python.exe`; imports and Flask HTTP smoke check passed |
| Python dependency resolution | Passed | `pip check`: no broken requirements; exact versions in `requirements.lock.txt` |
| Git | Installed, 2.56.0.windows.4 | `D:\IA-Lab\Tools\Git\cmd\git.exe --version` |
| Nmap | Installed, 7.993 | `D:\IA-Lab\Tools\Nmap\nmap.exe --version` |
| Npcap | Installed, 1.90 | `npcap` driver service Running |
| VirtualBox | Already installed, 7.2.22r175245 | Existing Mininet VM retained |
| WSL2 / Ubuntu | Already available | Ubuntu command execution succeeded; Python 3.14.4 detected in Ubuntu |
| GNS3 GUI/server | Installed, 2.2.61 | `C:\Program Files\GNS3\gns3server.exe --version` |
| GNS3 lab project | Created and verified, 23 November | `D:\IA-Lab\GNS3\projects\IA-Project`: pfSense, Metasploitable and Nessus VirtualBox nodes plus `Switch1` (local compute) for the target segment. "Use any configured VirtualBox adapter" is off on every node |
| Burp Suite Community | Installed, 2026.3.3 | Installer exit 0; executable and Windows registration verified at `D:\IA-Lab\Tools\BurpSuite` |
| Nessus scanner | Installed, 10.12.6, build R20073 | `nessuscli --version`; Tenable Nessus service Running; program files on D: |
| Docker Desktop | Installed, 4.98.0 | `D:\IA-Lab\Tools\Docker`; UI reported Engine running |
| Docker Engine | Client/server verified, 29.9.2 | `docker version`; Linux engine, desktop-linux context |
| Docker Compose | Installed, v5.6.1 | `docker compose version` |
| Metasploit Framework | Container installed, 6.5.9-dev | `msfconsole --version` passed in an ephemeral container with `--network none` |
| Nessus Ubuntu VM | Running, Ubuntu 24.04.5 LTS | `IA-Nessus-Ubuntu24`; 4 vCPUs, 8 GB RAM; all VM files on D:. Adapter 1 NAT (forwards `127.0.0.1:8844` and `:2224`), adapter 2 host-only `192.168.56.10`, route to `10.77.20.0/24` via pfSense |
| Nessus inside Ubuntu | Ready and scanning, build R20073 | `/opt/nessus` on the D:-backed VDI; `https://localhost:8844` login works. Scans of `10.77.20.100` completed on 7 and 24 November. On 23 November a stale PID file stopped the service after a hard power-off; it was removed and the plugins recompiled (see [NESSUS_VM.md](NESSUS_VM.md)) |
| Wireshark | Installed, 4.6.7 x64 | Windows installation registration verified |
| GNS3 VM | Imported and controller-connected, 2.2.61 | `D:\IA-Lab\VMs\GNS3 VM`; 2 vCPUs / 4 GB RAM; guest utilities installed; local and VM compute connections verified |
| OWASP Juice Shop | Running web-app target, Docker | `docker run -d --name juice-shop -p 3000:3000 bkimminich/juice-shop`; serves `http://127.0.0.1:3000`. Manual web assessment confirmed 4 findings (see [WEB_APPLICATION.md](WEB_APPLICATION.md)) |
| Metasploitable 2 | Booted and reachable | `D:\IA-Lab\VMs\IA-Metasploitable2`; single NIC on GNS3 `Switch1`; DHCP address `10.77.20.100`. Reachable from Nessus only; its outbound traffic is blocked by pfSense |
| pfSense CE | Configured, 2.9.0-RELEASE | `D:\IA-Lab\VMs\IA-pfSense`; 2 vCPUs / 2 GB RAM / 32 GB dynamic VDI. WAN em0 NAT `10.0.2.15`, LAN em2 host-only `192.168.56.2`, TARGETS em1 `10.77.20.1/24` via GNS3. Web UI `https://192.168.56.2` returns HTTP 200 from Windows. Isolation verified with filter logs on 24 November |
| Nessus HTML import | Working, detailed and summary exports | `scripts\import_nessus_html.py`. Both scans imported from "Detailed Vulnerabilities By Host" HTML: Basic-1 (7 Nov) 104 findings, Basic-2 (24 Nov) 102 findings, with ports, services, evidence and CVSS v3/v2 |
| Nmap on scanner VM | Installed, 7.94 (Ubuntu package) | Installed 24 Nov on `IA-Nessus-Ubuntu24`; used by `scripts/run_nmap_scan.py` for lab discovery and service scans (see [NMAP_MODULE.md](NMAP_MODULE.md)) |
| Metasploit on scanner VM | Installed, 6.5.12 (Rapid7 apt) | Installed 24 Nov on `IA-Nessus-Ubuntu24`; used by `scripts/run_validation.py` to confirm 3 vulnerabilities in the lab (see [VALIDATION.md](VALIDATION.md)) |
| Dashboard and report | Working | `app.py` at `http://127.0.0.1:5000`: findings, priority, service inventory, NIST CSF 2.0 suggestions, printable/downloadable report and CSV export |

## History notes (6–7 November)

The user provided the official Netgate v1.2 AMD64 installer. Its SHA256 matched the publisher's checksum, and the compressed copy and extracted ISO are retained on D:. pfSense CE 2.9.0 was installed with UFS/GPT on the VM's sole 32 GB virtual disk, and boot from that disk was verified after ejecting the ISO. At installation the console showed WAN `10.0.2.15/24` and LAN `192.168.1.1/24`; interfaces were later reassigned as listed in the table above. See `PFSENSE_SETUP.md`.
On 7 November the Nessus core log confirmed `Plugins rebuilt successfully` and `Nessus is ready`, and the guest disk had approximately 43 GiB free. Scanner readiness was later confirmed by completed scans.
At resumption C: had approximately 0.7 GB free and only 1.2 GB physical RAM was free; the Windows pagefile allocation was about 9.5 GiB. Idle GNS3 VM was shut down normally after confirming zero open GNS3 projects. Metasploitable did not complete the normal shutdown request, so its state was saved to D: without discarding it. Free physical RAM increased to approximately 5.9 GB. Nessus remained running. No Windows pagefile or other system storage settings were changed.
GNS3's local image and project paths now use `D:\IA-Lab\GNS3`; original settings were backed up privately and existing generated image files were copied without deleting their originals.
GNS3 appliance SHA256: `7d21999cbd85ac27b30036de03598ae24aefa71dbef2f27cb9a1bd21a7f74e55`.
Metasploitable archive SHA256: `2ae8788e95273eee87bd379a250d86ec52f286fa7fe84773a3a8f6524085a1ff`.
Juice Shop image: `bkimminich/juice-shop@sha256:42843723a7bf4246aa5d63c324978b17ef296ac78434aeddd34c427bfb5853f4`.

The VM disk is independently cloned from Canonical's official Ubuntu Server 24.04 image, with SHA256 `9a1e3959c9f4ad9d4752101fd4ff9a43191fb7d72e61fa20e033f9fd235ce794`.
VirtualBox confirmed 61,440 MB capacity. Ubuntu confirmed a 60 GB disk, a 58 GiB root filesystem, and approximately 55 GiB available after Nessus installation.
The Linux Nessus installer was verified on both host and guest against Tenable's SHA256 `a731a4a17d5d652268a21adebeee0ccdbce45050a01532ec42d8e63a435fa4e3`.
The local HTTPS dashboard is reachable. The user completed the activation/account wizard. The initial plugin download failed with a network receive error, then a CLI retry completed successfully on 7 November. Installed plugin feed: `202611060731`. After a service restart the failed-download status cleared; compilation subsequently completed and the service log confirmed readiness.

Metasploit image: `metasploitframework/metasploit-framework@sha256:8096709486bce8b5f35980f2aea42dc7cd83e34ebbeb4d56eab3339847de258d`.
The version check did not configure a Metasploit database or connect the container to lab targets.

## Remaining setup

1. Nothing has been committed to git yet, and no GitHub remote is connected.
2. (Done 24 Nov) OWASP Juice Shop web assessment is complete; see [WEB_APPLICATION.md](WEB_APPLICATION.md).
3. pfSense SSH is not enabled; management is by console and web UI.
4. The separate original Windows Nessus installation still uses its default C: data directory; the lab uses the Ubuntu scanner.

## Done since 7 November

- 23 Nov: GNS3 project built; Nessus and pfSense management moved back to VirtualBox NAT/host-only adapters after a GNS3 Cloud bridge to the host-only adapter failed ("Destination Host Unreachable"). See [LAB_TOPOLOGY.md](LAB_TOPOLOGY.md).
- 23 Nov: Nessus service recovered from a stale PID file.
- 24 Nov: Fresh scan of `10.77.20.100` (Basic-2); both scans re-imported from detailed HTML exports.
- 24 Nov: pfSense isolation verified: every target-initiated ICMP/TCP attempt to management and the Internet was blocked and logged by the "Block other target traffic" rule.
- 24 Nov: Services Nessus did not name (2121, 3306, 512–514, 3632, 8180, 8787) identified by banner checks or on the host. See [NESSUS_IMPORT.md](NESSUS_IMPORT.md).
- 24 Nov: Nmap module: host discovery (2 hosts) and a full TCP service scan of `10.77.20.100` (29 open ports), correlated with both Nessus scans.
- 24 Nov: Controlled validation: Metasploit confirmed 3 exploitable vulnerabilities on `10.77.20.100` (vsftpd backdoor and Samba usermap as root, distcc as daemon) using read-only command execution only.
- 24 Nov: Web application assessment of OWASP Juice Shop (Docker) confirmed 4 findings (SQLi auth bypass, /ftp sensitive data exposure, null-byte filter bypass, missing security headers).
- 24 Nov: NIST CSF 2.0 suggestions reviewed at subcategory level. See [NIST_MAPPING.md](NIST_MAPPING.md).
- Through 24 November the only target interaction was scanning and reachability tests. Controlled validation on 24 November then ran selected Metasploit modules against the lab target, each executing read-only commands only (`id`, `uname -a`); no data was changed, no service stopped, no persistence added. See [VALIDATION.md](VALIDATION.md).

## Storage and operational notes

- Installers are retained under `D:\IA-Lab\Installers`; their checksums were validated against publisher or winget metadata before installation.
- Python, Git, Nmap, Burp, Nessus program files, and Docker program files are on D:.
- Docker's data disk was verified at `D:\IA-Lab\DockerData\disk\docker_data.vhdx`; the WSL system disk is also under `D:\IA-Lab\DockerData`.
- GNS3 installed to its default C: directory despite the requested D: destination.
- The separate Windows Nessus installation retains its default ProgramData location on C:. The activated Ubuntu scanner's OS, plugins and data are on D:.
- The new Ubuntu VM uses `D:\IA-Lab\VMs\IA-Nessus-Ubuntu24\nessus-system.vdi` for its operating system and Nessus data. See `NESSUS_VM.md` for start, stop, and SSH commands.
- Existing terminal sessions may require a restart to see new PATH entries. The environment checker supplies Docker's bin directory in its own process environment.
- No exploit execution, public service exposure, paid subscription, or new account registration has been performed. The dashboard listens on `127.0.0.1` only.
- Stop the lab by shutting each guest down from inside (Nessus and Metasploitable: `sudo poweroff`; pfSense: console option 6) before using GNS3 Stop, which is a hard power-off.
