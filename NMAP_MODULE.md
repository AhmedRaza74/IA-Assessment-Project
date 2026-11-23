# Nmap discovery and correlation module

Added on 24 November 2026 (proposal objective: "Perform network discovery and service identification using Nmap" and "Correlate findings from multiple tools").

## How it works

1. [scripts/run_nmap_scan.py](scripts/run_nmap_scan.py) takes a target IP or network, **refuses anything outside the authorized lab range `10.77.20.0/24`**, runs Nmap on the Nessus Ubuntu VM over SSH (the only host pfSense allows to reach the targets), copies the XML back to `data/nmap/` and converts it to JSON.
2. [scripts/import_nmap_xml.py](scripts/import_nmap_xml.py) converts any Nmap `-oX` file to JSON: hosts, status, OS guesses, and open ports with service, product, version and whether Nmap identified the service by probing or only from its port table.
3. [correlation.py](correlation.py) matches the newest Nmap service scan to each Nessus scan by host and port:
   - the services table gets **Version (Nmap)** and **Seen by** (`Nessus + Nmap`, `Nessus only`, `Nessus (Nmap scanned TCP only)`, `Nmap only`);
   - ports only Nmap found are added with 0 Nessus findings;
   - a service name that was only "assumed from port number" becomes "Confirmed by Nmap probe" when Nmap's version probe identified it;
   - a **Discovered Assets** panel lists live hosts from the newest discovery scan, with the Nmap OS guess for the assessed target.

## Usage

From the project root (the Nessus VM must be running):

```powershell
.\.venv\Scripts\python.exe .\scripts\run_nmap_scan.py 10.77.20.0/24 --discovery
.\.venv\Scripts\python.exe .\scripts\run_nmap_scan.py 10.77.20.100
```

| Profile | Nmap options | Purpose |
| --- | --- | --- |
| `--discovery` | `-sn -n` | Live hosts on the network, no port scan |
| default | `-sS -sV -O -p- -T4 --reason -n` | All 65,535 TCP ports, service versions, OS detection |

Then refresh the dashboard. Scan data stays in `data/nmap/`, which git ignores.

Nmap 7.94 was installed on the Nessus VM from the Ubuntu 24.04 repository (`apt-get install nmap`) on 24 November 2026. The Windows Nmap installation cannot reach the targets because pfSense only allows `192.168.56.10` into the target network.

## Results (24 November 2026)

**Host discovery of `10.77.20.0/24`** (4.4 s): 2 hosts up, `10.77.20.1` (pfSense gateway) and `10.77.20.100` (Metasploitable).

**Service scan of `10.77.20.100`** (384 s): 29 open TCP ports; OS `Linux 2.6.15 - 2.6.26` (100 %).

| Port | Nmap version | Note |
| --- | --- | --- |
| 21 | vsftpd 2.3.4 | |
| 22 | OpenSSH 4.7p1 Debian 8ubuntu1 | |
| 23 | Linux telnetd | |
| 25 | Postfix smtpd | |
| 53 | ISC BIND 9.4.2 | |
| 80 | Apache httpd 2.2.8 (Ubuntu) DAV/2 | |
| 111 | rpcbind 2 | |
| 139, 445 | Samba smbd 3.X - 4.X | |
| 512 | netkit-rsh rexecd | Confirms the name previously assumed from the port |
| 513 | login | Port-table guess only |
| 514 | Netkit rshd | Confirms the name previously assumed from the port |
| 1099 | GNU Classpath grmiregistry | |
| 1524 | Metasploitable root shell | The bind shell backdoor |
| 2049 | nfs 2-4 | |
| 2121 | ccproxy-ftp | Port-table guess only; the banner check showed ProFTPD 1.3.1 |
| 3306 | MySQL 5.0.51a-3ubuntu5 | Matches the banner check |
| 3632 | distccd v1 (GNU) 4.2.4 | Confirms the name previously assumed from the port |
| 5432 | PostgreSQL DB 8.3.0 - 8.3.7 | |
| 5900 | VNC protocol 3.3 | |
| 6000 | X11 (access denied) | |
| 6667 | UnrealIRCd | |
| **6697** | **UnrealIRCd** | **Found by Nmap only** |
| 8180 | (not identified) | Consistent with Tomcat not responding (see NESSUS_IMPORT.md) |
| 8787 | Ruby DRb RMI (Ruby 1.8) | Matches the host check |
| **33258** | **GNU Classpath grmiregistry** | **Found by Nmap only** |
| 38010, 57136, 58659 | RPC status, nlockmgr, mountd | Dynamic RPC ports |

**Correlation with Basic-2 (24 Nov Nessus scan):** 27 ports seen by both tools; all 7 Nessus-only entries are UDP (Nmap scanned TCP only); 2 TCP ports were seen by Nmap only (6697, 33258). Every TCP port Nessus reported was also found by Nmap.

**Correlation with Basic-1 (7 Nov Nessus scan):** this uses the same 24 November Nmap scan, so differences mostly reflect the time gap: 8009 (AJP, Tomcat) and three dynamic RPC ports were open on 7 November only.

## Limits

- Nmap scanned TCP only; UDP services come from Nessus.
- The dashboard uses the newest Nmap scan for a host, even if it was run on a different day from the Nessus scan; the scan time is shown next to the results.
- No Nmap scripts (`-sC`/NSE) are run; the module is for discovery and service identification only.
