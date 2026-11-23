# Controlled validation with Metasploit

Added on 24 November 2026 (proposal objective: "Validate selected vulnerabilities only inside the isolated lab environment" and "validation status will become an additional risk-prioritization factor").

## What it does

[scripts/run_validation.py](scripts/run_validation.py) runs a fixed set of Metasploit command-execution modules against the authorized lab target and records, for each, whether a shell was obtained and the proof command output. **Only read-only commands are run inside the session** (`id; uname -a; hostname`); no data on the target is changed and no destructive payload is used. The target is restricted to the lab range `10.77.20.0/24`.

Metasploit runs on the Nessus Ubuntu VM (`192.168.56.10`), the only host pfSense lets reach the targets. Metasploit Framework 6.5.12 was installed there on 24 November 2026 from Rapid7's apt repository.

### Why bind payloads

pfSense blocks target-initiated traffic back to the scanner (the isolation rule). A reverse shell would have the target connect back to the scanner, which is blocked, so reverse payloads fail. The modules therefore use **bind payloads**: the target opens a listening port and the scanner connects to it (scanner → target, which pfSense allows). The vsftpd module uses its target 1 (the backdoor shell on 6200/TCP) for the same reason.

## Usage

From the project root, with the lab running:

```powershell
.\.venv\Scripts\python.exe .\scripts\run_validation.py 10.77.20.100
```

Output goes to `data/validation/` (git-ignored): a JSON record and the raw Metasploit log. The dashboard and report pick up the newest run for the target automatically.

## Modules and results (24 November 2026)

| Confirmed vulnerability | CVE | Port | Module | Access |
| --- | --- | --- | --- | --- |
| vsftpd 2.3.4 smiley-face backdoor | CVE-2011-2523 | 21/tcp | `exploit/unix/ftp/vsftpd_234_backdoor` | **root** (uid=0) |
| distccd v1 remote command execution | CVE-2004-2687 | 3632/tcp | `exploit/unix/misc/distcc_exec` | daemon (uid=1) |
| Samba username map script | CVE-2007-2447 | 445/tcp | `exploit/multi/samba/usermap_script` | **root** (uid=0) |

All three opened a command shell and returned the proof output (e.g. `uid=0(root) gid=0(root)`).

**None of these three was individually flagged in the Nessus findings** — Nessus detected the vsftpd *service* but not its backdoor, and did not report the distcc or Samba usermap vulnerabilities at all. So validation here extends coverage *beyond* the scanner, which is a useful result in its own right.

The UnrealIRCd 3.2.8.1 backdoor (6667/tcp) was also tried. Its automatic check reported the target vulnerable, but the bind payload did not open a session reliably across several attempts, so it was dropped from the automated set rather than reported as a confirmed shell.

## How validation feeds the platform

- **Controlled Validation panel** (dashboard and report): lists each confirmed vulnerability with CVE, port, module, access gained and the proof command output. This is the primary output.
- **Service inventory**: ports that were exploited (21, 445, 3632) are marked "exploited".
- **Priority**: a Nessus finding that is the *same* vulnerability as a validated exploit (matched by Nessus plugin id or CVE, not by port) gains +15 priority points, capped at 100, and its basis records "+ validated". For the 24 November data this matches no existing finding, because Nessus did not flag these specific vulnerabilities; the mapping is in [validation.py](validation.py) and applies to any future scan that does.

## Safety and scope

- Testing was limited to the isolated lab target the team owns; nothing outside `10.77.20.0/24` can be validated by the script.
- Only read-only proof commands were run; no files were changed, no services stopped, no persistence added.
- The sessions were closed after each module (`sessions -K`).
