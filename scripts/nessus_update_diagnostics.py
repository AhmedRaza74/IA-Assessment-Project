"""Read relevant guest update errors, filtering credentials from log output."""
import subprocess

GUEST_SCRIPT = r'''
from pathlib import Path
import re

for name in ("backend.log", "nessuscli.log"):
    path = Path("/opt/nessus/var/nessus/logs") / name
    print("---", name, "---")
    if not path.exists():
        continue
    lines = path.read_text(errors="replace").splitlines()
    selected = [line for line in lines if re.search(
        r"error|fail|download|timeout|connect|certificate|update", line, re.I)]
    for line in selected[-25:]:
        if re.search(r"password|authorization|activation.code|subscription.login|subscription.password|token", line, re.I):
            print("[credential-related log line omitted]")
            continue
        line = re.sub(r"https?://[^\s\"<>]+", "[URL omitted]", line)
        line = re.sub(r"\b[A-Za-z0-9]{4}(?:-[A-Za-z0-9]{4}){4}\b", "[code omitted]", line)
        line = re.sub(r"\b[0-9a-fA-F]{24,}\b", "[identifier omitted]", line)
        print(line)
'''

result = subprocess.run([
    "ssh.exe", "-T", "-i", r"D:\IA-Lab\Secrets\nessus-vm\id_ed25519",
    "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
    "-o", r"UserKnownHostsFile=D:\IA-Lab\Secrets\nessus-vm\known_hosts",
    "-p", "2224", "iaadmin@127.0.0.1", "sudo python3 -",
], input=GUEST_SCRIPT, text=True, check=False)
raise SystemExit(result.returncode)
