"""Diagnose the freshly imported vendor GNS3 VM on its host-only interface."""
from pathlib import Path
import argparse
import paramiko
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

parser = argparse.ArgumentParser()
parser.add_argument("--install-guest-tools", action="store_true")
args = parser.parse_args()

host_keys = Path(r"D:\IA-Lab\Secrets\gns3-backup\known_hosts")
client = paramiko.SSHClient()
if host_keys.exists():
    client.load_host_keys(str(host_keys))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
else:
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
try:
    # Public initial credentials shipped with the vendor appliance, not user credentials.
    client.connect("192.168.56.101", username="gns3", password="gns3",
                   look_for_keys=False, allow_agent=False, timeout=10,
                   auth_timeout=20, banner_timeout=20)
    client.save_host_keys(str(host_keys))
    command = (
        "uname -r; command -v VBoxService; "
        "systemctl list-unit-files --no-pager | grep -Ei 'vbox|virtualbox'; "
        "lsmod | grep vbox; ip -4 -o addr show; systemctl is-active gns3"
    )
    if args.install_guest_tools:
        command = (
            "sudo -n apt-get update && "
            "sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y virtualbox-guest-utils && "
            "sudo -n systemctl enable --now virtualbox-guest-utils && "
            "systemctl is-active virtualbox-guest-utils"
        )
    _, stdout, stderr = client.exec_command(command, timeout=60)
    for line in stdout:
        print(line.rstrip(), flush=True)
    errors = stderr.read().decode(errors="replace")
    if errors:
        print(errors, flush=True)
    status = stdout.channel.recv_exit_status()
    if status:
        raise SystemExit(status)
finally:
    client.close()
