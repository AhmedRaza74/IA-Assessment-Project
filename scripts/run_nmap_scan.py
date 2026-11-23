"""Run an Nmap scan of an authorized lab target from the scanner VM and import it.

The scan runs on the Nessus Ubuntu VM (the only host pfSense allows to reach the
target network), the XML is copied back to data/nmap/, and then converted to JSON.

Examples (from the project root):
    .venv\\Scripts\\python.exe scripts\\run_nmap_scan.py 10.77.20.0/24 --discovery
    .venv\\Scripts\\python.exe scripts\\run_nmap_scan.py 10.77.20.100
"""
from __future__ import annotations

import argparse
from datetime import datetime
import ipaddress
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from import_nmap_xml import DEFAULT_OUTPUT_DIR, parse_nmap_xml  # noqa: E402

# Only the isolated lab target network may be scanned.
AUTHORIZED_NETWORKS = [ipaddress.ip_network("10.77.20.0/24")]

SCANNER = "iaadmin@127.0.0.1"
SCANNER_PORT = "2224"
KEY_DIR = Path(r"D:\IA-Lab\Secrets\nessus-vm")
SSH_OPTIONS = [
    "-i", str(KEY_DIR / "id_ed25519"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=accept-new",
    "-o", "UserKnownHostsFile=" + str(KEY_DIR / "known_hosts"),
]

PROFILES = {
    # Host discovery only (ARP/ICMP/TCP ping), no port scan.
    "discovery": ["-sn", "-n"],
    # All TCP ports, service/version detection and OS detection.
    "services": ["-sS", "-sV", "-O", "-p-", "-T4", "--reason", "-n"],
}


def authorized(target: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    network = ipaddress.ip_network(target, strict=False)
    if not any(network.subnet_of(allowed) for allowed in AUTHORIZED_NETWORKS
               if network.version == allowed.version):
        allowed = ", ".join(str(n) for n in AUTHORIZED_NETWORKS)
        raise SystemExit(f"Refusing to scan {target}: outside the authorized lab range ({allowed}).")
    return network


def run(command: list[str], timeout: int) -> None:
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        raise SystemExit(f"Command failed ({result.returncode}): {(result.stderr or result.stdout)[-800:]}")


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("target", help="Lab IP address or network, e.g. 10.77.20.100 or 10.77.20.0/24")
    cli.add_argument("--discovery", action="store_true", help="Host discovery only (nmap -sn)")
    cli.add_argument("--timeout", type=int, default=1800, help="Seconds to allow the scan (default 1800)")
    args = cli.parse_args()

    network = authorized(args.target)
    profile = "discovery" if args.discovery else "services"
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    single = network.num_addresses == 1
    target = str(network.network_address) if single else str(network)
    label = target if single else f"{network.network_address}_{network.prefixlen}"
    name = f"nmap-{profile}-{label}-{stamp}"
    remote = f"/tmp/{name}.xml"

    print(f"Running nmap {' '.join(PROFILES[profile])} {target} on the scanner VM ...")
    run(["ssh", *SSH_OPTIONS, "-p", SCANNER_PORT, SCANNER,
         " ".join(["sudo", "nmap", *PROFILES[profile], "-oX", remote, target, ">/dev/null"])],
        timeout=args.timeout)

    DEFAULT_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    local_xml = DEFAULT_OUTPUT_DIR / f"{name}.xml"
    run(["scp", *SSH_OPTIONS, "-P", SCANNER_PORT, f"{SCANNER}:{remote}", str(local_xml)], timeout=120)
    run(["ssh", *SSH_OPTIONS, "-p", SCANNER_PORT, SCANNER, f"sudo rm -f {remote}"], timeout=60)

    result = parse_nmap_xml(local_xml)
    local_json = local_xml.with_suffix(".json")
    local_json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    ports = sum(len(h["ports"]) for h in result["hosts"])
    print(f"{result['summary']}")
    print(f"{result['hosts_up']} host(s) up, {ports} open port(s). Saved {local_xml.name} and {local_json.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
