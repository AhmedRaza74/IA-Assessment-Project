"""Create the approved D: Ubuntu VM from a checksum-verified official image.

Run once after the image download. This does not activate Nessus or scan targets.
The SSH private key stays outside the repository under D:\\IA-Lab\\Secrets.
"""

from io import BytesIO
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import uuid

import pycdlib


VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
BASE = Path(r"D:\IA-Lab")
NAME = "IA-Nessus-Ubuntu24"
VM_DIR = BASE / "VMs" / NAME
IMAGE_DIR = BASE / "Installers" / "Ubuntu24.04"
IMAGE = IMAGE_DIR / "ubuntu-24.04-server-cloudimg-amd64.vmdk"
KEY_DIR = BASE / "Secrets" / "nessus-vm"
KEY = KEY_DIR / "id_ed25519"


def run(*args):
    subprocess.run([str(arg) for arg in args], check=True)


def check_image():
    entries = [
        line.split()[0]
        for line in (IMAGE_DIR / "SHA256SUMS").read_text().splitlines()
        if line.split()[-1].lstrip("*") == IMAGE.name
    ]
    if len(entries) != 1:
        raise RuntimeError("Expected one Ubuntu checksum entry")
    with IMAGE.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual.lower() != entries[0].lower():
        raise RuntimeError("Ubuntu image checksum mismatch")


def create_seed(public_key):
    config = {
        "hostname": "ia-nessus",
        "manage_etc_hosts": True,
        "users": [{
            "name": "iaadmin",
            "gecos": "IA Lab Administrator",
            "groups": ["adm", "sudo"],
            "shell": "/bin/bash",
            "sudo": "ALL=(ALL) NOPASSWD:ALL",
            "lock_passwd": True,
            "ssh_authorized_keys": [public_key],
        }],
        "ssh_pwauth": False,
        "disable_root": True,
        "growpart": {"mode": "auto", "devices": ["/"]},
        "resize_rootfs": True,
        "timezone": "Asia/Karachi",
    }
    metadata = {"instance-id": str(uuid.uuid4()), "local-hostname": "ia-nessus"}
    network = {"version": 2, "ethernets": {"primary": {
        "match": {"name": "en*"}, "dhcp4": True,
    }}}
    files = [
        ("user-data", "/USERDATA.;1", "#cloud-config\n" + json.dumps(config)),
        ("meta-data", "/METADATA.;1", json.dumps(metadata)),
        ("network-config", "/NETWORK.;1", json.dumps(network)),
    ]
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
    streams = []
    for filename, iso_name, content in files:
        data = (content + "\n").encode()
        stream = BytesIO(data)
        streams.append(stream)
        iso.add_fp(stream, len(data), iso_path=iso_name,
                   rr_name=filename, joliet_path="/" + filename)
    iso.write(str(VM_DIR / "cloud-init.iso"))
    iso.close()


def main():
    existing = subprocess.check_output([VBOX, "list", "vms"], text=True)
    if f'"{NAME}"' in existing or VM_DIR.exists():
        raise RuntimeError("VM name or destination already exists; inspect before continuing")
    for port in (2224, 8844):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
    if not KEY_DIR.is_dir():
        raise RuntimeError("Create and restrict the VM SSH key directory first")
    if KEY.exists():
        raise RuntimeError("VM SSH key already exists; inspect before continuing")
    check_image()
    run("ssh-keygen.exe", "-q", "-t", "ed25519", "-N", "", "-f", KEY,
        "-C", "ia-nessus-local")
    run(VBOX, "createvm", "--name", NAME, "--ostype", "Ubuntu_64",
        "--basefolder", BASE / "VMs", "--register")
    disk = VM_DIR / "nessus-system.vdi"
    run(VBOX, "clonemedium", "disk", IMAGE, disk, "--format", "VDI")
    run(VBOX, "modifymedium", "disk", disk, "--resize", "61440")
    create_seed(KEY.with_suffix(".pub").read_text().strip())
    run(VBOX, "modifyvm", NAME, "--memory", "8192", "--cpus", "4",
        "--firmware", "efi", "--ioapic", "on", "--graphicscontroller", "vmsvga",
        "--vram", "16", "--audio-enabled", "off", "--boot1", "disk",
        "--boot2", "dvd", "--boot3", "none", "--boot4", "none",
        "--nic1", "nat", "--nic-type1", "82540EM", "--cable-connected1", "on",
        "--nat-pf1", "ssh,tcp,127.0.0.1,2224,,22",
        "--nat-pf1", "nessus,tcp,127.0.0.1,8844,,8834",
        "--uart1", "0x3F8", "4", "--uart-mode1", "file", VM_DIR / "serial.log")
    run(VBOX, "storagectl", NAME, "--name", "SATA", "--add", "sata",
        "--controller", "IntelAhci", "--portcount", "4", "--bootable", "on")
    run(VBOX, "storageattach", NAME, "--storagectl", "SATA", "--port", "0",
        "--device", "0", "--type", "hdd", "--medium", disk)
    run(VBOX, "storageattach", NAME, "--storagectl", "SATA", "--port", "1",
        "--device", "0", "--type", "dvddrive", "--medium", VM_DIR / "cloud-init.iso")
    run(VBOX, "startvm", NAME, "--type", "headless")
    print("VM started. SSH: iaadmin@127.0.0.1:2224; Nessus after installation: https://localhost:8844")


if __name__ == "__main__":
    main()
