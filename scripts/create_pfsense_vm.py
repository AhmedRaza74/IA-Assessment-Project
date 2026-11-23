"""Prepare the D:-backed firewall VM; the verified ISO is attached separately."""
from pathlib import Path
import subprocess

VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
BASE = Path(r"D:\IA-Lab\VMs")
NAME = "IA-pfSense"
folder = BASE / NAME
registered = subprocess.check_output([VBOX, "list", "vms"], text=True)
if f'"{NAME}"' in registered or folder.exists():
    raise SystemExit("Firewall VM or destination already exists; inspect before continuing")


def run(*args):
    subprocess.run([str(arg) for arg in args], check=True)


run(VBOX, "createvm", "--name", NAME, "--ostype", "FreeBSD_64",
    "--basefolder", BASE, "--register")
disk = folder / "pfsense-system.vdi"
run(VBOX, "createmedium", "disk", "--filename", disk, "--size", "32768",
    "--format", "VDI", "--variant", "Standard")
run(VBOX, "modifyvm", NAME, "--memory", "2048", "--cpus", "2",
    "--firmware", "bios", "--ioapic", "on", "--audio-enabled", "off",
    "--graphicscontroller", "vmsvga", "--vram", "16",
    "--boot1", "dvd", "--boot2", "disk", "--boot3", "none", "--boot4", "none",
    "--nic1", "nat", "--nic-type1", "82540EM", "--cable-connected1", "on",
    "--nic2", "intnet", "--intnet2", "IA-LAB", "--nic-type2", "82540EM",
    "--cable-connected2", "on")
run(VBOX, "storagectl", NAME, "--name", "SATA", "--add", "sata",
    "--controller", "IntelAhci", "--portcount", "4", "--bootable", "on")
run(VBOX, "storageattach", NAME, "--storagectl", "SATA", "--port", "0",
    "--device", "0", "--type", "hdd", "--medium", disk)
run(VBOX, "storageattach", NAME, "--storagectl", "SATA", "--port", "1",
    "--device", "0", "--type", "dvddrive", "--medium", "emptydrive")
(Path(r"D:\IA-Lab\Installers\pfSense")).mkdir(parents=True, exist_ok=True)
print("Firewall VM prepared on D:, 2 CPUs, 2 GB RAM, 32 GB dynamic disk.")
print("VM left powered off. pfSense OS is not installed; verified AMD64 ISO required.")
