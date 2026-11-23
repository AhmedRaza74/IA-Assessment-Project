"""Install the authorized vulnerable target with only an internal lab NIC."""
import hashlib
from pathlib import Path
import subprocess

VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
BASE = Path(r"D:\IA-Lab")
NAME = "IA-Metasploitable2"
DEST = BASE / "VMs" / NAME
INSTALLER = BASE / "Installers" / "Metasploitable2"
ARCHIVE = INSTALLER / "metasploitable-linux-2.0.0.zip"
EXPECTED = "2ae8788e95273eee87bd379a250d86ec52f286fa7fe84773a3a8f6524085a1ff"


def run(*args):
    subprocess.run([str(arg) for arg in args], check=True)


existing = subprocess.check_output([VBOX, "list", "vms"], text=True)
if f'"{NAME}"' in existing or DEST.exists():
    raise SystemExit("Target VM or directory already exists; inspect before continuing")
with ARCHIVE.open("rb") as stream:
    if hashlib.file_digest(stream, "sha256").hexdigest() != EXPECTED:
        raise SystemExit("Metasploitable archive checksum mismatch")
images = list((INSTALLER / "Extracted").rglob("Metasploitable.vmdk"))
if len(images) != 1:
    raise SystemExit("Expected exactly one extracted Metasploitable system disk")
run(VBOX, "createvm", "--name", NAME, "--ostype", "Ubuntu",
    "--basefolder", BASE / "VMs", "--register")
disk = DEST / "metasploitable-system.vdi"
run(VBOX, "clonemedium", "disk", images[0], disk, "--format", "VDI")
run(VBOX, "modifyvm", NAME, "--memory", "1024", "--cpus", "1",
    "--firmware", "bios", "--x86-pae", "on", "--graphicscontroller", "vmsvga",
    "--vram", "16", "--audio-enabled", "off", "--boot1", "disk",
    "--boot2", "none", "--boot3", "none", "--boot4", "none",
    "--nic1", "intnet", "--intnet1", "IA-LAB", "--nic-type1", "82540EM",
    "--cable-connected1", "on")
run(VBOX, "storagectl", NAME, "--name", "IDE", "--add", "ide", "--controller", "PIIX4")
run(VBOX, "storageattach", NAME, "--storagectl", "IDE", "--port", "0",
    "--device", "0", "--type", "hdd", "--medium", disk)
run(VBOX, "startvm", NAME, "--type", "headless")
print("Metasploitable 2 booted for installation verification; its only NIC is IA-LAB internal.")
