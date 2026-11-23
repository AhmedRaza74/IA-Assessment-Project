"""Preserve original settings and configure GNS3 storage/appliance on D:."""
import configparser
from datetime import datetime
import json
from pathlib import Path
import shutil

settings = Path.home() / "AppData/Roaming/GNS3/2.2"
backup = Path(r"D:\IA-Lab\Secrets\gns3-backup") / datetime.now().strftime("%Y%m%d-%H%M%S")
backup.mkdir(parents=True, exist_ok=False)
data = Path(r"D:\IA-Lab\GNS3")
for filename in ("gns3_server.ini", "gns3_controller.ini", "gns3_gui.ini"):
    shutil.copy2(settings / filename, backup / filename)

for category in ("images", "projects"):
    target = data / category
    source = Path.home() / "GNS3" / category
    if source.exists():
        shutil.copytree(source, target, dirs_exist_ok=True)
    else:
        target.mkdir(parents=True, exist_ok=True)
(data / "logs").mkdir(parents=True, exist_ok=True)

server = settings / "gns3_server.ini"
config = configparser.ConfigParser(interpolation=None)
config.read(server, encoding="utf-8-sig")
if not config.has_section("Server"):
    config.add_section("Server")
config["Server"]["images_path"] = str(data / "images")
config["Server"]["projects_path"] = str(data / "projects")
with server.open("w", encoding="utf-8") as stream:
    config.write(stream)

controller = settings / "gns3_controller.ini"
document = json.loads(controller.read_text(encoding="utf-8-sig"))
document["gns3vm"].update({
    "enable": True, "engine": "virtualbox", "vmname": "GNS3 VM",
    "headless": True, "ram": 4096, "vcpus": 2,
    "allocate_vcpus_ram": True, "when_exit": "stop", "port": 80,
})
controller.write_text(json.dumps(document, indent=4) + "\n", encoding="utf-8")
print("Original settings backed up privately; existing image files copied, not moved.")
print("GNS3 images and projects:", data)
print("GNS3 appliance configured: VirtualBox / GNS3 VM / 2 CPUs / 4096 MB")
