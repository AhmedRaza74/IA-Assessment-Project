"""Reset the authorized local Nessus account without logging credentials."""
from datetime import datetime
from pathlib import Path
import secrets
import string
import subprocess

import requests
import urllib3


USERNAME = "ahmedrazaz"
PRIVATE_DIR = Path(r"D:\IA-Lab\Secrets\nessus-vm")
password = "Aa7!" + "".join(
    secrets.choice(string.ascii_letters + string.digits + "!@#%+-_")
    for _ in range(24)
)
result = subprocess.run([
    "ssh.exe", "-T", "-i", str(PRIVATE_DIR / "id_ed25519"),
    "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
    "-o", "UserKnownHostsFile=" + str(PRIVATE_DIR / "known_hosts"),
    "-p", "2224", "iaadmin@127.0.0.1",
    "sudo /opt/nessus/sbin/nessuscli chpasswd " + USERNAME,
], input=password + "\n" + password + "\n", text=True, capture_output=True)
output = (result.stdout + result.stderr).replace(password, "[REDACTED]")
if result.returncode != 0:
    print("Password reset command failed:", output[-1500:])
    raise SystemExit(1)

credential_file = PRIVATE_DIR / (
    "nessus-login-reset-" + datetime.now().strftime("%Y%m%d-%H%M%S") + ".txt"
)
with credential_file.open("x", encoding="utf-8") as stream:
    stream.write(
        "Nessus local login\n"
        "URL: https://localhost:8844\n"
        f"Username: {USERNAME}\n"
        f"Temporary password: {password}\n\n"
        "Change this temporary password in Nessus after signing in.\n"
        "Keep this file private. Do not share or upload it.\n"
    )
print("Reset command completed. Private login file:", credential_file)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
try:
    response = requests.post(
        "https://127.0.0.1:8844/session",
        json={"username": USERNAME, "password": password},
        verify=False, timeout=20,
    )
    if response.status_code == 200 and response.json().get("token"):
        print("Login verification: SUCCESS")
        token = response.json()["token"]
        logout = requests.delete(
            "https://127.0.0.1:8844/session",
            headers={"X-Cookie": "token=" + token}, verify=False, timeout=15,
        )
        print("Verification session cleanup HTTP status:", logout.status_code)
    else:
        print("Login verification HTTP status:", response.status_code)
        raise SystemExit(2)
except requests.RequestException as error:
    print("Password saved; login verification could not complete:", type(error).__name__)
    raise SystemExit(2)
