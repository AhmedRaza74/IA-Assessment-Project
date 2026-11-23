"""Create a private read-only bootstrap CD for the dedicated project firewall."""
import io
import json
import secrets
import subprocess
from pathlib import Path

import pycdlib
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

folder = Path(r'D:\IA-Lab\Secrets\pfsense-vm')
folder.mkdir(parents=True, exist_ok=True)
identity = subprocess.check_output(['whoami'], text=True).strip()
subprocess.run(['icacls', str(folder), '/inheritance:r', '/grant:r',
                f'{identity}:(OI)(CI)F', 'SYSTEM:(OI)(CI)F'], check=True, capture_output=True)
keypath = folder / 'id_ed25519'
credentials = folder / 'admin-login.json'
if keypath.exists() or credentials.exists():
    raise SystemExit('Existing credentials found; refusing to replace them')
key = Ed25519PrivateKey.generate()
keypath.write_bytes(key.private_bytes(serialization.Encoding.PEM,
    serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
    serialization.PublicFormat.OpenSSH).decode()
data = {'username': 'admin', 'password': secrets.token_urlsafe(24),
        'url': 'https://192.168.56.2', 'public_key': pub}
credentials.write_text(json.dumps(data, indent=2), encoding='utf-8')
iso = pycdlib.PyCdlib()
iso.new(interchange_level=3, vol_ident='IA_BOOTSTRAP')
php = Path(__file__).with_name('pfsense_lab_setup.php').read_bytes()
encoded = json.dumps(data).encode()
iso.add_fp(io.BytesIO(php), len(php), '/SETUP.PHP;1')
iso.add_fp(io.BytesIO(encoded), len(encoded), '/SECRETS.JSON;1')
iso.write(str(folder / 'bootstrap.iso'))
iso.close()
print('Private bootstrap ISO and credentials created on D:; values not printed.')
