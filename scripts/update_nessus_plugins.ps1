# Retry the plugin feed on the D:-backed VM without changing registration.
$ErrorActionPreference = 'Stop'
$keyDirectory = 'D:\IA-Lab\Secrets\nessus-vm'
& ssh.exe -T -i "$keyDirectory\id_ed25519" `
    -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 `
    -o ServerAliveInterval=15 -o ServerAliveCountMax=4 `
    -o "UserKnownHostsFile=$keyDirectory\known_hosts" `
    -p 2224 iaadmin@127.0.0.1 `
    'sudo /opt/nessus/sbin/nessuscli update --plugins-only'
if ($LASTEXITCODE -ne 0) { throw "Nessus plugin update failed with exit code $LASTEXITCODE" }
