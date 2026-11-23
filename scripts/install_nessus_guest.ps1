# Install the verified Nessus package into the already-created Ubuntu VM.
$ErrorActionPreference = 'Stop'
$keyDirectory = 'D:\IA-Lab\Secrets\nessus-vm'
$installerDirectory = 'D:\IA-Lab\Installers\Nessus'
$installerName = 'Nessus-10.12.6-ubuntu1604_amd64.deb'
$installerPath = Join-Path $installerDirectory $installerName
$metadata = Get-Content -LiteralPath (Join-Path $installerDirectory 'nessus-ubuntu-metadata.json') -Raw | ConvertFrom-Json
if ((Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash -ne $metadata.sha256) {
    throw 'Nessus installer checksum mismatch'
}

$sshOptions = @(
    '-i', "$keyDirectory\id_ed25519",
    '-o', 'IdentitiesOnly=yes',
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=30',
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', "UserKnownHostsFile=$keyDirectory\known_hosts"
)

& ssh.exe @sshOptions -p 2224 iaadmin@127.0.0.1 'cloud-init status; test -f /var/lib/cloud/instance/boot-finished'
if ($LASTEXITCODE -ne 0) { throw 'Guest first boot is not complete yet. Wait and rerun this script.' }

& scp.exe @sshOptions -P 2224 $installerPath "iaadmin@127.0.0.1:/home/iaadmin/$installerName"
if ($LASTEXITCODE -ne 0) { throw 'Package transfer to the VM failed' }

$guestCommand = "echo '$($metadata.sha256)  /home/iaadmin/$installerName' | sha256sum -c - && sudo dpkg -i /home/iaadmin/$installerName && sudo systemctl enable --now nessusd && sudo /opt/nessus/sbin/nessuscli --version && df -h / /opt/nessus && systemctl is-active nessusd"
& ssh.exe @sshOptions -p 2224 iaadmin@127.0.0.1 $guestCommand
if ($LASTEXITCODE -ne 0) { throw 'Nessus installation or service verification failed inside Ubuntu' }
