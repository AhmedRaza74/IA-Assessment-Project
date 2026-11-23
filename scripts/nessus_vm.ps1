param(
    [ValidateSet('Status', 'Start', 'Stop', 'SSH')]
    [string]$Action = 'Status'
)

$ErrorActionPreference = 'Stop'
$vboxExecutable = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$vmName = 'IA-Nessus-Ubuntu24'
$keyDirectory = 'D:\IA-Lab\Secrets\nessus-vm'

switch ($Action) {
    'Status' {
        & $vboxExecutable showvminfo $vmName --machinereadable |
            Select-String '^(name|CfgFile|memory|cpus|VMState)=|^Forwarding\(|^"SATA-'
        Write-Output 'VM dashboard: https://localhost:8844 (available while the VM and Nessus service are running)'
    }
    'Start' { & $vboxExecutable startvm $vmName --type headless }
    'Stop' { & $vboxExecutable controlvm $vmName acpipowerbutton }
    'SSH' {
        & ssh.exe -i "$keyDirectory\id_ed25519" -o IdentitiesOnly=yes `
            -o StrictHostKeyChecking=accept-new `
            -o "UserKnownHostsFile=$keyDirectory\known_hosts" `
            -p 2224 iaadmin@127.0.0.1
    }
}

if ($LASTEXITCODE -ne 0) { throw "VM command failed with exit code $LASTEXITCODE" }
