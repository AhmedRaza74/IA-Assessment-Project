param([switch]$CheckDockerEngine)

$ErrorActionPreference = 'Continue'
$projectRoot = Split-Path -Parent $PSScriptRoot
$pythonPath = Join-Path $projectRoot '.venv\Scripts\python.exe'
$toolsRoot = 'D:\IA-Lab\Tools'
$dockerBin = Join-Path $toolsRoot 'Docker\resources\bin'
if (Test-Path -LiteralPath $dockerBin) {
    # Existing terminals do not automatically inherit installer PATH changes.
    $env:Path = $dockerBin + [IO.Path]::PathSeparator + $env:Path
}

Write-Output 'IA project environment check'
Write-Output '============================'
if (Test-Path -LiteralPath $pythonPath) {
    & $pythonPath --version
    & $pythonPath -m pip check
    & $pythonPath -c "import flask, requests, defusedxml, reportlab, dotenv, pytest, sqlite3; from flask import Flask; app=Flask(__name__); app.add_url_rule('/health', view_func=lambda: {'status': 'ok'}); response=app.test_client().get('/health'); assert response.status_code == 200; assert response.json == {'status': 'ok'}; print('Python imports, SQLite, and Flask HTTP smoke check: OK')"
    if ($LASTEXITCODE -ne 0) { Write-Warning 'Python environment check failed.' }
} else {
    Write-Warning 'Project virtual environment is missing. See SETUP.md.'
}

$toolChecks = @(
    @{ Name = 'Git'; Path = "$toolsRoot\Git\cmd\git.exe"; Arguments = @('--version') },
    @{ Name = 'Nmap'; Path = "$toolsRoot\Nmap\nmap.exe"; Arguments = @('--version') },
    @{ Name = 'Docker CLI'; Path = "$toolsRoot\Docker\resources\bin\docker.exe"; Arguments = @('--version') },
    @{ Name = 'VirtualBox'; Path = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'; Arguments = @('--version') }
)
foreach ($toolCheck in $toolChecks) {
    if (Test-Path -LiteralPath $toolCheck.Path) {
        Write-Output "`n$($toolCheck.Name):"
        $toolExecutable = $toolCheck.Path
        $toolArguments = $toolCheck.Arguments
        & $toolExecutable @toolArguments
    } else {
        Write-Warning "$($toolCheck.Name) not found at $($toolCheck.Path)"
    }
}

foreach ($appCheck in @(
    @{ Name = 'GNS3'; Path = 'C:\Program Files\GNS3\gns3.exe' },
    @{ Name = 'Burp Suite Community'; Path = "$toolsRoot\BurpSuite\BurpSuiteCommunity.exe" },
    @{ Name = 'Nessus'; Path = "$toolsRoot\Nessus\nessuscli.exe" }
)) {
    Write-Output "$($appCheck.Name) executable present: $(Test-Path -LiteralPath $appCheck.Path)"
}

Get-Service -Name npcap,'Tenable Nessus' -ErrorAction SilentlyContinue |
    Select-Object Name, Status | Format-Table

if ($CheckDockerEngine) {
    $dockerPath = "$toolsRoot\Docker\resources\bin\docker.exe"
    if (Test-Path -LiteralPath $dockerPath) {
        & $dockerPath version
    }
}

Write-Output 'File presence alone does not verify GUI setup, licenses, VM integration, or scanner connectivity.'
