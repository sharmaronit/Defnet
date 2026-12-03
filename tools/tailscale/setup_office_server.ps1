<#
.SYNOPSIS
    Publish the DefendNet server on this office PC to every company laptop,
    whatever network the laptop is on, through Tailscale.
.DESCRIPTION
    Tailscale puts the office PC and the laptops on one private, encrypted
    network. "tailscale serve" then gives this PC a fixed HTTPS address,
    https://<pc-name>.<tailnet>.ts.net, that forwards to the local backend
    (http://127.0.0.1:8010). No router ports are opened and the address does
    not change when the Wi-Fi does.

    The script:
      1. checks Tailscale is installed, signed in, and has MagicDNS and HTTPS on;
      2. starts "tailscale serve" in the background (it survives reboots);
      3. saves the address to .defendnet-server-url (not committed);
      4. checks /api/health through the new address;
      5. with -BuildBundles, rebuilds the laptop bundles to use that address.

    Start DefendNet first (run.ps1) so the health check can pass.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\tailscale\setup_office_server.ps1 -BuildBundles
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\tailscale\setup_office_server.ps1 -Stop
#>
[CmdletBinding()]
param(
    [int]$BackendPort = 8010,
    [switch]$BuildBundles,
    [switch]$Stop
)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$savedUrlPath = Join-Path $projectRoot '.defendnet-server-url'

function Write-Step([string]$Message) { Write-Host "[DefendNet Tailscale] $Message" -ForegroundColor Cyan }

function Find-Tailscale {
    $cmd = Get-Command tailscale.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($candidate in @("$env:ProgramFiles\Tailscale\tailscale.exe", "${env:ProgramFiles(x86)}\Tailscale\tailscale.exe")) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) { return $candidate }
    }
    return $null
}

$tailscale = Find-Tailscale
if (-not $tailscale) {
    Write-Host 'Tailscale is not installed on this PC.' -ForegroundColor Yellow
    Write-Host '  1. Install it from https://tailscale.com/download/windows (about 50 MB, installs to C:).'
    Write-Host '  2. Sign in with the company account.'
    Write-Host '  3. Run this script again.'
    exit 1
}

if ($Stop) {
    Write-Step 'Stopping the Tailscale HTTPS address for DefendNet...'
    & $tailscale serve reset
    if ($LASTEXITCODE -ne 0) { throw "tailscale serve reset failed with exit code $LASTEXITCODE" }
    Write-Host 'Stopped. Laptops can no longer reach DefendNet through Tailscale.' -ForegroundColor Green
    exit 0
}

Write-Step 'Checking the Tailscale connection...'
$statusJson = & $tailscale status --json
if ($LASTEXITCODE -ne 0 -or -not $statusJson) {
    throw 'Could not read "tailscale status". Open the Tailscale app and make sure it is running.'
}
$status = ($statusJson | Out-String) | ConvertFrom-Json

if ($status.BackendState -ne 'Running') {
    Write-Host "Tailscale is not connected (state: $($status.BackendState))." -ForegroundColor Yellow
    Write-Host 'Open the Tailscale app from the system tray, sign in with the company account, then run this again.'
    exit 1
}

$dnsName = "$($status.Self.DNSName)".TrimEnd('.')
if (-not $dnsName -or $dnsName -notlike '*.ts.net') {
    Write-Host 'This PC has no Tailscale DNS name.' -ForegroundColor Yellow
    Write-Host 'In the Tailscale admin console (https://login.tailscale.com/admin/dns) turn on MagicDNS, then run this again.'
    exit 1
}

if (-not $status.CertDomains -or @($status.CertDomains).Count -eq 0) {
    Write-Host 'HTTPS certificates are not enabled for this tailnet.' -ForegroundColor Yellow
    Write-Host 'In https://login.tailscale.com/admin/dns, under "HTTPS Certificates", click Enable, then run this again.'
    exit 1
}

Write-Step "Checking the DefendNet backend on port $BackendPort..."
try {
    Invoke-RestMethod -Uri "http://127.0.0.1:$BackendPort/api/health" -TimeoutSec 5 | Out-Null
}
catch {
    Write-Warning "The backend is not answering on http://127.0.0.1:$BackendPort. Start it with run.ps1; the address will work once it is up."
}

Write-Step "Publishing http://127.0.0.1:$BackendPort as https://$dnsName ..."
& $tailscale serve --bg --https=443 "http://127.0.0.1:$BackendPort"
if ($LASTEXITCODE -ne 0) {
    throw @"
"tailscale serve" failed (exit code $LASTEXITCODE). Older Tailscale versions use a different syntax:
update Tailscale, or run "tailscale serve --help" and publish http://127.0.0.1:$BackendPort on HTTPS port 443.
"@
}

$serverUrl = "https://$dnsName"
Set-Content -LiteralPath $savedUrlPath -Value $serverUrl -Encoding ascii
Write-Step "Saved the address to $savedUrlPath"

Write-Step 'Checking the address end to end (the first HTTPS request can take a few seconds while the certificate is issued)...'
$healthy = $false
foreach ($attempt in 1..6) {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-RestMethod -Uri "$serverUrl/api/health" -TimeoutSec 20 | Out-Null
        $healthy = $true
        break
    }
    catch {
        Start-Sleep -Seconds 5
    }
}
if ($healthy) {
    Write-Host "OK: $serverUrl/api/health answers." -ForegroundColor Green
}
else {
    Write-Warning "$serverUrl/api/health did not answer yet. Check that run.ps1 is running, then open that URL in a browser."
}

if ($BuildBundles) {
    Write-Step 'Rebuilding the heartbeat bundles for this address...'
    & (Join-Path $projectRoot 'tools\endpoint_heartbeat\rebuild_direct_connect_bundles.ps1') -ServerUrl $serverUrl

    Write-Step 'Building DefendNetSetup.exe, the laptop agent installer, for this address...'
    & (Join-Path $projectRoot 'tools\agent\build_agent.ps1') -ServerUrl $serverUrl

    Write-Step 'Building the legacy Python Sysmon bundle for this address...'
    & (Join-Path $projectRoot 'tools\sysmon\combined_server_client_setup.ps1') -Role server -PublicServerBaseUrl $serverUrl -Force
}

Write-Host ''
Write-Host "DefendNet server address for every laptop: $serverUrl" -ForegroundColor Green
Write-Host 'Each laptop needs Tailscale installed and signed in to the same company account; then run tools\agent\dist\DefendNetSetup.exe.'
Write-Host 'The dashboard stays on this PC: http://127.0.0.1:5173'
