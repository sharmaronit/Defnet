[CmdletBinding()]
param(
    # Address every laptop will use. Defaults to the Tailscale address saved by
    # tools\tailscale\setup_office_server.ps1, then to this PC's LAN IP.
    [string]$ServerUrl = ''
)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$pythonPath = Join-Path $projectRoot '.runtime-python310\python.exe'
$builderPath = Join-Path $PSScriptRoot 'build_direct_connect_bundles.py'
$savedUrlPath = Join-Path $projectRoot '.defendnet-server-url'

if (-not (Test-Path -LiteralPath $pythonPath)) {
    throw "DefendNet Python runtime was not found at $pythonPath"
}

if ([string]::IsNullOrWhiteSpace($ServerUrl) -and (Test-Path -LiteralPath $savedUrlPath)) {
    $ServerUrl = (Get-Content -LiteralPath $savedUrlPath -TotalCount 1).Trim()
    if ($ServerUrl) {
        Write-Host "Using the saved office server address: $ServerUrl" -ForegroundColor Cyan
    }
}

if ([string]::IsNullOrWhiteSpace($ServerUrl)) {
    $addresses = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) |
        Where-Object {
            $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and
            -not $_.IPAddressToString.StartsWith('127.') -and
            -not $_.IPAddressToString.StartsWith('169.254.') -and
            -not $_.IPAddressToString.StartsWith('100.')
        } |
        ForEach-Object { $_.IPAddressToString }

    $serverIp = $addresses |
        Sort-Object @{ Expression = { if ($_ -like '192.168.*' -or $_ -like '10.*') { 0 } else { 1 } } } |
        Select-Object -First 1

    if (-not $serverIp) {
        throw 'No server address. Run tools\tailscale\setup_office_server.ps1 or pass -ServerUrl.'
    }
    $ServerUrl = "http://${serverIp}:8010"
    Write-Warning "No Tailscale address saved. Falling back to the LAN address $ServerUrl."
    Write-Warning 'These bundles only work on this Wi-Fi. For laptops on other networks run tools\tailscale\setup_office_server.ps1 first.'
}

& $pythonPath $builderPath --server-url $ServerUrl
if ($LASTEXITCODE -ne 0) {
    throw "Bundle builder exited with code $LASTEXITCODE"
}

Write-Host ''
Write-Host "All direct-connect and judge-demo packages now point at $ServerUrl" -ForegroundColor Green
Write-Host "Output: $PSScriptRoot\dist"
