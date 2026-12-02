<#
.SYNOPSIS
  Generate fresh DefendNet API keys in .defendnet-secrets.cmd.
.DESCRIPTION
  Writes three 256-bit random keys (telemetry ingest, architect response,
  analyst response). Key values are never printed.

  After rotating:
    1. Restart the backend (run.ps1) so it loads the new role keys.
    2. Rebuild the endpoint bundles (tools\endpoint_heartbeat\rebuild_direct_connect_bundles.ps1)
       and the Sysmon client bundle, and hand them out again. Every agent that
       still uses an old key is rejected with HTTP 401.
#>
[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$secretsFile = Join-Path $projectRoot '.defendnet-secrets.cmd'

function New-DefendNetKey {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

if ((Test-Path -LiteralPath $secretsFile) -and -not $Force) {
    throw "$secretsFile already exists. Re-run with -Force to replace every key."
}

@(
    "set DEFENDNET_TELEMETRY_INGEST_API_KEY=$(New-DefendNetKey)",
    "set DEFENDNET_RESPONSE_API_KEY=$(New-DefendNetKey)",
    "set DEFENDNET_ANALYST_API_KEY=$(New-DefendNetKey)"
) | Set-Content -LiteralPath $secretsFile -Encoding ascii

Write-Host "[OK] Wrote new ingest, architect and analyst keys to $secretsFile (values not shown)." -ForegroundColor Green
Write-Host 'Next: restart the backend, then rebuild and redistribute the endpoint bundles.' -ForegroundColor Yellow
