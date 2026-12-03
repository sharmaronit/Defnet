<#
.SYNOPSIS
    End-to-end test of the DefendNet Agent on this PC. Run as administrator.
.DESCRIPTION
    Installs the agent from tools\agent\dist\DefendNetSetup.exe against the
    local server, checks it reports in, quarantines ONLY port 5432 (so this PC
    keeps working), checks the firewall rules, restores, then uninstalls and
    checks the service, files, settings and Apps entry are gone.

    Needs: DefendNet running (run.ps1), the setup built (build_agent.ps1).
.EXAMPLE
    Right-click PowerShell -> Run as administrator, then:
    powershell -ExecutionPolicy Bypass -File D:\DefendNet\tools\agent\test_agent_elevated.ps1
#>
[CmdletBinding()]
param([string]$ServerUrl = 'http://127.0.0.1:8010')

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$setup = Join-Path $PSScriptRoot 'dist\DefendNetSetup.exe'
$group = 'DefendNet Endpoint Quarantine'
$failures = 0

function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { Write-Host "PASS  $Name" -ForegroundColor Green }
    else { Write-Host "FAIL  $Name $Detail" -ForegroundColor Red; $script:failures++ }
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell.'
}
if (-not (Test-Path -LiteralPath $setup)) { throw "Build the setup first: tools\agent\build_agent.ps1 ($setup not found)" }

. (Join-Path $root 'tools\load_secrets.ps1')
$secrets = Import-DefendNetSecrets -ProjectRoot $root
$responseKey = $secrets['DEFENDNET_RESPONSE_API_KEY']
if (-not $responseKey) { throw 'DEFENDNET_RESPONSE_API_KEY is missing from .defendnet-secrets.cmd' }
$auth = @{ Authorization = "Bearer $responseKey" }

function Wait-Until([scriptblock]$Condition, [int]$Seconds = 60) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (& $Condition) { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Get-Endpoint([string]$Id) {
    (Invoke-RestMethod "$ServerUrl/api/endpoints").endpoints | Where-Object endpoint_id -eq $Id
}

function Send-Command([string]$Id, [string]$Action) {
    $body = @{ action = $Action; reason = 'agent end-to-end test'; requested_by = 'test_agent_elevated'; protected_ports = @(5432) } | ConvertTo-Json
    Invoke-RestMethod -Method Post "$ServerUrl/api/endpoints/$Id/commands" -Headers $auth -ContentType 'application/json' -Body $body | Out-Null
}

Write-Host '1. Install' -ForegroundColor Cyan
# Enrol with a one-time code, the way a new laptop does (works with keyless and keyed setups).
$codeBody = @{ label = 'test_agent_elevated'; requested_by = 'test_agent_elevated'; expires_hours = 1 } | ConvertTo-Json
$code = (Invoke-RestMethod -Method Post "$ServerUrl/api/enrollment-codes" -Headers $auth -ContentType 'application/json' -Body $codeBody).code
$p = Start-Process $setup -ArgumentList '/quiet', "/server=$ServerUrl", "/code=$code" -Wait -PassThru
Check 'setup exit code 0' ($p.ExitCode -eq 0) "(got $($p.ExitCode); see $env:TEMP\DefendNetSetup.log)"
$svc = Get-Service DefendNetAgent -ErrorAction SilentlyContinue
Check 'service running' ($svc -and $svc.Status -eq 'Running')
Check 'Apps entry registered' (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DefendNetAgent')
$config = Join-Path $env:ProgramData 'DefendNet\Agent\agent.json'
$acl = (Get-Acl $config).Access | ForEach-Object { $_.IdentityReference.Value }
Check 'settings readable only by SYSTEM and Administrators' (-not ($acl | Where-Object { $_ -match 'Users|Everyone' })) ($acl -join ', ')
$id = (Get-Content $config -Raw | ConvertFrom-Json).endpoint_id
Check 'enrolled with its own key' ("$((Get-Content $config -Raw | ConvertFrom-Json).api_key)" -like 'dnk_*')
Check "reports to the server as $id" (Wait-Until { $e = Get-Endpoint $id; $e -and "$($e.agent_version)" -like 'windows-agent-*' } 30)

Write-Host '2. Quarantine port 5432 only' -ForegroundColor Cyan
Send-Command $id 'quarantine'
Check 'quarantine rules created' (Wait-Until { @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue).Count -eq 2 } 60)
$out = Get-NetFirewallRule -Group $group -Direction Outbound -ErrorAction SilentlyContinue | Get-NetFirewallAddressFilter
Check 'outbound rule scoped to private/tailnet ranges incl. IPv6' ($out -and ($out.RemoteAddress -join ',') -match 'fe80') ($out.RemoteAddress -join ',')
Check 'server shows the laptop quarantined' (Wait-Until { (Get-Endpoint $id).quarantined -eq $true } 30)

Write-Host '3. Restore' -ForegroundColor Cyan
Send-Command $id 'restore'
Check 'quarantine rules removed' (Wait-Until { @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue).Count -eq 0 } 60)

Write-Host '4. Uninstall' -ForegroundColor Cyan
$installed = Join-Path $env:ProgramFiles 'DefendNet\Agent\DefendNetSetup.exe'
$p = Start-Process $installed -ArgumentList '/uninstall', '/quiet' -Wait -PassThru
Check 'uninstall exit code 0' ($p.ExitCode -eq 0)
Check 'service removed' (-not (Get-Service DefendNetAgent -ErrorAction SilentlyContinue))
Check 'Apps entry removed' (-not (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DefendNetAgent'))
Check 'settings and key removed' (-not (Test-Path (Join-Path $env:ProgramData 'DefendNet\Agent')))
Check 'program folder removed' (Wait-Until { -not (Test-Path (Join-Path $env:ProgramFiles 'DefendNet\Agent')) } 20)
Check 'no quarantine rules left' (@(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue).Count -eq 0)

# Safety net: never leave this PC quarantined.
Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule

Write-Host ''
if ($failures -eq 0) { Write-Host 'All checks passed.' -ForegroundColor Green } else { Write-Host "$failures check(s) failed." -ForegroundColor Red; exit 1 }
