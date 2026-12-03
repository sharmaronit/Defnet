<#
.SYNOPSIS
    Build DefendNetSetup.exe, the installer for the DefendNet Agent on company laptops.
.DESCRIPTION
    Compiles the agent service and its installer with the C# compiler that ships
    with the .NET Framework 4 (no SDK or download needed). The result runs on any
    Windows 10/11 laptop with nothing else installed.

    The setup is prefilled with the office server address (saved by
    tools\tailscale\setup_office_server.ps1, or -ServerUrl). It holds no key:
    each laptop is enrolled with a one-time code that IT creates on the website
    (Endpoints > Add laptop), and gets its own key that IT can revoke alone.

    With -SharedKey the older shared telemetry key from .defendnet-secrets.cmd
    is built in instead (every laptop then uses the same key; avoid).

    Output: tools\agent\dist\DefendNetSetup.exe (git-ignored; with -SharedKey it
    contains the key).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\agent\build_agent.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\agent\build_agent.ps1 -ServerUrl https://office-pc.your-tailnet.ts.net
#>
[CmdletBinding()]
param(
    [string]$ServerUrl = '',
    [switch]$SharedKey,
    [switch]$NoKey   # kept for old scripts: keyless is now the default
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$src = Join-Path $PSScriptRoot 'src'
$obj = Join-Path $PSScriptRoot 'obj'
$dist = Join-Path $PSScriptRoot 'dist'
$fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
$csc = Join-Path $fw 'csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { throw "The .NET Framework C# compiler was not found at $csc" }

if (-not $ServerUrl) {
    $saved = Join-Path $root '.defendnet-server-url'
    if (Test-Path -LiteralPath $saved) { $ServerUrl = (Get-Content -LiteralPath $saved -TotalCount 1).Trim() }
}
if (-not $ServerUrl) {
    Write-Warning 'No server address: run tools\tailscale\setup_office_server.ps1 first or pass -ServerUrl. Setup will ask for it.'
}
elseif ($ServerUrl -notmatch '^https?://') { throw "-ServerUrl must start with https:// (got $ServerUrl)" }
elseif ($ServerUrl -match '^http://') { Write-Warning 'The server address is plain http: the key travels unencrypted. Use the Tailscale https address.' }

$apiKey = ''
if ($SharedKey -and -not $NoKey) {
    . (Join-Path $root 'tools\load_secrets.ps1')
    $apiKey = Resolve-DefendNetIngestKey -Secrets (Import-DefendNetSecrets -ProjectRoot $root) -Requested ''
}

New-Item -ItemType Directory -Force -Path $obj, $dist | Out-Null
$refs = 'System.dll', 'System.Core.dll', 'System.Xml.dll', 'System.Numerics.dll', 'System.ServiceProcess.dll', 'System.Web.Extensions.dll' |
    ForEach-Object { "/r:$(Join-Path $fw $_)" }

Write-Host 'Compiling DefendNetAgent.exe...' -ForegroundColor Cyan
$agentExe = Join-Path $obj 'DefendNetAgent.exe'
& $csc /nologo /target:exe /platform:anycpu /optimize+ "/out:$agentExe" @refs (Join-Path $src 'Agent.cs')
if ($LASTEXITCODE -ne 0) { throw 'Agent compile failed' }

Write-Host 'Compiling DefendNetTray.exe (the app the laptop user sees)...' -ForegroundColor Cyan
$trayExe = Join-Path $obj 'DefendNetTray.exe'
& $csc /nologo /target:winexe /platform:anycpu /optimize+ /define:TRAY /main:DefendNet.Tray.Program `
    "/win32manifest:$(Join-Path $src 'tray.manifest')" "/out:$trayExe" @refs `
    "/r:$(Join-Path $fw 'System.Windows.Forms.dll')" "/r:$(Join-Path $fw 'System.Drawing.dll')" `
    "/resource:$(Join-Path $PSScriptRoot 'fonts\IBMPlexSans-400.ttf'),IBMPlexSans-400.ttf" `
    "/resource:$(Join-Path $PSScriptRoot 'fonts\IBMPlexSans-500.ttf'),IBMPlexSans-500.ttf" `
    "/resource:$(Join-Path $PSScriptRoot 'fonts\IBMPlexSans-600.ttf'),IBMPlexSans-600.ttf" `
    (Join-Path $src 'Agent.cs') (Join-Path $src 'Tray.cs')
if ($LASTEXITCODE -ne 0) { throw 'Tray app compile failed' }

$defaultsPath = Join-Path $obj 'defaults.json'
[ordered]@{ server_url = $ServerUrl.TrimEnd('/'); api_key = $apiKey } | ConvertTo-Json | Set-Content -LiteralPath $defaultsPath -Encoding UTF8

$setupExe = Join-Path $dist 'DefendNetSetup.exe'
$keylessExe = Join-Path $obj 'DefendNetSetup.keyless.exe'
$setupArgs = @(
    '/nologo', '/target:winexe', '/platform:anycpu', '/optimize+', '/define:SETUP', '/main:DefendNet.Setup.Program',
    "/win32manifest:$(Join-Path $src 'setup.manifest')"
) + $refs + @(
    "/r:$(Join-Path $fw 'System.Windows.Forms.dll')",
    "/r:$(Join-Path $fw 'System.Drawing.dll')",
    "/r:$(Join-Path $fw 'System.IO.Compression.dll')",
    "/r:$(Join-Path $fw 'System.IO.Compression.FileSystem.dll')",
    "/resource:$agentExe,DefendNetAgent.exe",
    "/resource:$trayExe,DefendNetTray.exe",
    "/resource:$(Join-Path $root 'tools\sysmon\sysmonconfig.xml'),sysmonconfig.xml"
)
$sources = @((Join-Path $src 'Agent.cs'), (Join-Path $src 'Setup.cs'))

# The copy installed in Program Files (used to uninstall or update) is this
# keyless build: Program Files is readable by every user on the laptop.
Write-Host 'Compiling the keyless uninstaller copy...' -ForegroundColor Cyan
& $csc @setupArgs "/out:$keylessExe" @sources
if ($LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $defaultsPath -Force; throw 'Keyless setup compile failed' }

Write-Host 'Compiling DefendNetSetup.exe...' -ForegroundColor Cyan
& $csc @setupArgs "/out:$setupExe" "/resource:$defaultsPath,defaults.json" "/resource:$keylessExe,DefendNetSetup.keyless.exe" @sources
$code = $LASTEXITCODE
Remove-Item -LiteralPath $defaultsPath -Force   # it holds the key
if ($code -ne 0) { throw 'Setup compile failed' }

Write-Host ''
Write-Host "Built $setupExe ($([math]::Round((Get-Item $setupExe).Length / 1KB)) KB)" -ForegroundColor Green
Write-Host "Server address: $(if ($ServerUrl) { $ServerUrl } else { '(asked during setup)' })"
Write-Host "Telemetry key:  $(if ($apiKey) { 'shared key embedded (share this file only with company laptops)' } else { 'none: each laptop enrols with a one-time code' })"
Write-Host 'On each laptop: install Tailscale and sign in, then run DefendNetSetup.exe and enter the'
Write-Host 'enrollment code from the website (Endpoints > Add laptop).'
Write-Host 'Unattended (Intune, etc.): DefendNetSetup.exe /quiet /sysmon /code=XXXX-XXXX-XXXX'
