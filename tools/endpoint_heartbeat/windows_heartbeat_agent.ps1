<#
.SYNOPSIS
    DefendNet Windows heartbeat-only endpoint agent.
.DESCRIPTION
    Registers a Windows laptop as a live endpoint without collecting telemetry
    or accepting containment commands. Keep this window open during a demo.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ApiUrl,

    [Parameter(Mandatory = $true)]
    [string]$ApiKey,

    # Leave empty to use this computer's name, so one bundle can be shared by
    # many laptops without them overwriting each other on the dashboard.
    [ValidatePattern('^[A-Za-z0-9_.-]*$')]
    [string]$EndpointId = '',

    [string]$Topology = 'enterprise_20n',
    [ValidateRange(2, 60)]
    [int]$PollSeconds = 5
)

$ErrorActionPreference = 'Continue'
# Windows PowerShell 5.1 can default to TLS 1.0, which HTTPS servers
# (Tailscale, Cloudflare) refuse.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
if ([string]::IsNullOrWhiteSpace($EndpointId)) {
    $EndpointId = ($env:COMPUTERNAME.ToLowerInvariant() -replace '[^a-z0-9_.-]', '-').Trim('-')
    if (-not $EndpointId) { $EndpointId = 'windows-laptop' }
}
$endpointUrl = "$($ApiUrl.TrimEnd('/'))/api/endpoints/heartbeat"
$ipAddress = (
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254*' } |
    Select-Object -First 1 -ExpandProperty IPAddress
)
$payload = @{
    endpoint_id = $EndpointId
    hostname = $env:COMPUTERNAME
    ip_address = $ipAddress
    topology = $Topology
    agent_version = 'windows-heartbeat-1.0.0'
    platform = "Windows $([Environment]::OSVersion.Version)"
    quarantined = $false
    metadata = @{
        telemetry_mode = 'heartbeat_only'
        response_capable = $false
    }
}

Write-Host "DefendNet heartbeat agent running for $EndpointId. Press Ctrl+C to stop."
while ($true) {
    try {
        Invoke-RestMethod -Method Post -Uri $endpointUrl -Headers @{ Authorization = "Bearer $ApiKey" } -ContentType 'application/json' -Body ($payload | ConvertTo-Json -Compress) | Out-Null
        Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Connected to DefendNet" -ForegroundColor Green
    }
    catch {
        Write-Warning "Heartbeat failed: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $PollSeconds
}
