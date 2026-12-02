# Dot-source this file:  . (Join-Path <project>\tools 'load_secrets.ps1')
#
# Import-DefendNetSecrets loads .defendnet-secrets.cmd into the current process
# environment (creating it with tools\rotate_keys.ps1 if missing) and returns
# the values as a hashtable. The backend prefers the ingest key in that file
# and reads the response (architect/analyst) keys from the environment, so any
# script that starts a backend or builds an agent bundle must use these values
# rather than generating its own keys.

function Import-DefendNetSecrets {
    param([Parameter(Mandatory = $true)][string]$ProjectRoot)

    $secretsFile = Join-Path $ProjectRoot '.defendnet-secrets.cmd'
    if (-not (Test-Path -LiteralPath $secretsFile)) {
        & (Join-Path $ProjectRoot 'tools\rotate_keys.ps1')
    }
    $values = @{}
    foreach ($line in Get-Content -LiteralPath $secretsFile) {
        if ($line -match '^set\s+([^=]+)=(.*)$') {
            $name = $Matches[1].Trim()
            $value = $Matches[2].Trim()
            $values[$name] = $value
            [Environment]::SetEnvironmentVariable($name, $value, 'Process')
        }
    }
    if ([string]::IsNullOrWhiteSpace($values['DEFENDNET_TELEMETRY_INGEST_API_KEY'])) {
        throw "No DEFENDNET_TELEMETRY_INGEST_API_KEY in $secretsFile. Run tools\rotate_keys.ps1 -Force."
    }
    return $values
}

function Resolve-DefendNetIngestKey {
    # Returns the ingest key the backend will accept. An explicit key is only
    # allowed when it matches the file, otherwise every agent would get 401.
    param([hashtable]$Secrets, [string]$Requested)

    $fileKey = $Secrets['DEFENDNET_TELEMETRY_INGEST_API_KEY']
    if ([string]::IsNullOrWhiteSpace($Requested)) { return $fileKey }
    if ($Requested -ne $fileKey) {
        throw 'The -ApiKey value differs from DEFENDNET_TELEMETRY_INGEST_API_KEY in .defendnet-secrets.cmd. The backend uses the file value, so agents would be rejected. Omit -ApiKey, or rotate keys with tools\rotate_keys.ps1.'
    }
    return $fileKey
}
