<#
.SYNOPSIS
    Tauri signCommand hook. Delegates to the signing script named by the
    LXB_SIGN_SCRIPT environment variable; no-ops (exit 0) when it is unset.

.DESCRIPTION
    Official LXB Studio releases are signed via Azure Trusted Signing. The
    actual signing script (account, certificate profile, endpoint) lives
    OUTSIDE this repository on the release machine; LXB_SIGN_SCRIPT points
    at it. Contributor builds — where the variable is unset — produce
    unsigned artifacts, which is fine for local testing.

    Invoked by tauri.conf.json > bundle > windows > signCommand as:
        powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sign.ps1 -FilePath <artifact>
#>

param(
    [Parameter(Mandatory = $true)] [string]$FilePath
)

if (-not $env:LXB_SIGN_SCRIPT) {
    Write-Host "LXB_SIGN_SCRIPT not set - skipping signing of $FilePath (unsigned build)."
    exit 0
}

if (-not (Test-Path $env:LXB_SIGN_SCRIPT)) {
    Write-Error "LXB_SIGN_SCRIPT points to a missing file: $env:LXB_SIGN_SCRIPT"
    exit 1
}

& $env:LXB_SIGN_SCRIPT -FilePath $FilePath -ProductName "TrustNoWire" -ProductUrl "https://lxb-studio.com"
exit $LASTEXITCODE
