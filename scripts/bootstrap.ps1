<#
.SYNOPSIS
  Generates a hardened, shadow-safe .env file for V-Chip Sentinel with cryptographically
  random vault passphrase and RBAC tokens (VIEWER, ANALYST, OPERATOR).
#>
$ErrorActionPreference = 'Stop'
$envFile = Join-Path (Split-Path -Parent $PSScriptRoot) '.env'

if (Test-Path $envFile) {
    Write-Host ".env already exists at $envFile. Refusing to overwrite existing secrets." -ForegroundColor Yellow
    exit 0
}

function New-RandomSecret([int]$bytes = 32) {
    $buf = New-Object byte[] $bytes
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
    return [Convert]::ToBase64String($buf) -replace '\+', '-' -replace '/', '_' -replace '=', ''
}

$vaultKey = New-RandomSecret 32
$viewer   = "vch_view_" + (New-RandomSecret 24)
$analyst  = "vch_anly_" + (New-RandomSecret 24)
$operator = "vch_oper_" + (New-RandomSecret 24)

$content = @"
SENTINEL_ENV=production
SENTINEL_PORT=8200
SENTINEL_NODE_ID=sentinel-edge-01
SENTINEL_SITE_NAME=Primary OT Enclave
SENTINEL_DATA_DIR=./data
SENTINEL_MAX_PCAP_BYTES=26214400

# AES-256-GCM Audit Vault Passphrase (store a backup in your offline password manager / HSM)
SENTINEL_VAULT_PASSPHRASE=$vaultKey

# RBAC API Tokens
SENTINEL_VIEWER_TOKEN=$viewer
SENTINEL_ANALYST_TOKEN=$analyst
SENTINEL_OPERATOR_TOKEN=$operator

# Optional Local LLM (loopback-only enforced)
LOCAL_LLM_ENDPOINT=
LOCAL_LLM_MODEL=llama3.2:3b
LOCAL_LLM_TIMEOUT_S=0.5

# Process-Safe Default: SHADOW (logs containment decisions without dropping live OT traffic)
SENTINEL_CONTAINMENT_DRIVER=SHADOW
SENTINEL_CONTAINMENT_WEBHOOK_URL=
SENTINEL_CONTAINMENT_WEBHOOK_SECRET=

SENTINEL_CORS_ORIGINS=http://localhost:8201,http://127.0.0.1:8201,https://sentinel.veklom.com
"@

Set-Content -Path $envFile -Value $content -Encoding UTF8
Write-Host "Generated hardened .env at $envFile (SHADOW mode, RBAC enforced)." -ForegroundColor Green
Write-Host "Back up SENTINEL_VAULT_PASSPHRASE and RBAC tokens securely before starting." -ForegroundColor Cyan
