<#
.SYNOPSIS
  Reads the deployed VeklomSafetyRegistry address from Foundry's Base Sepolia broadcast JSON
  and updates v-chip-sentinel/.env to enable EVM_BASE anchoring automatically.
#>
param(
  [string]$BroadcastPath = 'C:\Users\veklom\Downloads\vekbot-zero-&-veklom-fabric (1)\contracts\broadcast\DeployBaseSepolia.s.sol\84532\run-latest.json'
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path $BroadcastPath)) {
  throw "Broadcast file not found at $BroadcastPath. Run deploy-base-sepolia.ps1 first after funding your testnet wallet."
}

$json = Get-Content -Path $BroadcastPath -Raw | ConvertFrom-Json
$regTx = $json.transactions | Where-Object { $_.contractName -eq 'VeklomSafetyRegistry' -and $_.transactionType -eq 'CREATE' } | Select-Object -First 1
if (-not $regTx -or -not $regTx.contractAddress) {
  throw 'Could not locate VeklomSafetyRegistry deployment in run-latest.json.'
}

$registryAddr = $regTx.contractAddress
$envPath = Join-Path (Split-Path -Parent $PSScriptRoot) '.env'
if (-not (Test-Path $envPath)) {
  & (Join-Path $PSScriptRoot 'bootstrap.ps1')
}

$lines = Get-Content -Path $envPath
$updates = @{
  'SENTINEL_ANCHOR_MODE'         = 'EVM_BASE'
  'SENTINEL_EVM_RPC_URL'         = 'https://sepolia.base.org'
  'SENTINEL_EVM_REGISTRY_ADDRESS' = $registryAddr
}

foreach ($k in $updates.Keys) {
  $val = $updates[$k]
  if ($lines -match "^$k=") {
    $lines = $lines -replace "^$k=.*", "$k=$val"
  } else {
    $lines += "$k=$val"
  }
}

Set-Content -Path $envPath -Value $lines -Encoding UTF8
Write-Host "Wired V-Chip Sentinel -> Base Sepolia VeklomSafetyRegistry ($registryAddr)" -ForegroundColor Green
