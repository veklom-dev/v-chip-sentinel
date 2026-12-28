<#
.SYNOPSIS
  1-click end-to-end Base Sepolia broadcast + V-Chip Sentinel anchor sync.
  Checks balance on Base Sepolia, broadcasts DeployBaseSepolia.s.sol, and wires
  the live VeklomSafetyRegistry address straight into v-chip-sentinel/.env.
#>
$ErrorActionPreference = 'Stop'
$contractsDir = 'C:\Users\veklom\Downloads\vekbot-zero-&-veklom-fabric (1)\contracts'

Push-Location $contractsDir
try {
  & .\deploy-base-sepolia.ps1
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
  Pop-Location
}

& (Join-Path $PSScriptRoot 'sync_base_sepolia_anchor.ps1')
Write-Host 'All 4 Base Sepolia contracts deployed and wired into V-Chip Sentinel (.env).' -ForegroundColor Green
