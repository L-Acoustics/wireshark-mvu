# Move to installer folder
Set-Location -Path (Join-Path $PSScriptRoot "..\installer")

# Read AzureSignTool settings from environment variables
$kvu = $env:AZURESIGNTOOL_KEYVAULT_URL
$kvc = $env:AZURESIGNTOOL_CERTIFICATE_NAME
$tr  = $env:AZURESIGNTOOL_TIMESTAMPING_URL

if (-not $kvu) { Write-Error 'Environment variable AZURESIGNTOOL_KEYVAULT_URL is not set'; exit 1 }
if (-not $kvc) { Write-Error 'Environment variable AZURESIGNTOOL_CERTIFICATE_NAME is not set'; exit 1 }
if (-not $tr ) { Write-Error 'Environment variable AZURESIGNTOOL_TIMESTAMPING_URL is not set'; exit 1 }

$AzureSignToolArgs = @(
    "sign"
    "-kvu", $kvu
    "-kvc", $kvc
    "-kvm"
    "-tr",  $tr
    "-td",  "sha256"
)

Write-Host "============================================================"
Write-Host "== Building and signing installers (installer folder) =="
Write-Host "============================================================"

Write-Host "`n=== Building MVU installer ==="
Write-Host "Running: makensis mvu_install.nsi"
& makensis mvu_install.nsi
if ($LASTEXITCODE -ne 0) { Write-Error 'makensis failed for mvu_install.nsi'; exit $LASTEXITCODE }

$mvuVersion = (Get-Content mvu_version.nsh | Select-String '!define VERSION (.+)').Matches[0].Groups[1].Value.Trim()
$mvuInstaller = "build\mvu-wireshark-plugin-$mvuVersion-win-x64.exe"
Write-Host "Built MVU installer:" $mvuInstaller

Write-Host "`n=== Signing MVU installer ==="
Write-Host "Running: AzureSignTool with key vault URL $kvu and certificate $kvc"
& AzureSignTool @AzureSignToolArgs $mvuInstaller
if ($LASTEXITCODE -ne 0) { Write-Error 'AzureSignTool failed signing MVU installer'; exit $LASTEXITCODE }
Write-Host "Signed MVU installer successfully." -ForegroundColor Green

Write-Host "`n=== Building AECP Diagnostics installer ==="
Write-Host "Running: makensis aecp-diagnostics_install.nsi"
& makensis aecp-diagnostics_install.nsi
if ($LASTEXITCODE -ne 0) { Write-Error 'makensis failed for aecp-diagnostics_install.nsi'; exit $LASTEXITCODE }

$aecpVersion = (Get-Content aecp-diagnostics_version.nsh | Select-String '!define VERSION (.+)').Matches[0].Groups[1].Value.Trim()
$aecpInstaller = "build\aecp-diagnostics-wireshark-plugin-$aecpVersion-win-x64.exe"
Write-Host "Built AECP installer:" $aecpInstaller

Write-Host "`n=== Signing AECP Diagnostics installer ==="
Write-Host "Running: AzureSignTool with key vault URL $kvu and certificate $kvc"
& AzureSignTool @AzureSignToolArgs $aecpInstaller
if ($LASTEXITCODE -ne 0) { Write-Error 'AzureSignTool failed signing AECP installer'; exit $LASTEXITCODE }
Write-Host "Signed AECP Diagnostics installer successfully." -ForegroundColor Green

Write-Host "`n============================================================"
Write-Host "== All done: installers built and signed =="
Write-Host "============================================================"
