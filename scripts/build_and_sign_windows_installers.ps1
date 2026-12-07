# Move to installer folder
Push-Location -Path (Join-Path $PSScriptRoot "..\installer")

try {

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

    Write-Host "=========================" -ForegroundColor Yellow
    Write-Host "== Building installers ==" -ForegroundColor Yellow
    Write-Host "=========================" -ForegroundColor Yellow

    Write-Host "`n=== Building MVU installer ===" -ForegroundColor Cyan
    Write-Host "Running: makensis mvu_install.nsi"
    & makensis mvu_install.nsi
    if ($LASTEXITCODE -ne 0) { Write-Error 'makensis failed for mvu_install.nsi'; exit $LASTEXITCODE }
    # Find MVU installer in build/
    $mvuPattern = 'mvu-wireshark-plugin-*.exe'
    $mvuInstallerFile = Get-ChildItem -Path '.\build' -Filter $mvuPattern -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge (Get-Date).AddSeconds(-1) } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if (-not $mvuInstallerFile) {
        Write-Error "MVU installer not found in build matching pattern $mvuPattern modified within the last second"
        exit 1
    }
    $mvuInstaller = $mvuInstallerFile.FullName
    Write-Host "✅ Built MVU installer:" $mvuInstaller -ForegroundColor Green

    Write-Host "`n=== Building AECP Diagnostics installer ===" -ForegroundColor Cyan
    Write-Host "Running: makensis aecp-diagnostics_install.nsi"
    & makensis aecp-diagnostics_install.nsi
    if ($LASTEXITCODE -ne 0) { Write-Error 'makensis failed for aecp-diagnostics_install.nsi'; exit $LASTEXITCODE }
    # Find MVU installer in build/
    $aecpPattern = 'aecp-diagnostics-wireshark-plugin-*.exe'
    $aecpInstallerFile = Get-ChildItem -Path '.\build' -Filter $aecpPattern -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge (Get-Date).AddSeconds(-1) } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if (-not $aecpInstallerFile) {
        Write-Error "AECP installer not found in build matching pattern $aecpPattern modified within the last second"
        exit 1
    }
    $aecpInstaller = $aecpInstallerFile.FullName
    Write-Host "✅ Built AECP installer:" $aecpInstaller -ForegroundColor Green

    Write-Host "`n========================" -ForegroundColor Yellow
    Write-Host "== Signing installers ==" -ForegroundColor Yellow
    Write-Host "========================" -ForegroundColor Yellow

    Write-Host "`n=== Signing MVU installer ===" -ForegroundColor Cyan
    Write-Host "Running: AzureSignTool with key vault URL $kvu and certificate $kvc"
    & AzureSignTool @AzureSignToolArgs $mvuInstaller
    if ($LASTEXITCODE -ne 0) { Write-Error "AzureSignTool failed signing MVU installer"; exit $LASTEXITCODE }
    Write-Host "✅ Signed MVU installer successfully." $mvuInstallerFile -ForegroundColor Green

    Write-Host "`n=== Signing AECP Diagnostics installer ===" -ForegroundColor Cyan
    Write-Host "Running: AzureSignTool with key vault URL $kvu and certificate $kvc"
    & AzureSignTool @AzureSignToolArgs $aecpInstaller
    if ($LASTEXITCODE -ne 0) { Write-Error "AzureSignTool failed signing AECP installer"; exit $LASTEXITCODE }
    Write-Host "✅ Signed AECP Diagnostics installer successfully." $aecpInstallerFile -ForegroundColor Green

    Write-Host "`n=============================================" -ForegroundColor Green
    Write-Host "== ✅ All done: installers built and signed ==" -ForegroundColor Green
    Write-Host "=============================================" -ForegroundColor Green

} finally {
    Pop-Location
}
