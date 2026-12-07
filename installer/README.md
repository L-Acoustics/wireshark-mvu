# Wireshark-MVU - NSIS Windows Installer

NSIS is used to generate the Windows installers. NSIS and `makensis` must be installed on the system.

## Compile and sign through AzureSignTool

A PowerShell script is provided to compile and sign the installers using AzureSignTool.

From the repository root directory, run the following command:

```powershell
$env:AZURESIGNTOOL_KEYVAULT_URL = "https://<your-keyvault-name>.vault.azure.net/"
$env:AZURESIGNTOOL_CERTIFICATE_NAME = "<your-certificate-name>"
$env:AZURESIGNTOOL_TIMESTAMPING_URL = "<your-timestamping-url>"

.\scripts\build_and_sign_windows_installers.ps1
```

## Compile without signing

From the `installer` directory, run one of the following commands:

```powershell
makensis mvu_install.nsi
```

```powershell
makensis aecp-diagnostics_install.nsi
```
