<#
.SYNOPSIS
  DEVELOPMENT ONLY: registers the NxtVault native messaging host for Chrome and Edge (current user).
  The MSI does this for real installs (Phase 7). Writes only HKCU keys and a manifest next to the host.

.PARAMETER HostDir
  Folder containing VaultHost.exe (e.g. the output of `dotnet publish src/Vault.NativeHost -r win-x64`).

.PARAMETER ExtensionId
  The 32-character id of the unpacked/dev extension (chrome://extensions).

.PARAMETER AppPath
  Full path of Vault.App.exe the host may connect to.
#>
param(
    [Parameter(Mandatory)] [string] $HostDir,
    [Parameter(Mandatory)] [ValidatePattern('^[a-p]{32}$')] [string] $ExtensionId,
    [Parameter(Mandatory)] [string] $AppPath
)

$ErrorActionPreference = 'Stop'
$hostExe = Join-Path (Resolve-Path $HostDir) 'VaultHost.exe'
if (-not (Test-Path $hostExe)) { throw "VaultHost.exe not found in $HostDir" }
$origin = "chrome-extension://$ExtensionId/"

$manifest = [ordered]@{
    name            = 'com.nxtvault.host'
    description     = 'NxtVault native messaging host'
    path            = $hostExe
    type            = 'stdio'
    allowed_origins = @($origin)
}
$manifestPath = Join-Path (Split-Path $hostExe) 'com.nxtvault.host.json'
$manifest | ConvertTo-Json | Set-Content -Path $manifestPath -Encoding utf8

$config = [ordered]@{ allowedOrigins = @($origin); appPath = (Resolve-Path $AppPath).Path }
$config | ConvertTo-Json | Set-Content -Path (Join-Path (Split-Path $hostExe) 'nxtvault-host.json') -Encoding utf8

foreach ($browser in 'Google\Chrome', 'Microsoft\Edge') {
    $key = "HKCU:\Software\$browser\NativeMessagingHosts\com.nxtvault.host"
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name '(default)' -Value $manifestPath
}

Write-Host "Registered com.nxtvault.host for $origin -> $hostExe"
Write-Host "Note: the app only trusts a VaultHost.exe in its own folder; copy VaultHost.exe next to Vault.App.exe for end-to-end testing."
