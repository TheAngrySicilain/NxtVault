<#
.SYNOPSIS
  Builds the NxtVault release artifacts (PLAN.md Phase 7) into artifacts\release:
    NxtVault-Setup-<ver>-win-x64.exe    installer (WiX Burn bootstrapper around the MSI)
    NxtVault-<ver>-win-x64.msi          the per-user MSI itself (for managed deployment)
    NxtVault-<ver>-win-x64-portable.zip the app without installing (no browser integration registered)
    SHA256SUMS

  1. Publishes the self-contained WinUI app and the Native AOT VaultHost.exe into one payload folder.
  2. Writes the native-messaging manifest (relative "path") and the host's origin allow list.
  3. Optionally signs our own binaries (Authenticode), then builds and signs the MSI and Setup.exe.

.PARAMETER Version
  Product version, e.g. 0.1.0.

.PARAMETER ExtensionId
  32-character Chrome/Edge extension id allowed to talk to the host. Defaults to the pinned dev id.

.PARAMETER CertificatePath / CertificatePassword
  Optional .pfx for signing. Without it the MSI is built unsigned (development only).
#>
param(
    [string] $Version = '0.1.0',
    [ValidatePattern('^[a-p]{32}$')] [string] $ExtensionId = 'magpmemjnmjjlbjhonoopbmjlndcoiaa',
    [string] $CertificatePath,
    [string] $CertificatePassword,
    [string] $TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$artifacts = Join-Path $root 'artifacts'
$payload = Join-Path $artifacts 'payload'
$hostOut = Join-Path $artifacts 'host'
if (Test-Path $payload) { Remove-Item $payload -Recurse -Force }
if (Test-Path $hostOut) { Remove-Item $hostOut -Recurse -Force }
New-Item -ItemType Directory -Force $payload, $hostOut | Out-Null

# Native AOT linking needs vswhere on PATH (part of the Visual Studio installer).
$vsInstaller = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
if (Test-Path $vsInstaller) { $env:PATH = "$vsInstaller;$env:PATH" }

# RID-specific publishes add runtime sections to packages.lock.json. The committed lock files are
# RID-free (CI restores in locked mode), so snapshot them now and put them back when we finish.
$lockFiles = Get-ChildItem (Join-Path $root 'src'), (Join-Path $root 'tests') -Recurse -Filter packages.lock.json
$lockSnapshot = @{}
foreach ($f in $lockFiles) { $lockSnapshot[$f.FullName] = [IO.File]::ReadAllBytes($f.FullName) }
$noLock = '-p:RestoreLockedMode=false'
try {

Write-Host '== Publishing app (self-contained) =='
# EnableMsixTooling: without it, publishing an unpackaged WinUI app omits Vault.App.pri (compiled XAML)
# and the app crashes at startup with 0xC000027B. Debug builds are not affected.
dotnet publish (Join-Path $root 'src/Vault.App/Vault.App.csproj') -c Release -r win-x64 --self-contained -p:EnableMsixTooling=true -p:Version=$Version $noLock -o $payload
if ($LASTEXITCODE -ne 0) { throw 'App publish failed.' }

Write-Host '== Publishing native host (Native AOT) =='
dotnet publish (Join-Path $root 'src/Vault.NativeHost/Vault.NativeHost.csproj') -c Release -r win-x64 -p:Version=$Version $noLock -o $hostOut
if ($LASTEXITCODE -ne 0) { throw 'Host publish failed.' }
Copy-Item (Join-Path $hostOut 'VaultHost.exe') $payload
}
finally {
    foreach ($entry in $lockSnapshot.GetEnumerator()) { [IO.File]::WriteAllBytes($entry.Key, $entry.Value) }
}

$origin = "chrome-extension://$ExtensionId/"
$utf8NoBom = New-Object System.Text.UTF8Encoding $false   # browsers must not see a BOM in the manifest
$manifestJson = [ordered]@{
    name            = 'com.nxtvault.host'
    description     = 'NxtVault native messaging host'
    path            = 'VaultHost.exe'   # relative to this manifest's folder (supported on Windows)
    type            = 'stdio'
    allowed_origins = @($origin)
} | ConvertTo-Json
[IO.File]::WriteAllText((Join-Path $payload 'com.nxtvault.host.json'), $manifestJson, $utf8NoBom)
[IO.File]::WriteAllText((Join-Path $payload 'nxtvault-host.json'), ([ordered]@{ allowedOrigins = @($origin) } | ConvertTo-Json), $utf8NoBom)

function Invoke-Sign([string[]] $Files) {
    if (-not $CertificatePath) { return }
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $signtool) { throw 'signtool.exe not found (install the Windows SDK).' }
    & $signtool.FullName sign /fd SHA256 /td SHA256 /tr $TimestampUrl /f $CertificatePath /p $CertificatePassword /d 'NxtVault' @Files
    if ($LASTEXITCODE -ne 0) { throw 'Signing failed.' }
}

# Sign only our own binaries; Microsoft's runtime files are already signed by Microsoft.
$ours = Get-ChildItem $payload -File | Where-Object { $_.Name -like 'Vault.*.dll' -or $_.Name -in 'Vault.App.exe', 'VaultHost.exe', 'Vault.App.dll' } | ForEach-Object FullName
Invoke-Sign $ours

$release = Join-Path $artifacts 'release'
foreach ($dir in (Join-Path $artifacts 'msi'), (Join-Path $artifacts 'bundle'), $release) {
    if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
}
New-Item -ItemType Directory -Force $release | Out-Null

Write-Host '== Building MSI =='
dotnet build (Join-Path $root 'installer/NxtVault.Installer.wixproj') -c Release -p:ProductVersion=$Version "-p:PayloadDir=$payload/" -o (Join-Path $artifacts 'msi')
if ($LASTEXITCODE -ne 0) { throw 'MSI build failed.' }
# WiX may place the MSI in a culture subfolder (e.g. msi\en-us\).
$msi = Get-ChildItem (Join-Path $artifacts 'msi') -Filter *.msi -Recurse | Select-Object -First 1
if (-not $msi) { throw 'MSI not found after build.' }
Invoke-Sign @($msi.FullName)

Write-Host '== Building Setup.exe (bootstrapper) =='
dotnet build (Join-Path $root 'installer/bundle/NxtVault.Setup.wixproj') -c Release -p:ProductVersion=$Version "-p:MsiPath=$($msi.FullName)" -o (Join-Path $artifacts 'bundle')
if ($LASTEXITCODE -ne 0) { throw 'Bundle build failed.' }
$setup = Get-ChildItem (Join-Path $artifacts 'bundle') -Filter *.exe -Recurse | Select-Object -First 1
if (-not $setup) { throw 'Setup.exe not found after build.' }
if ($CertificatePath) {
    # A Burn bundle's embedded engine must be signed before the bundle itself.
    $engine = Join-Path $artifacts 'engine.exe'
    $wix = Get-ChildItem "$env:USERPROFILE\.nuget\packages\wixtoolset.sdk\5.0.2\tools\net6.0\wix.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($wix) {
        & $wix.FullName burn detach $setup.FullName -engine $engine
        Invoke-Sign @($engine)
        & $wix.FullName burn reattach $setup.FullName -engine $engine -o $setup.FullName
    }
    Invoke-Sign @($setup.FullName)
}

Write-Host '== Building portable zip =='
$zip = Join-Path $release "NxtVault-$Version-win-x64-portable.zip"
Compress-Archive -Path (Join-Path $payload '*') -DestinationPath $zip -CompressionLevel Optimal

Copy-Item $msi.FullName $release
Copy-Item $setup.FullName $release
$sums = Get-ChildItem $release -File | Where-Object Name -ne 'SHA256SUMS' | Sort-Object Name | ForEach-Object {
    "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)"
}
[IO.File]::WriteAllLines((Join-Path $release 'SHA256SUMS'), [string[]]$sums)

Write-Host "== Done (signed: $([bool]$CertificatePath)) =="
Get-ChildItem $release | ForEach-Object { '{0,-48} {1,12:N0} bytes' -f $_.Name, $_.Length }
