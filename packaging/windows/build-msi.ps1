<#
.SYNOPSIS
Builds the Nullify CLI MSI for one architecture with WiX 4 and validates it.

.EXAMPLE
packaging\windows\build-msi.ps1 -Version 1.2.3 -Arch amd64 -Exe dist\nullify.exe -Output nullify_windows_amd64.msi
#>
param(
  [Parameter(Mandatory = $true)][string]$Version,
  [Parameter(Mandatory = $true)][ValidateSet("amd64", "arm64")][string]$Arch,
  [Parameter(Mandatory = $true)][string]$Exe,
  [Parameter(Mandatory = $true)][string]$Output
)
$ErrorActionPreference = "Stop"

if ($Version -cnotmatch '^\d+\.\d+\.\d+$') {
  throw "The version must be major.minor.patch, not $Version."
}
if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) {
  throw "No binary at $Exe."
}

$wixArch = @{ amd64 = "x64"; arm64 = "arm64" }[$Arch]
$wxs = Join-Path $PSScriptRoot "Package.wxs"

wix build -arch $wixArch -d "ProductVersion=$Version" -d "NullifyExe=$Exe" -o $Output $wxs
if ($LASTEXITCODE -ne 0) { throw "wix build failed for $Arch" }

wix msi validate $Output
if ($LASTEXITCODE -ne 0) { throw "wix msi validate failed for $Arch" }

Write-Output "build-msi: wrote $Output"
