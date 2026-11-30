#Requires -Version 5.1
<#
.SYNOPSIS
    Build the ARTEMIS Windows MSI installer.

.DESCRIPTION
    Reads the version from Cargo.toml, builds the release binary (unless
    -SkipBuild is passed), locates or downloads the WiX Toolset v3 binaries, and
    produces dist/artemis-<version>-x64.msi plus a SHA-256 file.

    No administrator rights are needed: the MSI installs per user under
    %LOCALAPPDATA%\Programs\ARTEMIS and adds that folder to the user PATH.

.PARAMETER SkipBuild
    Reuse the existing target\release\artemis.exe.

.PARAMETER OutputDir
    Directory for the MSI and checksum. Defaults to <repo>\dist.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\installer\build-msi.ps1
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$OutputDir
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
if (-not $OutputDir) {
    $OutputDir = Join-Path $root 'dist'
}

$cargoToml = Join-Path $root 'Cargo.toml'
$versionMatch = [regex]::Match(
    (Get-Content -Raw $cargoToml),
    '(?m)^version\s*=\s*"([^"]+)"'
)
if (-not $versionMatch.Success) {
    throw "Could not read the package version from $cargoToml"
}
$version = $versionMatch.Groups[1].Value

if (-not $SkipBuild) {
    Write-Host "Building artemis $version (release)..."
    Push-Location $root
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        Pop-Location
    }
}

$exe = Join-Path $root 'target\release\artemis.exe'
if (-not (Test-Path $exe)) {
    throw "Missing $exe. Run without -SkipBuild or build the release binary first."
}

function Find-WixTools {
    $candidates = @()
    if ($env:WIX) {
        $candidates += $env:WIX
    }
    $candle = Get-Command candle.exe -ErrorAction SilentlyContinue
    if ($candle) {
        $candidates += Split-Path -Parent $candle.Source
    }
    $candidates += (Join-Path $env:LOCALAPPDATA 'artemis-build\wix314')
    $candidates += (Join-Path $env:TEMP 'opencode\wix314')
    $candidates += 'C:\Program Files (x86)\WiX Toolset v3.14\bin'
    $candidates += 'C:\Program Files (x86)\WiX Toolset v3.11\bin'

    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path (Join-Path $candidate 'candle.exe'))) {
            return $candidate
        }
    }

    $target = Join-Path $env:LOCALAPPDATA 'artemis-build\wix314'
    $zip = Join-Path $target 'wix314-binaries.zip'
    $url = 'https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip'
    Write-Host "WiX Toolset not found; downloading $url"
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
    Expand-Archive -Path $zip -DestinationPath $target -Force
    if (-not (Test-Path (Join-Path $target 'candle.exe'))) {
        throw "WiX extraction did not produce candle.exe in $target"
    }
    return $target
}

$wix = Find-WixTools
Write-Host "Using WiX Toolset at $wix"

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$wxs = Join-Path $root 'installer\artemis.wxs'
$obj = Join-Path $OutputDir "artemis-$version.wixobj"
$msi = Join-Path $OutputDir "artemis-$version-x64.msi"

foreach ($stale in @($obj, $msi)) {
    if (Test-Path $stale) {
        Remove-Item $stale -Force
    }
}

Write-Host "Compiling $wxs"
& (Join-Path $wix 'candle.exe') `
    -nologo `
    -arch x64 `
    "-dVersion=$version" `
    "-dSourceDir=$root" `
    -out $obj `
    $wxs
if ($LASTEXITCODE -ne 0) {
    throw "candle.exe failed with exit code $LASTEXITCODE"
}

Write-Host "Linking $msi"
& (Join-Path $wix 'light.exe') `
    -nologo `
    -ext (Join-Path $wix 'WixUIExtension.dll') `
    -cultures:en-us `
    -sice:ICE91 `
    -out $msi `
    $obj
if ($LASTEXITCODE -ne 0) {
    throw "light.exe failed with exit code $LASTEXITCODE"
}

$hash = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLowerInvariant()
$sumFile = "$msi.sha256"
"$hash  $(Split-Path -Leaf $msi)" | Set-Content -Encoding ascii $sumFile

Write-Host ''
Write-Host "Installer: $msi"
Write-Host "SHA-256:   $hash"
