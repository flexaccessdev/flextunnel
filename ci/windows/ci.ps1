# The steps from the `windows` job of .github/workflows/ci.yml, in the same
# order, with the same flags. When this file and that workflow disagree, the
# workflow is right and this is stale; it exists to say what CI will say before
# CI is asked.
#
# This runs natively on whatever Windows machine it is invoked on: the CI VM
# (see ci/windows/remote.ps1) or a dev box. It installs nothing and changes no
# machine state, so running it locally is safe.
#
# `-Package` (`remote.ps1 ci -Package`) does instead what release.yml's
# build-windows job does: the CLI's .zip and the desktop .msi, left in
# tmp\release, where scripts/publish-release.sh collects them. Like that job, it
# runs no clippy and no tests: those are the plain run's.
#
# PowerShell does not fail on a non-zero exit from a native command, whatever
# $ErrorActionPreference says, so every step checks $LASTEXITCODE by hand.
param([switch] $Package)
$ErrorActionPreference = 'Stop'

# Invoked over remoting the working directory is the login user's home, not the
# checkout, so anchor to the repo root this script sits in.
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path

function Invoke-Step {
    param(
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][string[]] $Arguments
    )

    Write-Host ''
    Write-Host "== $Name =="
    Write-Host "   cargo $($Arguments -join ' ')"

    & cargo @Arguments
    if ($LASTEXITCODE -ne 0) {
        Write-Host ''
        Write-Host "FAILED: $Name (exit $LASTEXITCODE)"
        exit $LASTEXITCODE
    }
}

Write-Host '== toolchain =='
& cmd /c ver
& rustc --version
& cargo --version
& cargo clippy --version
if ($env:CARGO_TARGET_DIR) { Write-Host "   CARGO_TARGET_DIR=$env:CARGO_TARGET_DIR" }

if ($Package) {
    $triple = 'x86_64-pc-windows-msvc'
    $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    $built = Join-Path $targetDir $triple 'release'
    $out = 'tmp\release'
    Remove-Item $out -Recurse -Force -ErrorAction Ignore
    New-Item -ItemType Directory $out | Out-Null
    # The cache restores what an earlier version's packaging left there.
    Remove-Item (Join-Path $built '*.msi') -ErrorAction Ignore

    Invoke-Step 'Build the CLI' @('build', '--release', '--locked', '-p', 'flextunnel-cli', '--target', $triple)
    $exe = Join-Path $out 'flextunnel-windows-amd64.exe'
    Copy-Item (Join-Path $built 'flextunnel.exe') $exe
    Compress-Archive $exe (Join-Path $out 'flextunnel-windows-amd64.zip')
    Remove-Item $exe

    # cargo-packager downloads the WiX toolset itself. Unsigned, as in the workflow.
    Invoke-Step 'Build the desktop app' @('build', '--release', '--locked', '-p', 'flextunnel-desktop', '--target', $triple)
    # WiX needs a numeric product version, which a prerelease's (-alpha1) is not.
    # Only the packager's metadata gets it, and the manifest is put back after, so
    # the app keeps its full version and a checkout stays as it was.
    $version = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version = "([^"]+)"').Groups[1].Value
    $manifest = (Resolve-Path 'crates\flextunnel-desktop\Cargo.toml').Path
    $original = [IO.File]::ReadAllText($manifest)
    $section = '[package.metadata.packager]'
    try {
        [IO.File]::WriteAllText($manifest, $original.Replace($section, "$section`nversion = '$(($version -split '[-+]', 2)[0])'"))
        Invoke-Step 'Package the installer' @('packager', '--release', '-p', 'flextunnel-desktop', '--formats', 'wix', '--target', $triple)
    } finally {
        [IO.File]::WriteAllText($manifest, $original)
    }
    $msi = @(Get-ChildItem (Join-Path $built '*.msi'))
    if ($msi.Count -ne 1) { Write-Host "FAILED: expected one .msi in $built, found $($msi.Count)"; exit 1 }
    Copy-Item $msi[0] (Join-Path $out 'flextunnel-desktop-windows-amd64.msi')
    Get-ChildItem $out
    Write-Host ''
    Write-Host 'packaged'
    exit 0
}

# The host clippy is what type-checks flextunnel-desktop's Windows backend
# (tray + keychain), which the Linux job never sees.
Invoke-Step 'Clippy' @('clippy', '--workspace', '--all-targets', '--', '-D', 'warnings')

Invoke-Step 'Test' @('test', '-p', 'flextunnel-core', '-p', 'flextunnel-cli', '-p', 'flextunnel-desktop')

Write-Host ''
Write-Host 'all steps passed'
