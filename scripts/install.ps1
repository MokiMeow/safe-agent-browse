# tidegate setup for Windows: build (if needed), install, connect agents.
# Usage, from the repository:  powershell -ExecutionPolicy Bypass -File scripts\install.ps1 [-Yes] [-Browser brave]
# Nothing here needs administrator rights. Every agent change is shown before it is made.
param(
    [switch]$Yes,
    [string]$Browser = "brave"
)
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Write-Host "Rust is needed to build tidegate: install it from https://rustup.rs, then run this again."
    exit 1
}
Write-Host "Building tidegate (first build takes a few minutes)..."
cargo build --release --manifest-path "$repo\Cargo.toml"
if ($LASTEXITCODE -ne 0) { Write-Host "The build failed; see the messages above."; exit 1 }
$target = (cargo metadata --format-version 1 --no-deps --manifest-path "$repo\Cargo.toml" | ConvertFrom-Json).target_directory
$built = Join-Path $target "release\tidegate.exe"

$installArgs = @("install", "--browser", $Browser)
if ($Yes) { $installArgs += "--yes" }
& $built @installArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$installed = Join-Path $env:LOCALAPPDATA "tidegate\bin\tidegate.exe"
Write-Host ""
& $installed doctor
