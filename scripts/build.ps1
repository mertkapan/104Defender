# 104Defender — Build & Verification Script

param(
    [string]$Toolchain = "stable-x86_64-pc-windows-gnu",
    [switch]$SkipBundle
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $Root

Write-Host "[1/4] Frontend typecheck and Vite production build..."
npm run build

Write-Host "[2/4] Rust formatting & tests ($Toolchain)..."
Push-Location (Join-Path $Root "src-tauri")
try {
    cargo +$Toolchain fmt --check
    cargo +$Toolchain test -j 1 --lib
} finally {
    Pop-Location
}

if (-not $SkipBundle) {
    Write-Host "[3/4] Building Tauri desktop binary & Windows NSIS installer..."
    $env:RUSTUP_TOOLCHAIN = $Toolchain
    $env:CARGO_BUILD_JOBS = "2"
    npx tauri build
}

Write-Host "[4/4] Build complete."
