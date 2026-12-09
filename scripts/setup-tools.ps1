# 104Defender — Optional External Static Tool Setup
# Downloads pinned official upstream releases into src-tauri/resources/tools/
# Verifies SHA-256 checksums when an expected digest is configured. Never runs analyzed samples.

param(
    [switch]$IncludeDie,
    [switch]$IncludeFloss,
    [switch]$IncludeCapa,
    [switch]$All
)

$ErrorActionPreference = "Stop"
$ToolsDir = Join-Path $PSScriptRoot "..\src-tauri\resources\tools"
New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null

if (-not ($IncludeDie -or $IncludeFloss -or $IncludeCapa -or $All)) {
    Write-Host "Usage: .\scripts\setup-tools.ps1 [-All] [-IncludeDie] [-IncludeFloss] [-IncludeCapa]"
    Write-Host "Tools will be placed under: $ToolsDir"
    Write-Host ""
    Write-Host "Note: Google Antigravity CLI (agy) is installed via its official installer:"
    Write-Host "  irm https://antigravity.google/cli/install.ps1 | iex"
    exit 0
}

function Install-GitHubZipTool {
    param(
        [string]$Name,
        [string]$Url,
        [string]$DestSubdir,
        [string]$ExpectedSha256 = ""
    )
    Write-Host "[104Defender] Fetching $Name from $Url ..."
    $tmpZip = Join-Path $env:TEMP ("104def_" + [guid]::NewGuid().ToString("N") + ".zip")
    try {
        Invoke-WebRequest -Uri $Url -OutFile $tmpZip -UseBasicParsing
        if ($ExpectedSha256 -ne "") {
            $actual = (Get-FileHash -Path $tmpZip -Algorithm SHA256).Hash.ToLower()
            if ($actual -ne $ExpectedSha256.ToLower()) {
                throw "SHA-256 mismatch for $Name! Expected $ExpectedSha256, got $actual"
            }
            Write-Host "[OK] SHA-256 verified for $Name"
        } else {
            Write-Warning "No pinned SHA-256 is configured for $Name; verify the official release before using the tool."
        }
        $target = Join-Path $ToolsDir $DestSubdir
        New-Item -ItemType Directory -Force -Path $target | Out-Null
        Expand-Archive -Path $tmpZip -DestinationPath $target -Force
        Write-Host "[OK] Installed $Name to $target"
    }
    finally {
        if (Test-Path $tmpZip) { Remove-Item $tmpZip -Force -ErrorAction SilentlyContinue }
    }
}

if ($All -or $IncludeDie) {
    # Detect It Easy CLI (horsicq/Detect-It-Easy) — pinned v3.10
    Install-GitHubZipTool `
        -Name "Detect It Easy (diec v3.10)" `
        -Url "https://github.com/horsicq/DIE-engine/releases/download/3.10/die_win64_portable_3.10_x64.zip" `
        -DestSubdir "diec" `
        -ExpectedSha256 "6E84AC8D3ABDFBA60078A36FA7F6B492B20C2AF2C502E0A4579F41367AC37C80"
}

if ($All -or $IncludeFloss) {
    # Mandiant FLOSS — pinned v3.1.1
    Install-GitHubZipTool `
        -Name "Mandiant FLOSS v3.1.1" `
        -Url "https://github.com/mandiant/flare-floss/releases/download/v3.1.1/floss-v3.1.1-windows.zip" `
        -DestSubdir "floss" `
        -ExpectedSha256 "6C71089B8C629C69424B042769F1565F71ADC6CD24B2F8D3713C96FA7FDAC2FB"
}

if ($All -or $IncludeCapa) {
    # Mandiant CAPA — pinned v8.0.1
    Install-GitHubZipTool `
        -Name "Mandiant CAPA v8.0.1" `
        -Url "https://github.com/mandiant/capa/releases/download/v8.0.1/capa-v8.0.1-windows.zip" `
        -DestSubdir "capa"
}

Write-Host "[104Defender] Done. Run .\scripts\verify-tools.ps1 to inspect detected tools."
