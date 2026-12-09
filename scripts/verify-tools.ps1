# 104Defender — Verify Installed Analysis Tools & Hashes

$ToolsDir = Join-Path $PSScriptRoot "..\src-tauri\resources\tools"

$checks = @(
    @{ Name = "Google Antigravity CLI (agy)"; Paths = @("$env:LOCALAPPDATA\agy\bin\agy.exe"); Cmd = "agy" },
    @{ Name = "Detect It Easy CLI (diec)"; Paths = @("$ToolsDir\diec\diec.exe", "$ToolsDir\diec.exe"); Cmd = "diec" },
    @{ Name = "Mandiant FLOSS (floss)"; Paths = @("$ToolsDir\floss\floss.exe", "$ToolsDir\floss.exe"); Cmd = "floss" },
    @{ Name = "Mandiant CAPA (capa)"; Paths = @("$ToolsDir\capa\capa.exe", "$ToolsDir\capa.exe"); Cmd = "capa" },
    @{ Name = "7-Zip CLI (7z)"; Paths = @("C:\Program Files\7-Zip\7z.exe", "$ToolsDir\7z\7za.exe"); Cmd = "7z" }
)

foreach ($item in $checks) {
    $found = $null
    foreach ($p in $item.Paths) {
        if (Test-Path $p) { $found = (Resolve-Path $p).Path; break }
    }
    if (-not $found) {
        $cmdObj = Get-Command $item.Cmd -ErrorAction SilentlyContinue
        if ($cmdObj) { $found = $cmdObj.Source }
    }

    if ($found) {
        $sha = (Get-FileHash -Path $found -Algorithm SHA256).Hash
        Write-Host "[OK] $($item.Name)" -ForegroundColor Green
        Write-Host "     Path   : $found"
        Write-Host "     SHA256 : $sha"
    } else {
        Write-Host "[MISSING] $($item.Name) (optional)" -ForegroundColor Yellow
    }
}
