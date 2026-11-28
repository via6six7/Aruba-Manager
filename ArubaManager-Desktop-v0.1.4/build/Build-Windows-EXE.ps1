# Build a Windows single-file GUI EXE on a reviewed Windows workstation/runner.
# Sign the resulting PE binary using your organization's Authenticode policy.
[CmdletBinding()]
param([string]$Python = 'python')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -and $PSVersionTable.PSEdition -eq 'Core') { throw 'Run this build on Windows.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
    & $Python -m PyInstaller --version
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller must be installed from a trusted, pinned internal dependency mirror.' }
    & $Python -m PyInstaller --noconfirm --clean --onefile --windowed `
      --name ArubaManager-Deploy --distpath . --workpath (Join-Path $root '.build') `
      --specpath (Join-Path $root '.build') (Join-Path $root 'app.py')
    if ($LASTEXITCODE -ne 0) { throw 'Windows EXE build failed.' }
    $exe = Join-Path $root 'ArubaManager-Deploy.exe'
    Write-Host "EXE built (NOT signed or runtime-validated): $exe"
    Get-FileHash -Algorithm SHA256 -LiteralPath $exe
    Write-Warning 'Code-sign with the approved Authenticode certificate, verify publisher trust, scan, then test on a real Windows workstation.'
} finally { Pop-Location }
