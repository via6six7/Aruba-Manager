[CmdletBinding()]
param([string]$Manifest = "")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
if (-not $Manifest) { $Manifest = Join-Path $root "SOURCE-MANIFEST.sha256" }
$manifestPath = [IO.Path]::GetFullPath($Manifest)
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw "Source manifest not found: $manifestPath" }

$listed = @{}
foreach ($line in Get-Content -LiteralPath $manifestPath) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw "Malformed manifest line: $line" }
    $expected = $Matches[1]
    $relative = $Matches[2].Replace('/', [IO.Path]::DirectorySeparatorChar)
    if ([IO.Path]::IsPathRooted($relative) -or $relative.Split([IO.Path]::DirectorySeparatorChar) -contains '..') {
        throw "Unsafe source manifest path: $relative"
    }
    if ($listed.ContainsKey($relative)) { throw "Duplicate source manifest path: $relative" }
    $listed[$relative] = $expected
}

$actual = @{}
foreach ($item in Get-ChildItem -LiteralPath $root -File -Recurse -Force) {
    $relative = [IO.Path]::GetRelativePath($root, $item.FullName)
    $parts = $relative.Split([IO.Path]::DirectorySeparatorChar)
    if ($parts -contains '.git' -or $parts -contains 'build' -or $parts -contains '__pycache__' -or $parts -contains '.pytest_cache') { continue }
    $unix = $relative.Replace([IO.Path]::DirectorySeparatorChar, '/')
    if ($unix -eq 'SOURCE-MANIFEST.sha256' -or $item.Name -eq '.env' -or $item.Extension -eq '.pyc') { continue }
    if ($unix.StartsWith('app/source/secrets/') -or $unix.StartsWith('app/source/security/reports/')) { continue }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Symbolic-link or reparse-point source artifact is prohibited: $relative"
    }
    $actual[$relative] = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
}

foreach ($relative in $listed.Keys) {
    if (-not $actual.ContainsKey($relative)) { throw "Missing source file: $relative" }
    if ($actual[$relative] -ne $listed[$relative]) { throw "SHA-256 mismatch: $relative" }
}
$extra = @($actual.Keys | Where-Object { -not $listed.ContainsKey($_) } | Sort-Object)
if ($extra.Count -gt 0) { throw "Unlisted source files are present: $($extra -join ', ')" }
Write-Host "Source package manifest verified ($($listed.Count) files)." -ForegroundColor Green
