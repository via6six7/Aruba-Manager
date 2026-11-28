#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Manifest = Join-Path $Root 'SHA256SUMS.txt'
if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
    throw 'SHA256SUMS.txt is missing.'
}

$Failures = New-Object System.Collections.Generic.List[string]
$ExpectedPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$Entries = @()

foreach ($RawLine in Get-Content -LiteralPath $Manifest) {
    if ([string]::IsNullOrWhiteSpace($RawLine)) { continue }
    if ($RawLine -notmatch '^([0-9a-fA-F]{64})  ([^\x00-\x1f]+)$') {
        $Failures.Add("Malformed manifest line: $RawLine")
        continue
    }
    $Expected = $Matches[1].ToLowerInvariant()
    $Relative = $Matches[2].Replace('/','\')
    if ([IO.Path]::IsPathRooted($Relative) -or
        $Relative -eq '.' -or
        $Relative.Split('\') -contains '..') {
        $Failures.Add("Unsafe manifest path: $Relative")
        continue
    }
    if (-not $ExpectedPaths.Add($Relative)) {
        $Failures.Add("Duplicate manifest path: $Relative")
        continue
    }
    $Entries += [pscustomobject]@{ Expected = $Expected; Relative = $Relative }
}

if ($Entries.Count -lt 100) {
    $Failures.Add("Manifest is unexpectedly small: $($Entries.Count) entries")
}

foreach ($Entry in $Entries) {
    $Path = Join-Path $Root $Entry.Relative
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $Failures.Add("Missing: $($Entry.Relative)")
        continue
    }
    $Actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Entry.Expected) {
        $Failures.Add("Hash mismatch: $($Entry.Relative)")
    }
}

# Reject extra files. A checksum manifest which ignores injected executables is
# not a complete package-integrity gate.
foreach ($File in Get-ChildItem -LiteralPath $Root -Recurse -File) {
    $Relative = $File.FullName.Substring($Root.Length).TrimStart('\')
    if ($Relative -eq 'SHA256SUMS.txt') { continue }
    if ($Relative -like '*.Zone.Identifier') { continue }
    if (-not $ExpectedPaths.Contains($Relative)) {
        $Failures.Add("Unexpected unmanifested file: $Relative")
    }
}

if ($Failures.Count) {
    throw ($Failures -join [Environment]::NewLine)
}

Write-Host "Verified $($Entries.Count) packaged files with SHA-256; no unmanifested files were found." -ForegroundColor Green

$Architecture = $env:PROCESSOR_ARCHITECTURE.ToUpperInvariant()
$ArchDirectory = if ($Architecture -eq 'ARM64') { 'windows-arm64' } else { 'windows-amd64' }
$PrebuiltExe = Join-Path $Root "prebuilt\$ArchDirectory\ArubaManagerBootstrapInstaller.exe"
if (Test-Path -LiteralPath $PrebuiltExe -PathType Leaf) {
    $Signature = Get-AuthenticodeSignature -LiteralPath $PrebuiltExe
    if ($Signature.Status -eq 'Valid') {
        Write-Host 'The packaged installer also has a valid Authenticode signature.' -ForegroundColor Green
    }
    else {
        Write-Host 'Alpha notice: the packaged executable is checksum-verified but not Authenticode-signed.' -ForegroundColor Yellow
    }
}
