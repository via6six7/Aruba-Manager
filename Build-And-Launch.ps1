#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$PackageRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourcePath = Join-Path $PackageRoot 'source'
$AppSourcePath = Join-Path $PackageRoot 'app-source'
$InstallerVersion = '0.1.4.14-alpha.1'
$GoVersion = '1.27.3'
$GoSHA256Amd64 = 'f26081f438319757f8a1b46d7d0b2c5ec7583d4038e485e0aa725cfde7885fff'

function Get-SourceFingerprint {
    [string[]]$relativePaths = @(Get-ChildItem -LiteralPath $SourcePath -Recurse -File |
        Where-Object { $_.FullName -notmatch '[\\/]embedded[\\/]' } |
        ForEach-Object { $_.FullName.Substring($PackageRoot.Length).TrimStart('\').Replace('\','/') })
    [Array]::Sort($relativePaths, [StringComparer]::Ordinal)
    $relativePaths += 'app-source/SOURCE-MANIFEST.sha256'
    $lines = foreach ($relative in $relativePaths) {
        $fileHash = (Get-FileHash -LiteralPath (Join-Path $PackageRoot $relative) -Algorithm SHA256).Hash.ToLowerInvariant()
        "$relative`t$fileHash"
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

if (-not (Test-Path -LiteralPath $SourcePath -PathType Container)) {
    throw 'The installer source folder is missing. Re-extract the complete package.'
}
if (-not (Test-Path -LiteralPath $AppSourcePath -PathType Container)) {
    throw 'The Aruba Manager application source folder is missing. Re-extract the complete package.'
}

$Fingerprint = Get-SourceFingerprint
$Architecture = $env:PROCESSOR_ARCHITECTURE.ToUpperInvariant()
switch ($Architecture) {
    'AMD64' { $GoArch = 'amd64' }
    'ARM64' { $GoArch = 'arm64' }
    default { throw "Unsupported Windows architecture: $Architecture. Use a 64-bit AMD64 or ARM64 workstation." }
}

$PrebuiltRoot = Join-Path $PackageRoot "prebuilt\windows-$GoArch"
$PrebuiltExe = Join-Path $PrebuiltRoot 'ArubaManagerBootstrapInstaller.exe'
$PrebuiltStamp = Join-Path $PrebuiltRoot 'source.sha256'
$RuntimeExe = $null

if ((Test-Path -LiteralPath $PrebuiltExe -PathType Leaf) -and
    (Test-Path -LiteralPath $PrebuiltStamp -PathType Leaf)) {
    $PrebuiltFingerprint = (Get-Content -LiteralPath $PrebuiltStamp -Raw).Trim().ToLowerInvariant()
    if ($PrebuiltFingerprint -eq $Fingerprint) {
        $RuntimeExe = $PrebuiltExe
        $signature = Get-AuthenticodeSignature -LiteralPath $PrebuiltExe
        if ($signature.Status -eq 'Valid') {
            Write-Host 'Using the packaged, checksum-verified and Authenticode-signed installer.' -ForegroundColor Green
        }
        else {
            Write-Host 'Using the packaged installer verified by SHA-256 package integrity.' -ForegroundColor Green
            Write-Host 'This alpha build is not Authenticode-signed; use an organization-signed release for production distribution.' -ForegroundColor Yellow
        }
    }
    else {
        Write-Host 'The packaged executable does not match the packaged source; rebuilding from source.' -ForegroundColor Yellow
    }
}

if (-not $RuntimeExe) {
    if ($GoArch -ne 'amd64') {
        throw 'The ARM64 prebuilt installer is missing or stale. Re-extract this package; source fallback currently requires an AMD64 Windows host.'
    }

    $GoArchive = "go$GoVersion.windows-amd64.zip"
    $GoUri = "https://go.dev/dl/$GoArchive"
    $ToolsRoot = Join-Path $env:LOCALAPPDATA "ArubaManager\BuildTools\go$GoVersion"
    $GoExe = Join-Path $ToolsRoot 'go\bin\go.exe'
    $RuntimeRoot = Join-Path $env:LOCALAPPDATA "ArubaManager\BootstrapInstaller\v$InstallerVersion"
    $RuntimeExe = Join-Path $RuntimeRoot 'ArubaManagerBootstrapInstaller.exe'
    $StampPath = Join-Path $RuntimeRoot 'source.sha256'

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    if (-not (Test-Path -LiteralPath $GoExe -PathType Leaf)) {
        Write-Host "Packaged executable unavailable; downloading the verified Go $GoVersion compiler from go.dev..." -ForegroundColor Cyan
        $DownloadRoot = Join-Path $env:TEMP 'ArubaManager-GoDownload'
        New-Item -ItemType Directory -Force -Path $DownloadRoot | Out-Null
        $ArchivePath = Join-Path $DownloadRoot $GoArchive
        Invoke-WebRequest -UseBasicParsing -Uri $GoUri -OutFile $ArchivePath
        $Actual = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Actual -ne $GoSHA256Amd64) {
            Remove-Item -LiteralPath $ArchivePath -Force -ErrorAction SilentlyContinue
            throw "Go archive SHA-256 mismatch. Expected $GoSHA256Amd64, received $Actual."
        }
        if (Test-Path -LiteralPath $ToolsRoot) {
            Remove-Item -LiteralPath $ToolsRoot -Recurse -Force
        }
        New-Item -ItemType Directory -Force -Path $ToolsRoot | Out-Null
        Expand-Archive -LiteralPath $ArchivePath -DestinationPath $ToolsRoot -Force
        Remove-Item -LiteralPath $ArchivePath -Force -ErrorAction SilentlyContinue
    }

    $NeedsBuild = $true
    if ((Test-Path -LiteralPath $RuntimeExe -PathType Leaf) -and
        (Test-Path -LiteralPath $StampPath -PathType Leaf)) {
        $NeedsBuild = ((Get-Content -LiteralPath $StampPath -Raw).Trim() -ne $Fingerprint)
    }

    if ($NeedsBuild) {
        Write-Host 'Building the installer locally from the verified source package...' -ForegroundColor Cyan
        New-Item -ItemType Directory -Force -Path $RuntimeRoot | Out-Null
        $env:GOTOOLCHAIN = 'local'
        $env:CGO_ENABLED = '0'
        $env:GOOS = 'windows'
        $env:GOARCH = 'amd64'
        try {
            Push-Location $SourcePath
            try {
                & $GoExe test ./...
                if ($LASTEXITCODE -ne 0) { throw 'Installer tests failed.' }
                & $GoExe vet ./...
                if ($LASTEXITCODE -ne 0) { throw 'Installer static analysis failed.' }
                $LdFlags = "-s -w -H=windowsgui -X main.version=$InstallerVersion -X main.commit=packaged-source-fallback"
                & $GoExe build -trimpath -buildvcs=false -ldflags $LdFlags -o $RuntimeExe .
                if ($LASTEXITCODE -ne 0) { throw 'Installer build failed.' }
            }
            finally { Pop-Location }
        }
        finally {
            Remove-Item Env:GOTOOLCHAIN,Env:CGO_ENABLED,Env:GOOS,Env:GOARCH -ErrorAction SilentlyContinue
        }
        Set-Content -LiteralPath $StampPath -Value $Fingerprint -Encoding ASCII
    }
}

$env:ARUBA_MANAGER_APP_SOURCE = $AppSourcePath
Write-Host 'Starting the Aruba Manager guided installer...' -ForegroundColor Green
Start-Process -FilePath $RuntimeExe -WorkingDirectory $PackageRoot
