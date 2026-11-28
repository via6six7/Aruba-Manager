[CmdletBinding()]
param(
    [string]$AnswerFile = "",
    [string]$Bundle = "",
    [string]$Appliance = "",
    [string]$TrustedReleaseCertificateSha256 = "",
    [switch]$AllowUnsigned,
    [switch]$AllowUnscanned,
    [switch]$AllowPendingCoreUpdates,
    [switch]$AllowExpiredHostPolicy,
    [switch]$AllowNonRfc1918ManagementAddress,
    [switch]$CleanupVmOnFailure,
    [switch]$ShowProxmoxFingerprint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$Release = "0.1.4"
$ScriptRoot = $PSScriptRoot
if (-not $Bundle) { $Bundle = Join-Path (Split-Path $ScriptRoot -Parent) "release" }
$Bundle = [IO.Path]::GetFullPath($Bundle)
if (-not $Appliance) { $Appliance = Join-Path $Bundle "aruba-manager-v0.1.4-amd64.qcow2" }
$Appliance = [IO.Path]::GetFullPath($Appliance)

function Write-Section([string]$Message) {
    Write-Host ""
    Write-Host "=== $Message ===" -ForegroundColor Cyan
}

function Read-Default([string]$Prompt, [string]$Default) {
    $value = Read-Host "$Prompt [$Default]"
    if ([string]::IsNullOrWhiteSpace($value)) { return $Default }
    return $value.Trim()
}

function Read-Required([string]$Prompt) {
    do { $value = Read-Host $Prompt } while ([string]::IsNullOrWhiteSpace($value))
    return $value.Trim()
}

function Read-Optional([string]$Prompt) {
    return (Read-Host $Prompt).Trim()
}

function Convert-SecureStringToPlain([Security.SecureString]$Value) {
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}

function Get-AnswerValue($Answers, [string]$Name, $Default = $null) {
    if ($null -ne $Answers -and $Answers.PSObject.Properties.Name -contains $Name) {
        return $Answers.$Name
    }
    return $Default
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-CertificateSha256([Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash($Certificate.RawData) }
    finally { $sha.Dispose() }
    return ([BitConverter]::ToString($bytes)).Replace("-", "").ToLowerInvariant()
}

function Normalize-Fingerprint([string]$Value) {
    if ([string]::IsNullOrWhiteSpace($Value)) { return "" }
    $clean = $Value.ToLowerInvariant().Replace(":", "").Replace(" ", "")
    if ($clean -notmatch '^[0-9a-f]{64}$') { throw "Certificate SHA-256 must contain 64 hexadecimal characters." }
    return $clean
}

function Convert-IPv4ToUInt32([string]$Address) {
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$parsed) -or $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
        throw "Invalid IPv4 address: $Address"
    }
    $bytes = $parsed.GetAddressBytes()
    return ([uint64]$bytes[0] * 16777216) + ([uint64]$bytes[1] * 65536) + ([uint64]$bytes[2] * 256) + [uint64]$bytes[3]
}

function Get-IPv4Cidr([string]$Value, [bool]$RequireNetworkAddress = $false) {
    $parts = $Value.Split('/')
    if ($parts.Count -ne 2 -or $parts[1] -notmatch '^[0-9]{1,2}$') { throw "Invalid IPv4 CIDR: $Value" }
    $prefix = [int]$parts[1]
    if ($prefix -lt 0 -or $prefix -gt 32) { throw "Invalid IPv4 prefix length: $Value" }
    $address = Convert-IPv4ToUInt32 $parts[0]
    $mask = if ($prefix -eq 0) { [uint64]0 } else { ([uint64]4294967295 -shl (32 - $prefix)) -band [uint64]4294967295 }
    $network = $address -band $mask
    $broadcast = $network + ([uint64]4294967295 - $mask)
    if ($RequireNetworkAddress -and $address -ne $network) { throw "CIDR must use its canonical network address: $Value" }
    return [pscustomobject]@{ Address = $address; Prefix = $prefix; Mask = $mask; Network = $network; Broadcast = $broadcast }
}

function Test-Rfc1918Cidr($Cidr) {
    $ranges = @(
        [pscustomobject]@{ Start = (Convert-IPv4ToUInt32 '10.0.0.0'); End = (Convert-IPv4ToUInt32 '10.255.255.255') },
        [pscustomobject]@{ Start = (Convert-IPv4ToUInt32 '172.16.0.0'); End = (Convert-IPv4ToUInt32 '172.31.255.255') },
        [pscustomobject]@{ Start = (Convert-IPv4ToUInt32 '192.168.0.0'); End = (Convert-IPv4ToUInt32 '192.168.255.255') }
    )
    foreach ($range in $ranges) {
        if ($Cidr.Network -ge $range.Start -and $Cidr.Broadcast -le $range.End) { return $true }
    }
    return $false
}

function Import-PemCertificate([string]$Path) {
    $text = Get-Content -Raw -LiteralPath $Path
    $body = ($text -replace '-----BEGIN CERTIFICATE-----', '' -replace '-----END CERTIFICATE-----', '' -replace '\s', '')
    try { $bytes = [Convert]::FromBase64String($body) } catch { throw "Invalid PEM certificate: $Path" }
    return New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $bytes)
}

function Verify-Release(
    [string]$ReleaseDir,
    [string]$QcowPath,
    [string]$TrustedCertificateSha256,
    [bool]$PermitUnsigned,
    [bool]$PermitUnscanned
) {
    $manifestPath = Join-Path $ReleaseDir "release-manifest.json"
    $signaturePath = Join-Path $ReleaseDir "release-manifest.sig"
    $certificatePath = Join-Path $ReleaseDir "release-signing-certificate.pem"
    $fingerprintPath = Join-Path $ReleaseDir "TRUSTED-SIGNING-CERTIFICATE-SHA256"
    $required = @($manifestPath, $signaturePath, $certificatePath)
    $missing = @($required | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) })
    if ($missing.Count -gt 0 -and -not $PermitUnsigned) {
        throw "Signed release metadata is missing: $($missing -join ', ')"
    }
    if ($missing.Count -eq 0) {
        $expectedCert = Normalize-Fingerprint $TrustedCertificateSha256
        if (-not $expectedCert) {
            throw "An out-of-band release signing certificate SHA-256 fingerprint is required."
        }
        $certificate = Import-PemCertificate $certificatePath
        $actualCert = Get-CertificateSha256 $certificate
        if ($actualCert -ne $expectedCert) {
            $certificate.Dispose()
            throw "Release signing certificate fingerprint mismatch. Expected $expectedCert; received $actualCert."
        }
        if (Test-Path -LiteralPath $fingerprintPath -PathType Leaf) {
            $bundled = Normalize-Fingerprint ((Get-Content -Raw -LiteralPath $fingerprintPath).Trim())
            if ($bundled -ne $expectedCert) {
                $certificate.Dispose()
                throw "Bundled signing-certificate fingerprint does not match the trusted out-of-band pin."
            }
        }
        $manifestBytes = [IO.File]::ReadAllBytes($manifestPath)
        $signatureBytes = [IO.File]::ReadAllBytes($signaturePath)
        $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)
        if ($null -eq $rsa) {
            $certificate.Dispose()
            throw "Release signing certificate does not contain an RSA public key."
        }
        try {
            $valid = $rsa.VerifyData(
                $manifestBytes,
                $signatureBytes,
                [Security.Cryptography.HashAlgorithmName]::SHA256,
                [Security.Cryptography.RSASignaturePadding]::Pkcs1
            )
        } finally { $rsa.Dispose(); $certificate.Dispose() }
        if (-not $valid) { throw "Release manifest signature verification failed." }
    } elseif ($PermitUnsigned) {
        Write-Warning "Release signature verification was explicitly disabled. Laboratory use only."
    }
    if (-not (Test-Path -LiteralPath $QcowPath -PathType Leaf)) { throw "QCOW2 appliance not found: $QcowPath" }
    if (Test-Path -LiteralPath $manifestPath) {
        $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
        if ([string]$manifest.release -ne $Release) { throw "Release manifest is not for v$Release." }
        $seen = @{}
        foreach ($item in @($manifest.artifacts)) {
            $name = [string]$item.name
            if (-not $name -or [IO.Path]::GetFileName($name) -ne $name -or $seen.ContainsKey($name)) {
                throw "Invalid or duplicate release artifact name: '$name'."
            }
            $seen[$name] = $true
            $path = Join-Path $ReleaseDir $name
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Signed release artifact is missing: $name" }
            $releaseItem = Get-Item -LiteralPath $path -Force
            if (($releaseItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Symbolic-link or reparse-point release artifact is prohibited: $name" }
            if ($releaseItem.Length -ne [long]$item.size) { throw "Signed release artifact size mismatch: $name" }
            if ((Get-Sha256 $path) -ne ([string]$item.sha256).ToLowerInvariant()) { throw "Signed release artifact SHA-256 mismatch: $name" }
        }
        if ($seen.Count -eq 0) { throw "Release manifest contains no artifacts." }
        $artifact = @($manifest.artifacts | Where-Object { $_.name -eq [IO.Path]::GetFileName($QcowPath) }) | Select-Object -First 1
        if ($null -eq $artifact) { throw "The QCOW2 is absent from the signed manifest." }
        $actual = Get-Sha256 $QcowPath
        if ($actual -ne ([string]$artifact.sha256).ToLowerInvariant()) { throw "QCOW2 SHA-256 mismatch." }
        if ((Get-Item -LiteralPath $QcowPath).Length -ne [long]$artifact.size) { throw "QCOW2 size mismatch." }
    } else {
        $artifacts = @([pscustomobject]@{ name = [IO.Path]::GetFileName($QcowPath); sha256 = Get-Sha256 $QcowPath; size = (Get-Item $QcowPath).Length })
        $policyPath = Join-Path $ReleaseDir "proxmox-host-policy.json"
        if (Test-Path -LiteralPath $policyPath -PathType Leaf) {
            $artifacts += [pscustomobject]@{ name = "proxmox-host-policy.json"; sha256 = Get-Sha256 $policyPath; size = (Get-Item $policyPath).Length }
        }
        $manifest = [pscustomobject]@{ release = $Release; artifacts = $artifacts }
    }
    $stream = [IO.File]::OpenRead($QcowPath)
    try {
        $magic = New-Object byte[] 4
        [void]$stream.Read($magic, 0, 4)
    } finally { $stream.Dispose() }
    if ($magic[0] -ne 0x51 -or $magic[1] -ne 0x46 -or $magic[2] -ne 0x49 -or $magic[3] -ne 0xfb) {
        throw "Appliance does not have a QCOW2 header."
    }
    $metadataName = "aruba-manager-v$Release-build-metadata.json"
    $metadataArtifact = @($manifest.artifacts | Where-Object { $_.name -eq $metadataName }) | Select-Object -First 1
    if ($null -eq $metadataArtifact) {
        if (-not $PermitUnsigned -and -not $PermitUnscanned) { throw "Signed release does not contain appliance build metadata." }
    } else {
        $metadataPath = Join-Path $ReleaseDir $metadataName
        $metadata = Get-Content -Raw -LiteralPath $metadataPath | ConvertFrom-Json
        if ([string]$metadata.release -ne $Release -or [string]$metadata.architecture -ne 'amd64') {
            throw "Appliance build metadata does not match this release."
        }
        $securityGate = [bool]$metadata.security_gate_executed
        if (-not $securityGate -and -not $PermitUnsigned -and -not $PermitUnscanned) {
            throw "Appliance was built without the production security gate. Use -AllowUnscanned only for an isolated laboratory."
        }
        if ($securityGate) {
            $requiredEvidence = @(
                "aruba-manager-v$Release-app-security-reports.tar.gz",
                "aruba-manager-v$Release-rootfs-scan.json",
                "aruba-manager-v$Release-rootfs-all-vulnerabilities.json",
                "aruba-manager-v$Release-rootfs-sbom.cdx.json"
            )
            foreach ($evidence in $requiredEvidence) {
                if (-not (@($manifest.artifacts | Where-Object { $_.name -eq $evidence }) | Select-Object -First 1)) {
                    throw "Security-gated release is missing signed evidence: $evidence"
                }
            }
        }
    }
    return $manifest
}

function Get-SignedJsonArtifact($Manifest, [string]$ReleaseDir, [string]$Name) {
    $artifact = @($Manifest.artifacts | Where-Object { $_.name -eq $Name }) | Select-Object -First 1
    if ($null -eq $artifact) { throw "Signed release manifest does not contain $Name." }
    $path = [IO.Path]::GetFullPath((Join-Path $ReleaseDir $Name))
    $releaseFull = [IO.Path]::GetFullPath($ReleaseDir).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if (-not $path.StartsWith($releaseFull, [StringComparison]::OrdinalIgnoreCase)) { throw "Release artifact path escaped the release directory." }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Signed release artifact is missing: $Name" }
    $releaseItem = Get-Item -LiteralPath $path -Force
    if (($releaseItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Symbolic-link or reparse-point release artifact is prohibited: $Name" }
    if ($releaseItem.Length -ne [long]$artifact.size) { throw "Signed release artifact size mismatch: $Name" }
    if ((Get-Sha256 $path) -ne ([string]$artifact.sha256).ToLowerInvariant()) { throw "Signed release artifact SHA-256 mismatch: $Name" }
    return (Get-Content -Raw -LiteralPath $path | ConvertFrom-Json)
}

function Convert-PveVersion([string]$Value) {
    $text = $Value.Trim()
    if ($text -notmatch '^(?:[0-9]+:)?([0-9]+(?:[.-][0-9]+)+)(?:[+~].*)?$') {
        throw "Cannot safely compare Proxmox package version '$Value'."
    }
    return @([Regex]::Split($Matches[1], '[.-]') | ForEach-Object { [int]$_ })
}

function Test-PveVersionAtLeast([string]$Installed, [string]$Minimum) {
    $left = @(Convert-PveVersion $Installed)
    $right = @(Convert-PveVersion $Minimum)
    $width = [Math]::Max($left.Count, $right.Count)
    for ($i = 0; $i -lt $width; $i++) {
        $l = if ($i -lt $left.Count) { $left[$i] } else { 0 }
        $r = if ($i -lt $right.Count) { $right[$i] } else { 0 }
        if ($l -gt $r) { return $true }
        if ($l -lt $r) { return $false }
    }
    return $true
}

function Assert-ProxmoxHostPolicy($VersionInfo, $Inventory, $Policy, [bool]$PermitPendingUpdates, [bool]$PermitExpiredPolicy) {
    $reviewedOn = [DateTime]::MinValue
    $reviewAfter = [DateTime]::MinValue
    if (-not [DateTime]::TryParseExact([string]$Policy.reviewed_on, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$reviewedOn)) {
        throw "Proxmox host policy contains an invalid reviewed_on date."
    }
    if (-not [DateTime]::TryParseExact([string]$Policy.review_after, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$reviewAfter)) {
        throw "Proxmox host policy contains an invalid review_after date."
    }
    $reviewedOn = $reviewedOn.Date
    $reviewAfter = $reviewAfter.Date
    $today = [DateTime]::UtcNow.Date
    if ($reviewAfter -lt $reviewedOn) { throw "Proxmox host policy review_after predates reviewed_on." }
    if ($today -lt $reviewedOn) { throw "Proxmox host policy is not effective until $($reviewedOn.ToString('yyyy-MM-dd'))." }
    if ($today -gt $reviewAfter -and -not $PermitExpiredPolicy) {
        throw "Proxmox host policy review expired after $($reviewAfter.ToString('yyyy-MM-dd')). Install a refreshed, signed Aruba Manager release policy before deploying."
    }
    $versionText = [string]$VersionInfo.version
    if ($versionText -notmatch '^([0-9]+)') { throw "Proxmox version could not be determined." }
    $detectedMajor = [int]$Matches[1]
    $minimumMajor = [int]$Policy.proxmox_major_minimum
    $maximumMajor = [int]$Policy.proxmox_major_maximum_reviewed
    if ($detectedMajor -lt $minimumMajor) {
        throw "Proxmox VE $minimumMajor.0 or later is required; detected '$versionText'."
    }
    if ($detectedMajor -gt $maximumMajor) {
        throw "Proxmox VE $detectedMajor is newer than the signed policy's reviewed maximum $maximumMajor. Install a refreshed signed Aruba Manager release policy before deploying."
    }
    $validated = [ordered]@{}
    foreach ($property in $Policy.packages.PSObject.Properties) {
        $package = $property.Name
        $requirement = $property.Value
        $item = @($Inventory | Where-Object { [string]$_.Package -eq $package }) | Select-Object -First 1
        if ($null -eq $item) { throw "Required Proxmox package is absent: $package" }
        if ([string]$item.CurrentState -ne 'Installed') { throw "Required Proxmox package is not fully installed: $package ($($item.CurrentState))" }
        $installed = [string]$item.OldVersion
        $candidate = [string]$item.Version
        $minimum = [string]$requirement.minimum_installed_version
        if (-not $installed -or -not (Test-PveVersionAtLeast $installed $minimum)) {
            throw "$package $minimum or later is required; installed version is '$installed'."
        }
        if ([bool]$Policy.require_core_packages_current -and -not $PermitPendingUpdates -and $candidate -and $candidate -ne $installed) {
            throw "$package has an unapplied update ($installed -> $candidate). Run apt update and apt full-upgrade on the Proxmox node, reboot if required, then retry."
        }
        if ([bool]$requirement.require_running_version_match) {
            $running = ([string]$item.ManagerVersion).Split('/')[0]
            if (-not $running -or $running -ne $installed) {
                throw "Running $package API version '$running' does not match installed '$installed'. Restart Proxmox services or reboot before deploying."
            }
        }
        $validated[$package] = $installed
    }
    return $validated
}

function New-RandomPassword([int]$Length = 32) {
    $lower = "abcdefghijklmnopqrstuvwxyz"
    $upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    $digits = "0123456789"
    $special = "!@#$%^&*()-_=+"
    $alphabet = $lower + $upper + $digits + $special
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        while ($true) {
            $chars = New-Object char[] $Length
            $bytes = New-Object byte[] ($Length * 4)
            $rng.GetBytes($bytes)
            for ($i = 0; $i -lt $Length; $i++) {
                $value = [BitConverter]::ToUInt32($bytes, $i * 4)
                $chars[$i] = $alphabet[$value % $alphabet.Length]
            }
            $password = -join $chars
            if ($password -cmatch '[a-z]' -and $password -cmatch '[A-Z]' -and $password -match '[0-9]' -and $password.IndexOfAny($special.ToCharArray()) -ge 0) {
                return $password
            }
        }
    } finally { $rng.Dispose() }
}

function Copy-Bytes([byte[]]$Destination, [int]$Offset, [byte[]]$Source) {
    [Array]::Copy($Source, 0, $Destination, $Offset, $Source.Length)
}

function Get-Le16([int]$Value) { return [byte[]]@($Value -band 0xff, ($Value -shr 8) -band 0xff) }
function Get-Be16([int]$Value) { return [byte[]]@(($Value -shr 8) -band 0xff, $Value -band 0xff) }
function Get-Le32([long]$Value) { return [byte[]]@($Value -band 0xff, ($Value -shr 8) -band 0xff, ($Value -shr 16) -band 0xff, ($Value -shr 24) -band 0xff) }
function Get-Be32([long]$Value) { return [byte[]]@(($Value -shr 24) -band 0xff, ($Value -shr 16) -band 0xff, ($Value -shr 8) -band 0xff, $Value -band 0xff) }
function Get-Both16([int]$Value) { return [byte[]]((Get-Le16 $Value) + (Get-Be16 $Value)) }
function Get-Both32([long]$Value) { return [byte[]]((Get-Le32 $Value) + (Get-Be32 $Value)) }

function New-IsoDirectoryRecord([int]$Extent, [int]$Size, [byte[]]$Identifier, [bool]$Directory, [DateTime]$Timestamp) {
    $identifierLength = $Identifier.Length
    $length = 33 + $identifierLength + $(if (($identifierLength % 2) -eq 0) { 1 } else { 0 })
    $record = New-Object byte[] $length
    $record[0] = [byte]$length
    Copy-Bytes $record 2 (Get-Both32 $Extent)
    Copy-Bytes $record 10 (Get-Both32 $Size)
    $utc = $Timestamp.ToUniversalTime()
    $record[18] = [byte]($utc.Year - 1900)
    $record[19] = [byte]$utc.Month; $record[20] = [byte]$utc.Day
    $record[21] = [byte]$utc.Hour; $record[22] = [byte]$utc.Minute; $record[23] = [byte]$utc.Second
    $record[24] = 0
    $record[25] = [byte]$(if ($Directory) { 2 } else { 0 })
    Copy-Bytes $record 28 (Get-Both16 1)
    $record[32] = [byte]$identifierLength
    Copy-Bytes $record 33 $Identifier
    return $record
}

function Set-AsciiPadded([byte[]]$Buffer, [int]$Offset, [int]$Length, [string]$Text) {
    $bytes = [Text.Encoding]::ASCII.GetBytes($Text)
    for ($i = 0; $i -lt $Length; $i++) { $Buffer[$Offset + $i] = 0x20 }
    [Array]::Copy($bytes, 0, $Buffer, $Offset, [Math]::Min($bytes.Length, $Length))
}

function New-ArubaConfigIso([string]$OutputPath, [byte[]]$ConfigBytes) {
    $sector = 2048
    $pvdSector = 16; $terminatorSector = 17; $pathLSector = 18; $pathMSector = 19; $rootSector = 20; $fileSector = 21
    $fileSectors = [Math]::Max(1, [Math]::Ceiling($ConfigBytes.Length / [double]$sector))
    $totalSectors = $fileSector + [int]$fileSectors
    $now = [DateTime]::UtcNow
    $fileIdentifier = [Text.Encoding]::ASCII.GetBytes("ARUBA.CFG;1")
    $dot = [byte[]]@(0); $dotdot = [byte[]]@(1)
    $root = New-Object byte[] $sector
    $records = @(
        (New-IsoDirectoryRecord $rootSector $sector $dot $true $now),
        (New-IsoDirectoryRecord $rootSector $sector $dotdot $true $now),
        (New-IsoDirectoryRecord $fileSector $ConfigBytes.Length $fileIdentifier $false $now)
    )
    $offset = 0
    foreach ($record in $records) { Copy-Bytes $root $offset $record; $offset += $record.Length }
    $pathL = New-Object byte[] 10; $pathL[0] = 1; Copy-Bytes $pathL 2 (Get-Le32 $rootSector); Copy-Bytes $pathL 6 (Get-Le16 1)
    $pathM = New-Object byte[] 10; $pathM[0] = 1; Copy-Bytes $pathM 2 (Get-Be32 $rootSector); Copy-Bytes $pathM 6 (Get-Be16 1)
    $pvd = New-Object byte[] $sector
    $pvd[0] = 1; Copy-Bytes $pvd 1 ([Text.Encoding]::ASCII.GetBytes("CD001")); $pvd[6] = 1
    Set-AsciiPadded $pvd 8 32 "ARUBA MANAGER"; Set-AsciiPadded $pvd 40 32 "ARUBACFG"
    Copy-Bytes $pvd 80 (Get-Both32 $totalSectors); Copy-Bytes $pvd 120 (Get-Both16 1); Copy-Bytes $pvd 124 (Get-Both16 1)
    Copy-Bytes $pvd 128 (Get-Both16 $sector); Copy-Bytes $pvd 132 (Get-Both32 $pathL.Length)
    Copy-Bytes $pvd 140 (Get-Le32 $pathLSector); Copy-Bytes $pvd 148 (Get-Be32 $pathMSector)
    $rootRecord = New-IsoDirectoryRecord $rootSector $sector $dot $true $now
    Copy-Bytes $pvd 156 $rootRecord
    Set-AsciiPadded $pvd 190 128 "ARUBA MANAGER APPLIANCE"
    Set-AsciiPadded $pvd 318 128 "OPENAI"
    Set-AsciiPadded $pvd 446 128 "ARUBA MANAGER V0.1.4"
    $stamp = $now.ToString("yyyyMMddHHmmss") + "00"
    foreach ($dateOffset in @(813, 830, 864)) { Copy-Bytes $pvd $dateOffset ([Text.Encoding]::ASCII.GetBytes($stamp)); $pvd[$dateOffset + 16] = 0 }
    for ($i = 0; $i -lt 16; $i++) { $pvd[847 + $i] = [byte][char]'0' }; $pvd[863] = 0; $pvd[881] = 1
    $terminator = New-Object byte[] $sector; $terminator[0] = 255; Copy-Bytes $terminator 1 ([Text.Encoding]::ASCII.GetBytes("CD001")); $terminator[6] = 1
    $stream = [IO.File]::Open($OutputPath, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $zeros = New-Object byte[] ($sector * 16); $stream.Write($zeros, 0, $zeros.Length)
        foreach ($block in @($pvd, $terminator)) { $stream.Write($block, 0, $block.Length) }
        $pathSector = New-Object byte[] $sector; Copy-Bytes $pathSector 0 $pathL; $stream.Write($pathSector, 0, $pathSector.Length)
        $pathSector = New-Object byte[] $sector; Copy-Bytes $pathSector 0 $pathM; $stream.Write($pathSector, 0, $pathSector.Length)
        $stream.Write($root, 0, $root.Length); $stream.Write($ConfigBytes, 0, $ConfigBytes.Length)
        $padding = ($sector - ($ConfigBytes.Length % $sector)) % $sector
        if ($padding -gt 0) { $pad = New-Object byte[] $padding; $stream.Write($pad, 0, $pad.Length) }
        $stream.Flush($true)
    } finally { $stream.Dispose() }
}

function New-ProxmoxClient([string]$HostName, [int]$Port, [string]$TokenId, [string]$TokenSecret, [string]$Fingerprint) {
    Add-Type -AssemblyName System.Net.Http
    $handler = New-Object Net.Http.HttpClientHandler
    $pin = Normalize-Fingerprint $Fingerprint
    if ($pin) {
        $callback = [Func[Net.Http.HttpRequestMessage, Security.Cryptography.X509Certificates.X509Certificate2, Security.Cryptography.X509Certificates.X509Chain, Net.Security.SslPolicyErrors, bool]] {
            param($request, $certificate, $chain, $errors)
            return (Get-CertificateSha256 $certificate) -eq $pin
        }
        $handler.ServerCertificateCustomValidationCallback = $callback
    }
    $client = New-Object Net.Http.HttpClient($handler)
    $client.BaseAddress = [Uri]"https://$HostName`:$Port/api2/json/"
    $client.Timeout = [TimeSpan]::FromHours(3)
    $null = $client.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", "PVEAPIToken=$TokenId=$TokenSecret")
    $client.DefaultRequestHeaders.UserAgent.ParseAdd("ArubaManagerApplianceDeployer/0.1.4")
    return $client
}

function Invoke-PveApi($Client, [string]$Method, [string]$Path, [hashtable]$Fields = $null) {
    $relative = $Path.TrimStart('/')
    $httpMethod = New-Object Net.Http.HttpMethod($Method.ToUpperInvariant())
    $request = New-Object Net.Http.HttpRequestMessage($httpMethod, $relative)
    try {
        if ($null -ne $Fields -and $Fields.Count -gt 0) {
            $pairs = New-Object 'System.Collections.Generic.List[System.Collections.Generic.KeyValuePair[string,string]]'
            foreach ($entry in $Fields.GetEnumerator()) {
                if ($null -eq $entry.Value -or [string]::IsNullOrWhiteSpace([string]$entry.Value)) { continue }
                $pairs.Add([Collections.Generic.KeyValuePair[string,string]]::new([string]$entry.Key, [string]$entry.Value))
            }
            $request.Content = New-Object Net.Http.FormUrlEncodedContent($pairs)
        }
        $response = $Client.SendAsync($request).GetAwaiter().GetResult()
        $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if (-not $response.IsSuccessStatusCode) { throw "$Method $Path failed: HTTP $([int]$response.StatusCode): $text" }
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        $document = $text | ConvertFrom-Json
        return $document.data
    } finally { $request.Dispose() }
}

function Send-PveFile($Client, [string]$Node, [string]$Storage, [string]$ContentType, [string]$Path) {
    $request = New-Object Net.Http.HttpRequestMessage([Net.Http.HttpMethod]::Post, "nodes/$Node/storage/$Storage/upload")
    $multipart = New-Object Net.Http.MultipartFormDataContent
    $fileStream = [IO.File]::OpenRead($Path)
    $fileContent = New-Object Net.Http.StreamContent($fileStream)
    $fileContent.Headers.ContentType = New-Object Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream")
    $contentValue = New-Object Net.Http.StringContent($ContentType)
    $multipart.Add($contentValue, "content")
    $multipart.Add($fileContent, "filename", [IO.Path]::GetFileName($Path))
    $request.Content = $multipart
    try {
        Write-Host "Uploading $([IO.Path]::GetFileName($Path)) ($([Math]::Round((Get-Item $Path).Length / 1MB, 1)) MiB)..."
        $response = $Client.SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseContentRead).GetAwaiter().GetResult()
        $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if (-not $response.IsSuccessStatusCode) { throw "Upload failed: HTTP $([int]$response.StatusCode): $text" }
        return (($text | ConvertFrom-Json).data)
    } finally {
        $request.Dispose(); $multipart.Dispose(); $fileContent.Dispose(); $fileStream.Dispose(); $contentValue.Dispose()
    }
}

function Wait-PveTask($Client, [string]$Node, [string]$Upid, [int]$TimeoutSeconds = 3600) {
    if ([string]::IsNullOrWhiteSpace($Upid) -or -not $Upid.StartsWith("UPID:")) { return }
    $encoded = [Uri]::EscapeDataString($Upid)
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        $status = Invoke-PveApi $Client GET "nodes/$Node/tasks/$encoded/status"
        if ($status.status -eq "stopped") {
            if ($status.exitstatus -ne "OK") {
                $log = Invoke-PveApi $Client GET "nodes/$Node/tasks/$encoded/log"
                $lines = @($log | Select-Object -Last 20 | ForEach-Object { $_.t }) -join [Environment]::NewLine
                throw "Proxmox task failed: $($status.exitstatus)`n$lines"
            }
            return
        }
        Start-Sleep -Seconds 2
    }
    throw "Timed out waiting for Proxmox task $Upid"
}

function Remove-PveContent($Client, [string]$Node, [string]$Storage, [string]$Volume) {
    try {
        $encoded = [Uri]::EscapeDataString($Volume)
        $task = Invoke-PveApi $Client DELETE "nodes/$Node/storage/$Storage/content/$encoded"
        Wait-PveTask $Client $Node $task 1800
    } catch { Write-Warning "Unable to remove staging content $Volume`: $($_.Exception.Message)" }
}

function Wait-ApplianceHealth([string]$Address, [int]$Port, [string]$ExpectedInstanceId, [int]$TimeoutSeconds = 1800) {
    $handler = New-Object Net.Http.HttpClientHandler
    $handler.ServerCertificateCustomValidationCallback = { $true }
    $client = New-Object Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(10)
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    try {
        while ([DateTime]::UtcNow -lt $deadline) {
            try {
                $response = $client.GetAsync("https://$Address`:$Port/healthz").GetAwaiter().GetResult()
                $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                if ($response.IsSuccessStatusCode) {
                    $document = $text | ConvertFrom-Json
                    if ([string]$document.status -eq 'ok' -and [string]$document.version -eq $Release -and [string]$document.instance_id -eq $ExpectedInstanceId) { return }
                }
            } catch { }
            Start-Sleep -Seconds 5
        }
    } finally { $client.Dispose(); $handler.Dispose() }
    throw "Appliance HTTPS health did not become ready within $TimeoutSeconds seconds."
}

$answers = $null
if ($AnswerFile) { $answers = Get-Content -Raw -LiteralPath (Resolve-Path $AnswerFile) | ConvertFrom-Json }
if ($answers -and $answers.PSObject.Properties.Name -contains 'token_secret') {
    throw "token_secret must not be stored in an answer file. Use PVE_TOKEN_SECRET or the secure prompt."
}

$trustedReleaseFingerprint = $TrustedReleaseCertificateSha256
if (-not $trustedReleaseFingerprint) { $trustedReleaseFingerprint = [string](Get-AnswerValue $answers "trusted_release_certificate_sha256" "") }
if (-not $trustedReleaseFingerprint) { $trustedReleaseFingerprint = [string]$env:ARUBA_RELEASE_CERT_SHA256 }
if (-not $trustedReleaseFingerprint -and -not $AllowUnsigned) {
    $trustedReleaseFingerprint = Read-Required "Trusted release signing certificate SHA-256 fingerprint"
}

Write-Section "Verify signed Aruba Manager v0.1.4 appliance"
$manifest = Verify-Release $Bundle $Appliance $trustedReleaseFingerprint ([bool]$AllowUnsigned) ([bool]$AllowUnscanned)
Write-Host "Release signature, policy and QCOW2 checksum verified." -ForegroundColor Green

$pveHost = [string](Get-AnswerValue $answers "proxmox_host" "")
if (-not $pveHost) { $pveHost = Read-Required "Proxmox hostname or IP" }
$pvePort = [int](Get-AnswerValue $answers "proxmox_port" 8006)
$pveFingerprint = [string](Get-AnswerValue $answers "proxmox_certificate_sha256" "")
if ($ShowProxmoxFingerprint) {
    $tcp = New-Object Net.Sockets.TcpClient($pveHost, $pvePort)
    try {
        $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, { $true })
        $ssl.AuthenticateAsClient($pveHost)
        $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        Write-Host (Get-CertificateSha256 $cert)
        $cert.Dispose(); $ssl.Dispose()
    } finally { $tcp.Dispose() }
    exit 0
}
if (-not $answers -and -not $pveFingerprint) {
    Write-Host "For a Proxmox self-signed certificate, enter the SHA-256 fingerprint shown in Datacenter > Certificates." -ForegroundColor Yellow
    $pveFingerprint = Read-Optional "Proxmox certificate SHA-256 (blank when Windows trusts the issuing CA)"
}
$tokenId = [string](Get-AnswerValue $answers "token_id" "")
if (-not $tokenId) { $tokenId = Read-Required "Temporary Proxmox token ID (user@realm!token)" }
if ($tokenId -notmatch '^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+$') { throw "Token ID must have the form user@realm!token." }
$tokenSecret = $env:PVE_TOKEN_SECRET
if (-not $tokenSecret) {
    $secure = Read-Host "Temporary Proxmox token secret" -AsSecureString
    $tokenSecret = Convert-SecureStringToPlain $secure
}

$node = [string](Get-AnswerValue $answers "node" ""); if (-not $node) { $node = Read-Required "Proxmox node" }
$pool = [string](Get-AnswerValue $answers "pool" "ArubaManager"); if (-not $answers) { $pool = Read-Default "Resource pool" $pool }
$staging = [string](Get-AnswerValue $answers "staging_storage" "aruba-stage"); if (-not $answers) { $staging = Read-Default "Dedicated import/ISO staging storage" $staging }
$vmStorage = [string](Get-AnswerValue $answers "vm_storage" "local-lvm"); if (-not $answers) { $vmStorage = Read-Default "VM disk storage" $vmStorage }
$bridge = [string](Get-AnswerValue $answers "bridge" "vmbr0"); if (-not $answers) { $bridge = Read-Default "Proxmox bridge" $bridge }
$vlanTag = [string](Get-AnswerValue $answers "vlan_tag" ""); if (-not $answers) { $vlanTag = Read-Optional "VLAN tag (blank for untagged)" }
$vmid = [string](Get-AnswerValue $answers "vmid" "")
$vmName = [string](Get-AnswerValue $answers "vm_name" "aruba-manager"); if (-not $answers) { $vmName = Read-Default "VM name" $vmName }
$ipCidr = [string](Get-AnswerValue $answers "vm_ip_cidr" ""); if (-not $ipCidr) { $ipCidr = Read-Required "Static VM IPv4 CIDR, for example 10.20.30.40/24" }
$gateway = [string](Get-AnswerValue $answers "gateway" ""); if (-not $gateway) { $gateway = Read-Required "IPv4 default gateway" }
$dnsServers = [string](Get-AnswerValue $answers "dns_servers" $gateway); if (-not $answers) { $dnsServers = Read-Default "DNS servers separated by spaces" $dnsServers }
$searchDomain = [string](Get-AnswerValue $answers "search_domain" ""); if (-not $answers) { $searchDomain = Read-Optional "DNS search domain (optional)" }
$appHostname = [string](Get-AnswerValue $answers "app_hostname" "aruba-manager.local"); if (-not $answers) { $appHostname = Read-Default "Application DNS hostname" $appHostname }
$httpsPort = [int](Get-AnswerValue $answers "https_port" 8443); if (-not $answers) { $httpsPort = [int](Read-Default "Application HTTPS port" ([string]$httpsPort)) }
$apCidrs = @(Get-AnswerValue $answers "ap_allowed_cidrs" @())
if ($apCidrs.Count -eq 0) {
    $rawCidrs = if ($answers) { [string](Get-AnswerValue $answers "ap_allowed_cidrs_text" "") } else { Read-Default "AP management CIDRs, comma separated" "10.50.20.0/24" }
    $apCidrs = @($rawCidrs.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
$adminUsername = [string](Get-AnswerValue $answers "admin_username" "admin"); if (-not $answers) { $adminUsername = Read-Default "Application administrator" $adminUsername }
$timezone = [string](Get-AnswerValue $answers "timezone" "UTC"); if (-not $answers) { $timezone = Read-Default "VM time zone" $timezone }
$cores = [int](Get-AnswerValue $answers "cores" 4); if (-not $answers) { $cores = [int](Read-Default "vCPU count" ([string]$cores)) }
$memoryMb = [int](Get-AnswerValue $answers "memory_mb" 8192); if (-not $answers) { $memoryMb = [int](Read-Default "Memory in MB" ([string]$memoryMb)) }
$diskGb = [int](Get-AnswerValue $answers "disk_gb" 64); if (-not $answers) { $diskGb = [int](Read-Default "Disk size in GB" ([string]$diskGb)) }
$linuxAdmin = [string](Get-AnswerValue $answers "linux_admin_user" "arubaadmin"); if (-not $answers) { $linuxAdmin = Read-Default "Linux administrator" $linuxAdmin }
$defaultKey = Join-Path $HOME ".ssh\id_ed25519.pub"
$sshKeyPath = [string](Get-AnswerValue $answers "ssh_public_key" $defaultKey); if (-not $answers) { $sshKeyPath = Read-Default "SSH public key" $sshKeyPath }
$sshPublicKey = (Get-Content -Raw -LiteralPath (Resolve-Path $sshKeyPath)).Trim()

$pveHostAddress = $null
if (-not [Net.IPAddress]::TryParse($pveHost, [ref]$pveHostAddress)) {
    if ($pveHost -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$' -or $pveHost.Contains('..')) { throw "Invalid Proxmox hostname or IPv4 address." }
} elseif ($pveHostAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
    throw "The v0.1.4 Windows deployer supports a Proxmox DNS name or IPv4 address."
}
if ($pvePort -lt 1 -or $pvePort -gt 65535) { throw "Proxmox API port must be 1-65535." }
if ($vmName -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$') { throw "Invalid VM name." }
if ($appHostname -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$' -or $appHostname.Contains('..')) { throw "Invalid application hostname." }
if ($adminUsername -notmatch '^[A-Za-z][A-Za-z0-9_.-]{0,63}$') { throw "Invalid administrator username." }
if ($httpsPort -lt 1024 -or $httpsPort -gt 65535) { throw "HTTPS port must be 1024-65535." }
if ($sshPublicKey.Contains("`n") -or $sshPublicKey.Contains("`r") -or $sshPublicKey.Length -gt 8192) { throw "SSH public-key file must contain exactly one reasonably sized key." }
$keyParts = $sshPublicKey -split '\s+', 3
if ($keyParts.Count -lt 2 -or ($keyParts[0] -notin @('ssh-ed25519', 'sk-ssh-ed25519@openssh.com') -and $keyParts[0] -notmatch '^ecdsa-sha2-')) { throw "Use an Ed25519, security-key Ed25519 or ECDSA public key." }
try { $decodedSshKey = [Convert]::FromBase64String($keyParts[1]) } catch { throw "SSH public key contains invalid base64 data." }
if ($decodedSshKey.Length -lt 32 -or $decodedSshKey.Length -gt 4096) { throw "SSH public key blob has an invalid size." }
if ($node -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$') { throw "Invalid Proxmox node name." }
foreach ($identifier in @($pool, $staging, $vmStorage, $bridge)) {
    if ($identifier -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$') { throw "Invalid Proxmox resource identifier: $identifier" }
}
if ($cores -lt 2 -or $cores -gt 64) { throw "vCPU count must be 2-64." }
if ($memoryMb -lt 4096 -or $memoryMb -gt 262144) { throw "Memory must be 4096-262144 MB." }
if ($diskGb -lt 32 -or $diskGb -gt 2048) { throw "Disk size must be 32-2048 GB." }
if ($linuxAdmin -notmatch '^[a-z_][a-z0-9_-]{0,31}$' -or $linuxAdmin -eq 'root') { throw "Invalid Linux administrator username; root is not permitted." }
if ($timezone -notmatch '^[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*$' -or $timezone.StartsWith('-') -or $timezone.StartsWith('.') -or $timezone.Contains('..')) { throw "Invalid time-zone name." }
if ($searchDomain -and ($searchDomain -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$' -or $searchDomain.Contains('..'))) { throw "Invalid DNS search domain." }
if ($vlanTag) { $vlan = [int]$vlanTag; if ($vlan -lt 1 -or $vlan -gt 4094) { throw "VLAN must be 1-4094." } }
if ($vmid) { $vmidNumber = [int]$vmid; if ($vmidNumber -lt 100 -or $vmidNumber -gt 999999999) { throw "VMID must be 100-999999999." } }
$cpuType = [string](Get-AnswerValue $answers "cpu_type" "x86-64-v2-AES")
if ($cpuType -notmatch '^[A-Za-z0-9_.+-]{1,64}$') { throw "Invalid CPU type." }
$healthTimeout = [int](Get-AnswerValue $answers "health_timeout_seconds" 1800)
if ($healthTimeout -lt 300 -or $healthTimeout -gt 7200) { throw "health_timeout_seconds must be 300-7200." }

$managementCidr = Get-IPv4Cidr $ipCidr $false
$permitNonRfc1918 = [bool]$AllowNonRfc1918ManagementAddress -or [bool](Get-AnswerValue $answers "allow_non_rfc1918_management_address" $false)
if (-not $permitNonRfc1918 -and -not (Test-Rfc1918Cidr $managementCidr)) { throw "VM management address must be RFC1918 IPv4 space. Use -AllowNonRfc1918ManagementAddress only after an explicit security review." }
$ipOnly = $ipCidr.Split('/')[0]
$gatewayValue = Convert-IPv4ToUInt32 $gateway
if ($gatewayValue -lt $managementCidr.Network -or $gatewayValue -gt $managementCidr.Broadcast) { throw "Gateway is outside the VM management subnet." }
if ($managementCidr.Prefix -le 30 -and ($managementCidr.Address -eq $managementCidr.Network -or $managementCidr.Address -eq $managementCidr.Broadcast)) { throw "VM address cannot be the subnet network or broadcast address." }
$parsedDns = @()
foreach ($dns in @($dnsServers.Split(' ', [StringSplitOptions]::RemoveEmptyEntries))) {
    [void](Convert-IPv4ToUInt32 $dns)
    $parsedDns += $dns
}
if ($parsedDns.Count -eq 0) { throw "At least one IPv4 DNS server is required." }
$dnsServers = $parsedDns -join ' '
foreach ($cidr in $apCidrs) {
    $parsed = Get-IPv4Cidr ([string]$cidr) $true
    if (-not (Test-Rfc1918Cidr $parsed)) { throw "AP management CIDR must be RFC1918 IPv4 space: $cidr" }
    if ($parsed.Prefix -lt 16) { throw "AP management CIDR is broader than permitted: $cidr" }
}

Write-Section "Deployment summary"
@"
Proxmox:       https://$pveHost`:$pvePort/
Node:          $node
Pool:          $pool
Staging:       $staging
VM storage:    $vmStorage
Network:       $bridge $(if ($vlanTag) { "VLAN $vlanTag" } else { "untagged" })
VM:            $vmName, $cores vCPU, $memoryMb MB RAM, $diskGb GB
VM address:    $ipCidr via $gateway
GUI:           https://$appHostname`:$httpsPort/
AP CIDRs:      $($apCidrs -join ', ')
"@ | Write-Host
if (-not $answers) {
    $confirmation = Read-Host "Type DEPLOY to continue"
    if ($confirmation -ne "DEPLOY") { throw "Deployment cancelled." }
}

$client = $null
$client = New-ProxmoxClient $pveHost $pvePort $tokenId $tokenSecret $pveFingerprint
$temp = Join-Path $env:TEMP ("aruba-manager-v014-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $temp -Force | Out-Null
$createdVm = $false
$importVolume = ""
$isoVolume = ""
$appPassword = New-RandomPassword
try {
    $version = Invoke-PveApi $client GET "version"
    $policy = Get-SignedJsonArtifact $manifest $Bundle "proxmox-host-policy.json"
    $inventory = @(Invoke-PveApi $client GET "nodes/$node/apt/versions")
    $permitPending = [bool]$AllowPendingCoreUpdates -or [bool](Get-AnswerValue $answers "allow_pending_core_updates" $false)
    $permitExpired = [bool]$AllowExpiredHostPolicy -or [bool](Get-AnswerValue $answers "allow_expired_host_policy" $false)
    $validatedPackages = Assert-ProxmoxHostPolicy $version $inventory $policy $permitPending $permitExpired
    Write-Host ("Validated Proxmox host baseline: " + (($validatedPackages.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ', ')) -ForegroundColor Green
    if (-not $vmid) { $vmid = [string](Invoke-PveApi $client GET "cluster/nextid") }
    $vmidNumber = [int]$vmid
    if ($vmidNumber -lt 100 -or $vmidNumber -gt 999999999) { throw "Proxmox returned an invalid VMID: $vmid" }
    $nonce = [Guid]::NewGuid().ToString("N").Substring(0, 12)
    $artifact = @($manifest.artifacts | Where-Object { $_.name -eq [IO.Path]::GetFileName($Appliance) }) | Select-Object -First 1
    $qcowName = "aruba-manager-v014-$(([string]$artifact.sha256).Substring(0,12)).qcow2"
    $isoName = "aruba-manager-config-$vmid-$nonce.iso"
    $importVolume = "$staging`:import/$qcowName"
    $isoVolume = "$staging`:iso/$isoName"
    $instanceId = [Guid]::NewGuid().ToString()
    $config = [ordered]@{
        schema_version = 1; release = $Release; instance_id = $instanceId
        generated_at = [DateTime]::UtcNow.ToString("o")
        hostname = $appHostname.Split('.')[0].ToLowerInvariant(); fqdn = $appHostname.ToLowerInvariant()
        bind_address = $ipOnly; https_port = $httpsPort
        allowed_hosts = @($appHostname.ToLowerInvariant(), $ipOnly, "localhost", "127.0.0.1")
        ap_allowed_cidrs = @($apCidrs); admin_username = $adminUsername
        bootstrap_admin_password = $appPassword; timezone = $timezone
    }
    $configBytes = [Text.Encoding]::UTF8.GetBytes(($config | ConvertTo-Json -Compress -Depth 5) + "`n")
    $configIso = Join-Path $temp $isoName
    New-ArubaConfigIso $configIso $configBytes

    Write-Section "Upload signed appliance"
    $task = Send-PveFile $client $node $staging "import" $Appliance
    Wait-PveTask $client $node $task 7200
    $task = Send-PveFile $client $node $staging "iso" $configIso
    Wait-PveTask $client $node $task 1800

    $net0 = "virtio,bridge=$bridge,firewall=1"
    if ($vlanTag) {
        $net0 += ",tag=$vlan"
    }
    $fields = @{
        vmid = $vmid; name = $vmName; pool = $pool; description = "Aruba Manager v0.1.4 signed appliance"
        ostype = "l26"; cores = $cores; sockets = 1; memory = $memoryMb; balloon = 0
        cpu = $cpuType; machine = "q35"; scsihw = "virtio-scsi-single"
        scsi0 = "$vmStorage`:0,import-from=$importVolume,discard=on,ssd=1,iothread=1"
        ide2 = "$vmStorage`:cloudinit"; ide3 = "$isoVolume,media=cdrom"; boot = "order=scsi0;ide2"
        net0 = $net0; ipconfig0 = "ip=$ipCidr,gw=$gateway"; nameserver = $dnsServers
        searchdomain = $searchDomain; ciuser = $linuxAdmin; sshkeys = $sshPublicKey + "`n"; ciupgrade = 0
        agent = "enabled=1,fstrim_cloned_disks=1"; serial0 = "socket"; vga = "serial0"; onboot = 1
        startup = "order=30,up=60,down=60"; tablet = 0
    }
    Write-Section "Create and start VM"
    $task = Invoke-PveApi $client POST "nodes/$node/qemu" $fields
    Wait-PveTask $client $node $task 3600
    $createdVm = $true
    if ($diskGb -gt 10) {
        $task = Invoke-PveApi $client PUT "nodes/$node/qemu/$vmid/resize" @{ disk = "scsi0"; size = "$diskGb`G" }
        Wait-PveTask $client $node $task 1800
    }
    $task = Invoke-PveApi $client POST "nodes/$node/qemu/$vmid/status/start"
    Wait-PveTask $client $node $task 1800
    Write-Host "Waiting for first-boot initialization..."
    Wait-ApplianceHealth $ipOnly $httpsPort $instanceId $healthTimeout
    $task = Invoke-PveApi $client PUT "nodes/$node/qemu/$vmid/config" @{ delete = "ide3"; protection = 1 }
    Wait-PveTask $client $node $task 1800
    Remove-PveContent $client $node $staging $isoVolume
    Remove-PveContent $client $node $staging $importVolume

    Write-Section "Deployment complete"
    Write-Host "GUI: https://$appHostname`:$httpsPort/" -ForegroundColor Green
    Write-Host "Fallback URL: https://$ipOnly`:$httpsPort/"
    Write-Host "Application administrator: $adminUsername"
    Write-Host "One-time application password: $appPassword" -ForegroundColor Yellow
    Write-Host "Linux administrator: $linuxAdmin"
    Write-Host "VMID: $vmid"
    Write-Host "Change the application password at first login, then revoke the temporary Proxmox token." -ForegroundColor Yellow
} catch {
    Write-Error $_
    if ($createdVm -and $CleanupVmOnFailure) {
        try { $task = Invoke-PveApi $client POST "nodes/$node/qemu/$vmid/status/stop"; Wait-PveTask $client $node $task 600 } catch { }
        try { $task = Invoke-PveApi $client DELETE "nodes/$node/qemu/$vmid"; Wait-PveTask $client $node $task 1800 } catch { }
    }
    if ($client -and $isoVolume) { Remove-PveContent $client $node $staging $isoVolume }
    if ($client -and $importVolume) { Remove-PveContent $client $node $staging $importVolume }
    throw
} finally {
    $tokenSecret = $null; $appPassword = $null
    if ($null -ne $client) { $client.Dispose() }
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
