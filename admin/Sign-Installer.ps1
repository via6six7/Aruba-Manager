#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$FilePath,
    [Parameter(Mandatory=$true)][string]$CertificateThumbprint,
    [switch]$MachineStore,
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { throw "EXE not found: $FilePath" }
if (-not $TimestampUrl.StartsWith('http://',[StringComparison]::OrdinalIgnoreCase) -and
    -not $TimestampUrl.StartsWith('https://',[StringComparison]::OrdinalIgnoreCase)) {
    throw 'TimestampUrl must be an HTTP or HTTPS RFC 3161 timestamp endpoint.'
}

$thumbprint = ($CertificateThumbprint -replace '\s','').ToUpperInvariant()
if ($thumbprint -notmatch '^[0-9A-F]{40,128}$') { throw 'CertificateThumbprint is not a valid hexadecimal certificate thumbprint.' }
$storeRoot = if ($MachineStore) { 'Cert:\LocalMachine\My' } else { 'Cert:\CurrentUser\My' }
$certificatePath = Join-Path $storeRoot $thumbprint
$certificate = Get-Item -LiteralPath $certificatePath -ErrorAction SilentlyContinue
if (-not $certificate) { throw "Code-signing certificate was not found at $certificatePath." }
if (-not $certificate.HasPrivateKey) { throw 'The selected code-signing certificate does not have an accessible private key.' }
if ([DateTime]::UtcNow -lt $certificate.NotBefore.ToUniversalTime() -or [DateTime]::UtcNow -gt $certificate.NotAfter.ToUniversalTime()) {
    throw 'The selected code-signing certificate is outside its validity period.'
}
$codeSigningOid = '1.3.6.1.5.5.7.3.3'
if (-not ($certificate.EnhancedKeyUsageList | Where-Object { $_.ObjectId.Value -eq $codeSigningOid })) {
    throw 'The selected certificate does not contain the Code Signing enhanced key usage.'
}

$kitsRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
$signtool = Get-ChildItem -Path $kitsRoot -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
    Sort-Object FullName -Descending |
    Select-Object -First 1
if (-not $signtool) { throw 'signtool.exe was not found. Install the Windows SDK Signing Tools feature.' }

$args = @('sign','/v','/fd','SHA256','/td','SHA256','/tr',$TimestampUrl,'/sha1',$thumbprint)
if ($MachineStore) { $args += '/sm' }
$args += $FilePath

& $signtool.FullName @args
if ($LASTEXITCODE -ne 0) { throw 'Authenticode signing failed.' }
& $signtool.FullName verify /pa /all /v $FilePath
if ($LASTEXITCODE -ne 0) { throw 'Authenticode signature verification failed.' }

$signature = Get-AuthenticodeSignature -LiteralPath $FilePath
if ($signature.Status -ne 'Valid') { throw "Authenticode signature status is $($signature.Status), not Valid." }
Write-Host "Signed and verified: $FilePath" -ForegroundColor Green
Write-Host "Signer: $($signature.SignerCertificate.Subject)" -ForegroundColor Green
Write-Host 'The private key remained in the Windows certificate store; no PFX password was passed on the command line.' -ForegroundColor Green
