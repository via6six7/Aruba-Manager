# Aruba Standalone Manager v0.1.4 — native Windows preflight and deployment control center.
# Uses Windows Forms available with Windows PowerShell 5.1; Python/Tkinter is not needed.
# All cryptographic release and Proxmox host checks remain in the ORIGINAL REST deployer.
# Does not accept, log or persist API tokens, bootstrap passwords, or override switches.
#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$root = [IO.Path]::GetFullPath($PSScriptRoot)
$parent = [IO.Path]::GetFullPath((Join-Path $root '..'))
$expectedSource = Join-Path $parent 'aruba-manager-v0.1.4-appliance-source'
$expectedRelease = Join-Path $parent 'release'
$script:sourceDir = $expectedSource
$script:releaseDir = $expectedRelease
$script:ready = $false
$script:requiredRelease = @(
    'release-manifest.json',
    'release-manifest.sig',
    'release-signing-certificate.pem',
    'proxmox-host-policy.json',
    'aruba-manager-v0.1.4-amd64.qcow2',
    'aruba-manager-v0.1.4-build-metadata.json',
    'aruba-manager-v0.1.4-rootfs-sbom.cdx.json',
    'aruba-manager-v0.1.4-rootfs-scan.json'
)

function New-Label([string]$text, [int]$x, [int]$y, [int]$w, [int]$h) {
    $label = New-Object System.Windows.Forms.Label
    $label.Text = $text
    $label.Location = New-Object System.Drawing.Point -ArgumentList @($x, $y)
    $label.Size = New-Object System.Drawing.Size -ArgumentList @($w, $h)
    return $label
}
function New-Button([string]$text, [int]$x, [int]$y, [int]$w) {
    $button = New-Object System.Windows.Forms.Button
    $button.Text = $text
    $button.Location = New-Object System.Drawing.Point -ArgumentList @($x, $y)
    $button.Size = New-Object System.Drawing.Size -ArgumentList @($w, 37)
    return $button
}
function Test-ReleaseTree([string]$path) {
    $missing = New-Object 'System.Collections.Generic.List[string]'
    if (-not (Test-Path -LiteralPath $path -PathType Container)) {
        $missing.Add('release/ folder was not included in the source-only ZIP')
    } else {
        foreach ($name in $script:requiredRelease) {
            if (-not (Test-Path -LiteralPath (Join-Path $path $name) -PathType Leaf)) {
                $missing.Add($name)
            }
        }
    }
    return $missing.ToArray()
}
function Refresh-Readiness {
    $sourceOk = (Test-Path -LiteralPath (Join-Path $script:sourceDir 'deployer\windows\Deploy-ArubaManager.ps1') -PathType Leaf) -and
                (Test-Path -LiteralPath (Join-Path $script:sourceDir 'deployer\windows\Verify-Source-Package.ps1') -PathType Leaf)
    $missing = @(Test-ReleaseTree $script:releaseDir)
    $script:ready = [bool]($sourceOk -and $missing.Count -eq 0)
    $textSource.Text = $script:sourceDir
    $textRelease.Text = $script:releaseDir
    $deploy.Enabled = $script:ready
    if (-not $sourceOk) {
        $status.ForeColor = [System.Drawing.Color]::DarkRed
        $status.Text = 'SOURCE NOT FOUND — extract the complete source folder alongside this launcher.'
        $details.Text = "Missing original source/deployer scripts. Expected:`r`n$expectedSource"
    } elseif ($missing.Count -gt 0) {
        $status.ForeColor = [System.Drawing.Color]::DarkOrange
        $status.Text = 'BUILD REQUIRED — signed QCOW2 appliance is not yet available.'
        $details.Text = "The source ZIP contains code and builders, NOT the deployable VM image.`r`n`r`nMissing signed release items:`r`n - $($missing -join "`r`n - ")`r`n`r`nNext: on a controlled Ubuntu 24.04 builder, follow docs/BUILD-APPLIANCE.md. Then copy the ENTIRE signed build/release directory to the release folder and select it here."
    } else {
        $status.ForeColor = [System.Drawing.Color]::DarkGreen
        $status.Text = 'RELEASE FILES FOUND — authenticity still must be verified before deployment.'
        $details.Text = "Required artifact filenames are present. This is ONLY a file-presence check, not a signature or security-scan verification.`r`n`r`nUse a separately verified release signing-certificate SHA-256 pin. The original Windows deployer will verify signatures, hashes, Proxmox TLS and signed host admission policy before transmitting the token."
    }
}
function Select-Folder([string]$description, [string]$initial) {
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    try {
        $dialog.Description = $description
        if (Test-Path -LiteralPath $initial -PathType Container) { $dialog.SelectedPath = $initial }
        if ($dialog.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) {
            return $dialog.SelectedPath
        }
    } finally { $dialog.Dispose() }
    return ''
}
function Quote-Arg([string]$arg) {
    # Windows file paths may not include literal double quotes.
    if ($arg.Contains('"')) { throw 'Unexpected quote in a selected path.' }
    return '"' + $arg + '"'
}

$form = New-Object System.Windows.Forms.Form
$form.Text = 'Aruba Standalone Manager | Deployment Control Center | v0.1.4'
$form.Size = New-Object System.Drawing.Size -ArgumentList @(870, 630)
$form.MinimumSize = New-Object System.Drawing.Size -ArgumentList @(870, 630)
$form.StartPosition = 'CenterScreen'
$form.BackColor = [System.Drawing.Color]::White
$form.Font = New-Object System.Drawing.Font -ArgumentList @('Segoe UI', 10)

$title = New-Label 'Aruba Standalone Manager' 24 20 800 37
$title.Font = New-Object System.Drawing.Font -ArgumentList @('Segoe UI', 19, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($title)
$form.Controls.Add((New-Label 'Native Windows launcher — no Python required. The appliance itself runs on Proxmox VE 9.x.' 26 65 810 25))
$form.Controls.Add((New-Label 'Original source directory' 26 104 750 23))
$textSource = New-Object System.Windows.Forms.TextBox
$textSource.Location = New-Object System.Drawing.Point -ArgumentList @(26, 129)
$textSource.Size = New-Object System.Drawing.Size -ArgumentList @(708, 27)
$textSource.ReadOnly = $true
$form.Controls.Add($textSource)
$browseSource = New-Button 'Browse' 742 127 93
$form.Controls.Add($browseSource)
$form.Controls.Add((New-Label 'Signed release directory (built separately)' 26 172 750 23))
$textRelease = New-Object System.Windows.Forms.TextBox
$textRelease.Location = New-Object System.Drawing.Point -ArgumentList @(26, 197)
$textRelease.Size = New-Object System.Drawing.Size -ArgumentList @(708, 27)
$textRelease.ReadOnly = $true
$form.Controls.Add($textRelease)
$browseRelease = New-Button 'Browse' 742 195 93
$form.Controls.Add($browseRelease)
$status = New-Label '' 26 254 800 40
$status.Font = New-Object System.Drawing.Font -ArgumentList @('Segoe UI', 11, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($status)
$details = New-Object System.Windows.Forms.TextBox
$details.Location = New-Object System.Drawing.Point -ArgumentList @(26, 304)
$details.Size = New-Object System.Drawing.Size -ArgumentList @(809, 175)
$details.Multiline = $true
$details.ReadOnly = $true
$details.ScrollBars = 'Vertical'
$details.BackColor = [System.Drawing.Color]::FromArgb(245, 247, 250)
$form.Controls.Add($details)
$check = New-Button 'Recheck files' 26 498 145
$form.Controls.Add($check)
$docs = New-Button 'How to build QCOW2' 181 498 200
$form.Controls.Add($docs)
$verifySource = New-Button 'Verify source hashes' 391 498 185
$form.Controls.Add($verifySource)
$deploy = New-Button 'Deploy signed release' 590 498 245
$deploy.Enabled = $false
$form.Controls.Add($deploy)
$form.Controls.Add((New-Label 'Production deployment requires independently verified signing trust, a restricted Proxmox API token, and live acceptance tests.' 26 554 810 36))

$browseSource.Add_Click({
    $selected = Select-Folder 'Select the original Aruba Manager source directory' $script:sourceDir
    if ($selected) { $script:sourceDir = $selected; Refresh-Readiness }
})
$browseRelease.Add_Click({
    $selected = Select-Folder 'Select the complete, separately built signed release folder' $script:releaseDir
    if ($selected) { $script:releaseDir = $selected; Refresh-Readiness }
})
$check.Add_Click({ Refresh-Readiness })
$docs.Add_Click({
    $guide = Join-Path $script:sourceDir 'docs\BUILD-APPLIANCE.md'
    if (-not (Test-Path -LiteralPath $guide -PathType Leaf)) {
        [System.Windows.Forms.MessageBox]::Show('Build instructions were not found in the source directory.', 'Missing build guide', 'OK', 'Warning') | Out-Null
        return
    }
    Start-Process -FilePath 'notepad.exe' -ArgumentList (Quote-Arg $guide)
})
$verifySource.Add_Click({
    $verifier = Join-Path $script:sourceDir 'deployer\windows\Verify-Source-Package.ps1'
    if (-not (Test-Path -LiteralPath $verifier -PathType Leaf)) {
        [System.Windows.Forms.MessageBox]::Show('Original source verifier missing.', 'Unable to verify', 'OK', 'Error') | Out-Null
        return
    }
    try {
        $pwsh = Get-Command 'pwsh.exe' -ErrorAction SilentlyContinue
        if ($null -eq $pwsh) { throw 'The original source verifier requires PowerShell 7. Install it from an approved source before verifying or deploying.' }
        $result = & $pwsh.Source -NoLogo -NoProfile -File $verifier 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw "The original source verifier rejected the package: $result" }
        [System.Windows.Forms.MessageBox]::Show('Source file hashes match the local checksum manifest. This is not independent publisher authentication.', 'Source hashes OK', 'OK', 'Information') | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Source integrity failed', 'OK', 'Error') | Out-Null
    }
})
$deploy.Add_Click({
    Refresh-Readiness
    if (-not $script:ready) { return }
    $pwsh = Get-Command 'pwsh.exe' -ErrorAction SilentlyContinue
    if ($null -eq $pwsh) {
        [System.Windows.Forms.MessageBox]::Show('PowerShell 7 is required for the original native deployer. Install an approved PowerShell 7 version; the launcher GUI itself does not require it.', 'Deployment dependency', 'OK', 'Warning') | Out-Null
        return
    }
    $message = "This will start the ORIGINAL interactive Proxmox REST deployer in a new terminal.`r`n`r`nIt will require an independently confirmed release certificate fingerprint and a temporary restricted Proxmox token. No secret is entered into or stored by this GUI.`r`n`r`nContinue?"
    if ([System.Windows.Forms.MessageBox]::Show($message, 'Confirm deployment', 'YesNo', 'Warning') -ne [System.Windows.Forms.DialogResult]::Yes) { return }
    $deployScript = Join-Path $script:sourceDir 'deployer\windows\Deploy-ArubaManager.ps1'
    try {
        # Windows shell arguments contain no secrets. Original deployer performs full checks and prompts for the token.
        $argsLine = '-NoLogo -NoProfile -NoExit -File ' + (Quote-Arg $deployScript) + ' -Bundle ' + (Quote-Arg $script:releaseDir)
        Start-Process -FilePath $pwsh.Source -ArgumentList $argsLine -WorkingDirectory $script:sourceDir
    } catch {
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Unable to launch deployer', 'OK', 'Error') | Out-Null
    }
})
Refresh-Readiness
[void][System.Windows.Forms.Application]::Run($form)
