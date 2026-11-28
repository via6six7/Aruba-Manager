ARUBA MANAGER v0.1.4 - WINDOWS TO PROXMOX REST API

1. Keep the deployer and signed release directories together:

     deployer\windows\Deploy-ArubaManager.ps1
     release\aruba-manager-v0.1.4-amd64.qcow2
     release\release-manifest.json
     release\release-manifest.sig
     release\release-signing-certificate.pem
     release\proxmox-host-policy.json

2. Obtain the release signing-certificate SHA-256 through an out-of-band trusted
   channel. A fingerprint included in the same ZIP is not sufficient by itself.

3. On Proxmox, follow docs\TEMPORARY-TOKEN.md. The helper prints a randomly named
   Token ID. Copy that exact ID into the answer file. Never store its secret in
   the answer file.

4. Start PowerShell as the normal operator account. Administrator elevation is
   not required for API deployment:

     $env:ARUBA_RELEASE_CERT_SHA256 = '<64-hex-release-certificate-pin>'
     $secure = Read-Host 'Temporary PVE token secret' -AsSecureString
     $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
     try { $env:PVE_TOKEN_SECRET = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
     finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }

     .\Deploy-ArubaManager.ps1 -AnswerFile ..\examples\deployment.example.json

     Remove-Item Env:PVE_TOKEN_SECRET -ErrorAction SilentlyContinue
     Remove-Item Env:ARUBA_RELEASE_CERT_SHA256 -ErrorAction SilentlyContinue

   Or double-click Launch-ArubaManager-Deployer.cmd and answer the prompts.

5. Revoke the temporary token immediately on the Proxmox node:

     sudo ./proxmox/revoke-temporary-token.sh

PowerShell 7 is preferred. The deployer validates the Proxmox TLS certificate
before transmitting the token or appliance body. The v0.1.4 signed Proxmox host
review expires after 2026-12-02; the expiry override is for an isolated lab only.
