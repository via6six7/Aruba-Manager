# Deploy v0.1.4 to Proxmox through the REST API

The deployer does not require Proxmox SSH access. It authenticates with a
short-lived API token and sends all operations to `https://<pve>:8006/api2/json`.

## 1. Deployment prerequisites

### Proxmox

- Proxmox VE 9.x.
- Core package levels accepted by the signed release policy.
- No pending update for a protected core package unless an explicit, reviewed
  emergency override is used.
- A resource pool dedicated to Aruba Manager.
- A directory staging datastore supporting both `import` and `iso` content.
- A destination VM datastore with sufficient free space.
- An approved bridge and optional VLAN.

### Network and identity

- Static IPv4 address and prefix.
- Default gateway.
- DNS server addresses.
- DNS record for the appliance FQDN.
- NTP access from the guest.
- Administrator source networks permitted to reach TCP 8443 and TCP 22.
- Guest reachability to Aruba AP management addresses over HTTPS and, when
  enabled, SSH.
- Ed25519, FIDO-backed Ed25519, or ECDSA SSH public key.

### Release trust

- Signed release directory.
- Release signing-certificate SHA-256 from a separate trusted channel.
- Proxmox server certificate trusted by the operator OS, or its SHA-256
  fingerprint independently confirmed.

## 2. Update and inspect Proxmox

On the target Proxmox node:

```bash
apt update
apt full-upgrade
pveversion -v
```

Reboot when kernel, QEMU, pve-manager, qemu-server or related components require
it:

```bash
systemctl reboot
```

After reconnecting:

```bash
pveversion -v
dpkg-query -W \
  -f='${Package} ${Version}\n' \
  pve-manager qemu-server pve-qemu-kvm
```

The deployer performs a second check through the Proxmox API using the signed
`proxmox-host-policy.json`. The v0.1.4 review window ends after 2026-12-02. Do
not bypass a policy failure merely to complete an installation; the expiry
override is for an isolated laboratory only.

## 3. Create the dedicated staging datastore

Copy `proxmox/create-staging-storage.sh` to one Proxmox node and run:

```bash
chmod 750 create-staging-storage.sh
sudo ./create-staging-storage.sh \
  --node pve01 \
  --storage aruba-stage \
  --path /var/lib/vz/aruba-stage
```

Confirm:

```bash
pvesm status --storage aruba-stage
pvesh get /storage/aruba-stage --output-format json-pretty
```

Expected content includes:

```text
import,iso
```

Do not reuse a datastore containing unrelated ISOs, backups, templates or
customer data. The temporary token must be able to allocate and remove staging
content so the deployment can clean up uploaded files. The helper never rewrites
an existing datastore. It accepts an existing datastore only when it is already
a dedicated `dir` datastore, has exactly `import,iso`, uses the requested path,
and is scoped only to the requested node. It refuses to adopt a non-empty path.

## 4. Create the temporary token

Follow [TEMPORARY-TOKEN.md](TEMPORARY-TOKEN.md), or run:

```bash
sudo ./proxmox/create-temporary-token.sh \
  --node pve01 \
  --staging-storage aruba-stage \
  --vm-storage local-lvm \
  --bridge vmbr20 \
  --pool ArubaManager \
  --expires-hours 2
```

The token name is randomized by default. Copy the exact Token ID printed by the
helper into `token_id` in the answer file. The token secret is displayed once.
Do not put it in JSON, source control, a shell history command, a ticket comment,
or a chat message.

## 5. Verify the release before contacting Proxmox

### Linux

```bash
PIN='<trusted-release-certificate-sha256>'

./signing/verify-release.sh release \
  --trusted-certificate-sha256 "$PIN"
```

### Windows

The deployment script performs the signature verification internally. You can
also inspect the certificate:

```powershell
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
  (Resolve-Path '.\release\release-signing-certificate.pem')
)
$cert.Subject
$cert.Issuer
$cert.NotBefore
$cert.NotAfter
```

Use the deployer's required external pin rather than trusting only the
fingerprint file in the same release directory.

## 6. Confirm the Proxmox TLS fingerprint when using the self-signed certificate

### Linux

```bash
python3 deployer/linux/deploy_appliance.py \
  --show-proxmox-fingerprint \
  --answers deployer/examples/deployment.example.json
```

Compare the displayed digest with the Proxmox certificate shown through a
separate administrative channel. Put the accepted value in the non-secret answer
file as `proxmox_certificate_sha256`.

### Windows

```powershell
.\deployer\windows\Deploy-ArubaManager.ps1 `
  -ShowProxmoxFingerprint `
  -AnswerFile .\deployer\examples\deployment.example.json
```

When Proxmox uses an enterprise certificate already trusted by the operator
system, leave the fingerprint field blank and normal PKI validation remains
enabled.

## 7. Prepare the answer file

Copy the example:

```bash
cp deployer/examples/deployment.example.json deployment.json
chmod 600 deployment.json
nano deployment.json
```

The answer file contains site topology but no token secret or application
bootstrap password. The management address must be RFC1918 unless a reviewed
non-production override is supplied. Every AP CIDR must be canonical RFC1918
space and `/16` or narrower. Important fields:

```json
{
  "trusted_release_certificate_sha256": "<64-hex-out-of-band-release-pin>",
  "proxmox_host": "pve01.example.net",
  "proxmox_port": 8006,
  "proxmox_certificate_sha256": "<64-hex-pve-pin-or-empty-for-trusted-ca>",
  "token_id": "aruba-installer@pve!deploy-YYYYMMDDHHMMSS-random",
  "node": "pve01",
  "pool": "ArubaManager",
  "staging_storage": "aruba-stage",
  "vm_storage": "local-lvm",
  "bridge": "vmbr20",
  "vlan_tag": 220,
  "vm_name": "aruba-manager",
  "vm_ip_cidr": "10.220.10.25/24",
  "gateway": "10.220.10.1",
  "dns_servers": "10.220.1.10 10.220.1.11",
  "search_domain": "example.net",
  "app_hostname": "aruba-manager.example.net",
  "https_port": 8443,
  "ap_allowed_cidrs": ["10.221.0.0/24", "10.222.0.0/24"],
  "admin_username": "admin",
  "timezone": "America/Los_Angeles",
  "cores": 4,
  "memory_mb": 8192,
  "disk_gb": 64,
  "linux_admin_user": "arubaadmin",
  "ssh_public_key": "/home/operator/.ssh/id_ed25519.pub"
}
```

On Windows, use a Windows key path such as:

```json
"ssh_public_key": "C:\\Users\\operator\\.ssh\\id_ed25519.pub"
```

## 8. Deploy from Linux

The Linux deployer uses only the Python standard library, OpenSSL and the local
release artifacts.

```bash
export ARUBA_RELEASE_CERT_SHA256='<trusted-release-certificate-sha256>'
read -rsp 'Temporary PVE token secret: ' PVE_TOKEN_SECRET; echo
export PVE_TOKEN_SECRET

python3 deployer/linux/deploy_appliance.py \
  --bundle ./release \
  --answers ./deployment.json

rc=$?
unset PVE_TOKEN_SECRET
exit "$rc"
```

Interactive mode is also available:

```bash
python3 deployer/linux/deploy_appliance.py --bundle ./release
```

For unattended operation, all non-secret fields must be in the answer file and
the secret must arrive through the process environment:

```bash
PVE_TOKEN_SECRET="$(secret-tool lookup service aruba-pve-deploy)" \
ARUBA_RELEASE_CERT_SHA256='<trusted-pin>' \
python3 deployer/linux/deploy_appliance.py \
  --non-interactive \
  --bundle ./release \
  --answers ./deployment.json
```

Do not put `token_secret` in the answer file; the deployer rejects it.

## 9. Deploy from Windows

Open PowerShell 7 as the normal operator account. Administrator elevation is not
required for the API deployment itself.

```powershell
Set-Location C:\Aruba-Manager-v0.1.4

$env:ARUBA_RELEASE_CERT_SHA256 = '<trusted-release-certificate-sha256>'
$secure = Read-Host 'Temporary PVE token secret' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $env:PVE_TOKEN_SECRET = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
}
finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
}

.\deployer\windows\Deploy-ArubaManager.ps1 `
  -Bundle .\release `
  -AnswerFile .\deployment.json

Remove-Item Env:PVE_TOKEN_SECRET -ErrorAction SilentlyContinue
Remove-Item Env:ARUBA_RELEASE_CERT_SHA256 -ErrorAction SilentlyContinue
```

Interactive launch:

```text
deployer\windows\Launch-ArubaManager-Deployer.cmd
```

The PowerShell process converts the secret to plaintext only while constructing
the required HTTP Authorization header and clears its references on exit. The
secret is not written to disk by the script.

## 10. Fail-closed override flags

The following options weaken a production control and require an explicit,
documented exception:

```text
--allow-unsigned                         isolated build/deployer testing only
--allow-unscanned                        signed laboratory appliance only
--allow-pending-core-updates             emergency change only
--allow-expired-host-policy              isolated laboratory only
--allow-non-rfc1918-management-address   reviewed network exception
```

The Windows equivalents are `-AllowUnsigned`, `-AllowUnscanned`,
`-AllowPendingCoreUpdates`, `-AllowExpiredHostPolicy`, and
`-AllowNonRfc1918ManagementAddress`. None is a normal production setting.

## 11. What the deployer does

1. Verifies the expected release certificate pin.
2. Verifies the manifest RSA signature.
3. Verifies QCOW2 digest, size and header.
4. Verifies the signed host-policy digest.
5. Completes and validates the Proxmox TLS handshake before sending the token
   or any upload body.
6. Queries Proxmox version and package inventory.
7. Rejects unreviewed or insufficient host versions.
8. Obtains or accepts a VMID.
9. Creates a random one-time application administrator password in memory.
10. Generates an `ARUBACFG` ISO in a temporary local directory.
11. Uploads QCOW2 as `import` content.
12. Uploads the config ISO as `iso` content.
13. Creates the VM directly in the restricted pool with `import-from`.
14. Adds cloud-init networking and the operator SSH public key.
15. Starts the appliance and accepts health only when status, release version,
    and the exact generated appliance instance UUID all match.
16. Detaches the one-time ISO.
17. Enables Proxmox VM deletion protection.
18. Deletes both staging uploads.
19. Prints the one-time application password to the operator.

## 12. Complete the first login

Browse to:

```text
https://aruba-manager.example.net:8443/
```

Use the username and one-time password printed by the deployer. The application
requires immediate password change.

Then on the appliance:

```bash
ssh arubaadmin@aruba-manager.example.net
sudo aruba-managerctl status
sudo aruba-managerctl doctor
sudo aruba-managerctl url
sudo aruba-managerctl rotate-bootstrap-secret
```

Replace the bootstrap TLS certificate with an enterprise certificate before
normal production use.

## 13. Revoke deployment access

Immediately after success:

```bash
sudo ./proxmox/revoke-temporary-token.sh
```

Verify:

```bash
pveum user token list aruba-installer@pve
```

The revoke helper disables and expires the exact dedicated backing user. Add
`--delete-dedicated-user` only after audit retention is satisfied.

## 14. Verify cleanup

On Proxmox:

```bash
pvesm list aruba-stage
qm config <VMID>
```

Expected:

- no Aruba Manager QCOW2 remains in staging;
- no `aruba-manager-config-*.iso` remains;
- the VM has no `ide3` configuration-media attachment;
- `protection: 1` is set;
- the VM belongs to the `ArubaManager` pool.

## 15. Troubleshooting

### Host policy rejection

```bash
apt update
apt full-upgrade
pveversion -v
```

Do not use `--allow-pending-core-updates` unless an approved emergency change
explicitly accepts the risk. The override is logged only by the operator process;
record it in the change ticket.

### Token permission failure

On Proxmox:

```bash
STATE=/root/aruba-manager-last-token.json
USER_ID="$(jq -r .user "$STATE")"
TOKEN_NAME="$(jq -r .token_name "$STATE")"
pveum user token permissions \
  "$USER_ID" \
  "$TOKEN_NAME" \
  --output-format json-pretty
```

Compare with [TEMPORARY-TOKEN.md](TEMPORARY-TOKEN.md).

### First boot fails

Use the VM console or SSH:

```bash
sudo systemctl status aruba-manager-firstboot.service
sudo journalctl -u aruba-manager-firstboot.service -b --no-pager
sudo aruba-managerctl doctor
```

Do not paste the full one-time configuration ISO or bootstrap password into a
support ticket.

### Deployment interrupted after upload

List staging content:

```bash
pvesm list aruba-stage
```

Remove only the exact orphaned deployment files after confirming the VM does not
reference them:

```bash
pvesm free 'aruba-stage:import/<exact-name>.qcow2'
pvesm free 'aruba-stage:iso/<exact-name>.iso'
```

### Cleanup on failed VM creation

Linux:

```bash
python3 deployer/linux/deploy_appliance.py \
  --cleanup-vm-on-failure \
  --bundle ./release \
  --answers ./deployment.json
```

Windows:

```powershell
.\deployer\windows\Deploy-ArubaManager.ps1 `
  -CleanupVmOnFailure `
  -Bundle .\release `
  -AnswerFile .\deployment.json
```

This option can destroy a partially created VM using the selected VMID. Use it
only when that VMID is dedicated to the current deployment.
