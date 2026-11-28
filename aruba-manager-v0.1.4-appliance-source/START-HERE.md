# Start Here — Aruba Manager v0.1.4

## Path A: deploy a signed release that is already built

You need:

- Proxmox VE 9.x with current packages;
- a dedicated staging datastore that supports `import,iso` content;
- a destination VM datastore and approved bridge/VLAN;
- a static IPv4 address, gateway, DNS and FQDN for the appliance;
- an Ed25519, security-key Ed25519, or ECDSA SSH public key;
- the signed v0.1.4 release directory;
- the release signing-certificate SHA-256 fingerprint received through a
  separate trusted channel.

On the Proxmox node, update the host and reboot when required:

```bash
apt update
apt full-upgrade
pveversion -v
```

Create isolated staging storage:

```bash
sudo ./proxmox/create-staging-storage.sh \
  --node pve01 \
  --storage aruba-stage \
  --path /var/lib/vz/aruba-stage
```

Create a two-hour restricted token:

```bash
sudo ./proxmox/create-temporary-token.sh \
  --node pve01 \
  --staging-storage aruba-stage \
  --vm-storage local-lvm \
  --bridge vmbr20 \
  --pool ArubaManager \
  --expires-hours 2
```

Copy the exact randomly generated **Token ID** into the deployment answer file.
The secret is displayed once and must not be stored in that file.

### From Linux

```bash
export ARUBA_RELEASE_CERT_SHA256='<trusted-64-hex-release-certificate-pin>'
read -rsp 'Temporary PVE token secret: ' PVE_TOKEN_SECRET; echo
export PVE_TOKEN_SECRET

python3 deployer/linux/deploy_appliance.py \
  --bundle ./release \
  --answers deployer/examples/deployment.example.json

unset PVE_TOKEN_SECRET
```

### From Windows PowerShell

```powershell
$env:ARUBA_RELEASE_CERT_SHA256 = '<trusted-64-hex-release-certificate-pin>'
$env:PVE_TOKEN_SECRET = Read-Host 'Temporary PVE token secret'

.\deployer\windows\Deploy-ArubaManager.ps1 `
  -Bundle .\release `
  -AnswerFile .\deployer\examples\deployment.example.json

Remove-Item Env:PVE_TOKEN_SECRET
```

Immediately revoke the exact token after success. On the same Proxmox node,
the helper can read the non-secret locator created during token setup:

```bash
sudo ./proxmox/revoke-temporary-token.sh
```

Continue with [docs/DEPLOY-PROXMOX-REST.md](docs/DEPLOY-PROXMOX-REST.md).

## Path B: build and sign a production QCOW2

Use a dedicated Ubuntu 24.04 LTS x86-64 build host:

```bash
sudo ./appliance/install-build-dependencies.sh
./tests/run-tests.sh
```

Install current Trivy and Cosign from their signed vendor channels, then build
with a production signing key and matching certificate:

```bash
sudo ./appliance/build-appliance.sh \
  --private-key /secure/offline-transfer/release-signing-key.pem \
  --certificate /secure/offline-transfer/release-signing-certificate.pem
```

Verify using the independently recorded certificate pin:

```bash
PIN='<trusted-64-hex-release-certificate-pin>'
./signing/verify-release.sh build/release \
  --trusted-certificate-sha256 "$PIN"
```

Create the deployer bundle only with the independently recorded certificate pin:

```bash
PIN='<trusted-64-hex-release-certificate-pin>'
ARUBA_RELEASE_CERT_SHA256="$PIN" \
  ./packaging/create-deployment-bundle.sh \
    build/release \
    build/artifacts
```

Continue with [docs/BUILD-APPLIANCE.md](docs/BUILD-APPLIANCE.md).

> **Policy date:** the signed v0.1.4 Proxmox review window ends after
> 2026-12-02. The expiry override is for isolated laboratory validation only.
