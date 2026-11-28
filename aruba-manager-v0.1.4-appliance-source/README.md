# Aruba Standalone Manager v0.1.4 Appliance

Aruba Standalone Manager v0.1.4 packages the multi-generation Aruba Instant
management application as a hardened Ubuntu 24.04 LTS QCOW2 virtual appliance.
The appliance is designed for deployment to Proxmox VE through the HTTPS REST
API with a short-lived, privilege-separated token. Proxmox SSH and root
credentials are not used by the deployer.

## What this repository contains

- the complete v0.1.4 application source;
- a controlled, repeatable QCOW2 build and hardening pipeline;
- release-manifest signing and out-of-band certificate pinning;
- Linux and Windows Proxmox REST deployers;
- least-privilege Proxmox role/token creation scripts;
- an offline first-boot payload and one-time configuration ISO workflow;
- host-version admission policy, tests, security documentation, and recovery
  procedures.

## Choose a path

### Deploy a prebuilt signed appliance

Start with [START-HERE.md](START-HERE.md), then follow
[docs/DEPLOY-PROXMOX-REST.md](docs/DEPLOY-PROXMOX-REST.md).

### Build and sign the appliance internally

Follow [docs/BUILD-APPLIANCE.md](docs/BUILD-APPLIANCE.md) and
[docs/PRODUCTION-SIGNING.md](docs/PRODUCTION-SIGNING.md).

## Security model

The deployment process has three separate trust decisions:

1. **Source/build trust** — Ubuntu base-image signatures, pinned application
   dependencies, container-image signatures, SBOMs, vulnerability scans, and a
   controlled build host.
2. **Release trust** — an RSA-signed release manifest and an X.509 certificate
   fingerprint obtained independently of the release bundle.
3. **Infrastructure trust** — Proxmox TLS validation, a signed Proxmox host
   package policy, and a temporary token whose effective permissions are the
   intersection of the backing user and token ACLs.

The certificate fingerprint stored inside a release bundle is informational. It
must not be treated as an independent trust anchor because an attacker who can
replace the bundle could replace both the certificate and that file. The Linux
and Windows deployers therefore require the expected fingerprint through a CLI
argument, environment variable, or interactive prompt.

## Appliance flow

```text
Signed QCOW2 + signed policy
            |
            v
Linux or Windows REST deployer
            |
            +-- verifies out-of-band release certificate pin
            +-- verifies signed manifest and every release artifact
            +-- verifies Proxmox TLS identity
            +-- checks PVE major and installed package inventory
            +-- uploads QCOW2 to dedicated staging storage
            +-- uploads one-time ARUBACFG ISO
            +-- creates VM inside a restricted resource pool
            +-- starts VM and validates HTTPS health
            +-- detaches and deletes one-time configuration media
            +-- protects VM against accidental deletion
            v
Aruba Manager GUI at https://<hostname>:8443/
```

## Repository map

```text
app/source/                  Aruba Manager v0.1.4 application
appliance/                   QCOW2 builder, first-boot service and guest files
deployer/common/             Dependency-free Python API, ISO and policy modules
deployer/linux/              Linux/macOS-style Python deployer
deployer/windows/            Native PowerShell deployer
deployer/examples/           Non-secret answer-file example
proxmox/                     Staging storage and temporary-token scripts
security/                    Signed Proxmox host admission policy
signing/                     Release signing and verification scripts
packaging/                   Source and deployment bundle builders
docs/                        Build, deployment, security and recovery guides
tests/                       Unit, cryptographic and static validation tests
```

## Source-package status

This repository is the build/deploy source kit. The current packaging environment
did not contain Docker, QEMU/libguestfs, Trivy, Cosign, PowerShell, or a live
Proxmox node, so it does **not** contain a fabricated or unbooted QCOW2. Run the
documented build on a controlled Ubuntu 24.04 builder to produce the signed
appliance release.

The validation completed here is summarized in [BUILD-STATUS.md](BUILD-STATUS.md)
and the implementation details are in [BUILD-NOTES.md](BUILD-NOTES.md).

## Important build boundary

This source package intentionally contains **no release signing private key**.
A production QCOW2 must be produced on a suitable Ubuntu 24.04 LTS build host or
on the included controlled self-hosted CI runner. See [BUILD-STATUS.md](BUILD-STATUS.md)
for the validation completed in the packaging environment.

## Supported deployment target for this policy

The signed v0.1.4 policy is fail-closed for Proxmox VE 9.x. It rejects older
major versions, unreviewed future major versions, missing core packages, package
levels below the reviewed minima, pending core package updates, and a running
`pve-manager` API version that does not match the installed package.

Current reviewed minima are stored in
[`security/proxmox-host-policy.json`](security/proxmox-host-policy.json); the
policy is included in and protected by the signed release manifest. The v0.1.4
review window ends after **2026-12-02**; production deployment must use a refreshed
signed release after that date.

## Validation

Run the source validation suite with:

```bash
./tests/run-tests.sh
```

Verify the source manifest with:

```bash
./packaging/verify-source-manifest.sh
```

No security process can prove that unknown or future vulnerabilities do not
exist. Production approval must be tied to a specific source manifest, signed
QCOW2 digest, SBOM, scanner database date, Proxmox package inventory, acceptance
test record, and review date.
