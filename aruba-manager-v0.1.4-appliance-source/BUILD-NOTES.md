# Aruba Standalone Manager v0.1.4 — Engineering Build Notes

## 1. Release objective

v0.1.4 turns the v0.1.3 multi-generation Aruba Instant manager into a virtual
appliance release that can be built, scanned, signed, and deployed to Proxmox VE
without granting the deployment workstation Proxmox shell access.

The release consists of two distinct deliverables:

1. **Source/build kit** — the material in this package. It creates the appliance,
   signs the release, builds deployment bundles, and validates source behavior.
2. **Signed appliance release** — produced on a controlled Ubuntu 24.04 builder.
   It contains the QCOW2, signed manifest, host policy, SBOMs, vulnerability
   reports, offline OCI images, and deployment tools.

The source package intentionally contains no production signing private key and,
in this packaging environment, no unbooted or fabricated QCOW2 file.

## 2. Architecture

```text
Controlled Ubuntu 24.04 build host
  |
  +-- verifies Canonical-signed Ubuntu cloud image
  +-- verifies source manifest and executes tests
  +-- resolves container bases to immutable digests
  +-- builds and scans application/database images
  +-- exports exact OCI images for offline first boot
  +-- hardens Ubuntu guest image with libguestfs
  +-- scans final appliance root filesystem
  +-- emits CycloneDX SBOM and scan evidence
  +-- signs final release manifest
  v
Signed v0.1.4 release directory
  |
  +-- Linux dependency-free Python REST deployer
  +-- Windows PowerShell REST deployer
  v
Proxmox VE 9.x API over HTTPS/8006
  |
  +-- temporary privilege-separated token
  +-- restricted resource pool
  +-- dedicated import/ISO staging datastore
  +-- approved destination storage and bridge/VNet
  v
Aruba Manager VM
  |
  +-- one-time ARUBACFG ISO
  +-- per-instance secrets and SSH host keys
  +-- embedded, build-scanned OCI images
  +-- instance-bound health proof
  +-- configuration ISO removed after validation
  v
Single-pane Aruba management GUI
```

## 3. Threat model and trust boundaries

### 3.1 Release substitution

The release manifest is signed with an RSA release key. Both deployers require a
SHA-256 fingerprint for the X.509 release certificate from an independent
channel. A fingerprint file inside the release is checked for consistency but is
never accepted as the sole trust anchor.

The signed manifest covers the QCOW2, build metadata, Proxmox host policy,
application source archive, offline OCI image archive, SBOMs, scanner reports,
and companion artifacts. Symlinks/reparse points and non-regular release files
are rejected so a signed path cannot be redirected outside the bundle.

### 3.2 Proxmox impersonation

The Proxmox API connection uses normal platform CA validation or an exact
operator-supplied SHA-256 server-certificate pin. In pin mode, the Linux client
performs a TLS handshake and validates the peer certificate **before** sending
the temporary token or beginning an upload. The Windows client applies the same
fail-closed trust requirement.

### 3.3 Excessive installation privilege

The deployment process does not accept Proxmox root credentials, passwords, or
SSH keys. A helper running locally on Proxmox creates:

- a dedicated temporary user;
- a random, expiring, privilege-separated token;
- exact custom roles for one pool, one staging datastore, one VM datastore, one
  node, and one network path;
- identical narrow ACLs on the backing user and token.

Existing custom roles are accepted only when their privilege set exactly equals
the reviewed definition. A conflicting role is not modified. Existing users are
reused only when they carry the exact dedicated-purpose comment and have no
other token.

### 3.4 Host/API incompatibility

The signed `proxmox-host-policy.json` restricts deployment to a reviewed
Proxmox major version and minimum package levels. It rejects missing packages,
pending protected-core updates, a running/installed `pve-manager` mismatch, and
an expired review window. The v0.1.4 policy is effective from 2026-11-02 through
2026-12-02 and must be refreshed in a later signed release.

### 3.5 Wrong target responding on the intended IP

Every deployment creates a random appliance instance UUID and places it on the
one-time configuration ISO. First boot injects that value into the application.
The deployer accepts health only when `/healthz` returns all of:

```json
{
  "status": "ok",
  "version": "0.1.4",
  "instance_id": "<exact-generated-uuid>"
}
```

This prevents another HTTPS service at the intended address from satisfying the
success condition.

### 3.6 Secret persistence

The token secret is never accepted from the JSON answer file. It is supplied
interactively or through the process environment, used only for the Proxmox
Authorization header, and removed by the launcher after deployment. The
non-secret token locator is stored on the Proxmox node so the revoke helper can
remove the exact randomly named token without retaining the secret.

The one-time configuration ISO contains the application bootstrap password. It
is generated in a process-owned temporary directory, mounted read-only in the
guest, detached after instance-bound health validation, and deleted from the
dedicated staging datastore.

## 4. Appliance build pipeline

`appliance/build-appliance.sh` performs the production build. It:

1. Requires x86-64, root, QEMU/libguestfs, Docker/Compose, Python, Node, OpenSSL,
   GnuPG, Trivy, Cosign, zstd, `jq`, and the Ubuntu cloud-image keyring.
2. Downloads Ubuntu 24.04 LTS cloud-image checksums and detached signature over
   TLS 1.2 or later.
3. Verifies the checksum signature using the Ubuntu cloud-image keyring and
   confirms the expected Canonical signing-key fingerprint.
4. Verifies the exact base-image SHA-256 and QCOW2 format.
5. Copies clean application source and runs the complete application suite.
6. Resolves mutable base references to immutable image digests.
7. Verifies supported image signatures and runs source, secret, IaC, EOL,
   vulnerability, and CISA KEV gates.
8. Builds `aruba-manager-app:0.1.4` and `aruba-manager-db:0.1.4`.
9. Exports those exact scanned images to a compressed OCI archive.
10. Creates and checksums a clean application source archive.
11. Customizes the Ubuntu QCOW2 with guest hardening, first-boot logic, service
    units, offline application payloads, and the recovery CLI.
12. Clears image-specific machine identity and SSH host keys so every VM
    generates unique values.
13. Resizes, sparsifies, and validates the final QCOW2.
14. Mounts and scans the final root filesystem and emits a CycloneDX SBOM.
15. Copies the reviewed Proxmox policy and all scan evidence into the release.
16. Signs the final manifest and verifies every signed artifact.

The build output is cleaned before each build. Production mode refuses to run
when the required scanners or signing inputs are absent. `--skip-security-scan`
is explicitly marked as a laboratory-only build in signed metadata.

## 5. Guest composition and hardening

The guest is based on Ubuntu 24.04 LTS and contains:

- Docker Engine and Compose from the reviewed Ubuntu build path;
- QEMU guest agent;
- cloud-init with package upgrade disabled for first boot;
- security-only unattended upgrades with no automatic reboot;
- hardened OpenSSH configuration;
- hardened Docker daemon defaults;
- application systemd service and one-shot first-boot service;
- `aruba-managerctl` operations and diagnostic command;
- no site-specific secret, password, static SSH host key, or machine ID.

First boot validates the ARUBACFG document, waits for the configured management
address, verifies both embedded payload checksums, generates appliance-local
secrets and TLS material, loads the offline OCI archive, starts Compose with
`--no-build`, validates the exact release/instance health response, writes a
root-only initialization marker, and disables the first-boot service.

The application retains:

- secure identity-first Aruba AP onboarding;
- AES-256-GCM encrypted credentials and backups;
- structured WLAN desired state;
- mandatory pre-change backup;
- canary/wave deployment;
- verification and rollback;
- capability-driven catalog for 97 Aruba models;
- AOS 10 fail-closed detection;
- local Instant AOS-8 write eligibility only where policy permits.

## 6. Proxmox deployment transaction

The Linux and Windows deployers perform the same high-level transaction:

1. Reject symlink/reparse release artifacts.
2. Validate the external release certificate pin.
3. Verify the RSA signature and every manifest size/digest.
4. Require the signed QCOW2, build metadata, host policy, SBOM, and scan evidence.
5. Validate QCOW2 magic, release version, and production-security-gate flag.
6. Validate Proxmox TLS identity before sending the token.
7. Query `/version` and `/nodes/{node}/apt/versions`.
8. Enforce the signed host policy and its review window.
9. Validate pool, storage, bridge/VLAN, sizing, IP, gateway, DNS, hostname,
   private AP CIDRs, Linux administrator, and SSH public key.
10. Generate a random instance UUID and one-time application password.
11. Create an ISO-9660 ARUBACFG image locally.
12. Stream the QCOW2 as `import` content and ISO as `iso` content.
13. Create the VM inside the restricted pool using `import-from`.
14. Attach cloud-init networking and the approved public key.
15. Start the VM and wait for the exact version/instance health response.
16. Detach the configuration ISO, protect the VM, and delete both staging files.
17. Display the one-time application password to the operator.

The management address defaults to RFC1918 space. AP-management networks must be
canonical RFC1918 CIDRs no broader than `/16`. Broader or non-RFC1918 AP ranges
are rejected. A non-RFC1918 appliance address requires an explicit reviewed
override and is not the production default.

## 7. Proxmox token and storage controls

`proxmox/create-staging-storage.sh` creates or verifies a node-scoped `dir`
datastore with exactly `import,iso` content. It refuses to repurpose a shared
store or adopt a non-empty path.

`proxmox/create-temporary-token.sh`:

- permits a 1–24 hour expiry, defaulting to two hours;
- generates a random token name unless one is explicitly supplied;
- writes the token secret only to standard output once;
- writes `/root/aruba-manager-last-token.json` without the secret;
- writes a root-only effective-permission audit;
- revokes the token and disables the user automatically when setup fails.

`proxmox/revoke-temporary-token.sh` can be run without arguments on the same
node. It reads the non-secret locator, removes the token, disables/expires the
dedicated user, removes token audit state, and can optionally delete that user.

## 8. Signing and publication

The release signer requires an RSA private key of at least 3072 bits and a
matching, valid X.509 certificate. The private key is never copied into output.
The manifest uses RSA PKCS#1 v1.5 with SHA-256 for OpenSSL and native Windows
verification compatibility.

`packaging/create-deployment-bundle.sh` requires the independently obtained
certificate pin through `ARUBA_RELEASE_CERT_SHA256` or its third positional
argument. It refuses to derive deployment trust from the release directory.

The protected CI environment requires:

```text
SIGNING_KEY_PEM_B64
SIGNING_CERT_PEM_B64
TRUSTED_SIGNING_CERTIFICATE_SHA256
```

The workflow verifies the supplied certificate against the protected pin before
building and passes that same independent pin into deployment-bundle creation.

## 9. Update and operations model

The guest enables automatic security-package installation but does not reboot
automatically. Operators should schedule reboot review and use:

```bash
sudo aruba-managerctl doctor
```

The command reports disk, memory, time synchronization, reboot-required state,
unattended-upgrades status, Docker/Compose status, and local health.

After the GUI password is changed, remove the one-time bootstrap value with:

```bash
sudo aruba-managerctl rotate-bootstrap-secret
```

`rotate-key` remains only as a deprecated compatibility alias and does **not**
rotate the application encryption master key.

## 10. Validation completed in this environment

The packaged source has passed:

- 19 appliance/deployer unit tests;
- 58 application tests;
- database migrations 0001 through 0003;
- 97-model platform-catalog validation;
- Python compilation;
- shell syntax validation;
- JSON validation;
- PowerShell static/prohibited-pattern validation;
- full-commit-SHA CI action validation;
- application Compose and release static checks;
- bootstrap, preflight, and bootstrap-secret rotation tests;
- release signature, tamper, external-pin, and symlink-rejection tests;
- TLS-pin-before-token-transmission test;
- streamed upload test against a local HTTPS server;
- source-manifest and archive-safety checks.

## 11. Validation not available in this environment

The packaging runtime did not provide Docker, QEMU, libguestfs, Trivy, Cosign,
PowerShell, or a live Proxmox host. Therefore the source package does not claim:

- a built or boot-tested QCOW2;
- live container/SBOM/vulnerability evidence;
- live Windows execution;
- live Proxmox API deployment;
- physical Aruba AP acceptance.

A production build must be run on the documented Ubuntu builder and then pass
the full acceptance checklist on a lab Proxmox node before approval.

## 12. Deliberate release boundaries

- x86-64 only.
- Proxmox VE 9.x only under the signed v0.1.4 policy.
- Policy review expires after 2026-12-02; a refreshed signed release is required.
- Locally generated TLS is bootstrap-only unless an approved exception exists.
- 6 GHz, WPA3/OWE, EHT/320 MHz, MLO, and Aruba Central write support remain
  outside the current structured writer.
- Security scans represent knowledge at build time, not a guarantee against
  unknown or future vulnerabilities.
