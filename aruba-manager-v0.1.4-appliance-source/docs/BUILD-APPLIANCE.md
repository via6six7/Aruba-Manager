# Build the Signed v0.1.4 QCOW2 Appliance

This document contains the full reviewed production build procedure.

## 1. Build host

Use a dedicated, disposable Ubuntu Server 24.04 LTS x86-64 VM with:

- 8 or more vCPUs;
- 16 GB or more RAM;
- at least 120 GB free SSD space;
- nested virtualization when required by the libguestfs backend;
- outbound HTTPS access to Ubuntu, container registries, CISA and scanner data;
- no unrelated workloads or developer credentials.

Do not build the production image on a Proxmox hypervisor, desktop workstation,
or long-lived shared CI host.

Check the host:

```bash
cat /etc/os-release
uname -m
df -h /
```

Expected architecture:

```text
x86_64
```

## 2. Verify source package

```bash
tar -xzf aruba-manager-v0.1.4-appliance-source.tar.gz
cd aruba-manager-v0.1.4-appliance-source

sha256sum -c ../aruba-manager-v0.1.4-appliance-source.sha256
./packaging/verify-source-manifest.sh
./tests/run-tests.sh
```

Do not continue when any source checksum or test fails.

## 3. Install base build dependencies

```bash
sudo ./appliance/install-build-dependencies.sh
```

The script installs QEMU tools, libguestfs, Docker, Docker Compose, Node.js,
Python, GnuPG, the Ubuntu cloud-image keyring, zstd, OpenSSL and shellcheck from
Ubuntu repositories.

Validate:

```bash
qemu-img --version
virt-customize --version
virt-sparsify --version
docker --version
docker compose version
node --version
python3 --version
```

## 4. Install and verify Trivy and Cosign

Install current Trivy and Cosign releases from their signed vendor channels.
Do not use an unverified `curl | sh` shortcut for a production builder.

After installation:

```bash
trivy --version
cosign version
```

Record the versions in the change ticket. The build script also captures them
inside `aruba-manager-v0.1.4-build-metadata.json`.

## 5. Prepare the signing identity

Production signing should use an offline CA, HSM, or tightly controlled release
signer. See [PRODUCTION-SIGNING.md](PRODUCTION-SIGNING.md).

The build expects:

```text
release-signing-key.pem
release-signing-certificate.pem
```

Requirements:

- RSA, at least 3072 bits;
- certificate valid for at least another 24 hours;
- certificate and key must match;
- key usage includes digital signatures;
- private key stored outside the repository and build output.

For a disposable laboratory test only:

```bash
./signing/generate-development-key.sh /dev/shm/aruba-manager-dev-signing
```

Never distribute or reuse that development private key.

## 6. Build, scan and sign

```bash
sudo ./appliance/build-appliance.sh \
  --private-key /secure/release-signing-key.pem \
  --certificate /secure/release-signing-certificate.pem
```

The build performs these operations:

1. Downloads the Ubuntu 24.04 LTS cloud image.
2. Verifies Canonical's detached signature on `SHA256SUMS`.
3. Confirms the expected Canonical cloud-image signing-key fingerprint.
4. Verifies the exact QCOW2 digest from the signed checksum list.
5. Runs the Aruba Manager application test suite.
6. Resolves base container images to immutable digests.
7. Verifies supported base-image signatures with Cosign.
8. Builds the application and database images.
9. Runs source, IaC, secret, vulnerability, EOL and CISA KEV gates.
10. Exports the exact scanned OCI images into an offline zstd bundle.
11. Creates a clean application source archive and checksums both payloads.
12. Updates and hardens a copy of the Ubuntu cloud image with libguestfs.
13. Embeds the source archive, OCI bundle, first-boot service and recovery CLI.
14. Sparsifies and validates the QCOW2.
15. Scans the mounted appliance root filesystem and creates a CycloneDX SBOM.
16. Copies the signed Proxmox host policy into the release.
17. Creates and signs the release manifest.
18. Verifies the final manifest and every listed artifact.

### Pre-downloaded base image

For an air-controlled build, download and verify the Ubuntu image separately,
then provide its exact digest:

```bash
BASE=/secure/input/ubuntu-24.04-server-cloudimg-amd64.img
BASE_SHA256='<verified-64-hex-sha256>'

sudo ./appliance/build-appliance.sh \
  --base-image "$BASE" \
  --base-image-sha256 "$BASE_SHA256" \
  --private-key /secure/release-signing-key.pem \
  --certificate /secure/release-signing-certificate.pem
```

The build refuses a pre-downloaded image without an explicit digest.

### Laboratory build without the security gate

```bash
sudo ./appliance/build-appliance.sh \
  --skip-security-scan \
  --private-key /dev/shm/aruba-manager-dev-signing/release-signing-key.pem \
  --certificate /dev/shm/aruba-manager-dev-signing/release-signing-certificate.pem
```

This path is for pipeline debugging only. Its metadata records that the
production security gate was skipped. Do not deploy it to production.

## 7. Expected release artifacts

```bash
find build/release -maxdepth 1 -type f -printf '%f\n' | sort
```

Expected core files:

```text
aruba-manager-v0.1.4-amd64.qcow2
aruba-manager-v0.1.4-amd64.qcow2.info.json
aruba-manager-v0.1.4-build-metadata.json
aruba-manager-v0.1.4-rootfs-sbom.cdx.json
aruba-manager-v0.1.4-rootfs-scan.json
aruba-manager-v0.1.4-rootfs-all-vulnerabilities.json
aruba-manager-v0.1.4-app-security-reports.tar.gz
aruba-manager-v0.1.4.tar.gz
aruba-manager-v0.1.4.sha256
aruba-manager-v0.1.4-oci-images.tar.zst
aruba-manager-v0.1.4-oci-images.sha256
proxmox-host-policy.json
release-manifest.json
release-manifest.sig
release-signing-certificate.pem
TRUSTED-SIGNING-CERTIFICATE-SHA256
```

## 8. Verify using the out-of-band pin

Record the certificate fingerprint from a trusted signing-system console or
release approval record—not merely from the same output directory.

```bash
PIN='<trusted-release-signing-certificate-sha256>'

./signing/verify-release.sh build/release \
  --trusted-certificate-sha256 "$PIN"
```

Inspect the image:

```bash
qemu-img check build/release/aruba-manager-v0.1.4-amd64.qcow2
qemu-img info build/release/aruba-manager-v0.1.4-amd64.qcow2
jq . build/release/aruba-manager-v0.1.4-build-metadata.json
jq . build/release/proxmox-host-policy.json
```

Inspect scan summaries without modifying them:

```bash
jq '.Results // .' build/release/aruba-manager-v0.1.4-rootfs-scan.json | less
jq '.metadata.component' build/release/aruba-manager-v0.1.4-rootfs-sbom.cdx.json
```

## 9. Package the deployer bundle

```bash
PIN='<trusted-release-signing-certificate-sha256>'
ARUBA_RELEASE_CERT_SHA256="$PIN" \
  ./packaging/create-deployment-bundle.sh \
    build/release \
    build/artifacts

sha256sum -c build/artifacts/aruba-manager-v0.1.4-proxmox-appliance.sha256
```

Publish the release certificate fingerprint through a separate authenticated
channel such as the release approval system, a signed security bulletin, or an
internal PKI portal.

## 10. Controlled CI build

The included workflow is:

```text
.github/workflows/build-appliance.yml
```

It requires a self-hosted runner labeled:

```text
self-hosted, linux, x64, aruba-appliance-builder
```

Configure a protected GitHub environment named `appliance-signing` with required
reviewers and these base64-encoded secrets:

```text
SIGNING_KEY_PEM_B64
SIGNING_CERT_PEM_B64
TRUSTED_SIGNING_CERTIFICATE_SHA256
```

Generate values for secret entry without adding line wrapping:

```bash
base64 -w0 /secure/release-signing-key.pem
base64 -w0 /secure/release-signing-certificate.pem
```

The workflow verifies the certificate against the protected fingerprint before
starting the build. It writes signing material only to `/dev/shm`, builds and
verifies the release, passes the same external pin into deployment-bundle
creation, then deletes temporary files in an `always()` cleanup step. An HSM
or external signing service is preferable to storing the private key as a CI
secret.

## 11. Build-host teardown

After publication:

```bash
sudo docker image rm \
  aruba-manager-app:0.1.4 \
  aruba-manager-db:0.1.4 || true

sudo rm -rf /dev/shm/aruba-manager-signing
history -c
```

Destroy the disposable builder after logs, SBOMs, scans, release digest,
signing identity, source commit and approval records have been retained.
