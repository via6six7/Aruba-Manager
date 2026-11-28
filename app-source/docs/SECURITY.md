# Security design and release gate

## Security objective

Aruba Standalone Manager handles privileged AP credentials and can change wireless service. The security design therefore assumes compromise or operator error can affect both confidentiality and network availability.

v0.1.4.5 adds a second trust decision alongside AP identity trust: **platform policy trust**. The application must know which exact model/firmware/mode is being managed before it offers a write path.

## Authentication and sessions

- Administrator passwords use Argon2id.
- Bootstrap credentials are generated randomly and must be changed at first login.
- Sessions are stored server-side.
- Cookies are Secure, HttpOnly, and SameSite=Strict.
- CSRF tokens protect state-changing browser requests.
- Idle and absolute expirations are bounded by settings validation.
- Failed logins are throttled by source and username.
- Session user-agent binding reduces replay exposure.

Local authentication is the current release boundary. OIDC/RBAC is planned for a later release.

## Secret protection

Purpose-separated AES-256-GCM protects:

- AP passwords and private credential material;
- AP running-configuration backups;
- WPA2-Personal passphrases;
- desired-state assignment secrets;
- deployment snapshots;
- rollback secrets.

Associated data binds ciphertext to object identity and purpose. The master key is never stored in PostgreSQL. Loss of the key means encrypted rows cannot be recovered; compromise of the key plus database compromises those protected values.

## AP target and SSRF controls

- AP addresses must be literal IPv4.
- Hostname/DNS resolution is not used for AP targets.
- Targets must fall inside `AP_ALLOWED_CIDRS`.
- Preflight rejects documentation-only, loopback, link-local, multicast, unspecified, public, and excessively broad networks unless an explicit reviewed override applies.
- Only the worker joins the AP-management network.
- Upstream/host firewall policy must constrain destination CIDRs and ports.

## Device identity trust

The initial probe gathers public TLS/SSH identity without sending credentials. Administrators verify fingerprints independently and approve trust.

- REST uses a pinned certificate or strict valid-certificate mode with TLS 1.2 minimum.
- SSH uses a pinned host key and modern SHA-2/Curve25519/ECDH/RSA-SHA2/ECDSA/Ed25519/AES-GCM/ChaCha20/AES-CTR/SHA-2 algorithms.
- SHA-1 signatures/key exchange, DSA, CBC, and 3DES are not enabled.
- Identity change clears trust and stops automation.

## Platform-policy trust

### Built-in catalog

The packaged catalog is source-controlled and covered by `SOURCE-MANIFEST.sha256`. `scripts/verify.sh` checks that the packaged catalog and operator-visible reference are identical.

### Runtime assessment

Local writes require:

```text
exact cataloged model
+ Instant AOS-8 firmware
+ version inside reviewed model range
+ common WLAN transaction enabled
+ desired bands compatible
```

AOS 10, unknown models, unknown firmware, below-minimum releases, and above-reviewed releases are read-only.

### Operator overlay

An overlay is privileged policy and can expand write eligibility. Controls:

- path and digest configured together;
- direct read-only mount under `/etc/aruba-manager/platforms/`;
- exact SHA-256 pin;
- schema/version/non-empty-model validation;
- complete entry validation at application startup;
- startup/preflight failure on mismatch;
- active overlay metadata visible through the authenticated Platform Catalog page.

Digest pinning detects unauthorized file changes but cannot prove that a reviewed policy statement is correct. A second-person review and hardware qualification are required before setting `common_wlan_profile=true`.

## Injection prevention

- No arbitrary CLI field.
- No arbitrary REST path/body endpoint.
- Pydantic schemas constrain every WLAN field.
- Profile/ESSID/auth-server/passphrase character sets reject command delimiters.
- Numeric fields are bounded.
- REST payloads and SSH command sequences are generated from normalized structured state.
- AP output is rendered as text, not HTML.

## Change-safety controls

- Multi-AP deployment requires a canary.
- Fresh encrypted pre-change backup is required per AP.
- Exact rollback state is persisted before mutation.
- Unmanaged same-name SSID cannot be overwritten.
- Manager-owned drift blocks changes.
- Removal is limited to manager-owned compliant profiles.
- Platform/model/firmware/profile compatibility is rechecked by the worker.
- Post-change state is read and verified.
- Automatic rollback runs in reverse order after failure when enabled.
- Manual rollback refuses to overwrite later out-of-band changes.
- Already-restored state is handled idempotently.
- Interrupted writes are reconciled from live AP state.
- Protected secrets are redacted from preview, audit, job result, and errors.

## Newer hardware boundary

Recognition of 6 GHz/Wi-Fi 7 hardware does not enable those feature sets. v0.1.4.5 does not author 6 GHz, WPA3/OWE, PMF, EHT/MLO, 320 MHz, channel, or power policy. This reduces the risk of applying dual-band assumptions to newer radios.

## Container controls

Application services:

- non-root user 65532;
- read-only root filesystem;
- all Linux capabilities dropped;
- `no-new-privileges`;
- PID/log limits;
- tmpfs temporary directory;
- no privileged mode;
- no Docker socket;
- no host networking or host PID namespace.

PostgreSQL has no host port and stays on an internal network.

## Browser controls

- Same-origin assets only.
- No CDN, external font, analytics, or third-party JavaScript.
- Security headers emitted by the API.
- API docs disabled by default.
- Verification rejects unsafe APIs including `innerHTML`, `document.write`, `eval`, Web Storage, and external URLs in static assets.

## Supply-chain gate

`scripts/security-scan.sh` requires:

1. base images pinned by immutable digest;
2. Cosign verification of expected Chainguard release identity;
3. Trivy image vulnerability/secret scans;
4. Trivy source/dependency and Compose/IaC scans;
5. end-of-life OS rejection;
6. CycloneDX image/source SBOMs;
7. all-severity CVE comparison with the current CISA KEV catalog.

The gate fails on HIGH/CRITICAL findings, any KEV match, EOL base OS, missing/malformed evidence, unavailable required tools, or unsigned/mutable base inputs.

## Release evidence

Retain:

- archive checksum and source-manifest result;
- `verify.sh` and `preflight.sh` output;
- base-image digests and signature output;
- built image IDs;
- Trivy JSON reports;
- CycloneDX SBOMs;
- CISA KEV snapshot and comparison result;
- active platform catalog version and overlay SHA-256;
- sanitized `.env` review;
- AP model/firmware acceptance results;
- database/master-key restore-drill result;
- exceptions with owner, expiry, and compensating controls.

## Vulnerability statement

It is not possible to guarantee that software has no unknown vulnerability or will never receive a CVE. “Production approved” means a specific source manifest, image ID, signed digest, SBOM, scanner database, KEV data set, platform catalog digest, deployment configuration, and hardware acceptance record were reviewed on a documented date.

Rebuild and re-scan after:

- dependency/base-image change;
- catalog or adapter change;
- relevant vendor advisory;
- scanner/KEV update;
- image rebuild;
- defined review interval.

## Security acceptance checklist

- [ ] Manager reachable only from approved administration networks.
- [ ] AP egress limited to approved CIDRs/ports.
- [ ] Enterprise certificate matches `TLS_EXPECTED_NAME`.
- [ ] Source manifest verified.
- [ ] Base images digest-pinned and signatures verified.
- [ ] No unresolved HIGH/CRITICAL, EOL, or KEV finding.
- [ ] SBOMs/reports retained.
- [ ] Active platform catalog and overlay digest recorded.
- [ ] Overlay, if any, independently reviewed.
- [ ] AP fingerprints verified out of band.
- [ ] Exact model/firmware/mode shown as expected.
- [ ] Representative write/remove/rollback tested.
- [ ] Database and master-key restore drill passed.
- [ ] Secrets backups protected and access audited.
