# Aruba Standalone Manager v0.1.4.5

Aruba Standalone Manager is a security-focused, single-pane web application for onboarding, inventorying, backing up, and safely managing standalone HPE Aruba Networking Instant access points without a conventional wireless LAN controller.

Version **0.1.4.5** removes the AP-315/AP-325 model allowlist and replaces it with a versioned, capability-oriented platform policy. The bundled catalog contains **97 exact AP model entries** drawn from the reviewed Instant AOS-8 and AOS-10 supported-device tables as of **2026-11-02**:

- **84 models** are cataloged for standalone Instant AOS-8 evaluation.
- **81 models** are recognized in the reviewed AOS-10 device table.
- **13 exact variants** are detection-only AOS-10 models and remain unavailable for local configuration writes.
- Models may appear in both operating-system families; the firmware actually detected on the AP determines the management mode.

An AP-515, for example, is accepted without a code change when it runs a reviewed standalone Instant AOS-8 release in its cataloged range. A device running AOS 10 is identified as Aruba Central managed and is kept read-only by the local adapter.

> **Scope boundary:** v0.1.4.5 manages the common structured 2.4/5 GHz WLAN profile introduced in v0.1.2. The platform catalog can identify newer 6 GHz and Wi-Fi 7 hardware, but 6 GHz, WPA3/OWE, EHT/MLO, radio channel/power, firmware orchestration, and Aruba Central API management are not enabled in this release. Unsupported or insufficiently characterized combinations fail closed.

## Contents

1. [What v0.1.4.5 delivers](#what-v014-delivers)
2. [Platform-compatibility model](#platform-compatibility-model)
3. [Architecture](#architecture)
4. [Prerequisites](#prerequisites)
5. [Network and firewall requirements](#network-and-firewall-requirements)
6. [Complete production deployment](#complete-production-deployment)
7. [First login](#first-login)
8. [Onboard an AP](#onboard-an-ap)
9. [Create and deploy an SSID](#create-and-deploy-an-ssid)
10. [Platform catalog operations](#platform-catalog-operations)
11. [Routine operations](#routine-operations)
12. [Backup and restore](#backup-and-restore)
13. [Upgrade from v0.1.2](#upgrade-from-v012)
14. [Troubleshooting](#troubleshooting)
15. [Security and release policy](#security-and-release-policy)
16. [Validation status](#validation-status)
17. [Project layout](#project-layout)

## What v0.1.4.5 delivers

### Existing secure management foundation

- HTTPS single-pane GUI and same-origin REST API.
- Local administrator bootstrap with mandatory first-login password rotation.
- Argon2id password hashing.
- Server-side sessions with idle and absolute expiration.
- Secure, HttpOnly, SameSite=Strict cookies and CSRF protection.
- Source-IP and username login throttling.
- Encrypted Aruba credential profiles.
- Literal-IPv4 AP import constrained by management CIDR policy.
- Credential-free TLS certificate and SSH host-key probing before AP credentials are sent.
- Explicit trust approval and trust invalidation when identity changes.
- Aruba Instant REST discovery with pinned-certificate validation and SSH fallback.
- Inventory, encrypted configuration backups, durable PostgreSQL jobs, retries, and audit history.
- Scheduled backups with per-AP pause, change attribution (baseline / unchanged / manager / external), a block-aware configuration diff with secrets masked, and backup health on the dashboard.
- Diagnostics: per-AP health findings that quote their evidence, and on-demand support bundles (`show tech-support` and a health snapshot) collected from an allow-list of read-only commands, stored encrypted, viewed and downloaded with secrets masked (best effort) or raw (audited).
- Sites & Maps: site → building → floor, uploaded floor plans with a scale, walls, RF zones and placed access points, and a predicted (not measured) heat map with a per-zone coverage report.
- Read-only Security and Network Services views (auth servers, SSID authentication, access rules, SNMP, syslog, HTTP proxy) built from the latest backup with secrets masked and unrecognised blocks listed.
- Live readings (show summary, show clients) on demand, with a Guests & Clients page (client table with filter and sort, guest networks) and live panels on Security and Network Services; secrets are dropped before storage and client data is administrator-only.
- A searchable Help & CLI guide: how-tos, troubleshooting, CLI recipes and an index of every `show` command your AP-325 listed, each labelled by how well it is verified (seen on your AP, listed by your AP, expected, or about this application).
- Encrypted off-host copies of every backup (SFTP with a pinned host key, or a mounted folder), with retry, visible failures, and a standalone recovery script.
- Structured WLAN profiles, redacted previews, manager ownership, configuration compliance, canary deployment, bounded waves, mandatory pre-change backup, post-change verification, and rollback.

### New multi-generation platform layer

- Generic AP/IAP model normalization rather than hard-coded model parsing.
- Built-in catalog spanning reviewed 2xx, 3xx, 5xx, 6xx, and 7xx families.
- Model-specific minimum and maximum Instant AOS-8 release policy.
- AOS-10 detection and local-write blocking.
- Read-only onboarding and backup for unknown, uncataloged, or out-of-range combinations.
- Per-AP compatibility status, reason, OS family, management mode, catalog version, and write eligibility.
- Searchable **Platform Catalog** page in the GUI.
- Compatibility-aware deployment preview and target selection.
- Explicit warnings for 6 GHz and specialized bridge radios that are inventory-only in this release.
- Hash-pinned operator overlay for adding a reviewed future model or firmware range without changing application code when the existing Instant adapter contract remains valid.
- Data migration that marks existing AP records for rediscovery before new write eligibility is trusted.

### Built-in catalog families

The authoritative machine-readable list is:

```text
backend/app/data/platform_catalog.json
```

An operator-readable identical copy is:

```text
platforms/builtin-catalog-reference.json
```

Current catalog families include:

```text
2xx: 203H/203R/203RP, 207, 214/215, 224/225/228, 274/275/277
3xx: 303/303H/303HR/303P, 304/305, 314/315/318, 324/325,
     334/335, 344/345, 365/367, 374/375/375ATEX/375EX/377/377EX, 387
5xx: 503/503H/503R, 504/505/505H, 514/515/518, 534/535/555,
     565/565EX/567/567EX, 574/575/575EX/577/577EX,
     584/585/585EX/587/587EX
6xx: 605H/605R, 615, 634/634A/635/635A, 654/654A/655/655A,
     674/675/675EX/677/677EX/679/679EX
7xx: 721H/723H/725/725H, 734/734A/735/735A, 745,
     754/754A/755/755A, 763/764/765/765EX
```

Catalog presence does not mean every model can receive every profile. The detected firmware, management mode, reviewed release range, profile band requirements, trust status, backup state, and adapter capability must all pass.

## Platform-compatibility model

### Write eligibility

An AP is locally writable only when all of these are true:

1. The model is identified and present in the active hash-pinned catalog.
2. The detected OS is standalone Instant AOS-8, not AOS 10.
3. The detected firmware is inside the model's reviewed minimum/maximum range.
4. The common WLAN transaction is enabled for that platform entry.
5. The desired profile only requests bands represented by the reviewed platform policy.
6. The AP identity is trusted, the AP is reachable, a usable backup exists, no conflicting deployment is active, and ownership/drift checks pass.

The release uses the following compatibility states:

| Status | Meaning | Local write |
|---|---|---:|
| `supported` | Cataloged Instant AOS-8 model and reviewed firmware range | eligible after operational checks |
| `supported_aos10_local` | AOS 10 AP that is not set up in Central ("Managed Via: Local"), on a model and release that were written to on hardware (AP-325: 10.4.1.10, 10.4.1.9) | eligible after operational checks |
| `central_managed` | AOS 10 detected on anything else (set up in Central, or a model/release not yet validated) | blocked |
| `externally_managed` | The AP reports "Managed Via" something other than Local (for example AirWave or Central) | blocked |
| `instant_not_supported` | Exact model is detection-only for AOS 10 | blocked |
| `uncataloged_read_only` | Model is not in the active catalog | blocked |
| `model_unknown` | Model could not be parsed | blocked |
| `firmware_unknown` | Firmware could not be reliably compared | blocked |
| `firmware_below_minimum` | Release predates the reviewed model minimum | blocked |
| `catalog_refresh_required` | Release is newer than the reviewed maximum | blocked |
| `common_profile_not_validated` | Catalog entry intentionally disables the common write path | blocked |
| `rediscovery_required` | Record predates the active compatibility assessment | blocked until discovery |

### Example: AP-515

The built-in policy records AP-515 as:

```json
{
  "model": "AP-515",
  "instant_min": "8.4.0.0",
  "instant_max": "8.13.3.x",
  "management_modes": ["instant8", "aos10"],
  "wlan_bands": ["2.4", "5"],
  "common_wlan_profile": true
}
```

An AP-515 running Instant 8.10.x or 8.13.3.x can therefore progress through the normal trust, backup, preview, canary, verify, and rollback workflow. The same hardware running AOS 10 is displayed as Central managed and is not given a local configuration button, except an AP-325 on a validated AOS 10 release that is not set up in Central (`supported_aos10_local`).

### Future models

A future model can be added through a reviewed JSON overlay without rebuilding the application **only when** its local Instant AOS-8 REST/SSH behavior remains compatible with the existing structured WLAN adapter. A new operating system, new authentication flow, changed REST schema, or model-specific write transaction can still require an application adapter update.

The digest pin protects against silent file replacement; it does not prove that operator-supplied policy is technically correct. Catalog changes require vendor-document review and representative hardware acceptance testing.

## Architecture

```text
Management browser
       |
       | HTTPS TCP/8443 (configurable)
       v
+-----------------------------+
| API + single-pane GUI       |
| FastAPI / Uvicorn           |
+--------------+--------------+
               |
               | internal Compose data network
               v
+-----------------------------+
| PostgreSQL                  |
| users, inventory, encrypted |
| credentials/backups, jobs,  |
| profiles, deployments,      |
| compatibility, audit        |
+--------------+--------------+
               ^
               |
+--------------+--------------+
| Worker                      |
| probe/discover/backup/      |
| deploy/verify/rollback      |
+--------------+--------------+
               |
               | AP management network only
               | HTTPS/4343 and/or SSH/22
               v
       Aruba standalone APs
```

Compose services:

| Service | Purpose | Published host port |
|---|---|---:|
| `db` | PostgreSQL persistence | none |
| `migrate` | Alembic migrations and bootstrap administrator | none |
| `api` | HTTPS GUI and API | `8443` by default |
| `worker` | AP network operations and deployments | none |

Only `api` joins the edge network. Only `worker` joins the AP-management network. PostgreSQL is isolated on an internal Compose network.

## Prerequisites

Use a dedicated, supported Linux VM or server. A practical small-site starting point is:

```text
2-4 vCPU
4-8 GB RAM
40 GB protected storage minimum
```

Required host software:

- Docker Engine and Docker Compose v2 plugin;
- OpenSSL;
- Python 3;
- Node.js for source verification;
- `curl`, `tar`, `unzip`, `rsync`, `zip`, and `sha256sum`;
- Trivy for the production vulnerability/SBOM gate;
- Cosign for signed base-image verification.

Verify the host tools:

```bash
docker version
docker compose version
openssl version
python3 --version
node --version
curl --version
trivy --version
cosign version
```

Use vendor-supported package repositories. Avoid unreviewed convenience installers. Access to the Docker daemon is root-equivalent on a conventional installation and must be restricted.

## Network and firewall requirements

### Inbound to the manager

Allow only trusted administrative/VPN networks to reach:

```text
TCP/<HTTPS_PORT>   default 8443
```

Do not expose the application directly to the public Internet.

### Worker to AP management networks

Allow only approved AP management CIDRs and required ports:

```text
TCP/4343   Aruba Instant REST default
TCP/22     SSH fallback default
```

The application accepts literal IPv4 targets only. DNS-based AP target resolution is intentionally disabled.

Compose network names do not replace firewall enforcement. Restrict destinations with an upstream firewall and, where appropriate, the Docker `DOCKER-USER` chain. Confirm the effective path with firewall logs or packet capture.

### Temporary build/security egress

The deployment host needs HTTPS egress while it:

- pulls base images;
- verifies Sigstore/Cosign signatures;
- refreshes Trivy databases;
- retrieves the CISA Known Exploited Vulnerabilities catalog.

General Internet access is not required for normal local AP management after approved images and databases are available.

## Complete production deployment

### 1. Verify the downloaded release

```bash
cd /path/to/downloads
sha256sum -c aruba-manager-v0.1.4.5.sha256
```

Extract one archive:

```bash
tar -xzf aruba-manager-v0.1.4.5.tar.gz
cd aruba-manager-v0.1.4.5
```

Verify every packaged source file:

```bash
sha256sum -c SOURCE-MANIFEST.sha256
```

Set conservative permissions:

```bash
chmod 700 .
chmod 750 scripts/*.sh db/entrypoint.sh
```

### 2. Bootstrap local secrets and initial TLS

Supply the management DNS name and literal bind address:

```bash
APP_HOSTNAME=aruba-manager.example.net \
APP_IP=10.20.30.40 \
./scripts/bootstrap.sh
```

Bootstrap creates:

```text
.env
secrets/postgres_admin_password
secrets/postgres_password
secrets/bootstrap_admin_password
secrets/master_key
secrets/tls.crt
secrets/tls.key
```

All generated secrets use mode `0600`. The bootstrap script does not replace existing non-empty secret files.

### 3. Configure `.env`

```bash
nano .env
```

Review at minimum:

```dotenv
COMPOSE_PROJECT_NAME=aruba-manager
APP_ENV=production
LOG_LEVEL=INFO
DOCS_ENABLED=false

HTTPS_BIND_ADDRESS=10.20.30.40
HTTPS_PORT=8443
ALLOWED_HOSTS=aruba-manager.example.net,10.20.30.40,localhost,127.0.0.1
TLS_EXPECTED_NAME=aruba-manager.example.net

AP_ALLOWED_CIDRS=10.50.20.0/24

ALLOW_WILDCARD_BIND=false
ALLOW_BROAD_AP_CIDRS=false
ALLOW_PUBLIC_AP_CIDRS=false

POSTGRES_DB=arubamgr
POSTGRES_USER=arubamgr
BOOTSTRAP_ADMIN_USERNAME=admin

SESSION_TTL_MINUTES=480
SESSION_IDLE_MINUTES=60
LOGIN_MAX_FAILURES=5
LOGIN_MAX_FAILURES_PER_USERNAME=20
BACKUP_RETENTION_PER_AP=30
WORKER_STALE_MINUTES=15
WORKER_MAX_ATTEMPTS=3
WORKER_POLL_SECONDS=2
DEPLOYMENT_VERIFY_DELAY_SECONDS=3
DEPLOYMENT_MAX_TARGETS=100
UVICORN_LIMIT_CONCURRENCY=256
NETWORK_CONNECT_TIMEOUT_SECONDS=8
NETWORK_COMMAND_TIMEOUT_SECONDS=20

PLATFORM_CATALOG_OVERLAY_FILE=
PLATFORM_CATALOG_OVERLAY_SHA256=
```

Use the smallest AP management networks required. Multiple CIDRs are comma-separated:

```dotenv
AP_ALLOWED_CIDRS=10.50.20.0/24,10.50.21.0/27
```

The default `192.0.2.0/24` value is documentation-only and is rejected by production preflight.

### 4. Install an enterprise TLS certificate

For a production service, replace the bootstrap self-signed certificate:

```bash
install -m 600 /secure/path/fullchain.pem secrets/tls.crt
install -m 600 /secure/path/private-key.pem secrets/tls.key
```

Inspect the certificate:

```bash
openssl x509 -in secrets/tls.crt -noout \
  -subject -issuer -serial -dates -fingerprint -sha256 \
  -ext subjectAltName
```

Confirm it covers the configured name:

```bash
openssl x509 -in secrets/tls.crt -noout \
  -checkhost aruba-manager.example.net
```

Confirm the certificate and private key match:

```bash
openssl x509 -in secrets/tls.crt -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | sha256sum

openssl pkey -in secrets/tls.key -pubout -outform DER \
  | sha256sum
```

The two hashes must be identical.

### 5. Run source verification and production preflight

```bash
./scripts/verify.sh
./scripts/preflight.sh
```

`verify.sh` performs compilation/syntax checks, database migration, automated tests, platform-catalog assertions, browser safety checks, Compose hardening checks, bootstrap/preflight tests, and overlay install/remove tests.

`preflight.sh` validates environment bounds, management CIDRs, secret permissions, TLS name/expiry/key match, and any configured catalog overlay.

### 6. Resolve mutable base-image tags to immutable digests

```bash
./scripts/lock-images.sh
```

Confirm the three image variables now contain digests:

```bash
grep -E '^(PYTHON_BUILD_IMAGE|PYTHON_RUNTIME_IMAGE|POSTGRES_IMAGE)=' .env
```

Each value must include `@sha256:`.

### 7. Run the security gate and build approved images

```bash
./scripts/security-scan.sh
```

The gate:

- re-runs production preflight;
- verifies signed Chainguard base-image identities;
- builds `aruba-manager-app:0.1.4.5` and `aruba-manager-db:0.1.4.5`;
- scans images, source, dependencies, secrets, and Compose/IaC;
- rejects HIGH/CRITICAL findings and end-of-life base systems;
- generates CycloneDX SBOMs;
- retrieves the current CISA KEV catalog and rejects any matching included CVE;
- stores evidence under `security/reports/`.

Review the evidence before startup:

```bash
find security/reports -maxdepth 1 -type f -printf '%f\n' | sort
cat security/reports/built-images.txt
```

### 8. Start only the images that passed the gate

```bash
docker compose up -d --no-build
```

Check service health and migrations:

```bash
docker compose ps
docker compose logs --tail=300 db migrate api worker
```

Follow API and worker logs:

```bash
docker compose logs -f --tail=200 api worker
```

### 9. Validate HTTPS health

With an enterprise-trusted certificate:

```bash
curl --fail --show-error --silent \
  https://aruba-manager.example.net:8443/healthz

curl --fail --show-error --silent \
  https://aruba-manager.example.net:8443/readyz
```

For a laboratory bootstrap certificate:

```bash
curl --fail --show-error --silent \
  --cacert secrets/tls.crt \
  https://aruba-manager.example.net:8443/healthz
```

Expected version:

```text
0.1.4.5
```

## First login

Open:

```text
https://aruba-manager.example.net:8443/
```

Read the one-time administrator password locally:

```bash
sudo cat secrets/bootstrap_admin_password
```

Log in with the username configured in `BOOTSTRAP_ADMIN_USERNAME`. The GUI requires an immediate password change.

After the password is changed, replace the bootstrap file with an unrelated random value:

```bash
./scripts/rotate-bootstrap-secret.sh
```

Do not delete the file. Future migration containers require the secret path to exist, even though rotating this file does not change the active administrator password in PostgreSQL.

## Onboard an AP

### 1. Confirm device mode

This release directly manages **standalone Instant AOS-8** and, for the model and releases listed under `supported_aos10_local`, AOS 10 access points that are not set up in Aruba Central. Every other AOS-10 device remains read-only in the local adapter.

### 2. Prepare Instant access

On representative lab hardware, confirm the local management interfaces and credentials needed for the selected firmware. REST should be enabled according to the vendor documentation. SSH fallback may also be enabled where approved.

### 3. Create a credential profile

In the GUI:

```text
Credentials -> Add credential
```

The secret is encrypted with purpose-separated AES-256-GCM before storage.

### 4. Import the AP

```text
Access Points -> Import AP
```

Enter a literal management IPv4 address that is inside `AP_ALLOWED_CIDRS`.

### 5. Probe without credentials

Run the identity probe. Review the discovered TLS certificate and SSH host-key fingerprints through an independent trusted channel.

### 6. Approve identity and assign credentials

Approve only verified fingerprints, assign the credential profile, then queue discovery.

### 7. Review compatibility

The AP detail page now shows:

```text
normalized model
firmware
OS family
management mode
compatibility status and reason
active catalog version
write eligibility
hardware band metadata
```

An AP imported from v0.1.2 must be rediscovered before v0.1.4.5 grants write eligibility.

### 8. Create a backup

Confirm the initial encrypted running-configuration backup is successful before any write workflow is attempted.

## Create and deploy an SSID

### Supported common profile fields

- profile name and ESSID;
- employee, voice, or guest type;
- open, WPA2-Personal, or WPA2-Enterprise security;
- encrypted WPA2-Personal secret or reference to an existing Aruba authentication-server profile;
- VLAN;
- 2.4 GHz, 5 GHz, or common dual-band selection;
- enabled/disabled and hidden/broadcast state;
- broadcast filtering;
- DTIM;
- minimum 2.4/5 GHz rates;
- client limit;
- 802.11k, 802.11v, and optional 802.11r/MDID;
- client isolation and local-routing restrictions.

`rf_band=all` means the common **2.4 + 5 GHz** WLAN bands in v0.1.4.5; it does not mean every hardware radio.

### Deployment workflow

```text
Wireless Profiles -> Create or revise profile
Deployments -> New deployment
Select eligible APs -> choose canary -> preview
Review redacted diff and compatibility warnings
Create deployment -> monitor target states
```

For every target, the worker:

1. revalidates AP identity and compatibility;
2. retrieves live running configuration;
3. stores a fresh encrypted pre-change backup;
4. repeats ownership and drift checks;
5. persists exact rollback state and secret;
6. applies a structured REST/SSH transaction;
7. saves/applies the configuration;
8. retrieves the live configuration again;
9. verifies managed fields;
10. stores post-change backup and compliance state.

Multi-AP deployments require a canary. A failed target halts later waves and can trigger reverse-order rollback.

### Newer radios and security modes

For 6 GHz-capable and Wi-Fi 7 APs, v0.1.4.5 displays a warning and limits the common profile to 2.4/5 GHz. Do not use this release to author:

- 6 GHz WLAN policy;
- WPA3-SAE, WPA3-Enterprise, or Enhanced Open/OWE;
- mandatory PMF policy;
- 320 MHz/EHT/MLO settings;
- dedicated 6 GHz radio profiles.

Those require a later capability module with model/firmware fixtures, validation, and rollback tests.

## Platform catalog operations

### Inspect the active catalog

Use the GUI:

```text
Platform Catalog
```

Or inspect the bundled reference:

```bash
python3 -m json.tool platforms/builtin-catalog-reference.json | less
```

Find AP-515:

```bash
python3 - <<'PY'
import json
from pathlib import Path
catalog = json.loads(Path('platforms/builtin-catalog-reference.json').read_text())
print(next(item for item in catalog['models'] if item['model'] == 'AP-515'))
PY
```

### Install a reviewed data-only overlay

Copy the supplied example and edit every field based on current vendor documentation and hardware test evidence:

```bash
cp platforms/operator-catalog.example.json \
  /secure-review/operator-catalog.json
nano /secure-review/operator-catalog.json
```

Install and pin it:

```bash
./scripts/install-platform-overlay.sh \
  /secure-review/operator-catalog.json
```

Validate and restart the relevant services:

```bash
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
docker compose logs --tail=200 migrate api worker
```

Check the Platform Catalog GUI and rediscover affected APs.

### Remove an overlay

```bash
./scripts/remove-platform-overlay.sh
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

Rediscover affected APs. A model that is no longer in the active catalog returns to read-only.

### Overlay safety rules

- Both overlay path and SHA-256 must be configured together.
- The file must be mounted directly under `/etc/aruba-manager/platforms/`.
- Any content change causes startup/preflight failure until the digest is intentionally updated.
- An unknown/newer firmware remains read-only unless its reviewed range is explicitly represented.
- AOS 10 stays blocked from local writes unless the AP reports "Managed Via: Local" with Central "Not Set Up" AND its model and release are in `AOS10_LOCAL_WRITE_VALIDATED` (only what was written to on hardware).
- Set `common_wlan_profile` to `false` until the current adapter is validated on representative hardware.

## Routine operations

### Status

```bash
docker compose ps
```

### Logs

```bash
docker compose logs --tail=200 db migrate api worker
docker compose logs -f --tail=200 api worker
```

### Restart application services

```bash
docker compose restart api worker
```

### Stop without deleting data

```bash
docker compose down
```

Do not use `docker compose down -v` unless permanently destroying the database is intentional and verified backups exist.

### Start again

```bash
docker compose up -d --no-build
```

### Re-run verification and security review

```bash
./scripts/verify.sh
./scripts/preflight.sh
./scripts/security-scan.sh
```

Because `security-scan.sh` rebuilds the application images, restart the stack with the newly scanned images:

```bash
docker compose up -d --no-build --force-recreate
```

### Inspect image IDs

```bash
docker image inspect aruba-manager-app:0.1.4.5 --format '{{.Id}}'
docker image inspect aruba-manager-db:0.1.4.5 --format '{{.Id}}'
```

Retain those IDs with the matching SBOM and scan reports.

## Backup and restore

The PostgreSQL dump alone is not sufficient. Encrypted AP credentials, AP configuration backups, and WLAN secrets require the same `secrets/master_key`.

### Database backup

```bash
umask 077
mkdir -p /secure-backups/aruba-manager
./scripts/backup-database.sh \
  /secure-backups/aruba-manager/aruba-manager-$(date -u +%Y%m%dT%H%M%SZ).dump
```

### Deployment material backup

Store `.env` and secrets separately from the database dump with restricted access:

```bash
tar -C . -czf \
  /secure-backups/aruba-manager/aruba-manager-secrets-$(date -u +%Y%m%dT%H%M%SZ).tar.gz \
  .env secrets
chmod 600 /secure-backups/aruba-manager/*
```

Also preserve any active operator overlay:

```bash
tar -C . -czf \
  /secure-backups/aruba-manager/aruba-manager-platforms-$(date -u +%Y%m%dT%H%M%SZ).tar.gz \
  platforms
chmod 600 /secure-backups/aruba-manager/*
```

Protect these backups as highly sensitive material.

### Restore into an empty/test deployment

1. Stop API and worker activity.
2. Restore the original `.env`, secret files, and platform overlay.
3. Start PostgreSQL and migration services.
4. Restore the dump.
5. Start API and worker.
6. Verify that encrypted credentials and AP backups can be decrypted.

Example commands:

```bash
docker compose stop api worker
./scripts/restore-database.sh /secure-backups/aruba-manager/backup.dump
docker compose up -d --no-build migrate api worker
docker compose ps
```

A restore drill must be tested before relying on the backup process.

## Upgrade from v0.1.2

### 1. Back up v0.1.2

```bash
cd /opt/aruba-manager-v0.1.2
umask 077
mkdir -p /secure-backups/aruba-manager-upgrade
./scripts/backup-database.sh \
  /secure-backups/aruba-manager-upgrade/pre-v014-db.dump

tar -C . -czf \
  /secure-backups/aruba-manager-upgrade/pre-v014-secrets.tar.gz \
  .env secrets
chmod 600 /secure-backups/aruba-manager-upgrade/*
```

Record image IDs and service status:

```bash
docker compose ps
docker image inspect aruba-manager-app:0.1.2 --format '{{.Id}}'
docker image inspect aruba-manager-db:0.1.2 --format '{{.Id}}'
```

### 2. Stop v0.1.2 without deleting the volume

```bash
docker compose down
```

Do not use `-v`.

### 3. Verify and extract v0.1.4.5

```bash
cd /opt
sha256sum -c aruba-manager-v0.1.4.5.sha256
tar -xzf aruba-manager-v0.1.4.5.tar.gz
cd aruba-manager-v0.1.4.5
sha256sum -c SOURCE-MANIFEST.sha256
```

### 4. Copy deployment-specific material

```bash
cp ../aruba-manager-v0.1.2/.env .env
cp -a ../aruba-manager-v0.1.2/secrets/. secrets/
chmod 600 .env secrets/*
```

Do not regenerate or replace `secrets/master_key`.

Add the new overlay variables if absent:

```dotenv
PLATFORM_CATALOG_OVERLAY_FILE=
PLATFORM_CATALOG_OVERLAY_SHA256=
```

Keep:

```dotenv
COMPOSE_PROJECT_NAME=aruba-manager
```

so the existing named PostgreSQL volume is reused.

### 5. Verify, scan, migrate, and start

```bash
./scripts/verify.sh
./scripts/preflight.sh
./scripts/lock-images.sh
./scripts/security-scan.sh
docker compose up -d --no-build
docker compose ps
docker compose logs --tail=300 db migrate api worker
```

Migration `0003_v013_platform_catalog` adds compatibility fields and marks existing APs `rediscovery_required`/not write-eligible until discovery refreshes the model and firmware assessment.

### 6. Post-upgrade validation

- Confirm login and prior inventory/backups.
- Confirm `/healthz` and `/readyz` report `0.1.4.5`.
- Open **Platform Catalog** and confirm catalog version `2026.11.02.5` or the expected overlay-composed version.
- Rediscover each AP before attempting a write.
- Confirm AP-515 and other models show the expected firmware range.
- Perform one laboratory canary deployment and rollback.

### Rollback

Do not run v0.1.2 against a database already migrated to v0.1.4.5. The supported rollback path is restoration of the pre-upgrade database dump with the original secrets, followed by startup of the v0.1.2 images.

## Troubleshooting

### AP is `uncataloged_read_only`

Confirm the exact model string from discovery and search the Platform Catalog. Do not merely rename the AP. Update the catalog only after vendor documentation and hardware validation.

### AP is `catalog_refresh_required`

The AP firmware is newer than the reviewed maximum. Leave it read-only until a reviewed catalog range update is installed and tested.

### AP is `central_managed`

AOS 10 was detected and the AP is either set up in Central, or its model or release has not been validated for local writes (the validated list is in the platform assessment). Use Aruba Central, or ask for the model to be validated on hardware.

### AP is `rediscovery_required`

Queue discovery after upgrading from v0.1.2 or changing the active catalog.

### AP-515 is read-only unexpectedly

Check:

```text
model normalized as AP-515
OS family is instant8
firmware is within 8.4.0.0 through 8.13.3.x
identity is trusted
AP is online
valid backup exists
no active/conflicting deployment
profile bands are 2.4/5-compatible
```

### TLS or SSH identity changed

Treat this as a security event. Confirm whether the AP was replaced, reset, upgraded, or intercepted. Verify the new identity independently before re-approval.

### REST fails but SSH works

Confirm Instant REST is enabled, the port is correct, TLS is accepted under the pinned identity, and the firmware supports the required endpoint. The credential profile can retain SSH fallback where approved.

### Migration fails

```bash
docker compose logs --tail=500 db migrate
```

Do not repeatedly rebuild or delete volumes. Preserve logs and restore from the pre-upgrade dump when needed.

### Service health

```bash
docker compose ps
docker compose logs --tail=300 api worker db migrate
curl --cacert secrets/tls.crt \
  https://aruba-manager.example.net:8443/healthz
```

### Full local verification

```bash
./scripts/verify.sh
```

## Security and release policy

A release is not production-approved when any of these remains unresolved:

- HIGH or CRITICAL vulnerability in built images, source/dependencies, or configuration;
- a matching CISA Known Exploited Vulnerability;
- end-of-life base operating system;
- mutable or unsigned base-image input;
- secret or private key in source/release archive;
- privileged container, Docker socket, host network/PID namespace, or added Linux capability;
- PostgreSQL host publication without an approved exception;
- AP target outside reviewed CIDR/port policy;
- credentials sent before AP identity trust;
- changed device identity accepted automatically;
- arbitrary CLI/REST user input;
- write without fresh encrypted backup and committed rollback state;
- unmanaged same-name SSID overwrite;
- manager-owned drift bypass;
- multi-AP deployment without a canary;
- write to AOS 10 other than a validated model and release in local mode, or to uncataloged, unreviewed, or out-of-range firmware;
- unpinned or digest-mismatched platform overlay;
- failed test, migration, preflight, restore drill, or representative hardware test.

No process can guarantee that software contains no unknown or future vulnerability. Production approval applies to a specific source manifest, image ID, signed base-image digest, SBOM, scanner/KEV data set, platform catalog digest, deployment configuration, and review date.

## Validation status

The source release is designed to validate:

```text
Python compilation
JavaScript syntax
Shell syntax
Database migrations through 0008_factory_setup
Automated unit/integration tests
97-entry catalog consistency
AP-515 compatibility and AP-725/AOS-10 boundary tests
Hash-pinned overlay install/remove and mismatch rejection
Compose static hardening
Unsafe browser API rejection
Bootstrap, preflight, TLS, and secret rotation
Archive manifest and forbidden-secret checks
```

The packaging environment does not provide a production Docker daemon, live current Trivy/Cosign evidence, or representative physical AP hardware across every family. Operational approval therefore requires deployment-host scans and staged hardware acceptance.

Minimum hardware acceptance sequence:

1. Onboard one representative AP for each hardware/firmware family to be used.
2. Verify exact model, firmware, mode, radio inventory, and catalog assessment.
3. Pull and decrypt a backup.
4. Apply a low-risk test SSID to one AP.
5. Validate association, authentication, VLAN, DHCP, DNS, and gateway access.
6. Test removal.
7. Force a controlled failure and verify automatic rollback.
8. Test manual rollback and out-of-band drift blocking.
9. Restore PostgreSQL plus the original master key and verify encrypted data.
10. Retain the results with image IDs, SBOMs, scans, and active catalog digest.

## Project layout

```text
aruba-manager-v0.1.4.5/
├── backend/
│   ├── alembic/                  database migrations
│   ├── app/
│   │   ├── adapters/             Aruba REST/SSH and parsing
│   │   ├── data/                 packaged platform catalog
│   │   ├── static/               single-pane GUI
│   │   ├── services/             profiles/deployments/backups
│   │   ├── platforms.py          compatibility engine
│   │   └── worker.py             durable AP jobs
│   └── Dockerfile
├── db/                            PostgreSQL image wrapper
├── docs/                          architecture/install/ops/security/build notes
├── platforms/                     visible catalog and operator overlay
├── scripts/                       deploy, verify, scan, backup, catalog tools
├── security/                      release policy and generated reports
├── tests/                         unit and integration tests
├── compose.yaml
├── README.md
├── RELEASE-NOTES.md
└── SOURCE-MANIFEST.sha256
```

Additional documentation:

- `docs/BUILD-NOTES.md` — detailed engineering record.
- `docs/PLATFORM-CATALOG.md` — catalog policy, model list, and extension process.
- `docs/ARCHITECTURE.md` — runtime and transaction design.
- `docs/INSTALL.md` — focused deployment checklist.
- `docs/OPERATIONS.md` — operational runbook.
- `docs/SECURITY.md` — threat controls and release gate.
- `docs/UPGRADE.md` — upgrade and rollback procedure.
- `RELEASE-NOTES.md` — v0.1.4.5 changes and acceptance boundary.
