# Architecture

## Runtime topology

The v0.1.4.5 Docker Compose deployment contains four services:

```text
Browser --HTTPS--> api --internal data network--> PostgreSQL
                                  ^
                                  |
                              worker --AP management network--> Aruba APs

migrate --internal data network--> PostgreSQL
```

- `api` serves FastAPI endpoints and the static single-pane GUI. It is the only service with a published host port.
- `db` persists authentication, inventory, encrypted credentials/backups, desired state, deployments, compatibility assessments, jobs, and audit data. It has no host port.
- `worker` claims durable PostgreSQL jobs and performs AP probes, discovery, backups, deployment, verification, and rollback. It alone joins the AP-management network.
- `migrate` applies Alembic revisions and creates the initial administrator when needed.

## Trust zones

```text
Administrative browser
    |
    | HTTPS
    v
API/UI container            edge + internal data networks
    |
    v
PostgreSQL                  internal data network only
    ^
    |
Worker                      internal data + AP-management networks
    |
    | HTTPS/4343 or SSH/22
    v
Standalone Aruba APs
```

The API never needs direct AP routing. The worker never publishes an inbound port. Compose segmentation is supplemented by host/upstream firewall policy.

## Platform compatibility architecture

### Inputs

The active compatibility policy combines:

```text
packaged catalog
  backend/app/data/platform_catalog.json

optional reviewed overlay
  /etc/aruba-manager/platforms/operator-catalog.json
  + exact SHA-256 from environment
```

The packaged and operator-visible reference catalogs are verified equal during release validation.

### Assessment

```text
discovered model + firmware
          |
          v
normalize exact AP model
          |
          v
firmware major 10? ---- yes ---> central_managed / local writes blocked
          |
          no
          v
exact model cataloged? - no ---> uncataloged_read_only
          |
          yes
          v
Instant range known and detected release in range?
          |                         |
          no                        yes
          v                         v
read-only status              common profile enabled?
                                    |
                         no --------+-------- yes
                         |                    |
                         v                    v
                    read-only          write_eligible=true
                                             |
                                             v
                         operational trust/backup/drift gates
```

The database `write_eligible` field is useful for UI/reporting, but the worker re-assesses model and firmware before every write context. Server-side assessment is authoritative.

### Compatibility versus capability

The catalog states reviewed platform policy. It does not replace runtime capability discovery. In particular:

- hardware 6 GHz support does not prove the 6 GHz radio is active;
- regulatory domain can constrain available bands/channels;
- flexible-radio platforms may not operate all hardware bands simultaneously;
- model firmware may expose different REST/CLI behavior.

v0.1.4.5 therefore limits writes to the common structured 2.4/5 GHz WLAN transaction and warns on newer/specialized radios.

## Data model

Major objects:

```text
User / Session / LoginFailure
CredentialProfile
AccessPoint
DeviceProbe
ConfigBackup
Job
AuditEvent
WirelessProfile / WirelessProfileRevision
APWirelessAssignment
Deployment / DeploymentTarget
```

v0.1.4.5 adds these `AccessPoint` fields:

```text
platform_key
os_family
management_mode
compatibility_status
compatibility_reason
platform_catalog_version
write_eligible
```

Existing rows are migrated to `rediscovery_required` and `write_eligible=false`.

## Cryptography

- Administrator passwords: Argon2id.
- AP credential secrets: AES-256-GCM with credential-specific purpose/context.
- AP configuration backups: AES-256-GCM with backup-specific purpose/context.
- WLAN PSKs, assignment secrets, deployment snapshots, and rollback secrets: purpose-separated AES-256-GCM.
- Associated data binds protected text to object ID and purpose.
- The master key is mounted as a Compose secret and must be backed up separately from PostgreSQL.

Existing cryptographic identifiers are preserved for v0.1.1/v0.1.2 data compatibility.

## AP onboarding sequence

```text
Import literal IPv4
       |
       v
CIDR policy validation
       |
       v
Credential-free TLS/SSH identity probe
       |
       v
Administrator verifies and approves fingerprint
       |
       v
Assign encrypted credential profile
       |
       v
Authenticated discovery
       |
       +--> inventory / model / firmware / WLANs
       +--> platform assessment
       +--> encrypted running-config backup
       +--> audit and job result
```

Credentials are not sent before identity trust.

## Deployment transaction

```text
Create validated profile revision
       |
       v
Preview selected targets
       |
       +--> platform and firmware assessment
       +--> profile-band compatibility
       +--> online/trust/backup/busy checks
       +--> ownership and drift checks
       +--> redacted desired/running diff
       |
       v
Persist immutable deployment plan
       |
       v
Canary target
  1. Revalidate AP identity
  2. Re-assess platform and desired profile
  3. Pull live running configuration
  4. Store encrypted pre-change backup
  5. Repeat ownership/drift checks
  6. Persist exact rollback state/secret
  7. Mark durable mutation boundary
  8. Apply structured REST or SSH operation
  9. Save/apply
 10. Pull running configuration
 11. Verify managed fields
 12. Store post-change backup/compliance
       |
       +--> failure: halt later waves and roll back changed targets
       |
       v
Remaining bounded waves
```

No arbitrary CLI/REST body is accepted from the browser.

## Failure and restart behavior

Jobs live in PostgreSQL. A worker claims work with lease-like timestamps and retry counts. Stale running jobs are recovered. Deployment targets have durable state checkpoints so a worker restart can inspect live AP configuration rather than blindly replaying a write.

Manual rollback reads the AP again and only proceeds when the live SSID matches the deployed state or is already restored. A later out-of-band change blocks rollback.

## API/UI architecture

The GUI is static HTML/CSS/JavaScript served by the API container. It uses same-origin JSON endpoints and server-side sessions. There are no external CDNs, fonts, analytics, or JavaScript dependencies.

New v0.1.4.5 endpoint:

```text
GET /api/v1/platforms
```

It requires an authenticated, password-ready user and exposes only public policy metadata.

## Container hardening

Application containers:

- run as non-root UID/GID 65532;
- use read-only root filesystems;
- drop all Linux capabilities;
- set `no-new-privileges`;
- use bounded PIDs and local log rotation;
- use no privileged mode, Docker socket, host network, or host PID namespace;
- use tmpfs for temporary files.

PostgreSQL has no published port. The `data` network is internal.

## Catalog extension architecture

The operator overlay is mounted read-only into `migrate`, `api`, and `worker`. All three must see identical policy.

Startup/preflight checks include:

```text
path and SHA configured together
path restricted to direct file under /etc/aruba-manager/platforms/
local file exists
SHA-256 format and exact digest match
schema_version == 1
catalog_version present
models is a non-empty array
full entry parsing and version-range validation
```

An overlay entry replaces the complete same-model definition. Partial merge is intentionally not supported because it can leave ambiguous inherited policy.

## Security boundary for AOS 10

AOS 10 uses Aruba Central as its management/control plane. v0.1.4.5 recognizes AOS-10-capable models and blocks local writes whenever firmware major version 10 is detected. A future Central integration should be a separate connector with its own authentication, permissions, rate limits, audit, and transaction semantics; it should not reuse the local Instant write path implicitly.
