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

## Scheduler, change history, and off-host copies

There is no separate scheduler service. Each worker loop iteration runs a short scheduler step before
claiming a job: it enqueues due `backup` jobs (ordinary jobs on the existing queue) and pushes pending
off-host copies. The step never raises and always closes its transaction, because `claim_job` opens its
own. Several workers can tick at once: the AP rows are selected with `FOR UPDATE SKIP LOCKED` and a
queued/running job or active deployment makes an AP ineligible.

`services/backups.create_backup` is the single choke point for every backup. In a savepoint (a failure
is logged and can never cost the backup) it records a digest of the normalized, secret-stripped
configuration, compares it with the previous backup, attributes a change to a manager deployment or to
an outside change, and marks the backup for off-host copy when a target is enabled.

Off-host copies are produced and uploaded only by the worker, so the API container stays without
outbound reach; probing and testing a target are worker jobs (`export_probe`, `export_test`) that the
GUI polls.

## Diagnostics

`services/diagnostics.py` holds the pure parts: `health_findings` (a function of an AP's stored facts, no I/O),
the allow-listed `COLLECTION_PROFILES`, the bundle container (gzip of JSON, with a decompression ceiling on read)
and the masking rules. `services/diagnostic_bundles.py` stores a bundle encrypted (`purpose="diagnostic-bundle"`,
bound to the bundle id, plus a digest of the packed bytes) and builds the per-AP overview.

A collection is a `diagnostics` job whose payload is only a profile name; the worker picks the REST or SSH
adapter exactly as a backup does and calls `adapter.collect(specs, total_limit, overall_timeout)`. The SSH
collector deliberately does not reuse `_read_until_prompt`: that reader treats any line ending in `#` or `>` as
the prompt and re-joins and re-scans its whole buffer per chunk, which cuts a `show tech-support` short, leaves
the remainder to be mistaken for the next command's output, and is quadratic. The collector learns the exact
prompt, looks only at the last unterminated line of a short rolling tail, enforces a size cap by dropping the
excess while still draining the session, and bounds every command and the whole run by time. `clean_raw_output`
removes only the command echo (the configuration normalizer also drops short lines ending in `#` or `>`, which
is wrong for support output).

## Sites, floor plans and the heat map

`sites` → `buildings` → `floors` (cascading deletes). A floor holds the plan image (PNG/JPEG in the database,
`deferred` so listings never load it), its dimensions and digest, `scale_px_per_m`, and a `layout` JSON document
(`params`, `walls`, `aps`, `zones`, all in image-pixel coordinates). `PUT /floors/{id}/layout` replaces the whole
document under a `revision` check, validates every coordinate against the image size, the wall materials against
`services/floorplans.MATERIALS`, and that an inventory AP is placed on at most one floor.

Plans are accepted as the raw request body (no multipart dependency is installed). The server reads only the
image header to learn the dimensions; it never decodes pixels, and it trusts the sniffed type, not the declared
`Content-Type`. `MaxBodySizeMiddleware` raises its limit to 10 MiB for that one route and only for requests that
carry a session cookie. The browser decodes the image, same-origin, under the CSP (`img-src 'self' data:`, no
`blob:`), which is why the editor draws the image, heat map and overlays on one canvas.

The heat map is computed client-side by `static/rfmodel.js`, a pure module with no DOM or network access that is
unit-tested by running it under node. The RF constants (band frequencies, material losses, defaults) live only in
`services/floorplans.py` and reach the browser through `GET /api/v1/rf/model`.

## Security and network-services views

`services/netconfig.analyze` takes one decrypted backup, groups it with the same block grouper the diff uses, and
returns recognised sections (auth servers, SSID security, access rules, SNMP, syslog, proxy) plus every unrecognised
block. `GET /api/v1/aps/{id}/network-config` (administrator) decrypts the newest backup and returns only that masked
analysis. Recognition is data-driven from documented syntax and is deliberately conservative about claims: derived
labels are `None` when the wording is unfamiliar, and the response always carries a notice that absence is not proof.

## Help and CLI guide

`services/help_content.py` holds hand-written guides, troubleshooting entries, recipes, observed commands and
configuration-syntax notes, plus entries generated from `data/ap325_aos10_show_commands.json` (the verbatim
`show ?` list). `GET /api/v1/help` returns it all (cached; any signed-in user). Search runs in the browser
(`static/helpsearch.js`, a pure module with no DOM or network access and no regular expression built from user input,
tested under node against the real content), so a few hundred entries need no server round trip. The page
(`static/help.js`) builds everything with DOM nodes and marks matches with `<mark>` elements, never HTML strings.
Verification levels are enforced by tests, not convention.

## Live readings

`adapters/tables.py` holds pure parsers: `parse_dash_tables` (titled and untitled dash-underlined tables, columns cut at the
dash runs because cells can be blank), `parse_summary_facts` (label/value pairs outside tables, with secret labels and
secret table columns dropped) and `analyze_clients` (header-driven, raw output kept when nothing is recognised).
`services/observations.py` keeps the newest reading per (access point, kind) in `ap_observations` (migration 0007).
Discovery stores the summary facts there rather than in `device_data`, which every role can read; the `observe` job
(`GET /api/v1/aps/{id}/observations`, `POST /api/v1/aps/{id}/observe`, administrators only) refreshes both readings through
the same collector the support bundles use, so it inherits its prompt handling, size caps and time limits.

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
