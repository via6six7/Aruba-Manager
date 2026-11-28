# Changelog

## 0.1.4.5 — web GUI freeze fix (package v0.1.5.1-alpha.2, 2026-11-20)

Release number is unchanged because the packaged installer binaries pin it;
only application-source files were modified.

### Fixed

- **The first request for the web GUI froze the whole API.**
  `MaxBodySizeMiddleware` replays the buffered request body through a replacement
  `receive()`. Once that body was replayed, the replacement returned a synthetic
  `http.request` message forever instead of waiting on the server's real
  `receive()`. Starlette's `FileResponse` (used by `StaticFiles` to serve the GUI)
  runs a disconnect listener (`while True: await receive()`); a `receive()` that
  never suspends means that loop never yields to the event loop. Result: one CPU
  core at 100%, the kernel still accepting TCP connections, and no TLS or HTTP
  reply to any request on the API port. JSON routes such as `/readyz` do not use
  that path, so installation and the Docker health check kept passing until the
  first browser visit. `replay_receive` now defers to the real `receive()` after
  the buffered body has been replayed.

### Tests

- `test_replayed_receive_waits_for_real_disconnect_instead_of_spinning` and
  `test_static_file_response_behind_middleware_does_not_freeze_the_event_loop`
  fail against the previous middleware (the second by freezing, so it runs in a
  subprocess with a hard timeout) and pass with the fix.

## 0.1.4.5 — outbound proxy / corporate CA build support (2026-11-18)

### Added

- Optional BuildKit secret `build_ca` (`secrets/build_ca.pem`, empty means none):
  the application image's builder stage appends it to its trust bundle so `pip`
  works behind TLS-inspecting proxies. It is never written to an image layer and
  is absent from the runtime image. `scripts/bootstrap.sh` creates the empty
  file; `scripts/build-prebuilt-images.sh` accepts `BUILD_CA_FILE=...`.

## 0.1.4.5 — database first-boot repair (2026-11-18)

Release number is unchanged because the packaged installer binaries pin it;
only application-source files were modified.

### Fixed

- **Secrets unreadable in every container.** Compose file secrets are bind mounts
  that keep host ownership; `uid`/`gid`/`mode` are ignored outside Swarm. The
  secrets were `root:root 0600` while all containers run as `65532:65532`, so the
  database exited with "missing admin password secret" and restarted forever.
  `scripts/bootstrap.sh` and `scripts/rotate-bootstrap-secret.sh` now hand the
  files to `65532:65532` (mode stays 0600) and `scripts/preflight.sh` fails early,
  with the fix command, when running as root and ownership is wrong.
- **`initdb` aborted for UID 65532.** The Chainguard/Wolfi PostgreSQL image only
  defines `postgres` (UID 70); `initdb` exits with "could not look up effective
  user ID 65532". `db/Dockerfile` now registers the `arubadb` (65532) identity.
- **Application containers rejected by PostgreSQL.** `initdb` only authorizes
  loopback TCP clients, so `migrate`, `api`, and `worker` received
  "no pg_hba.conf entry" even though the `pg_isready` health check reported
  healthy. The entrypoint now maintains a managed rule
  (`host <db> <app-role> samenet scram-sha-256`) on every start, which also
  repairs data directories created by the earlier entrypoint. The superuser
  remains local-only and the application role is limited to its own database.
- Socket and lock file pinned to the writable `/tmp` tmpfs; actionable errors for
  missing/unreadable/empty secrets and missing passwd entries; explicit
  `public` schema ownership for pre-15 PostgreSQL majors.

## 0.1.4.5 — 2026-11-10

### Changed

- Bounded PostgreSQL connection setup, pool acquisition, pool size, and overflow.
- Added ordered row locking for deployment target APs so overlapping deployments cannot both pass validation.
- Added a validated request-body ceiling and corresponding regression coverage.
- Database image entrypoint now resumes interrupted role/database provisioning without erasing a valid data directory.
- PostgreSQL health checking uses container-side runtime variables over loopback TCP.

### Security

- CSRF cookie/header comparisons use constant-time comparison.
- Partial PostgreSQL directories fail closed instead of being deleted automatically.
- Container build no longer depends on an external Dockerfile frontend image.
- Release image and Compose metadata updated to 0.1.4.5.

### Operations

- Database initialization and health failures emit actionable diagnostics through the installer.
- Runtime behavior is otherwise compatible with the 0.1.4.4 schema; no new Alembic revision is required.


## 0.1.4.4 — 2026-11-02

### Added

- Capability-driven platform catalog containing 97 exact AP model entries across reviewed 2xx, 3xx, 5xx, 6xx, and 7xx families.
- Model-specific minimum/maximum Instant AOS-8 release policy and explicit AOS-10 detection policy.
- Generic AP/IAP model normalization for numeric and suffix models such as AP-515, AP-605H, and AP-765EX.
- Per-AP platform key, OS family, management mode, compatibility status/reason, catalog version, and write eligibility.
- Searchable Platform Catalog GUI and authenticated `/api/v1/platforms` endpoint.
- Compatibility-aware deployment target selection, exact blocking reasons, and feature-boundary warnings.
- Hash-pinned operator catalog overlay with install/remove scripts and production preflight validation.
- Operator-visible built-in catalog reference and full model/policy documentation.
- Alembic migration `0003_v013_platform_catalog`.
- AP-515, AP-635/AOS-10, AP-725, generic parser, band compatibility, and overlay tests.

### Changed

- Removed the AP-315/AP-325 code allowlist from parsing, preview, and worker write contexts.
- Discovery now assesses and stores platform compatibility from model plus firmware.
- Existing AP records become `rediscovery_required` and not write-eligible after migration until refreshed.
- Application/database image tags, scan scripts, package metadata, Compose validation, and documentation updated to `0.1.4.4`.
- Compose mounts `./platforms` read-only into migration, API, and worker services.

### Security

- AOS 10/Central-managed targets are blocked from local Instant writes.
- Unknown models, unknown firmware, out-of-range firmware, disabled catalog entries, and band mismatches fail closed.
- Newer-than-reviewed firmware requires a reviewed catalog update rather than optimistic support.
- Platform overlays require exact SHA-256 pinning and fail startup/preflight on path, digest, schema, or entry error.
- Worker re-assesses platform and profile compatibility before mutation; UI eligibility is not trusted as the only gate.

### Known limitations

- v0.1.4.4 manages the common structured 2.4/5 GHz WLAN profile only.
- 6 GHz, WPA3/OWE, PMF, EHT/MLO, radio channel/power, specialized bridge-radio writes, and Aruba Central API management remain deferred.
- Catalog eligibility is policy, not proof across every physical model; representative hardware/firmware acceptance remains required.

## 0.1.2 — 2026-11-02

### Added

- Structured Aruba Instant wireless profiles with validated SSID, VLAN, security, band, rate, roaming, and isolation settings.
- AES-256-GCM encryption for WPA2-Personal profile passphrases, immutable deployment secrets, manager-owned assignment secrets, and previous secrets required for rollback.
- Desired-state normalization, deterministic hashes, redacted configuration diffs, and field-level verification.
- Manager-owned SSID assignment and compliance records.
- Deployment preview with per-target blocking reasons.
- Required canary for multi-AP deployments and configurable waves/batch size.
- Mandatory live encrypted pre-change backup and durable rollback checkpoint before every mutation.
- Structured Aruba REST and pinned-key SSH write paths with explicit save/apply.
- Post-change running-configuration verification and encrypted post-change backup.
- Automatic reverse-order rollback on deployment failure and manual rollback endpoint/UI.
- Live-state rollback guards that block overwriting post-deployment out-of-band changes and make already-restored rollback idempotent.
- Interrupted-worker reconciliation for targets left in apply/verify state.
- Wireless Profiles, Deployments, and Compliance GUI pages.
- Alembic migration `0002_v012_deployments`.
- TLS SAN/expected-name, numeric policy, and public AP-CIDR validation in production preflight.
- `scripts/rotate-bootstrap-secret.sh`.
- Detailed deployment README and `docs/BUILD-NOTES.md`.

### Changed

- Application and database image tags updated to `0.1.2`.
- Worker and deployment environment values now have startup and preflight bounds.
- Security scan, package, and verification scripts updated for v0.1.2.
- Dashboard includes wireless-profile, deployment, and compliance metrics.
- First-login documentation now rotates, rather than deletes, the bootstrap secret file needed by future migration runs.

### Security

- No arbitrary CLI input is accepted.
- Same-name unmanaged SSIDs are protected from overwrite/adoption.
- Manager-owned drift blocks apply and remove operations.
- Secrets are omitted from preview, diff, audit, job, and error output.
- Device trust is rechecked before live writes.

### Known limitations

- Writes are limited to AP-315/AP-325 and structured SSID profiles.
- Exact Instant firmware behavior requires representative hardware validation.
- Execution is sequential inside each wave.
- Scheduled compliance polling, radio configuration, external identity, firmware, and heatmaps remain deferred.

## 0.1.1 — 2026-11-02

- Added local administrator authentication, Argon2id password hashing, forced bootstrap-password rotation, server-side sessions, CSRF protection, rate limiting, and security headers.
- Added encrypted credential profiles and configuration backups using purpose-separated AES-256-GCM keys derived with HKDF-SHA-256.
- Added AP import with IPv4/CIDR allow-listing to limit SSRF exposure.
- Added two-stage, credential-safe Aruba onboarding: unauthenticated TLS/SSH identity probe, explicit fingerprint trust, then authenticated discovery.
- Added REST and SSH Aruba Instant adapters, AP-315/AP-325 inventory parsing, WLAN parsing, configuration backup, PostgreSQL job queue, audit history, and dashboard/inventory GUI.
- Added PostgreSQL migrations, hardened Compose services, generated TLS/bootstrap secrets, image-digest locking, SBOM generation, Trivy release gates, end-of-life OS rejection, and CISA KEV matching.
- Added stale-job recovery and automatic discovery resumption when a previously trusted TLS/SSH identity is reprobed unchanged.
