# Aruba Manager Installer v0.1.4.13-alpha.1 — Database and Watchdog Repair

## Database first-boot repair (2026-11-18)

The earlier repair below bounded and instrumented the database stage but did not
remove the reasons the database could never become usable. Three independent,
deterministic defects sat in the path; each one alone stops installation:

1. **Secrets unreadable inside containers.** Compose file secrets are bind
   mounts that preserve host ownership (secret `uid`/`gid`/`mode` are ignored
   outside Swarm — verified against Docker Compose v5). The bootstrap created
   them `root:root 0600`; every container runs as `65532:65532`. The database
   exited immediately ("missing admin password secret"), restarted under
   `restart: unless-stopped`, and never reached health.
2. **`initdb` cannot run as UID 65532 in the Chainguard image.** The image
   defines only `postgres` (UID/GID 70) and Wolfi's base passwd has no 65532
   entry. `initdb` aborts with "could not look up effective user ID 65532: user
   does not exist" (reproduced).
3. **Application containers were refused by `pg_hba.conf`.** The custom
   entrypoint relied on initdb's default `pg_hba.conf`, which authorizes only
   127.0.0.1/::1. `pg_isready` still reports healthy, so the stack advanced to
   `migrate`, which failed with "no pg_hba.conf entry for host 172.x" (reproduced),
   leaving the API and worker stopped.

Corrections (application source only; installer executables are unchanged):

- `scripts/bootstrap.sh` sets secret ownership to `65532:65532` (mode 0600);
  `scripts/rotate-bootstrap-secret.sh` preserves it; `scripts/preflight.sh`
  fails early with the exact fix command when run as root and ownership is wrong.
- `db/Dockerfile` registers the `arubadb` UID/GID 65532 and forces the
  entrypoint executable.
- `db/entrypoint.sh` maintains a managed `host <db> <app-role> samenet
  scram-sha-256` rule on every start (repairing older data directories in
  place), pins the socket to `/tmp`, and emits actionable errors.

Validation performed: entrypoint exercised against PostgreSQL 16 (fresh init,
non-loopback SCRAM login, superuser/other-database denial, idempotent restart,
in-place repair of an old-entrypoint data directory, unreadable-secret and
partial-directory refusal); the application's real Alembic migrations and admin
bootstrap run over a non-loopback connection as the least-privilege role, twice;
`scripts/verify.sh` (59 tests plus static, preflight, and rotation gates) passes.
Not performed here: a live Proxmox first boot and a build of the Chainguard
images (no registry access from the validation host).

Because `app-source/SOURCE-MANIFEST.sha256` is part of the launcher fingerprint,
`prebuilt/windows-*/source.sha256`, the prebuilt application archive and its
sidecar, and both root manifests were regenerated. The Go source and both
executables are byte-identical to the previous package.

**Use a fresh VM.** A VM from a failed attempt can be repaired, but the
first-boot automation does not re-run.

## Failures reproduced from the code path

Two separate first-boot failures were reported.

The first stopped because `aruba-manager-db-1` never reached Docker health. The dependent migration, API, and worker services correctly remained stopped.

The second reported that the `services` stage stopped publishing trusted heartbeat updates for more than 15 minutes. The cause was structural: the bootstrap invoked `docker compose up -d db` directly. Docker could block while creating or starting the database container, but that command was outside the heartbeat wrapper. The outer installer therefore had no evidence of progress and declared the stage stalled.

## Corrections

- PostgreSQL creation/startup is bounded to 12 minutes and refreshes the trusted heartbeat every 30 seconds.
- PostgreSQL health is polled explicitly for up to approximately nine minutes, with heartbeat updates during the loop.
- The health check uses TCP on `127.0.0.1:5432` and expands `POSTGRES_USER` and `POSTGRES_DB` inside the container.
- Application migration/service startup is separately heartbeat-wrapped and bounded to 15 minutes.
- Readiness requires the expected status, application release, and unique deployment instance ID.
- Failed database readiness prints Docker health and timestamped PostgreSQL logs immediately.
- Systemd Compose startup/stop operations have explicit bounds.
- An interrupted initialization after `initdb` can resume role/database provisioning; a non-empty directory missing `PG_VERSION` is preserved rather than erased.
- Post-start installer failures preserve and protect the VM for diagnostics while attempting to detach the secret-bearing ISO.
- Large optional image bundles are verified and streamed directly from read-only payload media rather than copied to the VM first.

## Install acceleration

The installer now supports a verified, tiered prebuilt path:

1. packaged Windows AMD64/ARM64 installer;
2. deterministic packaged application payload;
3. optional verified runtime image bundle;
4. secure source-build fallback.

Registry digest locking remains manifest-only and does not pre-pull duplicate layers. When no image bundle is present, BuildKit downloads each required layer during the actual build. When a valid image bundle is present, first boot loads it and does not perform the source container build.

## Security/stability changes in the same pass

- request body size is bounded;
- database TCP connect and pool-acquisition waits are bounded;
- overlapping deployments targeting the same AP are serialized;
- CSRF values use constant-time comparison;
- installer network, CIDR, gateway, timezone, reserved-user, and status-port validation is stricter;
- stalled Canonical downloads have body-idle and overall timeouts and stale partial downloads self-recover;
- generated SSH key files are published atomically and fail closed if Windows ACL restriction fails;
- archive extraction rejects traversal, links, devices, duplicate names, unsafe sizes, and inherited ownership/modes.

## Operational note

Use a fresh staging VM for this build. A VM from the earlier failed attempt may contain a deliberately preserved partial PostgreSQL data directory, and the repaired entrypoint will not erase it automatically.
