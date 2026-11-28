# v0.1.5.2-alpha.11 Engineering Build Notes

## Repair objective

A live install of v0.1.4.14-alpha.1 reported success, yet the web GUI never loaded.
The cause was an application bug that froze the API on the first request for a
static GUI file, and an acceptance gate (a JSON `/readyz` check) that could not see
it. This release fixes the bug and tightens every install-acceptance check so the
same class of failure cannot pass installation. Details: `HOTFIX-NOTES.md`.

## Build facts for this package

- Installer executables were cross-compiled on 2026-11-20 from this package's
  `source/` with Go 1.27.3 (linux/amd64 host toolchain from go.dev; archive SHA-256
  checked against go.dev's published value, and go.dev's Windows archive hash
  equals the pin in `Build-And-Launch.ps1` / `admin/Build-Installer.ps1`).
- Flags: `CGO_ENABLED=0 GOOS=windows GOARCH={amd64,arm64} go build -trimpath
  -buildvcs=false -ldflags "-s -w -H=windowsgui -X main.version=0.1.5.2-alpha.11
  -X main.commit=packaged-prebuilt"` (the package's own source-fallback recipe).
- `gofmt` clean; `go vet` clean for linux/amd64, windows/amd64, windows/arm64.
- Executables are not Authenticode-signed and were not built on an approved release
  host.
- The embedded application release is still `0.1.4.5`; only application-source files
  changed (see `app-source/CHANGELOG.md`).
- The v0.1.4.14-alpha.1 executables could not be reproduced bit-for-bit from that
  package's source (the original `main.commit` value is not recorded in the
  executable), so provenance of those older binaries is not independently confirmed.

## Carried forward from v0.1.4.14-alpha.1

### Repair objective (v0.1.4.14-alpha.1)

This release was produced after two live first-boot failures: PostgreSQL never reached healthy, and a later attempt was stopped because the `services` stage emitted no trusted heartbeat for more than 15 minutes. The repair audited the Windows installer, ISO generation, cloud-init/bootstrap script, Docker Compose stack, database entrypoint, Python API/worker, static UI, shell tooling, tests, and package-integrity chain.

## Primary root cause

The database startup command was:

```text
docker compose up -d db
```

It ran directly inside the `services` stage. Docker is allowed to block while it creates, starts, or waits on dependencies. Because this command was not executed through `run_with_heartbeat`, the guest status file and status endpoint stopped updating. The outer Windows watchdog was therefore working as designed when it classified the stage as stale.

The corrected path wraps database creation/startup in a 12-minute command timeout that emits 30-second heartbeats. The subsequent explicit health loop runs for up to approximately nine minutes and also refreshes the heartbeat. Migration/API/worker startup is independently bounded to 15 minutes.

## Database corrections

- TCP health check uses `pg_isready -h 127.0.0.1 -p 5432`.
- Compose variables are escaped as `$$POSTGRES_USER` and `$$POSTGRES_DB` so expansion occurs inside the container.
- First initialization has a startup grace period.
- Role/database provisioning is idempotent and recorded only after completion.
- An interrupted post-`initdb` provisioning run resumes safely.
- A non-empty data directory without `PG_VERSION` is never automatically erased.
- Database container diagnostics are captured before bootstrap exits.
- PostgreSQL receives a 60-second graceful stop window.
- Python database connect and pool waits are bounded.

## Installer reliability corrections

- Long image verification, image loading, source build, DB start, and service startup operations all publish trusted heartbeat updates.
- Large image bundles are read directly from the attached read-only payload rather than copied to the VM.
- Direct status service waits for the configured static address and binds only that address.
- Readiness is exact JSON validation of status, app release, and unique instance ID.
- Canonical image downloads have a two-hour ceiling and a three-minute body-idle timeout.
- HTTP 416 and invalid resume metadata reset a stale partial download instead of making failure permanent.
- VM IP, gateway, DNS, AP/admin CIDRs, reserved Linux users, IANA timezone, and temporary status-port collisions are validated before mutation.
- Generated SSH keys are atomically published and Windows ACL failures are fatal.
- After a VM starts, failures preserve the VM and diagnostics instead of purging the evidence. The installer still detaches secret media, cleans staging, and protects the VM where possible.

## Application hardening

- API request body size is bounded from 1 KiB through 10 MiB.
- CSRF cookie/header comparisons use constant-time comparison.
- Concurrent deployment creation locks target AP rows in stable order, preventing two overlapping writes from passing validation.
- PostgreSQL pool size, overflow, connection setup, and acquisition waits are bounded.
- Application source extraction rejects absolute/traversal paths, NULs, links, devices, duplicate paths, excessive members, excessive member size, and excessive expanded size.
- Extraction does not inherit archive ownership or permissions.
- Containers remain non-root, capability-free, `no-new-privileges`, and read-only where applicable.
- PostgreSQL remains unexposed outside the internal Docker data network.

## Prebuilt delivery

The release supports four levels:

1. exact-source Windows executable;
2. deterministic application payload archive;
3. optional verified Docker image bundle;
4. secure source build.

This package contains levels 1 and 2. A networked Docker release host is required to build level 3 because this audit environment has neither Docker nor registry access. The release script verifies labels, app release, non-root execution, digest locks, and (when available) Trivy results before export.

## Build reproducibility

The application archive and outer operator archive use sorted paths, fixed timestamps, numeric root ownership metadata, and deterministic gzip headers. Package integrity is covered by `SHA256SUMS.txt`; the embedded application is separately covered by `app-source/SOURCE-MANIFEST.sha256`; prebuilt archives also have sidecars.

Windows binaries are compiled with CGO disabled, path trimming, VCS metadata disabled, and explicit version/commit values. They are not Authenticode-signed in this environment.

## Validation boundaries

Static/unit/integration validation can establish source integrity and exercise the mocked installer state machine. It cannot substitute for a native test against the operator’s Proxmox storage, network policy, registry path, Windows security software, or real AP firmware. Those remain acceptance checklist items.
