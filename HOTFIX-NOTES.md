# Aruba Manager Installer v0.1.4.14-alpha.1 — Database and Watchdog Repair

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
