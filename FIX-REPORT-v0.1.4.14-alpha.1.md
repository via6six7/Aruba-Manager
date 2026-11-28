# v0.1.4.14-alpha.1 — first-boot regression repair

## Observed failure

Live Proxmox bootstrap v0.1.4.13-alpha.1 reached Docker image build but
PostgreSQL restarted with `missing admin password secret`. The installer then
failed the trusted heartbeat after more than 15 minutes. The prior tests
verified secret **existence/mode**, but not file-backed Docker Compose **UID
readability** as its non-root processes. This was a release-blocking gap.

## Root cause and correction

Compose's file-backed secrets use bind mounts (file ownership is preserved).
The installer originally generated `root:root`, mode `0600` files; containers
run `65532:65532`. Changed the first-boot preparation to chown exactly the
six files to `65532:65532` while retaining `0600`, and to lock the directory
`root:root` `0700`. `.env` stays `root:root` `0600`. A preflight gate rejects
insecure or incorrectly owned files. Bootstrap password rotations restore
ownership. Guest bootstrap now performs real in-container DB and migration
secret reads before attempting PostgreSQL initialization, and fails fast.

## Verification limits

Build/test, source manifests, ZIP, both PE binaries, and Unix permission
simulation are testable in this authoring environment. A real Windows GUI,
Docker Compose daemon/Chainguard container boot, Proxmox ISO/cloud-init,
PostgreSQL initialization and first login require integration acceptance on
a target lab. This is an **alpha test package**, not certified production.

## Required lab acceptance

1. New VM, fresh data volume and unused IP: execute installer.
2. Watch `Non-root container secret ownership preparation`, both mounted-
   secret preflights, healthy database, migration, API, worker, and `/readyz`.
3. Confirm generated admin password rotates on initial login, console/SSH
   recovery, isolated AP access, firewall, backup/restore, and installer
   failure cleanup. Do not delete diagnostic VM on failed install.
4. Never reuse previous production credentials, and keep the host isolated
   until vulnerability and signing gates have passed.

## Pre-delivery engineering accountability

The previous release was not tested with the actual non-root PostgreSQL image.
The tests verified internal functions and file existence without validating
the contract between Unix file ownership, Docker bind mounts, and container UID.
The missing platform catalog directory was also not enforced by the source
archive tests. Both defects could survive green tests and block or impair a
real installation. Future releases must pass clean-image Docker Compose
secret probes, database initialization, Proxmox boot, first login, and
rollback/backup exercises before they are called production-ready.
