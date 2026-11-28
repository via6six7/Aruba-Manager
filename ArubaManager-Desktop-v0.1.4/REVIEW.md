# Source-based review: Aruba Standalone Manager v0.1.4

## Confirmed in the uploaded ZIP

- Manifest verified against 144 original source files (checksums detect local changes but do not prove origin without a separately trusted publisher identity).
- Original repository contains a FastAPI static-web application, PostgreSQL database, `worker`, `migrate` service, and Aruba SSH/REST adapters.
- The deployment engine verifies a signed QCOW2 release, an independently provided signing-certificate SHA-256, an exact Proxmox TLS identity, and a signed minimum-package and policy-review window.
- The engine uses a short-lived privilege-separated token, one-time config ISO, instance-bound health check, and image/ISO staging cleanup.
- Reviewed application logic includes identity-first AP onboarding, encrypted credentials/backups, canary/wave changes, and rollback. Structured Instant AOS-8 writes are limited by compatibility eligibility and actual capability; AOS 10 local writes are blocked.

## Found during integration

1. **Windows default release path mismatch:** the Windows deployer default computes `(Split-Path $ScriptRoot -Parent)/release`, which points inside `deployer/` when script is in `deployer/windows/`. The docs place release at the source repository root. Our launcher **always passes `-Bundle`** explicitly and does not mutate the verified source.
2. **Executable file permissions:** ZIP entries recorded executable mode, but a generic ZIP extraction tool can lose POSIX mode. Use an extractor that preserves modes (or selectively restore known `.sh` permissions) on Linux.
3. **Original source is not the appliance:** no completed signed QCOW2 was uploaded. Do not treat test coverage as hardware/runtime acceptance.
4. **Deployment-time token:** temporary token creation is still a Proxmox admin action. Packaging it inside the workstation GUI would require greater host-side privileges; keep this boundary.
5. **TLS and secrets:** initial GUI TLS is bootstrap-only. Replace with a trusted enterprise certificate. Escrow the application encryption master key separate from PostgreSQL backups.
6. **Policy expiry:** signed v0.1.4 host review ends 2026-12-02; a new reviewed signed release is required thereafter.

## Recommended next development increment

- Build and boot-test the signed appliance on the dedicated Ubuntu 24.04 builder, then execute the full `docs/ACCEPTANCE-CHECKLIST.md` on a lab Proxmox VE 9.x node and physical Aruba Instant APs.
- Produce/validate Windows EXE on a hardened Windows build runner; Authenticode-sign it and test on a representative enterprise workstation.
- Standardize TLS enrollment (enterprise CA/ACME, appropriate challenge mechanism), MFA policy, ingress firewall enforcement, signed updates, and reliable backup restore.
- Add a first-party appliance lifecycle updater with transaction-safe database migrations and rollback, separate from the workstation installer.

## Local testing boundary

The original source manifest check passed for 144 files. The original appliance test suite's 19 unit tests, application migration tests, and 58 application tests passed. The complete shell driver did not reach its last line during a timed run in this sandbox; therefore it should not be marked end-to-end passing. The sidecar GUI validation unit tests passed. Windows execution, native EXE build, Linux GUI rendering, actual appliance creation and Aruba hardware tests remain untested.
