# Aruba Standalone Manager Installer v0.1.5.2-alpha.11

## What is new in this package

This package keeps everything in v0.1.5.1-alpha.2 (including the web GUI freeze fix and the stricter install acceptance) and
adds, in the application (release 0.1.4.5; the number is pinned by the installer binaries and is unchanged):

- scheduled backups with change history (baseline / unchanged / manager / external), a readable diff with secrets masked, and
  encrypted off-host copies (SFTP with a pinned host key, or a mounted folder);
- identity facts read from real AP output (model from `show version`, managed-via, cluster role, AP class, reboot cause);
- **Diagnostics**: per-AP health findings and on-demand support bundles (`show tech-support`), stored encrypted;
- **Sites & Maps**: floor plans, scale, walls, RF zones, and a *predicted* (not measured) heat map;
- **Security**, **Network Services** and **Guests & Clients**: read-only views, with live readings from the AP;
- a searchable **Help & CLI guide** that labels every entry by how well it is verified.

Since v0.1.5.2-alpha.5 (use this package instead): Add site takes the floor plan in the same window, Guests & Clients is visual by default, every wireless
option has a one-line explanation, and Access Points has an SSH action.

Since v0.1.5.2-alpha.4: a WPA2-Enterprise profile naming an authentication server the AP does not define is refused (alpha.4 deployed it
and reported success), and administrators can show a stored device password on the Credentials page (audited).

Since v0.1.5.2-alpha.3: a factory-default AP can be set up from the trust dialog (new random management password, kept
encrypted per AP), and an AP-325 on AOS 10.4.1.10 or 10.4.1.9 that is not set up in Central can be changed from here (SSID profiles with canary, verify and
rollback), tested on one real AP of each release. The AP-315 is not covered yet.

Since v0.1.5.2-alpha.2: SSH and SFTP connections to port 22 now trust the host key you approved (before, the
pinned entry never matched on the default port, so an AOS 10 AP could not be discovered). Found on a real AP-325 through a Proxmox install.

Since v0.1.5.2-alpha.1: behaviour found wrong when the pages were checked against a real AP-325 over its
serial console is fixed (a client table showing two bogus clients, a factory SSID listed as a guest network, a snapshot command the AP
refuses), and 34 Help entries are now labelled "seen on your AP". See `app-source/CHANGELOG.md`.

Five database migrations (0004 to 0008) run automatically. See `app-source/RELEASE-NOTES.md` for what is and is not validated
and `app-source/docs/UPGRADE.md` before upgrading an existing VM. The installer itself is unchanged apart from its version
label and rebuilt binaries.

## Status

This package is a **production-candidate alpha**, not a production certification. It contains the guided Windows/Proxmox installer and Aruba Standalone Manager application v0.1.4.5. Use a fresh staging VM first, complete the acceptance checklist, and apply the organization’s Authenticode signature before broad distribution.

The v0.1.4.13 repair pass addresses the observed first-boot database failure and the later 15-minute heartbeat watchdog failure.

## What is prebuilt

The package uses the fastest verified option available in this order:

1. A packaged Windows installer executable matching the exact packaged source.
2. A deterministic, SHA-256-verified application payload archive.
3. An optional, SHA-256-verified `docker save` image bundle when a release engineer adds one.
4. A secure source-build fallback.

Packaged Windows executables are provided for AMD64 and ARM64. The launcher recomputes a source fingerprint before running either binary. A stale or modified binary is never used silently.

The application payload archive avoids recompressing the complete application tree for every deployment. It does **not** eliminate the Linux container build by itself. A release engineer can create `prebuilt/aruba-manager-images-amd64.tar.gz` with `app-source/scripts/build-prebuilt-images.sh`; when present with its matching sidecar, first boot loads and verifies those images instead of accessing the container registries or Python package index.

A pinned Ubuntu cloud image can also be placed under `prebuilt/` using the exact filename and checksum defined in `source/main.go`. It is intentionally not included in this package because this audit environment had no network access to retrieve and independently verify it.

## Normal operator procedure

1. Extract the complete archive to a new local folder. Do not run it from a compressed-folder preview.
2. Run `Verify-Package.ps1`.
3. Double-click `Launch-ArubaManager-Installer.cmd`.
4. Confirm the displayed Proxmox TLS certificate fingerprint out of band.
5. Complete the seven guided pages.
6. Save the recovery note as soon as the unique credentials appear.
7. Keep the installer and Standard VGA console open through first boot.
8. After success, sign in and replace the one-time application password.

The launcher prefers the packaged executable. If it is missing or does not match the packaged source, AMD64 Windows can download the checksum-pinned Go toolchain, run `go test` and `go vet`, and rebuild locally. ARM64 requires the matching packaged executable.

## First-boot sequence

The guest performs a bounded, observable sequence:

- starts an instance-bound status endpoint on the configured static VM address;
- installs required Ubuntu and Docker packages;
- validates and extracts the application payload without accepting links, devices, traversal paths, duplicates, oversized files, or unsafe ownership/modes;
- loads a verified image bundle when supplied, otherwise resolves immutable base-image digests and builds from verified source;
- configures secrets, TLS, Docker networks, systemd, and the DOCKER-USER ingress policy;
- starts PostgreSQL under a heartbeat-emitting timeout;
- waits for PostgreSQL health with periodic trusted status updates;
- runs migrations once and starts API/worker services;
- accepts readiness only when status, application version, and unique deployment instance ID all match.

Potentially long operations have individual timeouts and refresh the status heartbeat every 30 seconds. The Windows watchdog still treats more than 15 minutes without a trusted update as a failure, but deterministic Docker and database operations no longer run outside the heartbeat wrapper.

## Database startup repair

PostgreSQL health is tested over TCP on `127.0.0.1:5432` using variables expanded inside the container. Initialization has a grace period and an idempotent provisioning marker. An interruption after `initdb` but before role/database creation resumes provisioning instead of erasing the volume.

A non-empty data directory with no `PG_VERSION` is never deleted automatically. This fail-closed behavior preserves evidence and prevents silent data loss.

If the database cannot become healthy, the bootstrap log now includes container state, Docker health output, timestamped database logs, disk/inode usage, memory state, and relevant systemd/Docker status.

## Failure handling

Before a VM has started, an incomplete VM is cleaned up automatically.

After first boot has started, the installer preserves the VM for diagnostics instead of deleting the evidence named by the error message. It attempts to:

- detach the one-time bootstrap ISO;
- enable Proxmox deletion protection;
- remove staged Proxmox upload artifacts;
- close and erase the ephemeral Proxmox administrator session.

A preservation failure is reported explicitly. Do not delete a failed VM until logs and the recovery note have been collected.

Important diagnostics in the Standard VGA console:

```bash
sudo cloud-init status --long
sudo cat /var/lib/aruba-manager-installer/status.json
sudo tail -n 300 /var/log/aruba-manager-bootstrap.log
sudo tail -n 300 /var/log/cloud-init-output.log
sudo journalctl -u cloud-final -b --no-pager
cd /opt/aruba-manager && sudo docker compose ps -a
cd /opt/aruba-manager && sudo docker compose logs --no-color --timestamps --tail=300
```

## Security model

- No shared default credentials.
- Unique application, Linux console, PostgreSQL, bootstrap, status-channel, and encryption secrets per deployment.
- SSH password login and direct root login disabled.
- Bootstrap media detached after success and after post-start failure when Proxmox permits it.
- Proxmox ticket and CSRF material retained only in process memory and erased after use.
- No Proxmox user, API token, role, ACL, or registered tag is created.
- Exact package and application manifests; extra packaged files are rejected.
- TLS fingerprint confirmation before Proxmox authorization.
- Application containers run non-root, drop all capabilities, use `no-new-privileges`, and use read-only filesystems where supported.
- PostgreSQL is not published to the host and is reachable only on the internal data network.
- The API’s published port is gated in `DOCKER-USER` before the application stack starts.
- Request bodies, database connection acquisition, device connections, commands, downloads, builds, and service startup are bounded.
- AP configuration deployments are serialized with database row locks to prevent overlapping writes to the same AP.
- CSRF comparisons are constant-time.

The self-signed appliance certificate is suitable only for initial staging. Replace it with an enterprise certificate before production use.

## Proxmox requirements

The account needs ordinary permissions for the selected pool, datastore, VM, node, and bridge operations. The installer does not require `Sys.Modify` merely to create installer-specific roles because it creates none.

The staging datastore must be an active directory datastore supporting both `import` and `iso`. The destination datastore must support `images`. The installer validates capacity, bridge existence, VM ID availability, and upload content types before mutation.

## Network dependencies

With no packaged Ubuntu image or container image bundle, the Windows staging host needs HTTPS access to Canonical for the pinned Ubuntu image, and the new VM needs HTTPS access to Ubuntu repositories, Docker’s signed APT repository, Chainguard registries, and the Python package index.

With a verified Ubuntu image and verified image bundle added by a release engineer, first boot still installs host packages unless the base image already contains them, but it avoids the container-registry and Python-package build path.

The installer also needs Proxmox API access on TCP 8006 and temporary access to the VM’s randomized status port plus the configured HTTPS application port. The temporary status port is removed from the host firewall after readiness.

## Release engineering

Useful scripts:

```text
Verify-Package.ps1
admin/Build-Installer.ps1
admin/Sign-Installer.ps1
app-source/scripts/build-prebuilt-images.sh
app-source/scripts/verify-runtime-images.sh
app-source/scripts/security-scan.sh
app-source/scripts/verify.sh
```

`build-prebuilt-images.sh` is intentionally fail-closed: it requires immutable base-image locks, verifies runtime labels/non-root users, and can require Trivy before exporting a bundle. Build and sign release artifacts only on an approved, networked release host.

## Validation performed in this audit environment

- Installer `go test ./...`: passed.
- Installer `go vet ./...`: passed.
- Application migrations 0001 through 0003 against a clean test database: passed.
- Application Python tests: passed.
- Shell and JavaScript syntax validation: passed.
- Embedded application source manifest verification: passed.
- Deterministic archive and package checksum verification: passed.

A native Proxmox/Docker first boot, live Aruba AP canary, Windows Defender/EDR behavior, Authenticode signing, and backup/restore drill require the target environments and remain acceptance gates.
