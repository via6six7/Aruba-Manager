# Aruba Manager

Aruba Manager is a self-hosted application for managing Aruba access points. The Windows installer deploys the appliance to Proxmox. The application includes AP inventory, configuration backups, diagnostics, wireless profiles, floor plans and firmware management.

The latest archived installer is **v0.1.5.2-alpha.11**, with application **0.1.4.5**. This Git snapshot includes the RADIUS source, Windows executables and application payload. The separately packaged 44.3 MiB FreeRADIUS image was omitted from the uploaded ZIP. The original package manifests are preserved.

## Install in a staging environment

1. Download the [alpha.11 snapshot](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.11) from the **Code** menu and extract it into a fresh local folder on Windows. Copy `prebuilt/aruba-manager-radius-amd64.tar.gz` from the original full alpha.11 distribution into the same path in the extracted folder. The expected SHA-256 is recorded in the [image checksum file](../prebuilt/aruba-manager-radius-amd64.tar.gz.sha256).
2. Run `Verify-Package.ps1` from the extracted folder. Continue when package verification succeeds.
3. Launch `Launch-ArubaManager-Installer.cmd` and follow the Proxmox wizard. Confirm the displayed TLS fingerprint against your Proxmox host and save the recovery information.
4. Complete the [acceptance checklist](../ACCEPTANCE-CHECKLIST.md) on the staging VM. For an existing appliance, read the [upgrade guide](../app-source/docs/UPGRADE.md) first.

The [installer guide](../README.md) describes the Windows architectures, application payload and first-boot dependencies. The [application guide](../app-source/README.md) covers the appliance itself.

## Explore the project

| Location | Contents |
| --- | --- |
| [Package history](../docs/PACKAGE-HISTORY.md) | Version-by-version changes, links to snapshots, installer variants and standalone patches |
| [Original archive checksums](../docs/ARCHIVES.tsv) | Original filenames and SHA-256 hashes mapped to Git tags |
| [Application changelog](../app-source/CHANGELOG.md) | Feature details and the scope of validation reported by each package |
| [Application source](../app-source/) | Backend, web interface, database migrations, tests and appliance scripts |
| [Installer source](../source/) | Go installer and its embedded interface |
| [Prebuilt payloads](../prebuilt/) | Windows executables and the application archive shipped with the installer |

To review this update, open the [alpha.10 to alpha.11 comparison](https://github.com/via6six7/Aruba-Manager/compare/v0.1.5.2-alpha.10...v0.1.5.2-alpha.11) or run `git diff v0.1.5.2-alpha.10 v0.1.5.2-alpha.11 -- app-source/`.
