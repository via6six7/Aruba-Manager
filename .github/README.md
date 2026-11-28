# Aruba Manager

Aruba Manager is a self-hosted application for managing Aruba access points. The Windows installer deploys the appliance to Proxmox. The application includes AP inventory, configuration backups, diagnostics, wireless profiles, floor plans and firmware management.

The latest archived installer is **v0.1.5.2-alpha.10**. It packages application **0.1.4.5**. Use installer tags to compare distributions because several installer updates share the same application version.

## Install in a staging environment

1. Open the [alpha.10 snapshot](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.10) and download its ZIP from the **Code** menu. Extract it into a fresh local folder on Windows.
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

To review what changed between two packages, use GitHub’s [alpha.9 to alpha.10 comparison](https://github.com/via6six7/Aruba-Manager/compare/v0.1.5.2-alpha.9...v0.1.5.2-alpha.10) or run `git diff v0.1.5.2-alpha.9 v0.1.5.2-alpha.10 -- app-source/`.
