# Package history

These tags reconstruct the supplied distribution snapshots. Commit dates record the import. Version order comes from package labels. The lab and corrected installers have separate tags based on the same candidate. The two v0.1.4 patches have independent tags containing the original patch and its instructions.

| Package tag | Change recorded in the distribution |
|---|---|
| [v0.1.5.2-alpha.11](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.11) | Model-specific AP icons on floor plans, a temporary RADIUS test account with a generated password, and installer support for a bundled FreeRADIUS image. The image is omitted from the archived ZIP. |
| [v0.1.5.2-alpha.10](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.10) | Optional hosted FreeRADIUS service and management interface. |
| [v0.1.5.2-alpha.9](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.9) | Heat map updates including interference, height and calibration. |
| [v0.1.5.2-alpha.8](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.8) | Firmware image library and per-AP upgrade workflow. |
| [v0.1.5.2-alpha.7](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.7) | Network settings editing, WPA3 options and cluster handling. |
| [v0.1.5.2-alpha.6](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.6) | Floor-plan upload in site creation and improvements to client and wireless views. |
| [v0.1.5.2-alpha.5](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.5) | Enterprise profile validation against the AP’s authentication servers. |
| [v0.1.5.2-alpha.4](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.4) | Factory-default AP setup and AP-325 wireless profile management. |
| [v0.1.5.2-alpha.2](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.2) | AP-325 console-based corrections to client, network and help views. |
| [v0.1.5.2-alpha.1](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.2-alpha.1) | Scheduled backups, diagnostics, sites and maps, and live AP readings. |
| [v0.1.5.1-alpha.2](https://github.com/via6six7/Aruba-Manager/tree/v0.1.5.1-alpha.2) | Web GUI freeze repair and stricter appliance readiness checks. |
| [v0.1.4.14-alpha.1-corrected](https://github.com/via6six7/Aruba-Manager/tree/v0.1.4.14-alpha.1-corrected) | Corrected variant with reconnect tests and browser regression checks. |
| [v0.1.4.14-alpha.1-lab](https://github.com/via6six7/Aruba-Manager/tree/v0.1.4.14-alpha.1-lab) | Lab variant with Compose secret preparation and acceptance checks. |
| [v0.1.4.14-alpha.1](https://github.com/via6six7/Aruba-Manager/tree/v0.1.4.14-alpha.1) | Outbound proxy and corporate CA support during installation. |
| [v0.1.4.13-alpha.1](https://github.com/via6six7/Aruba-Manager/tree/v0.1.4.13-alpha.1) | Bootstrap installer with the database first-boot repair. |
| [patch/v0.1.4-runtime-hardening](https://github.com/via6six7/Aruba-Manager/tree/patch/v0.1.4-runtime-hardening) | Standalone patch to remove pip from the runtime image. |
| [patch/v0.1.4-builder-dependencies](https://github.com/via6six7/Aruba-Manager/tree/patch/v0.1.4-builder-dependencies) | Standalone patch for missing test dependencies in the appliance build. |
| [v0.1.4-windows-gui-fix](https://github.com/via6six7/Aruba-Manager/tree/v0.1.4-windows-gui-fix) | Desktop launcher for Windows and Linux alongside the appliance source. |

The next available snapshot after alpha.2 was alpha.4. No standalone v0.1.5.2-alpha.3 was supplied.

The alpha.11 row in the archive index identifies the reduced ZIP. All 298 available entries in its top-level package checksum list matched. The only absent entry was `prebuilt/aruba-manager-radius-amd64.tar.gz`. To reproduce the full file set, restore the image from the original alpha.11 distribution and verify it against its included SHA-256 sidecar. Both source manifests matched in full.

See the [archive checksums](ARCHIVES.tsv) for original filenames and SHA-256 hashes. Matching ZIP and tar.gz distributions were compared file by file. Tags retain package file contents, including shipped executables and manifests. A single enclosing distribution directory was removed where present. Git omits empty directories.
