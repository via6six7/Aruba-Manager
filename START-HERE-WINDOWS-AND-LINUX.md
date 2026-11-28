# Aruba Standalone Manager v0.1.4 — corrected launch package

## Windows: one click (no Python)

Double-click `ArubaManager-Desktop-v0.1.4/Launch-ArubaManager.cmd`. The native Windows GUI opens even when you have not built the QCOW2. Click **How to build QCOW2** if it reports BUILD REQUIRED. Once the signed release exists, use **Browse** to point to the full `build/release` directory, then **Deploy signed release**. The actual deployer needs PowerShell 7, a trustworthy externally verified signing certificate pin, and a restricted short-lived PVE token.

## Linux

Run `ArubaManager-Desktop-v0.1.4/start-aruba-manager.sh` on a graphical Linux workstation with `python3-tk`, or use `aruba-manager-v0.1.4-appliance-source/deployer/linux/deploy_appliance.py` in headless mode after building the signed release.

## Mandatory build step

The uploaded source ZIP is source-only. **No signed appliance QCOW2 is present.** Use `aruba-manager-v0.1.4-appliance-source/docs/BUILD-APPLIANCE.md` on a controlled Ubuntu 24.04 builder with production signing materials to create a scanned, signed release. Refer to `ArubaManager-Desktop-v0.1.4/README-FIX.md` for a precise procedure. Never bypass release authentication.

**Important:** Windows GUI code has not been run on Windows in this environment. The Proxmox and Aruba acceptance tests are not complete.
