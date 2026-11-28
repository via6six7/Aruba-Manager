# Aruba Manager v0.1.4 — Native Windows Launcher Fix (2026-11-02)

## What the error meant

`Python GUI unavailable` occurred because the previous desktop launcher required Python 3 with Tkinter or an independently compiled EXE. **The new Windows launch path uses Windows PowerShell 5.1 and WinForms**, which are included on normal supported Windows desktop installations. No Python/Tkinter is needed to open it. Corporate script-execution policy still applies; this kit does not bypass it.

`Signed QCOW2 release folder missing` is an expected **build-stage blocker**, not a failure to find the uploaded source code. The original v0.1.4 ZIP contains source and build tools, but **does not contain a signed bootable appliance**. It cannot be made deployable by renaming a file or disabling the signature check.

## Windows operator steps

1. Extract this archive in full; keep `ArubaManager-Desktop-v0.1.4/` alongside `aruba-manager-v0.1.4-appliance-source/`.
2. Double-click **`ArubaManager-Desktop-v0.1.4/Launch-ArubaManager.cmd`** to open the **native Windows GUI**, even if no signed release exists yet.
3. Use **Verify source hashes** to verify the local source package; this checks integrity against the package's own manifest but is not publisher authentication.
4. Use **How to build QCOW2** to open `docs/BUILD-APPLIANCE.md`. Follow the controlled Ubuntu builder steps below.
5. Once produced, copy the complete **signed** `build/release/` output to the sibling `release/` directory. Do not copy just the QCOW2; manifest, signature, certificate, policy, SBOMs and scan evidence are necessary.
6. Back in the GUI, click **Recheck files**. It checks *presence*, NOT cryptographic validity. When the needed files are present, **Deploy signed release** opens the original PowerShell 7 interactive REST deployer. That deployer carries out full release, host, TLS and credential checks.
7. After successful deployment, immediately revoke the temporary Proxmox API token and complete `docs/ACCEPTANCE-CHECKLIST.md`.

Do not paste temporary tokens or the signing private key into deployment answer files, command lines, or this GUI. Never use production `--allow-unsigned` or `--allow-unscanned`-style bypasses.

## Build the missing signed release (Ubuntu 24.04 x86_64)

On an isolated approved Ubuntu 24.04 LTS builder with at least 8 vCPUs, 16 GB RAM, 120 GB SSD:

```bash
cd aruba-manager-v0.1.4-appliance-source
./packaging/verify-source-manifest.sh
./tests/run-tests.sh
sudo ./appliance/install-build-dependencies.sh
# Install and verify current Trivy and Cosign from vendor-approved signed packages.
# Obtain a release signing key and X.509 certificate through the production signing process.
sudo ./appliance/build-appliance.sh \
  --private-key /secure/release-signing-key.pem \
  --certificate /secure/release-signing-certificate.pem
```

The signing private key must never go into this ZIP or the produced release folder. Then record the signing certificate SHA-256 from a **separate trusted channel**, and verify:

```bash
./signing/verify-release.sh build/release \
  --trusted-certificate-sha256 '<fingerprint-from-separate-trusted-channel>'
```

If the builder reports missing Docker, QEMU/libguestfs, Trivy, Cosign, invalid base-image signing, or scanning/signing failure, **stop and resolve the build prerequisite**. Never fabricate an appliance QCOW2. The `--skip-security-scan` build path is for isolated lab validation only.

## Linux

The Linux launcher in this package remains the original Python 3 + Tkinter GUI, or the original Python REST deployer for headless installations. The missing signed QCOW2 affects Linux deployments exactly as it affects Windows. To install Tkinter on Ubuntu: `sudo apt install python3-tk`.

## Limitations and production boundaries

This patch has not been executed on a Windows desktop or validated against a Proxmox API. The new Windows GUI is a preflight and launch control center, not a compiled EXE and not a substitute for `Deploy-ArubaManager.ps1`. Native PowerShell UI dependencies, PowerShell 7 availability, Windows execution policy, Proxmox connectivity, signed release and physical Aruba AP acceptance must be tested separately. The existing v0.1.4 signed Proxmox host policy review expires after 2026-12-02.
