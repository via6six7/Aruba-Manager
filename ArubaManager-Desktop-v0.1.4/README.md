> **Windows launcher update (2026-11-02):** Windows now opens a built-in PowerShell/WinForms control center without Python. Read [README-FIX.md](README-FIX.md) first. The older Windows/Tkinter fallback description below is retained as historical background and is superseded by the fix. A separately built and signed QCOW2 is still required.

# Aruba Manager v0.1.4 — Windows / Linux Secure Desktop Deployer

**Purpose:** Provide a practical one-click administrator GUI around the **unchanged original Proxmox REST deployment engine**. This sidecar is **not** the signed QCOW2, the Aruba Manager web server, or a substitute for the original signed release's checks. This source-only launcher is **not a prebuilt Windows EXE**.

## Intended directory layout

Extract the provided combined bundle **without editing the verified source files**:

```text
ArubaManager-Desktop-Package/
├── ArubaManager-Desktop-v0.1.4/
│   ├── Launch-ArubaManager.cmd       Windows double-click (GUI with Python; otherwise PowerShell 7 console)
│   ├── start-aruba-manager.sh        Linux launcher
│   ├── install-linux-menu-shortcut.sh
│   ├── app.py / core.py             GUI / non-secret profile validation
│   ├── build/                      Optional native single-file binary builders
│   └── site/deployment.json        Created locally; NOT distributed, NOT in verified source
├── aruba-manager-v0.1.4-appliance-source/  exact original source tree
└── release/                        **YOU MUST PROVIDE SIGNED RELEASE ARTIFACTS**
    ├── release-manifest.json
    ├── release-manifest.sig
    ├── release-signing-certificate.pem
    ├── proxmox-host-policy.json
    ├── aruba-manager-v0.1.4-amd64.qcow2
    └── ... signed build evidence / SBOM / scans / OCI data
```

The uploaded source ZIP does NOT contain a production QCOW2 or an independently trusted signing identity. No network devices or VM will be deployed until a separate signed appliance release is supplied.

## One-time Proxmox administrator preparation

1. Use a dedicated Proxmox VE 9.x node, approved VM storage, bridge/VLAN, and management IP.
2. Complete the existing `docs/DEPLOY-PROXMOX-REST.md` prerequisites and host maintenance/reboot as approved.
3. On the Proxmox node, run the **original** `proxmox/create-staging-storage.sh` and `proxmox/create-temporary-token.sh`. The latter creates a scoped, two-hour API token; enter the Token **ID** in the GUI and the secret only in the masked field.
4. Separately obtain the release-signing certificate SHA-256 from the release owner, PKI portal, or approved change record. Never use the copy shipped alongside the image as the sole source of trust.
5. For Proxmox TLS, either configure a CA-trusted API certificate or independently verify its leaf certificate SHA-256 and enter it in the Proxmox tab. Never bypass TLS identity checking.

## Windows

**Double-click `Launch-ArubaManager.cmd`.** On a workstation with Python 3 + Tkinter, this starts the desktop GUI. Once `build/Build-Windows-EXE.ps1` has been run on Windows with an audited PyInstaller, the launcher automatically uses `ArubaManager-Deploy.exe` instead (no GUI Python installation necessary). The EXE is a launcher; the original Windows PowerShell deployment engine remains external and requires PowerShell 7.

When no Python GUI or EXE is present, the same `.cmd` launches the original **PowerShell 7 interactive REST deployer** after verifying the original source checksum manifest. In this fallback mode, `release` must be alongside the original source folder as shown above, and site settings can be entered interactively if the profile does not exist.

**Build the EXE:** On a trusted Windows build machine, install verified, policy-approved versions of Python, PyInstaller, and PowerShell 7. Then run:

```powershell
pwsh -NoProfile -File .\build\Build-Windows-EXE.ps1
```

Review the resulting EXE's SHA-256. **Authenticode-sign it**, run security scanning, test in a Windows VM, and publish it through a trusted release channel. Do not ship an unsigned self-extracting binary as an enterprise-approved installer.

## Linux

Use a desktop with Python 3 and Tkinter (`python3-tk` on Ubuntu/Debian).

```bash
chmod 750 ./start-aruba-manager.sh ./install-linux-menu-shortcut.sh
./start-aruba-manager.sh
# Optional menu item; user-local, no sudo required:
./install-linux-menu-shortcut.sh
```

Optionally build `ArubaManager-Deploy` on a trusted Linux builder with an audited PyInstaller:

```bash
./build/build-linux-binary.sh
```

The Linux backend still uses system Python 3 and the original Python standard-library deployer; the GUI is only the user-friendly wrapper. A headless operator can use `python3 deployer/linux/deploy_appliance.py` directly.

## Wizard steps

1. Select the untouched original source directory and separately built **signed** `release` directory.
2. Enter the independently verified release certificate fingerprint and acknowledge the independent trust check.
3. Enter Proxmox API host, scoped temporary token ID, datastore, node, bridge and VLAN.
4. Enter management IP, gateway, DNS, FQDN, approved AP networks, SSH public key and VM resources.
5. Enter the short-lived token secret *only* in the masked field and approve the confirmation. The original deployer performs signing, image checksum, TLS, and Proxmox signed host-policy enforcement before VM creation.
6. Keep the GUI open until the deployment returns success/failure. The one-time bootstrap administrator password may appear in the output pane and is **not written to a log by this launcher**.

Non-secret site settings are saved under `ArubaManager-Desktop-v0.1.4/site/deployment.json`, outside the verified source and signed release. No credentials, bootstrap password, or trusted release certificate pin are stored in that file. The GUI verifies the original 144-entry checksum manifest before handing a token to the original deployer; this check detects modifications but does **not** independently authenticate publisher identity.

## Immediately after success

On the Proxmox node **revoke the exact temporary token immediately**:

```bash
sudo ./proxmox/revoke-temporary-token.sh
```

Then confirm that the config ISO is detached/deleted, staging is cleaned, VM protection is enabled, initial GUI password has been changed, bootstrap secret rotated, enterprise TLS configured, management ingress restricted, and both PostgreSQL/master-key + VM backups are tested. Test a real Instant AOS-8 AP canary and rollback before production approval. AOS 10 local write operations remain blocked by the application.

## Production acceptance limitations

- The supplied ZIP is **source only**. This pack does not contain or pretend to validate a bootable signed QCOW2.
- This environment cannot build or run a Windows PE executable, run PowerShell, test the GUI under a graphical desktop, connect to Proxmox, or perform physical Aruba AP acceptance tests.
- Local GUI validations are **not** a substitute for the original deployment engine's security gates.
- The v0.1.4 Proxmox host-admission review expires after **2026-12-02**. Never use the expiry override as a routine production workaround. Refresh and re-sign the policy/release.
- Site profiles are non-secret but contain network topology; store them in an approved access-controlled directory. The token secret is transferred to the child process through its environment, as the existing deployer requires; use a trusted endpoint and revoke promptly.
- This is an administrator-operated initial deployment. A zero-touch, multi-customer installation flow would require a separate reviewed onboarding and identity design.

## Verification without deploying

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile app.py core.py
bash ../aruba-manager-v0.1.4-appliance-source/packaging/verify-source-manifest.sh
```

Read `REVIEW.md` for security findings and architectural recommendations.
