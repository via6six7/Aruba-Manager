# Aruba Standalone Manager v0.1.4 Release Notes

## Release theme

v0.1.4 converts the v0.1.3 application into a buildable, signed virtual
appliance with API-only Proxmox deployment.

## Added

- Ubuntu 24.04 LTS QCOW2 appliance build pipeline.
- Canonical signed cloud-image verification and exact base-image digest capture.
- Offline, prebuilt OCI image bundle embedded in the appliance.
- Mandatory embedded application and OCI payload checksum validation.
- X.509/RSA signed release manifest covering the QCOW2, host policy, metadata,
  SBOMs, scans and companion artifacts.
- Out-of-band release certificate pin requirement in both deployers.
- Dependency-free Python Proxmox REST client with streamed multipart uploads.
- Native Windows PowerShell Proxmox REST deployer.
- One-time ISO-9660 configuration media generated locally by the deployer.
- Proxmox package admission through `/nodes/{node}/apt/versions`.
- Fail-closed Proxmox VE 9.x policy with reviewed minimum package levels.
- Dedicated Proxmox staging datastore and temporary token automation.
- Pool-, storage-, node- and network-scoped custom roles.
- Automatic staging cleanup, config ISO removal and VM deletion protection.
- First-boot secret generation, TLS bootstrap, OCI load and application health
  verification.
- Hardened SSH, Docker daemon and systemd service settings.
- Security-only unattended Ubuntu updates with explicit reboot review.
- Instance UUID bound to the application health endpoint and deployment proof.
- TLS certificate pin verification before token or upload transmission.
- Signed Proxmox host-policy review expiration and fail-closed enforcement.
- Random temporary-token names, exact-role collision refusal, and no-argument
  token revocation through a non-secret locator.
- RFC1918 management defaults and RFC1918 `/16`-or-narrower AP-management CIDRs.
- Symlink/reparse-point rejection in signing, verification, and deployment.
- Self-hosted signed-appliance GitHub Actions workflow.
- Recovery CLI and detailed build/deployment/security documentation.

## Security changes

- Proxmox passwords and SSH credentials are not accepted by the deployer.
- Token secrets are never read from answer files.
- The temporary token is privilege-separated and expires automatically.
- The release certificate fingerprint inside the bundle is no longer accepted
  as the sole trust anchor.
- Unreviewed Proxmox major versions are blocked.
- Pending updates to core Proxmox packages are blocked by default.
- The appliance no longer builds application containers from the internet on
  first boot; only the embedded, build-scanned OCI bundle is loaded.
- Production signing requires an RSA key of at least 3072 bits.
- Deployment-bundle creation requires the independent release certificate pin;
  it cannot bootstrap trust from the release directory.

## Application content

The embedded Aruba Manager application retains v0.1.3 multi-generation platform
catalog behavior and v0.1.2 safe SSID deployment transactions, while identifying
itself as v0.1.4.

## Known boundaries

- A production QCOW2 requires a Linux build host with Docker, QEMU/libguestfs,
  Trivy, Cosign and outbound repository access during the controlled build.
- Windows deployment received static validation in this packaging environment;
  it still requires acceptance testing on an actual supported Windows host.
- The appliance currently targets x86-64 and Proxmox VE 9.x.
- The signed v0.1.4 Proxmox review window ends after 2026-12-02.
- The first-boot TLS certificate is locally generated unless replaced with an
  enterprise certificate after deployment.
- A clean scan means no disallowed findings were known to the scanner databases
  used at build time; it is not a guarantee against unknown or future defects.
