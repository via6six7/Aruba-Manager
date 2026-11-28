# Production Acceptance Checklist — v0.1.4

Record the evidence for every item. A checkbox without a log, digest, screenshot
or change-ticket reference is not sufficient for production approval.

## Release provenance

- [ ] Source archive SHA-256 verified.
- [ ] `SOURCE-MANIFEST.sha256` verified.
- [ ] Source commit/tag recorded.
- [ ] Application and appliance tests passed.
- [ ] Ubuntu base-image signature verified.
- [ ] Ubuntu base-image SHA-256 recorded.
- [ ] Container base-image digests recorded.
- [ ] Cosign verification passed for supported signed base images.
- [ ] Source/IaC/secret scans passed.
- [ ] Container image scans passed.
- [ ] Final appliance rootfs scan passed.
- [ ] CISA KEV comparison passed.
- [ ] CycloneDX SBOM archived.
- [ ] Release manifest signature verified.
- [ ] Release tree contains no symbolic-link/reparse artifacts.
- [ ] Release certificate pin obtained through an independent channel.
- [ ] QCOW2 digest and size recorded.
- [ ] Signing certificate subject, serial and validity recorded.
- [ ] No release signing private key is present in the release package.

## Proxmox host

- [ ] Target is Proxmox VE 9.x.
- [ ] `apt update` and `apt full-upgrade` completed.
- [ ] Required reboot completed.
- [ ] `pve-manager` meets signed policy minimum.
- [ ] `qemu-server` meets signed policy minimum.
- [ ] `pve-qemu-kvm` meets signed policy minimum.
- [ ] No protected core package has a pending update.
- [ ] Running and installed `pve-manager` versions match.
- [ ] Target node has sufficient CPU, RAM and storage.
- [ ] Resource pool exists and is dedicated.
- [ ] Staging datastore contains no unrelated content.
- [ ] VM datastore is approved and protected by backup policy.
- [ ] Bridge/VLAN is correct.
- [ ] Proxmox TLS certificate or CA trust is independently verified.

## Temporary token

- [ ] Token has privilege separation enabled.
- [ ] Random token ID printed by the helper matches the answer file.
- [ ] Token expiration is no more than the approved deployment window.
- [ ] User and token effective permissions were reviewed.
- [ ] VM role is scoped to the Aruba Manager pool.
- [ ] staging role is scoped only to dedicated staging storage.
- [ ] destination storage role is scoped only to selected VM storage.
- [ ] network permission is scoped to approved bridge/VNet where possible.
- [ ] node permission contains only audit capability.
- [ ] token secret was not written to an answer file or ticket.
- [ ] token was revoked immediately after deployment.
- [ ] backing user was disabled or removed after review.

## Deployment

- [ ] Deployer verified external release certificate pin.
- [ ] Deployer verified signed manifest and host policy.
- [ ] Host admission check passed without override.
- [ ] VM was created in the correct resource pool.
- [ ] vCPU, memory and disk match approved sizing.
- [ ] static IP, gateway, DNS and VLAN are correct.
- [ ] expected SSH public key is installed.
- [ ] root and password SSH login are disabled.
- [ ] Health response matched status, v0.1.4, and the generated instance UUID.
- [ ] First-boot service completed once.
- [ ] One-time configuration ISO was detached.
- [ ] One-time configuration ISO was deleted from staging.
- [ ] Imported QCOW2 was deleted from staging.
- [ ] Proxmox VM deletion protection is enabled.
- [ ] Security-only unattended updates are enabled and automatic reboot is disabled.
- [ ] Reboot-required monitoring/maintenance owner is assigned.
- [ ] no token secret or bootstrap password appears in logs.

## Application

- [ ] GUI reachable only from approved management networks.
- [ ] one-time administrator password changed immediately.
- [ ] bootstrap secret file rotated.
- [ ] enterprise TLS certificate installed or exception documented.
- [ ] MFA configured where available.
- [ ] application preflight passes.
- [ ] database, API and worker containers healthy.
- [ ] platform catalog reports expected version and model count.
- [ ] audit logging records administrator events.
- [ ] session timeout and RBAC reviewed.

## Aruba acceptance

- [ ] One laboratory AP onboarded through identity-first workflow.
- [ ] TLS certificate and SSH host key manually verified.
- [ ] Model, serial, firmware, radios and WLAN inventory correct.
- [ ] Encrypted configuration backup created.
- [ ] Backup can be decrypted after service restart.
- [ ] Low-risk test SSID preview is accurate.
- [ ] One-AP canary deployment succeeds.
- [ ] Post-change verification succeeds.
- [ ] Controlled failure stops later waves.
- [ ] Automatic rollback restores the original state.
- [ ] Manual rollback is drift-protected and idempotent.
- [ ] AP-515 or another unlisted-in-old-release model requires no code change.
- [ ] 6 GHz/WPA3 settings remain blocked where not implemented.
- [ ] AOS 10 device is detected and blocked from local Instant writes.

## Backup and recovery

- [ ] PostgreSQL backup created.
- [ ] Master encryption key escrowed separately.
- [ ] PostgreSQL password and TLS material escrowed securely.
- [ ] Proxmox VM backup completed.
- [ ] Backup appears in the approved datastore/PBS.
- [ ] Restore tested on an isolated network.
- [ ] Restored database decrypts stored AP credentials and backups.
- [ ] Recovery runbook stored with the service record.
- [ ] Recovery time and recovery point objectives approved.

## Security operations

- [ ] SBOM and scanner reports are retained.
- [ ] Vulnerability database timestamps are recorded.
- [ ] Signed Proxmox policy review expiration (2026-12-02 for v0.1.4) is tracked.
- [ ] Monthly advisory review owner assigned.
- [ ] Aruba firmware advisory review owner assigned.
- [ ] Proxmox and Ubuntu patch windows scheduled.
- [ ] SIEM/syslog integration tested where required.
- [ ] Firewall rules reviewed and evidence retained.
- [ ] Support bundle process verified to redact secrets.

## Approval

```text
Release digest:
QCOW2 digest:
Signing certificate fingerprint:
Proxmox node/version:
VMID:
Change ticket:
Security reviewer:
Network reviewer:
Operations reviewer:
Approval date:
Next review date:
```
