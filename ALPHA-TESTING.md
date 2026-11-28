# Aruba Manager Alpha Test Guide

## Alpha objective

The first Alpha milestone is complete only when a fresh Windows-guided Proxmox deployment reaches the Aruba Manager `/readyz` endpoint and the operator can sign in with the generated one-time credential.

## Recommended VM profile

- 4 vCPU minimum
- 8 GB RAM minimum
- 64 GB disk minimum
- SSD-backed Proxmox storage preferred
- Unrestricted outbound DNS and HTTPS during first boot

## Record for every test

- Installer version
- Proxmox VE version
- Node CPU model
- VM datastore type
- VM vCPU/RAM/disk
- Internet download rate from the VM network
- Start time
- Time entering each named first-boot stage
- Completion or failure time

## Alpha acceptance sequence

Run at least one install with the packaged Windows executable and one with the optional verified container image bundle before claiming the accelerated path is accepted. Also force one post-start database failure and confirm the VM, status JSON, and logs are retained while the bootstrap ISO is detached.


1. Complete a fresh deployment.
2. Save the recovery note.
3. Confirm `/healthz` and `/readyz`.
4. Sign in and change the one-time application password.
5. Import one nonproduction Aruba Instant AP.
6. Approve its TLS/SSH identity.
7. Create an encrypted configuration backup.
8. Create a low-risk test SSID profile.
9. Preview the target diff.
10. Deploy to one canary AP.
11. Verify the WLAN and application audit record.
12. Exercise manual rollback.
13. Reboot the VM and verify the stack returns automatically.
14. Back up and restore the PostgreSQL volume and encryption key in a lab copy.

## Failure evidence

Before deleting a failed VM, save:

```bash
sudo cloud-init status --long
sudo cat /var/lib/aruba-manager-installer/status.json
sudo tail -n 300 /var/log/aruba-manager-bootstrap.log
sudo tail -n 300 /var/log/cloud-init-output.log
sudo journalctl -u cloud-final -b --no-pager
sudo systemctl status qemu-guest-agent --no-pager
cd /opt/aruba-manager && sudo docker compose ps -a
cd /opt/aruba-manager && sudo docker compose logs --tail=300 db migrate api worker
```

Do not include private SSH keys, application passwords, AP credentials, TLS private keys, database secret files, or the encryption master key in a shared support bundle.

## Beta promotion gate

Promote to Beta only after:

- three consecutive clean installs on at least two Proxmox nodes;
- one install on both local and shared storage;
- successful reboot recovery;
- successful backup/restore;
- successful AP onboarding, backup, canary deployment, verification, and rollback;
- no unresolved HIGH/CRITICAL image findings or CISA KEV matches at the approved build date;
- organization-signed Windows installer acceptance through Defender/EDR.
