# Backup, Recovery and Appliance Operations

## Appliance control command

After deployment:

```bash
sudo aruba-managerctl status
sudo aruba-managerctl start
sudo aruba-managerctl stop
sudo aruba-managerctl restart
sudo aruba-managerctl logs
sudo aruba-managerctl logs-all
sudo aruba-managerctl preflight
sudo aruba-managerctl backup
sudo aruba-managerctl doctor
sudo aruba-managerctl url
sudo aruba-managerctl admin-file
sudo aruba-managerctl rotate-bootstrap-secret
```

## Required backup layers

Use both:

1. **Application-level backup** — PostgreSQL dump plus key/config escrow.
2. **Hypervisor-level backup** — complete VM backup or Proxmox Backup Server job.

A VM snapshot is not a substitute for tested application backup and key escrow.

## Application-level backup

Create a database dump:

```bash
sudo aruba-managerctl backup
```

Inspect the application backup script for its exact output path:

```bash
sudo sed -n '1,240p' \
  /opt/aruba-manager/current/scripts/backup-database.sh
```

Create a protected appliance configuration escrow directory:

```bash
sudo install -d -m 700 /root/aruba-manager-escrow
sudo cp -a \
  /opt/aruba-manager/current/secrets \
  /opt/aruba-manager/current/.env \
  /etc/aruba-manager/appliance-release.json \
  /var/lib/aruba-manager/initialized.json \
  /root/aruba-manager-escrow/

sudo tar -C /root \
  --owner=0 --group=0 \
  -czf /root/aruba-manager-escrow-$(date -u +%Y%m%dT%H%M%SZ).tar.gz \
  aruba-manager-escrow
sudo chmod 600 /root/aruba-manager-escrow-*.tar.gz
```

Transfer the encrypted backup through an approved channel and remove temporary
plain copies from the appliance after validation.

At minimum, escrow:

```text
secrets/master_key
secrets/postgres_password
secrets/tls.key
secrets/tls.crt
.env
latest PostgreSQL backup
```

## Proxmox VM backup

Example with a configured Proxmox backup storage:

```bash
vzdump <VMID> \
  --storage <pbs-or-backup-storage> \
  --mode snapshot \
  --compress zstd \
  --notes-template '{{guestname}} {{vmid}} Aruba Manager v0.1.4'
```

Verify the backup exists:

```bash
pvesm list <pbs-or-backup-storage> --vmid <VMID>
```

Schedule regular backups through Datacenter > Backup or the corresponding
Proxmox API/CLI. Keep key escrow in a separate protection domain.

## Restore application data into a healthy appliance

1. Stop management activity and take a current backup.
2. Confirm the replacement appliance release is compatible with the database.
3. Restore the exact application master key and PostgreSQL password.
4. Restore the PostgreSQL dump using the provided script.
5. Run migrations and preflight.
6. Start services and validate decryption of one AP credential and one backup.

Typical commands:

```bash
sudo systemctl stop aruba-manager.service
cd /opt/aruba-manager/current

sudo install -m 600 /secure/restore/master_key secrets/master_key
sudo install -m 600 /secure/restore/postgres_password \
  secrets/postgres_password

sudo ./scripts/restore-database.sh /secure/restore/database-backup.sql.gz
sudo docker compose run --rm migrate
sudo ./scripts/preflight.sh
sudo systemctl start aruba-manager.service
sudo aruba-managerctl doctor
```

Read the restore script before executing; database restore is destructive to the
current application database.

## Restore the entire VM

1. Restore the Proxmox VM backup to an isolated network first.
2. Do not let both original and restored managers reach the same APs.
3. Boot and run:

```bash
sudo aruba-managerctl status
sudo aruba-managerctl doctor
```

4. Verify database consistency and secret decryption.
5. Update DNS or IP only after the original manager is shut down.
6. Confirm scheduled jobs cannot execute twice.

## First-boot recovery

View status:

```bash
sudo systemctl status aruba-manager-firstboot.service
sudo journalctl -u aruba-manager-firstboot.service -b --no-pager
```

Check whether initialization completed:

```bash
sudo cat /var/lib/aruba-manager/initialized.json
```

When the marker is absent and the one-time config ISO is still attached:

```bash
sudo systemctl restart aruba-manager-firstboot.service
```

Do not manually create the marker. It is written only after the application
health endpoint succeeds.

When the config ISO was removed before initialization, rerun the deployer with a
new VMID or deliberately attach a newly generated configuration ISO after a
security review. The ISO contains the application bootstrap password.

## Lost application administrator password

Use the application-supported recovery procedure rather than editing the
database directly. Preserve an audit record. The v0.1.4 appliance includes the
bootstrap secret file only until the administrator has changed the password and
run:

```bash
sudo aruba-managerctl rotate-bootstrap-secret
```

`rotate-bootstrap-secret` replaces the root-only bootstrap secret file after the
GUI password has been changed. It does not rotate the application encryption
master key. Use an application-supported administrator recovery procedure and
preserve an audit record; do not re-enable the original bootstrap password.

## Lost master encryption key

The database remains structurally recoverable, but encrypted AP credentials and
configuration backups cannot be decrypted without the original master key. No
supported bypass exists. Restore the key from escrow or re-onboard the devices
and replace inaccessible encrypted records.

## Security updates and reboot review

The appliance installs Ubuntu security updates automatically but does not reboot
automatically. Review the state during the maintenance window:

```bash
sudo aruba-managerctl doctor
test -e /run/reboot-required && cat /run/reboot-required
systemctl status unattended-upgrades.service --no-pager
```

Create an application backup and a Proxmox VM backup before a required reboot.

## Disk pressure

```bash
sudo aruba-managerctl doctor
sudo docker system df
sudo du -xhd1 /var/lib/docker /opt/aruba-manager /var/lib/aruba-manager
```

Do not run `docker system prune --volumes` on a production appliance. It can
destroy PostgreSQL data. Remove only reviewed, unused image layers after a
verified backup.

## Release rollback

Application rollback requires a compatible database snapshot. Before upgrading:

1. back up PostgreSQL;
2. back up the VM;
3. escrow secrets;
4. record current image IDs and release metadata;
5. verify the rollback procedure in a lab.

A VM-level restore is the preferred v0.1.4 rollback method.
