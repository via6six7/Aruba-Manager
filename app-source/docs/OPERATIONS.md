# Operations runbook

## Service status

```bash
docker compose ps
```

## Logs

```bash
docker compose logs --tail=200 db migrate api worker
docker compose logs -f --tail=200 api worker
```

## Health endpoints

```bash
curl --fail --show-error --silent \
  https://aruba-manager.example.net:8443/healthz
curl --fail --show-error --silent \
  https://aruba-manager.example.net:8443/readyz
```

## Safe restart

```bash
docker compose restart api worker
```

For catalog or environment changes:

```bash
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

## Safe stop/start

```bash
docker compose down
docker compose up -d --no-build
```

Do not use `docker compose down -v` during routine work.

## Database backup

```bash
umask 077
mkdir -p /secure-backups/aruba-manager
./scripts/backup-database.sh \
  /secure-backups/aruba-manager/db-$(date -u +%Y%m%dT%H%M%SZ).dump
```

## Secret/configuration backup

```bash
tar -C . -czf \
  /secure-backups/aruba-manager/secrets-$(date -u +%Y%m%dT%H%M%SZ).tar.gz \
  .env secrets platforms
chmod 600 /secure-backups/aruba-manager/*
```

The master key is required to decrypt credentials, AP backups, PSKs, and rollback state. Protect it separately from the database dump while ensuring both can be recovered together.

## Secret file ownership

Docker Compose mounts each file in `secrets/` into the containers as a bind mount
that keeps the host owner and mode. All containers run as UID/GID `65532`, so the
files must stay owned by `65532:65532` with mode `0600`. After restoring or
editing any secret as root, re-apply:

```bash
sudo chown 65532:65532 secrets/*
sudo chmod 600 secrets/*
./scripts/preflight.sh
```

Symptoms of wrong ownership: the `db` container restarts with
`... secret ... is not readable by UID 65532`, or `migrate`/`api` exit with
`required secret file is unavailable`.

## Database connectivity troubleshooting

```bash
docker compose logs --no-color --tail=200 db
docker compose exec db grep -A2 'BEGIN aruba-manager' /var/lib/postgresql/data/pg_hba.conf
```

`no pg_hba.conf entry for host` in the `migrate` log means the database was
started by an entrypoint older than the 2026-11-18 repair; recreating the `db`
container with the current image adds the managed access rule automatically
without reinitializing data.

## Restore drill

```bash
docker compose stop api worker
./scripts/restore-database.sh /secure-backups/aruba-manager/db-backup.dump
docker compose up -d --no-build migrate api worker
docker compose ps
```

After restore:

- log in;
- inspect inventory and active catalog version;
- decrypt/export a known AP backup;
- verify stored credentials can initiate a lab discovery;
- confirm deployments/audit history;
- document the drill.

## Platform catalog review

In the GUI, open `Platform Catalog` and record:

```text
catalog version
model count
overlay path/digest, if present
```

CLI inspection:

```bash
python3 -m json.tool platforms/builtin-catalog-reference.json | less
```

Find a model:

```bash
python3 - <<'PY'
import json
from pathlib import Path
model='AP-515'
data=json.loads(Path('platforms/builtin-catalog-reference.json').read_text())
print(next((item for item in data['models'] if item['model']==model), 'not found'))
PY
```

## Install a reviewed platform overlay

```bash
./scripts/install-platform-overlay.sh /secure-review/operator-catalog.json
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
docker compose logs --tail=200 migrate api worker
```

Then rediscover affected APs and perform a lab canary.

## Remove a platform overlay

```bash
./scripts/remove-platform-overlay.sh
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

Affected APs may become read-only. Rediscover and review compatibility.

## AP compatibility response

### `supported`

Continue only after trust, backup, ownership, drift, and profile checks pass.

### `central_managed`

AOS 10 detected. Use Aruba Central; do not attempt local Instant writes.

### `catalog_refresh_required`

Firmware is newer than policy. Keep read-only until reviewed documentation and hardware testing support a catalog update.

### `uncataloged_read_only`

Verify exact model. Do not infer support from a neighboring suffix or family.

### `rediscovery_required`

Queue discovery after upgrade or catalog change.

## AP identity change

1. Stop automated actions for the AP.
2. Confirm replacement/reset/upgrade activity.
3. Verify TLS/SSH fingerprint through an independent source.
4. Reapprove only when understood.
5. Run discovery and backup before any deployment.

## Deployment monitoring

Use the Deployments and Jobs pages plus:

```bash
docker compose logs -f --tail=300 worker
```

Do not manually retry a target while another deployment is active. Let durable reconciliation inspect live state.

## Security refresh

After dependency/base-image/catalog changes or relevant advisories:

```bash
./scripts/verify.sh
./scripts/preflight.sh
./scripts/lock-images.sh
./scripts/security-scan.sh
docker compose up -d --no-build --force-recreate
```

Retain:

```text
source archive checksum
SOURCE-MANIFEST result
base-image digests/signature output
built image IDs
SBOMs
Trivy reports
CISA KEV snapshot/result
catalog version and overlay digest
hardware acceptance record
restore-drill record
```

## Destructive actions

The following require explicit change control and verified backups:

```bash
docker compose down -v
docker volume rm ...
rm -f secrets/master_key
replacement of secrets/master_key
pg_restore --clean into production
catalog overlay that enables common_wlan_profile=true
```

Loss or replacement of the master key makes existing encrypted rows unrecoverable.
