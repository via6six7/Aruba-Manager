# Upgrade to v0.1.4.5

## Upgrading to package v0.1.5.2-alpha.11 from an earlier 0.1.4.5 package

The application release number is unchanged, but this package adds five database migrations (`0004_backups`,
`0005_diagnostics`, `0006_sites`, `0007_observations`, `0008_factory_setup`). The migrate service applies them when the stack starts; they only
add tables and columns and widen the job-type constraint, and they were exercised on a real PostgreSQL stack upgrading a
database that held backups made by the previous code.

1. Take a database backup (`scripts/backup-database.sh`) and make sure the master key is backed up separately.
2. Replace the application source and rebuild the images as in section 5 below, then start the stack.
3. Check `docker compose logs migrate` shows the four upgrades and that the web GUI loads.

Downgrading below `0004` after using the new features discards their data (backup history labels, diagnostics bundles,
sites and floor plans, live readings); keep the database backup from step 1.

## From v0.1.2

v0.1.4.5 reuses the v0.1.2 PostgreSQL volume and encryption master key. Migration `0003_v013_platform_catalog` adds compatibility fields to existing AP records.

### 1. Back up the running v0.1.2 deployment

```bash
cd /opt/aruba-manager-v0.1.2
umask 077
mkdir -p /secure-backups/aruba-manager-upgrade
./scripts/backup-database.sh \
  /secure-backups/aruba-manager-upgrade/pre-v014-db.dump

tar -C . -czf \
  /secure-backups/aruba-manager-upgrade/pre-v014-secrets.tar.gz \
  .env secrets
chmod 600 /secure-backups/aruba-manager-upgrade/*
```

Record current health and image IDs:

```bash
docker compose ps
docker image inspect aruba-manager-app:0.1.2 --format '{{.Id}}'
docker image inspect aruba-manager-db:0.1.2 --format '{{.Id}}'
```

### 2. Stop v0.1.2

```bash
docker compose down
```

Do not use `-v`.

### 3. Verify and extract v0.1.4.5

```bash
cd /opt
sha256sum -c aruba-manager-v0.1.4.5.sha256
tar -xzf aruba-manager-v0.1.4.5.tar.gz
cd aruba-manager-v0.1.4.5
sha256sum -c SOURCE-MANIFEST.sha256
```

### 4. Copy existing deployment material

```bash
cp ../aruba-manager-v0.1.2/.env .env
cp -a ../aruba-manager-v0.1.2/secrets/. secrets/
chmod 600 .env secrets/*
```

Do not replace `secrets/master_key`.

Add these values to `.env` if absent:

```dotenv
PLATFORM_CATALOG_OVERLAY_FILE=
PLATFORM_CATALOG_OVERLAY_SHA256=
```

Keep:

```dotenv
COMPOSE_PROJECT_NAME=aruba-manager
```

so the existing named database volume is reused.

### 5. Verify and build approved images

```bash
./scripts/verify.sh
./scripts/preflight.sh
./scripts/lock-images.sh
./scripts/security-scan.sh
```

Review `security/reports/`.

### 6. Start and migrate

```bash
docker compose up -d --no-build
docker compose ps
docker compose logs --tail=300 db migrate api worker
```

The API and worker wait for migration completion.

### 7. Validate migration

- Log in with the existing administrator password.
- Confirm APs, credentials, backups, profiles, deployments, jobs, and audit events remain.
- Confirm `/healthz` and `/readyz` report `0.1.4.5`.
- Open Platform Catalog and confirm built-in version `2026.11.02.5` unless a reviewed overlay is installed.
- Confirm existing APs show `rediscovery_required` and are not write-eligible.
- Rediscover every AP.
- Confirm normalized model, firmware, OS family, management mode, compatibility reason, and write eligibility.
- Test one laboratory canary deployment and rollback.

### Why rediscovery is required

Migration does not grant eligibility from possibly stale v0.1.2 model/firmware fields. Every existing AP starts:

```text
compatibility_status=rediscovery_required
write_eligible=false
```

Fresh discovery applies the active catalog and stores the current assessment.

### Rollback to v0.1.2

Do not point v0.1.2 at a database already migrated to v0.1.4.5.

1. Stop v0.1.4.5:

   ```bash
   docker compose down
   ```

2. Restore the pre-v0.1.4.5 database dump using a controlled recovery deployment.
3. Restore the original v0.1.2 `.env` and secrets.
4. Start the v0.1.2 images.
5. Verify login, inventory, backup decryption, and deployment history.

A tested database restore is the supported rollback path.

## From v0.1.1

Upgrade to v0.1.2 first or perform a controlled fresh v0.1.4.5 deployment. The migrations are ordered and can technically apply through 0002 then 0003, but the v0.1.2 operational acceptance steps should not be skipped when existing data will be used for configuration writes.

## From the original v0.1 scaffold

The v0.1 package was not a compatible persistent production release. Deploy v0.1.4.5 fresh and re-import APs through the identity-approval workflow.

## Installing a future platform overlay after upgrade

After the base upgrade is healthy:

```bash
./scripts/install-platform-overlay.sh /secure-review/operator-catalog.json
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

Rediscover affected APs and repeat hardware acceptance. Keep the overlay file and exact digest with the change record and backups.
