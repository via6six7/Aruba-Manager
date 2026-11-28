# Platform catalog extension directory

Aruba Standalone Manager v0.1.4.5 includes a built-in reviewed HPE Aruba Networking AP platform catalog. This directory is mounted read-only into the migration, API, and worker containers so an operator can install a data-only catalog overlay when a new exact model or reviewed Instant firmware range can use the existing local adapter contract.

## Included files

```text
builtin-catalog-reference.json     operator-visible copy of packaged policy
operator-catalog.example.json      schema/example only; not production policy
operator-catalog.json              created locally by the install script
```

The application ignores external files unless both environment values are set:

```dotenv
PLATFORM_CATALOG_OVERLAY_FILE=/etc/aruba-manager/platforms/operator-catalog.json
PLATFORM_CATALOG_OVERLAY_SHA256=<lowercase SHA-256 of that exact file>
```

## Install

```bash
cp platforms/operator-catalog.example.json /secure-review/operator-catalog.json
nano /secure-review/operator-catalog.json
./scripts/install-platform-overlay.sh /secure-review/operator-catalog.json
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

## Remove

```bash
./scripts/remove-platform-overlay.sh
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

## Security properties

- Exact file digest is pinned in `.env`.
- File is mounted read-only.
- Preflight and application startup independently validate the digest and schema.
- Entries are complete replacements, not partial merges.
- AOS 10 is blocked from local writes unless the AP is in local mode (not set up in Central) and its model and release are in the validated list in `app/platforms.py`.
- Unknown/newer firmware remains read-only unless an explicit reviewed range is supplied.

The digest prevents an unexpected local modification from silently changing deployment eligibility. It does not prove the supplied policy is correct. Review current vendor platform documentation, use exact model suffixes, keep `common_wlan_profile=false` until representative apply/remove/rollback tests pass, and retain the file/digest with the change record.

See `docs/PLATFORM-CATALOG.md` for the full model inventory and review checklist.
