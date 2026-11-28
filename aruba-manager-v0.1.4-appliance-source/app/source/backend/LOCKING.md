# Python dependency locking and release identity

`requirements.lock` and `requirements-dev.lock` pin direct dependencies to exact versions. The container build resolves transitive dependencies, after which the exact built image ID is treated as the deployable release artifact. The security process scans that image and produces an SBOM.

The offline build environment used for this source release did not generate trustworthy hashes for the complete transitive dependency graph. Fabricated or stale hashes were deliberately not added.

Before a formal release from a networked build environment, refresh a fully hashed lock, review dependency changes, then rebuild and rescan:

```bash
python3 -m venv .release-lock-venv
. .release-lock-venv/bin/activate
python -m pip install --upgrade pip uv
uv pip compile backend/requirements.in \
  --python-version 3.15 \
  --generate-hashes \
  --output-file backend/requirements.lock
```

Repeat for development/test requirements as appropriate. After confirming all install paths support the generated lock, enforce hashes in the Dockerfile installation command.

Do not approve a deployment solely because source requirements are pinned. Retain and compare:

- source manifest;
- signed base-image digests;
- built image ID;
- CycloneDX SBOM;
- vulnerability/KEV reports;
- build date and tool/database versions.
