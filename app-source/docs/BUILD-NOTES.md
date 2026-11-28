# Aruba Standalone Manager v0.1.4.5 build notes

Build/review date: 2026-11-02  
Release theme: capability-driven, multi-generation Aruba AP compatibility

## 1. Problem being solved

v0.1.2 deliberately limited device writes to AP-315 and AP-325. That was safe for the first configuration-write release, but it coupled deployment eligibility to application code and required a new software release before introducing an AP-515, AP-535, AP-635, or other supported Aruba platform.

v0.1.4.5 replaces that model allowlist with a reviewed platform catalog plus runtime assessment. The goal is not to claim identical features on every AP; it is to make model/firmware support explicit, searchable, auditable, and updateable as data while preserving fail-closed behavior.

## 2. Design principles

1. **Exact model, not family inference.** Suffix variants are individual policy records.
2. **Detected firmware decides management mode.** Hardware that can run either AOS-8 or AOS-10 is not assumed to be locally manageable.
3. **AOS 10 is locally read-only.** It is treated as Central managed.
4. **Unknown and newer-than-reviewed firmware fail closed.** Inventory/backup may continue, but writes do not.
5. **Catalog policy is one gate, not the whole gate.** Identity, backup, ownership, drift, canary, verification, and rollback remain mandatory.
6. **Runtime state is authoritative.** Static hardware-band metadata does not prove that a radio is active or legal in the current regulatory domain.
7. **Future data updates are digest-pinned.** An overlay may extend policy without silently changing on disk.
8. **No arbitrary CLI.** The structured WLAN transaction remains the only write surface.

## 3. Platform catalog construction

### Packaged files

```text
backend/app/data/platform_catalog.json
platforms/builtin-catalog-reference.json
```

The two files are byte-equivalent in data after JSON parsing and are asserted equal by `scripts/verify.sh`.

### Catalog metadata

```text
schema_version: 1
catalog_version: 2026.11.02.5
effective_instant_release: 8.13.3
generated_at: 2026-11-02
model entries: 97
```

### Reviewed sources

The catalog was assembled from three official sources: the consolidated Instant AOS-8 supported-platform table, the current Aruba Central Supported Instant APs table, and the AOS-10 supported-device table. Exact variant listing is used.

The consolidated Instant table is the primary range source. AP-565EX, AP-567EX, AP-575EX, and AP-577EX are explicitly listed in the current Supported Instant APs table even though their suffixes are omitted from the consolidated series rows; they are included with catalog notes and a hardware-acceptance requirement. AP-375ATEX uses the exact-model minimum of 8.8.0.0. Four Instant-capable variants not explicitly listed for AOS 10 are recorded as `instant8` only rather than inferred from neighboring models.

### Entry schema

Each entry contains:

```json
{
  "model": "AP-515",
  "series": "510",
  "family": "5xx",
  "instant_min": "8.4.0.0",
  "instant_max": "8.13.3.x",
  "wifi_generation": "Wi-Fi 6",
  "wlan_bands": ["2.4", "5"],
  "form_factor": "indoor",
  "management_modes": ["instant8", "aos10"],
  "common_wlan_profile": true,
  "bridge_bands": [],
  "notes": []
}
```

AOS-10-only variants contain no Instant range and set `common_wlan_profile` false.

## 4. Compatibility engine

New module:

```text
backend/app/platforms.py
```

### Core data types

- `PlatformDefinition` — normalized catalog entry.
- `PlatformAssessment` — runtime model/firmware decision.
- `ProfileCompatibility` — desired-profile versus platform result.
- `PlatformCatalog` — immutable active catalog plus optional overlay metadata.

### Model normalization

`normalize_model()` accepts common output forms and normalizes them to `AP-<token>`:

```text
AP-515 -> AP-515
IAP-515 -> AP-515
AP515 -> AP-515
Aruba AP-605H -> AP-605H
AP-765EX -> AP-765EX
```

The parser rejects arbitrary strings instead of attempting fuzzy product matching.

### Firmware comparison

- Detected firmware is parsed into a four-integer tuple.
- Policy ranges support a terminal wildcard such as `8.13.3.x`.
- Major version 10 is handled before local Instant eligibility and always produces `central_managed`.
- A version above the reviewed maximum produces `catalog_refresh_required`, not optimistic support.

### Assessment states

```text
supported
central_managed
instant_not_supported
uncataloged_read_only
model_unknown
firmware_unknown
firmware_below_minimum
catalog_refresh_required
common_profile_not_validated
rediscovery_required
```

### Profile compatibility

The common WLAN profile currently understands `2.4`, `5`, and `all`, where `all` means common 2.4+5 GHz in this release. The function blocks a requested band that is absent from the catalog entry and emits warnings for:

- 6 GHz-capable hardware;
- specialized bridge radios;
- the limited meaning of `rf_band=all`.

## 5. Database migration

New Alembic revision:

```text
backend/alembic/versions/0003_v013_platform_catalog.py
```

Columns added to `access_points`:

```text
platform_key                 varchar(64)
os_family                    varchar(32)
management_mode              varchar(32)
compatibility_status         varchar(64), default rediscovery_required
compatibility_reason         text
platform_catalog_version     varchar(128)
write_eligible               boolean, default false
```

Indexes were added for platform key, compatibility status, and write eligibility.

Existing rows are intentionally not inferred from stale fields during migration. They start read-only and must be rediscovered.

## 6. Discovery and worker integration

`backend/app/worker.py` now:

1. collects model and firmware through the existing adapter;
2. calls `assess_platform()`;
3. stores normalized model and compatibility fields;
4. merges catalog capabilities into AP capabilities;
5. records the active catalog version in job/audit output;
6. blocks every write context unless the current assessment is eligible;
7. validates the desired profile against platform policy before mutation.

The worker re-assesses from persisted model/firmware at write time rather than trusting a UI checkbox or old `write_eligible` field alone.

## 7. Deployment-service integration

`backend/app/services/deployments.py` no longer checks a hard-coded model set. Preview now:

- assesses model and firmware;
- adds `platform_status` to every target;
- blocks an ineligible target with the exact compatibility reason;
- evaluates profile-band compatibility;
- returns feature-boundary warnings.

The existing v0.1.2 safety transaction remains unchanged in principle:

```text
trust revalidation -> live backup -> ownership/drift check -> rollback checkpoint
-> structured apply -> save/apply -> live verification -> backup/compliance
```

## 8. API and schema changes

New authenticated endpoint:

```text
GET /api/v1/platforms
```

It returns catalog metadata, source metadata, active overlay metadata, model count, and public model entries.

AP responses add:

```text
platform_key
os_family
management_mode
compatibility_status
compatibility_reason
platform_catalog_version
write_eligible
```

Dashboard responses add write-eligible and read-only AP counts. Deployment target responses add platform status and warnings.

Application startup calls `get_platform_catalog()` so malformed or unpinned overlay policy prevents service startup rather than silently falling back.

## 9. GUI changes

### New Platform Catalog page

The page supports client-side search/filter and displays:

- active catalog version and model count;
- model/family/series;
- Instant range;
- recognized management modes;
- bands/form factor;
- common write policy.

### AP inventory/detail

Compatibility is visible without opening logs. Details include status, reason, OS family, management mode, active catalog version, and write eligibility.

### Deployment page

Only online, write-eligible APs are selectable. Preview shows platform status and compatibility warnings. Server-side checks remain authoritative.

### Browser safety

No CDN, remote fonts, analytics, `innerHTML`, `eval`, `localStorage`, `sessionStorage`, or arbitrary HTML rendering was introduced.

## 10. Operator overlay design

Files added:

```text
platforms/operator-catalog.example.json
scripts/install-platform-overlay.sh
scripts/remove-platform-overlay.sh
```

### Installation flow

The installer:

1. validates JSON root/schema/version/model array;
2. validates required model fields, model token, modes, bands, and Instant ranges;
3. copies the reviewed file as `platforms/operator-catalog.json`;
4. calculates SHA-256;
5. updates `.env` with container path and digest;
6. sets `.env` mode `0600`;
7. prints preflight/restart commands.

### Runtime flow

- Compose mounts `./platforms` read-only at `/etc/aruba-manager/platforms` for migrate, API, and worker.
- Settings require path and digest together.
- Preflight verifies direct path, local file existence, SHA-256, JSON schema, version, and non-empty models.
- `load_platform_catalog()` independently verifies the SHA-256 and fully parses every model entry.
- Overlay entries replace a complete same-key entry or add a new exact model.
- Catalog version becomes `<builtin>+<overlay>`.

The overlay is trusted administrative policy. Digest pinning detects unexpected modification; it does not validate vendor truth. Hardware acceptance remains mandatory.

## 11. Compose and environment changes

Application/database image tags moved to `0.1.4.5`.

New environment settings:

```dotenv
PLATFORM_CATALOG_OVERLAY_FILE=
PLATFORM_CATALOG_OVERLAY_SHA256=
```

New read-only mount on `migrate`, `api`, and `worker`:

```yaml
- ./platforms:/etc/aruba-manager/platforms:ro
```

No new service, host port, Linux capability, privileged mode, host network, or Docker socket was introduced.

## 12. Security considerations

### Fail-closed choices

- AOS 10 is blocked by detected firmware major version.
- Unknown exact model is read-only.
- Unknown firmware is read-only.
- Firmware below minimum is read-only.
- Firmware above reviewed maximum is read-only.
- Catalog entry with `common_wlan_profile=false` is read-only.
- Profile-band mismatch is blocked.
- Overlay path/digest mismatch prevents startup/preflight.
- Existing AP rows are read-only until rediscovery.

### Deliberate limitation

The catalog exposes 6 GHz hardware metadata, but v0.1.4.5 does not enable 6 GHz/WPA3/EHT settings. This avoids treating “newer hardware recognized” as “all newer features validated.”

## 13. Test additions

New `tests/test_platforms.py` covers:

- catalog size and key models;
- AP-315/AP-325/AP-515/AP-535/AP-635/AP-725/AP-765EX presence;
- model alias/suffix normalization;
- AP-515 eligibility;
- AP-325 out-of-range blocking;
- AP-725 minimum release;
- AOS-10 blocking;
- unknown-model read-only behavior;
- band compatibility;
- 6 GHz warning;
- hash-pinned overlay addition and digest mismatch.

Parser tests cover AP-515, AP-605H, AP-635, and AP-765EX.

Deployment API tests cover an eligible AP-515 and blocked AP-635 running AOS 10.

`verify.sh` adds catalog equality/size/policy assertions and a complete overlay install/preflight/remove/preflight cycle.

## 14. Files added or materially changed

### Added

```text
backend/app/platforms.py
backend/app/data/platform_catalog.json
backend/alembic/versions/0003_v013_platform_catalog.py
platforms/builtin-catalog-reference.json
platforms/operator-catalog.example.json
platforms/README.md
docs/PLATFORM-CATALOG.md
scripts/install-platform-overlay.sh
scripts/remove-platform-overlay.sh
tests/test_platforms.py
```

### Materially changed

```text
backend/app/adapters/parsers.py
backend/app/main.py
backend/app/models.py
backend/app/schemas.py
backend/app/services/deployments.py
backend/app/settings.py
backend/app/worker.py
backend/app/static/index.html
backend/app/static/app.js
backend/app/static/styles.css
compose.yaml
.env.example
scripts/preflight.sh
scripts/security-scan.sh
scripts/verify.sh
scripts/package-release.sh
README.md and supporting documentation
```

## 15. Acceptance boundary

The source build can test policy logic and simulated adapter responses. It cannot prove behavior across 97 physical devices. Production acceptance must be scoped to the exact models and firmware families actually deployed.

For each new model/firmware family:

1. verify official platform support;
2. confirm standalone Instant AOS-8 mode;
3. onboard and verify identity;
4. inspect model/firmware/radio inventory;
5. create and decrypt a backup;
6. apply a low-risk test profile;
7. validate client/data-plane behavior;
8. test remove and rollback;
9. document results and catalog/image digests.

A passing catalog assessment permits the workflow to proceed; it does not replace hardware qualification.
