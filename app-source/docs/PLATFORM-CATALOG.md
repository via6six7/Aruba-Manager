# Platform catalog and compatibility policy

Built-in catalog version: `2026.11.02.5`  
Generated/reviewed: `2026-11-02`  
Effective Instant release reference: `8.13.3`  
Exact model entries: `97`

## Purpose

The platform catalog separates model/firmware policy from application code. It identifies the exact AP model, records the reviewed Instant AOS-8 range, recognizes AOS-10 variants, exposes hardware-band metadata, and decides whether the common v0.1.4.5 WLAN transaction may be offered.

Catalog presence is not a blanket claim that every feature works on every AP. Local write eligibility still requires standalone Instant AOS-8, a firmware version inside the reviewed range, trusted device identity, a fresh backup, no ownership/drift conflict, and a compatible structured profile.

## Reviewed vendor sources

- Instant AOS-8 supported platforms: `https://arubanetworking.hpe.com/techdocs/instant-mode/oxygen/Instant%20Consolidated%20Release%20Notes%20Portal/GUID-8D1B1E69-641B-468F-8300-FF8EC669657B.html`
- Aruba Central supported Instant APs: `https://arubanetworking.hpe.com/techdocs/central/2.5.8/content/nms/access-points/supported-platforms/supported-aps.htm`
- AOS-10 supported devices: `https://arubanetworking.hpe.com/techdocs/central/latest/content/aos10x/aos10x-overview/supported-devices-aos10.htm`

The consolidated Instant release-note table is the primary version-range source. The current Aruba Central Supported Instant APs table is also reviewed for exact variants that it explicitly lists even when a suffix variant is omitted from the consolidated row. Those cross-source cases carry a catalog note and still require representative hardware acceptance.

Vendor tables change over time. The built-in catalog is immutable for this source release; later reviewed changes use a release update or hash-pinned operator overlay.

## Catalog counts

- 84 exact models are represented for Instant AOS-8 compatibility assessment.
- 81 exact models are represented in the reviewed AOS-10 support table.
- 13 entries are AOS-10 detection-only variants.
- 16 entries are Instant-only in the reviewed tables.
- 68 entries are represented in both operating-system families.

## Model inventory

Legend:

- `Instant` means the model has a reviewed standalone Instant AOS-8 range.
- `AOS10` means the exact model is listed in the reviewed AOS-10 supported-device table. AOS 10 remains Central managed and locally read-only.
- `Bands` describe hardware-family capability metadata, not proof that every radio/band is active under the current regulatory domain and radio mode.
- `Common write` means the v0.1.4.5 structured 2.4/5 GHz SSID transaction is policy-enabled; runtime checks still apply.

| Model | Family | Instant range | Modes recognized | Bands | Form | Common write |
|---|---|---|---|---|---|---:|
| AP-203H | 2xx | 8.2.0.0 - 8.10.0.x | instant8 | 2.4/5 | hospitality | yes |
| AP-203R | 2xx | 8.2.0.0 - 8.10.0.x | instant8 | 2.4/5 | remote | yes |
| AP-203RP | 2xx | 8.2.0.0 - 8.10.0.x | instant8 | 2.4/5 | remote | yes |
| AP-207 | 2xx | 8.1.0.0 - 8.10.0.x | instant8 | 2.4/5 | indoor | yes |
| AP-214 | 2xx | 8.0.0.0 - 8.6.0.x | instant8 | 2.4/5 | indoor | yes |
| AP-215 | 2xx | 8.0.0.0 - 8.6.0.x | instant8 | 2.4/5 | indoor | yes |
| AP-224 | 2xx | 8.0.0.0 - 8.6.0.x | instant8 | 2.4/5 | indoor | yes |
| AP-225 | 2xx | 8.0.0.0 - 8.6.0.x | instant8 | 2.4/5 | indoor | yes |
| AP-228 | 2xx | 8.0.0.0 - 8.6.0.x | instant8 | 2.4/5 | outdoor | yes |
| AP-274 | 2xx | 8.0.0.0 - 8.6.0.x | instant8 | 2.4/5 | outdoor | yes |
| AP-275 | 2xx | 8.0.0.0 - 8.6.0.x | instant8 | 2.4/5 | outdoor | yes |
| AP-277 | 2xx | 8.0.0.0 - 8.6.0.x | instant8 | 2.4/5 | outdoor | yes |
| AP-303 | 3xx | 8.3.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-303H | 3xx | 8.2.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | hospitality | yes |
| AP-303HR | 3xx | 8.2.0.0 - 8.13.3.x | instant8 | 2.4/5 | hospitality | yes |
| AP-303P | 3xx | 8.4.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-304 | 3xx | 8.1.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-305 | 3xx | 8.1.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-314 | 3xx | 8.1.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-315 | 3xx | 8.1.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-318 | 3xx | 8.3.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | hardened | yes |
| AP-324 | 3xx | 8.0.0.0 - 8.10.0.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-325 | 3xx | 8.0.0.0 - 8.10.0.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-334 | 3xx | 8.1.0.0 - 8.10.0.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-335 | 3xx | 8.1.0.0 - 8.10.0.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-344 | 3xx | 8.3.0.0 - 8.10.0.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-345 | 3xx | 8.3.0.0 - 8.10.0.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-365 | 3xx | 8.3.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-367 | 3xx | 8.3.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-374 | 3xx | 8.3.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-375 | 3xx | 8.3.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-375ATEX | 3xx | 8.8.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | hazardous-location | yes |
| AP-375EX | 3xx | 8.3.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | hazardous-location | yes |
| AP-377 | 3xx | 8.3.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-377EX | 3xx | 8.3.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | hazardous-location | yes |
| AP-387 | 3xx | 8.4.0.0 - 8.10.0.x | instant8, aos10 | 5 | outdoor-bridge | yes |
| AP-503 | 5xx | 8.11.1.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-503H | 5xx | 8.7.1.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | hospitality | yes |
| AP-503R | 5xx | not cataloged | aos10 | 2.4/5 | remote | no |
| AP-504 | 5xx | 8.6.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-505 | 5xx | 8.6.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-505H | 5xx | 8.7.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | hospitality | yes |
| AP-514 | 5xx | 8.4.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-515 | 5xx | 8.4.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-518 | 5xx | 8.7.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | hardened | yes |
| AP-534 | 5xx | 8.5.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-535 | 5xx | 8.5.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-555 | 5xx | 8.5.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | indoor | yes |
| AP-565 | 5xx | 8.7.1.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-565EX | 5xx | 8.7.1.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-567 | 5xx | 8.7.1.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-567EX | 5xx | 8.7.1.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-574 | 5xx | 8.7.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-575 | 5xx | 8.7.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-575EX | 5xx | 8.7.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-577 | 5xx | 8.7.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-577EX | 5xx | 8.7.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-584 | 5xx | 8.10.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-585 | 5xx | 8.10.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-585EX | 5xx | 8.10.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-587 | 5xx | 8.10.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-587EX | 5xx | 8.10.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5 | outdoor | yes |
| AP-605H | 6xx | 8.12.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | hospitality | yes |
| AP-605R | 6xx | not cataloged | aos10 | 2.4/5/6 | remote | no |
| AP-615 | 6xx | 8.11.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-634 | 6xx | 8.11.2.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-634A | 6xx | not cataloged | aos10 | 2.4/5/6 | indoor | no |
| AP-635 | 6xx | 8.9.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-635A | 6xx | not cataloged | aos10 | 2.4/5/6 | indoor | no |
| AP-654 | 6xx | 8.11.2.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-654A | 6xx | not cataloged | aos10 | 2.4/5/6 | indoor | no |
| AP-655 | 6xx | 8.10.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-655A | 6xx | not cataloged | aos10 | 2.4/5/6 | indoor | no |
| AP-674 | 6xx | 8.12.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | outdoor | yes |
| AP-675 | 6xx | 8.12.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | outdoor | yes |
| AP-675EX | 6xx | 8.12.0.0 - 8.13.3.x | instant8 | 2.4/5/6 | hazardous-location | yes |
| AP-677 | 6xx | 8.12.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | outdoor | yes |
| AP-677EX | 6xx | 8.12.0.0 - 8.13.3.x | instant8 | 2.4/5/6 | hazardous-location | yes |
| AP-679 | 6xx | 8.12.0.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | outdoor | yes |
| AP-679EX | 6xx | 8.12.0.0 - 8.13.3.x | instant8 | 2.4/5/6 | hazardous-location | yes |
| AP-721H | 7xx | not cataloged | aos10 | 2.4/5/6 | hospitality | no |
| AP-723H | 7xx | not cataloged | aos10 | 2.4/5/6 | hospitality | no |
| AP-725 | 7xx | 8.13.3.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-725H | 7xx | not cataloged | aos10 | 2.4/5/6 | hospitality | no |
| AP-734 | 7xx | 8.13.3.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-734A | 7xx | not cataloged | aos10 | 2.4/5/6 | indoor | no |
| AP-735 | 7xx | 8.13.3.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-735A | 7xx | not cataloged | aos10 | 2.4/5/6 | indoor | no |
| AP-745 | 7xx | 8.13.3.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-754 | 7xx | 8.13.3.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-754A | 7xx | not cataloged | aos10 | 2.4/5/6 | indoor | no |
| AP-755 | 7xx | 8.13.3.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | indoor | yes |
| AP-755A | 7xx | not cataloged | aos10 | 2.4/5/6 | indoor | no |
| AP-763 | 7xx | 8.13.3.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | hardened-indoor | yes |
| AP-764 | 7xx | 8.13.3.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | hardened-outdoor | yes |
| AP-765 | 7xx | 8.13.3.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | hardened-outdoor | yes |
| AP-765EX | 7xx | 8.13.3.0 - 8.13.3.x | instant8, aos10 | 2.4/5/6 | hazardous-location | yes |

## Cross-source exact-variant notes

The current Aruba Central Supported Instant APs table explicitly lists AP-565EX, AP-567EX, AP-575EX, and AP-577EX with Instant minimum releases. The consolidated Instant AOS-8 platform row lists the corresponding base series without those exact suffixes. v0.1.4.5 includes the explicit Central entries, records this discrepancy in each model note, and requires hardware acceptance before production approval.

AP-375ATEX uses minimum Instant 8.8.0.0 from the exact-model Supported Instant APs listing rather than inheriting the broader 370-series row minimum.

## Assessment order

1. Normalize the discovered model to an exact `AP-<model>` key.
2. Detect firmware major version.
3. Treat major version 10 as AOS 10/Central and block local writes.
4. Require a cataloged exact model.
5. Require standalone Instant AOS-8 and compare the full release with `instant_min`/`instant_max`.
6. Require `common_wlan_profile=true`.
7. Validate requested profile bands against the catalog.
8. Continue with trust, online, backup, ownership, drift, canary, verification, and rollback controls.

## Current feature boundary

v0.1.4.5 can apply the common structured 2.4/5 GHz SSID profile on eligible Instant AOS-8 targets. On 6 GHz or Wi-Fi 7 hardware, the catalog exposes the hardware capability and the deployment preview displays a warning, but the release does not author 6 GHz, WPA3/OWE, PMF, EHT/MLO, or specialized bridge-radio settings.

Runtime radio inventory and regulatory-domain behavior are authoritative. The static catalog is a policy input, not an RF-state substitute.

## Operator overlay

Use an overlay only after vendor-document review and representative hardware testing. Start with:

```bash
cp platforms/operator-catalog.example.json /secure-review/operator-catalog.json
nano /secure-review/operator-catalog.json
./scripts/install-platform-overlay.sh /secure-review/operator-catalog.json
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

The installer copies the file to `platforms/operator-catalog.json`, calculates its SHA-256, and pins the container path and digest in `.env`.

Remove it with:

```bash
./scripts/remove-platform-overlay.sh
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

Changing a catalog can change eligibility. Rediscover affected APs and repeat canary acceptance tests after every catalog update.

## Overlay review checklist

- Exact model token verified from vendor output and documentation.
- Minimum and maximum Instant versions sourced from current official tables.
- Cross-source differences documented rather than silently inferred.
- AOS-10 listing verified for the exact suffix/variant.
- WLAN bands and form factor verified.
- `common_wlan_profile` remains false until REST/SSH apply, save, verification, remove, and rollback tests pass for a genuinely new adapter contract.
- File reviewed by a second administrator.
- Exact SHA-256 retained with the change record.
- APs rediscovered after installation.
- One-AP canary and rollback completed before production use.
