# Aruba Standalone Manager - package v0.1.5.2-alpha.11 (application release 0.1.4.5)

Package date: 2026-11-23. Supersedes v0.1.5.2-alpha.1 to -alpha.6. Do not install alpha.1 (its client table showed two bogus clients on an AP with none) or alpha.2 (it could not connect over SSH to any AP on port 22: the approved host key never matched). alpha.3 has that fix but not the factory-setup and AOS 10 write support below. Built on v0.1.5.1-alpha.2 (the web GUI freeze fix), which this package keeps.

## What is new

- **Scheduled backups and change history.** A scheduler in the worker, per-AP pause, every backup labelled
  baseline / unchanged / manager / external, a block-aware diff with secrets masked, encrypted off-host copies (SFTP with a
  pinned host key, or a mounted folder), backup health on the dashboard.
- **Identity and operating-mode facts** read from real output: model from `show version` (an AP's *name* can no longer
  change its detected model), managed-via, cluster role, virtual-controller address, AP class, uptime and reboot cause.
- **Diagnostics.** Per-AP health findings that quote their evidence, and on-demand support bundles (`show tech-support` and
  a health snapshot) stored encrypted, viewed and downloaded masked (best effort) or raw (audited).
- **Sites & Maps.** Site, building and floor; uploaded floor plans with a scale; walls, RF zones and access points; a
  *predicted* (not measured) heat map with a per-zone coverage report.
- **Security, Network Services and Guests & Clients.** Read-only views of authentication, access rules, SNMP, syslog and
  proxy from the latest backup, plus live panels and a client table read from the AP (`show summary`, `show clients`).
- **Help & CLI guide.** A searchable guide whose every entry is labelled by how well it is verified.
- Since alpha.10: the **hosted RADIUS server is in the package and was run for real** (its container image ships inside the package and is loaded by the VM; standard ports UDP 1812 and 1813; the installer turns it on and creates a **temporary Wi-Fi test user** `wifi-test` with a generated password shown with your other credentials, valid 14 days), and access points on the heat map take a **model** and are drawn with an **icon for their kind of unit**. A full PEAP login from a real device has not been run: try one lab SSID first.
- Since alpha.9: a **RADIUS** page: an optional FreeRADIUS server on the VM (PEAP users with encrypted NT hashes, a MAC allow-list, each access point as a client with its own shared secret, a private CA and server certificate) and an editor for `wlan auth-server` profiles on an access point. **The container has not been run against a real AP or device**: try it with one lab SSID. The installer opens UDP 1812 and 1813 from your AP networks only and builds the image when Docker Hub is reachable; without it the rest works unchanged.
- Since alpha.8: **Heat map v2** on Sites & Maps: SNR and interference layers, the five weakest places, a channel plan suggestion, access point mounting heights, typed-in measurements with a calibration of the model, snap to grid, copy and paste, and a PNG and an HTML report with a bill of materials. It is still a planning estimate: calibrate it with a few readings and confirm with a survey.
- Since alpha.7: a **Firmware** page: an image library (upload several, see their class, version and SHA-256), the running and backup version of each AP, and upgrades with a class check, a downgrade warning, a canary and verification. The AP downloads the image from a small new `fwserver` service on this VM (port 8089, one-time token, your AP networks only; the installer opens it). **The upgrade itself has not been run on a real AP yet**: only the commands and readings were checked on one. Do the first on a lab AP.
- Since alpha.6: **edit settings from Network Services** (NTP, syslog, proxy, SNMP, time zone, banner, AP name, LEDs, Telnet) with preview, one guarded transaction, read-back, rollback, canary-first batches and Undo; **WPA3, Enhanced Open and five more SSID options** in Wireless Profiles; a read-only **Clusters** page; a fix for an SNMP community that backup diffs could show in clear. All syntax was written to and read back from a real AP-325 first. A real AP stores an unknown security mode as an OPEN network, so every change is read back and compared.
- Since alpha.5: Add site takes the floor plan in the same window; Guests & Clients opens on charts and client cards (the table is one click away); every wireless option explains itself; an SSH action on each AP.
- Since alpha.4: a WPA2-Enterprise profile that names an authentication server the AP does not define is refused in the preview and again before writing (alpha.4 deployed it and reported success); administrators can show a stored device password on the Credentials page (audited).
- Since alpha.3: factory-default APs can be set up from the trust dialog; an AP-325 on AOS 10.4.1.10 or 10.4.1.9 that is not set up in Central can be changed from here.
- Since alpha.2: SSH to port 22 can now be trusted (alpha.2 could not discover an AP over SSH); factory-default APs can be set up from the
  trust dialog (new random management password, kept encrypted per AP); an AP-325 on AOS 10.4.1.10 or 10.4.1.9 that is not set up in
  Central can be changed from here (SSID profiles, with canary, verify and rollback), tested on one real AP of each release.
- Since alpha.1, checked on a real AP-325 (AOS 10.4.1.9, over its serial console): the client-table fix above, a quick snapshot of 16
  commands that all answer, and 34 Help entries now labelled "seen on your AP".
- Fixes: SSH host-key probing never worked before (every probe reported "unreachable"); dialog sizing.

## What is NOT validated

- Firmware upgrades: never run on any AP. Only `upgrade-image ?`, `show image version` and `show upgrade info` were read from an AP-325. The AP's behaviour while it downloads and reboots, the size of an image, and how long it takes are unknown. A VM installed before alpha.8 needs the firmware port opened by hand (docs/OPERATIONS.md).
- Settings editing, WPA3 / Enhanced Open and the new SSID options were written to a real AP-325 on AOS 10.4.1.9 only (the lab AP was put back to its baseline each time). Instant 8 APs, the AP-315 and other AOS 10 releases have not been tried: there the read-back decides and a mismatch is rolled back. SNMP v1 and v3 trap hosts, proxy credentials, daylight-saving rules and multi-line banners are not offered because they were not tried.
- The Clusters page groups by what each AP reports. Output from a cluster MEMBER has not been captured, and joining, leaving or re-electing a conductor has not been tried.
- Nothing here has been run against a real NAS, a multi-AP cluster, an AP-315 or an AP-535.
- Captures exist from one Instant 8.10.0.24 AP-325 and one factory AOS 10.4.1.9 AP-325. No `show clients` row with a real client in
  it has been seen, and the running-configuration stanzas for an auth server, SNMP and an HTTP proxy have never been seen on
  real hardware: those parsers are tested on synthetic data and say "not recognised" rather than guess.
- The heat map is a planning estimate with rule-of-thumb wall losses; it has not been compared with a site survey.
- The AP-315 has not been seen on AOS 10 or Instant: only the AP-325 was written to (two releases). REST has never been exercised on a real
  AP. WPA2-Enterprise, 802.11r and `show tech-support` have not been run on a real AP.
- The application's SSH collectors and deployment engine were run against real AP-325s from a development machine through the
  application's own API and worker code; the packaged installer and a fresh Proxmox VM running this package had not done so when it was built.

## Upgrading

Migrations `0004` to `0011` run automatically at start-up. Take a database backup and keep the master key before upgrading
(see docs/UPGRADE.md).

---

# Aruba Standalone Manager v0.1.4.5 release notes

Release date: 2026-11-02

## Release objective

v0.1.4.5 turns model support into a reviewed data policy instead of an AP-315/AP-325 code allowlist. The release can onboard and assess the exact AP models represented in the current reviewed Instant AOS-8 and AOS-10 platform tables, including AP-515, AP-535, AP-635, and the current 7xx Wi-Fi 7 families.

The central compatibility invariant is:

> No local AP write is offered unless the exact model is cataloged, the detected firmware is standalone Instant AOS-8 inside the reviewed model range, the common WLAN transaction is enabled for that entry, and all existing trust, backup, ownership, drift, canary, verification, and rollback gates pass.

## Platform catalog

The built-in catalog is version `2026.11.02.5` and contains 97 exact model records:

- 84 entries permit Instant AOS-8 compatibility assessment;
- 81 exact models are recognized in the reviewed AOS-10 table;
- 13 exact variants are AOS-10 detection-only entries;
- 2xx, 3xx, 5xx, 6xx, and 7xx model families are represented.

The catalog records:

- normalized exact model;
- family and series;
- minimum and maximum reviewed Instant release;
- Wi-Fi generation;
- hardware-band metadata;
- form factor;
- recognized management modes;
- whether the common structured WLAN transaction is enabled;
- special bridge-band metadata and notes.

The machine-readable catalog is packaged at:

```text
backend/app/data/platform_catalog.json
```

An identical operator-facing reference is packaged at:

```text
platforms/builtin-catalog-reference.json
```

The policy reviews three official tables: the consolidated Instant AOS-8 platform table, the current Supported Instant APs table for exact variant coverage, and the AOS-10 supported-device table. Cross-source suffix differences are documented in model notes instead of being silently inferred.

## Compatibility behavior

### Supported standalone Instant target

An AP inside its reviewed Instant AOS-8 range receives:

```text
os_family=instant8
management_mode=standalone
compatibility_status=supported
write_eligible=true
```

Operational gates can still prevent a deployment.

### AOS 10 target

Firmware major version 10 receives:

```text
os_family=aos10
management_mode=central
compatibility_status=central_managed
write_eligible=false
```

The local adapter does not attempt Instant commands against AOS 10.

### Unknown or unreviewed target

Unknown models, unknown firmware, releases below the model minimum, and releases newer than the reviewed maximum remain available for inventory/backup where possible but are locally read-only.

### AP-515 example

AP-515 is cataloged for Instant 8.4.0.0 through 8.13.3.x. No software edit is needed to onboard or manage an AP-515 in that reviewed standalone Instant range. The same AP running AOS 10 is detected as Central managed and kept read-only.

## New functionality

### Generic model parsing

The parser now normalizes model tokens such as:

```text
AP-515
IAP-515
AP515
Aruba AP-515
AP-605H
AP-765EX
```

The parser no longer contains a 315/325-only match.

### Per-AP compatibility fields

Migration `0003_v013_platform_catalog` adds:

- `platform_key`;
- `os_family`;
- `management_mode`;
- `compatibility_status`;
- `compatibility_reason`;
- `platform_catalog_version`;
- `write_eligible`.

Existing APs are marked `rediscovery_required` and not write-eligible until a fresh discovery stores a current assessment.

### Platform Catalog GUI

The GUI adds a searchable Platform Catalog page showing:

- model;
- family/series;
- Instant range;
- recognized management modes;
- hardware-band metadata;
- form factor;
- common WLAN write policy.

The AP inventory and detail panels display compatibility status/reason, OS family, management mode, catalog version, and write eligibility.

### Compatibility-aware deployments

Deployment target selection and preview now evaluate:

- exact model and firmware;
- AOS-8 versus AOS-10 mode;
- reviewed firmware range;
- profile band requirements;
- 6 GHz/specialized radio warnings.

A target that fails platform policy cannot be selected for a local write.

### Hash-pinned operator overlay

The release adds:

```text
scripts/install-platform-overlay.sh
scripts/remove-platform-overlay.sh
platforms/operator-catalog.example.json
```

A reviewed overlay can add or replace complete catalog entries without changing application code. Both the container path and exact lowercase SHA-256 are required. Preflight and application startup fail when the file, schema, or digest is invalid.

This mechanism is appropriate only when the existing Instant AOS-8 local REST/SSH contract remains compatible. New operating-system behavior or a different API transaction still requires an adapter release.

## Feature boundary for newer hardware

The catalog can identify 6 GHz and Wi-Fi 7 models, but v0.1.4.5 intentionally restricts configuration writes to the common structured 2.4/5 GHz WLAN profile.

Not enabled in this release:

- 6 GHz SSID/radio policy;
- WPA3-SAE, WPA3-Enterprise, Enhanced Open/OWE, and PMF policy;
- EHT/MLO and 320 MHz configuration;
- model-specific radio channel, width, or transmit-power changes;
- specialized bridge-radio changes;
- AOS-10/Aruba Central API management.

A compatible 6 GHz-capable AP may receive a 2.4/5 GHz common profile, but the preview includes an explicit feature-boundary warning. Runtime radio inventory and regulatory behavior remain authoritative.

## Security characteristics

- Local passwords: Argon2id.
- AP credentials, AP backups, profile PSKs, deployment secrets, assignment secrets, and rollback secrets: purpose-separated AES-256-GCM.
- Browser sessions: server-side, Secure/HttpOnly/SameSite cookies, CSRF, idle/absolute expiration, and login throttling.
- AP identity: TLS certificate and SSH host-key pinning with trust invalidation on change.
- AP addressing: literal IPv4 constrained by reviewed CIDRs.
- REST: TLS 1.2 minimum.
- SSH: modern algorithms; SHA-1, DSA, CBC, and 3DES compatibility is not enabled.
- Containers: non-root application user, read-only application filesystems, all capabilities dropped, `no-new-privileges`, bounded PIDs/logs, no Docker socket, no PostgreSQL host port.
- Platform policy: unknown, unreviewed, newer-than-catalog, and AOS-10 targets fail closed.
- Supply chain: digest-pinned signed base images, Trivy scans, EOL rejection, CycloneDX SBOMs, and CISA KEV matching.

## Validation completed in the source environment

The release verification path covers:

- Python, JavaScript, and shell syntax;
- migration through `0003_v013`;
- unit and integration tests;
- exact equality between packaged and operator-visible catalogs;
- at least 90 catalog entries;
- AP-515 minimum/maximum policy;
- AP-725 Instant minimum policy;
- AOS-10-only AP-503R detection policy;
- generic parsing for AP-515, AP-605H, AP-635, and AP-765EX;
- AOS-10 write blocking;
- unknown-model/read-only behavior;
- profile-band compatibility;
- hash-pinned overlay install, removal, and digest mismatch rejection;
- Compose hardening and no Docker socket;
- bootstrap, TLS preflight, and secret rotation;
- existing v0.1.2 deployment/rollback safety tests.

Final pass counts and archive checksums are recorded in the release delivery response and generated artifacts.

## Required deployment-host and hardware validation

The source packaging environment cannot substitute for current deployment-host scanning or representative Aruba hardware. Before production approval:

1. verify archive and embedded source manifest;
2. run `scripts/verify.sh` and `scripts/preflight.sh`;
3. lock signed base images to immutable digests;
4. run the complete Trivy/Cosign/SBOM/EOL/KEV gate;
5. start only the images that passed the gate;
6. rediscover every AP after upgrade;
7. test one representative device for each model/firmware family to be deployed;
8. validate backup, apply, remove, failure, automatic rollback, and manual rollback;
9. validate association, authentication, VLAN, DHCP, DNS, and gateway behavior;
10. restore PostgreSQL plus the original master key and confirm encrypted data recovery.

No static catalog or dependency scan can guarantee the absence of unknown or future defects/CVEs. Approval is tied to the exact source manifest, image IDs, signed digests, SBOMs, scanner databases, platform catalog digest, deployment policy, hardware test evidence, and review date.

## Documentation

- `README.md` — complete deployment and operation commands.
- `docs/BUILD-NOTES.md` — detailed subsystem build record.
- `docs/PLATFORM-CATALOG.md` — exact model inventory and catalog workflow.
- `docs/ARCHITECTURE.md` — runtime, compatibility, and deployment architecture.
- `docs/INSTALL.md` — focused installation checklist.
- `docs/OPERATIONS.md` — operations, backup, restore, and catalog runbook.
- `docs/SECURITY.md` — threat controls and release gate.
- `docs/UPGRADE.md` — v0.1.2 to v0.1.4.5 procedure.
