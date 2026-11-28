# Roadmap

## v0.1.4.5 — delivered

- Capability-driven platform catalog instead of a four-model allowlist.
- Reviewed exact-model policy across current Instant AOS-8 and AOS-10 support tables.
- AP-515 and broader 2xx/3xx/5xx/6xx/7xx onboarding.
- Model-specific Instant minimum/maximum versions.
- AOS-10/Central detection and local-write blocking.
- Generic AP/IAP model parser.
- Per-AP compatibility status/reason/catalog version/write eligibility.
- Searchable Platform Catalog GUI.
- Compatibility-aware deployment target selection and warnings.
- Hash-pinned operator catalog overlay.
- Migration requiring rediscovery before write eligibility.

## v0.1.4.5 — operations, identity, and observability

- Scheduled inventory, backup, and compliance polling.
- AP health, identity-change, job-failure, catalog-policy, and drift alerts.
- Prometheus metrics endpoint.
- Optional syslog and signed webhook notifications.
- Backup schedules and retention controls.
- Multi-user administration, roles, and account lifecycle.
- OIDC integration with local break-glass administration.
- Deployment approval/four-eyes workflow.
- Platform acceptance evidence records by exact model/firmware.

## v0.1.5 — WPA3 and 6 GHz capability module

- WPA3-Personal/SAE.
- WPA3-Enterprise variants.
- Enhanced Open/OWE and PMF policy.
- Explicit 6 GHz SSID support.
- Dynamic 2.4/5/6 GHz band combinations.
- Runtime radio/regulatory capability discovery.
- AP-605H/AP-615/AP-634/AP-635/AP-654/AP-655/AP-67x and 7xx fixtures.
- Per-model/per-firmware validation and rollback.

## v0.1.6 — RF controls

- Structured radio enable/disable, channel width, channel, and TX-power profiles.
- Regulatory-domain-aware validation.
- Specialized bridge-radio handling.
- RF change preview, canary, verification, and rollback.
- Co-channel/interference visualization.
- Recommendation-only optimization before automation.

## v0.2 — floor plans and heatmaps

- Safe blueprint upload and image/PDF processing.
- Floor scale, wall, and material calibration.
- Drag-and-drop AP placement and mounting metadata.
- Predictive 2.4/5/6 GHz overlays with explicit limitations.
- Measured survey-point import and interpolated heatmaps.
- Client RSSI/SNR and roaming overlays.

## Later candidates

- Aruba Central/AOS-10 connector as a separate management adapter.
- Controlled firmware orchestration and image verification.
- RADIUS server object management.
- ACL/role and captive-portal profile management.
- High-availability manager topology.
- Signed export/import of desired-state profiles and platform overlays.
- Wi-Fi 7 EHT/MLO policy after vendor/API/hardware validation.
