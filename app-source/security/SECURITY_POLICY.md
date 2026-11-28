# Aruba Standalone Manager v0.1.4.5 security release policy

A v0.1.4.5 build is not approved for production when any of the following remains unresolved:

- HIGH or CRITICAL vulnerability finding in a built image, source/dependency tree, or configuration scan;
- any CISA Known Exploited Vulnerability affecting an included component;
- end-of-life base operating system;
- mutable or unsigned base-image input for the approved build;
- secret/private key in source control or a release archive;
- privileged container, Docker socket, host network/PID namespace, or added Linux capability;
- PostgreSQL published to the host without an approved exception;
- AP target outside reviewed CIDR/port policy;
- AP credentials sent before identity trust;
- changed TLS certificate/SSH host key accepted automatically;
- arbitrary CLI/REST input exposed to the user;
- SSID write without a fresh encrypted backup and committed rollback state;
- unmanaged same-name SSID overwrite/adoption;
- manager-owned drift bypass;
- multi-AP deployment without a canary;
- local write to AOS 10/Central-managed firmware;
- local write to an unknown, uncataloged, below-minimum, above-reviewed, or disabled platform entry;
- platform overlay without an exact SHA-256 pin;
- platform overlay digest/schema mismatch;
- catalog policy enabled without vendor review and representative hardware write/rollback evidence;
- failed test, migration, preflight, Compose validation, backup/restore drill, or representative hardware test.

## Required evidence

Retain:

- release archive checksum and embedded source-manifest result;
- `scripts/verify.sh` and `scripts/preflight.sh` results;
- base-image digest and Cosign verification result;
- built application/database image IDs;
- Trivy image/source/IaC JSON reports;
- CycloneDX SBOMs;
- CISA KEV catalog snapshot and comparison result;
- active built-in catalog version and operator-overlay SHA-256;
- deployment `.env` review with secrets removed;
- AP exact model/firmware/mode acceptance record;
- database plus master-key restore-drill record;
- documented exceptions, owner, expiry, and compensating controls.

## Gate behavior

`scripts/security-scan.sh` fails closed when required tools, signatures, vulnerability data, or the KEV catalog are unavailable or malformed. An unavailable current scan is not a clean scan.

Catalog loading and preflight fail closed when the overlay path/digest is incomplete, the file is missing, the digest differs, or schema/entry validation fails.

Scanner output and catalog data are evidence, not permanent guarantees. Vulnerability data, exploitability, firmware behavior, and vendor platform tables change. Rebuild, re-scan, re-review the catalog, and repeat representative hardware testing after relevant changes.
