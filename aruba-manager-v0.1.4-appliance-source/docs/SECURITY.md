# v0.1.4 Security Architecture

## Security objectives

v0.1.4 is designed to prevent a convenient appliance installer from becoming a
high-privilege infrastructure backdoor. The design assumes the release archive,
operator workstation, network path, temporary token, Proxmox host and appliance
first boot are all potential attack surfaces.

## Threat model

### Threats addressed

- replacement or modification of the QCOW2 after signing;
- replacement of the signed Proxmox admission policy;
- using a certificate bundled by an attacker as its own trust anchor;
- interception of Proxmox API traffic;
- misuse of a permanent or root-equivalent Proxmox credential;
- token reuse after deployment;
- deployment onto an unreviewed or under-patched Proxmox host;
- leakage of the token secret through answer files or command arguments;
- leakage of the application bootstrap password through guest logs;
- persistence of the one-time configuration ISO after initialization;
- downloading mutable application dependencies during first boot;
- silent configuration of an unsupported future Proxmox major release;
- accidental deletion or modification of unrelated VMs and storage content.

### Threats requiring external controls

- compromise of the release signing private key;
- compromise of the build host before signing;
- malicious firmware or hardware below the guest operating system;
- unknown vulnerabilities not yet represented in scan databases;
- malicious or compromised Proxmox administrators;
- operator workstation compromise while the token is in memory;
- weak enterprise DNS, PKI, firewall, backup or physical access controls;
- vulnerabilities in Aruba AP firmware managed after deployment.

## Release trust

The release manifest includes the name, SHA-256 and size of every distributed
artifact. It is signed using RSA with SHA-256. The deployers verify:

1. expected out-of-band signing certificate SHA-256;
2. certificate presented in the release;
3. manifest signature;
4. release version;
5. exact QCOW2 name, size, SHA-256 and QCOW2 magic;
6. exact signed host policy;
7. all other artifacts when `verify-release.sh` is run.

The file `TRUSTED-SIGNING-CERTIFICATE-SHA256` remains in the release for
consistency checks and publication convenience. It is not accepted as the sole
trust source.

## Build trust

The production build:

- validates Canonical's detached checksum signature;
- validates the expected Ubuntu cloud-image signing-key fingerprint;
- records the exact base QCOW2 digest;
- pins container base images to immutable digests;
- verifies supported image signatures;
- scans source, infrastructure configuration, built container images and the
  final guest root filesystem;
- creates CycloneDX SBOMs;
- checks CISA Known Exploited Vulnerability matches;
- rejects EOL base operating systems and disallowed HIGH/CRITICAL findings;
- embeds only the exact images built and scanned in that release;
- records tool and build metadata;
- signs after all release artifacts are complete.

First boot refuses to build containers from public registries. It verifies and
loads the embedded OCI bundle.

## Proxmox trust

The deployer uses TLS in one of two modes:

- standard system PKI validation; or
- exact SHA-256 pin of the Proxmox server certificate.

Disabling PKI validation without a pin is rejected. In exact-pin mode the TLS
connection is established and the peer certificate is checked before the API
token or upload body is transmitted.

The deployer queries:

```text
GET /version
GET /nodes/{node}/apt/versions
```

The package response is checked against the signed
`proxmox-host-policy.json`. The v0.1.4 policy is reviewed for Proxmox VE 9.x and
requires at least:

```text
pve-manager  9.2.25
qemu-server  9.2.14
pve-qemu-kvm 11.1.3-1
```

It also rejects a protected package when the API reports a newer candidate than
the installed version. `pve-manager` must report the same running and installed
version.

The policy has a review date and a fail-closed review expiration. The v0.1.4
window ends after 2026-12-02 and must be replaced by a refreshed signed release.
It must also be replaced for a future Proxmox major version. This avoids treating “newer” as automatically
compatible or safe.

## Temporary token

The token:

- is created with privilege separation and a random default token name;
- expires automatically;
- is scoped to one pool, one node, one staging datastore, one destination
  datastore and one bridge/VNet path;
- has no user/ACL modification privilege;
- has no backup, cluster, HA, shell or host configuration privilege;
- is held in process memory only by the deployer;
- is never accepted from a JSON answer file;
- should be revoked immediately after deployment;
- is located for revocation through a root-only non-secret state file.

The backing user and token both receive the same narrow ACLs because the token's
effective permissions are the intersection of the two subjects.

## One-time configuration media

The local deployer creates an ISO-9660 image with volume label `ARUBACFG`. It
contains:

- appliance instance UUID;
- hostname and FQDN;
- application IP and HTTPS port;
- Aruba AP management CIDRs;
- application administrator username;
- randomly generated bootstrap password;
- time zone.

Controls:

- file is created in a process-owned temporary directory;
- ISO is uploaded only after release and host validation;
- guest mounts media read-only with `nosuid,nodev,noexec`;
- configuration schema and every field are validated;
- password is never echoed by first boot;
- normalized copy exists only under `/run`;
- deployer detaches and deletes the ISO after health succeeds;
- first-boot unit disables itself after successful initialization.

The temporary token can delete only content in the dedicated staging datastore.

## Guest hardening

The appliance includes:

- root password locked;
- SSH root login disabled;
- SSH password and keyboard-interactive authentication disabled;
- modern public-key authentication only through cloud-init;
- forwarding, tunneling and X11 disabled;
- SSH host keys regenerated per instance;
- machine ID cleared before image distribution;
- Docker daemon configured for no-new-privileges, local log rotation,
  live-restore and disabled userland proxy;
- application containers running non-root where practical;
- dropped container capabilities and read-only filesystems;
- no Docker socket inside application containers;
- internal-only database network;
- first-boot and application systemd hardening controls;
- security-only Ubuntu unattended updates enabled with automatic reboot disabled;
- QEMU guest agent enabled;
- application secrets generated per instance;
- encrypted AP credentials and backups.

## Secrets inventory

| Secret | Location | Required for recovery |
|---|---|---:|
| Proxmox temporary token | Operator process memory | No |
| Application bootstrap password | Printed once and root-only guest file until rotated | No after password change |
| PostgreSQL password | Appliance secret file | Yes |
| Application master encryption key | Appliance secret file | Yes |
| TLS private key | Appliance secret file | Yes unless reissued |
| AP credentials | Encrypted in PostgreSQL | Yes, with master key |
| Release signing private key | External signer only | No for runtime; yes for future releases |

Back up the application master key separately from the database. A database
restore without that key cannot decrypt stored AP credentials or configuration
backups.

## Scanner interpretation

A passing scan means the selected tools did not find a release-blocking issue in
the data available at the scan time. It does not prove that:

- no vulnerability exists;
- a package will remain safe later;
- every exploit has been disclosed;
- an AP firmware image is safe;
- the build host was uncompromised.

Record scanner versions, database timestamps, SBOM digest, manifest digest,
QCOW2 digest, signing certificate fingerprint and approval date. Rebuild or
reassess when new relevant advisories appear.

## Recommended network policy

Permit inbound to the appliance only from approved administrative networks:

```text
TCP 8443  GUI/API
TCP 22    Linux administration
ICMP      diagnostic policy as approved
```

Permit outbound from the appliance only as required:

```text
TCP 443/4343  Aruba Instant REST
TCP 22        Aruba SSH fallback
UDP/TCP 53    DNS
UDP 123       NTP
TCP 443       approved update/integration endpoints
TCP 25/465/587 optional SMTP relay
UDP/TCP 514   optional syslog
```

Use Proxmox firewall, upstream firewall policy, or both. The deployment script
does not guess source networks and automatically lock the operator out.

## Reporting a security issue

Preserve:

- exact release manifest;
- QCOW2 digest;
- signing certificate fingerprint;
- Proxmox task IDs;
- sanitized application support bundle;
- relevant journal and container logs;
- scanner reports and timestamps.

Never include token secrets, master keys, AP passwords, RADIUS secrets,
application session cookies or private TLS keys in a support bundle.
