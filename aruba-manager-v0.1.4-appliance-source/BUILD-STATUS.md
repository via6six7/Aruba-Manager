# v0.1.4 Build Status

## Completed in this packaging environment

- 19 appliance/deployer unit tests passed;
- 58 application tests passed;
- database migrations 0001 through 0003 passed;
- 97 Aruba platform catalog records validated;
- Python deployer compilation passed;
- Proxmox API TLS pin and token-header tests passed;
- bad TLS pin was proven to fail before Authorization transmission;
- streamed multipart upload passed against a local HTTPS mock server;
- one-time ISO-9660 generation and validation passed;
- appliance configuration, private-CIDR, and password validation passed;
- Proxmox host minimum, pending-update, running-version, and review-expiry
  boundary tests passed;
- RSA signed-manifest, external certificate-pin, tamper, and symlink-rejection
  tests passed;
- shell syntax, JSON syntax, Python compilation, and PowerShell static validation
  passed;
- CI actions are pinned to full commit SHA values;
- application bootstrap, production preflight, and bootstrap-secret rotation
  tests passed;
- source-manifest and archive-safety validation passed.

## Not executable in this packaging environment

The runtime used to prepare this source package did not provide a Docker daemon,
QEMU tools, libguestfs, Trivy, Cosign, a Windows PowerShell runtime, or a live
Proxmox VE node. Consequently, this package does **not** pretend to contain a
tested production QCOW2 binary.

The included pipeline builds the real QCOW2 on a controlled Ubuntu 24.04 LTS
builder and fails closed when required scanners, verified base material, signed
host policy, or signing inputs are absent. The finished binary must pass the
deployment-host and appliance acceptance checklist before production use.

This distinction is deliberate: an unbooted QCOW2 carrying a plausible filename
would be less trustworthy than a complete build pipeline with an explicit
acceptance boundary.
