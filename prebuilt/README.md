# Prebuilt artifacts

This directory accelerates operator and guest installation while preserving source verification.

## Included

- `windows-amd64/ArubaManagerBootstrapInstaller.exe`
- `windows-arm64/ArubaManagerBootstrapInstaller.exe`
- a `source.sha256` fingerprint next to each executable
- `aruba-manager-app-source-0.1.4.5.tar.gz`
- its SHA-256 sidecar

The launcher calculates the same source fingerprint at runtime. It uses a packaged executable only when the fingerprint matches the complete installer source plus the embedded application manifest.

The application archive contains exactly the files admitted by `app-source/SOURCE-MANIFEST.sha256` plus that manifest. The Go installer verifies the sidecar before streaming the archive into the NoCloud ISO.


## Audit-build toolchain

The corrected executables were cross-compiled with the package-pinned Go 1.27.3 toolchain (CGO disabled, trimmed paths). Build metadata identifies inspection-repair-20261114. They are unsigned; native Windows launch and live Proxmox deployment still require validation. See INSPECTION-REPAIR-REPORT.md for the current evidence.

## Optional release artifacts

A release engineer can add:

- `aruba-manager-images-amd64.tar.gz`
- `aruba-manager-images-amd64.tar.gz.sha256`
- the exact pinned Canonical Ubuntu image named in `source/main.go`

Create the image bundle on a networked AMD64 Docker release host with:

```bash
cd app-source
./scripts/build-prebuilt-images.sh ../prebuilt/aruba-manager-images-amd64.tar.gz
```

The build script requires immutable base-image locks and verifies runtime metadata and non-root users. Run the security scan and organization release gates before distribution.

No optional artifact is trusted merely because it exists. A present but invalid digest, size, label, release, or runtime user causes installation to stop.
