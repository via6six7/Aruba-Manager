# v0.1.4.14-alpha.1 Prebuilt Artifact Status

## Included

- `prebuilt/windows-amd64/ArubaManagerBootstrapInstaller.exe`
- `prebuilt/windows-arm64/ArubaManagerBootstrapInstaller.exe`
- matching `source.sha256` fingerprints for both executables
- `prebuilt/aruba-manager-app-source-0.1.4.5.tar.gz`
- matching SHA-256 sidecar for the application payload

The Windows launcher recomputes the source fingerprint before using an executable. The root package manifest also covers every prebuilt file.

## Not included

- Ubuntu 24.04 cloud image
- `aruba-manager-images-amd64.tar.gz` container-image bundle
- Authenticode signature

The audit environment had no internet, Docker engine, Proxmox host, or organization signing certificate. It would be misleading to fabricate or claim those artifacts. The installer supports each verified prebuilt path, and the release scripts document how an approved release host can add them.

Without the container-image bundle, first boot securely builds the application images from the packaged source. Without the Ubuntu image, the Windows installer downloads the exact checksum-pinned Canonical image and caches it.


## Toolchain qualification

The convenience binaries in this repaired audit archive were rebuilt from the repaired source with the locally available Go 1.23.2 toolchain. They are suitable for staging the repaired workflow, but that compiler is not the package's approved release toolchain. Before production distribution, rebuild both architectures with the checksum-pinned Go 1.27.3 toolchain on an approved release host, rerun the test/vet/package gates, update the source fingerprints and package manifest, and Authenticode-sign the executables.

The package retains the Go 1.27.3 AMD64 source-build fallback. This environment had no network access and could not retrieve that toolchain independently.

## Build properties

Both Windows executables are cross-compiled with:

```text
CGO_ENABLED=0
GOOS=windows
GOARCH=amd64 or arm64
-trimpath
-buildvcs=false
-s -w -H=windowsgui
```

They remain alpha artifacts until organization Authenticode signing and target-host malware/EDR validation are completed.
