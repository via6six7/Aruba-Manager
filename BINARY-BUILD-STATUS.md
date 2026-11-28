# v0.1.5.2-alpha.11 Prebuilt Artifact Status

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

Both executables in this package were rebuilt for v0.1.5.2-alpha.11 with the
package-pinned **Go 1.27.3** toolchain (the build info embedded in each executable
records `go1.27.3`). The compiler archive was downloaded from go.dev and its SHA-256
was verified; go.dev's published hash for the Windows archive equals the pin in
`Build-And-Launch.ps1`. The build host was a Linux workstation, not an approved
release host. Before production distribution, rebuild both architectures on an
approved release host, rerun the test/vet/package gates, update the source
fingerprints and package manifest, and Authenticode-sign the executables.

Earlier packages stated that their executables were built with Go 1.23.2. The
executables in v0.1.4.14-alpha.1 actually record `go1.27.3` in their build info, so
that statement was inaccurate for that package.

The package retains the Go 1.27.3 AMD64 source-build fallback in
`Build-And-Launch.ps1`.

## Build properties

Both Windows executables are cross-compiled with:

```text
CGO_ENABLED=0
GOOS=windows
GOARCH=amd64 or arm64
-trimpath
-buildvcs=false
-s -w -H=windowsgui
-X main.version=0.1.5.2-alpha.11 -X main.commit=packaged-prebuilt
```

They remain alpha artifacts until organization Authenticode signing and target-host malware/EDR validation are completed.
