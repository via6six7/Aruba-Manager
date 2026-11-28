# v0.1.4.13-alpha.1 Dependency Inventory

## Included in the operator package

- Windows installer executables for AMD64 and ARM64
- complete Go installer source
- deterministic Aruba Manager v0.1.4.5 application payload
- Python dependency lock file
- container build definitions
- database entrypoint and migration files
- release, image-locking, verification, backup, restore, and security-scan scripts

## Windows source-build fallback

Only AMD64 Windows uses the fallback. It downloads:

```text
https://go.dev/dl/go1.27.3.windows-amd64.zip
SHA-256: f26081f438319757f8a1b46d7d0b2c5ec7583d4038e485e0aa725cfde7885fff
```

The packaged executable is preferred and normally avoids this download and local compile.

## Ubuntu cloud image

The installer prefers a packaged image under `prebuilt/`, then a checksum-verified local cache, then the exact Canonical URL and SHA-256 pinned in `source/main.go`.

## New VM without an image bundle

First boot retrieves:

- Ubuntu packages from configured Ubuntu repositories;
- Docker Engine, CLI, Buildx, and Compose from Docker’s signed APT repository;
- immutable Chainguard base images;
- Python packages pinned in `backend/requirements.lock`.

## New VM with a verified image bundle

The guest loads `prebuilt/aruba-manager-images-amd64.tar.gz`, verifies the expected labels, release, and non-root users, and skips registry digest resolution and container builds. Host package installation still occurs.

No unverified fallback is silent: a present but invalid prebuilt artifact is a fatal package error.
