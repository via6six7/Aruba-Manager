# Installation checklist

This is the focused production installation sequence. See `README.md` for explanations and acceptance boundaries.

## 1. Verify and extract

```bash
sha256sum -c aruba-manager-v0.1.4.5.sha256
tar -xzf aruba-manager-v0.1.4.5.tar.gz
cd aruba-manager-v0.1.4.5
sha256sum -c SOURCE-MANIFEST.sha256
chmod 700 .
chmod 750 scripts/*.sh db/entrypoint.sh
```

## 2. Verify host tools

```bash
docker version
docker compose version
openssl version
python3 --version
node --version
curl --version
trivy --version
cosign version
```

## 3. Bootstrap secrets and initial TLS

```bash
APP_HOSTNAME=aruba-manager.example.net \
APP_IP=10.20.30.40 \
./scripts/bootstrap.sh
```

## 4. Configure `.env`

```bash
nano .env
```

Required review:

```dotenv
APP_ENV=production
HTTPS_BIND_ADDRESS=10.20.30.40
HTTPS_PORT=8443
ALLOWED_HOSTS=aruba-manager.example.net,10.20.30.40,localhost,127.0.0.1
TLS_EXPECTED_NAME=aruba-manager.example.net
AP_ALLOWED_CIDRS=10.50.20.0/24
ALLOW_WILDCARD_BIND=false
ALLOW_BROAD_AP_CIDRS=false
ALLOW_PUBLIC_AP_CIDRS=false
PLATFORM_CATALOG_OVERLAY_FILE=
PLATFORM_CATALOG_OVERLAY_SHA256=
```

## 5. Replace the laboratory certificate

```bash
install -m 600 /secure/path/fullchain.pem secrets/tls.crt
install -m 600 /secure/path/private-key.pem secrets/tls.key
```

Validate:

```bash
openssl x509 -in secrets/tls.crt -noout -checkhost aruba-manager.example.net
openssl x509 -in secrets/tls.crt -noout -subject -issuer -dates -ext subjectAltName
```

Compare certificate/key public-key hashes:

```bash
openssl x509 -in secrets/tls.crt -pubkey -noout \
  | openssl pkey -pubin -outform DER | sha256sum
openssl pkey -in secrets/tls.key -pubout -outform DER | sha256sum
```

## 6. Verify source and environment

```bash
./scripts/verify.sh
./scripts/preflight.sh
```

## 7. Pin and scan images

```bash
./scripts/lock-images.sh
grep -E '^(PYTHON_BUILD_IMAGE|PYTHON_RUNTIME_IMAGE|POSTGRES_IMAGE)=' .env
./scripts/security-scan.sh
```

Review:

```bash
find security/reports -maxdepth 1 -type f -printf '%f\n' | sort
cat security/reports/built-images.txt
```

## 8. Start approved images

```bash
docker compose up -d --no-build
docker compose ps
docker compose logs --tail=300 db migrate api worker
```

## 9. Check health

```bash
curl --fail --show-error --silent \
  https://aruba-manager.example.net:8443/healthz
curl --fail --show-error --silent \
  https://aruba-manager.example.net:8443/readyz
```

With the bootstrap certificate:

```bash
curl --fail --show-error --silent \
  --cacert secrets/tls.crt \
  https://aruba-manager.example.net:8443/healthz
```

## 10. First login

```bash
sudo cat secrets/bootstrap_admin_password
```

Open:

```text
https://aruba-manager.example.net:8443/
```

Change the bootstrap password, then rotate the bootstrap file:

```bash
./scripts/rotate-bootstrap-secret.sh
```

## 11. Onboard and qualify a laboratory AP

1. Create an encrypted credential profile.
2. Import a literal AP management IPv4.
3. Run credential-free identity probe.
4. Verify fingerprints independently.
5. Approve trust and assign credentials.
6. Run discovery.
7. Confirm exact model, firmware, OS family, management mode, and compatibility.
8. Confirm encrypted backup.
9. Apply a low-risk test profile to one AP.
10. Validate client/data-plane behavior and rollback.

## 12. Optional catalog overlay

Do not install an overlay merely because a model is new. Review official support and test the adapter first.

```bash
cp platforms/operator-catalog.example.json /secure-review/operator-catalog.json
nano /secure-review/operator-catalog.json
./scripts/install-platform-overlay.sh /secure-review/operator-catalog.json
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

### Docker Compose file-backed secrets (required for non-root containers)

After creating or rotating secrets, execute as root from the extracted app root:

```bash
sudo ./scripts/prepare-compose-secrets.sh
./scripts/preflight.sh
```

Docker Compose file-backed secrets preserve host UID/mode. This installer runs
containers as UID 65532. Do not `chmod 644` credentials or edit Compose to run
containers as root. The one-click installer performs this automatically and
probes both database and migration container secret mounts before startup.
