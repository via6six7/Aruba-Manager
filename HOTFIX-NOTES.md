# Aruba Manager Installer v0.1.5.1-alpha.2 — Web GUI Freeze Fix and Stricter Install Acceptance

## Problem found on a live install (2026-11-20)

An installation of v0.1.4.14-alpha.1 completed with no errors and the installer
reported success, but every browser request to `https://<appliance>:8443/` timed
out. The VM, SSH, the firewall, PostgreSQL, and all four containers were healthy;
`docker stats` showed the `api` container at about 101% CPU.

**Root cause.** `MaxBodySizeMiddleware` (`app-source/backend/app/middleware.py`)
replays the buffered request body through a replacement `receive()`. After the
buffered messages were replayed it returned a synthetic `http.request` message
forever instead of awaiting the server's real `receive()`. Starlette's
`FileResponse` — which `StaticFiles` uses to serve the GUI at `/`, `/app.js`, and
`/styles.css` — runs a disconnect listener that is effectively
`while True: await receive()`. A `receive()` that never suspends means that loop
never yields to the event loop, so the whole API process stopped serving: the
kernel kept accepting TCP connections, but no TLS handshake or HTTP request was
ever answered.

**Why installation looked successful.** JSON routes such as `/readyz` never touch
that code path. The installer's external check, the guest's own check, and the
Docker health check all request only `/readyz`, so they passed until the first
request for the GUI wedged the process.

## Changes

- **Fix:** after replaying the buffered body, `replay_receive` now defers to the
  server's real `receive()` (one line in `middleware.py`).
- **Regression tests (application):** two new tests in `tests/test_middleware.py`.
  Both fail against the previous middleware; the second reproduces the freeze and
  therefore runs in a subprocess with a hard timeout so a regression fails fast
  instead of hanging the suite.
- **Stricter install acceptance (installer):** the Windows installer's external
  readiness probe now accepts an appliance only if `/readyz` matches this
  deployment, `GET /` serves the Aruba Manager GUI page (HTTP 200, HTML, expected
  title), and `/readyz` still answers afterwards. A failure is reported to the
  operator as a warning and, at timeout, as a specific error ("`/readyz` answered,
  but the web GUI acceptance check did not pass …").
- **Stricter install acceptance (guest):** the first-boot script's health loop
  applies the same three-step check before it prints "Aruba Manager is ready", so
  the console can no longer announce success while the GUI is dead.
- **Tests (installer):** Go tests cover the external probe (GUI returns 503,
  wrong document, API stops answering after the GUI request) and execute the
  guest's real health loop in bash with a stubbed `curl` (Unix build hosts only).
- **Test portability:** the guest proxy-parser test no longer fails on Windows hosts
  where `python3` is the Microsoft Store alias stub. It runs each candidate interpreter
  before trusting it, falls back to `python`, and skips only if none works. The
  launcher's source-fallback build runs `go test`, so this removes a way for that
  fallback to fail on such machines. Test-only change; the executables are unaffected.
- Package version, ISO volume label, UI version strings, launchers, and notes were
  updated. The embedded application release is unchanged (`0.1.4.5`), consistent
  with earlier hotfixes. The Windows executables were rebuilt (see
  `BINARY-BUILD-STATUS.md`).

## Upgrading an existing appliance without reinstalling

An appliance created from v0.1.4.14-alpha.1 can be repaired in place by running a
patched copy of `middleware.py` through a Compose override (this is what was done
on the live VM). The override survives reboots:

```bash
cd /opt/aruba-manager
sudo cp backend/app/middleware.py middleware.fixed.py
sudo sed -i 's|^            return {"type": "http.request", "body": b"", "more_body": False}$|            return await receive()|' middleware.fixed.py
sudo chmod 644 middleware.fixed.py
grep -n 'return await receive()' middleware.fixed.py      # must print exactly one line
printf 'services:\n  api:\n    volumes:\n      - ./middleware.fixed.py:/app/app/middleware.py:ro\n' | sudo tee compose.override.yaml >/dev/null
sudo docker compose up -d --no-build --no-deps api
```

Remove `middleware.fixed.py` and `compose.override.yaml` when the appliance is
rebuilt from this package. The same defective middleware was found in every earlier
package that was checked (v0.1.4.13-alpha.1, its `dbfix` rebuild, and
v0.1.4.14-alpha.1), so any unpatched VM built from them will freeze on the first
browser request.

## Validation and its limits

See `VALIDATION-RESULTS.txt`. Not performed: a live Proxmox install from this
package, Authenticode signing, a build on an approved release host, and testing
against physical Aruba APs.

# Aruba Manager Installer v0.1.4.14-alpha.1 — Outbound Proxy and Corporate CA Support

## Problem found by first-boot simulation (2026-11-18)

The repaired first-boot script was executed as root in an Ubuntu 24.04 guest on a
corporate network. Every external HTTPS destination (download.docker.com,
pypi.org, files.pythonhosted.org, cgr.dev) was reachable only through an HTTP
proxy that re-signs TLS with an internal CA. The installer had no proxy or CA
support, so first boot stopped at the connectivity check with
`curl: (60) SSL certificate problem`, before Docker or the database.

## Changes

- **Wizard:** optional *Outbound HTTP proxy*, *Proxy bypass list*, and
  *Corporate root CA file (PEM)*. Proxy URLs must be `http(s)://host[:port]`
  without credentials, path, or query. Bypass entries must be host names,
  `.domain`/`*.domain` suffixes, IPv4 addresses, or IPv4 CIDRs. CA files must
  contain only PEM `CERTIFICATE` blocks that parse as X.509; certificates that
  declare themselves non-CA (a server certificate exported by mistake) are
  rejected. All values are normalized before use.
- **Guest first boot:** the payload is now located *before* the first `apt-get`,
  and a new `network_proxy` stage (re-validating every value) installs the CA
  certificates with `update-ca-certificates` and configures the proxy for apt
  (`/etc/apt/apt.conf.d/95aruba-manager-proxy`), curl/scripts (process
  environment and `/etc/profile.d/aruba-manager-proxy.sh`), and Docker Engine
  (`docker.service.d/aruba-manager-proxy.conf`). The bypass list always contains
  loopback plus the appliance's own IP and name; the readiness probe also uses
  `--noproxy '*'`.
- **Image builds:** the proxy is passed only as BuildKit's predefined proxy build
  arguments (not persisted in image history). The corporate CA is passed as the
  optional BuildKit secret `build_ca` (`secrets/build_ca.pem`); the application
  Dockerfile appends it to the builder's trust bundle for `pip` only. Neither
  the proxy nor the CA is present in the runtime image or in any running
  container, so AP-management traffic never traverses the proxy.
- `scripts/build-prebuilt-images.sh` accepts `BUILD_CA_FILE=/path/ca.pem` for
  release hosts behind the same kind of proxy.
- Both Windows executables were rebuilt from this source with the pinned Go
  1.27.3 toolchain (`go test`, `go vet`, UI smoke test passing).

## Validation

- Go tests cover URL/bypass/CA validation (including credentials, shell
  metacharacters, IPv6, leaf certificates, private keys, DER input), config
  serialization, stage ordering, absence of runtime-container proxy injection,
  and execution of the guest-side parser against hostile `APP.CFG` values.
- The full first-boot script was run as root in a clean Ubuntu 24.04 guest
  (no corporate CA, no proxy environment) on a network whose only internet path
  is a TLS-inspecting proxy, with `APP.CFG` proxy/CA fields generated by the
  installer's own validation code from the real 158-certificate corporate
  bundle. Result: CA installed, proxy configured, Docker repository and Engine
  installed over HTTPS, registry digests resolved, application image built from
  source with `pip` behind the proxy, database healthy, migrations complete,
  readiness `{"status":"ready"}`, `bootstrap complete`. Zero certificate errors.
  Running `api`, `worker`, and `db` containers carry no proxy variables; the
  runtime image contains no CA bundle and no proxy in its history.
- Limits of that run: the guest used the host's Docker daemon, so the guest-side
  `docker.service.d` proxy drop-in was written but not exercised by a daemon
  restart (base images were pre-seeded); firewall/systemd steps were stubbed.
  The 50-certificate bundle cap was raised to 500 after the real bundle (158
  certificates) exceeded it.

# Aruba Manager Installer v0.1.4.13-alpha.1 — Database and Watchdog Repair

## Database first-boot repair (2026-11-18)

The earlier repair below bounded and instrumented the database stage but did not
remove the reasons the database could never become usable. Three independent,
deterministic defects sat in the path; each one alone stops installation:

1. **Secrets unreadable inside containers.** Compose file secrets are bind
   mounts that preserve host ownership (secret `uid`/`gid`/`mode` are ignored
   outside Swarm — verified against Docker Compose v5). The bootstrap created
   them `root:root 0600`; every container runs as `65532:65532`. The database
   exited immediately ("missing admin password secret"), restarted under
   `restart: unless-stopped`, and never reached health.
2. **`initdb` cannot run as UID 65532 in the Chainguard image.** The image
   defines only `postgres` (UID/GID 70) and Wolfi's base passwd has no 65532
   entry. `initdb` aborts with "could not look up effective user ID 65532: user
   does not exist" (reproduced).
3. **Application containers were refused by `pg_hba.conf`.** The custom
   entrypoint relied on initdb's default `pg_hba.conf`, which authorizes only
   127.0.0.1/::1. `pg_isready` still reports healthy, so the stack advanced to
   `migrate`, which failed with "no pg_hba.conf entry for host 172.x" (reproduced),
   leaving the API and worker stopped.

Corrections (application source only; installer executables are unchanged):

- `scripts/bootstrap.sh` sets secret ownership to `65532:65532` (mode 0600);
  `scripts/rotate-bootstrap-secret.sh` preserves it; `scripts/preflight.sh`
  fails early with the exact fix command when run as root and ownership is wrong.
- `db/Dockerfile` registers the `arubadb` UID/GID 65532 and forces the
  entrypoint executable.
- `db/entrypoint.sh` maintains a managed `host <db> <app-role> samenet
  scram-sha-256` rule on every start (repairing older data directories in
  place), pins the socket to `/tmp`, and emits actionable errors.

Validation performed: entrypoint exercised against PostgreSQL 16 (fresh init,
non-loopback SCRAM login, superuser/other-database denial, idempotent restart,
in-place repair of an old-entrypoint data directory, unreadable-secret and
partial-directory refusal); the application's real Alembic migrations and admin
bootstrap run over a non-loopback connection as the least-privilege role, twice;
`scripts/verify.sh` (59 tests plus static, preflight, and rotation gates) passes.
Not performed here: a live Proxmox first boot and a build of the Chainguard
images (no registry access from the validation host).

Because `app-source/SOURCE-MANIFEST.sha256` is part of the launcher fingerprint,
`prebuilt/windows-*/source.sha256`, the prebuilt application archive and its
sidecar, and both root manifests were regenerated. The Go source and both
executables are byte-identical to the previous package.

**Use a fresh VM.** A VM from a failed attempt can be repaired, but the
first-boot automation does not re-run.

## Failures reproduced from the code path

Two separate first-boot failures were reported.

The first stopped because `aruba-manager-db-1` never reached Docker health. The dependent migration, API, and worker services correctly remained stopped.

The second reported that the `services` stage stopped publishing trusted heartbeat updates for more than 15 minutes. The cause was structural: the bootstrap invoked `docker compose up -d db` directly. Docker could block while creating or starting the database container, but that command was outside the heartbeat wrapper. The outer installer therefore had no evidence of progress and declared the stage stalled.

## Corrections

- PostgreSQL creation/startup is bounded to 12 minutes and refreshes the trusted heartbeat every 30 seconds.
- PostgreSQL health is polled explicitly for up to approximately nine minutes, with heartbeat updates during the loop.
- The health check uses TCP on `127.0.0.1:5432` and expands `POSTGRES_USER` and `POSTGRES_DB` inside the container.
- Application migration/service startup is separately heartbeat-wrapped and bounded to 15 minutes.
- Readiness requires the expected status, application release, and unique deployment instance ID.
- Failed database readiness prints Docker health and timestamped PostgreSQL logs immediately.
- Systemd Compose startup/stop operations have explicit bounds.
- An interrupted initialization after `initdb` can resume role/database provisioning; a non-empty directory missing `PG_VERSION` is preserved rather than erased.
- Post-start installer failures preserve and protect the VM for diagnostics while attempting to detach the secret-bearing ISO.
- Large optional image bundles are verified and streamed directly from read-only payload media rather than copied to the VM first.

## Install acceleration

The installer now supports a verified, tiered prebuilt path:

1. packaged Windows AMD64/ARM64 installer;
2. deterministic packaged application payload;
3. optional verified runtime image bundle;
4. secure source-build fallback.

Registry digest locking remains manifest-only and does not pre-pull duplicate layers. When no image bundle is present, BuildKit downloads each required layer during the actual build. When a valid image bundle is present, first boot loads it and does not perform the source container build.

## Security/stability changes in the same pass

- request body size is bounded;
- database TCP connect and pool-acquisition waits are bounded;
- overlapping deployments targeting the same AP are serialized;
- CSRF values use constant-time comparison;
- installer network, CIDR, gateway, timezone, reserved-user, and status-port validation is stricter;
- stalled Canonical downloads have body-idle and overall timeouts and stale partial downloads self-recover;
- generated SSH key files are published atomically and fail closed if Windows ACL restriction fails;
- archive extraction rejects traversal, links, devices, duplicate names, unsafe sizes, and inherited ownership/modes.

## Operational note

Use a fresh staging VM for this build. A VM from the earlier failed attempt may contain a deliberately preserved partial PostgreSQL data directory, and the repaired entrypoint will not erase it automatically.
