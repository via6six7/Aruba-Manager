# Changelog

## 0.1.4.5 — backups, diagnostics, sites and maps, live readings, help (package v0.1.5.2-alpha.9, 2026-11-22)

The application release number stays 0.1.4.5 because the packaged installer binaries pin it; the package version changes. Migrations `0004_backups`, `0005_diagnostics`, `0006_sites`, `0007_observations`, `0008_factory_setup`, `0009_settings_apply`, `0010_wireless_options` and `0011_firmware` add the schema.

### Changed since v0.1.5.2-alpha.8 (wish-list item: a better heat map, compared with other vendors' tools)

- **Heat map v2** (Sites & Maps; `docs/HEATMAP-COMPARISON.md` has the comparison with Ekahau, Hamina and NetSpot read from their own pages): new layers **signal-to-noise** and **co-channel
  interference (SINR)**; a **weakest places** marker; a **channel plan suggestion** (checked against an exhaustive search in the tests) applied only on request; **mounting heights** in the
  distance; **measurements** typed in with a new Measure tool and a **calibration** that fits the path-loss exponent and shows the error before and after; **snap to grid**, **copy and paste**;
  a **PNG** of the floor and a self-contained **HTML report** (picture, coverage figures, weakest places, access points, bill of materials by model, assumptions, measurements) that prints to PDF.
- The layout schema gains `channel_24/5/6`, `height_m` per AP and `measurements` per floor (no migration: the layout is stored as JSON); channels are checked against the planner's lists. The
  heat-map maths was restructured and still passes every earlier hand-computed check unchanged; a plan saved before this release predicts exactly what it did.
- The report builder escapes every value and embeds only a PNG data URL; nothing is sent to the server except the normal Save.
- Not built (listed in the comparison document): calibration from the network's own readings (the needed command output has not been captured), a capacity layer, a power suggestion, floor-to-floor
  loss, PDF/CAD import, rooms from a wall loop.
- Help: the heat-map and editor guides describe the new layers, channels, calibration, reports and shortcuts.

### Changed since v0.1.5.2-alpha.7 (wish-list item: AP firmware images, several to choose from, and upgrades)

- **Added: a firmware image library and per-AP upgrades** (Firmware page, `/api/v1/firmware*`, migration `0011`). Upload as many images as you like; each is streamed to its own volume with
  its SHA-256 (the request body is passed through by `MaxBodySizeMiddleware` without being buffered and cut off at the limit; a duplicate is refused; free space and total size are
  checked). Choose which image each access point gets. An upgrade reads the AP live, refuses a class that does not match or the version it already runs (a downgrade needs confirmation),
  backs up, sends `upgrade-image <address>`, waits for the AP to report the new version (tolerating the reboot) and verifies it. Canary first, first failure stops the batch, never retried,
  never rolled back automatically; a stuck upgrade job is failed, not requeued, by stale-job recovery.
- **Added: the firmware server** (`fwserver` compose service, `app/fwserver.py`): the AP downloads the image itself (`upgrade-image ?` on a real AP-325 says ftp/tftp/http, so it is plain
  HTTP). It serves exactly `/fw/<one-time token>/<name>` to clients inside `AP_ALLOWED_CIDRS`, names the file by the token (never a path from the request), supports Range, records
  progress, mounts the images read-only and has no database or secrets. The installer opens TCP 8089 from the AP networks only (host firewall and Docker's `ARUBA-MANAGER` chain), sets
  `FW_BIND_ADDRESS`, `FW_PORT` and `FIRMWARE_PUBLIC_HOST` in `.env`, and refuses a GUI port equal to the firmware port; `preflight.sh` validates `FW_BIND_ADDRESS` and `FW_PORT`.
- The observe job (Refresh) now also reads `show image version`, stored as the `image` reading, so the Firmware page shows each AP's running and backup version and class.
- **NOT validated on hardware: the upgrade itself.** Read from a real AP-325 (AOS 10.4.1.9): `upgrade-image ?`, `show image version`, `show upgrade info`. No image for the AP's class was
  available, so no upgrade was started. The flow is tested against an imitation AP that really downloads from the real server. The page and the confirmation say this.
- Help: 4 new entries (firmware guide, `upgrade-image`, `show image version / show upgrade info`, a troubleshooter); the what-runs guide lists the new readings.

### Changed since v0.1.5.2-alpha.6 (wish-list item: edit the settings of an AP, WPA3, clusters)

- **Added: editing settings from Network Services.** NTP, syslog (server and a level per category), HTTP proxy (host, port, bypass hosts), SNMP (communities,
  v2c trap hosts, SNMPv3 users), time zone, login banner, and per-AP options (name, LEDs off, Telnet). You send values, never commands: every value is
  validated against a small grammar, the AP commands are generated from it (`app/services/ap_settings.py`), and Preview shows exactly what would be sent with
  secrets masked. Apply is a `settings_apply` job (migration `0009`): a backup, a plan made from the configuration read live from the AP, ONE transaction
  that stops at the first line the AP refuses and discards the uncommitted change instead of committing it (`run_ssh_transaction`), a read-back, and a
  rollback if the read-back does not match. Several APs can be chosen: the first is the canary and the first failure stops the batch. Undo restores the
  earlier values from the backup taken before the change. A job is never retried.
- **The syntax was written to, read back from and removed on a real AP-325** (AOS 10.4.1.9) with the lab AP restored to its saved baseline each time
  (`tests/fixtures/aos10_console/README.txt`, batch 5). Findings that shaped the design: the AP keeps ONE NTP server and ONE syslog server (a second replaces
  the first); removal syntax differs (`no ntp-server` takes no argument, `no snmp-server host` needs the full form); communities and SNMPv3 passwords are stored
  as one-way hashes, so they are write-only and cannot be restored by Undo (the preview says so and asks for confirmation); an uncommitted change is discarded by `end`.
- **Added: Wireless Profiles v2 (migration `0010`).** WPA3-Personal (SAE), WPA2 + WPA3-Personal (transition), Enhanced Open (OWE), MAC authentication, advertise
  AP name, dynamic multicast optimization, deny intra-VLAN traffic and an inactivity timeout, written over SSH. Verified on the same AP-325: all stored as
  written. **A real AP accepts an unknown security mode (`wpa3`) without complaint and stores it as `opensystem` - an OPEN network.** The manager therefore
  sends only the exact words seen stored as written and compares the read-back strictly right after a change; a profile that came out open is a failed
  deployment and is rolled back. The parser no longer reads WPA3 as WPA2 or Enhanced Open as open. An option a profile leaves off is not part of its state, so
  profiles saved before this release keep their state hash (checked against the alpha.6 code) and are not reported as drifted. REST has no verified form for any
  of this: the worker uses SSH for such profiles and refuses when the AP has no trusted SSH identity.
- **Added: Clusters page** (`GET /api/v1/clusters`, read-only). Access points are grouped by the conductor address each reports in its latest `show summary`;
  findings are the AP's own wording (Configuration Dirty, Cluster-Security DTLS disabled, Allow New APs, conductor moves, a different manager). Joining, leaving
  and re-electing a conductor are NOT offered: those commands were not tried, and two factory AP-325s did not join each other. A member's own output has not been captured.
- **Fixed: an SNMP trap host's community was shown in clear.** A real AP prints `snmp-server host <addr> version 2c <community>` with the community in clear, and
  `snmp-server user <name> SHA <hash> AES <hash>` with the hashes after protocol words; the general masking rule did not recognise either, so backup diffs and the
  audit record of a backup change could show them. Both are masked now (this changes the comparison digest of a configuration that has such a line: one extra
  "changed" backup per such AP after the upgrade).
- Error messages and audit records never carry an SNMP community, a trap-host community, an SNMPv3 password or a Wi-Fi passphrase (`safe_command`).
- Help: 10 new entries (settings guide, WPA3 guide, clusters guide, a rollback troubleshooter, and the syntax of ntp-server, clock timezone, banner, name/led/telnet,
  opmode and the SSID options); `x-snmp`, `x-proxy`, `x-syslog-server` and `x-auth-server` move from "expected" to "seen on your AP".
- Tests: 700+ (settings engine against the real stored lines, an imitation AP, the guarded transaction over real SSH, API, UI logic under node and in headless Edge,
  15 deliberate mutations all caught); a real-stack run against PostgreSQL and the real worker container.

### Changed since v0.1.5.2-alpha.5 (the first items of the user's wish list: easier pages)

- **Add a site is one step.** The Add site window takes the site, its first building and floor, and the floor plan image (drop it in or click to choose; PNG or
  JPEG up to 10 MiB, checked in the browser with the same rules as the server), then opens the floor with the Set scale tool ready. A floor with no plan shows a
  large Upload floor plan prompt, and an image can be dropped onto the canvas. If a later step fails the window says exactly what was created.
- **Guests & Clients is visual by default.** Charts of clients by SSID, per access point, by device type, by signal rating and by channel, a card per client with a
  signal meter, and a search; the table is the List tab (the choice is remembered). Signal is rated only where the AP printed a rating word or a dBm value;
  otherwise it is counted as not rated, because the units of that column have not been confirmed. If the overview cannot be drawn the table is shown.
- **Every Wireless behavior option has a one-line explanation**, and so does every other field of the wireless profile window (802.11v says it is not sent on AOS 10).
- **SSH on the Access Points actions.** A window with the address, port, user name and trusted host key, a ready command, Open in my SSH client, Copy, and Show
  password (which asks you to retype your own, audited). A user name or address with unusual characters gets no command or link, because a client could read it as an
  option. A terminal inside the page needs a separate service that can reach the APs (the web server cannot), and is not built yet.
- Help: Sites, Guests & Clients and a new SSH guide say so.

### Changed since v0.1.5.2-alpha.4 (found by running the packaged VM against three real AP-325s)

- **Fixed: a WPA2-Enterprise profile could point at an authentication server that does not exist.** The AP accepts `auth-server <anything>` without
  checking: a deliberately bad profile (`NoSuchServer`) was committed, read back as written, and reported as a success on all three APs, with no warning in
  the preview. The preview now refuses an AP whose latest backup does not define the named server (`auth_server_missing`; the AP's built-in `InternalServer`
  is always allowed), a deployment cannot be queued for it, and the worker checks again against the configuration it reads from the AP right before writing.
  Verified on a real AP-325: the real `wlan auth-server` stanza is parsed, the bad profile is refused before anything is sent, a good one deploys with
  `opmode wpa2-aes` and `auth-server <name>` read back, and removal returns the AP to its previous state. This is also the first time the Security page's
  auth-server parsing has met a real stanza (`ip`, `port`, `acctport`, `key`), and it read it correctly.
- **Added: Show password on the Credentials page.** Device passwords the manager generated during factory setup exist nowhere else, and a console login
  needs them. `POST /api/v1/credentials/{id}/reveal` (administrators only, CSRF) shows one stored password after the administrator types their own
  password again; it is audited without the password (`credential_profile.revealed`, `credential_profile.reveal_refused`), sent with `Cache-Control: no-store`,
  refused with 429 after five wrong passwords in ten minutes, and the page hides it after 30 seconds and when the window closes.
- Help: the deployments, credentials and jobs guides now say so.

### Changed since v0.1.5.2-alpha.3 (controller readiness, tested on real AP-325s)

- **Added: factory-default AP setup.** A factory AP accepts `admin` with its serial number as the password and then forces a new management
  password before it gives a shell (seen on AP-325s, over serial and SSH). Ticking "This access point is at factory defaults" when approving
  the SSH identity queues a `factory_setup` job (migration `0008_factory_setup`): it sets a random 24-character password, stores it encrypted
  in a new credential profile "<AP> device login" that belongs to that AP alone, confirms it with a fresh login, then discovers the AP. The
  new credential is committed before the AP is changed, a broken session is recovered by trying the new password, an AP that is not at
  factory defaults is left alone, and normal operations now stop at the prompt (error `factory_default_ap`) instead of answering it with an
  empty line. Tested against an in-process imitation of the AP and on a real AP-325 (10.4.1.10).
- **Added: writes to AOS 10 access points in local mode.** An AOS 10 AP that reports "Aruba Central: Not Set Up" and "Managed Via: Local"
  is writable (`supported_aos10_local`) on the model and releases that were written to on hardware: AP-325 on 10.4.1.10 and 10.4.1.9. The
  whole cycle (preview with a warning, canary deploy with a backup, read-back, edit and redeploy, rollback, remove) was run through this
  application's API and worker on a real AP of each release and left each AP's configuration as it started (apart from the AP deleting its own
  factory SSID when the first SSID is committed). The AOS 10 SSID profile has no `dot11v` (`% Parse error`), so that setting is no longer sent
  and no longer compared on AOS 10; the preview says so. Every other AOS 10 AP stays read-only.
- **Fixed: a login banner could lead a backup.** "Please change default password to private ones before any other operator." appears at
  the start of the first command's output while an AP still has its default password; it is no longer stored in configurations or bundles.
- 3 new Help entries (factory setup, AOS 10 local mode, the factory prompt): 257 in all.

### Changed in v0.1.5.2-alpha.3 (found by installing alpha.2 on Proxmox VE 9.2.3 and importing a real AP-325)

- **Fixed: no SSH or SFTP connection to port 22 could ever be trusted.** The approved host key was pinned as `[host]:22`, but
  asyncssh looks a connection to the default port up as plain `host`, so the pinned entry never matched and discovery of an
  AP-325 failed with "SSH host key verification failed: Host key is not trusted" right after the fingerprint had been approved
  (and again for SFTP off-host copies to a server on port 22). The entry is now the plain host for port 22 and `[host]:port`
  otherwise (`pinned_known_hosts`, shared by SSH and SFTP). Every earlier test used a non-default port, so none could see it;
  the new test looks the entry up the way asyncssh does at connect time and fails if the old form is put back. An AOS 10 AP
  has no REST port, so for it SSH is the only route, which is why this showed up now.
### Changed since v0.1.5.2-alpha.1 (found by running against a real AP-325 over its serial console)

- **Fixed: a client table with no clients showed two bogus clients.** The AP prints `Number of Clients :0` and
  `Info timestamp :1002` directly under the header and the column cut turned both into rows. Rows now need a MAC-shaped cell, the
  AP's own count caps the rows, and a disagreement is shown. Mutation-checked.
- **Fixed: a factory SSID was listed as a guest network.** Its real configuration says `captive-portal disable`, which was read as a
  portal named "disable". A switched-off portal is now "off" (`captive_portal_off`), and an SSID with no `mac-authentication` line is
  shown as "no line in backup" instead of "not recognised". Found by rendering the Security and Guests & Clients pages from the real
  captures; mutation-checked.
- **The quick snapshot no longer runs `show uplink`** (the AP answers `% Incomplete command.` without arguments) and now runs
  `show ip interface brief` and `show country-codes` (16 commands, each answered on a real AP).
- **Help & CLI guide: 34 entries are now "seen on your AP"**: `show clients`, `clock`, `cpu`, `memory`, `image`, `fault`,
  `config-status`, `radio-mode-history`, `network`, `ip interface brief`, `country-codes`, the refusals of `no paging` and
  `show uplink`, and the running configuration (a sanitised excerpt of a real one). Wording that real output contradicted was
  corrected: `syslog-level` takes the level before the category, `no paging` is refused on AOS 10.4.1.9, and the `*` in `show aps`
  also appears next to a real address.
- New sanitised real captures in `tests/fixtures/aos10_console` (a README says what each is and what is missing).

### Added

- **Scheduler.** The worker enqueues due `backup` jobs on a tick (default 30 s, at most 5 per tick,
  `SKIP LOCKED` row claims). Settings: `SCHEDULER_TICK_SECONDS`, `SCHEDULER_MAX_ENQUEUE_PER_TICK`,
  `SCHEDULER_MAX_EXPORTS_PER_TICK`. Per-AP pause switch.
- **Change attribution** for every backup: `baseline`, `unchanged`, `manager`, or `external`, with
  line counts and an audit event for outside changes. Secret values are neither compared nor shown.
- **Block-aware configuration diff** (`GET /api/v1/backups/{id}/diff`) and a Compare view.
- **Encrypted off-host copies** to an SFTP server (pinned host key, password or key) or a mounted
  folder, with retry/backoff, status, a connection test, and a standalone recovery script
  (`scripts/decrypt-offhost-backup.py`).
- **Dashboard** backup health: last good backup, failures, outside changes, scheduler freshness,
  off-host status; Backups page with schedule, per-AP status and history.
- **Identity and operating-mode facts**, read from `show summary`, `show ap-env`, `show swarm state` and
  `show version` and stored with each AP: managed-via, virtual-controller IP, conductor/member role,
  cluster config-sync state, uptime and reboot cause (shown in the AP details dialog). New discovery
  commands are best-effort, so firmware without them simply yields fewer fields.
- **AP class, serial and cluster members** from the real `show summary` / `show aps` layouts: the
  `AP Class` table (for example Hercules), and the `show aps` table parsed by column position (it has
  blank cells). Stored as `identity.ap_classes` / `ap_class` (only when there is exactly one class) and
  `identity.cluster_members`. A virtual-controller address of `0.0.0.0` is treated as "none yet".
- **AOS 10 explanation corrected.** An AP on AOS 10 that reports `Aruba Central: Not Set Up` is no longer
  described as "Central managed": the reason now says it runs AOS 10, is not connected to Central, that
  this manager manages Instant AOS-8 only, and which Instant range the catalog lists for that model.
- **`externally_managed`** compatibility status: an AP that reports it is managed by something other than
  itself is blocked from local writes in the discover job, the deployment preview and the worker.
- Parsers were written against real output from two AP-325s: Instant 8.10.0.24 (a conductor) and a
  factory-fresh AOS 10.4.1.9; fixtures (identifying values and keys replaced) are in
  `tests/fixtures/instant_8_10_ap325` and `tests/fixtures/aos10_4_ap325_factory_default`.
  Multi-AP clusters have not been seen yet.
- **Diagnostics page.** Health findings per access point (unreachable or identity changed, stale data, cluster
  config-sync, crash-like reboot cause, recent restart, image-server error, blocked platform, failing/overdue
  backups), each quoting its evidence, plus on-demand support bundles: a quick snapshot or a full bundle
  including `show tech-support`. Bundles are collected by the worker over SSH or REST from a fixed allow-list
  of read-only `show` commands (the API takes a profile name, never a command), stored encrypted
  (`diagnostic_bundles`, migration `0005_diagnostics`), kept per access point (`DIAGNOSTIC_RETENTION_PER_AP`,
  default 5), viewed with secrets masked, and downloaded masked (default, best effort) or raw (confirmed and
  audited). Administrator-only except for health and bundle metadata. API: `GET /api/v1/diagnostics`,
  `POST /api/v1/aps/{id}/diagnostics`, `GET|DELETE /api/v1/diagnostics/bundles[/{id}]`,
  `GET .../{id}/view`, `POST .../{id}/export`.
- **Sites & Maps.** Site → building → floor management; upload a PNG/JPEG floor plan, set its scale from two
  points, draw walls (six materials), place planned or inventory access points per band, and draw RF zones
  (coverage with its own target and band, or excluded). A **predicted heat map** (signal, meets-target, APs in
  range) and a per-zone coverage report are computed in the browser. Layouts save as one revision-guarded
  document; replacing a plan with a differently sized image asks before discarding what was drawn. Migration
  `0006_sites`; API `GET /api/v1/rf/model`, `/sites`, `/buildings`, `/floors` (`/plan`, `/scale`, `/layout`).
  Administrator-only to change; everyone can look. The RF model is a planning estimate (typical wall losses,
  log-distance falloff) and is not measured from the APs.
- Plan upload takes the raw image body and reads only the image header (no image library, no multipart parser, no
  new dependency); SVG and PDF are refused; the size limit is raised to 10 MiB for that route only, for signed-in
  requests only.
- **Security and Network Services pages** (read-only). From an access point's newest backup: auth servers, how each
  SSID authenticates (802.1X, MAC authentication, pre-shared key, open), access rules, SNMP (v1/v2c/v3), syslog and the
  HTTP proxy, with every secret masked (SNMPv3 users and proxy credentials more strictly) and every unrecognised
  block listed. `GET /api/v1/aps/{id}/network-config`, administrators only. The pages say "not recognised", never
  "not configured". Recognition follows documented Instant syntax and is validated only against synthetic
  configurations; editing these settings is not implemented.
- **Help & CLI guide.** A searchable in-app guide (search as you type, `/` to focus, filters by kind and by
  verification level, "did you mean", highlighted matches) with 21 guides, 12 troubleshooting entries, 7 CLI
  recipes, observed commands with sanitised real samples (show version, about, summary, aps, ap-env, swarm state),
  configuration-syntax notes, and an index of all 202 top-level `show` commands an AP-325 (AOS 10.4.1.9) printed,
  verbatim. Every entry carries a verification level (seen on your AP / listed by your AP / expected, unverified /
  this application); tests enforce that sample output exists only for captured commands and contains no secret or
  identifying value. Other pages link into it. `GET /api/v1/help`. Nothing is copied from Aruba/HPE documentation.
- **Live readings and the Guests & Clients page.** Refresh from AP reads `show summary` and `show clients` (read-only,
  on demand, and `show summary` at every discovery) and keeps only the newest reading (migration `0007_observations`,
  job type `observe`). Security and Network Services gain live panels from the real `show summary` layout: management-plane
  settings, restricted management subnets, the RADIUS server list, the SSID table, NTP/DNS/addressing and syslog slots.
  Guests & Clients shows the client table (filter, sort, per-SSID counts) and guest-type or captive-portal networks. The
  `show clients` layout has never been captured, so the table is read by its own header row, unfamiliar columns are kept,
  raw output is shown when no table is recognised, and signal/speed are shown exactly as printed. Secrets are dropped
  before storage; client data is administrator-only and kept out of the AP list, jobs and audit log.
  `GET /api/v1/aps/{id}/observations`, `POST /api/v1/aps/{id}/observe`.
- **SSH diagnostics collector** that survives support-sized output: exact-prompt detection on the last line only,
  size cap with session draining, per-command and overall time limits, tolerant of invalid UTF-8.
- REST client: optional per-call reply timeout and size limit (ordinary requests are unchanged).

- API: `GET/PUT /api/v1/backup-policy`, `PUT/DELETE /api/v1/backup-policy/export`,
  `POST /api/v1/backup-policy/export/{probe,test}` (queued for the worker), `GET /api/v1/backup-status`,
  `PUT /api/v1/aps/{id}/backup-enabled`, `GET /api/v1/jobs/{id}`.

### Fixed

- **An AP's name could change its detected model.** Discovery searched the joined output of every
  command (including the running configuration, where AP and SSID names live) for something that looked
  like a model, so an AP-325 named `AP515-LOBBY` was treated as an AP-515 and given that model's
  firmware range. The model is now read from the `ArubaOS (MODEL: ...)` line of `show version`; if
  that line is missing the model is unknown (`model_unknown`, read-only) rather than guessed.
- **SSH host-key probing never worked.** `adapters/ssh.py` passed `connect_timeout` to
  `asyncssh.get_server_host_key()`, which does not accept it. The resulting `TypeError` was swallowed
  and every probe reported the server "unreachable", so an access point's SSH host key could never be
  fetched or trusted, and access points reachable only over SSH could not be onboarded. The probe now
  bounds itself with `asyncio.wait_for`. Found by a full-stack test; every earlier test mocked the probe.
  A regression test now probes a real in-process SSH server.

### Changed

- `compose.yaml` forwards `DIAGNOSTIC_RETENTION_PER_AP` (the runbook names it); a test now checks that every tunable the runbook names is forwarded.
- Web dialogs sized by their card instead of a fixed 600 px box (wide dialogs were clipped and their
  Save/Cancel buttons were off-screen).

### Validation limits

Live readings: the `show summary` parser is tested against three real AP-325 captures. The `show clients` parser has been
tested against a real, empty client table only (header and footer); no row with a real client exists yet, so cell formats are
unverified and the raw-output fallback remains for that reason.

Help: the search was tested against the real content under node (including odd input, filters, suggestions and
mutations); the content's honesty rules are tested. Captures exist from one factory AP-325 on AOS 10.4.1.9 (serial console) and one Instant 8.10.0.24 AP-325, so everything about other
models (AP-315, AP-535) and about commands not captured is labelled as listed or expected, not observed.

Security / Network Services: tested on synthetic configurations written from documented Instant syntax (parsing,
masking including positional proxy credentials, "nothing is hidden", odd input), plus the API and the page in a
headless browser. One real running configuration (factory default: one open SSID, three access rules, syslog levels, hashed
management users) has been used; stanzas for auth servers, SNMP and an HTTP proxy have never been seen on real firmware and remain
unverified.

Sites & Maps: the API and the heat-map maths are covered by automated tests (the maths by hand-computed values
run under node), and the editor was driven in a headless browser with synthetic mouse events. Nothing has been
compared with a real site survey, so the predicted signal levels are unvalidated.

Diagnostics: the collector was tested against an in-process SSH server imitating an Aruba CLI (large output full
of prompt-lookalike lines, size cap, refusals, a silent AP, a dropped connection, wrong host key and password).
Health-finding wording comes from real AP-325 captures. Every snapshot command was run on a real AP-325 over its serial console;
the application's own SSH and REST collectors have not (yet) been run against a real access point, `show tech-support` has not
been run on one, and nothing has been seen from an AP-315 or AP-535.

Normalization and diff rules were tested with synthetic Instant-style configurations; SFTP was tested
against an in-process SSH server. Neither has been run against real access points or a real NAS.

## 0.1.4.5 — web GUI freeze fix (package v0.1.5.1-alpha.2, 2026-11-20)

Release number is unchanged because the packaged installer binaries pin it;
only application-source files were modified.

### Fixed

- **The first request for the web GUI froze the whole API.**
  `MaxBodySizeMiddleware` replays the buffered request body through a replacement
  `receive()`. Once that body was replayed, the replacement returned a synthetic
  `http.request` message forever instead of waiting on the server's real
  `receive()`. Starlette's `FileResponse` (used by `StaticFiles` to serve the GUI)
  runs a disconnect listener (`while True: await receive()`); a `receive()` that
  never suspends means that loop never yields to the event loop. Result: one CPU
  core at 100%, the kernel still accepting TCP connections, and no TLS or HTTP
  reply to any request on the API port. JSON routes such as `/readyz` do not use
  that path, so installation and the Docker health check kept passing until the
  first browser visit. `replay_receive` now defers to the real `receive()` after
  the buffered body has been replayed.

### Tests

- `test_replayed_receive_waits_for_real_disconnect_instead_of_spinning` and
  `test_static_file_response_behind_middleware_does_not_freeze_the_event_loop`
  fail against the previous middleware (the second by freezing, so it runs in a
  subprocess with a hard timeout) and pass with the fix.

## 0.1.4.5 — outbound proxy / corporate CA build support (2026-11-18)

### Added

- Optional BuildKit secret `build_ca` (`secrets/build_ca.pem`, empty means none):
  the application image's builder stage appends it to its trust bundle so `pip`
  works behind TLS-inspecting proxies. It is never written to an image layer and
  is absent from the runtime image. `scripts/bootstrap.sh` creates the empty
  file; `scripts/build-prebuilt-images.sh` accepts `BUILD_CA_FILE=...`.

## 0.1.4.5 — database first-boot repair (2026-11-18)

Release number is unchanged because the packaged installer binaries pin it;
only application-source files were modified.

### Fixed

- **Secrets unreadable in every container.** Compose file secrets are bind mounts
  that keep host ownership; `uid`/`gid`/`mode` are ignored outside Swarm. The
  secrets were `root:root 0600` while all containers run as `65532:65532`, so the
  database exited with "missing admin password secret" and restarted forever.
  `scripts/bootstrap.sh` and `scripts/rotate-bootstrap-secret.sh` now hand the
  files to `65532:65532` (mode stays 0600) and `scripts/preflight.sh` fails early,
  with the fix command, when running as root and ownership is wrong.
- **`initdb` aborted for UID 65532.** The Chainguard/Wolfi PostgreSQL image only
  defines `postgres` (UID 70); `initdb` exits with "could not look up effective
  user ID 65532". `db/Dockerfile` now registers the `arubadb` (65532) identity.
- **Application containers rejected by PostgreSQL.** `initdb` only authorizes
  loopback TCP clients, so `migrate`, `api`, and `worker` received
  "no pg_hba.conf entry" even though the `pg_isready` health check reported
  healthy. The entrypoint now maintains a managed rule
  (`host <db> <app-role> samenet scram-sha-256`) on every start, which also
  repairs data directories created by the earlier entrypoint. The superuser
  remains local-only and the application role is limited to its own database.
- Socket and lock file pinned to the writable `/tmp` tmpfs; actionable errors for
  missing/unreadable/empty secrets and missing passwd entries; explicit
  `public` schema ownership for pre-15 PostgreSQL majors.

## 0.1.4.5 — 2026-11-10

### Changed

- Bounded PostgreSQL connection setup, pool acquisition, pool size, and overflow.
- Added ordered row locking for deployment target APs so overlapping deployments cannot both pass validation.
- Added a validated request-body ceiling and corresponding regression coverage.
- Database image entrypoint now resumes interrupted role/database provisioning without erasing a valid data directory.
- PostgreSQL health checking uses container-side runtime variables over loopback TCP.

### Security

- CSRF cookie/header comparisons use constant-time comparison.
- Partial PostgreSQL directories fail closed instead of being deleted automatically.
- Container build no longer depends on an external Dockerfile frontend image.
- Release image and Compose metadata updated to 0.1.4.5.

### Operations

- Database initialization and health failures emit actionable diagnostics through the installer.
- Runtime behavior is otherwise compatible with the 0.1.4.4 schema; no new Alembic revision is required.


## 0.1.4.4 — 2026-11-02

### Added

- Capability-driven platform catalog containing 97 exact AP model entries across reviewed 2xx, 3xx, 5xx, 6xx, and 7xx families.
- Model-specific minimum/maximum Instant AOS-8 release policy and explicit AOS-10 detection policy.
- Generic AP/IAP model normalization for numeric and suffix models such as AP-515, AP-605H, and AP-765EX.
- Per-AP platform key, OS family, management mode, compatibility status/reason, catalog version, and write eligibility.
- Searchable Platform Catalog GUI and authenticated `/api/v1/platforms` endpoint.
- Compatibility-aware deployment target selection, exact blocking reasons, and feature-boundary warnings.
- Hash-pinned operator catalog overlay with install/remove scripts and production preflight validation.
- Operator-visible built-in catalog reference and full model/policy documentation.
- Alembic migration `0003_v013_platform_catalog`.
- AP-515, AP-635/AOS-10, AP-725, generic parser, band compatibility, and overlay tests.

### Changed

- Removed the AP-315/AP-325 code allowlist from parsing, preview, and worker write contexts.
- Discovery now assesses and stores platform compatibility from model plus firmware.
- Existing AP records become `rediscovery_required` and not write-eligible after migration until refreshed.
- Application/database image tags, scan scripts, package metadata, Compose validation, and documentation updated to `0.1.4.4`.
- Compose mounts `./platforms` read-only into migration, API, and worker services.

### Security

- AOS 10/Central-managed targets are blocked from local Instant writes.
- Unknown models, unknown firmware, out-of-range firmware, disabled catalog entries, and band mismatches fail closed.
- Newer-than-reviewed firmware requires a reviewed catalog update rather than optimistic support.
- Platform overlays require exact SHA-256 pinning and fail startup/preflight on path, digest, schema, or entry error.
- Worker re-assesses platform and profile compatibility before mutation; UI eligibility is not trusted as the only gate.

### Known limitations

- v0.1.4.4 manages the common structured 2.4/5 GHz WLAN profile only.
- 6 GHz, WPA3/OWE, PMF, EHT/MLO, radio channel/power, specialized bridge-radio writes, and Aruba Central API management remain deferred.
- Catalog eligibility is policy, not proof across every physical model; representative hardware/firmware acceptance remains required.

## 0.1.2 — 2026-11-02

### Added

- Structured Aruba Instant wireless profiles with validated SSID, VLAN, security, band, rate, roaming, and isolation settings.
- AES-256-GCM encryption for WPA2-Personal profile passphrases, immutable deployment secrets, manager-owned assignment secrets, and previous secrets required for rollback.
- Desired-state normalization, deterministic hashes, redacted configuration diffs, and field-level verification.
- Manager-owned SSID assignment and compliance records.
- Deployment preview with per-target blocking reasons.
- Required canary for multi-AP deployments and configurable waves/batch size.
- Mandatory live encrypted pre-change backup and durable rollback checkpoint before every mutation.
- Structured Aruba REST and pinned-key SSH write paths with explicit save/apply.
- Post-change running-configuration verification and encrypted post-change backup.
- Automatic reverse-order rollback on deployment failure and manual rollback endpoint/UI.
- Live-state rollback guards that block overwriting post-deployment out-of-band changes and make already-restored rollback idempotent.
- Interrupted-worker reconciliation for targets left in apply/verify state.
- Wireless Profiles, Deployments, and Compliance GUI pages.
- Alembic migration `0002_v012_deployments`.
- TLS SAN/expected-name, numeric policy, and public AP-CIDR validation in production preflight.
- `scripts/rotate-bootstrap-secret.sh`.
- Detailed deployment README and `docs/BUILD-NOTES.md`.

### Changed

- Application and database image tags updated to `0.1.2`.
- Worker and deployment environment values now have startup and preflight bounds.
- Security scan, package, and verification scripts updated for v0.1.2.
- Dashboard includes wireless-profile, deployment, and compliance metrics.
- First-login documentation now rotates, rather than deletes, the bootstrap secret file needed by future migration runs.

### Security

- No arbitrary CLI input is accepted.
- Same-name unmanaged SSIDs are protected from overwrite/adoption.
- Manager-owned drift blocks apply and remove operations.
- Secrets are omitted from preview, diff, audit, job, and error output.
- Device trust is rechecked before live writes.

### Known limitations

- Writes are limited to AP-315/AP-325 and structured SSID profiles.
- Exact Instant firmware behavior requires representative hardware validation.
- Execution is sequential inside each wave.
- Scheduled compliance polling, radio configuration, external identity, firmware, and heatmaps remain deferred.

## 0.1.1 — 2026-11-02

- Added local administrator authentication, Argon2id password hashing, forced bootstrap-password rotation, server-side sessions, CSRF protection, rate limiting, and security headers.
- Added encrypted credential profiles and configuration backups using purpose-separated AES-256-GCM keys derived with HKDF-SHA-256.
- Added AP import with IPv4/CIDR allow-listing to limit SSRF exposure.
- Added two-stage, credential-safe Aruba onboarding: unauthenticated TLS/SSH identity probe, explicit fingerprint trust, then authenticated discovery.
- Added REST and SSH Aruba Instant adapters, AP-315/AP-325 inventory parsing, WLAN parsing, configuration backup, PostgreSQL job queue, audit history, and dashboard/inventory GUI.
- Added PostgreSQL migrations, hardened Compose services, generated TLS/bootstrap secrets, image-digest locking, SBOM generation, Trivy release gates, end-of-life OS rejection, and CISA KEV matching.
- Added stale-job recovery and automatic discovery resumption when a previously trusted TLS/SSH identity is reprobed unchanged.
