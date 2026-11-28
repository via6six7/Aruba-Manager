# Operations runbook

## Service status

```bash
docker compose ps
```

## Logs

```bash
docker compose logs --tail=200 db migrate api worker
docker compose logs -f --tail=200 api worker
```

## Health endpoints

```bash
curl --fail --show-error --silent \
  https://aruba-manager.example.net:8443/healthz
curl --fail --show-error --silent \
  https://aruba-manager.example.net:8443/readyz
```

## Safe restart

```bash
docker compose restart api worker
```

For catalog or environment changes:

```bash
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

## Safe stop/start

```bash
docker compose down
docker compose up -d --no-build
```

Do not use `docker compose down -v` during routine work.

## Database backup

```bash
umask 077
mkdir -p /secure-backups/aruba-manager
./scripts/backup-database.sh \
  /secure-backups/aruba-manager/db-$(date -u +%Y%m%dT%H%M%SZ).dump
```

## Secret/configuration backup

```bash
tar -C . -czf \
  /secure-backups/aruba-manager/secrets-$(date -u +%Y%m%dT%H%M%SZ).tar.gz \
  .env secrets platforms
chmod 600 /secure-backups/aruba-manager/*
```

The master key is required to decrypt credentials, AP backups, PSKs, and rollback state. Protect it separately from the database dump while ensuring both can be recovered together.

## Scheduled backups and change history

Open **Backups**. Turn on *Automatic backups* and choose an interval (1 hour to 7 days). Every tick of
the worker (about every 30 seconds) enqueues ordinary `backup` jobs for access points that are due, a
few at a time, so a large fleet is spread across the interval. Scheduled backups use the same queue,
retries, sanitized errors and audit trail as a manual backup. A manual or pre-deployment backup also
restarts that access point's interval. A failed attempt is retried after an hour (sooner if the
interval is shorter). Use **Pause automatic** on a row to exclude one access point.

Access points are scheduled only if they have been trusted before and are not mid-onboarding
(`awaiting_trust`, `identity_mismatch`, `queued`, `retrying`), have no active deployment, and have
no other job in flight.

**Retention is by count, not age.** The newest `BACKUP_RETENTION_PER_AP` backups per access point are
kept (default 30). At a 24-hour interval that is about a month of history; at a 1-hour interval it is
only 30 hours, so raise it in `.env` if you schedule often. The Backups page states the effective window.

Every backup (scheduled, manual, or taken before/after a deployment) is compared with the previous
one and labelled:

| Label | Meaning |
|---|---|
| `baseline` | the first backup of this access point |
| `unchanged` | the configuration is the same as the previous backup |
| `manager` | it changed, and a manager deployment touched this access point since the previous backup |
| `external` | it changed and no manager deployment explains it, so someone changed it on the AP |

`external` changes are written to the audit log (`ap.config.changed_outside_manager`; the device
cannot say who made the change) and counted on the dashboard for seven days. **Compare** on a backup
shows a block-aware diff against the previous backup: a block that exists on only one side is shown
whole as new or removed, and a block on both sides is diffed inside itself.

Limits to know about:

- Secret values (passphrases, keys, community strings, password hashes) are masked in diffs and are
  **not compared**, because a device may re-encrypt a stored secret on every read and would otherwise
  look "changed" on every backup. Changing only a secret outside the manager is therefore not detected.
- A manager change and an outside change inside the same window cannot be told apart.
- The normalization rules (what counts as noise) and the secret-keyword list follow documented Aruba
  Instant CLI conventions and were tested with synthetic configurations, not captures from real
  hardware. If every backup of an access point is flagged `external`, the device is emitting a line
  that changes on every read: open **Compare** on two consecutive backups to find it, and report it.
- Restoring a stored configuration onto an access point is not automated in this release.

## Diagnostics: health findings and support bundles

Open **Diagnostics**. It has two parts.

**Health findings** are worked out from what the manager already holds about each access point; nothing is
sent to the device to produce them. The table is sorted most urgent first, and **Details** lists every finding
with the exact text the AP or the manager reported as evidence. They cover: the manager cannot reach the AP,
its identity changed (do not re-trust until you know why), it is waiting for trust, the data is stale (discovery
runs on import, re-probe and on demand, not on a schedule), the cluster reports config sync `FALSE`, the AP
reports a reboot cause that matches crash/watchdog/kernel wording, it restarted within the last hour, an
image-server error, an unfamiliar cluster state, a blocked or limited platform assessment, and failing,
overdue or missing backups. "Nothing to report" is **not** proof an AP is healthy: it only reflects what was
last read.

Limits of the findings: the wording matched for reboot causes, image-server errors and swarm states comes from
two real AP-325 captures (Instant 8.10.0.24 and AOS 10.4.1.9) and nothing else. A value the manager does not
recognize is shown as information, quoted as written, not turned into a verdict. Run discovery again (re-probe)
to refresh the facts: collecting a bundle does not update them.

**Support bundles** run a fixed list of read-only `show` commands on one access point and keep the output
encrypted (AES-256-GCM with the master key, bound to the bundle id) on this appliance.

| Kind | Commands | Time |
|---|---|---|
| Quick snapshot | `show version`, `about`, `summary`, `aps`, `ap-env`, `swarm state`, `clock`, `cpu`, `memory`, `image`, `fault`, `config-status`, `radio-mode-history`, `network`, `ip interface brief`, `country-codes` | seconds |
| Full support bundle | the snapshot plus `show tech-support` and `show tech-support supplemental` | minutes |

- Only an administrator can start a collection, read a bundle or download it. The API accepts a profile name,
  never a command, so this cannot be used as a remote CLI. The command lists are in
  `services/diagnostics.py` (`COLLECTION_PROFILES`) and a test asserts that every one is a plain `show` command.
- The worker handles **one job at a time**, so a full bundle (up to 10 minutes) delays queued backups and
  deployments. Only one collection per access point may be queued or running.
- A command the AP refuses, or that times out, is recorded in the bundle and the others still run (a timeout
  stops the rest, because the session can no longer be trusted). A collection that returns nothing usable fails
  the job and stores nothing. Limits: 24 MiB per tech-support command, 40 MiB per bundle, 10 minutes overall.
- The newest 5 bundles per access point are kept (`DIAGNOSTIC_RETENTION_PER_AP`, 1 to 100). Deleting an access
  point deletes its bundles.
- **Masked downloads are best effort.** A support bundle is a dump of device state and may contain secrets. The
  masked view and masked download remove private-key blocks, mask the value of lines such as `... key: ...`,
  `... hash: ...`, `password`, `secret`, `psk`, `token`, `community`, mask long hex/base64 strings, and apply
  the configuration-diff rules. This cannot be proven complete: read the file before sharing it. MAC addresses,
  serial numbers, IP addresses and SSID names are deliberately left in because support needs them. The **raw**
  download has no masking, asks for confirmation, and is recorded in the audit log (`diagnostics.exported`,
  with `mode`). The audit log never contains bundle output.
- Bundles are covered by the database dump and need the master key to be read, exactly like backups. A bundle
  that fails its integrity check (wrong master key, damage) is reported as such and never shown.

Validated on one real access point only: every snapshot command was run on an AP-325 (AOS 10.4.1.9) over its serial
console and answered, with one exception that was removed from the list (`show uplink` is refused without arguments).
`show tech-support` and its supplemental form have not been run on a real access point (over a 9600-baud console it would
take far too long) and neither has anything from an AP-315 or AP-535 (assumed similar). Collection over **REST** has not been
tried on a real access point and the REST `show-cmd` reply is limited by the response-size cap, so a large
`show tech-support` is more likely to arrive complete over SSH.

## Sites, floor plans and the predicted heat map

Open **Sites & Maps**. Build the tree **Site → Building → Floor** (an office, or a campus with several
buildings), then open a floor. Only administrators can change anything; other roles can look.

**On a floor:**

1. **Upload plan…** a PNG or JPEG of the floor (up to 10 MiB, 16000 px per side, 64 megapixels). PDF and SVG are
   refused on purpose (SVG can carry script; neither is decoded here), so export the plan as an image first.
   Replacing a plan with an image of a different size would leave everything drawn on the old one misaligned, so
   it asks before discarding the scale, walls, access points and zones.
2. **Set scale.** Click two points a known distance apart (a full wall or corridor is best) and enter the
   distance in metres. Nothing else can be measured, and no heat map can be calculated, until this is set.
3. **Wall** draws walls (click, click, double-click or Enter to finish; Shift for straight lines; ends snap to
   nearby wall ends). Pick the material first; it can be changed later in the **Selected** panel.
4. **Access point** places an AP. Link it to an inventory AP or leave it as a planned AP (for design). Transmit
   power plus antenna gain (EIRP) per band is *your assumption*; it is not read from the AP.
5. **RF zone** draws a polygon. A *coverage* zone has its own target signal and band; an *excluded* zone (a car
   park, a plant room) is left out of the overall figure.
6. **Save layout.** The layout is saved as one document. If someone else saved the same floor first you are told
   and nothing is overwritten. Undo (Ctrl+Z), Revert, and a warning when leaving with unsaved edits are provided.

**Heat map layers:** signal strength (best AP), *meets target* (pass/fail against a dBm you choose), and *APs in
range* (how many reach the overlap threshold, to spot gaps and over-coverage). Choose a band or best of all.
The **Coverage report** shows, for the whole plan or inside your coverage zones, the share of the area that
meets the target and the weakest spot, per zone.

**What the heat map is.** A planning *estimate*: free-space loss at 1 m (from the band's frequency), a
log-distance falloff (path-loss exponent, default 3.0 for an office) and a typical loss for each wall the
straight line to the AP crosses (for example drywall 3/4/5 dB, concrete 12/15/18 dB at 2.4/5/6 GHz). The
material losses are rules of thumb, not measurements and not HPE data. It ignores furniture, people, ceilings
and floors between levels, reflections, interference and noise, and antenna patterns, and it is **not**
measured from your access points. Use it to compare layouts and spot obvious holes, then confirm with a survey.
The exponent and material values are editable per floor/wall and the numbers are served from one place
(`services/floorplans.py`, `GET /api/v1/rf/model`).

The calculation runs in your browser, so the server does no heavy work. It chooses a grid no finer than 0.5 m
and no larger than 240 cells a side, and coarsens it further if the floor, the APs and the walls would take too
long; the panel says so when that happens (remove walls you do not need, or split the floor). The server stores
only the drawing; plans are kept in the database (so the database dump covers them) and are not encrypted: they
are not secrets, but treat a building plan as sensitive.

Not done yet: reading real signal, client or channel data from the access points (so no measured heat map),
multi-floor propagation, importing PDF/CAD plans, and exporting the plan with the heat map as an image or report.

## Security and Network Services (read-only views)

**Security** and **Network Services** show what an access point's newest stored backup says about authentication,
access control, SNMP, logging and the HTTP proxy. Choose the access point at the top (only APs with a backup are
listed; in an Instant cluster the configuration is shared, so use the conductor). Administrators only, because
the content is device configuration. The configuration sections read only the stored backup. The live panels come from read-only `show` commands that run only when you press **Refresh from AP** (and at discovery). Nothing can be changed from these pages.

| Page | Section | What it shows |
|---|---|---|
| Security | Auth servers | name, address, ports, NAS IP, whether a shared secret is stored (never the secret), which SSID profiles use it |
| Security | How each SSID authenticates | security mode derived from the AP's own wording (shown beneath it), 802.1X, MAC authentication, auth servers, captive portal, role derivation |
| Security | Access rules (roles) | each rule set and its rules in order |
| Network Services | SNMP | versions seen (v1/v2c community, v3 users), trap/notify hosts, v3 users (passphrases masked) |
| Network Services | Logging | syslog servers, levels and facilities |
| Network Services | HTTP proxy | proxy host and port (credentials masked) |
| both | Other configuration blocks | every block that was not recognised, so nothing is hidden |

**How far to trust it.** The recognition rules follow documented Instant CLI syntax (`wlan auth-server`,
`wlan ssid-profile`, `wlan access-rule`, `snmp-server ...`, `syslog-...`, `proxy ...`). They were written and tested
against *synthetic* configurations, because no real running configuration has been captured yet, so stanza spellings
on your firmware may differ. The pages therefore say "not recognised", never "not configured"; a security label such
as "802.1X" is shown only when the AP's wording was recognised, with the raw wording next to it; and anything
unfamiliar is listed under *Other configuration blocks*. If something you configured is missing, send the block's
header (secrets removed) so the rule can be added.

**Secrets.** Every value passes the same masking as configuration diffs; SNMPv3 user lines and proxy credentials are
masked more strictly (every token after the user name, except protocol keywords, and every token after the proxy
host and port). Secrets are never turned into fields. The page reads and decrypts the backup on the server and
returns only the masked analysis.

**Not built yet:** changing any of these settings (that needs verified CLI/REST syntax and the deployment engine's
backup, canary and rollback), per-cluster-member views, and comparing settings between access points.

## Live readings, and the Guests & Clients page

Security, Network Services and **Guests & Clients** also show *live readings* taken from the access point itself. A
**Refresh from AP** bar at the top of each page says when `show summary` and `show clients` were last read; the button
queues one read-only job that runs both on the AP you chose and **replaces** the previous reading (nothing is kept as
history). `show summary` is also read at every discovery, so the live panels fill in after you add or re-probe an AP.

| Page | Live panel | Source |
|---|---|---|
| Security | management plane and AP-side security (terminal access, Telnet server, cluster-security DTLS, AP1X, content filtering, restricted management subnets), the RADIUS server list, the SSID table | `show summary` |
| Network Services | NTP server, VC address/mask/gateway/DNS, syslog server slots (0.0.0.0 = unset) and level | `show summary` |
| Guests & Clients | clients with MAC, name, IP, OS, SSID, AP, channel, type, role, signal, speed (filter and sort), counts per SSID | `show clients` |

Guests & Clients also lists guest networks (an SSID whose type is guest or that has a captive portal, from the
backup and from the AP's own network table) with how many clients are on each.

What was and was not seen on real hardware:

- The `show summary` layout (labels, titled tables, blank cells) was taken from three real AP-325 captures (Instant 8.10.0.24; a
  factory AOS 10.4.1.9 AP, first without and then with a DHCP address), and the parser is tested against all of them.
- **`show clients` has been captured with no clients only.** An AP-325 (AOS 10.4.1.9) with nobody connected printed a titled
  table (`Client List`) with the header `Name, IP Address, MAC Address, OS, ESSID, Access Point, Channel, Type, Role, IPv6 Address,
  Signal(dB), Speed (Mbps)` and the footer lines `Number of Clients :N` and `Info timestamp :N`, and the parser handles that
  (the footer is never taken for a client; the AP's own count is kept and shown if it disagrees). **No row with a real client in it
  has been seen**, so the cell formats (for example what Signal and Speed look like) are unconfirmed. The table is read by its own header row: recognised headings (MAC, name,
  IP, OS, SSID, AP, channel, type, role, signal, speed and common spellings) are mapped, every other column is kept as
  printed, and if no table with a MAC column is found nothing is guessed: the AP's raw answer is shown instead. A refused
  command is shown as refused. **Signal and speed are shown exactly as printed**, never converted, because their units
  are not confirmed (the column may be an SNR with a label such as `47(good)`, or a dBm figure).
- Whether your firmware prints an OS (fingerprint) column is not known. Guest accounts, sponsors and portal pages are not
  read: no command that shows them has been seen.

Secrets and privacy: labels naming a key, secret, password, hash, PSK, token or community lose their value, and table
columns with such headings are removed before anything is stored (the real AOS 10 capture printed the cluster
Conductor Key and the internal RADIUS key in `show summary`). Client data is personal data: only administrators can
read it, it is kept out of the access-point list every role can see, the jobs list and the audit log, and only the
newest reading per access point is kept. In an Instant cluster read the conductor, which reports every client.

## Help & CLI guide

**Help & CLI guide** (bottom of the sidebar) is a searchable guide to this application and to the Aruba AP command
line. Press `/` to jump to the search box; arrow keys move through results; Enter opens one. Several words must all
match; `tech support`, `tech-support` and `techsupport` find the same entries; a misspelling offers "Did you mean".
Filter by kind (guides, CLI recipes, CLI commands, config syntax, troubleshooting) and by verification level. Other
pages carry small "Help" links that open the matching entry.

**Every entry says how well it is verified**, because a CLI guide that mixes "seen on your AP" with "should work"
misleads:

| Level | Meaning |
|---|---|
| Seen on your AP | output of the command was captured from a real access point in this project, shown as a sanitised sample with the models and firmware it was seen on |
| Listed by your AP | the command's name appeared in an AP's own `show ?` help (an AP-325 on AOS 10.4.1.9); what it accepts and prints has not been seen |
| Expected, unverified | from published Aruba Instant syntax as understood; not seen on your hardware; try it on a test AP first |
| This application | how this application behaves; covered by its automated tests |

The **command index** is every top-level `show` command that AP-325 printed (202), with the AP's own one-line
description when it gave one, exactly as printed; some descriptions look misattributed (`clients` reads "Dynamic DNS
client list") and are shown unchanged. Commands whose names suggest keys, certificates or heavy output carry a caution.
The guide documents only read-only commands, and a test checks that the commands this application runs on your APs
(discovery and support bundles) are all documented and that nothing risky is claimed as something it runs.
Nothing is copied from Aruba/HPE documentation; samples come from real captures with identifying values and secrets
replaced.

**Keeping it honest.** The content is a data module (`services/help_content.py`) plus the verbatim command list
(`data/ap325_aos10_show_commands.json`), shipped with each release and read-only at run time (`GET /api/v1/help`,
any signed-in user). When you capture a command's output, promote its entry from *listed* to *observed*, add the
sanitised sample and the platform it came from, and the tests insist on that evidence (they also reject sample output
on anything not observed, and any secret, MAC address, serial or private address in a sample). Configuration-syntax
entries stay *expected* until a real running configuration has been seen. The first things worth capturing next:
a row of `show clients` with a client connected, `show tech-support`, a configuration with an auth server, SNMP or a proxy set, and anything from an AP-315 or AP-535.

## Factory-default access points, and AOS 10 in local mode

**Factory-default AP.** A factory AP accepts user `admin` with its serial number as the password and then refuses to give a shell until a
new management password is set (seen on AP-325s on AOS 10.4.1.9 and 10.4.1.10, over serial and SSH). To bring one in:

1. Create a credential profile: user `admin`, password = the AP's serial number, preferred protocol SSH.
2. Add the access point (its DHCP address). It stops at *awaiting trust* with its SSH host-key fingerprint.
3. Open **Review trust**, compare the fingerprint (for example with `ssh-keyscan -t ed25519 <ip>` from another machine), tick **This access
   point is at factory defaults**, and approve. Only the SSH identity can be trusted this way.
4. The worker sets a random 24-character management password, stores it encrypted in a new credential profile named `<AP> device login`
   that only this AP uses, confirms it with a fresh login, and then discovers the AP. The profile with the default login is left alone.

If the job fails, the AP is unchanged unless the message says its password was changed; in that case the new credential is kept, and the
Jobs page and the audit log say which profile holds it. A device that is not at factory defaults is not touched. Anything else that reads
an AP still at factory defaults fails with `factory_default_ap` rather than answering the AP's prompt.

**Changing an AOS 10 AP.** An AOS 10 access point that reports `Aruba Central: Not Set Up` and `Managed Via: Local` runs the local,
Instant-style CLI. It is writable (`supported_aos10_local`) only for the model and releases that were written to on hardware, listed in
`AOS10_LOCAL_WRITE_VALIDATED` in `app/platforms.py`: AP-325 on 10.4.1.10 and 10.4.1.9. Add a model or release only after repeating the cycle
on it (a transaction with `commit apply`, read back, edit, rollback, remove). The SSID profile on AOS 10 has no `dot11v`: it is not sent and
not compared, and the preview warns. The first SSID committed on a factory AP also makes the AP delete its own factory `SetMeUp` SSID and
access rule; that is the AP's behaviour, not a deployment error.

## Showing a stored device password, and the authentication-server check

**Show password.** Device passwords that the manager generated (factory setup) exist only in its encrypted vault. On the Credentials page an administrator
presses **Show password** and types their own password again; the stored password appears for 30 seconds. Every successful or refused attempt is in the audit
log (without the password), five wrong passwords in ten minutes lock the function for that user for the rest of the window, and viewers never see the button.
Rotate a device password you have shown if the screen could have been seen.

**Authentication servers.** A WPA2-Enterprise profile names an authentication server. An AP accepts a name that does not exist, so the preview and the worker both
check that the AP's configuration defines it (`wlan auth-server <name>`; the built-in `InternalServer` is always allowed). If the preview says
`auth_server_missing`, define the server on the AP (or pick another) and take a new backup, because the preview reads the latest backup.

## Pages that changed in alpha.6

**Add site.** One window creates the site, its first building and floor, and uploads the floor plan; it then opens the floor with the Set scale tool ready (two clicks a known
distance apart, then the metres). If a plan is not ready, leave it empty: an empty floor shows an Upload floor plan prompt and accepts a dropped image. PDF and SVG plans must be
exported to PNG or JPEG first. If one of the steps fails, the message names what was already created; continue from the Sites list.

**Guests & Clients.** The Overview tab is the default; List is the full table. The charts count what the AP printed; Signal is coloured only from a rating word or a dBm value.

**SSH.** The SSH action on Access Points shows the exact command, an Open in my SSH client link (which needs an SSH handler registered on your PC, such as PuTTY or Windows Terminal), the
host key to compare, and Show password. There is no terminal inside the page yet.

## Editing settings, WPA3 and the Clusters page (alpha.7)

### Editing settings from Network Services

Open **Network Services**, choose an access point and press **Edit...** on a card (NTP, Syslog, HTTP proxy, SNMP, Time zone, Login banner, This AP). The cards show
what the newest backup says; the Edit button is disabled, with the reason, when the AP cannot be written to (platform not enabled for writes, or no trusted SSH identity).

What happens, in order, and what to look at when it does not go well:

1. **Values, not commands.** Each value is validated (host names and IPv4 addresses, ports 1-65535, time zone name and offset, one ASCII line for the banner, community
   strings and SNMPv3 passwords from a safe character set). Anything else is refused with the reason. `POST /api/v1/settings/preview` returns the exact lines that would be sent, secrets
   shown as `<redacted>`.
2. **One transaction.** `settings_apply` job (Jobs page): backup (`pre-settings`), the plan is made from the configuration read live from the AP (not from the stored backup), then
   `configure terminal`, the lines, `end`, `commit apply` in one SSH session. The first line the AP refuses ends the session with `end` and **no commit**, so the change is discarded
   (the job result says `Failed - nothing committed` and names the line, with secrets removed).
3. **Read-back and rollback.** A fresh `show running-config` (`post-settings` backup) is compared with what was asked for. A mismatch (the AP silently ignored or altered a value)
   is rolled back and read again; the result says `rolled_back` (or `rollback_failed`, in which case nothing more is attempted and the result names the backup taken just before).
   If the SSH session breaks after the commit, the read-back decides.
4. **Batches.** Choose more APs in the window: the first is the canary and APs follow one at a time; the first that does not end as asked stops the batch (the rest show `skipped`). The job
   then shows as failed, with the per-AP result kept. A settings job is never retried automatically.
5. **Undo.** After a change, Undo queues a job that restores the earlier values from the `pre-settings` backup. It cannot restore what the AP keeps only as a hash: SNMP community strings and
   SNMPv3 passwords. Removing one asks for confirmation first.

Behaviour of the AP that you should know (all seen on an AP-325, AOS 10.4.1.9): one NTP server and one syslog server (the second replaces the first); `no ntp-server` and `no syslog-server`
take no argument; `no snmp-server host` needs the full form; an SNMP trap host's community is stored in clear (this application masks it everywhere); communities and v3 passwords are hashed;
`syslog-level` has a level per category and the factory value is `warn`. Telnet is offered because the AP offers it; the preview warns that it sends the password in clear.

Secrets: SNMP secrets travel from the browser to the API, are encrypted into the queued job (`secrets_enc`, purpose `settings-secrets`), and are removed from the job when it ends. They are not in
job results, audit records, error messages, backups' audit summaries or any API response. To check on a deployment: `SELECT payload, result FROM jobs WHERE job_type = 'settings_apply'`.

### Wireless Profiles: WPA3, Enhanced Open and options

New security modes: WPA3-Personal (`wpa3-sae-aes`), WPA2 + WPA3-Personal (`wpa2-psk-aes,wpa3-sae-aes`), Enhanced Open (`enhanced-open`); options: MAC authentication, advertise AP name,
dynamic multicast optimization, deny intra-VLAN traffic, inactivity timeout (60-86400 s). They are written over SSH only; an AP configured for REST is switched to SSH for them when it has a
trusted SSH identity, otherwise the preview says `needs_ssh` and the worker refuses.

**An AP-325 accepts an unknown security mode without complaint and stores it as `opensystem` (an open network).** The deployment's read-back is strict for this reason: after a change, an option
the profile leaves off must be off on the AP, and the security mode must be the one asked for; otherwise the target is rolled back. If a WPA3 deployment fails with a `security_mode` difference
showing `open`, the AP did not understand the word: report the model and firmware.

Migration `0010_wireless_options` adds the columns and widens the security check; profiles saved earlier are unchanged (same state hash).

### Clusters

**Clusters** groups access points by the conductor address in each AP's latest `show summary` reading. Use *Read all access points* to refresh them (it queues one read-only `observe` job per
trusted AP). An AP is shown as the conductor when the conductor address it reports is its own. The findings use the AP's own words. It is read-only: joining, leaving or re-electing a conductor have not been tried on hardware.

## Firmware images and upgrades (alpha.8)

### What it is made of

* **Image library** (Firmware page, `GET /api/v1/firmware`): images are uploaded as the raw request body (`PUT /api/v1/firmware/images?filename=...`), streamed to the `firmware_images`
  volume as `<id>.bin` while their SHA-256 is computed, never held in memory. Limits: `FIRMWARE_MAX_BYTES` (600 MiB per image), `FIRMWARE_MAX_TOTAL_BYTES` (6 GiB), and
  `FIRMWARE_MIN_FREE_BYTES` (2 GiB must stay free). An identical file is refused (409, naming the existing image). Class and version come from the file name when it follows the
  `ArubaInstant_<Class>_<version>_<build>` pattern, otherwise they must be typed.
* **Firmware server** (`fwserver` container, `app/fwserver.py`): the only service the APs connect to. Plain HTTP on `FW_PORT` (8089), because an AP's `upgrade-image` takes ftp/tftp/http
  addresses only. It serves `/fw/<token>/<name>` and `/healthz`, nothing else; the token is a 256-bit one-time value the worker writes as a file when an upgrade starts and deletes when it
  ends (it also expires after `FIRMWARE_TOKEN_MINUTES`, 45); the file served is named by the token file, never by the request; clients must be inside `AP_ALLOWED_CIDRS`; it mounts the
  images read-only and has no database or secrets. Check it with `docker compose ps fwserver` and `docker compose logs fwserver` (one line per request, token cut to six characters).
* **Network path**: the installer sets `FW_BIND_ADDRESS` and `FIRMWARE_PUBLIC_HOST` to the VM's address, opens TCP 8089 from the AP networks only (host firewall and Docker's
  `ARUBA-MANAGER` chain) and refuses a GUI port equal to the firmware port. On a VM installed before alpha.8: add `FW_BIND_ADDRESS=<vm address>`, `FW_PORT=8089` and
  `FIRMWARE_PUBLIC_HOST=<vm address>` to `/opt/aruba-manager/.env`, run `sudo ufw allow from <AP network> to any port 8089 proto tcp`, add the same ACCEPT/DROP pair for port 8089
  to the `ARUBA-MANAGER` chain (see `/usr/local/sbin/aruba-manager-firewall`), then `docker compose up -d`.

### An upgrade, step by step (`firmware_upgrade` job)

1. Per AP, live: `show image version` (running and backup partition, AP class). Refused (nothing sent) if the image's class is not one the AP reports, if it already runs that version, if the AP
   is not writable (SSH trust, platform rules) or the server address is not configured. A downgrade and a missing reading are warnings.
2. A configuration backup (`pre-upgrade`), a one-time token, then `upgrade-image http://<VM>:8089/fw/<token>/<file>`. An explicit refusal fails the AP; a timeout or a dropped session after
   sending is **not** a failure (the AP may be downloading or already rebooting).
3. The worker reads `show image version` every `FIRMWARE_POLL_SECONDS` (15) until the primary partition shows the new version, tolerating an unreachable AP while it reboots, up to
   `FIRMWARE_UPGRADE_TIMEOUT_MINUTES` (30). A login or host key that is no longer accepted stops it with a plain message. The job result shows how many bytes the AP fetched.
4. On success: a `post-upgrade` backup, the AP's firmware version updated and a discovery queued. The token is always deleted.
5. Several APs: the first is the canary; the first one that does not end on the new version stops the batch (the rest show `Not attempted`).

Never done automatically: a rollback (the AP keeps its previous image in its other partition) and a retry (a worker restart marks a stuck upgrade job failed rather than re-running it; stale-job
recovery waits for the upgrade's own time limit plus 15 minutes first). After a failure, read the AP (Refresh) before doing anything else.

**Not validated on hardware**: the upgrade itself. Read from a real AP-325: the `upgrade-image` help (ftp/tftp/http), `show image version` and `show upgrade info`. How the AP behaves while it
downloads and reboots is unknown, which is why the first upgrade should be a lab AP you can reach physically, and why the confirmation says so. The tests run the whole flow against an
imitation AP that really fetches the image from the real firmware server.

## Heat map v2: layers, channels, measurements, reports (alpha.9)

All of this runs in the browser (`rfmodel.js`, `floorplan2.js`, `heatreport.js`); the server stores only what you save: per AP `channel_24/5/6` (from the planner's lists: 2.4 GHz 1/6/11, 5 GHz
36-48 and 149-165, 6 GHz 1-61 in steps of 4) and `height_m` (0.5-30 m), and up to 300 `measurements` per floor (band, dBm from -100 to -10, a note). A new plan image clears the measurements,
as it clears walls and APs, because they belong to that image. `GET /api/v1/rf/model` serves the channel lists, the -95 dBm noise floor and the 1 m client height.

* **SNR** is the best signal minus the noise floor. **Interference (SINR)** is the best signal over the noise plus the other APs on the same channel (2.4 GHz: channels less than five apart count
  partly), and is drawn only for a band on which every AP has a channel; otherwise the layer is blank and the Channels box says why.
* **Suggest channel plan** weighs every pair of APs by the stronger of the two signals they hear from each other (below -90 dBm counts as not heard), places the most coupled first, then improves
  one AP at a time. It never changes the plan until Apply; Undo reverts.
* **Calibrate** fits the exponent n in `measured = A - 10 n log10(d) [+ offset]` over at least three measurements at different distances from their strongest AP. It refuses fewer than three, or all at
  about the same distance. The exponent is kept within 1.5 to 6. It is a fit to your readings, not a survey.
* **Downloads**: the PNG is the whole floor (up to 2400 px wide) with the current layer; the HTML report is one self-contained file with an embedded picture, no script and every value escaped.
* Heights only change a result when you give one; a plan saved before this release predicts exactly what it did.

### Access point models and icons (alpha.11)

An access point on the plan has an optional `model`, one of the platform catalog's models (the built-in catalog plus any reviewed overlay; `GET /api/v1/rf/model` serves them as `ap_models`, each with its Wi-Fi generation, bands and `icon`). The model decides the
**picture drawn on the plan, in the exported PNG and in the HTML report**, and the bands a new AP starts with (a model with no 2.4 GHz radio starts with it off; 6 GHz always starts off). Pick the model in the toolbar before placing an AP, or in the AP's panel
afterwards; an AP linked to an inventory AP of a cataloged model takes that model. The saved layout validates the model against the catalog (an unknown name is refused, a missing one means the generic picture, and layouts saved before this release load unchanged).

The picture is chosen from the catalog's own `form_factor` for the model, not guessed per model: indoor = ceiling unit, hospitality = wall plate, remote = remote/desktop unit, outdoor = outdoor unit, hardened / hardened-indoor / hardened-outdoor = rugged unit,
hazardous-location = hazardous-location unit, outdoor-bridge = bridge. They are simple vector drawings (`apicons.js`), not Aruba artwork and not photographs of a model; the legend under the toolbar explains the colours (blue = a radio is on, grey = none,
green ring = linked to the inventory, white ring = planned). A test checks the server's and the browser's mapping for every catalog model.

## The hosted RADIUS server (alpha.10, run for real in alpha.11)

**Status.** From alpha.11 the container is part of the package and has been exercised for real: the image built from this package's files was started unprivileged with a read-only file system, on the real compose volumes
driven by the real manager, and answered PAP, MAC authentication, MS-CHAPv2 (the inner method of PEAP) and accounting requests with the right VLAN, refused wrong passwords, unknown users, unlisted MAC addresses and
unregistered clients, reloaded when the manager changed a user, kept the old configuration when given a broken one, and picked up a new access point. **Not run:** a full PEAP login from a real device or supplicant (no EAP
client could be used where this was built) and anything on a real access point. Try one phone on one lab SSID first.

### What it is made of

* The `radius` compose service (profile `radius`: not part of a plain `docker compose up`) runs the official FreeRADIUS 3.2.7 image, pinned by digest, plus this package's overlay (`app-source/radius/`). It listens on the standard RADIUS
  ports, **UDP 1812 (authentication) and 1813 (accounting)**, of `RADIUS_BIND_ADDRESS`, on the `ap_mgmt` network, with a read-only root file system, an unprivileged user and no capabilities.
* **The image ships in the package** (`prebuilt/aruba-manager-radius-amd64.tar.gz`, see DEPENDENCIES.md). The installer checks it, puts it on the payload media (`RADIUS.TGZ`), and the VM verifies its size and SHA-256 again and runs
  `docker load`; `aruba-manager-up` starts the container because its image exists. Only if the file is missing or fails its checks does the VM try to build the image from Docker Hub (best effort); a failure never stops the install.
* **The installer turns the server on and creates one temporary user** (see below), so the page is usable straight away; the server answers nobody until you add an access point as a client.
* The manager (api) is the source of truth. After every change it writes the files FreeRADIUS reads into the `radius_managed` volume (`clients.conf`, `users`, `macs`, `server.pem`, `server.key`, `ca.pem`, then `generation`). The container sees
  that volume read-only. It checks a new generation with `radiusd -XC` against a private copy of its configuration and only then applies it: **a change to users, MAC addresses or certificates is a reload (HUP, nothing is interrupted); a change to
  the list of access points is a restart of the server (about a second), because FreeRADIUS does not re-read its client list on a reload** (found by running the real server). If the check fails the previous configuration keeps running and the first error
  is written to the `radius_status` volume, which the RADIUS page shows.
* **What is stored where.** A user's password is kept only as an NT hash (MD4 of the UTF-16LE password, as MSCHAPv2 requires), encrypted with the master key like every other secret; it can never be shown again. An access point's shared secret is
  24 random letters and digits, encrypted the same way, shown only through the audited reveal. The CA key (RSA 3072) and the server key (RSA 2048) are generated by the manager and encrypted in the database. The files in `radius_managed` are the only
  place an NT hash, a shared secret or the server key is in the clear (modes 0640 / 0644), readable by the RADIUS container; anyone who can read that Docker volume can read them, so treat the VM as you treat the master key.
* While the server is turned off the files hold no users, MAC addresses or access-point clients, so the container answers nobody. (`clients.conf` always holds one placeholder client on the container's own loopback address with a secret that is new
  at every generation and kept nowhere, because FreeRADIUS does not start with no client at all.)
* Requests without a Message-Authenticator are refused (`require_message_authenticator = yes`, the safe setting against the 2024 BlastRADIUS attack). EAP requests always carry one. If an access point's MAC authentication is refused and the
  container log says the packet has none, that AP does not send one for MAC authentication.

### The temporary first-login user

Like the application's one-time administrator password, the installer generates a temporary Wi-Fi test user and shows it on its page: the user name `wifi-test` and a 14-character password (letters and digits without look-alikes, so it can be typed on a phone),
in the credentials panel, on the final screen and in the recovery note. The first boot passes it to the manager (`python -m app.radius_seed`, the password on standard input, never on a command line or in a log), which stores it like any other user
(an encrypted NT hash), marks it temporary, and gives it an expiry of **14 days**. The RADIUS page shows a banner while it exists; replace it with real users (or give it a new password) before relying on the server. Running the step again changes nothing.

### Using it

1. The server is already on. Open RADIUS to see its status; download the CA certificate and install it on the test device, and tell the device to validate the server against it.
2. **Add access point** for each AP that may ask the server (it gets its own shared secret), then **Write to the access point**: one guarded settings transaction that adds `wlan auth-server manager-radius` (the server's address, ports 1812 / 1813 and that AP's secret),
   reads it back, and rolls back if it does not match. A profile of that name already on the AP is replaced and its old secret cannot be restored.
3. Create an SSID with WPA2-Enterprise (or WPA3-Enterprise) that names `manager-radius` (Wireless Profiles; the preview refuses a name the AP does not have).
4. On the device: PEAP with MSCHAPv2, user `wifi-test` and the password from the installer. **Add user** for real users (user name, password of 8 to 128 characters, optional VLAN, expiry, notes); a user that is disabled or past its expiry is left out of the files.
5. Optional **MAC allow-list** for devices that cannot do 802.1X (a MAC address is not a secret).

### Which address counts

FreeRADIUS recognises an access point only by the **source address** of its requests. The manager lists each AP at the management address it has in the inventory. If an AP reaches the VM through NAT, or sends its RADIUS requests from another address (an
Instant cluster can use its virtual controller address), the container ignores the requests and its log says so (`Ignoring request ... from unknown client`); add the address the server actually sees, or fix the AP's source address. Only IPv4 addresses are supported.

### Firewall and ports

The installer opens UDP 1812 and 1813 from `AP_ALLOWED_CIDRS` only, in the host firewall and in Docker's `ARUBA-MANAGER` chain (which drops everything else to those ports), and writes `RADIUS_BIND_ADDRESS` and `RADIUS_PUBLIC_HOST` (the VM's address) into `.env`.
`preflight.sh` validates both ports (1024-65535 and different) and the bind address. On a VM installed before alpha.10 reinstall, or open the ports, add those two lines yourself and run `docker compose --profile radius up -d --build radius`.

### Checking it, and what to expect when it does not work

* RADIUS page status: *Off*; *Not reporting* (container not running or has not written its status); *Rejected the new configuration* (the check failed; the old configuration still runs; the message has the first error lines, for example
  `/managed/users[8]: Parse error ... Failed reading /managed/users`); *Applying* (the manager is ahead of the container); *Running the current configuration*.
* On the VM: `docker compose --profile radius ps`, `docker compose --profile radius logs radius`, `docker image ls aruba-manager-radius`. A request with a wrong shared secret is dropped by RADIUS without an answer (the log says the shared secret is incorrect),
  so an AP with a mismatched secret just sees a server that does not reply.
* **A trace of every request:** `docker compose --profile radius stop radius`, then `docker compose --profile radius run --rm -T -e RADIUS_DEBUG=1 --service-ports radius`, reproduce the problem, Ctrl+C, and start the normal service again
  (`docker compose --profile radius up -d radius`). The trace includes the passwords some methods send in a recoverable form: never leave it on and never share it unredacted.
* Audit log: `radius.enabled`, `radius.disabled`, `radius.certificate_rotated`, `radius.user.created|updated|deleted`, `radius.mac.*`, `radius.client.created|deleted|revealed|reveal_refused`. None carries a password, hash or secret. The installer's own
  steps are recorded with no actor and `by: installer`.
* Backups: the AP configuration backups hold the AP's own (hashed) copy of the RADIUS key, as for any auth server. The manager's RADIUS data is in the database (use `db-backup` and keep the master key safe: without it the users, secrets and keys cannot be
  decrypted); the generated files are rebuilt from the database after a restore (turn the server off and on, or change any item).

### What is tested and what is not

Tested: the real container against the real manager (see Status); the container's wrapper script (`radius/entrypoint.sh`) against a fake `radiusd` (it never starts the server without a certificate, reloads only after the new files pass the check,
keeps the running server and reports the reason when a check fails, restarts it for a new client, restarts a crashed server and stops answering when the key is withdrawn); the NT hash against published vectors; every generated file (including refusal
of an injection through a user name); the certificates (chain, name, validity); the API with its audit trail and lockout; the installer's seed step and the shipped image (its layers are the pinned base's plus this package's own files, byte for byte);
the settings written for `manager-radius` against imitation APs; the page logic and wiring. **Not tested:** PEAP with a real device, EAP-TLS, accounting reports, anything on a real access point, and the build of the image from Docker Hub on a VM.
Not offered: EAP-TLS (client certificates), a RADIUS proxy, MAC-address randomisation handling, an external user directory.

## Off-host copies

The appliance's backups live in its own database. If the VM is lost they are lost with it, so
**Backups, then Configure off-host copy** copies each new backup somewhere else.

- Each backup is encrypted on the appliance (AES-256-GCM, key derived from the master key) before it leaves.
  File names are `<UTC timestamp>_<backup id>.arubabak` and carry no access-point name or address.
- Only the worker contacts the destination, so the API container needs no outbound access.
- **SFTP server**: the server's SSH host key is fetched by the worker, shown to you as a SHA-256
  fingerprint, and pinned only after you confirm it. Uploads go only to a server presenting exactly
  that key. Sign in with a password or an unencrypted private key (stored encrypted with the master key,
  never returned by the API or written to logs).
- **Mounted folder**: the worker container is read-only, so mount a writable host folder (NFS, SMB, USB)
  with a Compose override, and enter the path inside the container:

  ```yaml
  # /opt/aruba-manager/compose.override.yaml
  services:
    worker:
      volumes:
        - /mnt/nas/aruba-backups:/exports
  ```

  Then `sudo chown 65532:65532 /mnt/nas/aruba-backups`, `docker compose up -d worker`, and use the path
  `/exports`. **Test connection** saves the target and has the worker write and remove a small file.
- When a target is first enabled, each access point's most recent backup is copied so a copy exists
  immediately; older history is not back-filled.
- Failed copies are retried after 5 minutes, 15 minutes, 1 hour, 4 hours, then every 12 hours, and are
  shown as failing on the Backups page and the dashboard until one succeeds.
- The appliance never deletes remote copies. Retention at the destination is your policy.

**Back up the master key separately from everything else.** The off-host copies and the database
backup are both unreadable without `/opt/aruba-manager/secrets/master_key`, and the key is not stored
with the copies. Keep it somewhere that survives the loss of the VM (a password manager or sealed
envelope) and do not store it beside the copies.

Reading a copy without the appliance (disaster recovery). The tool needs only Python 3 and
`python3-cryptography`:

```bash
python3 scripts/decrypt-offhost-backup.py --master-key-file /path/to/master_key 20261121T120000Z_<id>.arubabak
python3 scripts/decrypt-offhost-backup.py --master-key-file /path/to/master_key FILE -o ap.cfg   # write the configuration (mode 0600)
```

It prints which access point and when, refuses to overwrite an existing file without `--force`, and
exits with an error for a wrong key, a modified file, or a file that is not an Aruba Manager backup.

## Secret file ownership

Docker Compose mounts each file in `secrets/` into the containers as a bind mount
that keeps the host owner and mode. All containers run as UID/GID `65532`, so the
files must stay owned by `65532:65532` with mode `0600`. After restoring or
editing any secret as root, re-apply:

```bash
sudo chown 65532:65532 secrets/*
sudo chmod 600 secrets/*
./scripts/preflight.sh
```

Symptoms of wrong ownership: the `db` container restarts with
`... secret ... is not readable by UID 65532`, or `migrate`/`api` exit with
`required secret file is unavailable`.

## Database connectivity troubleshooting

```bash
docker compose logs --no-color --tail=200 db
docker compose exec db grep -A2 'BEGIN aruba-manager' /var/lib/postgresql/data/pg_hba.conf
```

`no pg_hba.conf entry for host` in the `migrate` log means the database was
started by an entrypoint older than the 2026-11-18 repair; recreating the `db`
container with the current image adds the managed access rule automatically
without reinitializing data.

## Restore drill

```bash
docker compose stop api worker
./scripts/restore-database.sh /secure-backups/aruba-manager/db-backup.dump
docker compose up -d --no-build migrate api worker
docker compose ps
```

After restore:

- log in;
- inspect inventory and active catalog version;
- decrypt/export a known AP backup;
- verify stored credentials can initiate a lab discovery;
- confirm deployments/audit history;
- document the drill.

## Platform catalog review

In the GUI, open `Platform Catalog` and record:

```text
catalog version
model count
overlay path/digest, if present
```

CLI inspection:

```bash
python3 -m json.tool platforms/builtin-catalog-reference.json | less
```

Find a model:

```bash
python3 - <<'PY'
import json
from pathlib import Path
model='AP-515'
data=json.loads(Path('platforms/builtin-catalog-reference.json').read_text())
print(next((item for item in data['models'] if item['model']==model), 'not found'))
PY
```

## Install a reviewed platform overlay

```bash
./scripts/install-platform-overlay.sh /secure-review/operator-catalog.json
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
docker compose logs --tail=200 migrate api worker
```

Then rediscover affected APs and perform a lab canary.

## Remove a platform overlay

```bash
./scripts/remove-platform-overlay.sh
./scripts/preflight.sh
docker compose up -d --no-build --force-recreate migrate api worker
```

Affected APs may become read-only. Rediscover and review compatibility.

## AP compatibility response

### `supported`

Continue only after trust, backup, ownership, drift, and profile checks pass.

### `central_managed`

AOS 10 detected. Use Aruba Central; do not attempt local Instant writes.

### `externally_managed`

Discovery reads `show summary`. If the access point reports `Managed Via` with any value other than
`Local` (for example AirWave or Central), its configuration belongs to that service and a change made
here would be overwritten or rejected, so writes are blocked. The reason shown quotes the exact value the
access point reported. The rule was written from one real access point that reported `Local`; if a
locally managed access point is wrongly blocked, the value in the reason is what to report. An access
point that does not report a `Managed Via` value is not affected.

### `catalog_refresh_required`

Firmware is newer than policy. Keep read-only until reviewed documentation and hardware testing support a catalog update.

### `uncataloged_read_only`

Verify exact model. Do not infer support from a neighboring suffix or family.

### `rediscovery_required`

Queue discovery after upgrade or catalog change.

## AP identity change

1. Stop automated actions for the AP.
2. Confirm replacement/reset/upgrade activity.
3. Verify TLS/SSH fingerprint through an independent source.
4. Reapprove only when understood.
5. Run discovery and backup before any deployment.

## Deployment monitoring

Use the Deployments and Jobs pages plus:

```bash
docker compose logs -f --tail=300 worker
```

Do not manually retry a target while another deployment is active. Let durable reconciliation inspect live state.

## Security refresh

After dependency/base-image/catalog changes or relevant advisories:

```bash
./scripts/verify.sh
./scripts/preflight.sh
./scripts/lock-images.sh
./scripts/security-scan.sh
docker compose up -d --no-build --force-recreate
```

Retain:

```text
source archive checksum
SOURCE-MANIFEST result
base-image digests/signature output
built image IDs
SBOMs
Trivy reports
CISA KEV snapshot/result
catalog version and overlay digest
hardware acceptance record
restore-drill record
```

## Destructive actions

The following require explicit change control and verified backups:

```bash
docker compose down -v
docker volume rm ...
rm -f secrets/master_key
replacement of secrets/master_key
pg_restore --clean into production
catalog overlay that enables common_wlan_profile=true
```

Loss or replacement of the master key makes existing encrypted rows unrecoverable.
