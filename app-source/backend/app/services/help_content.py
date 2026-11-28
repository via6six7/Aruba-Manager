"""Content of the in-app Help and CLI guide.

Every entry carries a *verification level* so a reader can tell what was actually seen on an access point from
what is only expected:

  observed  output of this command was captured from a real access point in this project (a sanitised sample is shown)
  listed    the command's name appeared in an AP's own ``show ?`` help (AP-325, AOS 10.4.1.9); arguments/output unseen
  expected  from published Aruba Instant syntax as understood; NOT yet seen on the user's hardware
  manager   describes this application's own behaviour (covered by its tests, not every path run on real APs)

Hand-written entries live below. The "listed" command index is generated from ``ap325_aos10_show_commands.json``,
which was extracted verbatim from a real ``show ?`` paste (name plus the AP's own one-line description, when it
gave one), so it contains nothing that was not printed by the AP.

Nothing here is copied from Aruba/HPE documentation. Samples come only from real captures with identifying values
and every secret replaced. No change-making command is documented as something this application runs.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

CONTENT_VERSION = "2026.11.21.1"

LEVELS = [
    {"key": "observed", "label": "Seen on your AP", "meaning": "Output of this command was captured from a real access point in this project. This is the strongest evidence available; it still covers only the models and firmware listed."},
    {"key": "listed", "label": "Listed by your AP", "meaning": "The command name appeared in an AP's own `show ?` help (an AP-325 on AOS 10.4.1.9). What it accepts and prints has not been seen."},
    {"key": "expected", "label": "Expected, unverified", "meaning": "Based on published Aruba Instant syntax as understood when this was written. It has not been seen on your hardware: try it on a test AP before relying on it."},
    {"key": "manager", "label": "This application", "meaning": "Describes how this application behaves. Covered by this project's automated tests, though not every path has been run against real access points."},
]
KINDS = [
    {"key": "guide", "label": "Guides"},
    {"key": "recipe", "label": "CLI recipes"},
    {"key": "command", "label": "CLI commands"},
    {"key": "concept", "label": "Config syntax"},
    {"key": "troubleshooting", "label": "Troubleshooting"},
]
VALID_PAGES = {"dashboard", "aps", "sites", "security", "netsvc", "guests", "platforms", "wireless", "deployments", "compliance", "credentials", "backups", "diagnostics", "jobs", "audit", "help"}

_SEEN_A = "AP-325 on Instant 8.10.0.24 (a one-AP cluster's conductor)"
_SEEN_B = "AP-325 on AOS 10.4.1.9 LSR (factory-fresh, over the console)"


def E(id, kind, title, summary, body=(), *, category, verification, evidence="", command=None, example=None, tags=(), related=(), app_link=None, warning=None, platforms=()):
    return {
        "id": id, "kind": kind, "title": title, "summary": summary, "body": list(body), "category": category,
        "verification": verification, "evidence": evidence, "command": command, "example": example,
        "tags": list(tags), "related": list(related), "app_link": app_link, "warning": warning, "platforms": list(platforms),
    }


def link(page, label):
    return {"page": page, "label": label}


# ---------------------------------------------------------------------------------------------------------------
# Guides about this application
# ---------------------------------------------------------------------------------------------------------------
_GUIDES = [
    E("g-start", "guide", "Add your first access point", "Enter its IP and a credential profile, then approve its identity before anything is sent to it.",
      ["1. On Credentials, add a profile (a username and password, which protocols to use, and ports). Passwords are encrypted with the master key.",
       "2. On Access Points choose Add AP, enter the management IPv4 address and pick the profile. The address must be inside the networks your administrator allowed (AP_ALLOWED_CIDRS).",
       "3. The first job asks the AP only for its public identity (the TLS fingerprint and/or the SSH host key). No credentials are sent yet and the status is awaiting_trust.",
       "4. Check the fingerprint against an independent source, then choose Trust. Only now are credentials used, and the manager discovers the AP (model, firmware, serial, cluster facts) and can take backups.",
       "In an Instant cluster, add the conductor (the virtual controller). Its configuration is the cluster's."],
      category="Getting started", verification="manager", tags=["onboard", "add", "import", "new ap", "trust", "discover"], related=["g-trust", "g-credentials", "g-compat", "g-what-runs"], app_link=link("aps", "Open Access Points")),
    E("g-trust", "guide", "Why you approve an access point's identity", "Trust-on-first-use is safe only if you check the fingerprint once; after that, a change is treated as an alarm.",
      ["The manager remembers the TLS certificate fingerprint (REST) or SSH host key it trusted. If a later connection presents something different it stops and marks the AP identity_mismatch rather than sending credentials to it.",
       "A legitimate reason for a change is a factory reset, replacement, or an upgrade that regenerates keys. An illegitimate one is another device answering on that address.",
       "Do not re-trust until you know which it is. After re-trusting, run discovery and take a backup before changing anything."],
      category="Getting started", verification="manager", tags=["fingerprint", "host key", "tofu", "identity mismatch", "certificate"], related=["t-identity", "g-start"], app_link=link("aps", "Open Access Points")),
    E("g-credentials", "guide", "Credential profiles", "A profile holds the device login and how to reach it; many APs can share one.",
      ["Fields: name, username, password (stored encrypted), preferred protocol (auto tries REST then SSH; or REST only; or SSH only), REST TLS mode and the REST and SSH ports (4343 and 22 by default).",
       "REST TLS mode 'manual fingerprint trust' accepts the AP's self-signed certificate once you approve its fingerprint; 'public / enterprise CA' requires a certificate that validates normally.",
       "Legacy TLS, SHA-1 key exchange, CBC, 3DES and DSA are not enabled; a device that needs them fails closed.",
       "A profile that is still used by an access point cannot be deleted.",
       "Show password (administrators only) displays the stored device password after you type your own password again. It is recorded in the audit log, hidden again after 30 seconds, never cached, and refused after five wrong tries in ten minutes. Passwords the manager generated for factory-default APs exist nowhere else."],
      category="Getting started", verification="manager", tags=["password", "login", "rest", "ssh", "ports", "tls", "show password", "reveal"], related=["g-start", "g-master-key"], app_link=link("credentials", "Open Credentials")),
    E("g-factory-setup", "guide", "Setting up a factory-default access point", "Log in with the default credentials, set a long random management password, and keep it for you.",
      ["A factory-default AP accepts the user admin with its serial number as the password, then insists on a new management password before it gives a shell. This was seen on real AP-325s (AOS 10.4.1.9 and 10.4.1.10) over the serial console and over SSH ('Input new mgmt password:').",
       "In the manager: create a credential profile with user admin and the AP's serial number as the password, preferring SSH; add the AP; open Review trust, check the SSH fingerprint, and tick 'This access point is at factory defaults' before approving. Only the SSH identity can be trusted this way.",
       "The manager then sets a random 24-character password, saves it encrypted in a NEW credential profile named '<AP> device login' that only that AP uses, points the AP at it, confirms it with a fresh login, and reads the AP. The profile that held the default login is left as it was.",
       "If the AP is not at factory defaults after all, nothing is changed. If the session breaks right after the password was set, the new password is tried before the new credential is discarded, so a working AP is never left without its password.",
       "To read the new password back (for a console login, say), open Credentials, press Show password on that profile and type your own password; it is audited.",
       "The first SSID committed to an AP also makes it delete its factory 'SetMeUp' SSID and access rule (seen on real AP-325s)."],
      category="Getting started", verification="manager", evidence="Built and tested on real AP-325s; the prompt text was captured from them.", tags=["factory", "default password", "first login", "onboard", "serial number", "setmeup", "new mgmt password"],
      related=["g-trust", "g-credentials", "t-factory-prompt"], app_link=link("aps", "Open Access Points")),
    E("g-aos10-local", "guide", "AOS 10 access points that are not in Central", "They can be changed from here on the models and releases that were tested on hardware.",
      ["An AOS 10 AP that says 'Aruba Central: Not Set Up' and 'Managed Via: Local' has the same local, Instant-style CLI. The manager treats it as writable only for the model and release pairs that were actually written to on hardware: an AP-325 on 10.4.1.10 and on 10.4.1.9 (status supported_aos10_local). Everything else on AOS 10 stays read-only (central_managed).",
       "A change is the same typed SSID profile used for Instant, sent as a commit-model transaction (configure terminal, the profile's settings, end, commit apply) with a backup first, a canary, a read-back from the running configuration, and rollback. A full cycle (apply, edit and redeploy, roll back, remove) was run on both releases and left each AP's configuration as it started.",
       "802.11v is not an SSID setting on AOS 10: the CLI answers '% Parse error'. It is not sent and not compared, and the preview says so.",
       "Not tested: the AP-315 on AOS 10, any other release, REST (an AOS 10 AP has no REST port here), WPA2-Enterprise, and 802.11r."],
      category="Safety", verification="manager", evidence="Written to on an AP-325 on AOS 10.4.1.10 and one on 10.4.1.9 on 2026-11-22.", tags=["aos 10", "local mode", "write", "dot11v", "commit apply", "central", "supported_aos10_local"],
      related=["g-compat", "g-deployments", "g-what-runs"], app_link=link("aps", "Open Access Points")),
    E("g-what-runs", "guide", "Exactly which commands this application runs on your APs", "Only read-only show commands, from fixed lists; there is no raw CLI box.",
      ["Discovery: show version, show summary, show aps, show ap-env, show swarm state, show network, show running-config. Over REST, a refusal of any of these except show version and show running-config is recorded as a warning and discovery continues; those two must succeed.",
       "Backup: show running-config. Support bundle (snapshot): show version, about, summary, aps, ap-env, swarm state, clock, cpu, memory, image, fault, config-status, radio-mode-history, network, ip interface brief, country-codes. Full bundle adds show tech-support and show tech-support supplemental.",
       "Live readings (Refresh from AP on the Security, Network Services and Guests & Clients pages): show summary and show clients, on demand. show summary is also read at every discovery.",
       "Over SSH the manager also sends the session setting 'no paging' first so long output is not held at a --More-- prompt; a refusal is ignored (the AOS 10.4.1.9 console answers '% Parse error').",
       "Changes (a WLAN profile) are made through a separate, typed deployment path that backs up, tries a canary first, verifies and can roll back. The API accepts profile names and structured values, never a command string."],
      category="Safety", verification="manager", tags=["commands", "read-only", "what does it run", "safety", "ssh", "rest"], related=["c-no-paging", "g-bundles", "g-deployments"],
      evidence="From the discovery and diagnostics command lists in this application's code."),
    E("g-backups", "guide", "Backups: manual, scheduled and before changes", "Encrypted copies of each AP's running configuration, with retention and a schedule.",
      ["Take a backup any time from Backups or an AP's actions. A backup is also taken before every deployment.",
       "Turn on Automatic backups on the Backups page and pick an interval (1 hour to 7 days). The worker enqueues ordinary backup jobs a few at a time; a manual or pre-deployment backup restarts that AP's interval; a failed attempt is retried after an hour (sooner on shorter intervals). Pause one AP with 'Pause automatic'.",
       "Retention is by count (BACKUP_RETENTION_PER_AP, default 30), not by age, so a 1-hour interval keeps only about 30 hours.",
       "Backups are encrypted at rest and integrity checked. Restoring a stored configuration onto an AP is not automated in this release."],
      category="Backups & change history", verification="manager", tags=["schedule", "retention", "restore", "save", "config backup"], related=["g-history", "g-offhost", "t-backup-failing", "t-scheduler"], app_link=link("backups", "Open Backups")),
    E("g-history", "guide", "Change history: who changed it, and what changed", "Every backup is labelled and can be compared with the one before.",
      ["baseline = the first backup of an AP. unchanged = same configuration as the previous. manager = it changed and a deployment from this application touched the AP since. external = it changed and nothing here explains it, so someone changed it on the device.",
       "External changes are written to the audit log (the device cannot say who) and counted on the dashboard for seven days.",
       "Compare shows what changed, block by block. Secret values are masked and are not compared, so changing only a secret outside the manager is not detected.",
       "The rules for what counts as noise were tested on synthetic configurations. If every backup of one AP is flagged external, a line changes on every read: compare two consecutive backups to find it."],
      category="Backups & change history", verification="manager", tags=["diff", "compare", "external change", "baseline", "audit"], related=["g-backups", "g-offhost"], app_link=link("backups", "Open Backups")),
    E("g-offhost", "guide", "Off-host copies of backups", "Send each encrypted backup to an SFTP server or a mounted folder so losing this VM does not lose them.",
      ["SFTP uses a host key you pin (fetch it, check the fingerprint, trust it) and a password or private key. A mounted folder is a path inside the worker container; the worker is read-only, so mount a writable host folder there with a Compose override.",
       "Copies are encrypted with this appliance's master key and have names that do not reveal which AP they belong to. They can only be read with that key, so back the master key up separately (see the master key guide).",
       "Failed copies retry with back-off and show as failed. scripts/decrypt-offhost-backup.py recovers a copy on any machine that has the master key.",
       "Tested against an in-process SFTP server and a real PostgreSQL stack; not yet against a real NAS."],
      category="Backups & change history", verification="manager", tags=["sftp", "nas", "copy", "recovery", "decrypt"], related=["g-master-key", "g-backups"], app_link=link("backups", "Open Backups")),
    E("g-health", "guide", "Diagnostics: health findings", "A per-AP list of things worth a look, each quoting its evidence.",
      ["Findings are worked out from what the manager already holds; nothing is sent to the AP. They cover: unreachable or identity changed, waiting for trust, stale data, cluster config-sync FALSE, a crash-like reboot cause, a restart within the last hour, an image-server error, an unfamiliar cluster state, a blocked platform, and failing, overdue or missing backups.",
       "'Nothing to report' is not proof an AP is healthy; it only reflects what was last read. Facts refresh when discovery runs (import, re-probe); collecting a bundle does not refresh them.",
       "The reboot-cause, image-server and cluster-state wording comes from two real AP-325 captures; an unfamiliar value is shown verbatim as information, not turned into a verdict."],
      category="Diagnostics", verification="manager", tags=["health", "findings", "reboot cause", "stale", "sync"], related=["g-bundles", "t-image-server", "t-config-sync", "c-version", "c-swarm-state"], app_link=link("diagnostics", "Open Diagnostics")),
    E("g-bundles", "guide", "Support bundles (show tech-support and a health snapshot)", "On-demand, encrypted collection of read-only output, with masked or raw download.",
      ["Quick snapshot: sixteen small show commands, seconds. Full bundle: the snapshot plus show tech-support and show tech-support supplemental, minutes.",
       "The worker runs one job at a time, so a full bundle (up to 10 minutes) delays queued backups and deployments. One collection per AP at a time.",
       "A command the AP refuses or that times out is recorded and the rest still run (a timeout stops the rest). Limits: 24 MiB per tech-support command, 40 MiB per bundle.",
       "Masked view and download are best effort and cannot be proven complete; read before sharing. MAC addresses, serials, IPs and SSID names are left in. Raw download asks for confirmation and is audited. Only administrators can open or download bundles."],
      category="Diagnostics", verification="manager", tags=["tech-support", "support bundle", "diagnostics", "masked", "raw", "collect"], related=["c-tech-support", "g-share-output", "t-collection", "r-support"], app_link=link("diagnostics", "Open Diagnostics"),
      warning="A support bundle is a dump of device state and can contain secrets."),
    E("g-sites", "guide", "Sites, buildings, floors and floor plans", "Model an office or a campus, then draw each floor.",
      ["Create Site, then Building, then Floor. Open a floor and use Upload plan with a PNG or JPEG (up to 10 MiB). PDF and SVG are refused: export the plan as an image first.",
       "Set the scale before anything else: click two points a known distance apart (a full wall or corridor is best) and enter the metres.",
       "Draw walls (choose the material first), place access points (planned, or linked to an inventory AP), draw RF zones, then Save layout. If someone else saved first you are told and nothing is overwritten.",
       "Replacing a plan with a different-sized image asks before discarding what was drawn."],
      category="Sites & heat maps", verification="manager", tags=["floor plan", "blueprint", "campus", "building", "scale", "upload"], related=["g-editor", "g-heatmap", "t-plan-upload"], app_link=link("sites", "Open Sites & Maps")),
    E("g-editor", "guide", "Floor editor: tools and keyboard", "Select, Set scale, Wall, RF zone, Access point; plus zoom, pan and undo.",
      ["Select: click an item; drag an AP, a wall end or a zone corner; Delete removes the selection.",
       "Wall: click, click, double-click or Enter to finish, Esc to stop; hold Shift for straight lines; ends snap to nearby wall ends. Zone: click corners and double-click, press Enter, or click the first corner to close.",
       "Pan by dragging empty space (or hold Space, or use the middle button); zoom with the wheel or the buttons; Fit resets. Ctrl+Z undoes. Leaving with unsaved edits asks first.",
       "An RF zone is a named polygon. A coverage zone has its own target signal (dBm) and band; an excluded zone (a car park, a plant room) is left out of the overall figure."],
      category="Sites & heat maps", verification="manager", tags=["shortcuts", "wall", "zone", "rf zone", "undo", "keyboard", "zoom"], related=["g-sites", "g-heatmap"], app_link=link("sites", "Open Sites & Maps")),
    E("g-heatmap", "guide", "How the heat map is calculated, and how far to trust it", "A planning estimate from wall losses and distance; not measured from your APs.",
      ["Signal at a point = the AP's EIRP, minus free-space loss at 1 m for the band, minus 10 x exponent x log10(distance in metres), minus a loss for each wall the straight line from the AP crosses.",
       "Default exponent is 3.0 (an office). Wall losses are typical planning values per band (for example drywall 3/4/5 dB, concrete 12/15/18 dB at 2.4/5/6 GHz). They are rules of thumb, not measurements and not HPE data. Both can be changed per floor and per wall.",
       "EIRP (transmit power plus antenna gain) is your assumption; it is not read from the AP. Furniture, people, floors between levels, reflections, interference, noise and antenna patterns are ignored.",
       "Layers: signal strength, meets-target (pass/fail), and APs in range (overlap). Use it to compare layouts and find obvious holes, then confirm with a survey. To calibrate, measure a few points on site and adjust the exponent until the map matches."],
      category="Sites & heat maps", verification="manager", tags=["heat map", "coverage", "rssi", "dbm", "wall loss", "exponent", "accuracy", "survey"], related=["t-heatmap", "g-editor"], app_link=link("sites", "Open Sites & Maps"),
      warning="Unvalidated against a real site survey."),
    E("g-security-pages", "guide", "Security and Network Services pages", "Read-only views of authentication, access rules, SNMP, logging and proxy, built from the latest backup.",
      ["They read the newest stored backup of the access point you choose (in a cluster, the conductor's). Administrators only. Nothing is sent to the device and nothing can be changed from these pages.",
       "Secrets are masked, and SNMPv3 user lines and proxy credentials more strictly. Every block that was not recognised is listed, so nothing is hidden.",
       "The pages say 'not recognised', never 'not configured', and a label such as 802.1X appears only when the AP's wording was recognised (the raw wording is shown beside it).",
       "Each page also shows live panels read from the AP itself (see the live readings guide): management-plane settings, the RADIUS server list, the SSID table, NTP, DNS and syslog slots, all from the real show summary layout.",
       "The SSID profile, access rule and syslog-level spellings are confirmed on one real factory configuration; auth-server, SNMP and proxy spellings have not been seen and are tested on synthetic configurations only."],
      category="Security & services", verification="manager", tags=["radius", "802.1x", "mac auth", "snmp", "syslog", "proxy", "roles", "access rules", "auth server"], related=["x-auth-server", "x-ssid-profile", "x-snmp", "x-syslog", "x-proxy", "g-share-output", "g-live-readings"], app_link=link("security", "Open Security")),
    E("g-live-readings", "guide", "Live readings: what Refresh from AP does", "Reads show summary and show clients on demand and keeps only the newest result.",
      ["Security, Network Services and Guests & Clients each have a Refresh from AP button. It queues a read-only job that runs show summary and show clients on the AP you chose and replaces the previous reading. Nothing is kept as history.",
       "show summary is also read at every discovery, so the live panels fill in on their own after you add or re-probe an AP.",
       "What is stored: label/value settings and tables from show summary, with every secret dropped before storage (labels naming a key, secret, password, hash, psk, token or community lose their value, and a table column with such a header is removed; the real AOS 10 capture printed the cluster Conductor Key and the internal RADIUS key this way). The client table from show clients holds MAC addresses, names and IPs: it is personal data, so only administrators can read it, and it is not part of the access-point list every role can see.",
       "The layout of show summary was taken from two real AP-325 captures. The layout of show clients has been seen once, with zero clients (its header, its footer lines, no client row): the table is read by its own header row, unfamiliar columns are kept as printed, footer lines are never treated as clients, and if no table with a MAC column is found nothing is guessed and the AP's raw answer is shown."],
      category="Security & services", verification="manager", tags=["refresh", "live", "observe", "show summary", "show clients", "personal data", "privacy", "freshness"],
      related=["g-guests-clients", "g-security-pages", "c-summary", "c-clients", "g-share-output"], app_link=link("guests", "Open Guests & Clients"),
      evidence="Behaviour of this application; a populated show clients row has not been seen yet."),
    E("g-guests-clients", "guide", "Guests & Clients page", "Who is connected (MAC, name, IP, OS, SSID, AP, signal, speed) and which networks look like guest access.",
      ["Connected clients comes from show clients. The page shows the columns the AP printed, filters across all of them, and sorts by any column. Signal and speed are shown exactly as the AP printed them. The signal column is headed Signal(dB), so it is a dB figure (probably signal-to-noise), not dBm; nothing is converted.",
       "The AP's client table has an OS column; what it holds for a real client (whether the AP fingerprints devices) is not known yet because no client has been seen.",
       "Guest networks lists SSIDs whose type is guest or that have a captive portal, from the configuration backup and from the AP's own network table in show summary, with a client count per SSID from the clients reading.",
       "Not available: guest user accounts, sponsors and portal pages. No command that shows them has been seen on your APs, so the page says so rather than showing an empty list that looks like 'none'.",
       "The list reflects the moment of the last refresh. In an Instant cluster the conductor reports all clients, so read the conductor."],
      category="Security & services", verification="manager", tags=["clients", "guests", "guest network", "mac", "os", "fingerprint", "signal", "speed", "captive portal", "who is connected"],
      related=["g-live-readings", "c-clients", "g-security-pages", "x-ssid-profile", "g-roles"], app_link=link("guests", "Open Guests & Clients"),
      warning="Contains client names, MAC addresses and IP addresses.",
      evidence="Behaviour of this application. The show clients header and footer were captured with zero clients; a populated row has not been seen, so row handling is tested on synthetic rows."),
    E("g-compat", "guide", "Compatibility statuses and why writes are blocked", "Each AP gets a status from its model, firmware and who manages it.",
      ["supported: model and firmware are in the reviewed catalog range, so profile changes are allowed once trust, backup, ownership, drift and profile checks pass.",
       "firmware_below_minimum / catalog_refresh_required: the firmware is older than the minimum, or newer than the reviewed range for that model. Stay read-only until the catalog is reviewed.",
       "model_unknown / uncataloged_read_only / firmware_unknown: the model or firmware could not be read or is not in the catalog. It is never guessed; the AP stays read-only.",
       "supported_aos10_local: an AOS 10 AP that is not set up in Central, on an AP-325 release that was written to on hardware (10.4.1.10, 10.4.1.9): writes are allowed, without 802.11v. central_managed: any other AOS 10 AP. externally_managed: the AP reports 'Managed Via' as something other than Local (for example Central or AirWave), so its configuration belongs to that service. rediscovery_required: run discovery again.",
       "The catalog (per-model Instant minimum and maximum) is in Platform Catalog."],
      category="Compatibility", verification="manager", tags=["supported", "read-only", "blocked", "catalog", "firmware", "central managed", "managed via", "write eligible"], related=["g-instant-vs-aos10", "t-model-unknown", "c-summary"], app_link=link("platforms", "Open Platform Catalog")),
    E("g-instant-vs-aos10", "guide", "Instant (AOS 8) versus AOS 10", "This manager changes Instant AOS 8 access points; an AOS 10 AP is read-only here.",
      ["The same hardware can run either. An AP-325 on 10.4.1.9 reports 'Aruba Central: Not Set Up' and 'Managed Via: Local' but it is running AOS 10, a separate software train from Instant 8; the catalog's Instant range for that model does not apply to it.",
       "An AOS 10 AP that is reachable should still be readable over SSH or REST, but reading one end to end with this manager has not been tried; it will not push WLAN changes to it either way.",
       "Observed difference between the two real AP-325 captures: the reboot line is 'Reboot Cause: ...' on Instant 8.10 and 'Reboot Time and Cause: ...' on AOS 10.4; show aps and show summary also differ in layout (see those commands)."],
      category="Compatibility", verification="manager", evidence="Both AP-325 captures; catalog per-model ranges.", platforms=[_SEEN_A, _SEEN_B],
      tags=["aos 10", "aos 8", "instant", "central", "version", "train"], related=["g-compat", "c-version", "c-aps"]),
    E("g-deployments", "guide", "Deployments: canary, waves, verify, rollback", "Structured WLAN changes with a safety net.",
      ["Define a wireless profile (SSID, security, VLAN, band and more), preview what would change per AP (redacted), then deploy. A backup is mandatory first.",
       "One canary AP is changed first and verified; then the rest go in bounded waves. Failures can roll back automatically or on request.",
       "In an Instant cluster configuration replicates cluster-wide, so a single-AP canary is really a cluster change: deploy to a cluster as one unit.",
       "A WPA2-Enterprise profile names an authentication server. An AP accepts a name that does not exist without complaint (seen on real AP-325s), so the preview refuses an AP whose latest backup does not define that server (the built-in InternalServer is always allowed), and the worker checks again against the configuration it reads from the AP just before writing anything."],
      category="Backups & change history", verification="manager", tags=["canary", "wave", "rollback", "ssid", "profile", "deploy", "auth server", "radius", "auth_server_missing"], related=["g-compat", "g-backups"], app_link=link("deployments", "Open Deployments"),
      evidence="Cluster behaviour is documented Instant behaviour, not yet confirmed on a multi-AP cluster here."),
    E("g-jobs", "guide", "Jobs, retries and the single worker", "Everything that talks to a device is a queued job.",
      ["Job types: probe, discover, backup, deploy, rollback_deployment, export_probe, export_test, diagnostics, observe, factory_setup. A job is queued, running, succeeded or failed; errors are sanitised.",
       "Only network problems that may be temporary are retried (up to WORKER_MAX_ATTEMPTS, default 3). Authentication, identity and protocol errors fail at once.",
       "One worker handles one job at a time, so a long job (a full support bundle) delays the others."],
      category="Troubleshooting", verification="manager", tags=["queue", "retry", "worker", "failed", "status"], related=["t-scheduler", "g-bundles"], app_link=link("jobs", "Open Jobs")),
    E("g-roles", "guide", "Roles and who can do what", "Today the split is administrator versus everyone else.",
      ["Administrators can change things and read bundles, diffs and device-configuration views. Other roles (operator, auditor, viewer) can look at inventory, health, backup metadata and maps but not change them.",
       "A role column exists for operator, auditor and viewer, but only administrator versus not-administrator is enforced, and there is no user-management screen yet.",
       "Every significant action is written to the audit log with the actor."],
      category="Safety", verification="manager", tags=["admin", "viewer", "permissions", "audit", "access"], related=["g-share-output"], app_link=link("audit", "Open Audit")),
    E("g-share-output", "guide", "Before you share CLI output", "Some commands print secrets. Look before you paste.",
      ["On the AOS 10.4.1.9 AP-325, show summary printed the cluster 'Conductor Key' and the key of the internal RADIUS server in its RADIUS Servers table. Both are secrets. Anything you paste to a forum, a ticket or a chat can be copied and kept.",
       "show running-config, show tech-support and anything with 'key', 'cert' or 'crypto' in the name are likely to include secrets or keys. This application masks them in views and masked downloads, on a best-effort basis; it cannot prove masking is complete.",
       "If you pasted a secret somewhere, treat it as exposed and change it."],
      category="Safety", verification="observed", evidence=f"Seen in show summary on the {_SEEN_B}; values were replaced with zeros in this project's fixtures.", platforms=[_SEEN_B],
      tags=["secrets", "conductor key", "radius key", "mask", "redact", "paste", "privacy"], related=["c-summary", "g-bundles", "c-tech-support"], warning="Replace or remove secrets before sharing any output."),
    E("g-master-key", "guide", "The master key: what it protects and how to keep it", "Without it, credentials, backups, bundles and off-host copies cannot be read.",
      ["The master key (a file in the appliance's secrets folder) encrypts device credentials, configuration backups, support bundles, deployment secrets and off-host copies, each with a purpose-bound derived key.",
       "A database dump alone is not enough to restore: keep the key backed up separately from the VM and the dump, but recoverable together with them.",
       "A bundle or backup that fails its integrity check (wrong key, damage) is reported and never shown."],
      category="Safety", verification="manager", tags=["encryption", "restore", "recovery", "secrets", "key"], related=["g-offhost", "g-credentials"]),
    E("g-help-search", "guide", "Using this help", "Type a word, a command or a symptom; filter by kind and by how well-verified an entry is.",
      ["Press / anywhere on this page to jump to the search box. Searching 'tech support', 'tech-support' and 'techsupport' all find the same entries. Several words must all match.",
       "Each entry shows a verification badge. 'Seen on your AP' means real output was captured; 'Listed by your AP' means only the name was seen; 'Expected, unverified' means it comes from published syntax and has not been confirmed on your hardware.",
       "The command index lists every top-level show command your AP-325 (AOS 10.4.1.9) printed, with the AP's own one-line description when it gave one. Some descriptions look misattributed (clients is described as 'Dynamic DNS client list'): they are shown exactly as printed."],
      category="Getting started", verification="manager", tags=["search", "help", "how to", "filter"], related=["g-what-runs"]),
]

# ---------------------------------------------------------------------------------------------------------------
# Troubleshooting
# ---------------------------------------------------------------------------------------------------------------
_TROUBLE = [
    E("t-unreachable", "troubleshooting", "An access point shows unreachable or error", "Find out whether it is the network, the credentials or the AP.",
      ["Open Jobs and read the failed job's message: 'network is unavailable' is connectivity or a timeout; 'authentication failed' is the credential profile; 'identity mismatch' is covered separately.",
       "Check the address is still right (DHCP can move an AP), that the management port is reachable from the appliance (REST 4343 or SSH 22 by default), and that no firewall rule changed.",
       "Retry with Re-probe on the AP. Network errors are retried automatically up to three times; the rest are not."],
      category="Troubleshooting", verification="manager", tags=["offline", "unreachable", "timeout", "cannot connect", "network"], related=["t-identity", "g-jobs", "g-credentials"], app_link=link("jobs", "Open Jobs")),
    E("t-factory-prompt", "troubleshooting", "The AP is still at factory defaults and is asking for a new management password", "Run Factory setup once; discovery, backups and bundles cannot read the AP until then.",
      ["The AP accepted the login but answered 'Input new mgmt password:' instead of giving a shell. The manager stops there on purpose and never answers it with an empty line.",
       "Fix: open Review trust for the AP, tick 'This access point is at factory defaults', approve the SSH identity, and let the setup run. The credential profile must hold user admin and the AP's serial number as the password."],
      category="Troubleshooting", verification="manager", evidence="Error code factory_default_ap; the prompt was captured on real AP-325s.", tags=["factory", "input new mgmt password", "first login", "factory_default_ap"],
      related=["g-factory-setup"], app_link=link("aps", "Open Access Points")),
    E("t-identity", "troubleshooting", "identity_mismatch: the AP presented a different identity", "Do not re-trust until you know why.",
      ["The AP's certificate fingerprint or SSH host key differs from the one you trusted. Credentials were not sent.",
       "Ask: was the AP reset, replaced or upgraded? If yes and you can confirm the new fingerprint independently, use Reset trust and approve it again, then run discovery and a backup. If you cannot explain it, treat it as another device answering on that address."],
      category="Troubleshooting", verification="manager", tags=["fingerprint", "host key", "changed", "mismatch", "certificate"], related=["g-trust"], app_link=link("aps", "Open Access Points")),
    E("t-backup-failing", "troubleshooting", "Backups of one access point keep failing", "Usually reachability, credentials, or a firmware that prints something unexpected.",
      ["Backups page shows the last failure message per AP. Take a manual backup and read the job error.",
       "A failed scheduled attempt is retried after an hour; fix the cause rather than waiting.",
       "If the AP was upgraded or reset its identity may have changed (see identity_mismatch)."],
      category="Troubleshooting", verification="manager", tags=["backup failed", "failing", "schedule", "error"], related=["g-backups", "t-scheduler", "t-unreachable"], app_link=link("backups", "Open Backups")),
    E("t-scheduler", "troubleshooting", "Scheduler stalled, or backups are overdue", "The scheduler lives in the worker; if the worker stops, nothing is enqueued.",
      ["The Backups page shows 'scheduler stalled' when the worker has not ticked for a few minutes. Check that the worker container is running and read its log.",
       "The worker handles one job at a time: a very long job (a full support bundle) delays everything behind it.",
       "Overdue means the last good backup is older than twice the interval with no failure recorded."],
      category="Troubleshooting", verification="manager", tags=["worker", "stalled", "overdue", "queue", "not running"], related=["g-jobs", "g-backups"], app_link=link("backups", "Open Backups")),
    E("t-image-server", "troubleshooting", "Image Server State: error / payload_empty", "Seen on a factory-fresh AP-325; on its own it is not evidence of a problem.",
      ["show summary on the factory-fresh AOS 10.4.1.9 AP-325 reported 'Image Server State: error' with 'Image Server Message: payload_empty' while no upgrade had been configured.",
       "It matters if you are upgrading firmware; otherwise note it and move on. Diagnostics shows it as information for this reason."],
      category="Troubleshooting", verification="observed", evidence=f"show summary on the {_SEEN_B}.", platforms=[_SEEN_B], tags=["image server", "payload_empty", "upgrade", "firmware"], related=["g-health", "c-summary"],
      example="Image Server State   :error\nImage Server Message :payload_empty\nNew Image Version    :\nNew Image URL        :\nImage Sync Via       :Conductor"),
    E("t-config-sync", "troubleshooting", "Cluster says configuration is not synchronized", "Members of an Instant cluster should hold the same configuration.",
      ["show summary reports 'Config Sync Status'; TRUE was seen on the real AP-325 captures and FALSE raises a warning here. show swarm state reports 'AP Swarm State', where 'swarm_config_sync_complete' was seen on a healthy conductor.",
       "Check the virtual controller and the other members, and wait a few minutes after a restart. Do not deploy while it is FALSE."],
      category="Troubleshooting", verification="observed", evidence=f"Values seen on the {_SEEN_A} and {_SEEN_B}; the failure case has not been seen.", platforms=[_SEEN_A, _SEEN_B],
      tags=["config sync", "swarm", "cluster", "not in sync"], related=["c-swarm-state", "c-summary", "g-health"]),
    E("t-heatmap", "troubleshooting", "The heat map looks wrong", "Almost always the scale, the walls or the exponent.",
      ["Scale: re-set it using two points far apart; a small distance amplifies any click error. The panel shows pixels per metre.",
       "Walls: a missing wall makes signal travel too far; a wall drawn through an AP blocks it. Check materials.",
       "Exponent: raise it for dense or cluttered floors (3.5 to 4), lower it for open space (2 to 2.5). Compare a few measured points with the map and adjust.",
       "The grid is coarser on very large floors with many walls and APs; the panel says so. Remember it is an estimate, not a measurement."],
      category="Troubleshooting", verification="manager", tags=["heat map", "wrong", "inaccurate", "scale", "calibrate"], related=["g-heatmap", "g-editor"], app_link=link("sites", "Open Sites & Maps")),
    E("t-plan-upload", "troubleshooting", "The floor plan will not upload", "Type, size and dimensions are checked.",
      ["Only PNG and JPEG are accepted (not PDF, SVG, GIF). The type is read from the file's bytes, not its name.",
       "Limit 10 MiB, 16000 px per side and 64 megapixels. Export a smaller image if needed.",
       "A different-sized replacement is refused until you confirm discarding the scale and drawing. The connection can be dropped early on an oversized upload, which a browser reports as a network error: check the size first."],
      category="Troubleshooting", verification="manager", tags=["upload", "png", "jpeg", "pdf", "svg", "too large", "plan"], related=["g-sites"], app_link=link("sites", "Open Sites & Maps")),
    E("t-collection", "troubleshooting", "A support bundle collection failed or is partial", "Partial is normal on commands an AP does not accept.",
      ["Open the bundle: each command shows ok, error (the AP refused it), timeout, truncated or skipped. Refused commands are expected on firmware that lacks them.",
       "A timeout stops the remaining commands because the session can no longer be trusted. If nothing at all came back the job fails and nothing is stored.",
       "Only one collection per AP can run at a time, and a full bundle can take up to ten minutes."],
      category="Troubleshooting", verification="manager", tags=["bundle", "tech-support", "timeout", "partial", "failed"], related=["g-bundles", "c-tech-support"], app_link=link("diagnostics", "Open Diagnostics")),
    E("t-domain", "troubleshooting", "The 'Domain' line in show summary", "Not treated as a regulatory domain, on purpose.",
      ["On the Instant 8.10.0.24 capture it read 'Domain :US'; on the factory-fresh AOS 10.4.1.9 AP it was empty. Its meaning is unclear (it may not be the regulatory domain), so the manager does not use it as one.",
       "show country-codes printed the US list (US, PR, GU, MH, FM, MP, VI, AS) on a US-domain AP-325: it appears to list the countries of the AP's regulatory domain. Whether the first line is the AP's configured country is unconfirmed, so the manager does not use it as one."],
      category="Troubleshooting", verification="observed", evidence=f"show summary on the {_SEEN_A} and the {_SEEN_B}.", platforms=[_SEEN_A, _SEEN_B], tags=["domain", "regulatory", "country", "region"], related=["c-summary", "c-country-codes"]),
    E("t-vcip", "troubleshooting", "Virtual controller IP is 0.0.0.0", "A factory-fresh AP has no cluster address yet.",
      ["show summary on the factory-fresh AOS 10.4.1.9 AP-325 reported 'VC IP Address :0.0.0.0'. The manager treats 0.0.0.0 as 'none yet'.",
       "In show aps the AP's own address showed as '0.0.0.0*' before it had one and as '<its DHCP address>*' once it did, so the trailing * does not mean 'no address'. What it does mean is still unconfirmed."],
      category="Troubleshooting", verification="observed", evidence="show summary and two show aps captures of the same AP-325 (before and after it received a DHCP address).", platforms=[_SEEN_B], tags=["vc ip", "virtual controller", "0.0.0.0", "factory", "dhcp"], related=["c-aps", "c-summary"]),
    E("t-model-unknown", "troubleshooting", "Model shows as unknown", "The manager reads the model from show version, never from names.",
      ["The model comes from the 'ArubaOS (MODEL: 325)' line of show version. If that line is missing the model stays unknown and the AP is read-only; it is never guessed.",
       "(An earlier version searched all output, so an AP named 'AP515-LOBBY' could be mistaken for an AP-515. That bug is fixed.)"],
      category="Troubleshooting", verification="manager", tags=["model", "unknown", "ap name", "detect"], related=["c-version", "g-compat"]),
]

# ---------------------------------------------------------------------------------------------------------------
# CLI: commands seen on a real AP (with sanitised samples)
# ---------------------------------------------------------------------------------------------------------------
_OBSERVED = [
    E("c-version", "command", "show version", "Model, firmware version, uptime and why the AP last rebooted.",
      ["The first lines name the software and 'ArubaOS (MODEL: 325), Version ...'. The manager reads the model and version from that line. A line 'AP uptime is ...' follows.",
       "The reboot reason differs by firmware: 'Reboot Cause: User reboot' on Instant 8.10.0.24, 'Reboot Time and Cause: AP rebooted caused by cold HW reset(power loss)' on AOS 10.4.1.9.",
       "'FIPS Mode :disabled' was present on both."],
      category="CLI: identity and cluster", verification="observed", command="show version", evidence=f"Output captured on the {_SEEN_A} and the {_SEEN_B}.", platforms=[_SEEN_A, _SEEN_B],
      tags=["model", "firmware", "uptime", "reboot cause", "version", "identify"], related=["r-identify", "r-reboot", "g-instant-vs-aos10", "t-model-unknown"],
      example="Aruba Operating System Software.\nArubaOS (MODEL: 325), Version 8.10.0.24\nWebsite: http://www.arubanetworks.com\nFIPS Mode :disabled\n\nAP uptime is 3 days 7 hours 21 minutes 14 seconds\n\nReboot Time and Cause:\nReboot Cause: User reboot"),
    E("c-about", "command", "show about", "Software name, hardware type, build time and version.",
      ["Printed 'Type :325' and 'Version :10.4.1.9 LSR' with the build time and a 'Cloud Activation Key' line (empty on the factory-fresh AP). A banner line about changing the default password appears before the output on a factory-fresh AP."],
      category="CLI: identity and cluster", verification="observed", command="show about", evidence=f"Output captured on the {_SEEN_B}.", platforms=[_SEEN_B], tags=["about", "build", "version", "type"], related=["c-version", "r-identify"],
      example="Name                :Aruba Operating System Software\nType                :325\nBuild Time          :2025-07-28 18:51:46 UTC (build 93201) by jenkins\nVersion             :10.4.1.9 LSR\nWebsite             :http://www.arubanetworks.com\nCloud Activation Key:"),
    E("c-summary", "command", "show summary", "The cluster-level overview: name, virtual controller, who manages it, config sync, plus tables.",
      ["A long list of 'Name   :value' lines, then titled tables (clients, networks, access points, RADIUS servers, AP classes ...). The manager reads Name, VC IP Address, Managed Via, Aruba Central, Config Sync Status, Configuration Dirty, Image Server State and the AP Class table.",
       "The factory-fresh AOS 10 capture also showed Serial Number, Syslog Server and Syslog Level, NTP Server, Terminal Access and Telnet Server settings, Restricted Management Access Subnets and a RADIUS Servers table. The Security and Network Services pages now read these live (secrets dropped before storage).",
       "The 'Domain' line is ambiguous (see its troubleshooting entry). 'AP Class' showed 'Hercules' for the AP-325 (one sample)."],
      category="CLI: identity and cluster", verification="observed", command="show summary", evidence=f"Output captured on the {_SEEN_A} and the {_SEEN_B}.", platforms=[_SEEN_A, _SEEN_B],
      tags=["summary", "managed via", "vc ip", "config sync", "ap class", "hercules", "radius servers", "syslog"], related=["r-identify", "r-managed-by", "r-cluster", "g-share-output", "t-domain", "t-config-sync", "g-live-readings"],
      warning="On AOS 10.4.1.9 this command printed the cluster Conductor Key and the internal RADIUS key. Never paste it unreviewed.",
      example="Name                      :AP325-LAB-01\nSystem Location           :Lab\nDomain                    :US\nVC IP Address             :198.51.100.20\nAruba Central             :Not Set Up\nManaged Via               :Local\n...\n1 AP Class\n----------\nName               APs\n----               ---\nHercules           1"),
    E("c-aps", "command", "show aps", "A table of the cluster's access points: name, IP, mode, clients, type, serial.",
      ["A wide fixed-width table with a title row giving the count ('1 Access Point'), a dashed underline per column, and BLANK cells, so it must be read by column position rather than by splitting on spaces.",
       "Columns include Name, IP Address, Mode, Spectrum, Clients, Type (for example '325(indoor)'), Serial # and per-radio channel, power, utilization and noise floor. On the factory-fresh AP the name was its MAC and the IP showed '0.0.0.0*'; the * is still there once the AP has a real DHCP address (a later capture), so it does not mean 'no address'; what it does mean is unconfirmed.",
       "Behaviour with several APs in a cluster (which one is marked conductor, ordering) has not been seen."],
      category="CLI: identity and cluster", verification="observed", command="show aps", evidence=f"Output captured on the {_SEEN_B}. Not captured on the Instant 8.10 AP.", platforms=[_SEEN_B],
      tags=["aps", "serial", "members", "cluster", "table", "type"], related=["r-identify", "r-cluster", "t-vcip"],
      example="1 Access Point\n--------------\nName               IP Address  Mode    Spectrum  Clients  Type         ...  Serial #\n----               ----------  ----    --------  -------  ----         ...  --------\naa:bb:cc:dd:ee:01  0.0.0.0*    access  disable   0        325(indoor)  ...  CNTESTSER1"),
    E("c-ap-env", "command", "show ap-env", "The AP's boot environment: its name, address and whether it is the conductor.",
      ["Key:value lines. On the Instant 8.10.0.24 conductor: 'iap_conductor:1' and 'uap_controller_less:1' marked it as the conductor of a controller-less cluster, with name, ipaddr, netmask, gatewayip and dnsip. The factory-fresh AOS 10 AP printed only antenna and USB lines."],
      category="CLI: identity and cluster", verification="observed", command="show ap-env", evidence=f"Output captured on the {_SEEN_A} and the {_SEEN_B}.", platforms=[_SEEN_A, _SEEN_B],
      tags=["ap-env", "conductor", "controller less", "ip", "environment"], related=["r-cluster", "r-identify"],
      example="Antenna Type:Internal\nNeed USB field:Yes\nname:AP325-LAB-01\nipaddr:198.51.100.25\nnetmask:255.255.255.0\ngatewayip:198.51.100.1\ndnsip:198.51.100.10\nuap_controller_less:1\niap_conductor:1"),
    E("c-swarm-state", "command", "show swarm state", "Cluster configuration state, factory-default flag and where the AP got its time.",
      ["Printed 'AP Swarm State :swarm_config_sync_complete', 'Config in flash :yes', 'Factory default status :no', 'Source of system time :NTP server' and several counters on the Instant 8.10.0.24 conductor. Not captured on the AOS 10 AP.",
       "Only one state value has been seen, so any other value is shown rather than judged."],
      category="CLI: identity and cluster", verification="observed", command="show swarm state", evidence=f"Output captured on the {_SEEN_A}.", platforms=[_SEEN_A],
      tags=["swarm", "cluster", "sync", "factory default", "ntp"], related=["r-cluster", "t-config-sync", "g-health"],
      example="AP Swarm State                 :swarm_config_sync_complete\nConfig in flash                :yes\nFactory default status         :no\nSource of system time          :NTP server"),
    E("c-context-help", "command", "? (context help)", "Type ? after any command word to see what can follow it.",
      ["On the AOS 10.4.1.9 AP-325, 'show ?' listed 202 top-level show commands, some with a one-line description. They are all in this help's command index.",
       "Type '<command> ?' to see the options for one command. This is the quickest way to find the exact arguments on your firmware."],
      category="CLI: discovery", verification="observed", command="show ?", evidence=f"Output captured on the {_SEEN_B}.", platforms=[_SEEN_B], tags=["help", "question mark", "list commands", "options"], related=["g-help-search"],
      example="show ?\n1xcert\na-max-clients\naaa\nabout                              About\naccess-list\naccess-rule                        Access Rule\n..."),
]

# ---------------------------------------------------------------------------------------------------------------
# CLI: commands listed or expected, config syntax
# ---------------------------------------------------------------------------------------------------------------
_EXPECTED = [
    E("c-running-config", "command", "show running-config", "The full configuration; what backups store.",
      ["Captured from a factory-default AP-325 on AOS 10.4.1.9: 159 lines, 34 top-level lines, and blocks indented by ONE space. This application runs it for every backup and diff.",
       "Top-level lines seen: version, virtual-controller-key, name, terminal-access, clock timezone, rf-band, seven 'syslog-level <level> <category>' lines, extended-ssid, web-server, hash-mgmt-password, 'hash-mgmt-user <name> password <hash> <hash>', 'wlan access-rule <name>' (three), 'wlan ssid-profile <name>', inbound-firewall, wired-port-profile, enet0-port-profile, uplink, airgroup, cluster-security and ids.",
       "The SSID block holds enable, index, type, essid (the factory name is a macro, SetMeUp$APMAC3), opmode (opensystem on the factory SSID), vlan, rf-band, captive-portal and max-clients-threshold. Access rules are 'rule <src> <dst> match <protocol> <port> <port> permit|deny' lines.",
       "Two lines carry secrets: virtual-controller-key, and hash-mgmt-user (TWO hash values follow 'password'). Backups encrypt it; views mask it. A factory configuration has no auth-server, SNMP or proxy block, so those spellings are still unverified."],
      category="CLI: configuration", verification="observed", command="show running-config",
      evidence="Output captured on the AP-325 (AOS 10.4.1.9) in its factory-default configuration; a sanitised excerpt is shown.", platforms=[_SEEN_B],
      tags=["config", "backup", "running config", "stanza", "ssid-profile", "access-rule", "syslog-level"], related=["r-save-config", "g-backups", "g-security-pages", "g-share-output", "x-ssid-profile", "x-access-rule", "x-syslog"], warning="Contains secrets.",
      example="version 10.4.1.0-10.4.1\nname SetMeUp-DD:EE:01\nterminal-access\nsyslog-level warn ap-debug\nsyslog-level warn network\nwlan access-rule SetMeUp\n index 0\n rule masterip 0.0.0.0 match 6 80 80 permit\n rule masterip 0.0.0.0 match 6 4343 4343 permit\nwlan ssid-profile SetMeUp\n enable\n index 0\n type employee\n essid SetMeUp$APMAC3\n opmode opensystem\n vlan guest\n rf-band 2.4\n captive-portal disable"),
    E("c-no-paging", "command", "no paging", "Refused on the AOS 10.4.1.9 console: '% Parse error'.",
      ["On the AP-325's console, 'no paging' is answered with '% Parse error'. This application sends it first on every SSH session and ignores a refusal, so nothing breaks, but it does nothing on this firmware.",
       "Whether another command turns paging off, and whether any output needs it (a --More-- prompt was not seen in the commands captured so far), is unknown. The support-bundle collector is built to cope with long output either way."],
      category="CLI: discovery", verification="observed", command="no paging", evidence="Refusal captured on the AP-325 (AOS 10.4.1.9) console.", platforms=[_SEEN_B],
      tags=["paging", "more", "terminal", "long output", "parse error"], related=["g-what-runs"],
      example="no paging\n                       ^\n% Parse error"),
    E("c-tech-support", "command", "show tech-support", "The support dump Aruba/HPE usually asks for; also show tech-support supplemental.",
      ["tech-support is listed in the AP's show ? output, and the AP's login banner on the factory-fresh unit mentions both show tech-support and its supplemental form. Neither's output has been seen here, so its size and duration are unknown.",
       "The Diagnostics page collects it for you with size and time limits and stores it encrypted; the collector was tested against an imitation CLI, not a real AP."],
      category="CLI: diagnostics", verification="listed", command="show tech-support", evidence="Name seen in show ? and in a banner on an AP-325 (AOS 10.4.1.9). Output unseen.", platforms=[_SEEN_B],
      tags=["tech-support", "support", "diagnostic", "dump", "supplemental"], related=["r-support", "g-bundles", "t-collection", "g-share-output"], app_link=link("diagnostics", "Open Diagnostics"), warning="Expect secrets and a very large output."),
    E("x-ssid-profile", "concept", "wlan ssid-profile (SSID settings)", "How an SSID's security, VLAN and authentication servers appear in the configuration.",
      ["Confirmed on a real factory configuration: an SSID is a block headed 'wlan ssid-profile <name>' with lines indented by one space: enable, index, type, essid, opmode (the security mode), vlan, rf-band, captive-portal, max-clients-threshold and more.",
       "The factory SSID reads 'opmode opensystem', which the Security page labels 'Open (no encryption)'. Not yet seen on a real AP: the lines for authentication (auth-server, mac-authentication) and enterprise/PSK opmode wording.",
       "The Security page derives a label (802.1X, pre-shared key, open) from the opmode wording and always shows the wording too. Unfamiliar wording is shown, not guessed."],
      category="Config syntax", verification="observed", evidence="Block seen in the running configuration of an AP-325 (AOS 10.4.1.9) in factory defaults; auth-related lines not present there.", platforms=[_SEEN_B],
      tags=["ssid", "wlan", "opmode", "wpa2", "802.1x", "mac authentication", "profile", "opensystem"], related=["g-security-pages", "x-auth-server", "c-running-config"], app_link=link("security", "Open Security"),
      example="wlan ssid-profile SetMeUp\n enable\n index 0\n type employee\n essid SetMeUp$APMAC3\n opmode opensystem\n vlan guest\n rf-band 2.4\n captive-portal disable\n max-clients-threshold 64"),
    E("x-auth-server", "concept", "wlan auth-server (RADIUS and similar)", "An authentication server definition an SSID can use.",
      ["Expected as a block headed 'wlan auth-server <name>' with ip, port, acctport, key and nas-ip lines. The key is a shared secret and is never displayed.",
       "A real show summary on AOS 10.4.1.9 listed an internal RADIUS server (name, IP, port, key) in a table, which supports that such servers exist, but not the configuration spelling."],
      category="Config syntax", verification="expected", evidence="Published Instant syntax as understood; a RADIUS Servers table was seen in show summary, the configuration block was not.", tags=["radius", "auth server", "aaa", "shared secret", "802.1x"], related=["x-ssid-profile", "g-security-pages", "c-summary"], app_link=link("security", "Open Security")),
    E("x-access-rule", "concept", "wlan access-rule (roles and firewall rules)", "Ordered rules that permit or deny traffic for a role or SSID.",
      ["Confirmed on a real factory configuration: blocks headed 'wlan access-rule <name>' with an 'index' line and 'rule <src> <dst> match <protocol> <port> <port> permit|deny' lines. Three were present: the factory SSID's, the default wired port's and a wired SSID's.",
       "Order matters: the first match wins. Protocols appear as numbers (6, 17) in one block and as names (tcp, udp) in another."],
      category="Config syntax", verification="observed", evidence="Blocks seen in the running configuration of an AP-325 (AOS 10.4.1.9) in factory defaults.", platforms=[_SEEN_B],
      tags=["role", "access rule", "firewall", "acl", "permit", "deny"], related=["g-security-pages", "x-ssid-profile"], app_link=link("security", "Open Security"),
      example="wlan access-rule SetMeUp\n index 0\n rule masterip 0.0.0.0 match 6 80 80 permit\n rule any any match 17 67 68 permit\n rule any any match 17 53 53 permit"),
    E("x-snmp", "concept", "snmp-server (SNMP v1/v2c/v3)", "Community strings, trap hosts and SNMPv3 users.",
      ["Expected as single lines: 'snmp-server community ...', 'snmp-server host <ip> <version> ...', 'snmp-server user <name> ...', 'snmp-server engine-id ...'. Community strings and SNMPv3 passphrases are secrets and are masked everywhere here.",
       "snmp is also in the AP's own show ? list, so a show command for it exists; its output has not been seen."],
      category="Config syntax", verification="expected", evidence="Published Instant syntax as understood; 'snmp' seen in show ?; output unseen.", tags=["snmp", "community", "trap", "v3", "monitoring"], related=["g-security-pages", "c-listed-snmp"], app_link=link("netsvc", "Open Network Services")),
    E("x-syslog", "concept", "syslog-level (log verbosity)", "How verbose each log category is; the configuration spelling is confirmed.",
      ["Confirmed on a real factory configuration: one top-level line per category, written 'syslog-level <level> <category>' (level first, then category), for ap-debug, network, security, system, user, user-debug and wireless, all at 'warn'.",
       "show summary on the same AP showed 'Syslog Level :warn' and three 'Syslog Server :0.0.0.0' slots (0.0.0.0 = unset). The AP's own help describes syslog-level as 'emergency/alert/critical/error/warning/notice/info/debug'.",
       "How a configured syslog SERVER appears in the configuration has not been seen, because none was set; see the syslog-server entry."],
      category="Config syntax", verification="observed", evidence="Lines seen in the running configuration and show summary of an AP-325 (AOS 10.4.1.9) in factory defaults.", platforms=[_SEEN_B],
      tags=["syslog", "logging", "log level", "siem", "warn"], related=["g-security-pages", "c-listed-syslog-level", "c-summary", "x-syslog-server"], app_link=link("netsvc", "Open Network Services"),
      example="syslog-level warn ap-debug\nsyslog-level warn network\nsyslog-level warn security"),
    E("x-syslog-server", "concept", "syslog-server (where logs are sent)", "A log destination; its configuration spelling has not been seen.",
      ["Expected as 'syslog-server <ip>' and 'syslog-facility ...' lines. None was set on the AP that was captured, so only the three unset 'Syslog Server :0.0.0.0' slots of show summary have been seen."],
      category="Config syntax", verification="expected", evidence="Published Instant syntax as understood; not present in the captured configuration.", tags=["syslog", "syslog server", "logging", "facility", "siem"], related=["x-syslog", "g-security-pages"], app_link=link("netsvc", "Open Network Services")),
    E("x-proxy", "concept", "proxy (HTTP proxy)", "A proxy the AP uses to reach cloud services.",
      ["Expected as 'proxy server <host> <port> ...' and exception lines. Credentials, if any, are masked here. Not seen on a real AP."],
      category="Config syntax", verification="expected", evidence="Published Instant syntax as understood; not seen.", tags=["proxy", "http proxy", "cloud", "egress"], related=["g-security-pages"], app_link=link("netsvc", "Open Network Services")),
]

# ---------------------------------------------------------------------------------------------------------------
# CLI recipes ("ideas")
# ---------------------------------------------------------------------------------------------------------------
_RECIPES = [
    E("r-identify", "recipe", "Identify an access point: model, firmware, serial, class", "Four commands tell you what it is. The manager does this for you at discovery.",
      ["1. show version: model ('MODEL: 325') and firmware, plus uptime.", "2. show about: hardware type and build.",
       "3. show aps: serial number and type (for example 325(indoor)); parse by column position.", "4. show summary: name, AP class (Hercules for the AP-325 seen), who manages it.",
       "Part number is not shown by any command seen so far (there is no 'show inventory' in the AP's list). show country-codes lists the countries of the AP's regulatory domain (a US AP-325 printed the US list) but does not say which one is configured."],
      category="CLI recipes", verification="observed", platforms=[_SEEN_A, _SEEN_B], evidence="All four commands were captured on real AP-325s.", tags=["identify", "model", "serial", "firmware", "what is this ap"],
      related=["c-version", "c-about", "c-aps", "c-summary"]),
    E("r-cluster", "recipe", "Check cluster state: conductor, members, config sync", "Which AP leads, who is in the cluster, and whether the configuration agrees.",
      ["1. show ap-env: 'iap_conductor:1' marks the conductor.", "2. show swarm state: 'AP Swarm State', config in flash, factory default status.",
       "3. show summary: VC IP Address, Config Sync Status, Configuration Dirty.", "4. show aps: the member list.",
       "Only a one-AP cluster (and a factory-fresh unit) has been seen, so behaviour with several members is unconfirmed."],
      category="CLI recipes", verification="observed", platforms=[_SEEN_A, _SEEN_B], evidence="Captured on a one-AP cluster; multi-AP output unseen.", tags=["cluster", "conductor", "swarm", "members", "sync", "virtual controller"],
      related=["c-ap-env", "c-swarm-state", "c-summary", "c-aps", "t-config-sync"]),
    E("r-reboot", "recipe", "Find out why an AP last rebooted", "The cause is printed under show version.",
      ["show version ends with the reboot line: 'Reboot Cause: User reboot' (Instant 8.10.0.24) or 'Reboot Time and Cause: ...cold HW reset(power loss)' (AOS 10.4.1.9).",
       "If it looks like a crash, collect a support bundle before the AP restarts again. Diagnostics flags crash-like wording for you."],
      category="CLI recipes", verification="observed", platforms=[_SEEN_A, _SEEN_B], evidence="Both reboot-line forms were captured; a crash-type cause has not been seen.", tags=["reboot", "crash", "restart", "uptime", "power loss"],
      related=["c-version", "g-health", "r-support"]),
    E("r-managed-by", "recipe", "Is this AP managed locally, or by Central or AirWave?", "Read 'Managed Via' in show summary.",
      ["show summary prints 'Managed Via :Local', 'Aruba Central :Not Set Up' and 'Airwave :Not Set Up' on both real captures. Anything other than Local blocks writes from this manager.",
       "An AOS 10 AP can say 'Not Set Up' for Central yet still run AOS 10: check the version too."],
      category="CLI recipes", verification="observed", platforms=[_SEEN_A, _SEEN_B], evidence="Only the Local / Not Set Up values have been seen.", tags=["central", "airwave", "managed", "cloud"], related=["c-summary", "g-compat", "g-instant-vs-aos10"]),
    E("r-support", "recipe", "Collect data for a support case", "Use Diagnostics, or run the commands by hand.",
      ["Easiest: Diagnostics, Collect full support bundle, then download the masked file and read it before sending.",
       "By hand: show tech-support and show tech-support supplemental (listed by the AP), saved to a file by your terminal program. Expect secrets and a large file.",
       "Also useful to attach: show version and show summary (after removing the Conductor Key and RADIUS key)."],
      category="CLI recipes", verification="listed", platforms=[_SEEN_B], evidence="The two tech-support names were seen on the AP; their output has not.", tags=["support", "ticket", "tac", "case", "tech-support", "diagnostics"],
      related=["c-tech-support", "g-bundles", "g-share-output"], app_link=link("diagnostics", "Open Diagnostics")),
    E("r-save-config", "recipe", "Save the configuration before you change anything", "Take a backup; do not rely on memory.",
      ["Use Backups, Back up now (a backup is also mandatory before every deployment). By hand: show running-config, saved to a file; remember it contains secrets.",
       "Then Compare after the change to see exactly what moved."],
      category="CLI recipes", verification="listed", evidence="show running-config is listed by the AP; its output has not been captured.", platforms=[_SEEN_B], tags=["backup", "save", "before change", "running config"], related=["c-running-config", "g-backups", "g-history"], app_link=link("backups", "Open Backups")),
    E("r-health-snapshot", "recipe", "A quick health look from the CLI", "CPU, memory, faults, the clock and the interfaces.",
      ["show cpu and show memory (observed): per-core percentages and /proc/meminfo-style figures. show fault: an 'Active Faults' table (empty on the AP checked) with a 'Total number of entries in the queue' line. show clock: the AP's time. show ip interface brief: the AP's addresses.",
       "show uplink on its own is refused ('% Incomplete command.'): use 'show uplink ?' to see what can follow it.",
       "The quick-snapshot support bundle runs these (and others) for you."],
      category="CLI recipes", verification="observed", platforms=[_SEEN_B], evidence="Every command named here, and the refusal of show uplink, was captured on the AP-325 (AOS 10.4.1.9).", tags=["health", "cpu", "memory", "uplink", "clock", "status", "fault", "interfaces"],
      related=["c-cpu", "c-memory", "c-uplink", "c-clock", "c-fault", "c-ip-interface-brief", "g-bundles"], app_link=link("diagnostics", "Open Diagnostics")),
]

_OBSERVED_2 = [
    E("c-clients", "command", "show clients", "The connected clients: name, IP, MAC, OS, SSID, AP, channel, type, role, IPv6, signal, speed.",
      ["Captured with ZERO clients. The output is a table titled 'Client List' with the columns Name, IP Address, MAC Address, OS, ESSID, Access Point, Channel, Type, Role, IPv6 Address, Signal(dB) and Speed (Mbps), followed by 'Number of Clients :N' and 'Info timestamp :N'. No client row has been seen yet.",
       "Those two footer lines come straight under the header with no blank line: they are not clients (an earlier version of this application would have shown them as a bogus row). The manager now keeps only rows with a MAC address and trusts the AP's own count.",
       "The signal column is headed (dB), so it is a dB figure (probably signal-to-noise), not dBm; the manager shows it exactly as printed. The table has an OS column; what it holds for a real client is not known yet.",
       "The AP's own 'show ?' describes clients as 'Dynamic DNS client list', which looks misattributed."],
      category="CLI: wireless", verification="observed", command="show clients", evidence="Output captured on the AP-325 (AOS 10.4.1.9) with no client connected.", platforms=[_SEEN_B],
      tags=["clients", "mac", "os", "signal", "speed", "guests", "dynamic dns", "who is connected"], related=["g-guests-clients", "g-live-readings", "c-summary"], app_link=link("guests", "Open Guests & Clients"),
      example="Client List\n-----------\nName  IP Address  MAC Address  OS  ESSID  Access Point  Channel  Type  Role  IPv6 Address  Signal(dB)  Speed (Mbps)\n----  ----------  -----------  --  -----  ------------  -------  ----  ----  ------------  ----------  ------------\nNumber of Clients   :0\nInfo timestamp      :1002"),
    E("c-clock", "command", "show clock", "The AP's current time.",
      ["One line, 'Current Time :<date> <time>'. Compare it with your own clock when certificates, logs or NTP behave oddly."],
      category="CLI: health", verification="observed", command="show clock", evidence="Output captured on the AP-325 (AOS 10.4.1.9).", platforms=[_SEEN_B], tags=["clock", "time", "ntp"], related=["r-health-snapshot", "c-swarm-state"],
      example="Current Time     :2026-11-22 22:33:37"),
    E("c-cpu", "command", "show cpu", "CPU utilisation, in total and per core.",
      ["A 'total:' line and one line per core with user, nice, system, idle, io, irq and softirq percentages."],
      category="CLI: health", verification="observed", command="show cpu", evidence="Output captured on the AP-325 (AOS 10.4.1.9).", platforms=[_SEEN_B], tags=["cpu", "load", "utilization", "health"], related=["r-health-snapshot", "c-memory"],
      example=" total: user   0% nice   0% system   0% idle  99% io   0% irq   1% softirq   1%\n  cpu0: user   0% nice   0% system   0% idle 100% io   0% irq   0% softirq   0%\n  cpu1: user   0% nice   0% system   0% idle  99% io   0% irq   1% softirq   0%"),
    E("c-memory", "command", "show memory", "Memory figures in the Linux /proc/meminfo layout.",
      ["About 37 lines of 'Name:   value kB' (MemTotal, MemFree, Buffers, Cached, Active, Inactive and more). MemTotal was about 467 MiB on the AP-325."],
      category="CLI: health", verification="observed", command="show memory", evidence="Output captured on the AP-325 (AOS 10.4.1.9).", platforms=[_SEEN_B], tags=["memory", "ram", "meminfo", "health"], related=["r-health-snapshot", "c-cpu"],
      example="MemTotal:         478704 kB\nMemFree:          221384 kB\nBuffers:               0 kB\nCached:            94832 kB"),
    E("c-image", "command", "show image", "The firmware partitions and the AP's image class.",
      ["Primary and backup partition number, build time and build version (for example '10.4.1.9_93201 LSR (Digitally Signed - Production Build)'), then an 'AP Images Classes' table. The AP-325 reported class Hercules, matching its show summary AP Class table. The backup partition read 'null' on a unit that had never been upgraded."],
      category="CLI: health", verification="observed", command="show image", evidence="Output captured on the AP-325 (AOS 10.4.1.9).", platforms=[_SEEN_B], tags=["image", "firmware", "partition", "class", "hercules", "upgrade"], related=["r-identify", "t-image-server", "c-summary"],
      example="Primary Partition                 :1\nPrimary Partition Build Version   :10.4.1.9_93201 LSR (Digitally Signed - Production Build)\nBackup Partition                  :0\nBackup Partition Build Version    :null\nAP Images Classes\n-----------------\nClass\n-----\nHercules"),
    E("c-uplink", "command", "show uplink", "Needs an argument: on its own it answers '% Incomplete command.'",
      ["Run 'show uplink ?' on the AP to list what can follow it. Its sub-commands and their output have not been seen."],
      category="CLI: health", verification="observed", command="show uplink", evidence="Refusal captured on the AP-325 (AOS 10.4.1.9).", platforms=[_SEEN_B], tags=["uplink", "incomplete command", "arguments", "network"], related=["r-health-snapshot", "c-context-help"],
      example="% Incomplete command."),
]

_OBSERVED_3 = [
    E("c-fault", "command", "show fault", "Active faults, as a table.",
      ["An 'Active Faults' table (Time, Number, Source AP, Description) followed by 'Total number of entries in the queue :N'. The AP checked had none."],
      category="CLI: health", verification="observed", command="show fault", evidence="Output captured on the AP-325 (AOS 10.4.1.9).", platforms=[_SEEN_B], tags=["fault", "alarm", "errors", "health"], related=["r-health-snapshot", "g-health"],
      example="Active Faults\n-------------\nTime  Number  Source AP  Description\n----  ------  ---------  -----------\nTotal number of entries in the queue    :0"),
    E("c-config-status", "command", "show config-status", "Whether the primary and backup configurations are compressed.",
      ["A small 'Config Status' table with Primary and Backup rows and a Compressed column."],
      category="CLI: configuration", verification="observed", command="show config-status", evidence="Output captured on the AP-325 (AOS 10.4.1.9).", platforms=[_SEEN_B], tags=["config status", "compressed", "primary", "backup"], related=["c-running-config"],
      example="Config Status\n-------------\nConfig Name  Compressed\n-----------  ----------\nPrimary      No\nBackup       No"),
    E("c-radio-mode-history", "command", "show radio-mode-history", "A record of radio mode changes (empty on a new AP).",
      ["A 'Radio Mode History' table with Timestamp, Radio, Original Mode, Assigned Mode and Executed columns. It had no rows on the AP checked."],
      category="CLI: wireless", verification="observed", command="show radio-mode-history", evidence="Output captured on the AP-325 (AOS 10.4.1.9), no rows.", platforms=[_SEEN_B], tags=["radio", "mode", "history", "channel"], related=["r-health-snapshot"],
      example="Radio Mode History\n------------------\nTimestamp  Radio  Original Mode  Assigned Mode  Executed\n---------  -----  -------------  -------------  --------"),
    E("c-network", "command", "show network", "The SSIDs with their client counts, band, authentication method and key management.",
      ["A 'Networks' table with Profile Name, ESSID, Clients, Type, Band, Authentication Method, Key Management, IP Assignment, Status, Zone, Coding, Active and more. The factory SSID read 'Authentication Method: None', 'Key Management: none' and 'IP Assignment: NAT Mode', which agrees with its 'opmode opensystem' in the configuration.",
       "This application already runs it at every discovery; its Authentication Method and Key Management columns are a live view of each SSID's security that the Security page does not show yet."],
      category="CLI: wireless", verification="observed", command="show network", evidence="Output captured on the AP-325 (AOS 10.4.1.9), factory SSID only.", platforms=[_SEEN_B], tags=["network", "ssid", "authentication method", "key management", "nat"], related=["g-security-pages", "x-ssid-profile", "c-summary"],
      example="Networks\n--------\nProfile Name  ESSID             Clients  Type      Band    Authentication Method  Key Management  IP Assignment  Status   Zone  Coding   Active  Max I\n------------  -----             -------  ----      ----    ---------------------  --------------  -------------  ------   ----  ------   ------  -----\nSetMeUp       SetMeUp-DD:EE:01  0        employee  2.4ghz  None                   none            NAT Mode       Enabled  -     Default  No      N/A"),
    E("c-ip-interface-brief", "command", "show ip interface brief", "The AP's interfaces and their addresses.",
      ["A header and one line per interface: Interface, 'IP Address / IP Netmask', Admin and Protocol state. br0 carried the AP's DHCP address. A second, internal interface (br0.3333) carries the NAT network of the factory SSID."],
      category="CLI: network", verification="observed", command="show ip interface brief", evidence="Output captured on the AP-325 (AOS 10.4.1.9).", platforms=[_SEEN_B], tags=["ip", "interface", "address", "dhcp", "br0"], related=["r-health-snapshot", "c-aps"],
      example="Interface                         IP Address / IP Netmask       Admin  Protocol\nbr0                            198.51.100.189 / 255.255.255.0    up     up"),
    E("c-country-codes", "command", "show country-codes", "The country codes available to this AP's regulatory domain.",
      ["A list of 'CC:Country name' lines. A US-domain AP-325 printed US, PR, GU, MH, FM, MP, VI and AS. It appears to list the countries of the AP's regulatory domain; whether it also says which one is configured is unconfirmed, so this application does not use it as the AP's country."],
      category="CLI: configuration", verification="observed", command="show country-codes", evidence="Output captured on the AP-325 (AOS 10.4.1.9).", platforms=[_SEEN_B], tags=["country", "regulatory domain", "country code", "region"], related=["t-domain", "r-identify"],
      example="US:United States\nPR:Puerto Rico\nGU:Guam\nMH:Marshall Islands"),
]

# Names already covered by a hand-written entry; they are not generated again.
_HAND_COVERED = {"version", "about", "summary", "aps", "ap-env", "swarm", "running-config", "tech-support", "clients", "clock", "cpu", "memory", "image", "uplink", "fault", "config-status", "radio-mode-history", "network", "country-codes"}
# Names that suggest sensitive or very heavy output: say so, without claiming to know what they print.
_CAUTION_WORDS = ("cert", "crypto", "key", "pcap", "debug", "trace", "support-commands", "malloc", "tech-support", "recover", "radseccert")

_CATEGORY_BY_NAME = {
    "cpu": "CLI: health", "memory": "CLI: health", "uplink": "CLI: health", "clock": "CLI: health", "process": "CLI: health", "fault": "CLI: health", "image": "CLI: health", "stats": "CLI: health",
    "interface": "CLI: network", "network": "CLI: network", "vlan": "CLI: network", "arp": "CLI: network", "ip": "CLI: network", "ipv6": "CLI: network", "port": "CLI: network", "socket": "CLI: network",
    "radio": "CLI: wireless", "valid-channels": "CLI: wireless", "arm-channels": "CLI: wireless", "radio-mode-history": "CLI: wireless", "clients": "CLI: wireless", "ap": "CLI: wireless", "ap-alert": "CLI: wireless",
}


def _listed_entries() -> list[dict[str, Any]]:
    path = Path(__file__).resolve().parent.parent / "data" / "ap325_aos10_show_commands.json"
    items = json.loads(path.read_text(encoding="utf-8"))
    entries = []
    for name, description in items:
        if name in _HAND_COVERED:
            continue
        cautious = any(word in name for word in _CAUTION_WORDS)
        body = [
            "Seen in the AP's own 'show ?' output on an AP-325 running AOS 10.4.1.9. What it accepts and what it prints have not been seen in this project.",
            f"To learn its options on your firmware type 'show {name} ?' on the AP.",
        ]
        summary = f"The AP describes it as: \"{description}\"." if description else "Listed by the AP with no description."
        entries.append(E(
            f"c-listed-{name}", "command", f"show {name}", summary, body,
            category=_CATEGORY_BY_NAME.get(name, "CLI: all commands seen"), verification="listed", command=f"show {name}",
            evidence="Name (and description, if any) exactly as printed by 'show ?' on an AP-325, AOS 10.4.1.9. Arguments and output unseen.", platforms=[_SEEN_B],
            tags=[name, "listed", "show command"] + (description.lower().split()[:6] if description else []),
            warning=("The name suggests sensitive or heavy output; treat it with care until you have seen what it prints. This application does not run it." if cautious else None),
        ))
    return entries


@lru_cache(maxsize=1)
def build_help() -> dict[str, Any]:
    entries = _GUIDES + _TROUBLE + _OBSERVED + _OBSERVED_2 + _OBSERVED_3 + _EXPECTED + _RECIPES + _listed_entries()
    return {"version": CONTENT_VERSION, "levels": LEVELS, "kinds": KINDS, "entries": entries}
