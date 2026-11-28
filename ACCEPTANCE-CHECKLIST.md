# v0.1.5.1-alpha.2 Production Acceptance Checklist

## Package and Windows host

- [ ] Extract the entire operator archive to a new local folder.
- [ ] Run `Verify-Package.ps1` successfully and confirm no unmanifested files.
- [ ] Confirm the launcher uses the packaged executable matching the workstation architecture and source fingerprint.
- [ ] Confirm Windows Defender/EDR does not require disabling or broad exclusions.
- [ ] On a deliberately removed/stale prebuilt AMD64 executable, confirm the checksum-pinned Go fallback runs tests/vet and rebuilds.
- [ ] Confirm the Windows executable is Authenticode-signed by the organization before broad production distribution.
- [ ] Record the outer archive SHA-256 and preserve the exact release archive used for deployment.

## Installer UI regression

- [ ] Confirm step two opens after Proxmox authorization without a JavaScript exception.
- [ ] Confirm the preparation page displays the authorized account in the execution plan.
- [ ] Confirm node, VM storage, staging storage, and bridge controls populate.
- [ ] Navigate forward and backward through all seven pages.
- [ ] Confirm final review renders all selected values.
- [ ] Confirm a deliberately corrupted test copy with a removed required element shows the controlled interface-validation page and performs no Proxmox change.
- [ ] Confirm browser developer tools show no uncaught JavaScript exception during the complete workflow.

## Proxmox identity and authorization

- [ ] Confirm the displayed Proxmox TLS SHA-256 fingerprint out of band.
- [ ] Confirm the password and OTP fields clear immediately after authentication.
- [ ] Confirm no custom roles are created.
- [ ] Confirm no ACL entries are created.
- [ ] Confirm no API token or user is created.
- [ ] Confirm the session closes after success.
- [ ] Confirm the session closes after a forced failure.
- [ ] Confirm the session closes after cancellation.

## Resource preparation

- [ ] Confirm the selected node is online.
- [ ] Confirm the selected VM datastore supports `images`.
- [ ] Confirm staging is a `dir` datastore with `import,iso`.
- [ ] Confirm an existing staging datastore is safely reused.
- [ ] Confirm a missing staging datastore is created with `create-base-path` and `create-subdirs`.
- [ ] Confirm the optional pool is blank by default and can be reused or created only when explicitly requested.
- [ ] Confirm an existing `dir` datastore with `import,iso` is selected automatically when available.
- [ ] Confirm an existing staging datastore does not require a staging path entry.
- [ ] Confirm insufficient free space is rejected before upload.
- [ ] Confirm a duplicate manual VM ID is rejected before upload.

## Credentials and recovery before deployment

- [ ] Confirm the installation page displays the application username/password and Linux username/console password before the Ubuntu image download begins.
- [ ] Confirm **Save recovery note now** works while installation is still running.
- [ ] Confirm the recovery note contains the application URL, application username, one-time application password, Linux username, temporary console password, SSH private-key path, instance ID, and current deployment status.
- [ ] Confirm the credential values do not appear in the progress log.
- [ ] Confirm there is no shared default password.
- [ ] Confirm the console password is keyboard-friendly and unique for each deployment.
- [ ] Confirm SSH password authentication and direct root login are disabled.

## Upload and VM lifecycle

- [ ] Capture a QCOW2 upload and verify positive `Content-Length`.
- [ ] Confirm no `Transfer-Encoding: chunked` request is used.
- [ ] Confirm QCOW2 uses `content=import`.
- [ ] Confirm bootstrap ISO uses `content=iso`.
- [ ] Confirm no `snippets` upload and no `cicustom` value.
- [ ] Confirm no VM tags are submitted.
- [ ] Confirm `net0` does not silently enable the Proxmox firewall without managed rules.
- [ ] Test a deliberately throttled upload lasting longer than 90 seconds and confirm it completes.
- [ ] Confirm disk resize and VM start tasks complete.
- [ ] Confirm the VM hardware uses Standard VGA and does not select `serial0` as the display.
- [ ] Confirm the normal Proxmox noVNC console shows BIOS/kernel/cloud-init/login output.
- [ ] Confirm `serial0=socket` remains available only as an optional diagnostic device.
- [ ] Confirm `/readyz` returns the expected release and unique instance ID.
- [ ] Confirm `ide2` is detached.
- [ ] Confirm staged QCOW2 and ISO artifacts are deleted and their delete tasks complete.
- [ ] Confirm the staged bootstrap ISO is deleted before VM protection is enabled.
- [ ] Confirm VM deletion protection is enabled.

## Failure and rollback

- [ ] Force a failure before VM start and confirm the incomplete VM is stopped/purged and staged artifacts are removed.
- [ ] Force a failure after VM start and confirm the VM is retained for diagnostics rather than purged.
- [ ] Confirm the failed VM has Proxmox deletion protection enabled.
- [ ] Confirm the one-time bootstrap ISO is detached from a failed, started VM.
- [ ] Confirm staged QCOW2/ISO uploads are removed after a post-start failure.
- [ ] Confirm the error and recovery note explicitly report whether secure preservation was complete.
- [ ] Confirm `/var/log/aruba-manager-bootstrap.log`, cloud-init logs, status JSON, and Docker logs remain available in Standard VGA.
- [ ] Confirm the ephemeral Proxmox session is closed and erased after both pre-start and post-start failures.
- [ ] Confirm a deliberately non-empty PostgreSQL directory missing `PG_VERSION` is preserved and produces a clear fail-closed error; do not run this test against data that must be retained.
- [ ] Confirm a simulated interruption after `initdb` but before the initialization marker resumes role/database provisioning without deleting the volume.

## Network and first-boot resilience

- [ ] Confirm the noVNC console shows each named first-boot stage and a 30-second heartbeat during long commands.
- [ ] Confirm the temporary token-protected bootstrap status endpoint becomes reachable before QEMU Guest Agent is installed.
- [ ] Confirm the status endpoint accepts only the exact random token path, returns JSON for the expected instance ID, and exposes no directory listing or credentials.
- [ ] Confirm the installer displays the real stage from the direct status channel instead of repeating a generic TCP/22 message.
- [ ] Confirm QEMU Guest Agent starts and the installer continues displaying named guest stages through the Proxmox API.
- [ ] Capture the guest-agent probe and confirm `/agent/ping` is submitted with HTTP `POST`, not `GET`.
- [ ] Confirm guest-agent `exec-status` output is accepted in both plain and base64-encoded forms.
- [ ] Confirm `/var/lib/aruba-manager-installer/status.json` advances through expected stages and reaches `complete`.
- [ ] Confirm `/var/log/aruba-manager-bootstrap.log` and `/var/log/cloud-init-output.log` contain useful output.
- [ ] Force a failure before QEMU Guest Agent installation and confirm the installer stops immediately using the direct status channel.
- [ ] Force a failure after QEMU Guest Agent installation and confirm the installer stops with stage, line number, detail, and bounded log tail.
- [ ] Block all bootstrap telemetry while leaving TCP/22 reachable; confirm the installer stops with a cloud-init/status-channel error after the bounded diagnostic window instead of counting indefinitely.
- [ ] Confirm every long-running apt, curl, image-lock, Compose build, and Compose start operation has a command timeout and heartbeat.
- [ ] Confirm a simulated slow Compose build can exceed 30 minutes while continuing to emit changing stage/heartbeat messages.
- [ ] Confirm the installer rejects a `/readyz` response with the wrong release or instance ID.
- [ ] Confirm the installer does not report success before the guest reaches `complete` when trusted guest status is available.
- [ ] Confirm the temporary direct status service exits after bootstrap completion and is not left as a permanent management endpoint.
- [ ] Confirm noVNC login succeeds with the Linux username and temporary console password from the early recovery note.
- [ ] Confirm SSH login succeeds with the generated private key and fails with password authentication.
- [ ] Use a management access CIDR different from the VM subnet and confirm SSH/GUI access from that source network.
- [ ] Interrupt one Ubuntu/Docker download once and confirm the retry policy recovers.
- [ ] Confirm the VM has outbound DNS, NTP, Ubuntu repository, Docker repository, Python package repository, and required container-registry access.

## Aruba Manager application

- [ ] Log in using the wizard-selected application username and one-time password from the recovery note.
- [ ] Confirm first login forces an immediate application password change.
- [ ] Rotate the Linux console-recovery password after validating noVNC recovery.
- [ ] Replace bootstrap TLS with enterprise PKI.
- [ ] Import one nonproduction AP.
- [ ] Confirm certificate/host-key trust workflow.
- [ ] Create and decrypt a backup.
- [ ] Perform one-AP canary configuration deployment.
- [ ] Confirm verification and rollback.
- [ ] Back up PostgreSQL plus `/opt/aruba-manager/secrets`.
- [ ] Restore both and confirm encrypted data remains decryptable.

## v0.1.5.1-alpha.2 live regression acceptance

- [ ] Confirm the base package stage completes without installing `iptables-persistent` or `netfilter-persistent`.
- [ ] Run `dpkg -l | grep -E 'iptables-persistent|netfilter-persistent'` and confirm no installed package is returned.
- [ ] Confirm `systemctl is-active aruba-manager-firewall.service` returns `active`.
- [ ] Confirm `sudo iptables -S DOCKER-USER` contains a jump to `ARUBA-MANAGER`.
- [ ] Confirm `sudo iptables -S ARUBA-MANAGER` permits the configured management CIDR and drops other traffic to the published HTTPS port.
- [ ] Restart Docker and confirm `aruba-manager-firewall.service` is active afterward and rules remain present.
- [ ] Force one controlled failure before VM start and confirm automatic purge completes without HTTP 501.
- [ ] Force one controlled first-boot failure after VM start and confirm the failed VM is retained/protected while staged artifacts are removed.
- [ ] Confirm the bootstrap ISO is detached after both success and a controlled post-start failure.
- [ ] Confirm PostgreSQL creation and application Compose startup continue to publish heartbeat updates.
- [ ] Confirm a database-health failure immediately includes Docker health output and timestamped database logs.


## v0.1.5.1-alpha.2 web GUI acceptance

- [ ] From the management workstation, open `https://<appliance>:8443/` in a browser (accept the bootstrap certificate once) and confirm the sign-in page loads.
- [ ] Reload the page several times and open `/app.js` and `/styles.css` directly; confirm every request returns promptly.
- [ ] On the appliance, run `sudo docker stats --no-stream aruba-manager-api-1` after loading the GUI and confirm the `api` container is near 0% CPU, not about 100%.
- [ ] Sign in with the one-time password, complete the forced password change, and confirm the dashboard loads.
- [ ] Confirm the installer reported success only after its GUI acceptance check (no "web GUI acceptance check" warning remained).
- [ ] Confirm the console final message "Aruba Manager is ready" appears only after the guest GUI check.
- [ ] Confirm `/opt/aruba-manager/compose.override.yaml` and `middleware.fixed.py` do not exist on a VM built from this package.

## v0.1.5.1-alpha.2 performance acceptance

- [ ] Record a source-build first boot and a prebuilt-image-bundle first boot on identical VM/storage/network settings.
- [ ] Confirm packaged Windows executable launch avoids local Go download/build on both AMD64 and ARM64.
- [ ] Confirm the packaged application archive is used and not recompressed by the Windows process.
- [ ] When an image bundle is supplied, confirm first boot loads it, validates runtime image labels/users, skips registry/Python package build access, and does not duplicate the multi-gigabyte archive onto the VM disk.

- [ ] The `images` stage reports immutable digest resolution rather than downloading all base layers.
- [ ] The `images` stage completes without a 20+ minute pre-pull on a normal connection.
- [ ] The build stage publishes a trusted heartbeat at least every 30 seconds.
- [ ] The installer remains active beyond 60 minutes while the guest continues publishing valid progress.
- [ ] A deliberately frozen status file is rejected after 15 minutes.
- [ ] The first full deployment reaches `/readyz` and presents the generated application credentials.
- [ ] Record total elapsed time, VM CPU/RAM, Proxmox storage type, and WAN throughput for Beta sizing.

## v0.1.5.2-alpha.11 feature acceptance (manual, on a real VM with a real AP)

Run these after the install reaches `/readyz` and the GUI loads. Everything below was tested against fixtures, imitation CLI
servers and a real PostgreSQL stack, but not against a real access point except where a real capture was used.

- [ ] Add your AP (the conductor if it is a cluster), approve its fingerprint, and let discovery finish. The Access Points page shows model, firmware and serial.
- [ ] Backups: take a manual backup, then turn on Automatic backups (1 hour) and confirm a scheduled backup appears; Compare two backups.
- [ ] Diagnostics: open Details for the AP, collect a **quick snapshot**, then open it and View `show version`. Note which commands show `error` (refused); that tells us which names differ on your firmware.
- [ ] Diagnostics (optional, slow): collect a **full support bundle** and record how long `show tech-support` takes and how large it is. Download masked, then read it for secrets before sharing.
- [ ] Guests & Clients: connect one device to an SSID and press **Refresh from AP**. A table with no clients (header and footer only) has been captured from a real AP-325; a row with a real client has not. Record whether the table appears or the raw answer is shown, and what the Signal and Speed cells look like; if raw, send that text (client names/MACs removed) so the layout can be supported.
- [ ] Security and Network Services: check the live panels against the AP's own `show summary` (RADIUS servers, syslog slots, NTP, terminal/Telnet access).
- [ ] Security / Network Services configuration sections: compare with the AP's configuration. Anything missing should appear under "Other configuration blocks"; report the header spelling.
- [ ] Sites & Maps: create a site, building and floor, upload a PNG plan, set the scale from a known distance, draw a few walls, place an AP, draw a coverage zone, Save, and reload. Compare the heat map with a few real signal readings and note the difference.
- [ ] Help & CLI guide: search `tech support`, `clients`, `fingerprint`; open an entry and use Copy command.
- [ ] Factory-default AP: reset an AP, create a credential profile (admin / serial number, SSH), add it, tick "This access point is at factory defaults" when you approve the SSH key, and confirm the AP comes online with a "<name> device login" profile and a Diagnostics snapshot works.
- [ ] AOS 10 write: on an AP-325 that is not set up in Central, deploy a test SSID with a canary, confirm it appears on the AP, edit it, roll back, remove it; confirm the preview warns that 802.11v is not applied.
- [ ] Add site: press Add site, fill the names, drop a PNG floor plan, create, and confirm the floor opens with Set scale active; then add a site without a plan and confirm the floor shows the Upload floor plan prompt.
- [ ] Guests & Clients: connect a device, refresh, and confirm the overview shows it (SSID, AP, signal rating or "not rated") and the List tab shows the table.
- [ ] Access Points: press SSH on an AP and confirm the command, the host key and Show password work; paste the command into your SSH client.
- [ ] WPA2-Enterprise: define an authentication server on an AP, deploy an enterprise profile that names it (it should deploy and verify), then try one that names a server the AP does not have (the preview must refuse it with `auth_server_missing`).
- [ ] Credentials: press Show password on a "device login" profile, confirm a wrong password is refused, and confirm the audit log shows the attempts without any password.
- [ ] AP-315: repeat the two items above and record the firmware, the exact message of anything the AP refused, and whether `dot11v` is accepted. Writes stay blocked on it until that has been done.
- [ ] Network Services: press Edit on NTP, preview, apply, and confirm the AP now has that server (`show running-config`); press Undo and confirm it is gone. Try a bad value (for example `x;reboot`) and confirm it is refused before anything is sent.
- [ ] Network Services: choose two APs for one change, confirm the first goes first and, if you can make the first one refuse a line, that the second is reported `skipped`.
- [ ] SNMP: add a community, a v2c trap host and an SNMPv3 user; confirm the page shows counts and names but never a community; confirm the audit log and the Jobs page show no secret.
- [ ] Wireless Profiles: create a WPA3-Personal profile with MAC authentication, deploy it to one AP, confirm `opmode wpa3-sae-aes` and the options on the AP, then deploy Enhanced Open, then remove it. Report any AP that stores something other than what was asked for.
- [ ] Clusters: press Read all access points and compare the grouping with `show aps` on the conductor.
- [ ] Firmware (needs an image for your AP class from Aruba / HPE): on Firmware upload it, check the class and version were read from the file name, and see its SHA-256. Upload the same file again and confirm it is refused as a duplicate.
- [ ] Firmware: press Refresh readings and confirm each AP shows the running version and class it prints for `show image version`. Choose ONE lab AP you can reach physically, press Upgrade, read the checks, tick the confirmation, and watch the "fetched X of Y" count. Record how the AP behaved (did the session stay open, how long the download and reboot took, what `show upgrade info` said) and what the job reported: **this is the first real run of the upgrade path.**
- [ ] Firmware: confirm the AP reports the new version in `show image version` afterwards, that its other partition holds the old one, and that nothing was changed in its configuration (compare the pre-upgrade and post-upgrade backups on the Backups page).
- [ ] Firmware: try an image for another class (it must be refused with both classes named) and the version the AP already runs (refused).
- [ ] Firmware: from a machine that is not on an AP network, open http://<VM>:8089/ and confirm it does not answer (the port is open to the AP networks only); from an AP network `/healthz` answers `ok` and every other path is 404.
- [ ] Heat map v2: open a floor saved by an earlier version and confirm it opens as "saved" (not "unsaved changes"), then open another floor and confirm you are not asked to discard anything.
- [ ] Heat map v2: set an AP's mounting height and channels in the inspector, switch Show to "Signal-to-noise (SNR)" and then "Interference (co-channel SINR)"; confirm the legend changes and that SINR needs a channel on every AP of the band.
- [ ] Heat map v2: on Channels, press Suggest with two or more APs on a band, read the text, press Apply, then Undo; confirm Undo restores the channels and that nothing reaches an AP (this only edits the plan).
- [ ] Heat map v2: choose the Measure tool, click at least three places where you can read the real signal (phone or laptop at different distances from one AP), type the readings, press Calibrate and compare the error with what you see; apply the exponent, Save, reload, and confirm the readings and the exponent were kept.
- [ ] Heat map v2: turn on Weakest places, confirm five numbered rings appear, and download the PNG and the HTML report; open the report in a browser, check the figures against the screen, and print it to PDF.
- [ ] Network Services: Edit "RADIUS servers", add a profile with a secret, preview (the secret must show as <redacted>), apply, then remove it; confirm an SSID's profile that uses a server blocks removing it.
- [ ] RADIUS (lab only; a PEAP login from a real device has not been run): on the VM `docker image ls aruba-manager-radius` shows the image loaded from the package and `docker compose --profile radius ps` shows it running and healthy; the installer's log says the shipped image was loaded.
- [ ] RADIUS: the page opens with the server already on and a banner for the temporary user `wifi-test`. Confirm the status says "Running the current configuration", download the CA certificate, and confirm the password the installer showed is NOT displayed anywhere on the page.
- [ ] RADIUS: add your lab AP under Access points, press Write to the access point, and confirm `show running-config` on the AP has `wlan auth-server manager-radius` with this VM's address and ports 1812 / 1813 (the container restarts for about a second when an AP is added).
- [ ] RADIUS: create a WPA2-Enterprise SSID naming manager-radius on that one AP, install the CA certificate on a phone, connect with `wifi-test` and the password from the installer (PEAP, MSCHAPv2), and record what the phone and `docker compose --profile radius logs radius` say. Then disable the user and confirm the next attempt is refused; replace the temporary user with a real one.
- [ ] RADIUS: Show secret for the AP (wrong password refused, right password shows 24 characters, hidden again after 30 seconds) and confirm the audit log lists the attempts without the secret.
- [ ] RADIUS: from a machine outside the AP networks, confirm UDP 1812 and 1813 on the VM get no answer.
- [ ] Installer: confirm the credentials panel, the final screen and the recovery note show the Wi-Fi (RADIUS) test user, its password and the server's address and ports.
- [ ] AP icons: on Sites & Maps choose a model in the AP model list, place an access point and confirm it is drawn with the picture for its kind of unit (open "AP icons" for the legend); change the model in the AP's panel and see the picture change; link an inventory AP and confirm it takes that AP's model; save, reload, and download the picture and the report to confirm the icons and models appear in them.
- [ ] Record anything that looked wrong, with the page, the AP model and firmware.

