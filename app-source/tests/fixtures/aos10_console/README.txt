Real console output captured over a USB serial connection (9600 8N1) from an HPE Aruba AP-325 on AOS 10.4.1.9 LSR that had just
been given its first management password. It is factory-default configuration, on a DHCP address, with ZERO clients, so
`show clients` shows its table header and footer but no client rows (no real client row has been captured yet).
Replaced: the DHCP address (198.51.100.189), the MAC (aa:bb:cc:dd:ee:01 and the DD:EE:01 suffix in the default SSID/AP name), the serial
number (CNTESTSER1), the cluster virtual-controller key and the management password hash (zeros of the same length). The cloud
activation key line of `show about` is not included. Everything else, including layout and blank cells, is as the AP printed it.
`no_paging.txt` and `show_uplink_refused.txt` are real REFUSALS (a parse error and 'Incomplete command').

Second batch (same AP, same session): show_summary (DHCP state: an empty Domain, VC IP 0.0.0.0, seven tables, the RADIUS and RTLS key
columns and four secret labels zero-filled), show_fault, show_config_status, show_radio_mode_history, show_network,
show_ip_interface_brief, show_country_codes, show_running_config (factory configuration; the management password hashes and the
virtual-controller key are zero-filled), show_swarm_state, show_aps, show_image, show_cpu, show_clock.
Sanitising note: the zero-fill applies to secret values only. An earlier pass also zero-filled the harmless 'Key Management' column
of show_network (its header contains 'Key'); the AP printed 'none' there and the file now says so (a test guards it).
Not captured: a populated show clients row, show tech-support, anything with an auth server, SNMP or an HTTP proxy configured.

Third batch (AP-325 on AOS 10.4.1.10 LSR, factory-fresh, 2026-11-22): ssid_profile_commands.txt is the public `?` help of
`wlan ssid-profile` (note: no `dot11v`); ssid_profile_committed.txt is the SSID block the AP wrote after a committed transaction
(the passphrase value is replaced by a placeholder); commit_apply.txt shows the commit model and the `% Parse error` that `dot11v`
caused. Findings: the first committed SSID makes the AP delete its factory 'SetMeUp' SSID and access rule, and a banner line
("Please change default password...") can lead the first command's output.

Fourth batch (AP-325 on AOS 10.4.1.9, 2026-11-22): auth_server_stanza.txt is how the AP wrote a `wlan auth-server` block it was given over the CLI
(ip, port, acctport, key; the key value is replaced by a placeholder). ssid_profile_enterprise.txt is the first 14 lines of the WPA2-Enterprise SSID block
the application deployed to it (opmode wpa2-aes, auth-server RadTest); the rest of that block was not kept. The AP accepted an SSID pointing at a server
that did not exist, which is why the application now checks.
