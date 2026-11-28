#!/bin/sh
# Aruba Manager RADIUS wrapper (POSIX sh, runs as an unprivileged user in a read-only container).
#
# It never edits the image's configuration: it makes a private copy in /tmp, adds this project's overlay, and runs radiusd against the copy. The manager publishes
# generated files in /managed (read-only here) and bumps /managed/generation; when that number changes the wrapper checks the files with `radiusd -XC` and only
# then asks the running server to reload, so a faulty file can never take a working server down. What it did is written to /status/applied for the manager's page.
set -eu

# The defaults are the container's paths; the variables exist so that the tests can run this very script against a fake `radiusd` in a scratch directory.
MANAGED="${RADIUS_MANAGED_DIR:-/managed}"
STATUS="${RADIUS_STATUS_DIR:-/status}"
WORK="${RADIUS_WORK_DIR:-/tmp/raddb}"
OVERLAY="${RADIUS_OVERLAY_DIR:-/opt/aruba-radius}"
HEALTHY="${RADIUS_HEALTHY_FILE:-/tmp/healthy}"
CHECK_LOG="${RADIUS_CHECK_LOG:-/tmp/check.log}"
POLL="${RADIUS_POLL_SECONDS:-3}"
# RADIUS_DEBUG=1 starts the server with -X (a full trace of every request, INCLUDING the passwords it is sent): for a short troubleshooting session only.
DEBUG_FLAG=""; [ "${RADIUS_DEBUG:-}" = "1" ] && DEBUG_FLAG="-X"
# The official image installs FreeRADIUS under /opt (radiusd in /opt/sbin, the configuration in /opt/etc/raddb); other builds use /etc.
PATH="/opt/sbin:/opt/bin:$PATH"
CONF="$(find "${RADIUS_CONF_ROOT:-/opt/etc}" -maxdepth 3 -name radiusd.conf 2>/dev/null | head -n 1)"
[ -n "$CONF" ] || CONF="$(find /etc -maxdepth 3 -name radiusd.conf 2>/dev/null | head -n 1)"
[ -n "$CONF" ] || { echo "radiusd.conf was not found in the image" >&2; exit 1; }
SRC="$(dirname "$CONF")"
RADIUSD="$(command -v radiusd || command -v freeradius || true)"
[ -n "$RADIUSD" ] || { echo "radiusd was not found in the image" >&2; exit 1; }

rm -rf "$WORK"
cp -R "$SRC" "$WORK"
# The container runs unprivileged by design, so the image's `user =` / `group =` (a switch to another account, which only root can make) are switched off.
sed -i -E 's/^[[:space:]]*(user|group)[[:space:]]*=/#&/' "$WORK/radiusd.conf"
rm -f "$WORK"/mods-enabled/* "$WORK"/sites-enabled/*
for module in always preprocess pap mschap expiration logintime; do
  [ -e "$WORK/mods-available/$module" ] && ln -s "../mods-available/$module" "$WORK/mods-enabled/$module"
done
cp "$OVERLAY/mods/eap" "$OVERLAY/mods/files" "$WORK/mods-enabled/"
cp "$OVERLAY/sites/default" "$OVERLAY/sites/inner-tunnel" "$WORK/sites-enabled/"
printf '$INCLUDE %s/clients.conf\n' "$MANAGED" > "$WORK/clients.conf"

report() { printf '%s %s\n' "$1" "$2" > "$STATUS/applied.tmp" 2>/dev/null && mv "$STATUS/applied.tmp" "$STATUS/applied" 2>/dev/null || true; }
generation() { cat "$MANAGED/generation" 2>/dev/null || echo 0; }
check() { "$RADIUSD" -XC -d "$WORK" > "$CHECK_LOG" 2>&1; }
# FreeRADIUS prints the reason at the END of a failed check (the file and line, "Failed reading ...", "Instantiation failed for module ..."): quote the last few such lines.
first_error() { tail -n 30 "$CHECK_LOG" 2>/dev/null | grep -E 'Parse error|Failed|Error|error' | tail -n 3 | cut -c1-160 | tr '\n\t' '  '; }

pid=""
loaded_clients_sum=""
running() { [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; }
last=""
trap 'running && kill "$pid" 2>/dev/null; exit 0' TERM INT

while true; do
  now="$(generation)"
  if [ ! -s "$MANAGED/server.pem" ] || [ ! -s "$MANAGED/server.key" ]; then
    # Disabled in the manager (no certificate published): the server must not answer anyone.
    if running; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; pid=""; fi
    rm -f "$HEALTHY"
    if [ "$now" != "$last" ]; then report "$now" "disabled: the manager has not enabled the RADIUS server"; last="$now"; fi
  elif [ "$now" != "$last" ] || ! running; then
    if check; then
      # A HUP makes FreeRADIUS re-read its modules and virtual servers (users, MAC list, certificates) but NOT clients.conf (found by running the real server): a change in the
      # access points listed needs a restart, which takes about a second. The check above has already passed, so the new process will start.
      clients_sum="$(sha256sum "$MANAGED/clients.conf" 2>/dev/null | cut -d' ' -f1)"
      if running && [ "$clients_sum" != "$loaded_clients_sum" ]; then
        kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; pid=""
      fi
      if running; then kill -HUP "$pid"; else "$RADIUSD" -f $DEBUG_FLAG -d "$WORK" -l stdout & pid=$!; fi
      loaded_clients_sum="$clients_sum"
      touch "$HEALTHY"
      report "$now" "ok: loaded"
    else
      report "$now" "failed: the new configuration did not pass its check ($(first_error)); the previous one is still running"
      echo "configuration check failed for generation $now" >&2
    fi
    last="$now"
  fi
  sleep "$POLL"
done
