#!/bin/sh
set -eu

PGDATA="${PGDATA:-/var/lib/postgresql/data}"
POSTGRES_DB="${POSTGRES_DB:-arubamgr}"
POSTGRES_USER="${POSTGRES_USER:-arubamgr}"
ADMIN_PASSWORD_FILE="${POSTGRES_ADMIN_PASSWORD_FILE:-/run/secrets/postgres_admin_password}"
APP_PASSWORD_FILE="${POSTGRES_PASSWORD_FILE:-/run/secrets/postgres_password}"

case "$POSTGRES_DB" in (*[!A-Za-z0-9_]*|'') echo "invalid POSTGRES_DB" >&2; exit 1;; esac
case "$POSTGRES_USER" in (*[!A-Za-z0-9_]*|'') echo "invalid POSTGRES_USER" >&2; exit 1;; esac
[ -r "$ADMIN_PASSWORD_FILE" ] || { echo "missing admin password secret" >&2; exit 1; }
[ -r "$APP_PASSWORD_FILE" ] || { echo "missing application password secret" >&2; exit 1; }
umask 077
mkdir -p "$PGDATA"

if [ ! -s "$PGDATA/PG_VERSION" ]; then
    echo "Initializing PostgreSQL data directory"
    initdb -D "$PGDATA" --username=postgres --pwfile="$ADMIN_PASSWORD_FILE" \
        --auth-host=scram-sha-256 --auth-local=trust --encoding=UTF8 --locale=C
    {
        echo "listen_addresses = '*'"
        echo "password_encryption = 'scram-sha-256'"
        echo "ssl = off"
        echo "log_connections = on"
        echo "log_disconnections = on"
    } >> "$PGDATA/postgresql.conf"

    pg_ctl -D "$PGDATA" -o "-c listen_addresses=''" -w start
    trap 'pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null 2>&1 || true' EXIT INT TERM
    app_password="$(cat "$APP_PASSWORD_FILE")"
    psql --username=postgres --dbname=postgres --set=ON_ERROR_STOP=1 \
        --set=app_password="$app_password" <<SQL
CREATE ROLE "$POSTGRES_USER" LOGIN PASSWORD :'app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
SQL
    createdb --username=postgres --owner="$POSTGRES_USER" "$POSTGRES_DB"
    unset app_password
    pg_ctl -D "$PGDATA" -m fast -w stop
    trap - EXIT INT TERM
fi

exec postgres -D "$PGDATA" -c max_connections=100 -c shared_buffers=128MB
