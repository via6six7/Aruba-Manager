#!/bin/sh
set -eu

PGDATA="${PGDATA:-/var/lib/postgresql/data}"
POSTGRES_DB="${POSTGRES_DB:-arubamgr}"
POSTGRES_USER="${POSTGRES_USER:-arubamgr}"
ADMIN_PASSWORD_FILE="${POSTGRES_ADMIN_PASSWORD_FILE:-/run/secrets/postgres_admin_password}"
APP_PASSWORD_FILE="${POSTGRES_PASSWORD_FILE:-/run/secrets/postgres_password}"
INIT_MARKER="$PGDATA/.aruba-manager-initialized-v1"

case "$POSTGRES_DB" in (*[!A-Za-z0-9_]*|'') echo "invalid POSTGRES_DB" >&2; exit 1;; esac
case "$POSTGRES_USER" in (*[!A-Za-z0-9_]*|'') echo "invalid POSTGRES_USER" >&2; exit 1;; esac
[ "$POSTGRES_USER" != "postgres" ] || { echo "POSTGRES_USER must not be postgres" >&2; exit 1; }
[ -r "$ADMIN_PASSWORD_FILE" ] || { echo "missing admin password secret" >&2; exit 1; }
[ -r "$APP_PASSWORD_FILE" ] || { echo "missing application password secret" >&2; exit 1; }

umask 077
mkdir -p "$PGDATA"

if [ ! -s "$PGDATA/PG_VERSION" ]; then
    # Never erase a non-empty database directory automatically. An interrupted
    # initdb before PG_VERSION requires an operator decision, not silent data loss.
    if find "$PGDATA" -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit | grep -q .; then
        echo "PostgreSQL data directory is non-empty but PG_VERSION is missing; refusing destructive reinitialization" >&2
        exit 1
    fi

    echo "Initializing PostgreSQL data directory"
    initdb -D "$PGDATA" --username=postgres --pwfile="$ADMIN_PASSWORD_FILE" \
        --auth-host=scram-sha-256 --auth-local=trust --encoding=UTF8 --locale=C
    {
        echo "listen_addresses = '*'"
        echo "password_encryption = 'scram-sha-256'"
        echo "ssl = off"
        echo "log_connections = on"
        echo "log_disconnections = on"
        echo "log_line_prefix = '%m [%p] %q%u@%d '"
    } >> "$PGDATA/postgresql.conf"
fi

# The marker is written only after the role and database exist. If a container,
# VM, or host was interrupted after initdb but before application provisioning,
# this idempotent block resumes the incomplete first initialization.
if [ ! -s "$INIT_MARKER" ]; then
    echo "Ensuring the Aruba Manager database and least-privilege role"
    pg_ctl -D "$PGDATA" \
        -o "-c listen_addresses='' -c unix_socket_directories='/tmp'" \
        -w start
    trap 'pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null 2>&1 || true' EXIT HUP INT TERM

    app_password="$(cat "$APP_PASSWORD_FILE")"
    role_exists="$(
        PGHOST=/tmp psql --username=postgres --dbname=postgres \
            --no-psqlrc --tuples-only --no-align --set=ON_ERROR_STOP=1 \
            --command="SELECT 1 FROM pg_roles WHERE rolname = '$POSTGRES_USER';"
    )"

    if [ "$role_exists" = "1" ]; then
        PGHOST=/tmp psql --username=postgres --dbname=postgres \
            --no-psqlrc --set=ON_ERROR_STOP=1 --set=app_password="$app_password" <<SQL
ALTER ROLE "$POSTGRES_USER"
  WITH LOGIN PASSWORD :'app_password'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
SQL
    else
        PGHOST=/tmp psql --username=postgres --dbname=postgres \
            --no-psqlrc --set=ON_ERROR_STOP=1 --set=app_password="$app_password" <<SQL
CREATE ROLE "$POSTGRES_USER"
  WITH LOGIN PASSWORD :'app_password'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
SQL
    fi
    unset app_password

    database_exists="$(
        PGHOST=/tmp psql --username=postgres --dbname=postgres \
            --no-psqlrc --tuples-only --no-align --set=ON_ERROR_STOP=1 \
            --command="SELECT 1 FROM pg_database WHERE datname = '$POSTGRES_DB';"
    )"
    if [ "$database_exists" != "1" ]; then
        PGHOST=/tmp createdb --username=postgres --owner="$POSTGRES_USER" "$POSTGRES_DB"
    fi

    PGHOST=/tmp psql --username=postgres --dbname=postgres \
        --no-psqlrc --set=ON_ERROR_STOP=1 <<SQL
ALTER DATABASE "$POSTGRES_DB" OWNER TO "$POSTGRES_USER";
REVOKE ALL ON DATABASE "$POSTGRES_DB" FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE "$POSTGRES_DB" TO "$POSTGRES_USER";
ALTER DATABASE "$POSTGRES_DB" SET timezone TO 'UTC';
SQL

    printf 'schema=1\n' > "$INIT_MARKER"
    chmod 600 "$INIT_MARKER"
    pg_ctl -D "$PGDATA" -m fast -w stop
    trap - EXIT HUP INT TERM
fi

exec postgres -D "$PGDATA" \
    -c max_connections=100 \
    -c shared_buffers=128MB \
    -c password_encryption=scram-sha-256
