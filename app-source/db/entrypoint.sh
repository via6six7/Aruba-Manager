#!/bin/sh
set -eu

PGDATA="${PGDATA:-/var/lib/postgresql/data}"
POSTGRES_DB="${POSTGRES_DB:-arubamgr}"
POSTGRES_USER="${POSTGRES_USER:-arubamgr}"
ADMIN_PASSWORD_FILE="${POSTGRES_ADMIN_PASSWORD_FILE:-/run/secrets/postgres_admin_password}"
APP_PASSWORD_FILE="${POSTGRES_PASSWORD_FILE:-/run/secrets/postgres_password}"
INIT_MARKER="$PGDATA/.aruba-manager-initialized-v1"
# Keep the Unix socket and lock file on the writable /tmp tmpfs. /run is a
# root-owned tmpfs in compose.yaml and is not writable by the database UID.
SOCKET_DIR=/tmp
HBA_BEGIN="# BEGIN aruba-manager managed access"
HBA_END="# END aruba-manager managed access"

log() { echo "aruba-db: $*" >&2; }
fail() { log "ERROR: $*"; exit 1; }

case "$POSTGRES_DB" in (*[!A-Za-z0-9_]*|'') fail "invalid POSTGRES_DB";; esac
case "$POSTGRES_USER" in (*[!A-Za-z0-9_]*|'') fail "invalid POSTGRES_USER";; esac
[ "$POSTGRES_USER" != "postgres" ] || fail "POSTGRES_USER must not be postgres"

# initdb and libpq resolve the effective UID through the passwd database.
uid="$(id -u)"
if ! grep -q "^[^:]*:[^:]*:${uid}:" /etc/passwd; then
    fail "UID ${uid} has no /etc/passwd entry in the database image; rebuild the db image from the packaged db/Dockerfile"
fi

check_secret() {
    # Compose file secrets are bind mounts that keep host ownership and mode;
    # uid/gid/mode options are ignored outside Swarm. The host files must be
    # owned by the container UID (scripts/bootstrap.sh does this).
    if [ ! -e "$1" ]; then
        fail "$2 secret $1 is not mounted"
    fi
    if [ ! -r "$1" ]; then
        fail "$2 secret $1 is not readable by UID ${uid} ($(ls -ln "$1" 2>/dev/null | awk '{print $1, "owner=" $3 ":" $4}')); on the host run: sudo chown 65532:65532 /opt/aruba-manager/secrets/* && sudo chmod 600 /opt/aruba-manager/secrets/*"
    fi
    if [ ! -s "$1" ]; then
        fail "$2 secret $1 is empty"
    fi
}
check_secret "$ADMIN_PASSWORD_FILE" "administrator password"
check_secret "$APP_PASSWORD_FILE" "application password"

umask 077
mkdir -p "$PGDATA"

if [ ! -s "$PGDATA/PG_VERSION" ]; then
    # Never erase a non-empty database directory automatically. An interrupted
    # initdb before PG_VERSION requires an operator decision, not silent data loss.
    if ls -A "$PGDATA" | grep -v '^lost+found$' | grep -q .; then
        fail "PostgreSQL data directory is non-empty but PG_VERSION is missing; refusing destructive reinitialization (remove the aruba-manager_postgres_data volume only if it holds no data you need)"
    fi

    log "initializing PostgreSQL data directory"
    initdb -D "$PGDATA" --username=postgres --pwfile="$ADMIN_PASSWORD_FILE" \
        --auth-host=scram-sha-256 --auth-local=trust --encoding=UTF8 --locale=C
    {
        echo "listen_addresses = '*'"
        echo "unix_socket_directories = '$SOCKET_DIR'"
        echo "password_encryption = 'scram-sha-256'"
        echo "ssl = off"
        echo "log_connections = on"
        echo "log_disconnections = on"
        echo "log_line_prefix = '%m [%p] %q%u@%d '"
    } >> "$PGDATA/postgresql.conf"
fi

# initdb only authorizes loopback TCP clients. The migrate, api, and worker
# containers connect from the internal Docker "data" network, which is the only
# network attached to this container, so "samenet" admits exactly that subnet.
# The block is rewritten on every start so that data directories created by
# earlier releases (which lacked it) are repaired without reinitialization.
ensure_hba() {
    hba="$PGDATA/pg_hba.conf"
    [ -f "$hba" ] || fail "pg_hba.conf is missing from $PGDATA"
    tmp="$hba.aruba-tmp"
    awk -v b="$HBA_BEGIN" -v e="$HBA_END" '
        $0 == b { skip = 1; next }
        $0 == e { skip = 0; next }
        !skip { print }
    ' "$hba" > "$tmp"
    {
        echo "$HBA_BEGIN"
        echo "host    $POSTGRES_DB    $POSTGRES_USER    samenet    scram-sha-256"
        echo "$HBA_END"
    } >> "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$hba"
}
ensure_hba

# The marker is written only after the role and database exist. If a container,
# VM, or host was interrupted after initdb but before application provisioning,
# this idempotent block resumes the incomplete first initialization.
if [ ! -s "$INIT_MARKER" ]; then
    log "ensuring the Aruba Manager database and least-privilege role"
    pg_ctl -D "$PGDATA" \
        -o "-c listen_addresses='' -c unix_socket_directories='$SOCKET_DIR'" \
        -w -t 120 start
    trap 'pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null 2>&1 || true' EXIT HUP INT TERM

    app_password="$(cat "$APP_PASSWORD_FILE")"
    role_exists="$(
        PGHOST="$SOCKET_DIR" psql --username=postgres --dbname=postgres \
            --no-psqlrc --tuples-only --no-align --set=ON_ERROR_STOP=1 \
            --command="SELECT 1 FROM pg_roles WHERE rolname = '$POSTGRES_USER';"
    )"

    if [ "$role_exists" = "1" ]; then
        role_verb=ALTER
    else
        role_verb=CREATE
    fi
    PGHOST="$SOCKET_DIR" psql --username=postgres --dbname=postgres \
        --no-psqlrc --set=ON_ERROR_STOP=1 --set=app_password="$app_password" <<SQL
$role_verb ROLE "$POSTGRES_USER"
  WITH LOGIN PASSWORD :'app_password'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
SQL
    unset app_password

    database_exists="$(
        PGHOST="$SOCKET_DIR" psql --username=postgres --dbname=postgres \
            --no-psqlrc --tuples-only --no-align --set=ON_ERROR_STOP=1 \
            --command="SELECT 1 FROM pg_database WHERE datname = '$POSTGRES_DB';"
    )"
    if [ "$database_exists" != "1" ]; then
        PGHOST="$SOCKET_DIR" createdb --username=postgres --owner="$POSTGRES_USER" "$POSTGRES_DB"
    fi

    PGHOST="$SOCKET_DIR" psql --username=postgres --dbname=postgres \
        --no-psqlrc --set=ON_ERROR_STOP=1 <<SQL
ALTER DATABASE "$POSTGRES_DB" OWNER TO "$POSTGRES_USER";
REVOKE ALL ON DATABASE "$POSTGRES_DB" FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE "$POSTGRES_DB" TO "$POSTGRES_USER";
ALTER DATABASE "$POSTGRES_DB" SET timezone TO 'UTC';
SQL
    # PostgreSQL 15+ makes public owned by pg_database_owner; on older majors
    # the application role must be granted schema ownership explicitly so that
    # Alembic can create tables.
    PGHOST="$SOCKET_DIR" psql --username=postgres --dbname="$POSTGRES_DB" \
        --no-psqlrc --set=ON_ERROR_STOP=1 <<SQL
ALTER SCHEMA public OWNER TO "$POSTGRES_USER";
SQL

    printf 'schema=1\n' > "$INIT_MARKER"
    chmod 600 "$INIT_MARKER"
    pg_ctl -D "$PGDATA" -m fast -w -t 120 stop
    trap - EXIT HUP INT TERM
fi

log "starting PostgreSQL"
exec postgres -D "$PGDATA" \
    -c listen_addresses='*' \
    -c unix_socket_directories="$SOCKET_DIR" \
    -c max_connections=100 \
    -c shared_buffers=128MB \
    -c password_encryption=scram-sha-256
