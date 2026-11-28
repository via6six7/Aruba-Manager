ARG POSTGRES_IMAGE=cgr.dev/chainguard/postgres:latest
ARG APP_VERSION=0.1.4.5
FROM ${POSTGRES_IMAGE}
ARG APP_VERSION
LABEL org.opencontainers.image.title="Aruba Standalone Manager PostgreSQL" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.vendor="Aruba Manager project" \
      org.opencontainers.image.source="packaged-verified-source" \
      com.aruba-manager.component="database"
USER root
COPY --chown=65532:65532 entrypoint.sh /usr/local/bin/aruba-db-entrypoint
# The Chainguard/Wolfi PostgreSQL image defines only postgres (uid/gid 70).
# initdb aborts with "could not look up effective user ID 65532: user does not
# exist" unless the runtime UID has a passwd entry, so register the fixed
# non-root identity used by compose.yaml and verify-runtime-images.sh.
RUN set -eu; \
    if ! grep -q '^[^:]*:[^:]*:65532:' /etc/group; then \
        echo 'arubadb:x:65532:' >> /etc/group; \
    fi; \
    if ! grep -q '^[^:]*:[^:]*:65532:' /etc/passwd; then \
        echo 'arubadb:x:65532:65532:Aruba Manager PostgreSQL:/var/lib/postgresql:/sbin/nologin' >> /etc/passwd; \
    fi; \
    grep -q '^[^:]*:[^:]*:65532:65532:' /etc/passwd; \
    chmod 0755 /usr/local/bin/aruba-db-entrypoint; \
    mkdir -p /var/lib/postgresql/data; \
    chown -R 65532:65532 /var/lib/postgresql; \
    chmod 0700 /var/lib/postgresql/data
USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/aruba-db-entrypoint"]
