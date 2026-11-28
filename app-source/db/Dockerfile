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
RUN mkdir -p /var/lib/postgresql/data && chown -R 65532:65532 /var/lib/postgresql
USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/aruba-db-entrypoint"]
