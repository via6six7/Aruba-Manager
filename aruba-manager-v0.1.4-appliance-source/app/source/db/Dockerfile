ARG POSTGRES_IMAGE=cgr.dev/chainguard/postgres:latest
FROM ${POSTGRES_IMAGE}
USER root
COPY --chown=65532:65532 entrypoint.sh /usr/local/bin/aruba-db-entrypoint
RUN mkdir -p /var/lib/postgresql/data && chown -R 65532:65532 /var/lib/postgresql
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/aruba-db-entrypoint"]
