# The hosted RADIUS server: the official FreeRADIUS image, pinned by digest, plus this project's overlay (a generated-config layout and a reload wrapper).
# The base was resolved on 2026-11-23 through the registry API (freeradius/freeradius-server:3.2.7-alpine). It is OPTIONAL: the stack runs without it, and the
# installer builds it on a best-effort basis, so an AP network without access to Docker Hub simply has no hosted RADIUS server.
#
# Run for real in this project's tests (alpha.11): PAP, MAC authentication, MS-CHAPv2, accounting, VLAN reply attributes, live reload and the bad-configuration safeguard, unprivileged and read-only.
# NOT run: a PEAP exchange with a real client (no EAP client could be used in the test environment).
ARG FREERADIUS_IMAGE=freeradius/freeradius-server@sha256:3f9e2bc5b2645a8c152cef9055eff633a15995c7f272b1f6e62583b336b39622
FROM ${FREERADIUS_IMAGE}
LABEL org.opencontainers.image.title="Aruba Standalone Manager RADIUS server" org.opencontainers.image.version="0.1.4.5" com.aruba-manager.component="radius"
COPY overlay /opt/aruba-radius
COPY entrypoint.sh /usr/local/bin/aruba-radius-entrypoint
# The two mount points are created owned by the unprivileged user, so the volumes mounted there are usable by it (the base image runs as root).
USER root
# (COPY --chmod would give the directories the file mode and make them untraversable, so the modes are set here.)
# The image's own configuration is readable by root only (it is meant to run as root). The wrapper copies it, so it must be readable here; the default test certificates and keys that ship in
# raddb/certs are removed (this server uses only the certificate the manager generates).
RUN rm -rf /opt/etc/raddb/certs && chmod -R a+rX /opt/etc/raddb /opt/aruba-radius && chmod 0755 /usr/local/bin/aruba-radius-entrypoint && mkdir -p /managed /status && chown 65532:65532 /managed /status
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/aruba-radius-entrypoint"]
