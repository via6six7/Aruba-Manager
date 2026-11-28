# The hosted RADIUS server: the official FreeRADIUS image, pinned by digest, plus this project's overlay (a generated-config layout and a reload wrapper).
# The base was resolved on 2026-11-23 through the registry API (freeradius/freeradius-server:3.2.7-alpine). It is OPTIONAL: the stack runs without it, and the
# installer builds it on a best-effort basis, so an AP network without access to Docker Hub simply has no hosted RADIUS server.
#
# NOT VALIDATED: this image and the configuration in overlay/ have not been started in this project's tests (the development machine could not pull images).
ARG FREERADIUS_IMAGE=freeradius/freeradius-server@sha256:3f9e2bc5b2645a8c152cef9055eff633a15995c7f272b1f6e62583b336b39622
FROM ${FREERADIUS_IMAGE}
LABEL org.opencontainers.image.title="Aruba Standalone Manager RADIUS server" com.aruba-manager.component="radius"
COPY overlay /opt/aruba-radius
COPY entrypoint.sh /usr/local/bin/aruba-radius-entrypoint
# The two mount points are created owned by the unprivileged user, so the volumes mounted there are usable by it (the base image runs as root).
USER root
# (COPY --chmod would give the directories the file mode and make them untraversable, so the modes are set here.)
RUN chmod -R a+rX /opt/aruba-radius && chmod 0755 /usr/local/bin/aruba-radius-entrypoint && mkdir -p /managed /status && chown 65532:65532 /managed /status
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/aruba-radius-entrypoint"]
