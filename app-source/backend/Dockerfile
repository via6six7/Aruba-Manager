# The free Chainguard starter tags are continuously rebuilt. Freeze their digests
# in .env after validation by running scripts/lock-images.sh.
ARG PYTHON_BUILD_IMAGE=cgr.dev/chainguard/python:latest-dev
ARG PYTHON_RUNTIME_IMAGE=cgr.dev/chainguard/python:latest
ARG APP_VERSION=0.1.4.5

FROM ${PYTHON_BUILD_IMAGE} AS builder
ARG APP_VERSION
USER root
WORKDIR /build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_INPUT=1
COPY requirements.lock /build/requirements.lock
# Optional corporate CA (BuildKit secret "build_ca") for networks whose proxy
# re-signs TLS. It extends, not replaces, the image's trust bundle, exists only
# for this RUN step, and is never written to any image layer.
RUN --mount=type=secret,id=build_ca,required=false \
    if [ -s /run/secrets/build_ca ]; then \
        cat /etc/ssl/certs/ca-certificates.crt /run/secrets/build_ca > /tmp/build-ca-bundle.pem \
        && export PIP_CERT=/tmp/build-ca-bundle.pem SSL_CERT_FILE=/tmp/build-ca-bundle.pem; \
    fi \
    && python -m venv /venv \
    && /venv/bin/python -m pip install -r /build/requirements.lock \
    && /venv/bin/python -m pip check \
    && find /venv -type d -name __pycache__ -prune -exec rm -rf '{}' + \
    && rm -f /tmp/build-ca-bundle.pem

# Directories that become named volumes (firmware images, one-time download tokens). They are created here, owned by the application user, because the
# runtime image has no shell and a new named volume copies the ownership of the directory it is mounted over.
RUN mkdir -p /out/data/firmware/images /out/data/fw-tokens /out/data/radius /out/data/radius-status && chown -R 65532:65532 /out/data

FROM ${PYTHON_RUNTIME_IMAGE} AS runtime
ARG APP_VERSION
LABEL org.opencontainers.image.title="Aruba Standalone Manager application" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.vendor="Aruba Manager project" \
      org.opencontainers.image.source="packaged-verified-source" \
      com.aruba-manager.component="application"
ENV PATH="/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random
WORKDIR /app
COPY --from=builder --chown=65532:65532 /venv /venv
COPY --from=builder --chown=65532:65532 /out/data /data
COPY --chown=65532:65532 app /app/app
COPY --chown=65532:65532 alembic /app/alembic
COPY --chown=65532:65532 alembic.ini /app/alembic.ini
USER 65532:65532
ENTRYPOINT ["/venv/bin/python"]
CMD ["-m", "app.server"]
