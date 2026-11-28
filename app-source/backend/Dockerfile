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
RUN python -m venv /venv \
    && /venv/bin/python -m pip install -r /build/requirements.lock \
    && /venv/bin/python -m pip check \
    && find /venv -type d -name __pycache__ -prune -exec rm -rf '{}' +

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
COPY --chown=65532:65532 app /app/app
COPY --chown=65532:65532 alembic /app/alembic
COPY --chown=65532:65532 alembic.ini /app/alembic.ini
USER 65532:65532
ENTRYPOINT ["/venv/bin/python"]
CMD ["-m", "app.server"]
