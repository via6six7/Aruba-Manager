# The free Chainguard starter tags are continuously rebuilt. Freeze their digests
# in .env after validation by running scripts/lock-images.sh.
ARG PYTHON_BUILD_IMAGE=cgr.dev/chainguard/python:latest-dev
ARG PYTHON_RUNTIME_IMAGE=cgr.dev/chainguard/python:latest

FROM ${PYTHON_BUILD_IMAGE} AS builder
USER root
WORKDIR /build
COPY requirements.lock /build/requirements.lock
RUN python -m venv /venv \
    && /venv/bin/python -m pip install --no-cache-dir -r /build/requirements.lock \
    && find /venv -type d -name __pycache__ -prune -exec rm -rf '{}' +

FROM ${PYTHON_RUNTIME_IMAGE} AS runtime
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
