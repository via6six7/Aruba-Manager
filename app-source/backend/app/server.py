from __future__ import annotations

import os
import ssl

import uvicorn


def harden_tls_context(context: ssl.SSLContext) -> ssl.SSLContext:
    """Apply the release TLS floor after Uvicorn creates its server context."""

    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options |= ssl.OP_NO_COMPRESSION
    return context


def main() -> None:
    config = uvicorn.Config(
        "app.main:app",
        host="0.0.0.0",
        port=int(os.getenv("APP_PORT", "8443")),
        workers=1,
        ssl_certfile=os.getenv("TLS_CERT_FILE", "/run/secrets/tls_cert"),
        ssl_keyfile=os.getenv("TLS_KEY_FILE", "/run/secrets/tls_key"),
        ssl_version=ssl.PROTOCOL_TLS_SERVER,
        ssl_ciphers="ECDHE+AESGCM:ECDHE+CHACHA20",
        proxy_headers=False,
        server_header=False,
        date_header=True,
        timeout_keep_alive=5,
        timeout_graceful_shutdown=20,
        limit_concurrency=int(os.getenv("UVICORN_LIMIT_CONCURRENCY", "256")),
        limit_max_requests=int(os.getenv("UVICORN_LIMIT_MAX_REQUESTS", "10000")),
        access_log=os.getenv("ACCESS_LOG", "true").lower() == "true",
    )
    config.load()
    if not isinstance(config.ssl, ssl.SSLContext):
        raise RuntimeError("TLS context was not created")
    harden_tls_context(config.ssl)
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()
