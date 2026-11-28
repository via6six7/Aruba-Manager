import ssl

from app.adapters.rest import _tls_context
from app.server import harden_tls_context


def test_management_server_tls_floor_and_compression_policy():
    context = harden_tls_context(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.options & ssl.OP_NO_COMPRESSION


def test_aruba_rest_client_tls_floor():
    tofu = _tls_context(strict=False)
    strict = _tls_context(strict=True)
    assert tofu.minimum_version == ssl.TLSVersion.TLSv1_2
    assert strict.minimum_version == ssl.TLSVersion.TLSv1_2
    assert tofu.verify_mode == ssl.CERT_NONE
    assert strict.verify_mode == ssl.CERT_REQUIRED
