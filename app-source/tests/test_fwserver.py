"""The firmware server over real HTTP: it serves one image to one AP network with a valid one-time token, and nothing else."""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from app import fwserver

TOKEN = "T" * 43
BODY = bytes(range(256)) * 400            # 102,400 bytes


@pytest.fixture
def server(tmp_path):
    images, tokens = tmp_path / "images", tmp_path / "tokens"
    images.mkdir(), tokens.mkdir()
    (images / "abcd1234-ef56.bin").write_bytes(BODY)
    clock = {"now": 1_000_000.0}
    cfg = fwserver.Config(images, tokens, fwserver.parse_networks("127.0.0.0/8"), now=lambda: clock["now"])
    http = ThreadingHTTPServer(("127.0.0.1", 0), fwserver.make_handler(cfg))
    http.daemon_threads = True
    thread = threading.Thread(target=lambda: http.serve_forever(poll_interval=0.02), daemon=True)
    thread.start()

    def put_token(token=TOKEN, **over):
        meta = {"file": "abcd1234-ef56.bin", "size": len(BODY), "expires": clock["now"] + 600, **over}
        (tokens / f"{token}.json").write_text(json.dumps(meta))

    put_token()
    yield {"url": f"http://127.0.0.1:{http.server_address[1]}", "cfg": cfg, "tokens": tokens, "clock": clock, "put_token": put_token, "images": images}
    http.shutdown()


def get(url, headers=None, method="GET"):
    request = urllib.request.Request(url, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()


def test_the_image_is_served_whole_with_its_length_and_no_caching(server):
    status, headers, body = get(f"{server['url']}/fw/{TOKEN}/ArubaInstant_Hercules_10.6.0.1_95000")
    assert status == 200 and body == BODY and headers["Content-Length"] == str(len(BODY)) and headers["Cache-Control"] == "no-store" and headers["Content-Type"] == "application/octet-stream"
    assert get(f"{server['url']}/fw/{TOKEN}/x", method="HEAD")[:2][0] == 200


def test_the_name_in_the_url_is_decoration_only(server):
    assert get(f"{server['url']}/fw/{TOKEN}/anything-at-all.bin")[2] == BODY
    assert get(f"{server['url']}/fw/{TOKEN}/..%2F..%2Fetc%2Fpasswd")[2] == BODY      # it cannot choose a file: the token names it


@pytest.mark.parametrize("path", ["/", "/fw", "/fw/", f"/fw/{TOKEN}", "/fw/short/x", "/fw/" + "!" * 43 + "/x", "/index.html", "/../../etc/passwd", f"/fw/{TOKEN}/a/b", "/healthz/x", "/robots.txt"])
def test_every_other_path_is_not_found(server, path):
    status, _, body = get(server["url"] + path)
    assert status in (404, 400) and BODY[:50] not in body


def test_an_unknown_token_is_not_found_and_gives_nothing_away(server):
    status, headers, body = get(f"{server['url']}/fw/{'U' * 43}/x")
    assert status == 404 and body == b""


def test_an_expired_token_is_gone(server):
    server["clock"]["now"] += 601
    assert get(f"{server['url']}/fw/{TOKEN}/x")[0] == 410


def test_a_client_outside_the_ap_networks_is_forbidden_even_with_a_valid_token(server):
    server["cfg"].networks = fwserver.parse_networks("10.99.0.0/16")
    assert get(f"{server['url']}/fw/{TOKEN}/x")[0] == 403


def test_a_file_that_changed_since_the_token_was_made_is_refused(server):
    (server["images"] / "abcd1234-ef56.bin").write_bytes(BODY[:-1])
    assert get(f"{server['url']}/fw/{TOKEN}/x")[0] == 409


@pytest.mark.parametrize("meta", [{"file": "../../etc/passwd"}, {"file": "/etc/passwd"}, {"file": "a b.bin"}, {"file": "x.txt"}, {"size": "big"}])
def test_a_token_file_cannot_point_outside_the_image_directory(server, meta):
    server["put_token"]("B" * 43, **meta)
    assert get(f"{server['url']}/fw/{'B' * 43}/x")[0] == 404


def test_a_corrupt_token_file_is_just_not_found(server):
    (server["tokens"] / f"{'C' * 43}.json").write_text("{not json")
    assert get(f"{server['url']}/fw/{'C' * 43}/x")[0] == 404


@pytest.mark.parametrize("header,expected_status,expected", [
    ("bytes=0-99", 206, BODY[:100]), ("bytes=100-", 206, BODY[100:]), ("bytes=-50", 206, BODY[-50:]), ("bytes=102300-999999", 206, BODY[102300:]),
    ("bytes=999999-", 416, b""), ("bytes=5-2", 416, b""), ("bytes=-", 416, b""), ("lines=1-2", 416, b""),
])
def test_range_requests(server, header, expected_status, expected):
    status, headers, body = get(f"{server['url']}/fw/{TOKEN}/x", {"Range": header})
    assert status == expected_status and body == expected
    if status == 206:
        assert headers["Content-Range"].endswith(f"/{len(BODY)}")


def test_progress_is_recorded_for_the_job_to_read(server):
    get(f"{server['url']}/fw/{TOKEN}/x")
    for _ in range(50):                      # the server writes the last progress after the client has the last byte
        status = json.loads((server["tokens"] / f"{TOKEN}.status").read_text())
        if status["served_to"] == len(BODY):
            break
        time.sleep(0.05)
    assert status["served_to"] == len(BODY) and status["size"] == len(BODY) and status["client"] == "127.0.0.1"


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def test_nothing_can_be_written_or_changed(server, method):
    request = urllib.request.Request(f"{server['url']}/fw/{TOKEN}/x", data=b"x" if method in ("POST", "PUT", "PATCH") else None, method=method)
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=10)
    assert error.value.code == 405


def test_healthz_and_the_server_does_not_name_itself(server):
    status, headers, body = get(f"{server['url']}/healthz")
    assert status == 200 and body == b"ok" and "Python" not in headers.get("Server", "") and "BaseHTTP" not in headers.get("Server", "")


def test_the_token_is_cut_in_the_log(server, caplog):
    import logging
    with caplog.at_level(logging.INFO, logger="aruba-manager-fwserver"):
        get(f"{server['url']}/fw/{TOKEN}/x")
        time.sleep(0.1)
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "/fw/TTTTTT..." in text and TOKEN not in text


def test_the_server_refuses_to_start_without_ap_networks(monkeypatch):
    monkeypatch.setenv("AP_ALLOWED_CIDRS", "")
    with pytest.raises(SystemExit, match="AP_ALLOWED_CIDRS"):
        fwserver.serve(port=0)
