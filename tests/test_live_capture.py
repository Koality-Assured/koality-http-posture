"""Tests for optional read-only live HTTP capture using a loopback test server."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from http_posture.capture import capture_live
from http_posture.models import InputError, ScanError


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.send_header("X-Hop", "one")
            self.end_headers()
            return
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
            return
        if self.path == "/big-error":
            payload = b"x" * 128
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        body = b"hello-posture"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Dup", "first")
        self.send_header("x-dup", "second")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


@pytest.fixture()
def local_server():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def test_capture_live_records_redirects_and_duplicate_headers(
    local_server: str,
) -> None:
    capture = capture_live(f"{local_server}/redirect", method="GET", timeout=5.0)
    assert capture.mode == "live-capture"
    assert capture.status == 200
    assert capture.url == f"{local_server}/final"
    assert len(capture.redirect_chain) == 1
    assert capture.redirect_chain[0].status == 302
    assert capture.redirect_chain[0].url == f"{local_server}/redirect"
    assert ("X-Dup", "first") in capture.headers
    assert ("x-dup", "second") in capture.headers
    assert capture.body_sha256 is not None and len(capture.body_sha256) == 64


def test_capture_live_head_returns_empty_body_hash(local_server: str) -> None:
    capture = capture_live(f"{local_server}/final", method="HEAD", timeout=5.0)
    assert capture.status == 200
    assert (
        capture.body_sha256
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_capture_live_rejects_redirect_loop(local_server: str) -> None:
    with pytest.raises(ScanError, match="redirect limit"):
        capture_live(f"{local_server}/loop", max_redirects=2, timeout=5.0)


def test_capture_live_rejects_non_http_scheme() -> None:
    with pytest.raises(InputError, match="http or https"):
        capture_live("file:///etc/passwd")


def test_capture_live_rejects_mutating_method() -> None:
    with pytest.raises(ScanError, match="GET or HEAD"):
        capture_live("http://127.0.0.1:1/", method="POST")


def test_capture_live_enforces_max_body_bytes_on_http_error(local_server: str) -> None:
    with pytest.raises(ScanError, match="HTTP error response body exceeded"):
        capture_live(f"{local_server}/big-error", max_body_bytes=32, timeout=5.0)


def test_capture_live_rejects_userinfo_and_excessive_timeout() -> None:
    with pytest.raises(InputError, match="userinfo"):
        capture_live("http://user:pass@127.0.0.1:1/", timeout=5.0)
    with pytest.raises(InputError, match="userinfo"):
        capture_live("https://alice@example.invalid/", timeout=5.0)
    with pytest.raises(InputError, match="--timeout"):
        capture_live("http://127.0.0.1:1/", timeout=1e20)


def test_capture_live_handles_bad_status_line_and_bad_redirect_location() -> None:
    import socket

    # Raw TCP loopback server emitting a malformed HTTP status line.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve_bad_status() -> None:
        conn, _ = srv.accept()
        try:
            conn.recv(1024)
            conn.sendall(b"NOT_HTTP/9.9 GARBAGE\r\n\r\n")
        finally:
            conn.close()
            srv.close()

    t1 = threading.Thread(target=_serve_bad_status, daemon=True)
    t1.start()
    with pytest.raises(ScanError, match="Live HTTP capture failed"):
        capture_live(f"http://127.0.0.1:{port}/", timeout=5.0)
    t1.join(timeout=5.0)

    # Server returning a 302 with a malformed IPv6 bracket Location header.
    class _BadRedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", "http://[invalid/")
            self.end_headers()

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    bad_srv = HTTPServer(("127.0.0.1", 0), _BadRedirectHandler)
    bad_port = bad_srv.server_address[1]
    t2 = threading.Thread(target=bad_srv.serve_forever, daemon=True)
    t2.start()
    try:
        with pytest.raises(ScanError, match="Malformed redirect Location"):
            capture_live(f"http://127.0.0.1:{bad_port}/", timeout=5.0)
    finally:
        bad_srv.shutdown()
        bad_srv.server_close()
