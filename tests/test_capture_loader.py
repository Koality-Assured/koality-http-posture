"""Tests for strict RFC 8259 JSON loading and HTTP capture model validation."""

from __future__ import annotations

import json
import sys
from unittest.mock import patch

import pytest

from http_posture.models import (
    MAX_JSON_DEPTH,
    InputError,
    endpoint_location,
    load_capture_file,
    parse_capture_dict,
    strict_json_loads,
    validate_url,
)


@pytest.mark.parametrize(
    "payload",
    [
        '{"url": "https://example.invalid", "status": NaN, "headers": []}',
        '{"url": "https://example.invalid", "status": Infinity, "headers": []}',
        '{"url": "https://example.invalid", "status": -Infinity, "headers": []}',
    ],
)
def test_rejects_non_rfc8259_constants(payload: str) -> None:
    with pytest.raises(InputError, match="Non-standard JSON constant"):
        strict_json_loads(payload)


def test_rejects_duplicate_json_keys() -> None:
    payload = '{"url": "https://a.invalid", "url": "https://b.invalid", "status": 200, "headers": []}'
    with pytest.raises(InputError, match="Duplicate JSON object key"):
        strict_json_loads(payload)


def test_rejects_excessive_nesting_depth() -> None:
    deep = "[" * (MAX_JSON_DEPTH + 1) + "]" * (MAX_JSON_DEPTH + 1)
    with pytest.raises(InputError, match="nesting depth exceeds maximum"):
        strict_json_loads(deep)


def test_quoted_delimiters_do_not_trigger_depth_limit() -> None:
    braces = "{" * (MAX_JSON_DEPTH + 20)
    payload = json.dumps(
        {
            "url": "https://example.invalid/",
            "status": 200,
            "headers": [["X-Note", f'escaped \\" {braces}']],
        }
    )
    parsed = strict_json_loads(payload)
    capture = parse_capture_dict(parsed)
    assert capture.headers[0][1].endswith(braces)


def test_rejects_mismatched_delimiters() -> None:
    with pytest.raises(InputError, match="mismatched nesting delimiters"):
        strict_json_loads('{"url": "https://example.invalid"]}')


def test_recursion_error_maps_to_input_error() -> None:
    with patch("http_posture.models.json.loads", side_effect=RecursionError("deep")):
        with pytest.raises(InputError, match="recursion limit"):
            strict_json_loads("{}")


def test_preserves_header_order_duplicates_and_case() -> None:
    raw = {
        "url": "https://example.invalid/path?secret=1#frag",
        "status": 200,
        "headers": [
            ["X-Custom", "first"],
            ["x-custom", "second"],
            ["Content-Type", "text/plain"],
        ],
    }
    capture = parse_capture_dict(raw)
    assert capture.headers == (
        ("X-Custom", "first"),
        ("x-custom", "second"),
        ("Content-Type", "text/plain"),
    )


@pytest.mark.parametrize(
    "bad_capture",
    [
        [],
        {"url": "https://example.invalid", "status": True, "headers": []},
        {"url": "https://example.invalid", "status": 99, "headers": []},
        {"url": "https://example.invalid", "status": 600, "headers": []},
        {"url": "ftp://example.invalid", "status": 200, "headers": []},
        {"url": "https://example.invalid\r\nEvil: 1", "status": 200, "headers": []},
        {"url": "https://example.invalid", "status": 200, "headers": {"a": "b"}},
        {
            "url": "https://example.invalid",
            "status": 200,
            "headers": [["Bad Name", "x"]],
        },
        {
            "url": "https://example.invalid",
            "status": 200,
            "headers": [["X-Ok", "a\r\nb"]],
        },
        {
            "url": "https://example.invalid",
            "status": 200,
            "headers": [],
            "body_sha256": "not-a-sha",
        },
        {
            "url": "https://example.invalid",
            "status": 200,
            "headers": [],
            "captured_at": "2026-12-28T12:00:00",
        },
        {
            "url": "https://example.invalid",
            "status": 200,
            "headers": [],
            "extra_field": 123,
        },
        {
            "url": "https://example.invalid",
            "status": 200,
            "headers": [],
            "redirect_chain": [{"url": "https://example.invalid"}],
        },
    ],
)
def test_rejects_invalid_capture_shapes(bad_capture: object) -> None:
    with pytest.raises(InputError):
        parse_capture_dict(bad_capture)


def test_endpoint_location_omits_query_fragment_and_default_port() -> None:
    assert endpoint_location("https://example.invalid:443/app?token=abc#top") == (
        "/app",
        "https://example.invalid/app",
    )
    assert endpoint_location("http://example.invalid:8080") == (
        "/",
        "http://example.invalid:8080/",
    )


def test_validate_url_rejects_bad_port() -> None:
    with pytest.raises(InputError, match="invalid port"):
        validate_url("https://example.invalid:notaport/")


def test_load_capture_file_missing_raises_input_error(tmp_path) -> None:
    with pytest.raises(InputError, match="not found"):
        load_capture_file(tmp_path / "does-not-exist.json")


def test_load_capture_file_invalid_utf8_raises_input_error(tmp_path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(InputError, match="UTF-8"):
        load_capture_file(bad)


def test_load_capture_stdin_roundtrip(monkeypatch) -> None:
    data = b'{"url": "https://example.invalid/", "status": 200, "headers": []}'

    class _FakeBuffer:
        def read(self) -> bytes:
            return data

    class _FakeStdin:
        buffer = _FakeBuffer()

    monkeypatch.setattr(sys, "stdin", _FakeStdin())
    capture = load_capture_file("-")
    assert capture.url == "https://example.invalid/"
