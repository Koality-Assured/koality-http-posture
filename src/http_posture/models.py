"""HTTP response capture models and strict RFC 8259 JSON capture loader."""

from __future__ import annotations

import json
import math
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_JSON_DEPTH = 64
MAX_CAPTURE_BYTES = 16 * 1024 * 1024

_HEADER_NAME_RE = re.compile(r"\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_SHA256_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_RFC3339_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})\Z"
)
_ALLOWED_CAPTURE_KEYS = frozenset(
    {
        "url",
        "status",
        "headers",
        "redirect_chain",
        "body_sha256",
        "captured_at",
    }
)
_ALLOWED_HOP_KEYS = frozenset({"url", "status", "headers"})

HeaderPair = tuple[str, str]


class PostureError(Exception):
    """Base error with a deterministic CLI exit code."""

    exit_code: int = 2

    def __init__(self, message: str) -> None:
        super().__init__(message)


class InputError(PostureError):
    """Usage, policy, schema, or malformed input error (exit code 3)."""

    exit_code: int = 3


class ScanError(PostureError):
    """Runtime capture/scan failure (exit code 2)."""

    exit_code: int = 2


@dataclass(frozen=True)
class RedirectHop:
    """Single redirect response recorded before the final HTTP response."""

    url: str
    status: int
    headers: tuple[HeaderPair, ...] = ()


@dataclass(frozen=True)
class HttpResponseCapture:
    """Immutable HTTP response capture preserving header order, duplicates, and case."""

    url: str
    status: int
    headers: tuple[HeaderPair, ...]
    redirect_chain: tuple[RedirectHop, ...] = ()
    body_sha256: str | None = None
    captured_at: str | None = None
    mode: str = "offline-replay"


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Pre-scan raw JSON text to bound container nesting before invoking json.loads."""
    stack: list[str] = []
    in_string = False
    escaped = False

    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch in "{[":
            stack.append("}" if ch == "{" else "]")
            if len(stack) > max_depth:
                raise InputError(
                    f"JSON nesting depth exceeds maximum allowed depth ({max_depth})"
                )
        elif ch in "}]":
            if not stack or stack[-1] != ch:
                raise InputError("Malformed JSON: mismatched nesting delimiters")
            stack.pop()


def _reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate object keys to guarantee unambiguous RFC 8259 parsing."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON object key not allowed: {key!r}")
        obj[key] = value
    return obj


def _parse_strict_float(raw: str) -> float:
    """Parse a JSON float and reject numeric overflow (e.g. 1e999, -1e999, 1e309)."""
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError(f"Non-finite floating-point value not allowed: {raw!r}")
    return value


def _reject_unpaired_surrogates(value: Any) -> None:
    """Iteratively reject unpaired UTF-16 surrogate code points in all keys and strings."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            for ch in current:
                code = ord(ch)
                if 0xD800 <= code <= 0xDFFF:
                    raise InputError(
                        f"Unpaired UTF-16 surrogate code point not allowed: U+{code:04X}"
                    )
        elif isinstance(current, dict):
            for key, item in current.items():
                stack.append(key)
                stack.append(item)
        elif isinstance(current, list):
            stack.extend(current)


def strict_json_loads(text: str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse JSON strictly per RFC 8259 (depth limit, no NaN/Inf/overflow, no dup keys, no surrogates)."""
    if not isinstance(text, str):
        raise InputError("JSON input must be text")
    _check_json_depth(text, max_depth=max_depth)
    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_strict_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except RecursionError as exc:
        raise InputError(
            f"JSON nesting depth exceeded parser recursion limit: {exc}"
        ) from exc
    except (json.JSONDecodeError, ValueError) as exc:
        raise InputError(f"Invalid RFC 8259 JSON: {exc}") from exc
    _reject_unpaired_surrogates(parsed)
    return parsed


def normalize_rfc3339_utc(value: str) -> str:
    """Parse an RFC 3339 timestamp with timezone and return canonical UTC ending in 'Z'."""
    from http_posture.safe_io import find_forbidden_unicode

    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    bad_char = find_forbidden_unicode(value)
    if bad_char is not None:
        raise ValueError(
            f"Invalid RFC 3339 timestamp (forbidden Unicode character {bad_char}): {value!r}"
        )
    if not value or value != value.strip() or not _RFC3339_RE.fullmatch(value):
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}")

    iso_candidate = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(iso_candidate)
    except ValueError as exc:
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include a timezone designator: {value!r}")

    try:
        utc_dt = parsed.astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError(f"Timestamp overflows UTC range: {value!r}") from exc
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_url(url: Any) -> str:
    """Validate an HTTP(S) URL string and reject control characters or unsupported schemes."""
    from http_posture.safe_io import reject_forbidden_unicode

    if not isinstance(url, str) or not url:
        raise InputError("URL must be a non-empty string")
    reject_forbidden_unicode(url, "URL")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in url):
        raise InputError(
            f"URL contains illegal whitespace or control character: {url!r}"
        )
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise InputError(f"Malformed URL {url!r}: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise InputError(f"URL scheme must be http or https, got {parts.scheme!r}")
    if not parts.hostname:
        raise InputError(f"URL must include a hostname: {url!r}")
    try:
        _ = parts.port
    except ValueError as exc:
        raise InputError(f"URL contains invalid port: {url!r}") from exc
    return url


def endpoint_location(url: str) -> tuple[str, str]:
    """Return canonical `(path, endpoint)` omitting query/fragment/userinfo."""
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise InputError(f"Malformed URL {url!r}: {exc}") from exc
    scheme = parts.scheme.lower()
    hostname = parts.hostname or ""
    if ":" in hostname and not hostname.startswith("["):
        host_part = f"[{hostname}]"
    else:
        host_part = hostname
    try:
        port = parts.port
    except ValueError:
        port = None
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        netloc = f"{host_part}:{port}"
    else:
        netloc = host_part
    path = parts.path if parts.path else "/"
    if not path.startswith("/"):
        path = "/" + path
    return path, f"{scheme}://{netloc}{path}"


def _validate_status(status: Any, label: str = "status") -> int:
    if isinstance(status, bool) or not isinstance(status, int):
        raise InputError(f"Field '{label}' must be an integer between 100 and 599")
    if status < 100 or status > 599:
        raise InputError(
            f"Field '{label}' must be an HTTP status code between 100 and 599, got {status}"
        )
    return status


def _validate_headers(
    raw_headers: Any, label: str = "headers"
) -> tuple[HeaderPair, ...]:
    if not isinstance(raw_headers, list):
        raise InputError(
            f"Field '{label}' must be a list of [name, value] string pairs to preserve order and duplicates"
        )
    pairs: list[HeaderPair] = []
    for idx, entry in enumerate(raw_headers):
        if (
            not isinstance(entry, list)
            or len(entry) != 2
            or not isinstance(entry[0], str)
            or not isinstance(entry[1], str)
        ):
            raise InputError(
                f"Header entry {label}[{idx}] must be a 2-element [name, value] string list"
            )
        name, value = entry[0], entry[1]
        if not _HEADER_NAME_RE.fullmatch(name):
            raise InputError(f"Invalid HTTP header name at {label}[{idx}]: {name!r}")
        if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in value):
            raise InputError(
                f"HTTP header value at {label}[{idx}] ({name!r}) contains forbidden control characters"
            )
        from http_posture.safe_io import reject_forbidden_unicode

        reject_forbidden_unicode(
            value,
            f"HTTP header value at {label}[{idx}] ({name!r})",
            allow_tab=True,
        )
        pairs.append((name, value))
    return tuple(pairs)


def _validate_redirect_chain(raw_chain: Any) -> tuple[RedirectHop, ...]:
    if not isinstance(raw_chain, list):
        raise InputError("Field 'redirect_chain' must be a list of hop objects")
    hops: list[RedirectHop] = []
    for idx, hop in enumerate(raw_chain):
        if not isinstance(hop, dict):
            raise InputError(f"redirect_chain[{idx}] must be a JSON object")
        unknown = set(hop.keys()) - _ALLOWED_HOP_KEYS
        if unknown:
            raise InputError(
                f"redirect_chain[{idx}] contains unexpected field(s): {sorted(unknown)}"
            )
        if "url" not in hop or "status" not in hop:
            raise InputError(
                f"redirect_chain[{idx}] must include 'url' and 'status' fields"
            )
        hop_url = validate_url(hop["url"])
        hop_status = _validate_status(
            hop["status"], label=f"redirect_chain[{idx}].status"
        )
        hop_headers = (
            _validate_headers(hop["headers"], label=f"redirect_chain[{idx}].headers")
            if "headers" in hop
            else ()
        )
        hops.append(RedirectHop(url=hop_url, status=hop_status, headers=hop_headers))
    return tuple(hops)


def parse_capture_dict(
    raw: Any, *, mode: str = "offline-replay"
) -> HttpResponseCapture:
    """Validate and convert a decoded JSON object into an HttpResponseCapture."""
    if not isinstance(raw, dict):
        raise InputError("Capture JSON root must be an object")
    unknown = set(raw.keys()) - _ALLOWED_CAPTURE_KEYS
    if unknown:
        raise InputError(f"Capture contains unexpected field(s): {sorted(unknown)}")
    for req in ("url", "status", "headers"):
        if req not in raw:
            raise InputError(f"Capture is missing required field '{req}'")

    url = validate_url(raw["url"])
    status = _validate_status(raw["status"])
    headers = _validate_headers(raw["headers"])
    redirect_chain = (
        _validate_redirect_chain(raw["redirect_chain"])
        if "redirect_chain" in raw
        else ()
    )

    body_sha256: str | None = None
    if "body_sha256" in raw and raw["body_sha256"] is not None:
        digest = raw["body_sha256"]
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise InputError(
                "Field 'body_sha256' must be a 64-character hexadecimal SHA-256 string or null"
            )
        body_sha256 = digest.lower()

    captured_at: str | None = None
    if "captured_at" in raw and raw["captured_at"] is not None:
        try:
            captured_at = normalize_rfc3339_utc(raw["captured_at"])
        except ValueError as exc:
            raise InputError(f"Field 'captured_at' is invalid: {exc}") from exc

    return HttpResponseCapture(
        url=url,
        status=status,
        headers=headers,
        redirect_chain=redirect_chain,
        body_sha256=body_sha256,
        captured_at=captured_at,
        mode=mode,
    )


def load_capture_file(path: str | Path) -> HttpResponseCapture:
    """Load and strictly validate a capture JSON file (or stdin when path is '-')."""
    if str(path) == "-":
        try:
            raw_bytes = sys.stdin.buffer.read(MAX_CAPTURE_BYTES + 1)
        except OSError as exc:
            raise InputError(f"Failed to read UTF-8 capture from stdin: {exc}") from exc
        if len(raw_bytes) > MAX_CAPTURE_BYTES:
            raise InputError(
                f"Capture input from stdin exceeds maximum allowed size ({MAX_CAPTURE_BYTES} bytes)"
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InputError(f"Failed to read UTF-8 capture from stdin: {exc}") from exc
    else:
        from http_posture.safe_io import read_regular_file_bytes

        raw_bytes = read_regular_file_bytes(
            path,
            max_bytes=MAX_CAPTURE_BYTES,
            label="capture input file",
        )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InputError(f"Failed to read UTF-8 capture '{path}': {exc}") from exc

    data = strict_json_loads(text)
    return parse_capture_dict(data, mode="offline-replay")
