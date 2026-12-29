"""Optional read-only HTTP live capture using stdlib urllib.

Disabled by default; the CLI strictly gates invocation behind `--allow-live`.
"""

from __future__ import annotations

import hashlib
import http.client
import math
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urljoin, urlsplit

from http_posture.models import (
    HeaderPair,
    HttpResponseCapture,
    InputError,
    RedirectHop,
    ScanError,
    validate_url,
)

DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_TIMEOUT_SECONDS = 3600.0
MAX_REDIRECTS = 10
MAX_BODY_BYTES = 10 * 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from following or pre-parsing redirects so every hop is handled here."""

    def http_error_302(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _extract_headers(headers: Any) -> tuple[HeaderPair, ...]:
    if headers is None:
        return ()
    return tuple((str(name), str(value)) for name, value in headers.items())


def _validate_live_url(url: str) -> str:
    validated = validate_url(url)
    try:
        parts = urlsplit(validated)
    except ValueError as exc:
        raise InputError(f"Malformed URL {url!r}: {exc}") from exc
    if parts.username is not None or parts.password is not None:
        raise InputError(
            "Live capture URL must not contain userinfo credentials (user:pass@host)"
        )
    return validated


def capture_live(
    url: str,
    *,
    method: str = "GET",
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_redirects: int = MAX_REDIRECTS,
    max_body_bytes: int = MAX_BODY_BYTES,
) -> HttpResponseCapture:
    """Perform a read-only GET or HEAD fetch and return an HttpResponseCapture."""
    if not math.isfinite(timeout) or timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
        raise InputError(
            f"--timeout must be a finite number of seconds between 0 and {MAX_TIMEOUT_SECONDS}"
        )
    current_url = _validate_live_url(url)
    norm_method = method.upper()
    if norm_method not in ("GET", "HEAD"):
        raise ScanError(
            f"Only read-only GET or HEAD methods are permitted, got {method!r}"
        )

    opener = urllib.request.build_opener(_NoRedirectHandler())
    hops: list[RedirectHop] = []

    for _ in range(max_redirects + 1):
        req = urllib.request.Request(
            current_url,
            method=norm_method,
            headers={"User-Agent": "koality-http-posture/0.1.0"},
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(resp.status)
                headers = _extract_headers(resp.headers)
                if norm_method == "HEAD":
                    body = b""
                else:
                    body = resp.read(max_body_bytes + 1)
                    if len(body) > max_body_bytes:
                        raise ScanError(
                            f"Response body exceeded maximum capture limit ({max_body_bytes} bytes)"
                        )
                return HttpResponseCapture(
                    url=current_url,
                    status=status,
                    headers=headers,
                    redirect_chain=tuple(hops),
                    body_sha256=hashlib.sha256(body).hexdigest(),
                    captured_at=None,
                    mode="live-capture",
                )
        except urllib.error.HTTPError as exc:
            try:
                status = int(exc.code)
                headers = _extract_headers(exc.headers)
                location = exc.headers.get("Location") if exc.headers else None
                if status in (301, 302, 303, 307, 308) and location:
                    if len(hops) >= max_redirects:
                        raise ScanError(
                            f"Exceeded maximum redirect limit ({max_redirects})"
                        ) from exc
                    hops.append(
                        RedirectHop(url=current_url, status=status, headers=headers)
                    )
                    try:
                        next_url = urljoin(current_url, location)
                    except ValueError as join_exc:
                        raise ScanError(
                            f"Malformed redirect Location header from {current_url!r}: {join_exc}"
                        ) from join_exc
                    current_url = _validate_live_url(next_url)
                    if status == 303 and norm_method != "HEAD":
                        norm_method = "GET"
                    continue

                if norm_method == "HEAD":
                    body = b""
                else:
                    body = exc.read(max_body_bytes + 1)
                    if len(body) > max_body_bytes:
                        raise ScanError(
                            f"HTTP error response body exceeded maximum capture limit ({max_body_bytes} bytes)"
                        ) from exc
                return HttpResponseCapture(
                    url=current_url,
                    status=status,
                    headers=headers,
                    redirect_chain=tuple(hops),
                    body_sha256=hashlib.sha256(body).hexdigest(),
                    captured_at=None,
                    mode="live-capture",
                )
            finally:
                exc.close()
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OverflowError,
            OSError,
        ) as exc:
            raise ScanError(
                f"Live HTTP capture failed for {current_url!r}: {exc}"
            ) from exc

    raise ScanError(f"Exceeded maximum redirect limit ({max_redirects})")
