"""Optional read-only HTTP live capture using stdlib urllib.

Disabled by default; the CLI strictly gates invocation behind `--allow-live`.
"""

from __future__ import annotations

import hashlib
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urljoin

from http_posture.models import (
    HeaderPair,
    HttpResponseCapture,
    RedirectHop,
    ScanError,
    validate_url,
)

DEFAULT_TIMEOUT_SECONDS = 15.0
MAX_REDIRECTS = 10
MAX_BODY_BYTES = 10 * 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from following redirects automatically so every hop is captured."""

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


def capture_live(
    url: str,
    *,
    method: str = "GET",
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_redirects: int = MAX_REDIRECTS,
    max_body_bytes: int = MAX_BODY_BYTES,
) -> HttpResponseCapture:
    """Perform a read-only GET or HEAD fetch and return an HttpResponseCapture."""
    current_url = validate_url(url)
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
                next_url = urljoin(current_url, location)
                current_url = validate_url(next_url)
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
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ScanError(
                f"Live HTTP capture failed for {current_url!r}: {exc}"
            ) from exc

    raise ScanError(f"Exceeded maximum redirect limit ({max_redirects})")
