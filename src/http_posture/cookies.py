"""Set-Cookie flag and prefix invariant evaluator (Slice 2).

Evaluates every Set-Cookie header across all responses in the captured redirect
chain (including intermediate redirect hops and the final response) against the
active versioned policy pack.

Security invariant: raw cookie values are NEVER echoed in findings, observed
headers, evidence hashes, or envelope metadata. Every cookie value, malformed
segment, non-token cookie name, unknown attribute name, and bare unknown flag
is replaced with `<REDACTED>` during parsing before any downstream object is
constructed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from http_posture.models import HttpResponseCapture, endpoint_location
from http_posture.policy import CookiePolicy

COOKIE_REFS = {
    "rfc6265": "https://www.rfc-editor.org/rfc/rfc6265",
    "secure": "https://www.rfc-editor.org/rfc/rfc6265#section-4.1.2.5",
    "httponly": "https://www.rfc-editor.org/rfc/rfc6265#section-4.1.2.6",
    "samesite": "https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis#section-5.7.7",
    "prefixes": "https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis#section-4.1.3",
}

REDACTED_MARKER = "<REDACTED>"
_ASCII_LOWER_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)
_ASCII_WS_CHARS = " \t\n\f\r"
_VALID_SAMESITE_CANONICAL: dict[str, str] = {
    "strict": "Strict",
    "lax": "Lax",
    "none": "None",
}
_SAFE_PRIORITY_VALUES: frozenset[str] = frozenset({"low", "medium", "high"})
# RFC 6265 §4.1.1 / RFC 9110 §5.6.2 token characters (strict \A...\Z).
_TOKEN_RE = re.compile(r"\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_SIGNED_INT_RE = re.compile(r"\A-?[0-9]+\Z")
_DOMAIN_SAFE_RE = re.compile(r"\A\.?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\Z")


def _ascii_lower(text: str) -> str:
    return text.translate(_ASCII_LOWER_TABLE)


def _strip_ascii_ws(text: str) -> str:
    return text.strip(_ASCII_WS_CHARS)


def _sanitize_path(raw_path: str) -> str:
    # Strip any accidental query or fragment from Path attribute before emitting.
    no_frag = raw_path.split("#", 1)[0]
    return no_frag.split("?", 1)[0]


def _split_cookie_segments(value: str) -> tuple[list[str], bool]:
    """Split a Set-Cookie header on unquoted semicolons; return `(segments, quotes_ok)`.

    If an unclosed quote or dangling escape is encountered, `quotes_ok` is False so
    the caller can safely redact everything following the cookie name.
    """
    segments: list[str] = []
    current: list[str] = []
    in_quotes = False
    escaped = False

    for ch in value:
        if in_quotes:
            current.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            continue

        if ch == '"':
            in_quotes = True
            current.append(ch)
        elif ch == ";":
            segments.append("".join(current))
            current = []
        else:
            current.append(ch)

    if in_quotes or escaped:
        return [], False
    segments.append("".join(current))
    return segments, True


def _malformed_cookie(
    *,
    name: str | None = None,
    redacted_header: str = REDACTED_MARKER,
) -> ParsedCookie:
    return ParsedCookie(
        malformed=True,
        name=name,
        prefix=None,
        secure=False,
        httponly=False,
        samesite_present=False,
        samesite=None,
        samesite_invalid=False,
        samesite_duplicate=False,
        domain_present=False,
        path_present=False,
        path=None,
        path_is_root=False,
        partitioned=False,
        redacted_header=redacted_header,
        canonical_redacted=redacted_header,
    )


@dataclass(frozen=True)
class ParsedCookie:
    """Redacted parse result for a single Set-Cookie header value."""

    malformed: bool
    name: str | None
    prefix: str | None
    secure: bool
    httponly: bool
    samesite_present: bool
    samesite: str | None
    samesite_invalid: bool
    samesite_duplicate: bool
    domain_present: bool
    path_present: bool
    path: str | None
    path_is_root: bool
    partitioned: bool
    redacted_header: str
    canonical_redacted: str

    def to_summary(
        self,
        *,
        hop_index: int,
        response_role: str,
        response_url: str,
        scheme: str,
        status: int,
        cookie_index: int,
    ) -> dict[str, Any]:
        return {
            "cookie_index": cookie_index,
            "domain_present": self.domain_present,
            "hop_index": hop_index,
            "httponly": self.httponly,
            "malformed": self.malformed,
            "name": self.name,
            "partitioned": self.partitioned,
            "path": self.path,
            "path_present": self.path_present,
            "prefix": self.prefix,
            "redacted": self.redacted_header,
            "response_role": response_role,
            "response_url": response_url,
            "samesite": self.samesite,
            "samesite_duplicate": self.samesite_duplicate,
            "samesite_invalid": self.samesite_invalid,
            "samesite_present": self.samesite_present,
            "scheme": scheme,
            "secure": self.secure,
            "status": status,
        }


def parse_set_cookie(raw: str) -> ParsedCookie:
    """Parse and immediately redact a single Set-Cookie header field value."""
    stripped = _strip_ascii_ws(raw)
    if not stripped:
        return _malformed_cookie()

    parts, quotes_ok = _split_cookie_segments(stripped)
    if not quotes_ok:
        # Unclosed quote: never echo anything after '=' (or the whole header if name is non-token).
        prefix_part = stripped.split(";", 1)[0]
        if "=" in prefix_part:
            cand_name = _strip_ascii_ws(prefix_part.partition("=")[0])
            if cand_name and _TOKEN_RE.fullmatch(cand_name):
                return _malformed_cookie(
                    name=cand_name,
                    redacted_header=f"{cand_name}={REDACTED_MARKER}",
                )
        return _malformed_cookie()

    cookie_pair = _strip_ascii_ws(parts[0])
    if "=" not in cookie_pair:
        # Never echo a bare token that might itself be a secret value.
        return _malformed_cookie()

    name_raw, _, _ = cookie_pair.partition("=")
    name = _strip_ascii_ws(name_raw)
    if name == "":
        safe_name: str | None = ""
        redacted_pair = f"={REDACTED_MARKER}"
        name_malformed = False
    elif _TOKEN_RE.fullmatch(name):
        safe_name = name
        redacted_pair = f"{name}={REDACTED_MARKER}"
        name_malformed = False
    else:
        # Non-token cookie name may contain injected/sensitive text; redact it entirely.
        safe_name = REDACTED_MARKER
        redacted_pair = f"{REDACTED_MARKER}={REDACTED_MARKER}"
        name_malformed = True

    # Per RFC 6265bis §4.1.3, cookie prefix matching is strictly case-sensitive.
    prefix: str | None = None
    if not name_malformed and safe_name:
        if safe_name.startswith("__Host-"):
            prefix = "__Host-"
        elif safe_name.startswith("__Secure-"):
            prefix = "__Secure-"

    secure = False
    httponly = False
    partitioned = False
    domain_present = False
    path_present = False
    last_path: str | None = None
    last_path_is_root = False
    samesite_values: list[str] = []
    samesite_invalid = False

    redacted_attrs: list[str] = [redacted_pair]
    canonical_attrs: list[str] = [redacted_pair]

    for segment in parts[1:]:
        item = _strip_ascii_ws(segment)
        if not item:
            continue
        if "=" in item:
            attr_name_raw, _, attr_val_raw = item.partition("=")
            attr_name = _strip_ascii_ws(attr_name_raw)
            attr_val = _strip_ascii_ws(attr_val_raw)
            has_eq = True
        else:
            attr_name = item
            attr_val = ""
            has_eq = False

        if not attr_name or not _TOKEN_RE.fullmatch(attr_name):
            # Non-token attribute name could hold leaked cookie value text.
            redacted = (
                f"{REDACTED_MARKER}={REDACTED_MARKER}" if has_eq else REDACTED_MARKER
            )
            redacted_attrs.append(redacted)
            canonical_attrs.append(redacted)
            continue

        attr_key = _ascii_lower(attr_name)

        if attr_key == "secure":
            secure = True
            redacted_attrs.append(
                f"{attr_name}={REDACTED_MARKER}" if has_eq else attr_name
            )
            canonical_attrs.append("Secure")
        elif attr_key == "httponly":
            httponly = True
            redacted_attrs.append(
                f"{attr_name}={REDACTED_MARKER}" if has_eq else attr_name
            )
            canonical_attrs.append("HttpOnly")
        elif attr_key == "partitioned":
            partitioned = True
            redacted_attrs.append(
                f"{attr_name}={REDACTED_MARKER}" if has_eq else attr_name
            )
            canonical_attrs.append("Partitioned")
        elif attr_key == "samesite":
            if not has_eq or not attr_val:
                samesite_values.append("")
                samesite_invalid = True
                redacted_attrs.append(
                    f"{attr_name}={REDACTED_MARKER}" if has_eq else attr_name
                )
                canonical_attrs.append(f"SameSite={REDACTED_MARKER}")
            else:
                ss_lower = _ascii_lower(attr_val)
                if ss_lower in _VALID_SAMESITE_CANONICAL:
                    samesite_values.append(ss_lower)
                    redacted_attrs.append(f"{attr_name}={attr_val}")
                    canonical_attrs.append(
                        f"SameSite={_VALID_SAMESITE_CANONICAL[ss_lower]}"
                    )
                else:
                    samesite_values.append("")
                    samesite_invalid = True
                    # Do not echo unrecognized attribute values (could leak a secret).
                    redacted_attrs.append(f"{attr_name}={REDACTED_MARKER}")
                    canonical_attrs.append(f"SameSite={REDACTED_MARKER}")
        elif attr_key == "domain":
            domain_present = True
            if has_eq and _DOMAIN_SAFE_RE.fullmatch(attr_val):
                redacted_attrs.append(f"{attr_name}={attr_val}")
                canonical_attrs.append(f"Domain={_ascii_lower(attr_val)}")
            elif has_eq:
                redacted_attrs.append(f"{attr_name}={REDACTED_MARKER}")
                canonical_attrs.append(f"Domain={REDACTED_MARKER}")
            else:
                redacted_attrs.append(attr_name)
                canonical_attrs.append("Domain")
        elif attr_key == "path":
            path_present = True
            last_path_is_root = has_eq and attr_val == "/"
            if has_eq:
                safe_path = _sanitize_path(attr_val)
                last_path = safe_path
                redacted_attrs.append(f"{attr_name}={safe_path}")
                canonical_attrs.append(f"Path={safe_path}")
            else:
                last_path = None
                redacted_attrs.append(attr_name)
                canonical_attrs.append("Path")
        elif attr_key == "max-age":
            if has_eq and _SIGNED_INT_RE.fullmatch(attr_val):
                redacted_attrs.append(f"{attr_name}={attr_val}")
                canonical_attrs.append(f"Max-Age={attr_val}")
            elif has_eq:
                redacted_attrs.append(f"{attr_name}={REDACTED_MARKER}")
                canonical_attrs.append(f"Max-Age={REDACTED_MARKER}")
            else:
                redacted_attrs.append(attr_name)
                canonical_attrs.append("Max-Age")
        elif attr_key == "expires":
            if has_eq:
                redacted_attrs.append(f"{attr_name}={REDACTED_MARKER}")
                canonical_attrs.append(f"Expires={REDACTED_MARKER}")
            else:
                redacted_attrs.append(attr_name)
                canonical_attrs.append("Expires")
        elif attr_key == "priority":
            if has_eq and _ascii_lower(attr_val) in _SAFE_PRIORITY_VALUES:
                redacted_attrs.append(f"{attr_name}={attr_val}")
                canonical_attrs.append(f"Priority={_ascii_lower(attr_val).title()}")
            elif has_eq:
                redacted_attrs.append(f"{attr_name}={REDACTED_MARKER}")
                canonical_attrs.append(f"Priority={REDACTED_MARKER}")
            else:
                redacted_attrs.append(attr_name)
                canonical_attrs.append("Priority")
        else:
            # Unknown attribute or bare flag: redact BOTH name and value so secret text
            # split out of a malformed value can never leak through an attribute slot.
            redacted = (
                f"{REDACTED_MARKER}={REDACTED_MARKER}" if has_eq else REDACTED_MARKER
            )
            redacted_attrs.append(redacted)
            canonical_attrs.append(redacted)

    samesite_present = bool(samesite_values)
    samesite_duplicate = len(samesite_values) > 1
    samesite_effective: str | None = None
    if samesite_values and samesite_values[-1] in _VALID_SAMESITE_CANONICAL:
        samesite_effective = samesite_values[-1]

    return ParsedCookie(
        malformed=name_malformed,
        name=safe_name,
        prefix=prefix,
        secure=secure,
        httponly=httponly,
        samesite_present=samesite_present,
        samesite=samesite_effective,
        samesite_invalid=samesite_invalid,
        samesite_duplicate=samesite_duplicate,
        domain_present=domain_present,
        path_present=path_present,
        path=last_path,
        path_is_root=last_path_is_root,
        partitioned=partitioned,
        redacted_header="; ".join(redacted_attrs),
        canonical_redacted="; ".join(canonical_attrs),
    )


def evaluate_cookies(
    capture: HttpResponseCapture,
    policy: CookiePolicy,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Evaluate Set-Cookie headers across all redirect hops and the final response.

    Returns `(finding_specs, cookie_summaries)`. Raw cookie values are never emitted.
    """
    header = "set-cookie"
    responses: list[tuple[int, str, str, int, tuple[tuple[str, str], ...]]] = []
    for idx, hop in enumerate(capture.redirect_chain):
        responses.append((idx, "redirect", hop.url, hop.status, hop.headers))
    responses.append(
        (
            len(capture.redirect_chain),
            "final",
            capture.url,
            capture.status,
            capture.headers,
        )
    )

    findings: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []

    for hop_index, role, url, status, headers in responses:
        scheme = urlsplit(url).scheme.lower()
        safe_url = endpoint_location(url)[1]
        cookie_index = 0

        for hdr_name, hdr_value in headers:
            if _ascii_lower(hdr_name) != header:
                continue

            parsed = parse_set_cookie(hdr_value)
            summary = parsed.to_summary(
                hop_index=hop_index,
                response_role=role,
                response_url=safe_url,
                scheme=scheme,
                status=status,
                cookie_index=cookie_index,
            )
            summaries.append(summary)

            # Use canonical attribute casing in evidence_context so attribute casing
            # variants yield identical finding_id / evidence_hash while preserving
            # original (value-redacted) casing in ext_http_observed_headers.
            base_context: dict[str, Any] = {
                "canonical_redacted": parsed.canonical_redacted,
                "cookie_index": cookie_index,
                "cookie_name": parsed.name,
                "hop_index": hop_index,
                "response_role": role,
                "response_url": safe_url,
            }
            observed = ((hdr_name, parsed.redacted_header),)
            if parsed.name == REDACTED_MARKER:
                label = "cookie <REDACTED>"
            elif parsed.name:
                label = f"cookie {parsed.name!r}"
            else:
                label = "nameless cookie"
            where = (
                f"on redirect hop {hop_index} ({safe_url})"
                if role == "redirect"
                else f"on final response ({safe_url})"
            )

            def _emit(
                rule_id: str,
                severity: str,
                message: str,
                reference: str,
                *,
                extra_context: dict[str, Any] | None = None,
            ) -> None:
                ctx = dict(base_context)
                if extra_context:
                    ctx.update(extra_context)
                findings.append(
                    {
                        "rule_id": rule_id,
                        "severity": severity,
                        "confidence": "high",
                        "header": header,
                        "message": message,
                        "observed_headers": observed,
                        "check_scope": "cookie-flags",
                        "reference": reference,
                        "evidence_context": ctx,
                        "cookie_evidence": summary,
                    }
                )

            if parsed.malformed:
                _emit(
                    "http-cookie-malformed",
                    "low",
                    (
                        f"Observation: Malformed Set-Cookie header {where} "
                        "(empty value, unclosed quote, non-token name, or missing '=' delimiter; value redacted)."
                    ),
                    COOKIE_REFS["rfc6265"],
                )
                cookie_index += 1
                continue

            if scheme == "http":
                _emit(
                    "http-cookie-over-http",
                    "medium",
                    (
                        f"Observation: Set-Cookie for {label} was sent over plain HTTP {where}."
                    ),
                    COOKIE_REFS["secure"],
                )

            if policy.require_secure and not parsed.secure:
                _emit(
                    "http-cookie-missing-secure",
                    "medium",
                    (
                        f"Observation: Set-Cookie for {label} {where} omits the Secure attribute."
                    ),
                    COOKIE_REFS["secure"],
                )

            if policy.require_httponly and not parsed.httponly:
                _emit(
                    "http-cookie-missing-httponly",
                    "low",
                    (
                        f"Observation: Set-Cookie for {label} {where} omits the HttpOnly attribute."
                    ),
                    COOKIE_REFS["httponly"],
                )

            if parsed.samesite_duplicate:
                _emit(
                    "http-cookie-samesite-duplicate",
                    "info",
                    (
                        f"Observation: Set-Cookie for {label} {where} contains duplicate "
                        "SameSite attributes; per RFC 6265bis §5.7.7 the last occurrence is effective."
                    ),
                    COOKIE_REFS["samesite"],
                )

            if parsed.samesite_invalid:
                _emit(
                    "http-cookie-samesite-invalid",
                    "medium",
                    (
                        f"Observation: Set-Cookie for {label} {where} specifies an empty or "
                        "invalid SameSite value (expected Strict, Lax, or None; invalid value redacted)."
                    ),
                    COOKIE_REFS["samesite"],
                )

            if not parsed.samesite_present:
                if policy.require_samesite:
                    _emit(
                        "http-cookie-missing-samesite",
                        "low",
                        (
                            f"Observation: Set-Cookie for {label} {where} omits the SameSite attribute."
                        ),
                        COOKIE_REFS["samesite"],
                    )
            elif parsed.samesite is not None:
                if parsed.samesite == "none" and not parsed.secure:
                    _emit(
                        "http-cookie-samesite-none-insecure",
                        "high",
                        (
                            f"Observation: Set-Cookie for {label} {where} sets SameSite=None "
                            "without the Secure attribute; modern user agents reject this cookie."
                        ),
                        COOKIE_REFS["samesite"],
                    )
                if parsed.samesite not in policy.allowed_samesite:
                    allowed_display = ", ".join(
                        _VALID_SAMESITE_CANONICAL[v]
                        for v in sorted(policy.allowed_samesite)
                    )
                    _emit(
                        "http-cookie-samesite-disallowed",
                        "low",
                        (
                            f"Observation: Set-Cookie for {label} {where} sets "
                            f"SameSite={_VALID_SAMESITE_CANONICAL[parsed.samesite]}, which is not "
                            f"allowed by the active policy pack ({allowed_display})."
                        ),
                        COOKIE_REFS["samesite"],
                    )

            if policy.enforce_prefixes and parsed.prefix is not None:
                if scheme != "https":
                    _emit(
                        "http-cookie-prefix-violation",
                        "high",
                        (
                            f"Observation: Set-Cookie for {label} {where} uses the "
                            f"{parsed.prefix} prefix over a non-HTTPS origin "
                            "(RFC 6265bis §4.1.3 requires a secure origin)."
                        ),
                        COOKIE_REFS["prefixes"],
                        extra_context={"violation": "insecure-origin"},
                    )
                if not parsed.secure:
                    _emit(
                        "http-cookie-prefix-violation",
                        "high",
                        (
                            f"Observation: Set-Cookie for {label} {where} uses the "
                            f"{parsed.prefix} prefix without the Secure attribute "
                            "(RFC 6265bis §4.1.3)."
                        ),
                        COOKIE_REFS["prefixes"],
                        extra_context={"violation": "missing-secure"},
                    )
                if parsed.prefix == "__Host-":
                    if parsed.domain_present:
                        _emit(
                            "http-cookie-prefix-violation",
                            "high",
                            (
                                f"Observation: Set-Cookie for {label} {where} uses the "
                                "__Host- prefix with a Domain attribute "
                                "(RFC 6265bis §4.1.3.2 forbids Domain)."
                            ),
                            COOKIE_REFS["prefixes"],
                            extra_context={"violation": "domain-present"},
                        )
                    if not parsed.path_is_root:
                        _emit(
                            "http-cookie-prefix-violation",
                            "high",
                            (
                                f"Observation: Set-Cookie for {label} {where} uses the "
                                "__Host- prefix without Path=/ (RFC 6265bis §4.1.3.2)."
                            ),
                            COOKIE_REFS["prefixes"],
                            extra_context={"violation": "path-not-root"},
                        )

            cookie_index += 1

    return findings, summaries
