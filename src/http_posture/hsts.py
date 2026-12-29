"""RFC 6797 Strict-Transport-Security parser and evaluator (Slice 2).

Parses HSTS directives per RFC 6797 §6.1, evaluates thresholds from the active
versioned policy pack, handles quoted/case-insensitive/duplicate directives and
duplicate header fields (§8.1), and detects HTTPS-to-HTTP redirect downgrades
across the captured redirect chain.

Note: presence of the `preload` directive does NOT establish preload list
eligibility. Preload eligibility is a separate check at https://hstspreload.org/
and is never claimed by this tool.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

from http_posture.models import HeaderPair, HttpResponseCapture, endpoint_location
from http_posture.policy import HstsPolicy

HSTS_SPEC_URL = "https://www.rfc-editor.org/rfc/rfc6797"
HSTS_REFS = {
    "base": HSTS_SPEC_URL,
    "syntax": f"{HSTS_SPEC_URL}#section-6.1",
    "max_age": f"{HSTS_SPEC_URL}#section-6.1.1",
    "include_subdomains": f"{HSTS_SPEC_URL}#section-6.1.2",
    "downgrade": f"{HSTS_SPEC_URL}#section-7.2",
    "duplicate_header": f"{HSTS_SPEC_URL}#section-8.1",
    "preload_caveat": "https://hstspreload.org/",
}

# RFC 9110 §5.6.2 / RFC 2616 §2.2 token characters.
_TOKEN_RE = re.compile(r"\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
# Strict ASCII digits only (rejects Unicode superscripts / Arabic-Indic digits).
_ASCII_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
# RFC 9110 OWS (SP / HTAB) plus harmless ASCII whitespace around segments.
_OWS_CHARS = " \t"
_ASCII_LOWER_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)
# Safe integer bound for JSON serialization (avoids Python 4300-digit int DoS).
_MAX_INT_DIGITS = 18


def _ascii_lower(text: str) -> str:
    return text.translate(_ASCII_LOWER_TABLE)


def _strip_ows(text: str) -> str:
    return text.strip(_OWS_CHARS)


def _split_directives(value: str) -> tuple[list[str], bool]:
    """Split HSTS value on unquoted semicolons; return `(segments, syntax_ok)`."""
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


def _unquote_value(raw: str) -> tuple[str | None, bool]:
    """Parse an RFC 6797 token or quoted-string value; return `(value, is_valid)`."""
    if not raw:
        return None, False
    if raw.startswith('"'):
        if len(raw) < 2 or not raw.endswith('"'):
            return None, False
        out: list[str] = []
        i = 1
        end = len(raw) - 1
        while i < end:
            ch = raw[i]
            if ch == "\\":
                if i + 1 >= end:
                    return None, False
                out.append(raw[i + 1])
                i += 2
            elif ch == '"':
                return None, False
            else:
                out.append(ch)
                i += 1
        return "".join(out), True
    if _TOKEN_RE.fullmatch(raw):
        return raw, True
    return None, False


@dataclass(frozen=True)
class ParsedHstsHeader:
    """Structured parse result for a single Strict-Transport-Security header field."""

    raw: str
    valid_syntax: bool
    directives: tuple[dict[str, Any], ...]
    duplicate_directives: tuple[dict[str, Any], ...]
    max_age: int | None
    max_age_raw: str | None
    max_age_exceeds_safe_int: bool
    max_age_valid: bool
    include_subdomains: bool
    preload: bool
    errors: tuple[str, ...]

    def to_summary(self) -> dict[str, Any]:
        return {
            "directives": [dict(d) for d in self.directives],
            "duplicate_directives": [dict(d) for d in self.duplicate_directives],
            "include_subdomains": self.include_subdomains,
            "max_age": self.max_age,
            "max_age_exceeds_safe_int": self.max_age_exceeds_safe_int,
            "max_age_raw": self.max_age_raw,
            "preload": self.preload,
            "preload_eligibility_checked": False,
            "valid": self.valid_syntax and self.max_age_valid,
        }


def parse_hsts_header(raw: str) -> ParsedHstsHeader:
    """Parse a single Strict-Transport-Security header value per RFC 6797 §6.1."""
    stripped = _strip_ows(raw)
    if not stripped:
        return ParsedHstsHeader(
            raw=raw,
            valid_syntax=False,
            directives=(),
            duplicate_directives=(),
            max_age=None,
            max_age_raw=None,
            max_age_exceeds_safe_int=False,
            max_age_valid=False,
            include_subdomains=False,
            preload=False,
            errors=("empty header value",),
        )

    segments, split_ok = _split_directives(stripped)
    if not split_ok:
        return ParsedHstsHeader(
            raw=raw,
            valid_syntax=False,
            directives=(),
            duplicate_directives=(),
            max_age=None,
            max_age_raw=None,
            max_age_exceeds_safe_int=False,
            max_age_valid=False,
            include_subdomains=False,
            preload=False,
            errors=("unterminated quoted-string in header value",),
        )

    seen_names: set[str] = set()
    directives: list[dict[str, Any]] = []
    duplicate_directives: list[dict[str, Any]] = []
    errors: list[str] = []
    valid_syntax = True

    max_age: int | None = None
    max_age_raw: str | None = None
    max_age_exceeds_safe_int = False
    max_age_valid = False
    include_subdomains = False
    preload = False

    for segment in segments:
        item = _strip_ows(segment)
        if not item:
            # RFC 6797 §6.1 permits empty directives between semicolons.
            continue

        if "=" in item:
            name_part, _, value_part = item.partition("=")
            name_raw = _strip_ows(name_part)
            val_raw = _strip_ows(value_part)
            has_value = True
        else:
            name_raw = item
            val_raw = ""
            has_value = False

        if not _TOKEN_RE.fullmatch(name_raw):
            valid_syntax = False
            errors.append(f"invalid directive name {name_raw!r}")
            continue

        name_lower = _ascii_lower(name_raw)
        parsed_value: str | None = None
        quoted = False

        if has_value:
            quoted = val_raw.startswith('"')
            parsed_value, val_ok = _unquote_value(val_raw)
            if not val_ok:
                valid_syntax = False
                errors.append(f"invalid value syntax for directive '{name_lower}'")
                continue

        entry: dict[str, Any] = {
            "name": name_lower,
            "quoted": quoted,
            "value": parsed_value,
        }

        if name_lower in seen_names:
            duplicate_directives.append(entry)
            continue

        seen_names.add(name_lower)
        directives.append(entry)

        if name_lower == "max-age":
            if not has_value or parsed_value is None:
                valid_syntax = False
                errors.append("max-age directive requires a delta-seconds value")
                continue
            max_age_raw = parsed_value
            if not _ASCII_DIGITS_RE.fullmatch(parsed_value):
                valid_syntax = False
                errors.append("max-age value must contain ASCII digits [0-9] only")
                continue
            normalized_digits = parsed_value.lstrip("0") or "0"
            if len(normalized_digits) > _MAX_INT_DIGITS:
                max_age = None
                max_age_exceeds_safe_int = True
                max_age_valid = True
            else:
                max_age = int(normalized_digits)
                max_age_valid = True
        elif name_lower == "includesubdomains":
            if has_value:
                valid_syntax = False
                errors.append(
                    "includeSubDomains directive must not have a value (RFC 6797 §6.1.2)"
                )
                continue
            include_subdomains = True
        elif name_lower == "preload":
            if has_value:
                valid_syntax = False
                errors.append("preload directive must not have a value")
                continue
            preload = True
        # Unknown directives are ignored per RFC 6797 §6.1 once syntactically valid.

    if "max-age" not in seen_names:
        valid_syntax = False
        errors.append("missing required max-age directive (RFC 6797 §6.1)")

    return ParsedHstsHeader(
        raw=raw,
        valid_syntax=valid_syntax,
        directives=tuple(directives),
        duplicate_directives=tuple(duplicate_directives),
        max_age=max_age,
        max_age_raw=max_age_raw,
        max_age_exceeds_safe_int=max_age_exceeds_safe_int,
        max_age_valid=max_age_valid,
        include_subdomains=include_subdomains,
        preload=preload,
        errors=tuple(errors),
    )


def detect_redirect_downgrades(
    capture: HttpResponseCapture,
) -> list[dict[str, Any]]:
    """Detect HTTPS-to-HTTP redirect hops anywhere in the captured redirect chain.

    All emitted URLs are redacted via `endpoint_location()` (no userinfo/query/fragment).
    """
    downgrades: list[dict[str, Any]] = []
    chain_urls = [hop.url for hop in capture.redirect_chain] + [capture.url]

    for idx in range(len(chain_urls) - 1):
        src_url = chain_urls[idx]
        dst_url = chain_urls[idx + 1]
        src_scheme = urlsplit(src_url).scheme.lower()
        dst_scheme = urlsplit(dst_url).scheme.lower()
        if src_scheme == "https" and dst_scheme == "http":
            hop = capture.redirect_chain[idx]
            downgrades.append(
                {
                    "from_url": endpoint_location(src_url)[1],
                    "hop_index": idx,
                    "status": hop.status,
                    "to_url": endpoint_location(dst_url)[1],
                }
            )

    # Also detect an unfollowed 3xx final response redirecting from HTTPS to HTTP.
    if capture.status in (301, 302, 303, 307, 308):
        final_scheme = urlsplit(capture.url).scheme.lower()
        if final_scheme == "https":
            for name, value in capture.headers:
                if _ascii_lower(name) == "location":
                    candidate = value.strip()
                    if not candidate:
                        continue
                    try:
                        resolved = urljoin(capture.url, candidate)
                        if urlsplit(resolved).scheme.lower() == "http":
                            downgrades.append(
                                {
                                    "from_url": endpoint_location(capture.url)[1],
                                    "hop_index": len(capture.redirect_chain),
                                    "status": capture.status,
                                    "to_url": endpoint_location(resolved)[1],
                                }
                            )
                    except ValueError:
                        continue
                    break

    return downgrades


def evaluate_hsts(
    capture: HttpResponseCapture,
    observed: list[HeaderPair],
    policy: HstsPolicy,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Evaluate HSTS headers and redirect-chain downgrades against `policy`.

    Returns `(finding_specs, hsts_summary)`.
    """
    header = "strict-transport-security"
    scheme = urlsplit(capture.url).scheme.lower()
    downgrades = detect_redirect_downgrades(capture)
    findings: list[dict[str, Any]] = []

    for dg in downgrades:
        findings.append(
            {
                "rule_id": "http-hsts-redirect-downgrade",
                "severity": "high",
                "confidence": "high",
                "header": header,
                "message": (
                    f"Observation: Redirect hop {dg['hop_index']} ({dg['status']}) downgrades "
                    f"from HTTPS ({dg['from_url']}) to plain HTTP ({dg['to_url']})."
                ),
                "observed_headers": (),
                "check_scope": "redirect-chain",
                "reference": HSTS_REFS["downgrade"],
                "evidence_context": {
                    "from_url": dg["from_url"],
                    "hop_index": dg["hop_index"],
                    "status": dg["status"],
                    "to_url": dg["to_url"],
                },
                "hsts_evidence": {
                    "preload_eligibility_checked": False,
                    "redirect_downgrade": dict(dg),
                },
            }
        )

    base_summary: dict[str, Any] = {
        "directives": [],
        "duplicate_directives": [],
        "duplicate_headers": len(observed) > 1,
        "header_count": len(observed),
        "include_subdomains": False,
        "max_age": None,
        "max_age_exceeds_safe_int": False,
        "max_age_raw": None,
        "preload": False,
        "preload_eligibility_checked": False,
        "redirect_downgrades": downgrades,
        "scheme": scheme,
        "valid": False,
    }

    if scheme == "http":
        if observed:
            findings.append(
                {
                    "rule_id": "http-header-hsts-on-http",
                    "severity": "info",
                    "confidence": "high",
                    "header": header,
                    "message": (
                        "Observation: Strict-Transport-Security header sent over plain HTTP; "
                        "per RFC 6797 §7.2 user agents ignore STS received over insecure transport."
                    ),
                    "observed_headers": tuple(observed),
                    "check_scope": "presence+directives",
                    "reference": HSTS_REFS["downgrade"],
                    "hsts_evidence": base_summary,
                }
            )
        return findings, base_summary

    if not observed:
        findings.append(
            {
                "rule_id": "http-header-hsts-missing",
                "severity": "medium",
                "confidence": "high",
                "header": header,
                "message": (
                    "Observation: Strict-Transport-Security header is absent on an HTTPS response."
                ),
                "observed_headers": (),
                "check_scope": "presence+directives",
                "reference": HSTS_REFS["base"],
                "hsts_evidence": base_summary,
            }
        )
        return findings, base_summary

    obs_tuple = tuple(observed)
    if len(observed) > 1:
        findings.append(
            {
                "rule_id": "http-header-hsts-duplicate",
                "severity": "low",
                "confidence": "high",
                "header": header,
                "message": (
                    f"Observation: {len(observed)} Strict-Transport-Security headers observed; "
                    "per RFC 6797 §8.1 user agents process only the first STS header field."
                ),
                "observed_headers": obs_tuple,
                "check_scope": "presence+directives",
                "reference": HSTS_REFS["duplicate_header"],
                "hsts_evidence": base_summary,
            }
        )

    # Per RFC 6797 §8.1, evaluate the first STS header field as effective.
    if not _strip_ows(observed[0][1]):
        parsed = parse_hsts_header(observed[0][1])
        summary = {
            **parsed.to_summary(),
            "duplicate_headers": len(observed) > 1,
            "header_count": len(observed),
            "redirect_downgrades": downgrades,
            "scheme": scheme,
        }
        findings.append(
            {
                "rule_id": "http-header-hsts-malformed",
                "severity": "medium",
                "confidence": "high",
                "header": header,
                "message": (
                    "Observation: Strict-Transport-Security header is malformed per RFC 6797 §6.1: "
                    "empty header value."
                ),
                "observed_headers": obs_tuple,
                "check_scope": "presence+directives",
                "reference": HSTS_REFS["syntax"],
                "hsts_evidence": summary,
            }
        )
        return findings, summary

    parsed = parse_hsts_header(observed[0][1])
    summary = {
        **parsed.to_summary(),
        "duplicate_headers": len(observed) > 1,
        "header_count": len(observed),
        "redirect_downgrades": downgrades,
        "scheme": scheme,
    }

    if not parsed.valid_syntax or not parsed.max_age_valid:
        reason = "; ".join(parsed.errors) if parsed.errors else "malformed syntax"
        findings.append(
            {
                "rule_id": "http-header-hsts-malformed",
                "severity": "medium",
                "confidence": "high",
                "header": header,
                "message": (
                    f"Observation: Strict-Transport-Security header is malformed per RFC 6797 §6.1: {reason}."
                ),
                "observed_headers": obs_tuple,
                "check_scope": "presence+directives",
                "reference": HSTS_REFS["syntax"],
                "hsts_evidence": summary,
            }
        )

    if parsed.duplicate_directives:
        dup_names = sorted({d["name"] for d in parsed.duplicate_directives})
        findings.append(
            {
                "rule_id": "http-header-hsts-duplicate-directive",
                "severity": "medium",
                "confidence": "high",
                "header": header,
                "message": (
                    "Observation: Strict-Transport-Security contains duplicate directive(s) "
                    f"{dup_names!r}; per RFC 6797 §6.1 each directive must appear at most once."
                ),
                "observed_headers": obs_tuple,
                "check_scope": "presence+directives",
                "reference": HSTS_REFS["syntax"],
                "hsts_evidence": summary,
            }
        )

    if parsed.max_age_valid:
        if not parsed.max_age_exceeds_safe_int and parsed.max_age == 0:
            findings.append(
                {
                    "rule_id": "http-header-hsts-max-age-zero",
                    "severity": "medium",
                    "confidence": "high",
                    "header": header,
                    "message": (
                        "Observation: Strict-Transport-Security specifies max-age=0, "
                        "which instructs user agents to remove the host from their HSTS cache (RFC 6797 §6.1.1)."
                    ),
                    "observed_headers": obs_tuple,
                    "check_scope": "presence+directives",
                    "reference": HSTS_REFS["max_age"],
                    "hsts_evidence": summary,
                }
            )
        elif (
            not parsed.max_age_exceeds_safe_int
            and parsed.max_age is not None
            and parsed.max_age < policy.min_max_age_seconds
        ):
            findings.append(
                {
                    "rule_id": "http-header-hsts-short-max-age",
                    "severity": "low",
                    "confidence": "high",
                    "header": header,
                    "message": (
                        f"Observation: Strict-Transport-Security max-age={parsed.max_age} is below "
                        f"the policy pack threshold of {policy.min_max_age_seconds} seconds."
                    ),
                    "observed_headers": obs_tuple,
                    "check_scope": "presence+directives",
                    "reference": HSTS_REFS["max_age"],
                    "hsts_evidence": summary,
                }
            )

    if policy.require_include_subdomains and not parsed.include_subdomains:
        findings.append(
            {
                "rule_id": "http-header-hsts-missing-include-subdomains",
                "severity": "low",
                "confidence": "high",
                "header": header,
                "message": (
                    "Observation: Strict-Transport-Security omits the includeSubDomains directive "
                    "(RFC 6797 §6.1.2)."
                ),
                "observed_headers": obs_tuple,
                "check_scope": "presence+directives",
                "reference": HSTS_REFS["include_subdomains"],
                "hsts_evidence": summary,
            }
        )

    if policy.note_preload and parsed.preload:
        findings.append(
            {
                "rule_id": "http-header-hsts-preload-present",
                "severity": "info",
                "confidence": "high",
                "header": header,
                "message": (
                    "Observation: Strict-Transport-Security includes the 'preload' directive. "
                    "Caveat: preload list eligibility and inclusion require a separate check at "
                    "https://hstspreload.org/ and are NOT claimed or verified by this tool."
                ),
                "observed_headers": obs_tuple,
                "check_scope": "presence+directives",
                "reference": HSTS_REFS["preload_caveat"],
                "hsts_evidence": summary,
            }
        )

    return findings, summary
