"""Slice 0 HTTP security header presence, value, and basic-semantics evaluator.

Scope boundary:
- Content-Security-Policy: presence check only (structural CSP3 parsing is Slice 1).
- Strict-Transport-Security: presence check only (directive evaluation is Slice 2).
- X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy,
  Cross-Origin-Opener-Policy: presence, duplicate, and basic value/syntax semantics.

Findings are objective configuration observations, not vulnerability claims.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from http_posture.models import HeaderPair, HttpResponseCapture

EVALUATED_HEADERS: tuple[str, ...] = (
    "content-security-policy",
    "cross-origin-opener-policy",
    "permissions-policy",
    "referrer-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
)

_SPEC_REFS: dict[str, str] = {
    "content-security-policy": "https://www.w3.org/TR/CSP3/",
    "cross-origin-opener-policy": "https://html.spec.whatwg.org/multipage/browsers.html#cross-origin-opener-policy",
    "permissions-policy": "https://www.w3.org/TR/permissions-policy-1/",
    "referrer-policy": "https://www.w3.org/TR/referrer-policy/",
    "strict-transport-security": "https://www.rfc-editor.org/rfc/rfc6797",
    "x-content-type-options": "https://fetch.spec.whatwg.org/#x-content-type-options-header",
    "x-frame-options": "https://www.rfc-editor.org/rfc/rfc7034",
}

_VALID_REFERRER_TOKENS: frozenset[str] = frozenset(
    {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    }
)

_VALID_COOP_VALUES: frozenset[str] = frozenset(
    {
        "same-origin",
        "same-origin-allow-popups",
        "unsafe-none",
        "noopener-allow-popups",
    }
)

_VALID_XFO_VALUES: frozenset[str] = frozenset({"deny", "sameorigin"})
_ALLOW_FROM_RE = re.compile(r"\Aallow-from(?:\s|\Z)")
_COOP_REPORT_TO_RE = re.compile(
    r'\Areport-to=(?:"(?:[^"\\]|\\.)+"|[!#$%&\'*+\-.^_`|~0-9A-Za-z:]+)\Z'
)

# RFC 8941 Section 3.1.2 dictionary key (also permitting lowercase letters/digits/hyphens).
_PP_KEY_RE = re.compile(r"^[a-z*][a-z0-9_.*-]*$")


@dataclass(frozen=True)
class HeaderFinding:
    """Single deterministic header observation emitted by the Slice 0 evaluator."""

    rule_id: str
    severity: str
    confidence: str
    header: str
    message: str
    observed_headers: tuple[HeaderPair, ...]
    check_scope: str
    reference: str


def group_headers_ci(headers: tuple[HeaderPair, ...]) -> dict[str, list[HeaderPair]]:
    """Group ordered `(name, value)` pairs by lowercase header name, preserving order and case."""
    grouped: dict[str, list[HeaderPair]] = {}
    for name, value in headers:
        key = name.lower()
        grouped.setdefault(key, []).append((name, value))
    return grouped


def duplicate_header_names(headers: tuple[HeaderPair, ...]) -> list[str]:
    """Return sorted lowercase header names appearing more than once."""
    grouped = group_headers_ci(headers)
    return sorted(name for name, pairs in grouped.items() if len(pairs) > 1)


def _split_top_level_commas(value: str) -> list[str] | None:
    """Split a Structured Dictionary header on top-level commas; return None on syntax error."""
    parts: list[str] = []
    current: list[str] = []
    paren_depth = 0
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
        elif ch == "(":
            paren_depth += 1
            current.append(ch)
        elif ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                return None
            current.append(ch)
        elif ch == "," and paren_depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)

    if in_quotes or paren_depth != 0:
        return None
    parts.append("".join(current))
    return parts


def _is_valid_permissions_policy_value(raw: str) -> bool:
    """Validate basic RFC 8941 dictionary syntax for Permissions-Policy values."""
    stripped = raw.strip()
    if not stripped:
        return False
    members = _split_top_level_commas(stripped)
    if members is None:
        return False
    for member in members:
        item = member.strip()
        if not item or "=" not in item:
            return False
        key, _, allowlist = item.partition("=")
        key = key.strip()
        allowlist = allowlist.strip()
        if not _PP_KEY_RE.fullmatch(key):
            return False
        if not allowlist:
            return False
        if allowlist in ("*", "self"):
            continue
        if allowlist.startswith("(") and allowlist.endswith(")"):
            inner = allowlist[1:-1]
            # Reject nested parentheses inside a Permissions-Policy inner list.
            in_quotes = False
            escaped = False
            for ch in inner:
                if in_quotes:
                    if escaped:
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == '"':
                        in_quotes = False
                elif ch == '"':
                    in_quotes = True
                elif ch in "()":
                    return False
            if in_quotes:
                return False
            continue
        return False
    return True


def _eval_csp(observed: list[HeaderPair]) -> list[HeaderFinding]:
    header = "content-security-policy"
    ref = _SPEC_REFS[header]
    if not observed:
        return [
            HeaderFinding(
                rule_id="http-header-csp-missing",
                severity="medium",
                confidence="high",
                header=header,
                message=(
                    "Observation: Content-Security-Policy header is absent. "
                    "Slice 0 performs presence checking only; structural CSP3 directive parsing is planned for Slice 1."
                ),
                observed_headers=(),
                check_scope="presence",
                reference=ref,
            )
        ]

    # Multiple non-empty CSP headers are valid in CSP3 (each policy is enforced independently).
    if any(not value.strip() for _, value in observed):
        return [
            HeaderFinding(
                rule_id="http-header-csp-malformed",
                severity="medium",
                confidence="high",
                header=header,
                message=(
                    "Observation: Content-Security-Policy header is present with an empty or whitespace-only value. "
                    "Slice 0 performs presence checking only; structural CSP3 directive parsing is planned for Slice 1."
                ),
                observed_headers=tuple(observed),
                check_scope="presence",
                reference=ref,
            )
        ]
    return []


def _eval_hsts(observed: list[HeaderPair], scheme: str) -> list[HeaderFinding]:
    header = "strict-transport-security"
    ref = _SPEC_REFS[header]
    findings: list[HeaderFinding] = []

    if scheme == "http":
        if observed:
            findings.append(
                HeaderFinding(
                    rule_id="http-header-hsts-on-http",
                    severity="info",
                    confidence="high",
                    header=header,
                    message=(
                        "Observation: Strict-Transport-Security header sent over plain HTTP; "
                        "per RFC 6797 §7.2 user agents ignore STS received over insecure transport."
                    ),
                    observed_headers=tuple(observed),
                    check_scope="presence",
                    reference=ref,
                )
            )
        return findings

    if not observed:
        return [
            HeaderFinding(
                rule_id="http-header-hsts-missing",
                severity="medium",
                confidence="high",
                header=header,
                message=(
                    "Observation: Strict-Transport-Security header is absent on an HTTPS response. "
                    "Slice 0 checks presence only; directive evaluation (max-age, includeSubDomains, preload) is planned for Slice 2."
                ),
                observed_headers=(),
                check_scope="presence",
                reference=ref,
            )
        ]

    obs_tuple = tuple(observed)
    if len(observed) > 1:
        findings.append(
            HeaderFinding(
                rule_id="http-header-hsts-duplicate",
                severity="low",
                confidence="high",
                header=header,
                message=(
                    f"Observation: {len(observed)} Strict-Transport-Security headers observed; "
                    "per RFC 6797 §6.1 user agents process only the first valid STS header field."
                ),
                observed_headers=obs_tuple,
                check_scope="presence",
                reference=ref,
            )
        )

    if any(not value.strip() for _, value in observed):
        findings.append(
            HeaderFinding(
                rule_id="http-header-hsts-malformed",
                severity="medium",
                confidence="high",
                header=header,
                message=(
                    "Observation: Strict-Transport-Security header contains an empty or whitespace-only value. "
                    "Slice 0 checks presence only; directive evaluation is planned for Slice 2."
                ),
                observed_headers=obs_tuple,
                check_scope="presence",
                reference=ref,
            )
        )
    return findings


def _eval_xcto(observed: list[HeaderPair]) -> list[HeaderFinding]:
    header = "x-content-type-options"
    ref = _SPEC_REFS[header]
    if not observed:
        return [
            HeaderFinding(
                rule_id="http-header-xcto-missing",
                severity="medium",
                confidence="high",
                header=header,
                message="Observation: X-Content-Type-Options header is absent (expected 'nosniff').",
                observed_headers=(),
                check_scope="presence+semantics",
                reference=ref,
            )
        ]

    obs_tuple = tuple(observed)
    findings: list[HeaderFinding] = []
    if len(observed) > 1:
        findings.append(
            HeaderFinding(
                rule_id="http-header-xcto-duplicate",
                severity="medium",
                confidence="high",
                header=header,
                message=(
                    f"Observation: {len(observed)} X-Content-Type-Options headers observed; "
                    "expected a single 'nosniff' value."
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )

    invalid_values = [v for _, v in observed if v.strip().lower() != "nosniff"]
    if invalid_values:
        findings.append(
            HeaderFinding(
                rule_id="http-header-xcto-invalid",
                severity="medium",
                confidence="high",
                header=header,
                message=(
                    f"Observation: X-Content-Type-Options contains unrecognized value(s) "
                    f"{invalid_values!r}; only 'nosniff' is valid."
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )
    return findings


def _eval_xfo(observed: list[HeaderPair]) -> list[HeaderFinding]:
    header = "x-frame-options"
    ref = _SPEC_REFS[header]
    if not observed:
        return [
            HeaderFinding(
                rule_id="http-header-xfo-missing",
                severity="medium",
                confidence="high",
                header=header,
                message="Observation: X-Frame-Options header is absent (expected 'DENY' or 'SAMEORIGIN').",
                observed_headers=(),
                check_scope="presence+semantics",
                reference=ref,
            )
        ]

    obs_tuple = tuple(observed)
    findings: list[HeaderFinding] = []
    if len(observed) > 1:
        findings.append(
            HeaderFinding(
                rule_id="http-header-xfo-duplicate",
                severity="medium",
                confidence="high",
                header=header,
                message=(
                    f"Observation: {len(observed)} X-Frame-Options headers observed; "
                    "multiple values can cause inconsistent framing behavior across clients."
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )

    invalid_values: list[str] = []
    has_allow_from = False
    for _, raw in observed:
        norm = raw.strip().lower()
        if _ALLOW_FROM_RE.match(norm):
            has_allow_from = True
            invalid_values.append(raw)
        elif norm not in _VALID_XFO_VALUES:
            invalid_values.append(raw)

    if invalid_values:
        suffix = (
            " ALLOW-FROM is obsolete and ignored by modern browsers."
            if has_allow_from
            else ""
        )
        findings.append(
            HeaderFinding(
                rule_id="http-header-xfo-invalid",
                severity="medium",
                confidence="high",
                header=header,
                message=(
                    f"Observation: X-Frame-Options contains non-standard or deprecated value(s) "
                    f"{invalid_values!r}; expected 'DENY' or 'SAMEORIGIN'.{suffix}"
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )
    return findings


def _eval_referrer_policy(observed: list[HeaderPair]) -> list[HeaderFinding]:
    header = "referrer-policy"
    ref = _SPEC_REFS[header]
    if not observed:
        return [
            HeaderFinding(
                rule_id="http-header-referrer-policy-missing",
                severity="medium",
                confidence="high",
                header=header,
                message="Observation: Referrer-Policy header is absent.",
                observed_headers=(),
                check_scope="presence+semantics",
                reference=ref,
            )
        ]

    obs_tuple = tuple(observed)
    findings: list[HeaderFinding] = []
    if len(observed) > 1:
        findings.append(
            HeaderFinding(
                rule_id="http-header-referrer-policy-duplicate",
                severity="info",
                confidence="high",
                header=header,
                message=(
                    f"Observation: {len(observed)} Referrer-Policy headers observed; "
                    "combined as a comma-separated fallback list per RFC 9110 §5.3."
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )

    valid_tokens: list[str] = []
    invalid_tokens: list[str] = []
    has_empty = False
    for _, raw in observed:
        if not raw.strip():
            has_empty = True
            continue
        for token in raw.split(","):
            norm = token.strip().lower()
            if not norm:
                has_empty = True
                continue
            if norm in _VALID_REFERRER_TOKENS:
                valid_tokens.append(norm)
            else:
                invalid_tokens.append(token.strip())

    if has_empty or invalid_tokens or not valid_tokens:
        findings.append(
            HeaderFinding(
                rule_id="http-header-referrer-policy-invalid",
                severity="medium",
                confidence="high",
                header=header,
                message=(
                    f"Observation: Referrer-Policy contains empty or unrecognized token(s) "
                    f"(invalid={invalid_tokens!r}, empty_segment={has_empty})."
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )

    if valid_tokens:
        # Per W3C Referrer Policy, browsers honor the last recognized token.
        effective = valid_tokens[-1]
        if effective == "unsafe-url":
            findings.append(
                HeaderFinding(
                    rule_id="http-header-referrer-policy-weak",
                    severity="medium",
                    confidence="high",
                    header=header,
                    message=(
                        "Observation: Effective Referrer-Policy token is 'unsafe-url', "
                        "which sends full URLs on cross-origin and downgrade requests."
                    ),
                    observed_headers=obs_tuple,
                    check_scope="presence+semantics",
                    reference=ref,
                )
            )
        elif effective == "no-referrer-when-downgrade":
            findings.append(
                HeaderFinding(
                    rule_id="http-header-referrer-policy-weak",
                    severity="low",
                    confidence="high",
                    header=header,
                    message=(
                        "Observation: Effective Referrer-Policy token is "
                        "'no-referrer-when-downgrade', which sends full URLs on same-scheme cross-origin requests."
                    ),
                    observed_headers=obs_tuple,
                    check_scope="presence+semantics",
                    reference=ref,
                )
            )
    return findings


def _eval_permissions_policy(observed: list[HeaderPair]) -> list[HeaderFinding]:
    header = "permissions-policy"
    ref = _SPEC_REFS[header]
    if not observed:
        return [
            HeaderFinding(
                rule_id="http-header-permissions-policy-missing",
                severity="low",
                confidence="high",
                header=header,
                message="Observation: Permissions-Policy header is absent.",
                observed_headers=(),
                check_scope="presence+semantics",
                reference=ref,
            )
        ]

    obs_tuple = tuple(observed)
    findings: list[HeaderFinding] = []
    if len(observed) > 1:
        findings.append(
            HeaderFinding(
                rule_id="http-header-permissions-policy-duplicate",
                severity="info",
                confidence="high",
                header=header,
                message=(
                    f"Observation: {len(observed)} Permissions-Policy headers observed; "
                    "multiple dictionary fields are merged per RFC 8941 §4.2.2."
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )

    malformed = [
        value for _, value in observed if not _is_valid_permissions_policy_value(value)
    ]
    if malformed:
        findings.append(
            HeaderFinding(
                rule_id="http-header-permissions-policy-invalid",
                severity="low",
                confidence="high",
                header=header,
                message=(
                    f"Observation: Permissions-Policy contains malformed dictionary value(s) "
                    f"{malformed!r}; expected RFC 8941 feature=(allowlist) entries."
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )
    return findings


def _parse_coop_value(raw: str) -> tuple[str | None, bool]:
    """Parse a COOP header value with optional `; report-to=...` structured parameter."""
    base, sep, param_part = raw.partition(";")
    token = base.strip().lower()
    if token not in _VALID_COOP_VALUES:
        return None, False
    if not sep:
        return token, True
    params = [p.strip() for p in param_part.split(";")]
    if not params or any(not p for p in params):
        return None, False
    for param in params:
        if not _COOP_REPORT_TO_RE.fullmatch(param):
            return None, False
    return token, True


def _eval_coop(observed: list[HeaderPair]) -> list[HeaderFinding]:
    header = "cross-origin-opener-policy"
    ref = _SPEC_REFS[header]
    if not observed:
        return [
            HeaderFinding(
                rule_id="http-header-coop-missing",
                severity="low",
                confidence="high",
                header=header,
                message="Observation: Cross-Origin-Opener-Policy header is absent.",
                observed_headers=(),
                check_scope="presence+semantics",
                reference=ref,
            )
        ]

    obs_tuple = tuple(observed)
    findings: list[HeaderFinding] = []
    if len(observed) > 1:
        findings.append(
            HeaderFinding(
                rule_id="http-header-coop-duplicate",
                severity="low",
                confidence="high",
                header=header,
                message=(
                    f"Observation: {len(observed)} Cross-Origin-Opener-Policy headers observed; "
                    "expected a single policy value."
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )

    parsed_tokens: list[str] = []
    invalid_values: list[str] = []
    for _, v in observed:
        token, valid = _parse_coop_value(v)
        if not valid or token is None:
            invalid_values.append(v)
        else:
            parsed_tokens.append(token)

    if invalid_values:
        findings.append(
            HeaderFinding(
                rule_id="http-header-coop-invalid",
                severity="medium",
                confidence="high",
                header=header,
                message=(
                    f"Observation: Cross-Origin-Opener-Policy contains unrecognized value(s) "
                    f"{invalid_values!r}."
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )
    elif parsed_tokens and all(token == "unsafe-none" for token in parsed_tokens):
        findings.append(
            HeaderFinding(
                rule_id="http-header-coop-weak",
                severity="info",
                confidence="high",
                header=header,
                message=(
                    "Observation: Cross-Origin-Opener-Policy is 'unsafe-none', "
                    "which does not isolate the browsing context group."
                ),
                observed_headers=obs_tuple,
                check_scope="presence+semantics",
                reference=ref,
            )
        )
    return findings


def evaluate_headers(capture: HttpResponseCapture) -> list[HeaderFinding]:
    """Evaluate all Slice 0 security headers on an HttpResponseCapture."""
    grouped = group_headers_ci(capture.headers)
    scheme = urlsplit(capture.url).scheme.lower()
    findings: list[HeaderFinding] = []
    findings.extend(_eval_csp(grouped.get("content-security-policy", [])))
    findings.extend(_eval_coop(grouped.get("cross-origin-opener-policy", [])))
    findings.extend(_eval_permissions_policy(grouped.get("permissions-policy", [])))
    findings.extend(_eval_referrer_policy(grouped.get("referrer-policy", [])))
    findings.extend(_eval_hsts(grouped.get("strict-transport-security", []), scheme))
    findings.extend(_eval_xcto(grouped.get("x-content-type-options", [])))
    findings.extend(_eval_xfo(grouped.get("x-frame-options", [])))
    return findings
