"""Structural W3C Content Security Policy Level 3 (CSP3) parser and evaluator.

Implements policy-list splitting, directive parsing, duplicate-directive detection
(first occurrence wins), and source-expression classification per W3C CSP Level 3:
https://www.w3.org/TR/CSP3/

All emitted findings are objective configuration observations, not vulnerability claims.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from http_posture.models import HeaderPair

CSP3_SPEC_URL = "https://www.w3.org/TR/CSP3/"
CSP3_REFS = {
    "policy_list": f"{CSP3_SPEC_URL}#parse-serialized-policy-list",
    "parse_policy": f"{CSP3_SPEC_URL}#parse-serialized-policy",
    "source_expressions": f"{CSP3_SPEC_URL}#grammardef-serialized-source-list",
    "script_src": f"{CSP3_SPEC_URL}#directive-script-src",
    "default_src": f"{CSP3_SPEC_URL}#directive-default-src",
    "object_src": f"{CSP3_SPEC_URL}#directive-object-src",
    "base_uri": f"{CSP3_SPEC_URL}#directive-base-uri",
    "frame_ancestors": f"{CSP3_SPEC_URL}#directive-frame-ancestors",
    "report_uri": f"{CSP3_SPEC_URL}#directive-report-uri",
    "report_to": f"{CSP3_SPEC_URL}#directive-report-to",
    "match_source_list": f"{CSP3_SPEC_URL}#match-element-to-source-list",
}

# Infra Standard ASCII whitespace: HTAB, LF, FF, CR, SP.
_ASCII_WS_RE = re.compile(r"[\t\n\f\r ]+")
_ASCII_WS_CHARS = "\t\n\f\r "

# CSP3 §2.2.1 directive-name = 1*( ALPHA / DIGIT / "-" )
_DIRECTIVE_NAME_RE = re.compile(r"\A[A-Za-z0-9-]+\Z")

# CSP3 §2.3.1 base64-value = 1*( ALPHA / DIGIT / "+" / "/" / "-" / "_" )*2( "=" )
_BASE64_VALUE_RE = re.compile(r"\A[A-Za-z0-9+/_-]+={0,2}\Z")

# CSP3 §2.3.1 scheme-source = scheme-part ":"
_SCHEME_SOURCE_RE = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]*):\Z")

# Unsupported hash algorithms commonly seen in misconfigured policies.
_UNSUPPORTED_HASH_RE = re.compile(
    r"\A'(?:md[245]|sha1|sha224|sha3-(?:256|384|512))-[^']*'\Z",
    re.IGNORECASE,
)

# CSP3 §2.3.1 host-source parts
_HOST_SCHEME_RE = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]*)://(.*)\Z")
_HOST_PART_RE = re.compile(
    r"\A(?:\*|\*\.[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)\Z"
)
_IPV6_HOST_RE = re.compile(r"\A\[[0-9A-Fa-f:.]+\]\Z")
_TRUSTED_TYPES_NAME_RE = re.compile(r"\A[A-Za-z0-9\-_#=/%@.]+\Z")
_PATH_PART_RE = re.compile(r"\A/[^\t\n\f\r ,;\"']*\Z")

KNOWN_KEYWORDS: frozenset[str] = frozenset(
    {
        "'self'",
        "'none'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "'strict-dynamic'",
        "'unsafe-hashes'",
        "'report-sample'",
        "'wasm-unsafe-eval'",
        "'unsafe-allow-redirects'",
    }
)

_UNQUOTED_KEYWORDS: frozenset[str] = frozenset(kw[1:-1] for kw in KNOWN_KEYWORDS)

_DANGEROUS_SCRIPT_SCHEMES: frozenset[str] = frozenset(
    {"data", "blob", "http", "filesystem"}
)

_NO_VALUE_DIRECTIVES: frozenset[str] = frozenset(
    {"upgrade-insecure-requests", "block-all-mixed-content"}
)

_SCRIPT_EXPLICIT_DIRECTIVES: tuple[str, ...] = ("script-src-elem", "script-src-attr")


def _ascii_lower(text: str) -> str:
    """ASCII-only lowercase per W3C Infra Standard / CSP3."""
    return text.translate(_ASCII_LOWER_TABLE)


_ASCII_LOWER_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)


def _strip_ascii_ws(text: str) -> str:
    return text.strip(_ASCII_WS_CHARS)


def _split_ascii_ws(text: str) -> list[str]:
    stripped = _strip_ascii_ws(text)
    if not stripped:
        return []
    return _ASCII_WS_RE.split(stripped)


@dataclass(frozen=True)
class ParsedDirective:
    """Single parsed CSP3 directive with classified tokens."""

    name: str
    raw: str
    sources: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "raw": self.raw,
            "sources": [dict(src) for src in self.sources],
        }


@dataclass(frozen=True)
class DuplicateDirective:
    """Duplicate CSP3 directive ignored in favor of the first occurrence."""

    name: str
    raw: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "raw": self.raw,
        }


@dataclass(frozen=True)
class ParsedCspPolicy:
    """Single parsed CSP3 policy from one header value or comma-separated segment."""

    header: str
    index: int
    report_only: bool
    raw: str
    directives: tuple[ParsedDirective, ...]
    duplicate_directives: tuple[DuplicateDirective, ...]
    source_header: HeaderPair

    def directive_map(self) -> dict[str, ParsedDirective]:
        return {d.name: d for d in self.directives}

    def to_tree(self) -> dict[str, Any]:
        return {
            "directives": [d.to_dict() for d in self.directives],
            "duplicate_directives": [d.to_dict() for d in self.duplicate_directives],
            "header": self.header,
            "index": self.index,
            "raw": self.raw,
            "report_only": self.report_only,
        }


def _parse_host_source(token: str) -> dict[str, Any] | None:
    """Parse a CSP3 host-source expression; return dict or None if malformed."""
    rest = token
    scheme: str | None = None
    scheme_match = _HOST_SCHEME_RE.fullmatch(rest)
    if scheme_match:
        scheme = _ascii_lower(scheme_match.group(1))
        rest = scheme_match.group(2)
    elif "://" in rest:
        return {"kind": "invalid", "raw": token, "reason": "malformed-scheme"}

    if not rest:
        return {"kind": "invalid", "raw": token, "reason": "malformed-host"}

    path: str | None = None
    slash_idx = rest.find("/")
    if slash_idx != -1:
        path = rest[slash_idx:]
        rest = rest[:slash_idx]
        if not _PATH_PART_RE.fullmatch(path):
            return {"kind": "invalid", "raw": token, "reason": "malformed-path"}

    port: str | None = None
    host_raw: str
    if rest.startswith("["):
        close_idx = rest.find("]")
        if close_idx == -1:
            return {"kind": "invalid", "raw": token, "reason": "malformed-host"}
        host_raw = rest[: close_idx + 1]
        after_host = rest[close_idx + 1 :]
        if not _IPV6_HOST_RE.fullmatch(host_raw):
            return {"kind": "invalid", "raw": token, "reason": "malformed-host"}
        if after_host:
            if not after_host.startswith(":"):
                return {"kind": "invalid", "raw": token, "reason": "malformed-host"}
            port = after_host[1:]
    else:
        if ":" in rest:
            host_raw, _, port = rest.partition(":")
            if ":" in port:
                return {"kind": "invalid", "raw": token, "reason": "malformed-port"}
        else:
            host_raw = rest

        if not host_raw:
            return {"kind": "invalid", "raw": token, "reason": "malformed-host"}
        if not _HOST_PART_RE.fullmatch(host_raw):
            return {"kind": "invalid", "raw": token, "reason": "malformed-host"}

    if port is not None:
        if port == "*":
            pass
        elif port.isascii() and port.isdigit() and 1 <= int(port) <= 65535:
            pass
        else:
            return {"kind": "invalid", "raw": token, "reason": "malformed-port"}

    host_lower = _ascii_lower(host_raw)
    result: dict[str, Any] = {
        "kind": "host",
        "raw": token,
        "scheme": scheme,
        "host": host_lower,
        "port": port,
        "path": path,
        "wildcard_subdomain": host_lower.startswith("*."),
    }
    return result


def classify_source_expression(
    token: str, *, directive_name: str = "default-src"
) -> dict[str, Any]:
    """Classify a single whitespace-delimited CSP3 directive token."""
    if directive_name == "report-uri":
        return {"kind": "uri", "raw": token}
    if directive_name in ("report-to", "sandbox", "plugin-types"):
        return {"kind": "token", "raw": token}
    if directive_name in _NO_VALUE_DIRECTIVES:
        return {"kind": "invalid", "raw": token, "reason": "unexpected-value"}

    lower = _ascii_lower(token)

    if directive_name == "require-trusted-types-for":
        if lower == "'script'":
            return {"kind": "keyword", "raw": token, "value": "'script'"}
        return {"kind": "invalid", "raw": token, "reason": "invalid-trusted-types-sink"}

    if directive_name == "trusted-types":
        if lower in ("'allow-duplicates'", "'none'"):
            return {"kind": "keyword", "raw": token, "value": lower}
        if token == "*":
            return {"kind": "wildcard", "raw": token}
        if _TRUSTED_TYPES_NAME_RE.fullmatch(token):
            return {"kind": "token", "raw": token}
        return {
            "kind": "invalid",
            "raw": token,
            "reason": "malformed-trusted-types-policy",
        }

    # Standard source-list classification (CSP3 §2.3.1).
    if token == "*":
        return {"kind": "wildcard", "raw": token}

    if token.startswith("'"):
        if not token.endswith("'") or len(token) < 2:
            return {"kind": "invalid", "raw": token, "reason": "unclosed-quote"}
        if lower in KNOWN_KEYWORDS:
            return {"kind": "keyword", "raw": token, "value": lower}
        if lower.startswith("'nonce-"):
            nonce_value = token[len("'nonce-") : -1]
            if _BASE64_VALUE_RE.fullmatch(nonce_value):
                return {"kind": "nonce", "raw": token, "value": nonce_value}
            return {"kind": "invalid", "raw": token, "reason": "malformed-nonce"}
        if lower.startswith(("'sha256-", "'sha384-", "'sha512-")):
            alg, _, hash_value = token[1:-1].partition("-")
            if _BASE64_VALUE_RE.fullmatch(hash_value):
                return {
                    "kind": "hash",
                    "raw": token,
                    "algorithm": _ascii_lower(alg),
                    "value": hash_value,
                }
            return {"kind": "invalid", "raw": token, "reason": "malformed-hash"}
        if _UNSUPPORTED_HASH_RE.fullmatch(token):
            return {
                "kind": "invalid",
                "raw": token,
                "reason": "unsupported-hash-algorithm",
            }
        return {"kind": "invalid", "raw": token, "reason": "unknown-keyword"}

    if lower in _UNQUOTED_KEYWORDS:
        return {"kind": "invalid", "raw": token, "reason": "unquoted-keyword"}

    scheme_match = _SCHEME_SOURCE_RE.fullmatch(token)
    if scheme_match:
        return {
            "kind": "scheme",
            "raw": token,
            "scheme": _ascii_lower(scheme_match.group(1)),
        }

    if "'" in token:
        return {"kind": "invalid", "raw": token, "reason": "malformed-source"}

    host_src = _parse_host_source(token)
    if host_src is not None:
        return host_src
    return {"kind": "invalid", "raw": token, "reason": "malformed-source"}


def parse_csp(
    value: str,
    *,
    header: str = "content-security-policy",
    report_only: bool = False,
    start_index: int = 0,
    source_header: HeaderPair | None = None,
) -> list[ParsedCspPolicy]:
    """Parse a serialized CSP3 policy list (comma-separated policies) into structured trees.

    Per W3C CSP3 §3.1, comma-separated policies are independent and empty policies are skipped.
    Per W3C CSP3 §2.2.2, directives are split on ';', directive names are ASCII-lowercased,
    empty directives are ignored, and duplicate directives are ignored (first occurrence wins).
    """
    src_pair = source_header if source_header is not None else (header, value)
    policies: list[ParsedCspPolicy] = []
    next_index = start_index

    for segment in value.split(","):
        raw_policy = _strip_ascii_ws(segment)
        if not raw_policy:
            continue

        seen_names: set[str] = set()
        directives: list[ParsedDirective] = []
        duplicates: list[DuplicateDirective] = []

        for token in raw_policy.split(";"):
            raw_directive = _strip_ascii_ws(token)
            if not raw_directive:
                continue

            parts = _split_ascii_ws(raw_directive)
            name = _ascii_lower(parts[0])
            value_tokens = parts[1:]

            if name in seen_names:
                duplicates.append(DuplicateDirective(name=name, raw=raw_directive))
                continue
            seen_names.add(name)

            if not _DIRECTIVE_NAME_RE.fullmatch(name):
                sources: tuple[dict[str, Any], ...] = (
                    {
                        "kind": "invalid",
                        "raw": parts[0],
                        "reason": "malformed-directive-name",
                    },
                )
            else:
                sources = tuple(
                    classify_source_expression(tok, directive_name=name)
                    for tok in value_tokens
                )

            directives.append(
                ParsedDirective(name=name, raw=raw_directive, sources=sources)
            )

        if not directives:
            continue

        policies.append(
            ParsedCspPolicy(
                header=_ascii_lower(header),
                index=next_index,
                report_only=report_only,
                raw=raw_policy,
                directives=tuple(directives),
                duplicate_directives=tuple(duplicates),
                source_header=src_pair,
            )
        )
        next_index += 1

    return policies


def parse_csp_headers(
    enforcing_headers: list[HeaderPair],
    report_only_headers: list[HeaderPair] | None = None,
) -> tuple[list[ParsedCspPolicy], list[ParsedCspPolicy]]:
    """Parse all enforcing and report-only CSP headers in order."""
    enforcing_policies: list[ParsedCspPolicy] = []
    idx = 0
    for name, value in enforcing_headers:
        parsed = parse_csp(
            value,
            header="content-security-policy",
            report_only=False,
            start_index=idx,
            source_header=(name, value),
        )
        enforcing_policies.extend(parsed)
        idx += len(parsed)

    ro_policies: list[ParsedCspPolicy] = []
    ro_idx = 0
    for name, value in report_only_headers or []:
        parsed = parse_csp(
            value,
            header="content-security-policy-report-only",
            report_only=True,
            start_index=ro_idx,
            source_header=(name, value),
        )
        ro_policies.extend(parsed)
        ro_idx += len(parsed)

    return enforcing_policies, ro_policies


def _is_effectively_none(directive: ParsedDirective) -> bool:
    """Return True when a directive allows no sources ('none' or empty source list)."""
    valid_sources = [s for s in directive.sources if s["kind"] != "invalid"]
    if not directive.sources:
        return True
    if not valid_sources:
        return False
    return all(s["kind"] == "keyword" and s["value"] == "'none'" for s in valid_sources)


def _has_keyword(directive: ParsedDirective, keyword: str) -> bool:
    return any(
        s["kind"] == "keyword" and s["value"] == keyword for s in directive.sources
    )


def _has_valid_nonce_or_hash(directive: ParsedDirective) -> bool:
    return any(s["kind"] in ("nonce", "hash") for s in directive.sources)


def _policy_prefix(policy: ParsedCspPolicy) -> str:
    if policy.report_only:
        return f"Observation (report-only policy #{policy.index}, non-enforcing): "
    return f"Observation (CSP policy #{policy.index}): "


def _finding_severity(default: str, policy: ParsedCspPolicy) -> str:
    return "info" if policy.report_only else default


def evaluate_csp_policy(policy: ParsedCspPolicy) -> list[dict[str, Any]]:
    """Evaluate a single parsed CSP3 policy and return structured finding specs."""
    findings: list[dict[str, Any]] = []
    dmap = policy.directive_map()
    tree = policy.to_tree()
    prefix = _policy_prefix(policy)
    obs = (policy.source_header,)

    def add(
        *,
        rule_id: str,
        severity: str,
        message: str,
        reference: str,
        directive: str | None = None,
        tokens: list[str] | None = None,
        occurrence_index: int | None = None,
    ) -> None:
        context: dict[str, Any] = {
            "policy_index": policy.index,
            "report_only": policy.report_only,
        }
        if directive is not None:
            context["directive"] = directive
        if tokens is not None:
            context["tokens"] = sorted(tokens)
        if occurrence_index is not None:
            context["occurrence_index"] = occurrence_index
        findings.append(
            {
                "rule_id": rule_id,
                "severity": _finding_severity(severity, policy),
                "confidence": "high",
                "header": policy.header,
                "message": f"{prefix}{message}",
                "observed_headers": obs,
                "check_scope": "csp3-structural",
                "reference": reference,
                "csp_tree": tree,
                "report_only": policy.report_only,
                "evidence_context": context,
            }
        )

    # 1. Duplicate directives ignored per CSP3 §2.2.2 (first occurrence wins).
    for occurrence_idx, dup in enumerate(policy.duplicate_directives, start=1):
        add(
            rule_id="http-csp-duplicate-directive",
            severity="low",
            directive=dup.name,
            tokens=[dup.raw],
            occurrence_index=occurrence_idx,
            message=(
                f"Duplicate directive '{dup.name}' ({dup.raw!r}) ignored; "
                "per W3C CSP3 §2.2.2 only the first occurrence of a directive name takes effect."
            ),
            reference=CSP3_REFS["parse_policy"],
        )

    # 2. Invalid / unquoted / malformed source expressions across all directives.
    for directive in policy.directives:
        invalid_sources = [s for s in directive.sources if s["kind"] == "invalid"]
        if invalid_sources:
            bad_tokens = [f"{s['raw']} ({s['reason']})" for s in invalid_sources]
            has_unquoted = any(
                s["reason"] == "unquoted-keyword" for s in invalid_sources
            )
            hint = (
                " CSP keywords must be wrapped in single quotes (e.g. 'self', 'unsafe-inline')."
                if has_unquoted
                else ""
            )
            add(
                rule_id="http-csp-invalid-source",
                severity="medium",
                directive=directive.name,
                tokens=[s["raw"] for s in invalid_sources],
                message=(
                    f"Directive '{directive.name}' contains malformed or unrecognized "
                    f"expression(s): {', '.join(bad_tokens)}.{hint}"
                ),
                reference=CSP3_REFS["source_expressions"],
            )

    # 3. Effective script-src (or default-src fallback) + explicit script-src-elem/attr.
    script_directive = dmap.get("script-src") or dmap.get("default-src")
    if script_directive is None:
        add(
            rule_id="http-csp-script-src-missing",
            severity="medium",
            directive="script-src",
            message=(
                "Neither 'script-src' nor 'default-src' is set, leaving script "
                "execution unrestricted by this policy."
            ),
            reference=CSP3_REFS["script_src"],
        )
    else:
        _evaluate_script_directive(
            script_directive, add, is_fallback=(script_directive.name == "default-src")
        )

    for explicit_name in _SCRIPT_EXPLICIT_DIRECTIVES:
        explicit_dir = dmap.get(explicit_name)
        if explicit_dir is not None:
            _evaluate_script_directive(explicit_dir, add, is_fallback=False)

    # 4. object-src (falls back to default-src) must effectively be 'none'.
    object_directive = dmap.get("object-src") or dmap.get("default-src")
    if object_directive is None:
        add(
            rule_id="http-csp-object-src-missing",
            severity="medium",
            directive="object-src",
            message=(
                "Neither 'object-src' nor 'default-src' is set; consider setting "
                "object-src 'none' to restrict plugin/embed resources."
            ),
            reference=CSP3_REFS["object_src"],
        )
    elif not _is_effectively_none(object_directive):
        via = (
            " (via default-src fallback)"
            if object_directive.name == "default-src"
            else ""
        )
        add(
            rule_id="http-csp-object-src-not-none",
            severity="medium",
            directive=object_directive.name,
            message=(
                f"Effective 'object-src'{via} is not 'none' "
                f"({object_directive.raw!r}); consider setting object-src 'none'."
            ),
            reference=CSP3_REFS["object_src"],
        )

    # 5. base-uri unset (does NOT fall back to default-src per CSP3 §6.3.1).
    if "base-uri" not in dmap:
        add(
            rule_id="http-csp-base-uri-missing",
            severity="low",
            directive="base-uri",
            message=(
                "Directive 'base-uri' is unset (it does not fall back to default-src "
                "per W3C CSP3 §6.3.1); restricting base-uri mitigates base-tag injection."
            ),
            reference=CSP3_REFS["base_uri"],
        )

    # 6. frame-ancestors unset (does NOT fall back to default-src per CSP3 §6.5.1).
    if "frame-ancestors" not in dmap:
        add(
            rule_id="http-csp-frame-ancestors-missing",
            severity="low",
            directive="frame-ancestors",
            message=(
                "Directive 'frame-ancestors' is unset (it does not fall back to "
                "default-src per W3C CSP3 §6.5.1)."
            ),
            reference=CSP3_REFS["frame_ancestors"],
        )

    # 7. report-uri (deprecated) vs report-to.
    if "report-uri" in dmap:
        if "report-to" in dmap:
            add(
                rule_id="http-csp-report-uri-deprecated",
                severity="info",
                directive="report-uri",
                message=(
                    "Directive 'report-uri' is deprecated in W3C CSP3 §6.4.1; "
                    "'report-to' is also present and supersedes it in supporting browsers."
                ),
                reference=CSP3_REFS["report_uri"],
            )
        else:
            add(
                rule_id="http-csp-report-uri-deprecated",
                severity="info",
                directive="report-uri",
                message=(
                    "Directive 'report-uri' is deprecated in W3C CSP3 §6.4.1 "
                    "in favor of 'report-to' (Reporting API)."
                ),
                reference=CSP3_REFS["report_uri"],
            )

    return findings


def _evaluate_script_directive(
    directive: ParsedDirective,
    add: Any,
    *,
    is_fallback: bool,
) -> None:
    """Evaluate a script-controlling directive with accurate CSP3 §6.7.2.3 semantics."""
    via = " (via default-src fallback)" if is_fallback else ""
    label = f"'{directive.name}'{via}"
    has_strict_dynamic = _has_keyword(directive, "'strict-dynamic'")
    has_nonce_or_hash = _has_valid_nonce_or_hash(directive)
    unsafe_inline_overridden = has_strict_dynamic or has_nonce_or_hash

    if _has_keyword(directive, "'unsafe-inline'"):
        if unsafe_inline_overridden:
            reasons: list[str] = []
            if has_strict_dynamic:
                reasons.append("'strict-dynamic'")
            if has_nonce_or_hash:
                reasons.append("a valid nonce/hash source")
            add(
                rule_id="http-csp-script-src-unsafe-inline-ignored",
                severity="info",
                directive=directive.name,
                tokens=["'unsafe-inline'"],
                message=(
                    f"Directive {label} includes 'unsafe-inline', which is ignored by "
                    f"CSP3-compliant browsers per W3C CSP3 §6.7.2.3 because {' and '.join(reasons)} "
                    "is present (retains effect only as a legacy CSP1/CSP2 fallback)."
                ),
                reference=CSP3_REFS["match_source_list"],
            )
        else:
            add(
                rule_id="http-csp-script-src-unsafe-inline",
                severity="high",
                directive=directive.name,
                tokens=["'unsafe-inline'"],
                message=(
                    f"Directive {label} allows 'unsafe-inline' without a valid nonce, "
                    "hash, or 'strict-dynamic', permitting inline script execution."
                ),
                reference=CSP3_REFS["match_source_list"],
            )

    if _has_keyword(directive, "'unsafe-eval'"):
        add(
            rule_id="http-csp-script-src-unsafe-eval",
            severity="medium",
            directive=directive.name,
            tokens=["'unsafe-eval'"],
            message=(
                f"Directive {label} allows 'unsafe-eval', permitting dynamic code "
                "evaluation (e.g. eval(), new Function())."
            ),
            reference=CSP3_REFS["script_src"],
        )

    # Wildcard '*' (bare or host wildcard like https://*).
    wildcards = [
        s["raw"]
        for s in directive.sources
        if s["kind"] == "wildcard" or (s["kind"] == "host" and s["host"] == "*")
    ]
    if wildcards:
        sd_note = (
            " Note: 'strict-dynamic' causes CSP3 browsers to ignore allowlist wildcards."
            if has_strict_dynamic
            else ""
        )
        add(
            rule_id="http-csp-script-src-wildcard",
            severity="info" if has_strict_dynamic else "high",
            directive=directive.name,
            tokens=wildcards,
            message=(
                f"Directive {label} includes wildcard source(s) {', '.join(wildcards)}.{sd_note}"
            ),
            reference=CSP3_REFS["source_expressions"],
        )

    # Wildcard subdomains (*.example.com).
    wildcard_subs = [
        s["raw"]
        for s in directive.sources
        if s["kind"] == "host" and s["wildcard_subdomain"]
    ]
    if wildcard_subs:
        sd_note = (
            " Note: 'strict-dynamic' causes CSP3 browsers to ignore host allowlist entries."
            if has_strict_dynamic
            else ""
        )
        add(
            rule_id="http-csp-script-src-wildcard-subdomain",
            severity="info" if has_strict_dynamic else "medium",
            directive=directive.name,
            tokens=wildcard_subs,
            message=(
                f"Directive {label} allows wildcard subdomain host source(s) "
                f"{', '.join(wildcard_subs)}.{sd_note}"
            ),
            reference=CSP3_REFS["source_expressions"],
        )

    if has_strict_dynamic and not has_nonce_or_hash:
        add(
            rule_id="http-csp-script-src-strict-dynamic-no-root",
            severity="medium",
            directive=directive.name,
            tokens=["'strict-dynamic'"],
            message=(
                f"Directive {label} specifies 'strict-dynamic' without a valid "
                "nonce or hash source; CSP3 browsers ignore host/scheme allowlists "
                "and 'unsafe-inline', leaving no trusted root scripts."
            ),
            reference=CSP3_REFS["match_source_list"],
        )

    # Dangerous schemes (data:, blob:, http:, filesystem:, or http:// host sources).
    dangerous = [
        s["raw"]
        for s in directive.sources
        if (s["kind"] == "scheme" and s["scheme"] in _DANGEROUS_SCRIPT_SCHEMES)
        or (s["kind"] == "host" and s["scheme"] == "http")
    ]
    if dangerous:
        sd_note = (
            " Note: 'strict-dynamic' causes CSP3 browsers to ignore scheme/host allowlist entries."
            if has_strict_dynamic
            else ""
        )
        add(
            rule_id="http-csp-script-src-dangerous-scheme",
            severity="info" if has_strict_dynamic else "high",
            directive=directive.name,
            tokens=dangerous,
            message=(
                f"Directive {label} permits permissive/insecure scheme source(s) "
                f"{', '.join(dangerous)}.{sd_note}"
            ),
            reference=CSP3_REFS["source_expressions"],
        )

    # Bare https: scheme source allows scripts from any HTTPS origin.
    broad_https = [
        s["raw"]
        for s in directive.sources
        if s["kind"] == "scheme" and s["scheme"] == "https"
    ]
    if broad_https:
        sd_note = (
            " Note: 'strict-dynamic' causes CSP3 browsers to ignore scheme allowlist entries."
            if has_strict_dynamic
            else ""
        )
        add(
            rule_id="http-csp-script-src-broad-scheme",
            severity="info" if has_strict_dynamic else "high",
            directive=directive.name,
            tokens=broad_https,
            message=(
                f"Directive {label} permits bare scheme source(s) "
                f"{', '.join(broad_https)}, allowing scripts from any HTTPS origin.{sd_note}"
            ),
            reference=CSP3_REFS["source_expressions"],
        )
