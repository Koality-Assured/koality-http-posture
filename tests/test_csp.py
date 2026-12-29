"""Tests for Slice 1 structural W3C CSP Level 3 parser and evaluator."""

from __future__ import annotations

from pathlib import Path

import pytest

from http_posture.csp import (
    classify_source_expression,
    evaluate_csp_policy,
    parse_csp,
)
from http_posture.envelope import grade_capture, serialize_envelope, validate_envelope
from http_posture.models import HttpResponseCapture, load_capture_file

FIXTURES = Path(__file__).parent / "fixtures"
STRICT_BASE_HEADERS = (
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
)


def _capture_with_csp(*csp_headers: tuple[str, str]) -> HttpResponseCapture:
    return HttpResponseCapture(
        url="https://example.invalid/app",
        status=200,
        headers=csp_headers + STRICT_BASE_HEADERS,
    )


def _rules_for_policy(value: str, *, report_only: bool = False) -> dict[str, str]:
    header = (
        "content-security-policy-report-only"
        if report_only
        else "content-security-policy"
    )
    policies = parse_csp(value, header=header, report_only=report_only)
    assert len(policies) == 1
    return {f["rule_id"]: f["severity"] for f in evaluate_csp_policy(policies[0])}


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("'self'", {"kind": "keyword", "raw": "'self'", "value": "'self'"}),
        ("'NONE'", {"kind": "keyword", "raw": "'NONE'", "value": "'none'"}),
        (
            "'unsafe-inline'",
            {"kind": "keyword", "raw": "'unsafe-inline'", "value": "'unsafe-inline'"},
        ),
        (
            "'unsafe-eval'",
            {"kind": "keyword", "raw": "'unsafe-eval'", "value": "'unsafe-eval'"},
        ),
        (
            "'strict-dynamic'",
            {"kind": "keyword", "raw": "'strict-dynamic'", "value": "'strict-dynamic'"},
        ),
        (
            "'unsafe-hashes'",
            {"kind": "keyword", "raw": "'unsafe-hashes'", "value": "'unsafe-hashes'"},
        ),
        (
            "'report-sample'",
            {"kind": "keyword", "raw": "'report-sample'", "value": "'report-sample'"},
        ),
        (
            "'wasm-unsafe-eval'",
            {
                "kind": "keyword",
                "raw": "'wasm-unsafe-eval'",
                "value": "'wasm-unsafe-eval'",
            },
        ),
        (
            "'nonce-rAnd0m+/_-=='",
            {"kind": "nonce", "raw": "'nonce-rAnd0m+/_-=='", "value": "rAnd0m+/_-=="},
        ),
        (
            "'sha256-AbCd01+/='",
            {
                "kind": "hash",
                "raw": "'sha256-AbCd01+/='",
                "algorithm": "sha256",
                "value": "AbCd01+/=",
            },
        ),
        (
            "'SHA384-XyZ9=='",
            {
                "kind": "hash",
                "raw": "'SHA384-XyZ9=='",
                "algorithm": "sha384",
                "value": "XyZ9==",
            },
        ),
        (
            "'sha512-0123abcd'",
            {
                "kind": "hash",
                "raw": "'sha512-0123abcd'",
                "algorithm": "sha512",
                "value": "0123abcd",
            },
        ),
        ("*", {"kind": "wildcard", "raw": "*"}),
        ("data:", {"kind": "scheme", "raw": "data:", "scheme": "data"}),
        ("BLOB:", {"kind": "scheme", "raw": "BLOB:", "scheme": "blob"}),
        ("http:", {"kind": "scheme", "raw": "http:", "scheme": "http"}),
        ("https:", {"kind": "scheme", "raw": "https:", "scheme": "https"}),
        (
            "https://*.CDN.example.invalid:8443/js/app.js",
            {
                "kind": "host",
                "raw": "https://*.CDN.example.invalid:8443/js/app.js",
                "scheme": "https",
                "host": "*.cdn.example.invalid",
                "port": "8443",
                "path": "/js/app.js",
                "wildcard_subdomain": True,
            },
        ),
        (
            "https://example.invalid:*/a%3Bb%2Cc.js",
            {
                "kind": "host",
                "raw": "https://example.invalid:*/a%3Bb%2Cc.js",
                "scheme": "https",
                "host": "example.invalid",
                "port": "*",
                "path": "/a%3Bb%2Cc.js",
                "wildcard_subdomain": False,
            },
        ),
        (
            "https://[::1]:8443/api",
            {
                "kind": "host",
                "raw": "https://[::1]:8443/api",
                "scheme": "https",
                "host": "[::1]",
                "port": "8443",
                "path": "/api",
                "wildcard_subdomain": False,
            },
        ),
    ],
)
def test_classify_valid_source_expressions(token: str, expected: dict) -> None:
    assert classify_source_expression(token) == expected


@pytest.mark.parametrize(
    ("token", "reason"),
    [
        ("self", "unquoted-keyword"),
        ("none", "unquoted-keyword"),
        ("unsafe-inline", "unquoted-keyword"),
        ("unsafe-eval", "unquoted-keyword"),
        ("strict-dynamic", "unquoted-keyword"),
        ("'self", "unclosed-quote"),
        ("'unknown-kw'", "unknown-keyword"),
        ("'nonce-'", "malformed-nonce"),
        ("'nonce-abc=def'", "malformed-nonce"),
        ("'nonce-bad!char'", "malformed-nonce"),
        ("'sha256-'", "malformed-hash"),
        ("'sha256-not valid'", "malformed-hash"),
        ("'sha1-abc='", "unsupported-hash-algorithm"),
        ("https://example.invalid:99999", "malformed-port"),
        ("https://example.invalid:0", "malformed-port"),
        ("https://example.invalid:abc", "malformed-port"),
        ("https://example.invalid:\u0661\u0662", "malformed-port"),
        ("https://*.*.example.invalid", "malformed-host"),
        ("https://example..invalid", "malformed-host"),
        ("https://", "malformed-host"),
    ],
)
def test_classify_invalid_source_expressions(token: str, reason: str) -> None:
    result = classify_source_expression(token)
    assert result["kind"] == "invalid"
    assert result["reason"] == reason


def test_ascii_only_lowercasing_does_not_fold_kelvin_sign() -> None:
    # Kelvin sign (U+212A) must not fold to ASCII 'k' in directive or token names.
    policies = parse_csp("SCRIPT-SRC 'SELF'; \u212a-dir 'self'")
    assert len(policies) == 1
    dmap = policies[0].directive_map()
    assert "script-src" in dmap
    assert "\u212a-dir" in dmap
    assert dmap["\u212a-dir"].sources[0]["reason"] == "malformed-directive-name"


def test_multi_policy_comma_splitting_and_empty_segments() -> None:
    policies = parse_csp(
        " , ; , default-src 'self' ; ; , script-src 'none' ; object-src 'none' , "
    )
    assert len(policies) == 2
    assert policies[0].index == 0
    assert [d.name for d in policies[0].directives] == ["default-src"]
    assert policies[1].index == 1
    assert [d.name for d in policies[1].directives] == ["script-src", "object-src"]


def test_duplicate_directive_first_occurrence_wins_counterexample() -> None:
    # Substring matchers see "'unsafe-inline'" and report high risk, even though CSP3 ignores
    # the second 'script-src' directive per §2.2.2.
    rules = _rules_for_policy(
        "default-src 'self'; script-src 'self'; script-src 'unsafe-inline'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    )
    assert rules == {"http-csp-duplicate-directive": "low"}
    assert "http-csp-script-src-unsafe-inline" not in rules


def test_unsafe_inline_overridden_by_strict_dynamic_nonce_or_hash() -> None:
    base = "; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

    for suffix in ("'strict-dynamic'", "'nonce-abc123'", "'sha256-AbCd01+/='"):
        rules = _rules_for_policy(f"script-src 'unsafe-inline' {suffix}{base}")
        assert rules["http-csp-script-src-unsafe-inline-ignored"] == "info"
        assert "http-csp-script-src-unsafe-inline" not in rules

    # An invalid nonce MUST NOT override 'unsafe-inline'.
    bad_nonce = _rules_for_policy(f"script-src 'unsafe-inline' 'nonce-!!!'{base}")
    assert bad_nonce["http-csp-script-src-unsafe-inline"] == "high"
    assert bad_nonce["http-csp-invalid-source"] == "medium"

    # 'strict-dynamic' without a valid nonce or hash leaves no trusted root scripts.
    no_root = _rules_for_policy(
        f"script-src 'strict-dynamic' https://cdn.example.invalid{base}"
    )
    assert no_root["http-csp-script-src-strict-dynamic-no-root"] == "medium"
    with_root = _rules_for_policy(
        f"script-src 'strict-dynamic' 'nonce-abc123' https://cdn.example.invalid{base}"
    )
    assert "http-csp-script-src-strict-dynamic-no-root" not in with_root


def test_bare_https_scheme_flagged_and_downgraded_with_strict_dynamic() -> None:
    base = "; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

    plain = _rules_for_policy(f"script-src https:{base}")
    assert plain["http-csp-script-src-broad-scheme"] == "high"

    with_sd = _rules_for_policy(
        f"script-src 'nonce-abc123' 'strict-dynamic' https:{base}"
    )
    assert with_sd["http-csp-script-src-broad-scheme"] == "info"


def test_script_src_and_default_src_findings() -> None:
    # Neither script-src nor default-src set.
    missing = _rules_for_policy(
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    )
    assert missing == {"http-csp-script-src-missing": "medium"}

    # default-src fallback with wildcard, wildcard subdomain, unsafe-eval, dangerous schemes.
    fallback = _rules_for_policy(
        "default-src 'unsafe-inline' 'unsafe-eval' * https://*.example.invalid data: blob: http:; "
        "base-uri 'none'; frame-ancestors 'none'"
    )
    assert fallback == {
        "http-csp-script-src-unsafe-inline": "high",
        "http-csp-script-src-unsafe-eval": "medium",
        "http-csp-script-src-wildcard": "high",
        "http-csp-script-src-wildcard-subdomain": "medium",
        "http-csp-script-src-dangerous-scheme": "high",
        "http-csp-object-src-not-none": "medium",
    }

    # Explicit script-src overrides default-src so default-src 'unsafe-inline' is not blamed on scripts.
    overridden = _rules_for_policy(
        "default-src 'unsafe-inline'; script-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    )
    assert overridden == {}


def test_object_src_base_uri_frame_ancestors_and_reporting() -> None:
    # Missing object-src, base-uri, frame-ancestors.
    rules = _rules_for_policy("script-src 'self'")
    assert rules == {
        "http-csp-object-src-missing": "medium",
        "http-csp-base-uri-missing": "low",
        "http-csp-frame-ancestors-missing": "low",
    }

    # object-src 'none' combined with another valid source is NOT effectively 'none'.
    mixed_obj = _rules_for_policy(
        "script-src 'self'; object-src 'none' https://cdn.example.invalid; "
        "base-uri 'none'; frame-ancestors 'none'"
    )
    assert mixed_obj == {"http-csp-object-src-not-none": "medium"}

    # report-uri triggers info finding with or without report-to; report-to alone passes.
    rep_uri = _rules_for_policy(
        "default-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; report-uri /csp-report"
    )
    assert rep_uri == {"http-csp-report-uri-deprecated": "info"}

    rep_to = _rules_for_policy(
        "default-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; report-to csp-endpoint"
    )
    assert rep_to == {}

    both = parse_csp(
        "default-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; report-uri /csp%3Breport; report-to csp-endpoint"
    )
    findings = evaluate_csp_policy(both[0])
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "http-csp-report-uri-deprecated"
    assert "supersedes it" in findings[0]["message"]


def test_empty_and_separator_only_csp_headers_emit_malformed() -> None:
    capture = _capture_with_csp(("Content-Security-Policy", " , ; , "))
    envelope = grade_capture(capture)
    rules = {f["rule_id"] for f in envelope["findings"]}
    assert rules == {"http-header-csp-malformed"}
    assert envelope["ext_http_csp_policies"] == []


def test_report_only_header_sets_flag_downgrades_severity_and_keeps_missing_enforcing() -> (
    None
):
    capture = _capture_with_csp(
        ("Content-Security-Policy-Report-Only", "script-src 'unsafe-inline' *")
    )
    envelope = grade_capture(capture)
    assert validate_envelope(envelope) == []
    assert len(envelope["ext_http_csp_policies"]) == 1
    assert envelope["ext_http_csp_policies"][0]["report_only"] is True

    by_header: dict[str, list[dict]] = {}
    for f in envelope["findings"]:
        by_header.setdefault(f["ext_http_header"], []).append(f)

    assert [f["rule_id"] for f in by_header["content-security-policy"]] == [
        "http-header-csp-missing"
    ]
    ro_findings = by_header["content-security-policy-report-only"]
    assert len(ro_findings) >= 4
    for f in ro_findings:
        assert f["ext_http_report_only"] is True
        assert f["severity"] == "info"
        assert "ext_http_csp_tree" in f


def test_complex_fixture_unique_finding_ids_trees_and_byte_determinism() -> None:
    capture = load_capture_file(FIXTURES / "csp_complex.json")
    env1 = grade_capture(capture)
    env2 = grade_capture(capture)
    assert validate_envelope(env1) == []
    assert serialize_envelope(env1) == serialize_envelope(env2)

    # 2 enforcing comma-separated policies + 1 report-only policy.
    assert len(env1["ext_http_csp_policies"]) == 3
    assert [p["report_only"] for p in env1["ext_http_csp_policies"]] == [
        False,
        False,
        True,
    ]

    # Every finding ID must be unique (no collisions across multi-policy / duplicates).
    ids = [f["finding_id"] for f in env1["findings"]]
    assert len(ids) == len(set(ids))

    # Every structural CSP finding attaches ext_http_csp_tree and ext_http_report_only.
    assert len(env1["findings"]) > 0
    for f in env1["findings"]:
        assert f["ext_http_check_scope"] == "csp3-structural"
        assert "ext_http_csp_tree" in f
        assert isinstance(f["ext_http_report_only"], bool)

    # Check both policy 0 overridden unsafe-inline and policy 1 active unsafe-inline.
    rules_by_policy: dict[tuple[bool, int], set[str]] = {}
    for f in env1["findings"]:
        tree = f["ext_http_csp_tree"]
        key = (tree["report_only"], tree["index"])
        rules_by_policy.setdefault(key, set()).add(f["rule_id"])

    assert "http-csp-script-src-unsafe-inline-ignored" in rules_by_policy[(False, 0)]
    assert "http-csp-script-src-unsafe-inline" not in rules_by_policy[(False, 0)]
    assert "http-csp-duplicate-directive" in rules_by_policy[(False, 0)]
    assert "http-csp-invalid-source" in rules_by_policy[(False, 0)]
    assert "http-csp-report-uri-deprecated" in rules_by_policy[(False, 0)]
    assert "http-csp-script-src-unsafe-eval" in rules_by_policy[(False, 0)]

    assert "http-csp-script-src-unsafe-inline" in rules_by_policy[(False, 1)]
    assert "http-csp-script-src-wildcard" in rules_by_policy[(False, 1)]
    assert "http-csp-script-src-wildcard-subdomain" in rules_by_policy[(False, 1)]
    assert "http-csp-script-src-dangerous-scheme" in rules_by_policy[(False, 1)]
    assert "http-csp-object-src-not-none" in rules_by_policy[(False, 1)]
    assert "http-csp-base-uri-missing" in rules_by_policy[(False, 1)]
    assert "http-csp-frame-ancestors-missing" in rules_by_policy[(False, 1)]

    assert rules_by_policy[(True, 0)] == {"http-csp-frame-ancestors-missing"}


def test_identical_duplicate_directives_have_distinct_finding_ids() -> None:
    capture = _capture_with_csp(
        (
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; script-src 'unsafe-eval'; "
            "script-src 'unsafe-eval'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
    )
    envelope = grade_capture(capture)
    dups = [
        f
        for f in envelope["findings"]
        if f["rule_id"] == "http-csp-duplicate-directive"
    ]
    assert len(dups) == 2
    assert len({f["finding_id"] for f in dups}) == 2


def test_duplicate_directive_different_names_do_not_collide_finding_id() -> None:
    capture = _capture_with_csp(
        (
            "Content-Security-Policy",
            "default-src 'self'; object-src 'none'; object-src 'self'; "
            "base-uri 'none'; base-uri 'self'; frame-ancestors 'none'",
        )
    )
    envelope = grade_capture(capture)
    dups = [
        f
        for f in envelope["findings"]
        if f["rule_id"] == "http-csp-duplicate-directive"
    ]
    assert len(dups) == 2
    assert len({f["finding_id"] for f in dups}) == 2
