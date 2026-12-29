"""Tests for Slice 0 header presence, duplicate, case, and basic-semantics evaluator."""

from __future__ import annotations

from pathlib import Path

from http_posture.headers import evaluate_headers
from http_posture.models import HttpResponseCapture, load_capture_file

FIXTURES = Path(__file__).parent / "fixtures"


def _rule_ids(capture: HttpResponseCapture) -> list[str]:
    return [f.rule_id for f in evaluate_headers(capture)]


def test_pass_all_headers_emits_no_findings() -> None:
    capture = load_capture_file(FIXTURES / "pass_all_headers.json")
    assert evaluate_headers(capture) == []


def test_missing_headers_emits_all_seven_findings() -> None:
    capture = load_capture_file(FIXTURES / "missing_headers.json")
    assert set(_rule_ids(capture)) == {
        "http-header-csp-missing",
        "http-header-coop-missing",
        "http-header-permissions-policy-missing",
        "http-header-referrer-policy-missing",
        "http-header-hsts-missing",
        "http-header-xcto-missing",
        "http-header-xfo-missing",
    }


def test_malformed_headers_detected() -> None:
    capture = load_capture_file(FIXTURES / "malformed_headers.json")
    rules = set(_rule_ids(capture))
    assert "http-header-csp-malformed" in rules
    assert "http-header-xcto-invalid" in rules
    assert "http-header-xfo-invalid" in rules
    assert "http-header-referrer-policy-invalid" in rules
    assert "http-header-permissions-policy-invalid" in rules
    assert "http-header-coop-invalid" in rules

    xfo_msg = next(
        f.message
        for f in evaluate_headers(capture)
        if f.rule_id == "http-header-xfo-invalid"
    )
    assert "ALLOW-FROM is obsolete" in xfo_msg


def test_duplicate_headers_preserve_originals_and_distinguish_csp() -> None:
    capture = load_capture_file(FIXTURES / "duplicate_headers.json")
    findings = evaluate_headers(capture)
    rules = set(f.rule_id for f in findings)

    # Multiple non-empty CSP headers are legal in CSP3 (each enforced independently).
    assert "http-header-csp-missing" not in rules
    assert "http-header-csp-malformed" not in rules

    assert {
        "http-header-hsts-duplicate",
        "http-header-xcto-duplicate",
        "http-header-xfo-duplicate",
        "http-header-referrer-policy-duplicate",
        "http-header-permissions-policy-duplicate",
        "http-header-coop-duplicate",
    }.issubset(rules)

    xfo_finding = next(f for f in findings if f.rule_id == "http-header-xfo-duplicate")
    assert xfo_finding.observed_headers == (
        ("X-Frame-Options", "DENY"),
        ("x-frame-options", "SAMEORIGIN"),
    )


def test_case_variation_matches_case_insensitively() -> None:
    capture = load_capture_file(FIXTURES / "case_variation.json")
    assert evaluate_headers(capture) == []


def test_csp_and_hsts_directives_are_evaluated_in_slice_2() -> None:
    capture = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=(
            ("Content-Security-Policy", "script-src 'unsafe-inline' *"),
            ("Strict-Transport-Security", "max-age=0"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "geolocation=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
        ),
    )
    rules = set(_rule_ids(capture))
    assert "http-csp-script-src-unsafe-inline" in rules
    assert "http-csp-script-src-wildcard" in rules
    assert "http-header-hsts-max-age-zero" in rules
    assert "http-header-hsts-missing-include-subdomains" in rules


def test_hsts_over_plain_http_reports_info_observation() -> None:
    capture = HttpResponseCapture(
        url="http://example.invalid/",
        status=200,
        headers=(
            (
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
            ("Strict-Transport-Security", "max-age=31536000"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "geolocation=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
        ),
    )
    findings = evaluate_headers(capture)
    assert [(f.rule_id, f.severity) for f in findings] == [
        ("http-header-hsts-on-http", "info")
    ]


def test_weak_referrer_policy_and_coop_observations() -> None:
    capture = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=(
            (
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer, unsafe-url"),
            ("Permissions-Policy", 'geolocation=(self "https://a.invalid"), camera=*'),
            ("Cross-Origin-Opener-Policy", "unsafe-none"),
        ),
    )
    findings = {(f.rule_id, f.severity) for f in evaluate_headers(capture)}
    assert findings == {
        ("http-header-referrer-policy-weak", "medium"),
        ("http-header-coop-weak", "info"),
    }


def test_no_referrer_when_downgrade_is_low() -> None:
    capture = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=(
            (
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer-when-downgrade"),
            ("Permissions-Policy", "geolocation=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
        ),
    )
    assert [(f.rule_id, f.severity) for f in evaluate_headers(capture)] == [
        ("http-header-referrer-policy-weak", "low")
    ]


def test_xfo_allow_from_word_boundary() -> None:
    capture = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=(
            (
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "ALLOW-FROMAGE"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "geolocation=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
        ),
    )
    findings = evaluate_headers(capture)
    assert len(findings) == 1
    assert findings[0].rule_id == "http-header-xfo-invalid"
    assert "ALLOW-FROM is obsolete" not in findings[0].message


def test_coop_allows_report_to_parameter_and_rejects_bad_params() -> None:
    valid = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=(
            (
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "geolocation=()"),
            ("Cross-Origin-Opener-Policy", 'same-origin; report-to="default"'),
        ),
    )
    assert evaluate_headers(valid) == []

    invalid = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=(
            (
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "geolocation=()"),
            ("Cross-Origin-Opener-Policy", "same-origin; bogus=1"),
        ),
    )
    assert [f.rule_id for f in evaluate_headers(invalid)] == [
        "http-header-coop-invalid"
    ]
