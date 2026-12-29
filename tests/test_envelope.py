"""Tests for Envelope v0 emission, determinism, schema compliance, and golden output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from http_posture import DEFAULT_INGESTED_AT
from http_posture.envelope import (
    grade_capture,
    load_envelope_v0_schema,
    serialize_envelope,
    validate_envelope,
)
from http_posture.models import HttpResponseCapture, InputError, load_capture_file

FIXTURES = Path(__file__).parent / "fixtures"
GOLDEN_MISSING = FIXTURES / "golden_missing_headers_envelope.json"


def test_emitted_envelopes_validate_against_vendored_schema() -> None:
    schema = load_envelope_v0_schema()
    for name in (
        "pass_all_headers.json",
        "missing_headers.json",
        "malformed_headers.json",
        "duplicate_headers.json",
        "case_variation.json",
        "csp_complex.json",
        "hsts_short_max_age.json",
        "hsts_malformed_duplicate.json",
        "hsts_no_subdomains.json",
        "hsts_redirect_downgrade.json",
        "cookies_redirect_and_flags.json",
        "cookies_prefix_violations.json",
    ):
        capture = load_capture_file(FIXTURES / name)
        envelope = grade_capture(capture, validate=False)
        assert validate_envelope(envelope, schema=schema) == [], f"failed for {name}"


def test_findings_only_no_grade_or_score_fields() -> None:
    capture = load_capture_file(FIXTURES / "missing_headers.json")
    envelope = grade_capture(capture)
    forbidden = {"grade", "letter_grade", "score", "ext_http_grade", "ext_http_score"}
    assert forbidden.isdisjoint(envelope.keys())
    for finding in envelope["findings"]:
        assert forbidden.isdisjoint(finding.keys())
        assert "path" in finding["location"]
        assert "endpoint" in finding["location"]


def test_byte_identical_regrades_and_epoch_sentinel_default() -> None:
    capture = load_capture_file(FIXTURES / "duplicate_headers.json")
    first = serialize_envelope(grade_capture(capture))
    second = serialize_envelope(grade_capture(capture))
    assert first == second
    assert "\r\n" not in first
    assert first.endswith("\n")

    parsed = json.loads(first)
    for finding in parsed["findings"]:
        assert finding["timestamps"]["ingested_at"] == DEFAULT_INGESTED_AT
        assert "scan_time" not in finding["timestamps"]


def test_captured_at_populates_scan_time_normalized_utc() -> None:
    capture = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=(),
        captured_at="2026-12-28T12:00:00Z",
    )
    envelope = grade_capture(capture, ingested_at="2026-12-28T07:05:00-05:00")
    for finding in envelope["findings"]:
        assert finding["timestamps"] == {
            "ingested_at": "2026-12-28T12:05:00Z",
            "scan_time": "2026-12-28T12:00:00Z",
        }


def test_case_variation_keeps_finding_id_stable_and_preserves_original_case() -> None:
    cap_upper = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=(("X-Content-Type-Options", "sniff"),),
    )
    cap_lower = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=(("x-content-type-options", "sniff"),),
    )
    f_upper = next(
        f
        for f in grade_capture(cap_upper)["findings"]
        if f["rule_id"] == "http-header-xcto-invalid"
    )
    f_lower = next(
        f
        for f in grade_capture(cap_lower)["findings"]
        if f["rule_id"] == "http-header-xcto-invalid"
    )
    assert f_upper["finding_id"] == f_lower["finding_id"]
    assert f_upper["evidence_hash"] == f_lower["evidence_hash"]
    assert f_upper["ext_http_observed_headers"] == [
        {"name": "X-Content-Type-Options", "value": "sniff"}
    ]
    assert f_lower["ext_http_observed_headers"] == [
        {"name": "x-content-type-options", "value": "sniff"}
    ]


def test_invalid_ingested_at_raises_input_error() -> None:
    capture = load_capture_file(FIXTURES / "pass_all_headers.json")
    with pytest.raises(InputError, match="ingested-at"):
        grade_capture(capture, ingested_at="not-a-timestamp")


def test_golden_missing_headers_envelope_exact_match() -> None:
    capture = load_capture_file(FIXTURES / "missing_headers.json")
    rendered = serialize_envelope(grade_capture(capture))
    assert rendered == GOLDEN_MISSING.read_text(encoding="utf-8")


def test_ext_http_capture_url_strips_userinfo_query_and_fragment() -> None:
    capture = HttpResponseCapture(
        url="https://alice:secret@example.invalid:443/app?token=topsecret#frag",
        status=200,
        headers=(),
    )
    envelope = grade_capture(capture)
    assert envelope["ext_http_capture"]["url"] == "https://example.invalid/app"
    rendered = serialize_envelope(envelope)
    assert "secret" not in rendered
    assert "token" not in rendered
    assert "frag" not in rendered


def test_passing_policy_still_emits_top_level_csp_tree() -> None:
    capture = load_capture_file(FIXTURES / "pass_all_headers.json")
    envelope = grade_capture(capture)
    assert envelope["ext_http_slice"] == "2"
    assert envelope["pack"] == {"name": "http-headers-slice2", "version": "0.2.0"}
    assert envelope["findings"] == []
    assert envelope["ext_http_hsts"]["valid"] is True
    assert envelope["ext_http_hsts"]["max_age"] == 31536000
    assert envelope["ext_http_hsts"]["include_subdomains"] is True
    assert envelope["ext_http_hsts"]["preload_eligibility_checked"] is False
    assert envelope["ext_http_cookies"] == []
    assert len(envelope["ext_http_csp_policies"]) == 1
    tree = envelope["ext_http_csp_policies"][0]
    assert tree["report_only"] is False
    assert [d["name"] for d in tree["directives"]] == [
        "default-src",
        "object-src",
        "base-uri",
        "frame-ancestors",
    ]


def test_validate_envelope_rejects_trailing_newlines_strictly() -> None:
    capture = load_capture_file(FIXTURES / "missing_headers.json")
    base = grade_capture(capture)

    bad_finding_id = json.loads(serialize_envelope(base))
    bad_finding_id["findings"][0]["finding_id"] += "\n"
    assert any("finding_id" in e for e in validate_envelope(bad_finding_id))

    bad_evidence = json.loads(serialize_envelope(base))
    bad_evidence["findings"][0]["evidence_hash"] += "\n"
    assert any("evidence_hash" in e for e in validate_envelope(bad_evidence))

    bad_ts = json.loads(serialize_envelope(base))
    bad_ts["findings"][0]["timestamps"]["ingested_at"] += "\n"
    assert any("ingested_at" in e for e in validate_envelope(bad_ts))

    bad_ext = json.loads(serialize_envelope(base))
    bad_ext["ext_http_bad\n"] = True
    assert any("ext_http_bad" in e for e in validate_envelope(bad_ext))

    bad_finding_ext = json.loads(serialize_envelope(base))
    bad_finding_ext["findings"][0]["ext_http_bad\n"] = True
    assert any("ext_http_bad" in e for e in validate_envelope(bad_finding_ext))
