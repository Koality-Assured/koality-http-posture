"""Tests for Slice 2 HSTS (RFC 6797), redirect downgrades, Set-Cookie flags, and policy packs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from http_posture.cli import main
from http_posture.cookies import parse_set_cookie
from http_posture.envelope import grade_capture, serialize_envelope, validate_envelope
from http_posture.hsts import parse_hsts_header
from http_posture.models import (
    HttpResponseCapture,
    InputError,
    RedirectHop,
    load_capture_file,
)
from http_posture.policy import (
    MAX_MAX_AGE_SECONDS,
    MAX_POLICY_BYTES,
    load_default_policy,
    load_policy_file,
    parse_policy_dict,
)

FIXTURES = Path(__file__).parent / "fixtures"
STRICT_BASE_HEADERS = (
    (
        "Content-Security-Policy",
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
)
STRICT_HSTS = ("Strict-Transport-Security", "max-age=31536000; includeSubDomains")


# ---------------------------------------------------------------------------
# HSTS parsing & evaluation
# ---------------------------------------------------------------------------


def test_hsts_parses_quoted_case_insensitive_and_unknown_directives() -> None:
    parsed = parse_hsts_header(
        'MAX-AGE="31536000"; ; INCLUDESUBDOMAINS; PreLoad; x-ext="a;b"'
    )
    assert parsed.valid_syntax is True
    assert parsed.max_age_valid is True
    assert parsed.max_age == 31536000
    assert parsed.max_age_raw == "31536000"
    assert parsed.include_subdomains is True
    assert parsed.preload is True
    assert parsed.duplicate_directives == ()
    assert parsed.errors == ()
    assert parsed.to_summary()["preload_eligibility_checked"] is False


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "includeSubDomains",
        "max-age=",
        "max-age=-1",
        "max-age=+31536000",
        "max-age=31536000abc",
        'max-age=" 31536000 "',
        "max-age=\u0663\u0661\u0665",  # Arabic-Indic digits (not ASCII [0-9])
        "max-age=\u00b2",  # Superscript 2 (not ASCII [0-9])
        'max-age="31536000',  # Unterminated quote
        "max-age=31536000; includeSubDomains=true",
        "max-age=31536000; preload=1",
        "max-age=31536000; bad name=1",
    ],
)
def test_hsts_rejects_malformed_directives(raw: str) -> None:
    parsed = parse_hsts_header(raw)
    assert parsed.valid_syntax is False
    assert parsed.errors


def test_hsts_handles_huge_max_age_without_int_overflow() -> None:
    huge = "9" * 5000
    parsed = parse_hsts_header(f"max-age={huge}; includeSubDomains")
    assert parsed.valid_syntax is True
    assert parsed.max_age_valid is True
    assert parsed.max_age is None
    assert parsed.max_age_exceeds_safe_int is True

    capture = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=STRICT_BASE_HEADERS
        + (("Strict-Transport-Security", f"max-age={huge}; includeSubDomains"),),
    )
    envelope = grade_capture(capture)
    assert envelope["findings"] == []
    assert envelope["ext_http_hsts"]["max_age_exceeds_safe_int"] is True


def test_hsts_short_max_age_fixture() -> None:
    capture = load_capture_file(FIXTURES / "hsts_short_max_age.json")
    envelope = grade_capture(capture)
    assert [(f["rule_id"], f["severity"]) for f in envelope["findings"]] == [
        ("http-header-hsts-short-max-age", "low")
    ]
    assert envelope["ext_http_hsts"]["max_age"] == 300


def test_hsts_malformed_duplicate_fixture() -> None:
    capture = load_capture_file(FIXTURES / "hsts_malformed_duplicate.json")
    envelope = grade_capture(capture)
    by_rule = {f["rule_id"]: f for f in envelope["findings"]}
    assert {rid: f["severity"] for rid, f in by_rule.items()} == {
        "http-header-hsts-duplicate": "low",
        "http-header-hsts-duplicate-directive": "medium",
        "http-header-hsts-malformed": "medium",
    }
    # Second header's max-age=0 must NOT be evaluated per RFC 6797 §8.1.
    assert "http-header-hsts-max-age-zero" not in by_rule
    # Duplicate finding must carry live parsed summary (not stale base_summary).
    dup_ev = by_rule["http-header-hsts-duplicate"]["ext_http_hsts"]
    assert dup_ev["max_age"] == 31536000
    assert dup_ev["duplicate_headers"] is True
    assert dup_ev["header_count"] == 2
    assert len(dup_ev["duplicate_directives"]) == 1


def test_hsts_no_subdomains_and_preload_caveat_fixture() -> None:
    capture = load_capture_file(FIXTURES / "hsts_no_subdomains.json")
    envelope = grade_capture(capture)
    by_rule = {f["rule_id"]: f for f in envelope["findings"]}
    assert set(by_rule) == {
        "http-header-hsts-missing-include-subdomains",
        "http-header-hsts-preload-present",
    }
    preload_finding = by_rule["http-header-hsts-preload-present"]
    assert preload_finding["severity"] == "info"
    assert "hstspreload.org" in preload_finding["message"]
    assert "NOT claimed" in preload_finding["message"]
    assert envelope["ext_http_hsts"]["preload"] is True
    assert envelope["ext_http_hsts"]["preload_eligibility_checked"] is False


def test_hsts_redirect_downgrade_fixture_redacts_urls() -> None:
    capture = load_capture_file(FIXTURES / "hsts_redirect_downgrade.json")
    envelope = grade_capture(capture)
    rendered = serialize_envelope(envelope)
    assert "alice" not in rendered
    assert "topsecret" not in rendered
    assert "leak1" not in rendered
    assert "leak2" not in rendered
    assert "frag1" not in rendered

    downgrades = [
        f
        for f in envelope["findings"]
        if f["rule_id"] == "http-hsts-redirect-downgrade"
    ]
    assert len(downgrades) == 1
    assert downgrades[0]["severity"] == "high"
    assert "https://example.invalid/start" in downgrades[0]["message"]
    assert "http://example.invalid/mid" in downgrades[0]["message"]


def test_hsts_unfollowed_final_3xx_https_to_http_downgrade() -> None:
    capture = HttpResponseCapture(
        url="https://example.invalid/old",
        status=302,
        headers=STRICT_BASE_HEADERS
        + (STRICT_HSTS, ("Location", "http://example.invalid/new?secret=xyz")),
    )
    envelope = grade_capture(capture)
    rendered = serialize_envelope(envelope)
    assert "secret=xyz" not in rendered
    assert any(
        f["rule_id"] == "http-hsts-redirect-downgrade" for f in envelope["findings"]
    )


def test_hsts_unfollowed_final_3xx_multiple_location_headers() -> None:
    capture = HttpResponseCapture(
        url="https://example.invalid/old",
        status=302,
        headers=STRICT_BASE_HEADERS
        + (
            STRICT_HSTS,
            ("Location", "https://example.invalid/safe"),
            ("Location", "http://first.invalid/a?tok=1"),
            ("Location", "http://first.invalid/a?tok=2"),  # duplicate redacted target
            ("Location", "http://second.invalid/b?tok=3"),
        ),
    )
    envelope = grade_capture(capture)
    rendered = serialize_envelope(envelope)
    assert "tok=" not in rendered
    downgrades = [
        f
        for f in envelope["findings"]
        if f["rule_id"] == "http-hsts-redirect-downgrade"
    ]
    assert len(downgrades) == 2
    msgs = "\n".join(f["message"] for f in downgrades)
    assert "http://first.invalid/a" in msgs
    assert "http://second.invalid/b" in msgs


def test_hsts_policy_pack_override_changes_thresholds() -> None:
    capture = load_capture_file(FIXTURES / "hsts_short_max_age.json")
    relaxed = parse_policy_dict(
        {
            "name": "custom-relaxed",
            "version": "1.0.0",
            "hsts": {
                "min_max_age_seconds": 60,
                "require_include_subdomains": False,
                "note_preload": False,
            },
            "cookies": {
                "require_secure": True,
                "require_httponly": True,
                "require_samesite": True,
                "allowed_samesite": ["Strict", "Lax"],
                "enforce_prefixes": True,
            },
        }
    )
    envelope = grade_capture(capture, policy=relaxed)
    assert envelope["findings"] == []
    assert envelope["pack"] == {"name": "custom-relaxed", "version": "1.0.0"}


# ---------------------------------------------------------------------------
# Cookie parsing, redaction & evaluation
# ---------------------------------------------------------------------------


def test_cookie_parser_redacts_values_and_handles_prefixes_case_sensitively() -> None:
    parsed = parse_set_cookie(
        "__host-id=MY_SECRET; sEcUrE; HttpOnly; SameSite=Lax; Domain=example.invalid; Path=/sub; CustomTok=ALSO_SECRET"
    )
    assert parsed.name == "__host-id"
    assert parsed.prefix is None  # __host- is lowercase; prefixes are case-sensitive
    assert parsed.secure is True
    assert parsed.httponly is True
    assert parsed.samesite == "lax"
    assert parsed.domain_present is True
    assert parsed.path == "/sub"
    assert "MY_SECRET" not in parsed.redacted_header
    assert "ALSO_SECRET" not in parsed.redacted_header
    assert "<REDACTED>" in parsed.redacted_header


def test_cookie_malformed_without_equals_redacts_raw_token() -> None:
    parsed = parse_set_cookie("RAW_SECRET_NO_EQUALS")
    assert parsed.malformed is True
    assert "RAW_SECRET_NO_EQUALS" not in parsed.redacted_header
    assert parsed.redacted_header == "<REDACTED>"


@pytest.mark.parametrize(
    ("raw_cookie", "forbidden"),
    [
        ('sess="VAL_WITH;SEMI"', ("VAL_WITH", "SEMI")),
        ("k2=VAL2; BARE_SECRET_FLAG", ("VAL2", "BARE_SECRET_FLAG")),
        ('sid="a;SECRET_PART=123"; Secure', ("SECRET_PART", "123")),
        (
            "sid=VAL_ABC; MY_SECRET_NAME=val_xyz",
            ("VAL_ABC", "MY_SECRET_NAME", "val_xyz"),
        ),
        ('sess="UNCLOSED;LEAK_TAIL; HttpOnly', ("UNCLOSED", "LEAK_TAIL")),
        ("bad name SECRET_NM=VAL_NM; Secure", ("SECRET_NM", "VAL_NM")),
        ("sid=VAL_EXP; Expires=Wed, 21 Oct 2026 SECRET_EXP", ("VAL_EXP", "SECRET_EXP")),
    ],
)
def test_cookie_redaction_blocks_all_leak_vectors(
    raw_cookie: str, forbidden: tuple[str, ...]
) -> None:
    capture = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=STRICT_BASE_HEADERS + (STRICT_HSTS, ("Set-Cookie", raw_cookie)),
    )
    envelope = grade_capture(capture)
    rendered = serialize_envelope(envelope)
    for token in forbidden:
        assert token not in rendered, f"leaked {token!r} from {raw_cookie!r}"


def test_cookie_samesite_duplicate_is_surfaced() -> None:
    capture = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=STRICT_BASE_HEADERS
        + (
            STRICT_HSTS,
            ("Set-Cookie", "sid=abc; Secure; HttpOnly; SameSite=Strict; SameSite=Lax"),
        ),
    )
    envelope = grade_capture(capture)
    assert envelope["ext_http_cookies"][0]["samesite_duplicate"] is True
    assert envelope["ext_http_cookies"][0]["samesite"] == "lax"
    assert [(f["rule_id"], f["severity"]) for f in envelope["findings"]] == [
        ("http-cookie-samesite-duplicate", "info")
    ]


def test_cookies_redirect_and_flags_fixture_redacts_all_secrets() -> None:
    capture = load_capture_file(FIXTURES / "cookies_redirect_and_flags.json")
    envelope = grade_capture(capture)
    rendered = serialize_envelope(envelope)
    assert validate_envelope(envelope) == []

    for secret in (
        "SECRET_HOP_VALUE_123",
        "SECRET_OK_VALUE_456",
        "SECRET_CROSS_VALUE_789",
        "SECRET_BADSS_VALUE_000",
        "TotallyBogus",
    ):
        assert secret not in rendered, f"leaked {secret}"

    by_cookie: dict[str, set[str]] = {}
    for f in envelope["findings"]:
        if f["ext_http_header"] == "set-cookie":
            name = f["ext_http_cookie"]["name"]
            by_cookie.setdefault(name, set()).add(f["rule_id"])

    assert by_cookie["hop_sid"] == {
        "http-cookie-missing-secure",
        "http-cookie-missing-httponly",
        "http-cookie-missing-samesite",
    }
    assert "hop_ok" not in by_cookie  # attribute casing variants all pass
    assert by_cookie["cross_site"] == {
        "http-cookie-missing-secure",
        "http-cookie-samesite-none-insecure",
    }
    assert by_cookie["bad_ss"] == {"http-cookie-samesite-invalid"}


def test_cookies_prefix_violations_fixture() -> None:
    capture = load_capture_file(FIXTURES / "cookies_prefix_violations.json")
    envelope = grade_capture(capture)
    rendered = serialize_envelope(envelope)
    assert validate_envelope(envelope) == []

    for secret in (
        "SECRET_PREF_HTTP",
        "SECRET_HOST_VAL",
        "SECRET_SEC_VAL",
        "SECRET_GOOD_VAL",
    ):
        assert secret not in rendered

    prefix_violations: dict[str, int] = {}
    for f in envelope["findings"]:
        if f["rule_id"] == "http-cookie-prefix-violation":
            cname = f["ext_http_cookie"]["name"]
            prefix_violations[cname] = prefix_violations.get(cname, 0) + 1

    assert prefix_violations == {
        "__Secure-http": 1,  # insecure-origin
        "__Host-bad": 3,  # missing-secure, domain-present, path-not-root
        "__Secure-nosec": 1,  # missing-secure
    }
    assert any(
        f["rule_id"] == "http-cookie-over-http"
        and f["ext_http_cookie"]["name"] == "__Secure-http"
        for f in envelope["findings"]
    )


def test_cookie_attribute_casing_and_value_rotation_keep_finding_id_stable() -> None:
    cap_a = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=STRICT_BASE_HEADERS
        + (STRICT_HSTS, ("Set-Cookie", "sid=VAL_ONE; HttpOnly; SameSite=Lax")),
    )
    cap_b = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=STRICT_BASE_HEADERS
        + (STRICT_HSTS, ("set-cookie", "sid=VAL_TWO; httponly; SAMESITE=lAx")),
    )
    env_a = grade_capture(cap_a)
    env_b = grade_capture(cap_b)
    assert env_a["findings"][0]["finding_id"] == env_b["findings"][0]["finding_id"]
    assert (
        env_a["findings"][0]["evidence_hash"] == env_b["findings"][0]["evidence_hash"]
    )
    assert "VAL_ONE" not in serialize_envelope(env_a)
    assert "VAL_TWO" not in serialize_envelope(env_b)


def test_cookie_samesite_disallowed_by_policy() -> None:
    policy = parse_policy_dict(
        {
            "name": "strict-samesite",
            "version": "1.0.0",
            "hsts": {
                "min_max_age_seconds": 31536000,
                "require_include_subdomains": True,
                "note_preload": True,
            },
            "cookies": {
                "require_secure": True,
                "require_httponly": True,
                "require_samesite": True,
                "allowed_samesite": ["Strict", "Lax"],
                "enforce_prefixes": True,
            },
        }
    )
    capture = HttpResponseCapture(
        url="https://example.invalid/",
        status=200,
        headers=STRICT_BASE_HEADERS
        + (
            STRICT_HSTS,
            ("Set-Cookie", "trk=abc; Secure; HttpOnly; SameSite=None"),
        ),
    )
    envelope = grade_capture(capture, policy=policy)
    assert [f["rule_id"] for f in envelope["findings"]] == [
        "http-cookie-samesite-disallowed"
    ]


def test_cookie_on_middle_hop_detected() -> None:
    capture = HttpResponseCapture(
        url="https://example.invalid/end",
        status=200,
        redirect_chain=(
            RedirectHop(
                url="https://example.invalid/h0",
                status=302,
                headers=(
                    ("Location", "https://example.invalid/h1"),
                    ("Set-Cookie", "c0=secret0"),
                ),
            ),
            RedirectHop(
                url="https://example.invalid/h1",
                status=302,
                headers=(("Location", "https://example.invalid/end"),),
            ),
        ),
        headers=STRICT_BASE_HEADERS + (STRICT_HSTS,),
    )
    envelope = grade_capture(capture)
    rendered = serialize_envelope(envelope)
    assert "secret0" not in rendered
    assert len(envelope["ext_http_cookies"]) == 1
    assert envelope["ext_http_cookies"][0]["hop_index"] == 0
    assert envelope["ext_http_cookies"][0]["response_role"] == "redirect"


# ---------------------------------------------------------------------------
# Policy pack loader & CLI --policy
# ---------------------------------------------------------------------------


def test_default_policy_loads_slice2_pack() -> None:
    pack = load_default_policy()
    assert pack.name == "http-headers-slice2"
    assert pack.version == "0.2.0"
    assert pack.hsts.min_max_age_seconds == 31536000


@pytest.mark.parametrize(
    "bad_policy",
    [
        [],
        {"name": "x", "version": "1.0.0"},
        {
            "name": "x",
            "version": "1.0.0\n",
            "hsts": {
                "min_max_age_seconds": 1,
                "require_include_subdomains": True,
                "note_preload": True,
            },
            "cookies": {
                "require_secure": True,
                "require_httponly": True,
                "require_samesite": True,
                "allowed_samesite": ["Lax"],
                "enforce_prefixes": True,
            },
        },
        {
            "name": "x",
            "version": "1.0.0",
            "hsts": {
                "min_max_age_seconds": True,
                "require_include_subdomains": True,
                "note_preload": True,
            },
            "cookies": {
                "require_secure": True,
                "require_httponly": True,
                "require_samesite": True,
                "allowed_samesite": ["Lax"],
                "enforce_prefixes": True,
            },
        },
        {
            "name": "x",
            "version": "1.0.0",
            "hsts": {
                "min_max_age_seconds": 1,
                "require_include_subdomains": True,
                "note_preload": True,
            },
            "cookies": {
                "require_secure": True,
                "require_httponly": True,
                "require_samesite": True,
                "allowed_samesite": ["Invalid"],
                "enforce_prefixes": True,
            },
        },
        {
            "name": "x",
            "version": "1.0.0",
            "hsts": {
                "min_max_age_seconds": MAX_MAX_AGE_SECONDS + 1,
                "require_include_subdomains": True,
                "note_preload": True,
            },
            "cookies": {
                "require_secure": True,
                "require_httponly": True,
                "require_samesite": True,
                "allowed_samesite": ["Lax"],
                "enforce_prefixes": True,
            },
        },
        *[
            {
                "name": "x",
                "version": bad_ver,
                "hsts": {
                    "min_max_age_seconds": 1,
                    "require_include_subdomains": True,
                    "note_preload": True,
                },
                "cookies": {
                    "require_secure": True,
                    "require_httponly": True,
                    "require_samesite": True,
                    "allowed_samesite": ["Lax"],
                    "enforce_prefixes": True,
                },
            }
            for bad_ver in (
                "01.2.3",
                "1.02.3",
                "1.2.03",
                "1.2.3-01",
                "1.2.3-a..b",
                "1.2.3-",
            )
        ],
    ],
)
def test_policy_pack_rejects_invalid_shapes(bad_policy: object) -> None:
    with pytest.raises(InputError):
        parse_policy_dict(bad_policy)


def test_policy_file_rejects_oversized_and_4300_digit_values(tmp_path) -> None:
    huge = tmp_path / "huge.json"
    huge.write_bytes(b" " * (MAX_POLICY_BYTES + 1))
    with pytest.raises(InputError, match="maximum allowed size"):
        load_policy_file(huge)

    digits = tmp_path / "digits.json"
    digits.write_text(
        '{"name":"x","version":"1.0.0","hsts":{"min_max_age_seconds":'
        + "9" * 5000
        + ',"require_include_subdomains":true,"note_preload":true},'
        '"cookies":{"require_secure":true,"require_httponly":true,'
        '"require_samesite":true,"allowed_samesite":["Lax"],"enforce_prefixes":true}}',
        encoding="utf-8",
    )
    with pytest.raises(InputError):
        load_policy_file(digits)


def test_policy_file_rejects_symlink(tmp_path) -> None:
    target = tmp_path / "real.json"
    target.write_text(
        (
            Path(__file__).resolve().parents[1]
            / "policies"
            / "http-headers-slice2.json"
        ).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    link = tmp_path / "link.json"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable in this environment")
    with pytest.raises(InputError, match="symlink|junction"):
        load_policy_file(link)


def test_policy_file_rejects_windows_junction_ancestor(tmp_path) -> None:
    import subprocess
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows NTFS junction test")
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "policy.json").write_text(
        (
            Path(__file__).resolve().parents[1]
            / "policies"
            / "http-headers-slice2.json"
        ).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    junction_dir = tmp_path / "junction_dir"
    res = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction_dir), str(real_dir)],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        pytest.skip("mklink /J unavailable in this environment")
    try:
        with pytest.raises(InputError, match="symlink|junction"):
            load_policy_file(junction_dir / "policy.json")
        bundle_dir = tmp_path / "bundle_junc"
        assert (
            main(
                [
                    "capture",
                    "--input",
                    str(FIXTURES / "pass_all_headers.json"),
                    "--out",
                    str(bundle_dir),
                ]
            )
            == 0
        )
        assert (
            main(
                [
                    "grade",
                    "--bundle",
                    str(bundle_dir),
                    "--policy",
                    str(junction_dir / "policy.json"),
                ]
            )
            == 3
        )
    finally:
        subprocess.run(
            ["cmd", "/c", "rmdir", str(junction_dir)],
            capture_output=True,
            check=False,
        )


def test_cli_policy_flag_and_invalid_policy_exit_three(tmp_path) -> None:
    policy_path = tmp_path / "custom.json"
    policy_path.write_text(
        json.dumps(
            {
                "name": "custom-cli",
                "version": "1.0.0",
                "hsts": {
                    "min_max_age_seconds": 60,
                    "require_include_subdomains": True,
                    "note_preload": True,
                },
                "cookies": {
                    "require_secure": True,
                    "require_httponly": True,
                    "require_samesite": True,
                    "allowed_samesite": ["Strict", "Lax", "None"],
                    "enforce_prefixes": True,
                },
            }
        ),
        encoding="utf-8",
    )
    bundle_hsts = tmp_path / "bundle_hsts"
    assert (
        main(
            [
                "capture",
                "--input",
                str(FIXTURES / "hsts_short_max_age.json"),
                "--out",
                str(bundle_hsts),
            ]
        )
        == 0
    )
    out_path = tmp_path / "out.json"
    code = main(
        [
            "grade",
            "--bundle",
            str(bundle_hsts),
            "--policy",
            str(policy_path),
            "--out",
            str(out_path),
        ]
    )
    assert code == 0
    assert json.loads(out_path.read_text(encoding="utf-8"))["pack"] == {
        "name": "custom-cli",
        "version": "1.0.0",
    }

    assert (
        main(
            [
                "grade",
                "--bundle",
                str(bundle_hsts),
                "--policy",
                str(tmp_path / "missing.json"),
            ]
        )
        == 3
    )

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not-json", encoding="utf-8")
    with pytest.raises(InputError):
        load_policy_file(bad_file)


def test_slice2_fixtures_are_byte_identical_across_runs() -> None:
    for name in (
        "hsts_short_max_age.json",
        "hsts_malformed_duplicate.json",
        "hsts_no_subdomains.json",
        "hsts_redirect_downgrade.json",
        "cookies_redirect_and_flags.json",
        "cookies_prefix_violations.json",
    ):
        capture = load_capture_file(FIXTURES / name)
        run1 = serialize_envelope(grade_capture(capture))
        run2 = serialize_envelope(grade_capture(capture))
        assert run1 == run2, f"non-deterministic output for {name}"
        assert "\r\n" not in run1
        assert run1.endswith("\n")
