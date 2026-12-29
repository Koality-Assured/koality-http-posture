"""Tests for Slice 4 offline record/replay evidence bundles and hardening invariants."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from http_posture.bundle import (
    BUNDLE_FORMAT,
    BUNDLE_VERSION,
    CHECKSUMS_FILENAME,
    MANIFEST_FILENAME,
    RESPONSE_FILENAME,
    TLS_FILENAME,
    format_checksums,
    load_evidence_bundle,
    serialize_bundle_json,
    write_evidence_bundle,
)
from http_posture.cli import main
from http_posture.envelope import load_envelope_v0_schema, validate_envelope
from http_posture.models import (
    InputError,
    load_capture_file,
    normalize_rfc3339_utc,
    validate_url,
)
from http_posture.safe_io import atomic_write_bytes, validate_safe_host_path

FIXTURES = Path(__file__).parent / "fixtures"


class _LoopbackHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/hop":
            self.send_response(302)
            self.send_header("Location", "/target")
            self.send_header("Set-Cookie", "sid=synthetic_secret_123; Path=/")
            self.end_headers()
            return
        body = b"synthetic-bundle-body"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Dup", "alpha")
        self.send_header("x-dup", "beta")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return


@pytest.fixture()
def loopback_url():
    server = HTTPServer(("127.0.0.1", 0), _LoopbackHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


def _recompute_checksums(bundle_dir: Path) -> None:
    digests: dict[str, str] = {}
    for entry in sorted(bundle_dir.iterdir()):
        if entry.name == CHECKSUMS_FILENAME:
            continue
        digests[entry.name] = hashlib.sha256(entry.read_bytes()).hexdigest()
    (bundle_dir / CHECKSUMS_FILENAME).write_bytes(format_checksums(digests))


def _make_bundle(
    tmp_path: Path, fixture_name: str = "missing_headers.json", **kwargs
) -> Path:
    bundle_dir = tmp_path / "bundle"
    capture = load_capture_file(FIXTURES / fixture_name)
    write_evidence_bundle(
        capture,
        bundle_dir,
        source_mode="offline-import",
        created_at="2026-12-29T19:40:00Z",
        **kwargs,
    )
    return bundle_dir


# ---------------------------------------------------------------------------
# End-to-end record/replay & determinism
# ---------------------------------------------------------------------------


def test_capture_then_n_regrades_are_byte_identical(tmp_path: Path) -> None:
    bundle_dir = _make_bundle(tmp_path, "csp_complex.json")
    schema = load_envelope_v0_schema()

    digests: list[str] = []
    outputs: list[bytes] = []
    for i in range(15):
        out_path = tmp_path / f"grade_{i}.json"
        code = main(["grade", "--bundle", str(bundle_dir), "--out", str(out_path)])
        assert code == 1
        raw = out_path.read_bytes()
        assert b"\r\n" not in raw
        assert raw.endswith(b"\n")
        outputs.append(raw)
        digests.append(hashlib.sha256(raw).hexdigest())

    assert len(set(digests)) == 1
    assert all(out == outputs[0] for out in outputs)

    envelope = json.loads(outputs[0].decode("utf-8"))
    assert validate_envelope(envelope, schema=schema) == []
    assert envelope["ext_http_mode"] == "offline-bundle"
    assert envelope["ext_http_slice"] == "4"
    assert envelope["ext_http_bundle"]["bundle_format"] == BUNDLE_FORMAT
    assert envelope["ext_http_bundle"]["bundle_version"] == BUNDLE_VERSION
    assert envelope["ext_http_bundle"]["tls_present"] is False
    assert envelope["ext_http_bundle"]["created_at"] == "2026-12-29T19:40:00Z"


def test_loopback_capture_to_offline_grade_roundtrip(
    loopback_url: str,
    tmp_path: Path,
    monkeypatch,
) -> None:
    bundle_dir = tmp_path / "live_bundle"
    code = main(
        [
            "capture",
            "--live",
            f"{loopback_url}/hop",
            "--allow-live",
            "--captured-at",
            "2026-12-29T20:00:00Z",
            "--out",
            str(bundle_dir),
        ]
    )
    assert code == 0

    # Poison network APIs to prove `grade` never touches the network.
    def _forbid(*args, **kwargs):
        raise AssertionError("grade must never touch the network")

    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)

    out1 = tmp_path / "env1.json"
    out2 = tmp_path / "env2.json"
    assert main(["grade", "--bundle", str(bundle_dir), "--out", str(out1)]) == 1
    assert main(["grade", "--bundle", str(bundle_dir), "--out", str(out2)]) == 1
    assert out1.read_bytes() == out2.read_bytes()

    envelope = json.loads(out1.read_text(encoding="utf-8"))
    assert validate_envelope(envelope) == []
    assert envelope["ext_http_capture"]["redirect_count"] == 1
    assert "x-dup" in envelope["ext_http_capture"]["duplicate_header_names"]
    assert "synthetic_secret_123" not in out1.read_text(encoding="utf-8")
    assert envelope["ext_http_bundle"]["source_mode"] == "live-capture"
    assert envelope["ext_http_bundle"]["captured_at"] == "2026-12-29T20:00:00Z"


def test_capture_refuses_overwrite_existing_bundle_dir(tmp_path: Path) -> None:
    bundle_dir = _make_bundle(tmp_path)
    code = main(
        [
            "capture",
            "--input",
            str(FIXTURES / "pass_all_headers.json"),
            "--out",
            str(bundle_dir),
        ]
    )
    assert code == 3


def test_optional_tls_slot_roundtrip_and_tamper(tmp_path: Path) -> None:
    tls_file = tmp_path / "tls_input.json"
    tls_payload = {
        "schema_version": "0-draft",
        "negotiated_protocol": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "certificate_chain_present": True,
    }
    tls_file.write_text(json.dumps(tls_payload), encoding="utf-8")

    bundle_dir = tmp_path / "tls_bundle"
    assert (
        main(
            [
                "capture",
                "--input",
                str(FIXTURES / "pass_all_headers.json"),
                "--tls",
                str(tls_file),
                "--out",
                str(bundle_dir),
            ]
        )
        == 0
    )
    loaded = load_evidence_bundle(bundle_dir)
    assert loaded.manifest.tls_present is True
    assert loaded.tls_data == tls_payload

    out = tmp_path / "out.json"
    assert main(["grade", "--bundle", str(bundle_dir), "--out", str(out)]) == 0
    env = json.loads(out.read_text(encoding="utf-8"))
    assert env["ext_http_bundle"]["tls_present"] is True

    # 1-byte edit to tls.json must fail closed with exit 3.
    tls_bytes = bytearray((bundle_dir / TLS_FILENAME).read_bytes())
    tls_bytes[-2] = ord(" ")
    (bundle_dir / TLS_FILENAME).write_bytes(bytes(tls_bytes))
    assert main(["grade", "--bundle", str(bundle_dir)]) == 3


# ---------------------------------------------------------------------------
# Negative offline / fail-closed tests
# ---------------------------------------------------------------------------


def test_grade_fails_closed_without_bundle_and_with_missing_bundle(
    tmp_path: Path,
    monkeypatch,
) -> None:
    def _forbid(*args, **kwargs):
        raise AssertionError("network must not be accessed")

    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)

    assert main(["grade"]) == 3
    assert main(["grade", "--bundle", str(tmp_path / "missing-bundle")]) == 3
    assert main(["grade", "--live", "https://example.invalid"]) == 3
    assert main(["grade", "--live", "https://example.invalid", "--allow-live"]) == 3
    assert main(["grade", "--input", str(FIXTURES / "pass_all_headers.json")]) == 3


def test_grade_refuses_bundle_that_is_a_regular_file(tmp_path: Path) -> None:
    f = tmp_path / "not_a_dir.json"
    f.write_text("{}", encoding="utf-8")
    assert main(["grade", "--bundle", str(f)]) == 3


# ---------------------------------------------------------------------------
# Tamper detection (exact on-disk bytes, NOT re-serialized)
# ---------------------------------------------------------------------------


def test_tamper_one_byte_in_response_fails_closed(tmp_path: Path) -> None:
    bundle_dir = _make_bundle(tmp_path)
    resp_path = bundle_dir / RESPONSE_FILENAME
    raw = resp_path.read_bytes()
    assert b"200" in raw
    resp_path.write_bytes(raw.replace(b"200", b"201", 1))
    assert main(["grade", "--bundle", str(bundle_dir)]) == 3


def test_tamper_whitespace_reserialization_of_response_fails_closed(
    tmp_path: Path,
) -> None:
    bundle_dir = _make_bundle(tmp_path)
    resp_path = bundle_dir / RESPONSE_FILENAME
    parsed = json.loads(resp_path.read_text(encoding="utf-8"))
    # Semantically identical JSON, different exact on-disk bytes!
    compact = json.dumps(parsed, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert compact != resp_path.read_bytes()
    resp_path.write_bytes(compact)
    assert main(["grade", "--bundle", str(bundle_dir)]) == 3


def test_tamper_one_byte_in_manifest_fails_closed(tmp_path: Path) -> None:
    bundle_dir = _make_bundle(tmp_path)
    manifest_path = bundle_dir / MANIFEST_FILENAME
    raw = manifest_path.read_bytes()
    manifest_path.write_bytes(raw + b" ")
    assert main(["grade", "--bundle", str(bundle_dir)]) == 3


@pytest.mark.parametrize("bad_version", ["0", "2", "1.0", 1, None, ""])
def test_wrong_bundle_version_fails_closed_even_with_valid_checksums(
    tmp_path: Path,
    bad_version: object,
) -> None:
    bundle_dir = _make_bundle(tmp_path)
    manifest_path = bundle_dir / MANIFEST_FILENAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["bundle_version"] = bad_version
    manifest_path.write_bytes(serialize_bundle_json(manifest))
    _recompute_checksums(bundle_dir)
    assert main(["grade", "--bundle", str(bundle_dir)]) == 3


def test_wrong_bundle_format_fails_closed_even_with_valid_checksums(
    tmp_path: Path,
) -> None:
    bundle_dir = _make_bundle(tmp_path)
    manifest_path = bundle_dir / MANIFEST_FILENAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["bundle_format"] = "other-format"
    manifest_path.write_bytes(serialize_bundle_json(manifest))
    _recompute_checksums(bundle_dir)
    assert main(["grade", "--bundle", str(bundle_dir)]) == 3


def test_manifest_response_timestamp_mismatch_fails_closed(tmp_path: Path) -> None:
    bundle_dir = _make_bundle(tmp_path)
    manifest_path = bundle_dir / MANIFEST_FILENAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["captured_at"] = "2026-12-29T00:00:00Z"
    manifest_path.write_bytes(serialize_bundle_json(manifest))
    _recompute_checksums(bundle_dir)
    assert main(["grade", "--bundle", str(bundle_dir)]) == 3


@pytest.mark.parametrize(
    "missing_name",
    [MANIFEST_FILENAME, RESPONSE_FILENAME, CHECKSUMS_FILENAME],
)
def test_missing_required_file_fails_closed(tmp_path: Path, missing_name: str) -> None:
    bundle_dir = _make_bundle(tmp_path)
    (bundle_dir / missing_name).unlink()
    assert main(["grade", "--bundle", str(bundle_dir)]) == 3


def test_extra_unexpected_file_and_subdir_fail_closed(tmp_path: Path) -> None:
    b1 = _make_bundle(tmp_path / "case1")
    (b1 / "extra.txt").write_text("surprise", encoding="utf-8")
    assert main(["grade", "--bundle", str(b1)]) == 3

    b2 = _make_bundle(tmp_path / "case2")
    (b2 / "subdir").mkdir()
    assert main(["grade", "--bundle", str(b2)]) == 3

    b3 = _make_bundle(tmp_path / "case3")
    (b3 / TLS_FILENAME).write_text("{}", encoding="utf-8")
    _recompute_checksums(b3)
    assert main(["grade", "--bundle", str(b3)]) == 3


def test_bad_checksums_file_variants_fail_closed(tmp_path: Path) -> None:
    bundle_dir = _make_bundle(tmp_path)
    cs_path = bundle_dir / CHECKSUMS_FILENAME
    valid_bytes = cs_path.read_bytes()
    valid_text = valid_bytes.decode("utf-8")

    variants = [
        b"",
        valid_bytes.replace(b"\n", b"\r\n"),  # CRLF
        valid_bytes.rstrip(b"\n"),  # missing trailing LF
        valid_bytes + b"\n",  # blank line
        valid_text.upper().encode("utf-8"),  # uppercase hex
        valid_text.replace("  ", " *").encode("utf-8"),  # binary mode marker
        valid_bytes + valid_bytes.splitlines(keepends=True)[0],  # duplicate line
        valid_text.replace("a", "b", 1).encode("utf-8")
        if "a" in valid_text[:64]
        else valid_text.replace(
            valid_text[0], "0" if valid_text[0] != "0" else "1", 1
        ).encode("utf-8"),
        b"0" * 64 + b"  ../outside\n",
        b"0" * 64 + b"  D:foo\n",
        b"0" * 64 + b"  \\foo\n",
        b"0" * 64 + b"  file:stream\n",
        b"0" * 64 + b"  CON\n",
        b"0" * 64 + b"  NUL\n",
        b"0" * 64 + b"  COM1\n",
        b"0" * 64 + b"  response.json/\n",
    ]
    for idx, bad in enumerate(variants):
        cs_path.write_bytes(bad)
        assert main(["grade", "--bundle", str(bundle_dir)]) == 3, (
            f"variant {idx} passed"
        )


@pytest.mark.parametrize(
    "bad_key",
    [
        "../outside",
        "a/../b",
        "/abs",
        "C:\\abs",
        "D:foo",
        "\\foo",
        "file:stream",
        "response.json/",
        "response.json\\",
        "CON",
        "NUL",
        "COM1",
        "LPT1 .txt",
        "foo.",
        "foo ",
        "ok\u202efile",
        "ok\u200bfile",
        "\ufeffresponse.json",
    ],
)
def test_manifest_files_rejects_unsafe_paths(tmp_path: Path, bad_key: str) -> None:
    bundle_dir = _make_bundle(tmp_path)
    manifest_path = bundle_dir / MANIFEST_FILENAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"][bad_key] = {"sha256": "0" * 64, "size": 0}
    manifest_path.write_bytes(serialize_bundle_json(manifest))
    _recompute_checksums(bundle_dir)
    assert main(["grade", "--bundle", str(bundle_dir)]) == 3


# ---------------------------------------------------------------------------
# Symlinks, NTFS junctions, and dual prefix checks
# ---------------------------------------------------------------------------


def test_bundle_rejects_symlink_dir_and_symlink_entry(tmp_path: Path) -> None:
    bundle_dir = _make_bundle(tmp_path)
    sym_bundle = tmp_path / "sym_bundle"
    try:
        sym_bundle.symlink_to(bundle_dir, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable in this environment")
    assert main(["grade", "--bundle", str(sym_bundle)]) == 3

    # Replace response.json inside bundle with a symlink to a copy outside.
    outside = tmp_path / "outside_response.json"
    outside.write_bytes((bundle_dir / RESPONSE_FILENAME).read_bytes())
    (bundle_dir / RESPONSE_FILENAME).unlink()
    (bundle_dir / RESPONSE_FILENAME).symlink_to(outside)
    assert main(["grade", "--bundle", str(bundle_dir)]) == 3


def test_dual_prefix_junction_checks_on_windows(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows NTFS junction test")

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    bundle_dir = real_dir / "bundle"
    capture = load_capture_file(FIXTURES / "pass_all_headers.json")
    write_evidence_bundle(
        capture,
        bundle_dir,
        source_mode="offline-import",
        created_at="2026-12-29T19:40:00Z",
    )

    junction_dir = tmp_path / "junc_dir"
    res = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction_dir), str(real_dir)],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        pytest.skip("mklink /J unavailable in this environment")

    try:
        # 1. Direct junction path.
        assert main(["grade", "--bundle", str(junction_dir / "bundle")]) == 3
        # 2. Non-collapsed traversal through junction: junc_dir\..\real_dir\bundle
        through_junc = f"{junction_dir}\\..\\real_dir\\bundle"
        assert main(["grade", "--bundle", through_junc]) == 3
        # 3. Win32 collapsed traversal: no_such_dir\..\junc_dir\bundle
        via_missing = f"{tmp_path}\\no_such_dir\\..\\junc_dir\\bundle"
        assert main(["grade", "--bundle", via_missing]) == 3
        # 4. Direct safe_io call raises InputError mentioning symlink/junction.
        with pytest.raises(InputError, match="symlink|junction"):
            validate_safe_host_path(via_missing, label="bundle")
        with pytest.raises(InputError, match="symlink|junction"):
            validate_safe_host_path(through_junc, label="bundle")
    finally:
        subprocess.run(
            ["cmd", "/c", "rmdir", str(junction_dir)],
            capture_output=True,
            check=False,
        )


# ---------------------------------------------------------------------------
# Host path syntax, Unicode, timestamp overflow, URL ValueError, atomic writes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "D:foo",
        "D:",
        "\\foo",
        "\\\\?\\C:\\Windows\\win.ini",
        "\\\\.\\C:\\Windows\\win.ini",
        "//?/C:/Windows/win.ini",
        "//./C:/Windows/win.ini",
        "\\\\?\\UNC\\server\\share\\file",
        "\\\\?",
        "\\\\.",
        "stream:ads",
        "bundle/",
        "bundle\\",
        "CON",
        "NUL",
        "COM1",
        "COM\u00b9",
        "LPT2.json",
        "dir\\CON\\file",
        "trailing_dot.",
        "trailing_space ",
        "bad\x00name",
        "bad\x85name",
        "bad\u202ename",
        "bad\u200bname",
        "\ufeffname",
        "bad\u2028name",
        "bad\u2029name",
    ],
)
def test_validate_safe_host_path_rejects_unsafe_paths(unsafe_path: str) -> None:
    with pytest.raises(InputError):
        validate_safe_host_path(unsafe_path, label="test path", allow_missing=True)


def test_extended_length_and_device_paths_blocked_on_grade_out(tmp_path: Path) -> None:
    bundle_dir = _make_bundle(tmp_path)
    original_resp = (bundle_dir / RESPONSE_FILENAME).read_bytes()
    for prefix in ("\\\\?\\", "\\\\.\\"):
        bad_overwrite = f"{prefix}{bundle_dir / RESPONSE_FILENAME}"
        bad_inject = f"{prefix}{bundle_dir / 'INJECTED.json'}"
        assert main(["grade", "--bundle", str(bundle_dir), "--out", bad_overwrite]) == 3
        assert main(["grade", "--bundle", str(bundle_dir), "--out", bad_inject]) == 3
    assert (bundle_dir / RESPONSE_FILENAME).read_bytes() == original_resp
    assert not (bundle_dir / "INJECTED.json").exists()


def test_nonexistent_traversal_rejected_even_when_allow_missing(tmp_path: Path) -> None:
    target = f"{tmp_path}\\a\\b\\..\\..\\no_such\\..\\real_dir\\new_bundle"
    with pytest.raises(InputError, match="traversal through non-existent directory"):
        validate_safe_host_path(target, label="bundle output", allow_missing=True)


def test_samestat_ancestor_check_blocks_aliased_bundle_dir_write(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from http_posture import safe_io

    bundle_dir = _make_bundle(tmp_path)
    # Simulate an OS alias where commonpath(realpath) fails to match (e.g. subst/bind mount).
    real_commonpath = os.path.commonpath

    def _force_value_error(paths):
        raise ValueError("paths are on different drives")

    monkeypatch.setattr(safe_io.os.path, "commonpath", _force_value_error)
    try:
        with pytest.raises(InputError, match="protected directory"):
            atomic_write_bytes(
                bundle_dir / "INJECTED.json",
                b"{}",
                label="output file",
                forbidden_paths=[bundle_dir],
            )
    finally:
        monkeypatch.setattr(safe_io.os.path, "commonpath", real_commonpath)
    assert not (bundle_dir / "INJECTED.json").exists()


def test_tls_evidence_rejects_forbidden_unicode_and_empty_flag(tmp_path: Path) -> None:
    bundle_dir = tmp_path / "b_empty_tls"
    assert (
        main(
            [
                "capture",
                "--input",
                str(FIXTURES / "pass_all_headers.json"),
                "--tls",
                "",
                "--out",
                str(bundle_dir),
            ]
        )
        == 3
    )

    for bad_tls in (
        {"note": "bidi\u202ehidden"},
        {"note": "zwsp\u200bhere"},
        {"note": "\ufeffbom"},
        {"note": "ls\u2028sep"},
        {"note": "c1\x85ctrl"},
        {"bad\u202ekey": "ok"},
    ):
        tls_file = tmp_path / "bad_tls.json"
        tls_file.write_text(json.dumps(bad_tls), encoding="utf-8")
        assert (
            main(
                [
                    "capture",
                    "--input",
                    str(FIXTURES / "pass_all_headers.json"),
                    "--tls",
                    str(tls_file),
                    "--out",
                    str(tmp_path / "b_bad_tls"),
                ]
            )
            == 3
        )

    # Also verify load_evidence_bundle rejects forbidden Unicode even with valid checksums.
    good_tls = tmp_path / "good_tls.json"
    good_tls.write_text(json.dumps({"ok": True}), encoding="utf-8")
    b_tamper = tmp_path / "b_tls_unicode"
    assert (
        main(
            [
                "capture",
                "--input",
                str(FIXTURES / "pass_all_headers.json"),
                "--tls",
                str(good_tls),
                "--out",
                str(b_tamper),
            ]
        )
        == 0
    )
    tls_bytes = serialize_bundle_json({"ok": "bad\u202evalue"})
    (b_tamper / TLS_FILENAME).write_bytes(tls_bytes)
    manifest_path = b_tamper / MANIFEST_FILENAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"][TLS_FILENAME] = {
        "sha256": hashlib.sha256(tls_bytes).hexdigest(),
        "size": len(tls_bytes),
    }
    manifest_path.write_bytes(serialize_bundle_json(manifest))
    _recompute_checksums(b_tamper)
    assert main(["grade", "--bundle", str(b_tamper)]) == 3


def test_output_collision_checks(tmp_path: Path) -> None:
    bundle_dir = _make_bundle(tmp_path)
    # Refusing to overwrite a file inside the bundle being graded.
    assert (
        main(
            [
                "grade",
                "--bundle",
                str(bundle_dir),
                "--out",
                str(bundle_dir / RESPONSE_FILENAME),
            ]
        )
        == 3
    )
    # Refusing to overwrite the input capture file with capture --out.
    src = tmp_path / "src.json"
    src.write_bytes((FIXTURES / "pass_all_headers.json").read_bytes())
    assert main(["capture", "--input", str(src), "--out", str(src)]) == 3


def test_atomic_write_refuses_directory_and_symlink(tmp_path: Path) -> None:
    d = tmp_path / "adir"
    d.mkdir()
    with pytest.raises(InputError, match="regular file"):
        atomic_write_bytes(d, b"data")

    real = tmp_path / "real.txt"
    real.write_bytes(b"original")
    sym = tmp_path / "sym.txt"
    try:
        sym.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable in this environment")
    with pytest.raises(InputError, match="symlink|junction"):
        atomic_write_bytes(sym, b"overwrite")
    assert real.read_bytes() == b"original"


def test_atomic_write_preserves_posix_mode(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("POSIX mode preservation test")
    target = tmp_path / "mode.json"
    target.write_bytes(b"old")
    os.chmod(target, 0o640)
    atomic_write_bytes(target, b"new")
    assert (os.lstat(target).st_mode & 0o777) == 0o640


def test_timestamp_overflow_and_forbidden_unicode_fail_cleanly(tmp_path: Path) -> None:
    for bad_ts in (
        "0001-01-01T00:00:00+14:00",
        "9999-12-31T23:59:59-14:00",
        "2026-12-29T12:00:00Z\u200b",
        "\u202e2026-12-29T12:00:00Z",
        "\ufeff2026-12-29T12:00:00Z",
        "2026-12-29T12:00:00Z\u2028",
        "2026-12-29T12:00:00Z\x85",
    ):
        with pytest.raises(ValueError):
            normalize_rfc3339_utc(bad_ts)

    bundle_dir = _make_bundle(tmp_path)
    assert (
        main(
            [
                "grade",
                "--bundle",
                str(bundle_dir),
                "--ingested-at",
                "9999-12-31T23:59:59-14:00",
            ]
        )
        == 3
    )


def test_urlsplit_value_error_maps_to_input_error() -> None:
    with pytest.raises(InputError, match="Malformed URL"):
        validate_url("https://[invalid/")
