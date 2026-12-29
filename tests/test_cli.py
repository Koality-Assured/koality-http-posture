"""Tests for koality-http-posture CLI exit codes and Slice 4 record/replay gates."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from http_posture.cli import main
from http_posture.models import MAX_JSON_DEPTH, ScanError

FIXTURES = Path(__file__).parent / "fixtures"


def test_cli_capture_then_grade_pass_returns_zero(tmp_path, capsys) -> None:
    bundle = tmp_path / "bundle"
    assert (
        main(
            [
                "capture",
                "--input",
                str(FIXTURES / "pass_all_headers.json"),
                "--out",
                str(bundle),
            ]
        )
        == 0
    )
    capsys.readouterr()

    code = main(["grade", "--bundle", str(bundle)])
    captured = capsys.readouterr()
    assert code == 0
    assert '"findings": []' in captured.out
    assert '"ext_http_mode": "offline-bundle"' in captured.out
    assert '"ext_http_slice": "4"' in captured.out
    assert captured.err == ""


def test_cli_findings_returns_one_and_is_byte_identical(tmp_path) -> None:
    bundle = tmp_path / "bundle"
    out1 = tmp_path / "run1.json"
    out2 = tmp_path / "run2.json"
    src = str(FIXTURES / "missing_headers.json")

    assert main(["capture", "--input", src, "--out", str(bundle)]) == 0
    assert main(["grade", "--bundle", str(bundle), "--out", str(out1)]) == 1
    assert main(["grade", "--bundle", str(bundle), "--out", str(out2)]) == 1
    assert out1.read_bytes() == out2.read_bytes()


def test_cli_capture_refuses_live_without_allow_live(tmp_path, capsys) -> None:
    code = main(
        [
            "capture",
            "--live",
            "https://example.invalid",
            "--out",
            str(tmp_path / "bundle"),
        ]
    )
    captured = capsys.readouterr()
    assert code == 3
    assert "--allow-live" in captured.err


def test_cli_grade_refuses_live_and_input_flags(tmp_path, capsys) -> None:
    for argv in (
        ["grade", "--live", "https://example.invalid"],
        ["grade", "--live", "https://example.invalid", "--allow-live"],
        ["grade", "--input", str(FIXTURES / "pass_all_headers.json")],
    ):
        code = main(argv)
        captured = capsys.readouterr()
        assert code == 3
        assert captured.err


def test_cli_capture_scan_error_returns_two(tmp_path, capsys) -> None:
    with patch(
        "http_posture.cli.capture_live",
        side_effect=ScanError("connection refused"),
    ):
        code = main(
            [
                "capture",
                "--live",
                "https://example.invalid",
                "--allow-live",
                "--out",
                str(tmp_path / "bundle"),
            ]
        )
    captured = capsys.readouterr()
    assert code == 2
    assert "connection refused" in captured.err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["capture"],
        ["capture", "--input", "a.json"],
        [
            "capture",
            "--input",
            "a.json",
            "--live",
            "https://example.invalid",
            "--out",
            "b",
        ],
        ["capture", "--allow-live", "--out", "b"],
        ["capture", "--input", "a.json", "--timeout", "0", "--out", "b"],
        ["capture", "--input", "a.json", "--timeout", "nan", "--out", "b"],
        ["capture", "--input", "a.json", "--timeout", "inf", "--out", "b"],
        ["capture", "--input", "a.json", "--timeout", "1e20", "--out", "b"],
        [
            "capture",
            "--live",
            "https://user:pass@example.invalid/",
            "--allow-live",
            "--out",
            "b",
        ],
        ["grade"],
        ["grade", "--unknown-flag"],
        ["--unknown-flag"],
    ],
)
def test_cli_usage_errors_return_three(argv: list[str]) -> None:
    assert main(argv) == 3


@pytest.mark.parametrize(
    "bad_json",
    [
        "{not valid json",
        '{"url": "https://example.invalid", "status": NaN, "headers": []}',
        '{"url": "https://example.invalid", "status": Infinity, "headers": []}',
        '{"url": "https://example.invalid", "status": 1e999, "headers": []}',
        '{"url": "https://example.invalid", "status": -1e999, "headers": []}',
        '{"url": "https://example.invalid", "url": "https://b.invalid", "status": 200, "headers": []}',
        '{"url": "https://example.invalid", "status": 200, "headers": [["X-Bad", "\\ud800"]]}',
        "[" * (MAX_JSON_DEPTH + 5) + "]" * (MAX_JSON_DEPTH + 5),
        '{"url": "https://example.invalid", "status": '
        + "9" * 5000
        + ', "headers": []}',
    ],
)
def test_cli_bad_json_inputs_return_three(tmp_path, bad_json: str) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(bad_json, encoding="utf-8")
    assert (
        main(["capture", "--input", str(bad_file), "--out", str(tmp_path / "b")]) == 3
    )


def test_cli_stdout_writes_utf8_lf_bytes_under_cp1252(tmp_path) -> None:
    import json
    import os
    import subprocess
    import sys

    capture_path = tmp_path / "unicode.json"
    bundle_dir = tmp_path / "bundle"
    out_path = tmp_path / "envelope.json"
    capture_path.write_text(
        json.dumps(
            {
                "url": "https://example.invalid/unicode",
                "status": 200,
                "headers": [
                    ["X-Content-Type-Options", "café — 日本語"],
                ],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"

    proc_capture = subprocess.run(
        [
            sys.executable,
            "-m",
            "http_posture.cli",
            "capture",
            "--input",
            str(capture_path),
            "--out",
            str(bundle_dir),
        ],
        capture_output=True,
        env=env,
        check=False,
    )
    assert proc_capture.returncode == 0

    proc_stdout = subprocess.run(
        [
            sys.executable,
            "-m",
            "http_posture.cli",
            "grade",
            "--bundle",
            str(bundle_dir),
        ],
        capture_output=True,
        env=env,
        check=False,
    )
    proc_file = subprocess.run(
        [
            sys.executable,
            "-m",
            "http_posture.cli",
            "grade",
            "--bundle",
            str(bundle_dir),
            "--out",
            str(out_path),
        ],
        capture_output=True,
        env=env,
        check=False,
    )

    assert proc_stdout.returncode == 1
    assert proc_file.returncode == 1
    assert b"\r\n" not in proc_stdout.stdout
    assert proc_stdout.stdout == out_path.read_bytes()
    decoded = proc_stdout.stdout.decode("utf-8")
    assert "café — 日本語" in decoded
