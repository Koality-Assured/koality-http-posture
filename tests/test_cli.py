"""Tests for koality-http-posture CLI exit codes and policy gates."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from http_posture.cli import main
from http_posture.models import MAX_JSON_DEPTH, ScanError

FIXTURES = Path(__file__).parent / "fixtures"


def test_cli_pass_returns_zero(capsys) -> None:
    code = main(["grade", "--input", str(FIXTURES / "pass_all_headers.json")])
    captured = capsys.readouterr()
    assert code == 0
    assert '"findings": []' in captured.out
    assert captured.err == ""


def test_cli_findings_returns_one_and_is_byte_identical(tmp_path) -> None:
    out1 = tmp_path / "run1.json"
    out2 = tmp_path / "run2.json"
    src = str(FIXTURES / "missing_headers.json")

    assert main(["grade", "--input", src, "--out", str(out1)]) == 1
    assert main(["grade", "--input", src, "--out", str(out2)]) == 1
    assert out1.read_bytes() == out2.read_bytes()


def test_cli_refuses_live_without_allow_live(capsys) -> None:
    code = main(["grade", "--live", "https://example.invalid"])
    captured = capsys.readouterr()
    assert code == 3
    assert "--allow-live" in captured.err


def test_cli_scan_error_returns_two(capsys) -> None:
    with patch(
        "http_posture.cli.capture_live",
        side_effect=ScanError("connection refused"),
    ):
        code = main(["grade", "--live", "https://example.invalid", "--allow-live"])
    captured = capsys.readouterr()
    assert code == 2
    assert "connection refused" in captured.err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["grade"],
        ["grade", "--input", "a.json", "--live", "https://example.invalid"],
        ["grade", "--allow-live"],
        ["grade", "--input", "a.json", "--timeout", "0"],
        ["grade", "--input", "a.json", "--timeout", "nan"],
        ["grade", "--input", "a.json", "--timeout", "inf"],
        ["grade", "--unknown-flag"],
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
    ],
)
def test_cli_bad_json_inputs_return_three(tmp_path, bad_json: str) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text(bad_json, encoding="utf-8")
    assert main(["grade", "--input", str(bad_file)]) == 3


def test_cli_stdout_writes_utf8_lf_bytes_under_cp1252(tmp_path) -> None:
    import json
    import os
    import subprocess
    import sys

    capture_path = tmp_path / "unicode.json"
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

    proc_stdout = subprocess.run(
        [
            sys.executable,
            "-m",
            "http_posture.cli",
            "grade",
            "--input",
            str(capture_path),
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
            "--input",
            str(capture_path),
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
