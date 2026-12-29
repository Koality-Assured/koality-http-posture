"""Command-line interface for koality-http-posture.

Slice 4 record/replay contract:
- `capture` writes a versioned, timestamped, checksummed offline evidence bundle.
- `grade` reads ONLY verified evidence bundles and NEVER touches the network.
"""

from __future__ import annotations

import argparse
import math
import sys
from typing import Iterable, Sequence

from http_posture import DEFAULT_INGESTED_AT, __version__
from http_posture.bundle import (
    load_evidence_bundle,
    parse_tls_evidence_file,
    write_evidence_bundle,
)
from http_posture.capture import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    capture_live,
)
from http_posture.envelope import grade_capture, serialize_envelope
from http_posture.models import InputError, PostureError, load_capture_file
from http_posture.policy import load_default_policy, load_policy_file
from http_posture.safe_io import atomic_write_bytes

EXIT_PASS = 0
EXIT_FINDINGS = 1
EXIT_SCAN_ERROR = 2
EXIT_USAGE_ERROR = 3


class _ArgumentParser(argparse.ArgumentParser):
    """ArgumentParser raising InputError (exit code 3) instead of argparse's exit 2."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise InputError(message)


def _build_parser() -> _ArgumentParser:
    parser = _ArgumentParser(
        prog="koality-http-posture",
        description=(
            "Deterministic HTTP/TLS posture grader with checksummed offline "
            "evidence bundles (findings-only envelope v0)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command")

    capture = subparsers.add_parser(
        "capture",
        help="Capture HTTP evidence into a versioned, timestamped, checksummed bundle.",
    )
    capture.add_argument(
        "--input",
        dest="input_path",
        default=None,
        help="Path to recorded HTTP response JSON (or '-' for stdin) to package into a bundle.",
    )
    capture.add_argument(
        "--live",
        dest="live_url",
        default=None,
        help="Optional live HTTP(S) URL to capture (read-only). Strictly requires --allow-live.",
    )
    capture.add_argument(
        "--allow-live",
        action="store_true",
        default=False,
        help="Explicit opt-in enabling read-only live HTTP capture via --live.",
    )
    capture.add_argument(
        "--method",
        choices=("GET", "HEAD"),
        default="GET",
        help="HTTP method for --live capture (default: GET).",
    )
    capture.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Network timeout in seconds for --live capture (default: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    capture.add_argument(
        "--captured-at",
        dest="captured_at",
        default=None,
        help="Optional explicit RFC 3339 timestamp with timezone recorded in the bundle.",
    )
    capture.add_argument(
        "--tls",
        dest="tls_path",
        default=None,
        help="Optional TLS evidence JSON file (Slice 3 slot) to include in the bundle.",
    )
    capture.add_argument(
        "--out",
        dest="out_dir",
        default=None,
        help="Output directory path for the new checksummed evidence bundle (required).",
    )

    grade = subparsers.add_parser(
        "grade",
        help="Grade a verified offline evidence bundle and emit envelope v0 JSON (never uses network).",
    )
    grade.add_argument(
        "--bundle",
        dest="bundle_path",
        default=None,
        help="Path to a checksummed offline evidence bundle directory (required).",
    )
    grade.add_argument(
        "--out",
        dest="out_path",
        default=None,
        help="Output path for envelope v0 JSON (defaults to stdout; '-' also writes to stdout).",
    )
    grade.add_argument(
        "--policy",
        dest="policy_path",
        default=None,
        help="Path to a versioned policy pack JSON file (defaults to bundled http-headers-slice2 pack).",
    )
    grade.add_argument(
        "--ingested-at",
        dest="ingested_at",
        default=DEFAULT_INGESTED_AT,
        help=f"RFC 3339 timestamp with timezone for timestamps.ingested_at (default: {DEFAULT_INGESTED_AT}).",
    )
    return parser


def _write_stdout_utf8(rendered: str) -> None:
    payload = rendered.encode("utf-8")
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is not None:
        buffer.write(payload)
        buffer.flush()
    else:
        sys.stdout.write(rendered)
        sys.stdout.flush()


def _write_output(
    rendered: str,
    out_path: str | None,
    *,
    forbidden_paths: Iterable[str] = (),
) -> None:
    if out_path is None or out_path == "-":
        _write_stdout_utf8(rendered)
        return
    atomic_write_bytes(
        out_path,
        rendered.encode("utf-8"),
        label="output file",
        forbidden_paths=forbidden_paths,
    )


def _run_capture(args: argparse.Namespace) -> int:
    if args.input_path is not None and args.live_url is not None:
        raise InputError("Specify either --input or --live, not both.")
    if args.input_path is None and args.live_url is None:
        raise InputError(
            "Missing required input: pass --input <capture.json> (or --live <url> --allow-live)."
        )
    if args.live_url is not None and not args.allow_live:
        raise InputError(
            "Refusing network access: --live requires explicit --allow-live flag."
        )
    if args.allow_live and args.live_url is None:
        raise InputError("--allow-live may only be used together with --live <url>.")
    if args.out_dir is None:
        raise InputError(
            "Missing required --out <bundle_dir> for evidence bundle output."
        )
    if (
        not math.isfinite(args.timeout)
        or args.timeout <= 0
        or args.timeout > MAX_TIMEOUT_SECONDS
    ):
        raise InputError(
            f"--timeout must be a finite number of seconds between 0 and {MAX_TIMEOUT_SECONDS}."
        )

    forbidden: list[str] = []
    if args.input_path is not None and args.input_path != "-":
        forbidden.append(args.input_path)
    if args.tls_path is not None:
        forbidden.append(args.tls_path)

    if args.live_url is not None:
        captured = capture_live(
            args.live_url,
            method=args.method,
            timeout=args.timeout,
        )
        source_mode = "live-capture"
    else:
        captured = load_capture_file(args.input_path)
        source_mode = "offline-import"

    tls_data = (
        parse_tls_evidence_file(args.tls_path) if args.tls_path is not None else None
    )
    write_evidence_bundle(
        captured,
        args.out_dir,
        source_mode=source_mode,
        captured_at=args.captured_at,
        tls_data=tls_data,
        forbidden_paths=forbidden,
    )
    return EXIT_PASS


def _run_grade(args: argparse.Namespace) -> int:
    if args.bundle_path is None:
        raise InputError(
            "Missing required --bundle <bundle_dir>. "
            "'grade' reads verified offline evidence bundles only and never touches the network; "
            "run 'capture' first to create a bundle."
        )

    bundle = load_evidence_bundle(args.bundle_path)
    policy = (
        load_policy_file(args.policy_path)
        if args.policy_path is not None
        else load_default_policy()
    )
    envelope = grade_capture(
        bundle.capture,
        policy=policy,
        ingested_at=args.ingested_at,
        bundle_meta=bundle.to_envelope_meta(),
    )
    rendered = serialize_envelope(envelope)
    forbidden: list[str] = [str(bundle.bundle_dir)]
    if args.policy_path is not None:
        forbidden.append(args.policy_path)
    _write_output(rendered, args.out_path, forbidden_paths=forbidden)
    return EXIT_FINDINGS if envelope["findings"] else EXIT_PASS


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning deterministic exit codes (0/1/2/3)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
        if args.command == "capture":
            return _run_capture(args)
        if args.command == "grade":
            return _run_grade(args)
        raise InputError(
            "Expected subcommand 'capture' or 'grade' (use --help for usage)."
        )
    except PostureError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return exc.exit_code
    except Exception as exc:
        sys.stderr.write(f"error: unexpected failure: {exc}\n")
        return EXIT_SCAN_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
