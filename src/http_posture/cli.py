"""Command-line interface for koality-http-posture."""

from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path
from typing import Sequence

from http_posture import DEFAULT_INGESTED_AT, __version__
from http_posture.capture import DEFAULT_TIMEOUT_SECONDS, capture_live
from http_posture.envelope import grade_capture, serialize_envelope
from http_posture.models import InputError, PostureError, load_capture_file
from http_posture.policy import load_default_policy, load_policy_file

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
        description="Deterministic HTTP/TLS posture grader (findings-only envelope v0).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command")

    grade = subparsers.add_parser(
        "grade",
        help="Grade a captured HTTP response JSON (or gated live URL) and emit envelope v0 JSON.",
    )
    grade.add_argument(
        "--input",
        dest="input_path",
        default=None,
        help="Path to captured HTTP response JSON (or '-' for stdin). Default offline replay mode.",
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
    grade.add_argument(
        "--live",
        dest="live_url",
        default=None,
        help="Optional live HTTP(S) URL to capture (read-only). Strictly requires --allow-live.",
    )
    grade.add_argument(
        "--allow-live",
        action="store_true",
        default=False,
        help="Explicit opt-in enabling read-only live HTTP capture via --live.",
    )
    grade.add_argument(
        "--method",
        choices=("GET", "HEAD"),
        default="GET",
        help="HTTP method for --live capture (default: GET).",
    )
    grade.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Network timeout in seconds for --live capture (default: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    return parser


def _write_output(rendered: str, out_path: str | None) -> None:
    if out_path is None or out_path == "-":
        buffer = getattr(sys.stdout, "buffer", None)
        if buffer is not None:
            buffer.write(rendered.encode("utf-8"))
            buffer.flush()
        else:
            sys.stdout.write(rendered)
            sys.stdout.flush()
        return
    target = Path(out_path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(rendered)
    except OSError as exc:
        raise InputError(f"Failed to write output file '{target}': {exc}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning deterministic exit codes (0/1/2/3)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
        if args.command != "grade":
            raise InputError("Expected subcommand 'grade' (use --help for usage).")

        if args.input_path is not None and args.live_url is not None:
            raise InputError("Specify either --input or --live, not both.")
        if args.input_path is None and args.live_url is None:
            raise InputError(
                "Missing required input: pass --input <capture.json> (or --live <url> --allow-live)."
            )
        if args.live_url is not None and not args.allow_live:
            raise InputError(
                "Refusing network access: --live requires explicit --allow-live flag. "
                "Offline replay via --input is the default."
            )
        if args.allow_live and args.live_url is None:
            raise InputError(
                "--allow-live may only be used together with --live <url>."
            )
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise InputError("--timeout must be a finite positive number of seconds.")

        if args.live_url is not None:
            capture = capture_live(
                args.live_url,
                method=args.method,
                timeout=args.timeout,
            )
        else:
            capture = load_capture_file(args.input_path)

        policy = (
            load_policy_file(args.policy_path)
            if args.policy_path is not None
            else load_default_policy()
        )
        envelope = grade_capture(
            capture,
            policy=policy,
            ingested_at=args.ingested_at,
        )
        rendered = serialize_envelope(envelope)
        _write_output(rendered, args.out_path)
        return EXIT_FINDINGS if envelope["findings"] else EXIT_PASS

    except PostureError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return exc.exit_code
    except Exception as exc:
        sys.stderr.write(f"error: unexpected failure: {exc}\n")
        return EXIT_SCAN_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
