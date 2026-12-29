"""Versioned, timestamped, checksummed offline evidence bundle format (Slice 4).

Bundle layout (regular directory, no subdirectories, no symlinks/junctions):
    <bundle_dir>/
        manifest.json      # Format version, timestamps, engine metadata, TLS slot, file hashes+sizes
        response.json      # Exact UTF-8 JSON of the captured HTTP response
        checksums.sha256   # Standard sha256sum format (LF-only, lowercase hex, two spaces)
        [tls.json]         # Optional TLS evidence JSON slot (ready for Slice 3)

Integrity verification hashes the exact on-disk bytes read from a single opened
file descriptor (never re-serialized JSON). Grading never touches the network.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from http_posture import ENGINE_NAME, __version__
from http_posture.models import (
    HttpResponseCapture,
    InputError,
    normalize_rfc3339_utc,
    parse_capture_dict,
    strict_json_loads,
)
from http_posture.safe_io import (
    atomic_write_bytes,
    is_reparse_point,
    read_regular_file_bytes,
    read_validated_regular_file_bytes,
    reject_forbidden_unicode,
    validate_safe_host_path,
    validate_safe_relative_entry,
)

BUNDLE_FORMAT = "koality-http-posture-evidence"
BUNDLE_VERSION = "1"

MANIFEST_FILENAME = "manifest.json"
RESPONSE_FILENAME = "response.json"
TLS_FILENAME = "tls.json"
CHECKSUMS_FILENAME = "checksums.sha256"

MAX_MANIFEST_BYTES = 1024 * 1024  # 1 MiB
MAX_CHECKSUMS_BYTES = 1024 * 1024  # 1 MiB
MAX_BUNDLE_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB per payload file

_REQUIRED_BUNDLE_FILES = frozenset(
    {MANIFEST_FILENAME, RESPONSE_FILENAME, CHECKSUMS_FILENAME}
)
_ALLOWED_BUNDLE_FILES = _REQUIRED_BUNDLE_FILES | frozenset({TLS_FILENAME})
_ALLOWED_SOURCE_MODES = frozenset({"live-capture", "offline-import"})
_ALLOWED_MANIFEST_KEYS = frozenset(
    {
        "bundle_format",
        "bundle_version",
        "captured_at",
        "created_at",
        "engine",
        "files",
        "source_mode",
        "tls",
    }
)
_ALLOWED_ENGINE_KEYS = frozenset({"name", "version"})
_ALLOWED_FILE_ENTRY_KEYS = frozenset({"sha256", "size"})
_ALLOWED_TLS_META_KEYS = frozenset({"present", "path", "schema_version"})

_LOWER_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_CHECKSUM_LINE_RE = re.compile(r"\A([0-9a-f]{64})  ([^\n]+)\Z")


@dataclass(frozen=True)
class BundleManifest:
    """Validated metadata describing a Slice 4 evidence bundle."""

    bundle_format: str
    bundle_version: str
    created_at: str
    captured_at: str | None
    source_mode: str
    engine_name: str
    engine_version: str
    tls_present: bool
    tls_path: str | None
    tls_schema_version: str | None
    files: dict[str, tuple[str, int]]


@dataclass(frozen=True)
class EvidenceBundle:
    """Loaded and integrity-verified offline evidence bundle."""

    bundle_dir: Path
    manifest: BundleManifest
    manifest_sha256: str
    capture: HttpResponseCapture
    tls_data: dict[str, Any] | None = None

    def to_envelope_meta(self) -> dict[str, Any]:
        """Return deterministic additive `ext_http_bundle` metadata for Envelope v0."""
        return {
            "bundle_format": self.manifest.bundle_format,
            "bundle_version": self.manifest.bundle_version,
            "captured_at": self.manifest.captured_at,
            "created_at": self.manifest.created_at,
            "manifest_sha256": self.manifest_sha256,
            "source_mode": self.manifest.source_mode,
            "tls_present": self.manifest.tls_present,
        }


def _sha256_bytes_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utc_now_rfc3339() -> str:
    return (
        datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    )


def serialize_bundle_json(obj: Any) -> bytes:
    """Serialize a bundle JSON artifact deterministically (UTF-8, sorted keys, LF)."""
    rendered = (
        json.dumps(
            obj,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")
    return rendered.encode("utf-8")


def capture_to_dict(capture: HttpResponseCapture) -> dict[str, Any]:
    """Convert an HttpResponseCapture into canonical lossless JSON-compatible dict."""
    return {
        "body_sha256": capture.body_sha256,
        "captured_at": capture.captured_at,
        "headers": [[name, value] for name, value in capture.headers],
        "redirect_chain": [
            {
                "headers": [[name, value] for name, value in hop.headers],
                "status": hop.status,
                "url": hop.url,
            }
            for hop in capture.redirect_chain
        ],
        "status": capture.status,
        "url": capture.url,
    }


def format_checksums(digests: dict[str, str]) -> bytes:
    """Format SHA-256 digests in strict LF-only `sha256sum` format."""
    lines: list[str] = []
    for filename in sorted(digests):
        digest = digests[filename]
        if not _LOWER_HEX64_RE.fullmatch(digest):
            raise InputError(f"Invalid SHA-256 digest for {filename!r}")
        validate_safe_relative_entry(filename, label="checksum entry")
        lines.append(f"{digest}  {filename}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def parse_checksums(raw_bytes: bytes) -> dict[str, str]:
    """Strictly parse `checksums.sha256` bytes and validate every entry path."""
    if b"\r" in raw_bytes:
        raise InputError(
            f"Bundle '{CHECKSUMS_FILENAME}' must use LF line endings (CR rejected)"
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(
            f"Bundle '{CHECKSUMS_FILENAME}' is not valid UTF-8: {exc}"
        ) from exc

    if not text.endswith("\n"):
        raise InputError(
            f"Bundle '{CHECKSUMS_FILENAME}' must end with a trailing LF newline"
        )

    lines = text[:-1].split("\n")
    if not lines or any(not line for line in lines):
        raise InputError(
            f"Bundle '{CHECKSUMS_FILENAME}' must not be empty or contain blank lines"
        )

    parsed: dict[str, str] = {}
    for line_no, line in enumerate(lines, start=1):
        match = _CHECKSUM_LINE_RE.fullmatch(line)
        if match is None:
            raise InputError(
                f"Malformed line {line_no} in bundle '{CHECKSUMS_FILENAME}'"
            )
        digest, filename = match.group(1), match.group(2)
        validate_safe_relative_entry(filename, label=f"{CHECKSUMS_FILENAME} path")
        if filename in parsed:
            raise InputError(
                f"Duplicate entry {filename!r} in bundle '{CHECKSUMS_FILENAME}'"
            )
        parsed[filename] = digest
    return parsed


def _require_safe_nonempty_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise InputError(f"{label} must be a non-empty string")
    reject_forbidden_unicode(value, label)
    if value != value.strip():
        raise InputError(f"{label} must not have leading or trailing whitespace")
    return value


def _parse_manifest_dict(raw: Any) -> BundleManifest:
    if not isinstance(raw, dict):
        raise InputError(f"Bundle '{MANIFEST_FILENAME}' root must be a JSON object")

    unknown = set(raw.keys()) - _ALLOWED_MANIFEST_KEYS
    if unknown:
        raise InputError(
            f"Bundle '{MANIFEST_FILENAME}' contains unexpected field(s): {sorted(unknown)}"
        )
    missing = _ALLOWED_MANIFEST_KEYS - set(raw.keys())
    if missing:
        raise InputError(
            f"Bundle '{MANIFEST_FILENAME}' is missing required field(s): {sorted(missing)}"
        )

    bundle_format = _require_safe_nonempty_str(
        raw["bundle_format"], f"{MANIFEST_FILENAME}.bundle_format"
    )
    if bundle_format != BUNDLE_FORMAT:
        raise InputError(
            f"Unsupported bundle format {bundle_format!r} (expected {BUNDLE_FORMAT!r})"
        )

    bundle_version = raw["bundle_version"]
    if not isinstance(bundle_version, str) or bundle_version != BUNDLE_VERSION:
        raise InputError(
            f"Unsupported bundle version {bundle_version!r} (expected {BUNDLE_VERSION!r})"
        )

    try:
        created_at = normalize_rfc3339_utc(raw["created_at"])
    except ValueError as exc:
        raise InputError(f"Invalid {MANIFEST_FILENAME}.created_at: {exc}") from exc

    captured_at_raw = raw["captured_at"]
    if captured_at_raw is None:
        captured_at: str | None = None
    else:
        try:
            captured_at = normalize_rfc3339_utc(captured_at_raw)
        except ValueError as exc:
            raise InputError(f"Invalid {MANIFEST_FILENAME}.captured_at: {exc}") from exc

    source_mode = _require_safe_nonempty_str(
        raw["source_mode"], f"{MANIFEST_FILENAME}.source_mode"
    )
    if source_mode not in _ALLOWED_SOURCE_MODES:
        raise InputError(
            f"Invalid {MANIFEST_FILENAME}.source_mode {source_mode!r}; "
            f"expected one of {sorted(_ALLOWED_SOURCE_MODES)}"
        )

    engine = raw["engine"]
    if not isinstance(engine, dict) or set(engine.keys()) != _ALLOWED_ENGINE_KEYS:
        raise InputError(
            f"Bundle '{MANIFEST_FILENAME}.engine' must contain exact keys {sorted(_ALLOWED_ENGINE_KEYS)}"
        )
    engine_name = _require_safe_nonempty_str(
        engine["name"], f"{MANIFEST_FILENAME}.engine.name"
    )
    engine_version = _require_safe_nonempty_str(
        engine["version"], f"{MANIFEST_FILENAME}.engine.version"
    )

    tls_meta = raw["tls"]
    if not isinstance(tls_meta, dict) or set(tls_meta.keys()) != _ALLOWED_TLS_META_KEYS:
        raise InputError(
            f"Bundle '{MANIFEST_FILENAME}.tls' must contain exact keys {sorted(_ALLOWED_TLS_META_KEYS)}"
        )
    tls_present = tls_meta["present"]
    if not isinstance(tls_present, bool):
        raise InputError(f"Bundle '{MANIFEST_FILENAME}.tls.present' must be a boolean")
    tls_path = tls_meta["path"]
    tls_schema_version = tls_meta["schema_version"]
    if tls_present:
        if tls_path != TLS_FILENAME:
            raise InputError(
                f"Bundle '{MANIFEST_FILENAME}.tls.path' must be {TLS_FILENAME!r} when present is true"
            )
        tls_schema_version = _require_safe_nonempty_str(
            tls_schema_version, f"{MANIFEST_FILENAME}.tls.schema_version"
        )
    else:
        if tls_path is not None or tls_schema_version is not None:
            raise InputError(
                f"Bundle '{MANIFEST_FILENAME}.tls' must have null path and schema_version when present is false"
            )

    files_raw = raw["files"]
    if not isinstance(files_raw, dict):
        raise InputError(f"Bundle '{MANIFEST_FILENAME}.files' must be a JSON object")

    files: dict[str, tuple[str, int]] = {}
    for fname, entry in files_raw.items():
        validate_safe_relative_entry(fname, label=f"{MANIFEST_FILENAME}.files key")
        if not isinstance(entry, dict) or set(entry.keys()) != _ALLOWED_FILE_ENTRY_KEYS:
            raise InputError(
                f"Bundle '{MANIFEST_FILENAME}.files[{fname!r}]' must contain exact keys "
                f"{sorted(_ALLOWED_FILE_ENTRY_KEYS)}"
            )
        digest = entry["sha256"]
        if not isinstance(digest, str) or not _LOWER_HEX64_RE.fullmatch(digest):
            raise InputError(
                f"Bundle '{MANIFEST_FILENAME}.files[{fname!r}].sha256' must be 64 lowercase hex chars"
            )
        size = entry["size"]
        if (
            isinstance(size, bool)
            or not isinstance(size, int)
            or size < 0
            or size > MAX_BUNDLE_FILE_BYTES
        ):
            raise InputError(
                f"Bundle '{MANIFEST_FILENAME}.files[{fname!r}].size' must be an integer between 0 and {MAX_BUNDLE_FILE_BYTES}"
            )
        files[fname] = (digest, size)

    return BundleManifest(
        bundle_format=bundle_format,
        bundle_version=bundle_version,
        created_at=created_at,
        captured_at=captured_at,
        source_mode=source_mode,
        engine_name=engine_name,
        engine_version=engine_version,
        tls_present=tls_present,
        tls_path=tls_path,
        tls_schema_version=tls_schema_version,
        files=files,
    )


def _validate_tls_unicode(data: Any, *, label: str = "TLS evidence") -> None:
    """Iteratively reject Cc/Cf/Cs/U+2028/U+2029 in all keys and string values."""
    stack: list[Any] = [data]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            reject_forbidden_unicode(current, label)
        elif isinstance(current, dict):
            for key, item in current.items():
                if isinstance(key, str):
                    reject_forbidden_unicode(key, f"{label} key")
                stack.append(item)
        elif isinstance(current, list):
            stack.extend(current)


def parse_tls_evidence_file(path: str | Path) -> dict[str, Any]:
    """Load and strictly validate an optional TLS evidence JSON object (Slice 3 slot)."""
    raw = read_regular_file_bytes(
        path,
        max_bytes=MAX_BUNDLE_FILE_BYTES,
        label="TLS evidence file",
    )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(
            f"Failed to decode UTF-8 TLS evidence '{path}': {exc}"
        ) from exc
    data = strict_json_loads(text)
    if not isinstance(data, dict):
        raise InputError("TLS evidence JSON root must be an object")
    _validate_tls_unicode(data, label="TLS evidence")
    return data


def _check_bundle_out_collision(
    target: Path,
    forbidden_paths: Iterable[str | Path],
) -> None:
    target_real = os.path.normcase(os.path.realpath(os.fspath(target)))
    for other in forbidden_paths:
        other_str = os.fspath(other)
        if not other_str or other_str == "-":
            continue
        other_real = os.path.normcase(os.path.realpath(other_str))
        if target_real == other_real:
            raise InputError(
                f"Refusing to write evidence bundle over protected path '{other_str}'"
            )
        try:
            if os.path.commonpath([target_real, other_real]) == target_real:
                raise InputError(
                    f"Refusing to write evidence bundle enclosing protected path '{other_str}'"
                )
        except ValueError:
            continue


def write_evidence_bundle(
    capture: HttpResponseCapture,
    out_dir: str | Path,
    *,
    source_mode: str,
    created_at: str | None = None,
    captured_at: str | None = None,
    tls_data: dict[str, Any] | None = None,
    tls_schema_version: str | None = None,
    forbidden_paths: Iterable[str | Path] = (),
) -> EvidenceBundle:
    """Write a versioned, timestamped, checksummed offline evidence bundle atomically."""
    if source_mode not in _ALLOWED_SOURCE_MODES:
        raise InputError(
            f"Invalid bundle source_mode {source_mode!r}; expected one of {sorted(_ALLOWED_SOURCE_MODES)}"
        )

    target_dir = validate_safe_host_path(
        out_dir,
        label="bundle output directory",
        allow_missing=True,
    )
    _check_bundle_out_collision(target_dir, forbidden_paths)

    # Refuse existing destination (file, directory, symlink, or dangling link).
    try:
        os.lstat(target_dir)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise InputError(
            f"Failed to inspect bundle output path '{target_dir}': {exc}"
        ) from exc
    else:
        raise InputError(
            f"Bundle output path already exists (refusing overwrite): {target_dir}"
        )

    try:
        resolved_created_at = (
            normalize_rfc3339_utc(created_at)
            if created_at is not None
            else _utc_now_rfc3339()
        )
    except ValueError as exc:
        raise InputError(f"Invalid bundle created_at timestamp: {exc}") from exc

    if captured_at is not None:
        try:
            resolved_captured_at: str | None = normalize_rfc3339_utc(captured_at)
        except ValueError as exc:
            raise InputError(f"Invalid --captured-at timestamp: {exc}") from exc
    elif capture.captured_at is not None:
        try:
            resolved_captured_at = normalize_rfc3339_utc(capture.captured_at)
        except ValueError as exc:
            raise InputError(f"Invalid capture.captured_at timestamp: {exc}") from exc
    elif source_mode == "live-capture":
        resolved_captured_at = resolved_created_at
    else:
        resolved_captured_at = None

    normalized_capture = HttpResponseCapture(
        url=capture.url,
        status=capture.status,
        headers=capture.headers,
        redirect_chain=capture.redirect_chain,
        body_sha256=capture.body_sha256,
        captured_at=resolved_captured_at,
        mode="offline-bundle",
    )

    response_bytes = serialize_bundle_json(capture_to_dict(normalized_capture))
    if len(response_bytes) > MAX_BUNDLE_FILE_BYTES:
        raise InputError(
            f"Serialized response exceeds maximum bundle file size ({MAX_BUNDLE_FILE_BYTES} bytes)"
        )

    payload_files: dict[str, bytes] = {RESPONSE_FILENAME: response_bytes}
    tls_present = tls_data is not None
    resolved_tls_schema_version: str | None = None
    if tls_present:
        if not isinstance(tls_data, dict):
            raise InputError("TLS evidence data must be a JSON object")
        _validate_tls_unicode(tls_data, label="TLS evidence")
        resolved_tls_schema_version = _require_safe_nonempty_str(
            tls_schema_version or "slice3-pending",
            "tls_schema_version",
        )
        tls_bytes = serialize_bundle_json(tls_data)
        if len(tls_bytes) > MAX_BUNDLE_FILE_BYTES:
            raise InputError(
                f"Serialized TLS evidence exceeds maximum bundle file size ({MAX_BUNDLE_FILE_BYTES} bytes)"
            )
        payload_files[TLS_FILENAME] = tls_bytes

    manifest_files_obj: dict[str, dict[str, Any]] = {}
    checksum_digests: dict[str, str] = {}
    for fname in sorted(payload_files):
        raw_payload = payload_files[fname]
        digest = _sha256_bytes_hex(raw_payload)
        manifest_files_obj[fname] = {
            "sha256": digest,
            "size": len(raw_payload),
        }
        checksum_digests[fname] = digest

    manifest_obj: dict[str, Any] = {
        "bundle_format": BUNDLE_FORMAT,
        "bundle_version": BUNDLE_VERSION,
        "captured_at": resolved_captured_at,
        "created_at": resolved_created_at,
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
        },
        "files": manifest_files_obj,
        "source_mode": source_mode,
        "tls": {
            "path": TLS_FILENAME if tls_present else None,
            "present": tls_present,
            "schema_version": resolved_tls_schema_version,
        },
    }
    manifest_bytes = serialize_bundle_json(manifest_obj)
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise InputError(
            f"Serialized manifest exceeds maximum allowed size ({MAX_MANIFEST_BYTES} bytes)"
        )
    manifest_sha256 = _sha256_bytes_hex(manifest_bytes)
    checksum_digests[MANIFEST_FILENAME] = manifest_sha256
    checksums_bytes = format_checksums(checksum_digests)

    parent = target_dir.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise InputError(
            f"Failed to create parent directory for bundle '{target_dir}': {exc}"
        ) from exc
    parent_st = os.lstat(parent)
    if is_reparse_point(parent, parent_st) or not stat.S_ISDIR(parent_st.st_mode):
        raise InputError(f"Refusing unsafe bundle parent directory: {parent}")

    staging_dir: Path | None = None
    try:
        staging_dir = Path(
            tempfile.mkdtemp(prefix=".bundle-tmp-", dir=os.fspath(parent))
        )
        for fname, content in payload_files.items():
            atomic_write_bytes(
                staging_dir / fname,
                content,
                label=f"bundle file {fname}",
                create_parents=False,
            )
        atomic_write_bytes(
            staging_dir / MANIFEST_FILENAME,
            manifest_bytes,
            label=f"bundle file {MANIFEST_FILENAME}",
            create_parents=False,
        )
        atomic_write_bytes(
            staging_dir / CHECKSUMS_FILENAME,
            checksums_bytes,
            label=f"bundle file {CHECKSUMS_FILENAME}",
            create_parents=False,
        )
        os.rename(staging_dir, target_dir)
        staging_dir = None
    except OSError as exc:
        raise InputError(
            f"Failed to finalize evidence bundle '{target_dir}': {exc}"
        ) from exc
    finally:
        if staging_dir is not None:
            shutil.rmtree(staging_dir, ignore_errors=True)

    manifest = _parse_manifest_dict(manifest_obj)
    return EvidenceBundle(
        bundle_dir=target_dir,
        manifest=manifest,
        manifest_sha256=manifest_sha256,
        capture=normalized_capture,
        tls_data=tls_data,
    )


def load_evidence_bundle(bundle_dir: str | Path) -> EvidenceBundle:
    """Load and cryptographically verify an offline evidence bundle.

    Fails closed (InputError, exit code 3) on missing files, extra unexpected files,
    subdirectories, symlinks/NTFS junctions, unsafe paths, bad SHA-256 digests over
    exact on-disk bytes, wrong format/version, or malformed JSON.
    """
    safe_dir = validate_safe_host_path(
        bundle_dir,
        label="evidence bundle path",
        allow_missing=False,
    )
    try:
        dir_st = os.lstat(safe_dir)
    except OSError as exc:
        raise InputError(
            f"Failed to inspect evidence bundle '{safe_dir}': {exc}"
        ) from exc

    if is_reparse_point(safe_dir, dir_st):
        raise InputError(
            f"Refusing symlink or NTFS junction as evidence bundle: {safe_dir}"
        )
    if not stat.S_ISDIR(dir_st.st_mode):
        raise InputError(f"Evidence bundle path must be a directory: {safe_dir}")

    # Enumerate direct children via os.scandir and verify every entry with lstat.
    on_disk_files: dict[str, Path] = {}
    folded_names: set[str] = set()
    try:
        with os.scandir(safe_dir) as entries:
            for entry in entries:
                entry_path = safe_dir / entry.name
                entry_st = os.lstat(entry_path)
                if is_reparse_point(entry_path, entry_st):
                    raise InputError(
                        f"Refusing symlink or NTFS junction inside evidence bundle: {entry.name!r}"
                    )
                validate_safe_relative_entry(
                    entry.name,
                    label="evidence bundle entry",
                )
                if not stat.S_ISREG(entry_st.st_mode):
                    raise InputError(
                        f"Unexpected non-regular entry inside evidence bundle: {entry.name!r}"
                    )
                folded = entry.name.casefold()
                if folded in folded_names:
                    raise InputError(
                        f"Case-colliding filenames inside evidence bundle: {entry.name!r}"
                    )
                folded_names.add(folded)
                on_disk_files[entry.name] = entry_path
    except OSError as exc:
        raise InputError(f"Failed to scan evidence bundle '{safe_dir}': {exc}") from exc

    disk_names = set(on_disk_files.keys())
    missing_required = _REQUIRED_BUNDLE_FILES - disk_names
    if missing_required:
        raise InputError(
            f"Evidence bundle is missing required file(s): {sorted(missing_required)}"
        )
    extra_files = disk_names - _ALLOWED_BUNDLE_FILES
    if extra_files:
        raise InputError(
            f"Evidence bundle contains unexpected extra file(s): {sorted(extra_files)}"
        )

    # Read exact raw bytes via single non-following file descriptors.
    raw_files: dict[str, bytes] = {}
    for fname in sorted(on_disk_files):
        max_bytes = MAX_BUNDLE_FILE_BYTES
        if fname == MANIFEST_FILENAME:
            max_bytes = MAX_MANIFEST_BYTES
        elif fname == CHECKSUMS_FILENAME:
            max_bytes = MAX_CHECKSUMS_BYTES
        raw_files[fname] = read_validated_regular_file_bytes(
            on_disk_files[fname],
            max_bytes=max_bytes,
            label=f"bundle file '{fname}'",
        )

    # Verify checksums.sha256 strictly over exact on-disk bytes.
    checksums = parse_checksums(raw_files[CHECKSUMS_FILENAME])
    expected_checksum_targets = disk_names - {CHECKSUMS_FILENAME}
    checksum_targets = set(checksums.keys())
    if checksum_targets != expected_checksum_targets:
        missing_cs = sorted(expected_checksum_targets - checksum_targets)
        extra_cs = sorted(checksum_targets - expected_checksum_targets)
        parts: list[str] = []
        if missing_cs:
            parts.append(f"missing entries {missing_cs}")
        if extra_cs:
            parts.append(f"unexpected entries {extra_cs}")
        raise InputError(
            f"Bundle '{CHECKSUMS_FILENAME}' file inventory mismatch: {'; '.join(parts)}"
        )

    computed_digests: dict[str, str] = {}
    for fname in sorted(expected_checksum_targets):
        actual = _sha256_bytes_hex(raw_files[fname])
        computed_digests[fname] = actual
        expected = checksums[fname]
        if not hmac.compare_digest(actual, expected):
            raise InputError(
                f"Checksum mismatch for bundle file '{fname}' (tampering detected)"
            )

    # Parse and strictly validate manifest.json.
    try:
        manifest_text = raw_files[MANIFEST_FILENAME].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(
            f"Bundle '{MANIFEST_FILENAME}' is not valid UTF-8: {exc}"
        ) from exc
    manifest = _parse_manifest_dict(strict_json_loads(manifest_text))

    # Cross-check manifest TLS slot and files map against verified on-disk bytes.
    expected_payload_names = disk_names - {MANIFEST_FILENAME, CHECKSUMS_FILENAME}
    if manifest.tls_present and TLS_FILENAME not in expected_payload_names:
        raise InputError(
            f"Bundle manifest declares '{TLS_FILENAME}' present, but file is missing"
        )
    if not manifest.tls_present and TLS_FILENAME in expected_payload_names:
        raise InputError(
            f"Bundle contains undeclared '{TLS_FILENAME}' (manifest tls.present is false)"
        )

    manifest_file_names = set(manifest.files.keys())
    if manifest_file_names != expected_payload_names:
        missing_mf = sorted(expected_payload_names - manifest_file_names)
        extra_mf = sorted(manifest_file_names - expected_payload_names)
        parts = []
        if missing_mf:
            parts.append(f"missing {missing_mf}")
        if extra_mf:
            parts.append(f"unexpected {extra_mf}")
        raise InputError(f"Bundle manifest file inventory mismatch: {'; '.join(parts)}")

    for fname, (expected_sha, expected_size) in manifest.files.items():
        actual_sha = computed_digests[fname]
        actual_size = len(raw_files[fname])
        if actual_size != expected_size:
            raise InputError(
                f"Size mismatch for bundle file '{fname}' (expected {expected_size}, got {actual_size})"
            )
        if not hmac.compare_digest(actual_sha, expected_sha):
            raise InputError(
                f"Manifest SHA-256 mismatch for bundle file '{fname}' (tampering detected)"
            )

    # Parse and strictly validate captured HTTP response.
    try:
        response_text = raw_files[RESPONSE_FILENAME].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(
            f"Bundle '{RESPONSE_FILENAME}' is not valid UTF-8: {exc}"
        ) from exc
    capture = parse_capture_dict(
        strict_json_loads(response_text),
        mode="offline-bundle",
    )
    if manifest.captured_at != capture.captured_at:
        raise InputError(
            f"Bundle timestamp mismatch between '{MANIFEST_FILENAME}' "
            f"({manifest.captured_at!r}) and '{RESPONSE_FILENAME}' ({capture.captured_at!r})"
        )

    # Parse optional TLS evidence JSON object (ready for Slice 3).
    tls_data: dict[str, Any] | None = None
    if manifest.tls_present:
        try:
            tls_text = raw_files[TLS_FILENAME].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InputError(
                f"Bundle '{TLS_FILENAME}' is not valid UTF-8: {exc}"
            ) from exc
        parsed_tls = strict_json_loads(tls_text)
        if not isinstance(parsed_tls, dict):
            raise InputError(f"Bundle '{TLS_FILENAME}' root must be a JSON object")
        _validate_tls_unicode(parsed_tls, label=f"Bundle '{TLS_FILENAME}'")
        tls_data = parsed_tls

    return EvidenceBundle(
        bundle_dir=safe_dir,
        manifest=manifest,
        manifest_sha256=computed_digests[MANIFEST_FILENAME],
        capture=capture,
        tls_data=tls_data,
    )
