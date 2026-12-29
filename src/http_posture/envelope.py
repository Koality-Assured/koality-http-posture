"""Canonical findings envelope v0 emitter and validator.

Vendored schema provenance:
Koality-Assured/koality-findings-normalizer@fb3e585
(blob e30554abedbd0902b1136594c4eb5e1993cf9fd0).
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import re
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from http_posture import (
    DEFAULT_INGESTED_AT,
    DIALECT_VERSION,
    ENGINE_NAME,
    ENVELOPE_VERSION,
    OUTPUT_DIALECT,
    __version__,
)
from http_posture.headers import (
    EVALUATED_HEADERS,
    HeaderFinding,
    duplicate_header_names,
    evaluate_capture,
)
from http_posture.models import (
    HttpResponseCapture,
    InputError,
    endpoint_location,
    normalize_rfc3339_utc,
    strict_json_loads,
)
from http_posture.policy import PolicyPack, load_default_policy

SCHEMA_FILENAME = "findings-envelope-v0.schema.json"
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_EXT_KEY_RE = re.compile(r"\Aext_[a-z0-9]+_[a-z0-9_]+\Z")
_RFC3339_UTC_STRICT_RE = re.compile(
    r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\Z"
)
_CORE_ENVELOPE_KEYS = frozenset({"envelope_version", "engine", "pack", "findings"})
_CORE_FINDING_KEYS = frozenset(
    {
        "envelope_version",
        "finding_id",
        "rule_id",
        "rule_version",
        "severity",
        "location",
        "evidence_hash",
        "confidence",
        "scanner",
        "timestamps",
        "message",
        "severity_raw",
        "fingerprint",
    }
)
_LOCATION_HASH_FIELDS = (
    "path",
    "start_line",
    "start_column",
    "end_line",
    "purl",
    "method",
    "endpoint",
)


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 encoded text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize an object to compact canonical RFC 8259 JSON for hashing."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def serialize_envelope(envelope: dict[str, Any]) -> str:
    """Serialize an envelope deterministically: sorted keys, 2-space indent, LF, trailing newline."""
    return (
        json.dumps(
            envelope,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")


def compute_evidence_hash(finding: HeaderFinding) -> str:
    """Compute SHA-256 hash over case-normalized header name and ordered observed values.

    Header names are lowercased per RFC 9110 §5.1 so header-name casing differences do not
    churn `evidence_hash` or `finding_id`, while original casing is preserved in
    `ext_http_observed_headers`. Structural CSP3, HSTS downgrade, and cookie findings
    include `evidence_context` to avoid collisions across policies, hops, or cookies.
    For `set-cookie`, the hash uses the canonical redacted value from `evidence_context`
    so cookie values are never hashed raw and attribute casing variants stay stable.
    """
    if (
        finding.header == "set-cookie"
        and finding.evidence_context is not None
        and "canonical_redacted" in finding.evidence_context
    ):
        observed_hashed = [
            [name.lower(), finding.evidence_context["canonical_redacted"]]
            for name, _ in finding.observed_headers
        ]
    else:
        observed_hashed = [
            [name.lower(), value] for name, value in finding.observed_headers
        ]
    payload: dict[str, Any] = {
        "header": finding.header,
        "observed": observed_hashed,
    }
    if finding.evidence_context is not None:
        payload["context"] = finding.evidence_context
    return sha256_hex(canonical_json(payload))


def compute_finding_id(
    *,
    scanner_name: str,
    rule_id: str,
    rule_version: str | None,
    location: dict[str, Any],
    evidence_hash: str,
) -> str:
    """Compute deterministic finding_id matching koality-findings-normalizer v0 contract."""
    normalized_location = {
        key: location[key]
        for key in _LOCATION_HASH_FIELDS
        if key in location and location[key] is not None
    }
    payload = {
        "evidence_hash": evidence_hash,
        "location": normalized_location,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner_name": scanner_name,
    }
    return sha256_hex(canonical_json(payload))


def _schema_path() -> Path:
    try:
        pkg_schema = (
            importlib.resources.files("http_posture") / "schemas" / SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = Path(__file__).resolve().parents[2] / "schemas" / SCHEMA_FILENAME
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate vendored schema {SCHEMA_FILENAME}")


def load_envelope_v0_schema() -> dict[str, Any]:
    """Load the vendored Draft 2020-12 findings envelope v0 schema."""
    return strict_json_loads(_schema_path().read_text(encoding="utf-8"))


def _build_format_checker() -> FormatChecker:
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        normalize_rfc3339_utc(value)
        return True

    return checker


def validate_envelope(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate an envelope object against the vendored v0 schema."""
    resolved_schema = schema if schema is not None else load_envelope_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")

    # Strict \A...\Z checks closing Python regex `$` trailing-newline matching gaps.
    if isinstance(data, dict):
        for key in data:
            if key not in _CORE_ENVELOPE_KEYS and (
                not isinstance(key, str) or not _EXT_KEY_RE.fullmatch(key)
            ):
                errors.append(f"{key!r}: invalid extension key (strict \\A...\\Z)")
        findings = data.get("findings")
        if isinstance(findings, list):
            for idx, finding in enumerate(findings):
                if not isinstance(finding, dict):
                    continue
                for key in finding:
                    if key not in _CORE_FINDING_KEYS and (
                        not isinstance(key, str) or not _EXT_KEY_RE.fullmatch(key)
                    ):
                        errors.append(
                            f"findings.{idx}.{key!r}: invalid extension key (strict \\A...\\Z)"
                        )
                for hash_field in ("finding_id", "evidence_hash"):
                    val = finding.get(hash_field)
                    if isinstance(val, str) and not _HEX64_RE.fullmatch(val):
                        errors.append(
                            f"findings.{idx}.{hash_field}: must match strict \\A[0-9a-f]{{64}}\\Z"
                        )
                timestamps = finding.get("timestamps")
                if isinstance(timestamps, dict):
                    for ts_field in ("ingested_at", "scan_time"):
                        if ts_field not in timestamps:
                            continue
                        ts_val = timestamps[ts_field]
                        if isinstance(
                            ts_val, str
                        ) and not _RFC3339_UTC_STRICT_RE.fullmatch(ts_val):
                            errors.append(
                                f"findings.{idx}.timestamps.{ts_field}: "
                                "must match strict RFC 3339 UTC format without trailing newline"
                            )
    return sorted(set(errors))


def _to_envelope_finding(
    item: HeaderFinding,
    *,
    location: dict[str, str],
    rule_version: str,
    ingested_at: str,
    scan_time: str | None,
) -> dict[str, Any]:
    evidence_hash = compute_evidence_hash(item)
    finding_id = compute_finding_id(
        scanner_name=ENGINE_NAME,
        rule_id=item.rule_id,
        rule_version=rule_version,
        location=location,
        evidence_hash=evidence_hash,
    )
    timestamps: dict[str, str] = {"ingested_at": ingested_at}
    if scan_time is not None:
        timestamps["scan_time"] = scan_time

    finding: dict[str, Any] = {
        "confidence": item.confidence,
        "envelope_version": ENVELOPE_VERSION,
        "evidence_hash": evidence_hash,
        "ext_http_check_scope": item.check_scope,
        "ext_http_header": item.header,
        "ext_http_observed_headers": [
            {"name": name, "value": value} for name, value in item.observed_headers
        ],
        "ext_http_reference": item.reference,
        "finding_id": finding_id,
        "location": dict(location),
        "message": item.message,
        "rule_id": item.rule_id,
        "rule_version": rule_version,
        "scanner": {
            "dialect_version": DIALECT_VERSION,
            "name": ENGINE_NAME,
            "output_dialect": OUTPUT_DIALECT,
            "version": __version__,
        },
        "severity": item.severity,
        "timestamps": timestamps,
    }
    if item.csp_tree is not None:
        finding["ext_http_csp_tree"] = item.csp_tree
    if item.report_only is not None:
        finding["ext_http_report_only"] = item.report_only
    if item.hsts_evidence is not None:
        finding["ext_http_hsts"] = item.hsts_evidence
    if item.cookie_evidence is not None:
        finding["ext_http_cookie"] = item.cookie_evidence
    return finding


def grade_capture(
    capture: HttpResponseCapture,
    *,
    policy: PolicyPack | None = None,
    ingested_at: str = DEFAULT_INGESTED_AT,
    bundle_meta: dict[str, Any] | None = None,
    validate: bool = True,
) -> dict[str, Any]:
    """Evaluate a capture and emit a findings-only envelope v0 dict (no letter grades/scores)."""
    try:
        normalized_ingested_at = normalize_rfc3339_utc(ingested_at)
    except ValueError as exc:
        raise InputError(f"Invalid --ingested-at timestamp: {exc}") from exc

    active_policy = policy if policy is not None else load_default_policy()
    path, endpoint = endpoint_location(capture.url)
    location = {"endpoint": endpoint, "path": path}

    result = evaluate_capture(capture, policy=active_policy)
    envelope_findings = [
        _to_envelope_finding(
            item,
            location=location,
            rule_version=active_policy.version,
            ingested_at=normalized_ingested_at,
            scan_time=capture.captured_at,
        )
        for item in result.findings
    ]
    sorted_findings = sorted(
        envelope_findings,
        key=lambda f: (
            f["finding_id"],
            f["rule_id"],
            f["location"]["path"],
            f["evidence_hash"],
            f["severity"],
            f["confidence"],
            canonical_json(f),
        ),
    )

    envelope: dict[str, Any] = {
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
        },
        "envelope_version": ENVELOPE_VERSION,
        "ext_http_capture": {
            "body_sha256": capture.body_sha256,
            "duplicate_header_names": duplicate_header_names(capture.headers),
            "header_count": len(capture.headers),
            "redirect_count": len(capture.redirect_chain),
            "status": capture.status,
            "url": endpoint,
        },
        "ext_http_checks_evaluated": list(EVALUATED_HEADERS),
        "ext_http_cookies": result.cookies,
        "ext_http_csp_policies": result.csp_policies,
        "ext_http_hsts": result.hsts_summary,
        "ext_http_mode": "offline-bundle" if bundle_meta is not None else capture.mode,
        "ext_http_slice": "4" if bundle_meta is not None else "2",
        "findings": sorted_findings,
        "pack": {
            "name": active_policy.name,
            "version": active_policy.version,
        },
    }
    if bundle_meta is not None:
        envelope["ext_http_bundle"] = bundle_meta

    if validate:
        errors = validate_envelope(envelope)
        if errors:
            raise RuntimeError(
                "Generated envelope failed v0 schema validation: " + "; ".join(errors)
            )
    return envelope
