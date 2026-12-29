"""Versioned policy pack models and strict loader (Slice 2)."""

from __future__ import annotations

import importlib.resources
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from http_posture.models import InputError, strict_json_loads

DEFAULT_POLICY_FILENAME = "http-headers-slice2.json"
MAX_POLICY_BYTES = 1024 * 1024  # 1 MiB ceiling for policy pack JSON files.
# Match hsts._MAX_INT_DIGITS = 18 so comparisons stay bounded and JSON-safe.
MAX_MAX_AGE_SECONDS = 10**18 - 1

_ALLOWED_ROOT_KEYS = frozenset({"name", "version", "hsts", "cookies"})
_ALLOWED_HSTS_KEYS = frozenset(
    {"min_max_age_seconds", "require_include_subdomains", "note_preload"}
)
_ALLOWED_COOKIE_KEYS = frozenset(
    {
        "require_secure",
        "require_httponly",
        "require_samesite",
        "allowed_samesite",
        "enforce_prefixes",
    }
)
# Strict SemVer 2.0.0: no leading zeros on numeric identifiers, no empty dot identifiers.
_SEMVER_RE = re.compile(
    r"\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
_VALID_SAMESITE_CANONICAL: dict[str, str] = {
    "strict": "Strict",
    "lax": "Lax",
    "none": "None",
}


@dataclass(frozen=True)
class HstsPolicy:
    """Policy thresholds for RFC 6797 Strict-Transport-Security evaluation."""

    min_max_age_seconds: int = 31536000
    require_include_subdomains: bool = True
    note_preload: bool = True


@dataclass(frozen=True)
class CookiePolicy:
    """Policy requirements for Set-Cookie flag and prefix evaluation."""

    require_secure: bool = True
    require_httponly: bool = True
    require_samesite: bool = True
    allowed_samesite: frozenset[str] = frozenset({"strict", "lax", "none"})
    enforce_prefixes: bool = True


@dataclass(frozen=True)
class PolicyPack:
    """Versioned posture evaluation policy pack."""

    name: str
    version: str
    hsts: HstsPolicy
    cookies: CookiePolicy


def _require_bool(obj: dict[str, Any], key: str, section: str) -> bool:
    val = obj[key]
    if not isinstance(val, bool):
        raise InputError(f"Policy field '{section}.{key}' must be a boolean")
    return val


def _require_non_neg_int(
    obj: dict[str, Any],
    key: str,
    section: str,
    *,
    max_value: int | None = None,
) -> int:
    val = obj[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise InputError(
            f"Policy field '{section}.{key}' must be a non-negative integer"
        )
    if max_value is not None and val > max_value:
        raise InputError(
            f"Policy field '{section}.{key}' exceeds maximum allowed value ({max_value})"
        )
    return val


def _ascii_lower(text: str) -> str:
    return text.translate(
        str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
    )


def parse_policy_dict(raw: Any) -> PolicyPack:
    """Strictly validate a decoded policy pack JSON object."""
    if not isinstance(raw, dict):
        raise InputError("Policy pack JSON root must be an object")
    unknown_root = set(raw.keys()) - _ALLOWED_ROOT_KEYS
    if unknown_root:
        raise InputError(
            f"Policy pack contains unexpected field(s): {sorted(unknown_root)}"
        )
    for req in _ALLOWED_ROOT_KEYS:
        if req not in raw:
            raise InputError(f"Policy pack is missing required field '{req}'")

    name = raw["name"]
    if (
        not isinstance(name, str)
        or not name
        or name != name.strip()
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name)
    ):
        raise InputError("Policy field 'name' must be a non-empty string")

    version = raw["version"]
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version):
        raise InputError(
            f"Policy field 'version' must be a valid semver string, got {version!r}"
        )

    hsts_raw = raw["hsts"]
    if not isinstance(hsts_raw, dict):
        raise InputError("Policy field 'hsts' must be a JSON object")
    unknown_hsts = set(hsts_raw.keys()) - _ALLOWED_HSTS_KEYS
    if unknown_hsts:
        raise InputError(
            f"Policy 'hsts' contains unexpected field(s): {sorted(unknown_hsts)}"
        )
    for req in _ALLOWED_HSTS_KEYS:
        if req not in hsts_raw:
            raise InputError(f"Policy 'hsts' is missing required field '{req}'")
    hsts_policy = HstsPolicy(
        min_max_age_seconds=_require_non_neg_int(
            hsts_raw,
            "min_max_age_seconds",
            "hsts",
            max_value=MAX_MAX_AGE_SECONDS,
        ),
        require_include_subdomains=_require_bool(
            hsts_raw, "require_include_subdomains", "hsts"
        ),
        note_preload=_require_bool(hsts_raw, "note_preload", "hsts"),
    )

    cookies_raw = raw["cookies"]
    if not isinstance(cookies_raw, dict):
        raise InputError("Policy field 'cookies' must be a JSON object")
    unknown_cookies = set(cookies_raw.keys()) - _ALLOWED_COOKIE_KEYS
    if unknown_cookies:
        raise InputError(
            f"Policy 'cookies' contains unexpected field(s): {sorted(unknown_cookies)}"
        )
    for req in _ALLOWED_COOKIE_KEYS:
        if req not in cookies_raw:
            raise InputError(f"Policy 'cookies' is missing required field '{req}'")

    allowed_raw = cookies_raw["allowed_samesite"]
    if not isinstance(allowed_raw, list) or not allowed_raw:
        raise InputError(
            "Policy field 'cookies.allowed_samesite' must be a non-empty list of SameSite values"
        )
    allowed_set: set[str] = set()
    for idx, item in enumerate(allowed_raw):
        if not isinstance(item, str):
            raise InputError(
                f"Policy field 'cookies.allowed_samesite[{idx}]' must be a string"
            )
        norm = _ascii_lower(item)
        if norm not in _VALID_SAMESITE_CANONICAL:
            raise InputError(
                f"Policy field 'cookies.allowed_samesite[{idx}]' must be one of Strict, Lax, None; got {item!r}"
            )
        if norm in allowed_set:
            raise InputError(
                f"Policy field 'cookies.allowed_samesite' contains duplicate value {item!r}"
            )
        allowed_set.add(norm)

    cookie_policy = CookiePolicy(
        require_secure=_require_bool(cookies_raw, "require_secure", "cookies"),
        require_httponly=_require_bool(cookies_raw, "require_httponly", "cookies"),
        require_samesite=_require_bool(cookies_raw, "require_samesite", "cookies"),
        allowed_samesite=frozenset(allowed_set),
        enforce_prefixes=_require_bool(cookies_raw, "enforce_prefixes", "cookies"),
    )

    return PolicyPack(
        name=name,
        version=version,
        hsts=hsts_policy,
        cookies=cookie_policy,
    )


def _default_policy_path() -> Path:
    try:
        pkg_policy = (
            importlib.resources.files("http_posture")
            / "policies"
            / DEFAULT_POLICY_FILENAME
        )
        if pkg_policy.is_file():
            return Path(str(pkg_policy))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_policy = (
        Path(__file__).resolve().parents[2] / "policies" / DEFAULT_POLICY_FILENAME
    )
    if repo_policy.is_file():
        return repo_policy

    raise FileNotFoundError(
        f"Could not locate bundled policy pack {DEFAULT_POLICY_FILENAME}"
    )


def _is_reparse_point(path: Path, st: os.stat_result) -> bool:
    """Return True for symlinks, NTFS junctions, or Windows reparse points."""
    if stat.S_ISLNK(st.st_mode):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None and isjunction(path):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if reparse_flag and (getattr(st, "st_file_attributes", 0) & reparse_flag):
        return True
    return False


def _validate_policy_path_no_links(path: str | Path) -> Path:
    """Walk every ancestor component without resolving links; reject symlinks/junctions."""
    # os.path.abspath does NOT dereference symlinks or NTFS junctions (unlike Path.resolve).
    abs_path = Path(os.path.abspath(os.fspath(path)))
    chain = list(reversed(abs_path.parents)) + [abs_path]

    target_stat: os.stat_result | None = None
    for component in chain:
        try:
            st = os.lstat(component)
        except FileNotFoundError as exc:
            raise InputError(f"Policy pack file not found: {path}") from exc
        except OSError as exc:
            raise InputError(
                f"Failed to inspect policy pack path '{component}': {exc}"
            ) from exc
        if _is_reparse_point(component, st):
            raise InputError(
                f"Refusing symlink or NTFS junction in policy pack path: {component}"
            )
        target_stat = st

    if target_stat is None or not stat.S_ISREG(target_stat.st_mode):
        raise InputError(f"Policy pack path must be a regular file: {path}")
    if target_stat.st_size > MAX_POLICY_BYTES:
        raise InputError(
            f"Policy pack file exceeds maximum allowed size ({MAX_POLICY_BYTES} bytes): {path}"
        )
    return abs_path


def _read_policy_bytes_bounded(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(MAX_POLICY_BYTES + 1)
    except OSError as exc:
        raise InputError(f"Failed to read policy pack '{path}': {exc}") from exc
    if len(raw) > MAX_POLICY_BYTES:
        raise InputError(
            f"Policy pack file exceeds maximum allowed size ({MAX_POLICY_BYTES} bytes): {path}"
        )
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"Failed to decode UTF-8 policy pack '{path}': {exc}") from exc


def load_policy_file(path: str | Path) -> PolicyPack:
    """Load and strictly validate a versioned policy pack JSON file.

    Rejects symlinks/NTFS junctions anywhere in the path and enforces MAX_POLICY_BYTES.
    """
    safe_path = _validate_policy_path_no_links(path)
    return parse_policy_dict(strict_json_loads(_read_policy_bytes_bounded(safe_path)))


def load_default_policy() -> PolicyPack:
    """Load the bundled default Slice 2 policy pack."""
    default_path = _default_policy_path()
    return parse_policy_dict(
        strict_json_loads(_read_policy_bytes_bounded(default_path))
    )
