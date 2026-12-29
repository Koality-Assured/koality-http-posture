"""Hardened file I/O, path safety, and Unicode validation helpers."""

from __future__ import annotations

import os
import re
import stat
import tempfile
import unicodedata
from pathlib import Path
from typing import Iterable

from http_posture.models import InputError

_READ_CHUNK_BYTES = 64 * 1024

_RESERVED_DOS_DEVICES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM0",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT0",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
    }
)
# Superscript digits accepted by Win32 device name normalization (e.g. COM¹, LPT²).
_SUPERSCRIPT_DIGIT_MAP = str.maketrans("\u00b9\u00b2\u00b3", "123")
_DRIVE_RELATIVE_RE = re.compile(r"\A[A-Za-z]:(?![/\\])")
_DRIVE_PREFIX_RE = re.compile(r"\A[A-Za-z]:[/\\]")
_WIN_ABS_DRIVE_RE = re.compile(r"\A[A-Za-z]:")


def find_forbidden_unicode(text: str, *, allow_tab: bool = False) -> str | None:
    """Return a description of the first forbidden Unicode char, or None if clean.

    Rejects Unicode categories Cc (C0, DEL, C1), Cf (BiDi/zero-width/BOM),
    Cs (unpaired surrogates), and U+2028/U+2029 line/paragraph separators.
    """
    for ch in text:
        code = ord(ch)
        if allow_tab and code == 0x09:
            continue
        if code in (0x2028, 0x2029):
            return f"U+{code:04X} (line/paragraph separator)"
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs"):
            return f"U+{code:04X} (category {cat})"
    return None


def reject_forbidden_unicode(
    text: str,
    label: str,
    *,
    allow_tab: bool = False,
) -> str:
    """Raise InputError if text contains forbidden Cc/Cf/Cs/U+2028/U+2029 characters."""
    bad = find_forbidden_unicode(text, allow_tab=allow_tab)
    if bad is not None:
        raise InputError(f"{label} contains forbidden Unicode character {bad}")
    return text


def is_reparse_point(path: str | Path, st: os.stat_result) -> bool:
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


def _is_reserved_dos_name(component: str) -> bool:
    """Return True if a single path component names a reserved DOS/Windows device."""
    stripped = component.rstrip(" .")
    if not stripped:
        return False
    stem = stripped.split(".", 1)[0].rstrip(" ").translate(_SUPERSCRIPT_DIGIT_MAP)
    stem_ascii_upper = stem.translate(
        str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    )
    return stem_ascii_upper in _RESERVED_DOS_DEVICES


def _split_root_and_parts(raw: str) -> tuple[str, list[str]]:
    """Split a path string into its lexical root prefix and raw non-empty components.

    Does NOT normalize or collapse '.' or '..' segments.
    """
    normalized_sep = raw.replace("\\", "/")
    if len(normalized_sep) >= 3 and _DRIVE_PREFIX_RE.match(normalized_sep):
        drive = normalized_sep[:2]
        sep = "\\" if os.name == "nt" else "/"
        root = drive + sep
        rest = normalized_sep[3:]
    elif normalized_sep.startswith("//"):
        parts = [p for p in normalized_sep[2:].split("/") if p]
        if len(parts) < 2:
            return ("\\\\" if os.name == "nt" else "//"), parts
        sep = "\\" if os.name == "nt" else "/"
        root = f"{sep}{sep}{parts[0]}{sep}{parts[1]}{sep}"
        return root, parts[2:]
    elif normalized_sep.startswith("/"):
        root = "/"
        rest = normalized_sep[1:]
    else:
        root = ""
        rest = normalized_sep

    parts = [p for p in rest.split("/") if p]
    return root, parts


def _build_prefix_chain(raw_abs: str) -> list[str]:
    """Build every lexical prefix of an absolute path WITHOUT collapsing '..'."""
    root, parts = _split_root_and_parts(raw_abs)
    if not root:
        return []
    prefixes: list[str] = [root]
    sep = "\\" if os.name == "nt" and _WIN_ABS_DRIVE_RE.match(root) else os.sep
    if os.name == "nt" and root.startswith("\\\\"):
        sep = "\\"
    current = root
    for part in parts:
        if current.endswith(("/", "\\")):
            current = current + part
        else:
            current = current + sep + part
        prefixes.append(current)
    return prefixes


def _make_lexical_abs(raw: str) -> str:
    """Anchor a path to cwd without collapsing '..' or dereferencing links."""
    if os.path.isabs(raw) or _DRIVE_PREFIX_RE.match(raw):
        return raw
    cwd = os.getcwd()
    sep = os.sep
    if cwd.endswith(("/", "\\")):
        return cwd + raw
    return cwd + sep + raw


def validate_safe_relative_entry(name: str, *, label: str = "bundle entry") -> str:
    """Strictly validate a single-segment relative filename used inside a bundle."""
    if not isinstance(name, str) or not name:
        raise InputError(f"Unsafe {label}: filename must be a non-empty string")
    reject_forbidden_unicode(name, f"Unsafe {label}")
    if name != name.strip():
        raise InputError(f"Unsafe {label}: leading or trailing whitespace in {name!r}")
    if name in (".", ".."):
        raise InputError(f"Unsafe {label}: relative traversal segment {name!r}")
    if "/" in name or "\\" in name:
        raise InputError(
            f"Unsafe {label}: path separators are not permitted in {name!r}"
        )
    if ":" in name:
        raise InputError(
            f"Unsafe {label}: colon/ADS/drive specifier is not permitted in {name!r}"
        )
    if name.endswith((".", " ")):
        raise InputError(f"Unsafe {label}: trailing dot or space in {name!r}")
    if _is_reserved_dos_name(name):
        raise InputError(f"Unsafe {label}: reserved DOS device name {name!r}")
    return name


def validate_safe_host_path(
    path: str | Path,
    *,
    label: str = "path",
    allow_missing: bool = False,
) -> Path:
    """Validate a host filesystem path and reject unsafe syntax, symlinks, and NTFS junctions.

    Walks BOTH the non-collapsed lexical path prefixes (blocks `junc_dir\\..\\outside`)
    AND the `os.path.normpath`-collapsed prefixes (blocks Win32 `no_such_dir\\..\\junc_dir\\file`).
    """
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw:
        raise InputError(f"Invalid {label}: path must be a non-empty string")
    reject_forbidden_unicode(raw, f"Invalid {label}")

    raw_norm_sep = raw.replace("\\", "/")
    if raw_norm_sep.startswith(("//?/", "//./")) or raw_norm_sep in ("//?", "//."):
        raise InputError(
            f"Unsafe {label}: extended-length or device namespace path not allowed: {raw!r}"
        )
    if raw.endswith(("/", "\\")):
        raise InputError(
            f"Unsafe {label}: trailing path separator not allowed: {raw!r}"
        )
    if _DRIVE_RELATIVE_RE.match(raw):
        raise InputError(
            f"Unsafe {label}: Windows drive-relative path not allowed: {raw!r}"
        )
    if raw.startswith("\\") and not raw.startswith("\\\\"):
        raise InputError(
            f"Unsafe {label}: rooted path without drive not allowed: {raw!r}"
        )
    if os.name == "nt" and raw.startswith("/"):
        raise InputError(
            f"Unsafe {label}: rooted path without drive not allowed: {raw!r}"
        )

    _root, components = _split_root_and_parts(raw)
    if not components:
        raise InputError(f"Unsafe {label}: path must refer to a named entry: {raw!r}")
    for comp in components:
        if ":" in comp:
            raise InputError(
                f"Unsafe {label}: alternate data stream or colon not allowed in {comp!r}"
            )
        if comp not in (".", ".."):
            if comp.endswith((".", " ")):
                raise InputError(
                    f"Unsafe {label}: trailing dot or space not allowed in {comp!r}"
                )
            if _is_reserved_dos_name(comp):
                raise InputError(
                    f"Unsafe {label}: reserved DOS device name not allowed: {comp!r}"
                )

    raw_abs = _make_lexical_abs(raw)
    norm_abs = os.path.normpath(raw_abs)

    # Check BOTH non-collapsed and normpath-collapsed prefixes for symlinks/junctions.
    raw_prefixes = _build_prefix_chain(raw_abs)
    norm_prefixes = _build_prefix_chain(norm_abs)

    seen: set[str] = set()
    target_stat: os.stat_result | None = None
    norm_missing = False

    # 1. Walk non-collapsed lexical prefixes (blocks junc_dir\..\outside).
    # Continue past missing segments so later segments or the normpath walk still run.
    raw_hit_missing = False
    for prefix in raw_prefixes:
        key = os.path.normcase(prefix)
        if key in seen:
            continue
        seen.add(key)
        if raw_hit_missing:
            continue
        try:
            st = os.lstat(prefix)
        except FileNotFoundError:
            raw_hit_missing = True
            continue
        except OSError as exc:
            raise InputError(f"Failed to inspect {label} '{prefix}': {exc}") from exc
        if is_reparse_point(prefix, st):
            raise InputError(f"Refusing symlink or NTFS junction in {label}: {prefix}")

    # 2. Walk normpath-collapsed prefixes (blocks Win32 no_such_dir\..\junc_dir\file).
    for idx, prefix in enumerate(norm_prefixes):
        try:
            st = os.lstat(prefix)
        except FileNotFoundError:
            norm_missing = True
            if idx == len(norm_prefixes) - 1:
                target_stat = None
            break
        except OSError as exc:
            raise InputError(f"Failed to inspect {label} '{prefix}': {exc}") from exc
        if is_reparse_point(prefix, st):
            raise InputError(f"Refusing symlink or NTFS junction in {label}: {prefix}")
        if idx == len(norm_prefixes) - 1:
            target_stat = st

    if norm_missing or target_stat is None:
        if not allow_missing:
            raise InputError(f"{label.capitalize()} not found: {raw}")
    if raw_hit_missing and ".." in components:
        raise InputError(
            f"Unsafe {label}: traversal through non-existent directory: {raw!r}"
        )

    return Path(norm_abs)


def read_regular_file_bytes(
    path: str | Path,
    *,
    max_bytes: int,
    label: str = "file",
) -> bytes:
    """Safely read a regular file via a single non-following file descriptor."""
    safe_path = validate_safe_host_path(path, label=label, allow_missing=False)
    return read_validated_regular_file_bytes(
        safe_path, max_bytes=max_bytes, label=label
    )


def read_validated_regular_file_bytes(
    safe_path: Path,
    *,
    max_bytes: int,
    label: str = "file",
) -> bytes:
    """Read an already-validated regular file path via a single os.open descriptor."""
    try:
        lstat_res = os.lstat(safe_path)
    except FileNotFoundError as exc:
        raise InputError(f"{label.capitalize()} not found: {safe_path}") from exc
    except OSError as exc:
        raise InputError(f"Failed to stat {label} '{safe_path}': {exc}") from exc

    if is_reparse_point(safe_path, lstat_res):
        raise InputError(f"Refusing symlink or NTFS junction in {label}: {safe_path}")
    if not stat.S_ISREG(lstat_res.st_mode):
        raise InputError(f"{label.capitalize()} must be a regular file: {safe_path}")
    if lstat_res.st_size > max_bytes:
        raise InputError(
            f"{label.capitalize()} exceeds maximum allowed size ({max_bytes} bytes): {safe_path}"
        )

    flags = os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)

    try:
        fd = os.open(os.fspath(safe_path), flags)
    except OSError as exc:
        raise InputError(f"Failed to open {label} '{safe_path}': {exc}") from exc

    try:
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise InputError(f"{label.capitalize()} is not a regular file: {safe_path}")
        if (fstat_res.st_dev, fstat_res.st_ino) != (
            lstat_res.st_dev,
            lstat_res.st_ino,
        ):
            raise InputError(
                f"{label.capitalize()} changed during open (TOCTOU detected): {safe_path}"
            )
        if fstat_res.st_size > max_bytes:
            raise InputError(
                f"{label.capitalize()} exceeds maximum allowed size ({max_bytes} bytes): {safe_path}"
            )

        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes - total + 1
            to_read = min(_READ_CHUNK_BYTES, remaining)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise InputError(
                    f"{label.capitalize()} exceeds maximum allowed size ({max_bytes} bytes): {safe_path}"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise InputError(f"Failed to read {label} '{safe_path}': {exc}") from exc
    finally:
        os.close(fd)


def _check_no_collision(
    target: Path,
    target_stat: os.stat_result | None,
    forbidden_paths: Iterable[str | Path],
    label: str,
) -> None:
    target_real = os.path.normcase(os.path.realpath(os.fspath(target)))
    for other in forbidden_paths:
        other_str = os.fspath(other)
        if not other_str or other_str == "-":
            continue
        other_real = os.path.normcase(os.path.realpath(other_str))
        if target_real == other_real:
            raise InputError(
                f"Refusing to overwrite protected path '{other_str}' with {label}"
            )
        # Also block writing inside a forbidden directory (e.g. --out bundle/response.json).
        try:
            other_st = os.lstat(other_str)
        except OSError:
            continue
        if target_stat is not None and os.path.samestat(target_stat, other_st):
            raise InputError(
                f"Refusing to overwrite protected file '{other_str}' with {label}"
            )
        if stat.S_ISDIR(other_st.st_mode):
            try:
                if os.path.commonpath([target_real, other_real]) == other_real:
                    raise InputError(
                        f"Refusing to write {label} inside protected directory '{other_str}'"
                    )
            except ValueError:
                pass
            # Defense-in-depth against path aliasing (e.g. subst, 8.3 short names, bind mounts).
            for ancestor in target.parents:
                try:
                    anc_st = os.lstat(ancestor)
                except OSError:
                    continue
                if os.path.samestat(anc_st, other_st):
                    raise InputError(
                        f"Refusing to write {label} inside protected directory '{other_str}'"
                    )


def atomic_write_bytes(
    path: str | Path,
    data: bytes,
    *,
    label: str = "output file",
    forbidden_paths: Iterable[str | Path] = (),
    create_parents: bool = True,
) -> Path:
    """Atomically write bytes to a safe regular file target.

    Performs dual symlink/junction path validation, target `os.lstat` probe,
    collision checks (`normcase(realpath)` + `os.path.samestat`), POSIX `os.fchmod`
    mode preservation, `fsync`, and `os.replace`.
    """
    target = validate_safe_host_path(path, label=label, allow_missing=True)

    target_stat: os.stat_result | None = None
    existing_mode: int | None = None
    try:
        target_stat = os.lstat(target)
    except FileNotFoundError:
        target_stat = None
    except OSError as exc:
        raise InputError(f"Failed to probe {label} '{target}': {exc}") from exc

    if target_stat is not None:
        if is_reparse_point(target, target_stat):
            raise InputError(f"Refusing symlink or NTFS junction as {label}: {target}")
        if not stat.S_ISREG(target_stat.st_mode):
            raise InputError(f"{label.capitalize()} must be a regular file: {target}")
        existing_mode = stat.S_IMODE(target_stat.st_mode)

    _check_no_collision(target, target_stat, forbidden_paths, label)

    parent = target.parent
    if create_parents:
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise InputError(
                f"Failed to create parent directory for {label} '{target}': {exc}"
            ) from exc
    # Re-validate parent is a real directory (not a symlink/junction).
    try:
        parent_st = os.lstat(parent)
    except OSError as exc:
        raise InputError(
            f"Failed to inspect parent directory for {label} '{target}': {exc}"
        ) from exc
    if is_reparse_point(parent, parent_st) or not stat.S_ISDIR(parent_st.st_mode):
        raise InputError(f"Refusing unsafe parent directory for {label}: {parent}")

    tmp_fd: int | None = None
    tmp_path: str | None = None
    try:
        tmp_fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=os.fspath(parent))
        if existing_mode is not None and hasattr(os, "fchmod"):
            os.fchmod(tmp_fd, existing_mode)

        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise OSError("short write returned 0 bytes")
            written += n

        os.fsync(tmp_fd)
        os.close(tmp_fd)
        tmp_fd = None

        os.replace(tmp_path, target)
        tmp_path = None
        return target
    except OSError as exc:
        raise InputError(f"Failed to write {label} '{target}': {exc}") from exc
    finally:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
