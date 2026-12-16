"""Symlink/reparse-point safety, create-only outputs, bounded reads, and deterministic redaction."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any

from preopen.errors import UnableError

DEFAULT_MAX_FILE_BYTES = 1024 * 1024  # 1 MiB per scanned text file

_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

_HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)[A-Za-z]:\\Users\\[^\\\s\"',;<>|]+"),
    re.compile(r"(?i)[A-Za-z]:/Users/[^/\s\"',;<>|]+"),
    re.compile(r"/Users/[^/\s\"',;<>|]+"),
    re.compile(r"/home/[^/\s\"',;<>|]+"),
)

_SECRET_SCRUB_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{6,}\b"), "github_pat_***REDACTED***"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{6,}\b"), "ghp_***REDACTED***"),
    (re.compile(r"\bsk-[A-Za-z0-9._-]{8,}\b"), "sk-***REDACTED***"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{8,}\b"), "AIza***REDACTED***"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{8,}\b"), "AKIA***REDACTED***"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{8,}\b"), "xoxb-***REDACTED***"),
    (re.compile(r"\bglpat-[0-9A-Za-z_-]{8,}\b"), "glpat-***REDACTED***"),
    (re.compile(r"\bnpm_[0-9A-Za-z]{8,}\b"), "npm_***REDACTED***"),
    (re.compile(r"\bhf_[0-9A-Za-z]{8,}\b"), "hf_***REDACTED***"),
    (
        re.compile(r"(?i)\bBearer\s+(?!\$\{)(?!\$[A-Za-z_])[A-Za-z0-9._~+/=-]{8,}"),
        "Bearer ***REDACTED***",
    ),
    (
        re.compile(r"(?i)\bBasic\s+(?!\$\{)(?!\$[A-Za-z_])[A-Za-z0-9+/=]{8,}"),
        "Basic ***REDACTED***",
    ),
)


def is_invisible_or_trojan_codepoint(cp: int) -> bool:
    """Return True if Unicode codepoint is in Trojan-Source / invisible smuggling ranges."""
    return (
        (0x200B <= cp <= 0x200F)
        or (0x202A <= cp <= 0x202E)
        or (0x2060 <= cp <= 0x2064)
        or (0x2066 <= cp <= 0x2069)
        or (cp == 0xFEFF)
        or (0xE0000 <= cp <= 0xE007F)
    )


def escape_invisible_chars(text: str) -> str:
    """Replace invisible/bidi Unicode characters with visible `<U+XXXX>` markers."""
    parts: list[str] = []
    for ch in text:
        cp = ord(ch)
        if is_invisible_or_trojan_codepoint(cp):
            parts.append(f"<U+{cp:04X}>")
        else:
            parts.append(ch)
    return "".join(parts)


def _runtime_home_variants() -> tuple[str, ...]:
    """Return concrete non-root home directory strings for runtime redaction."""
    try:
        home = Path.home()
    except RuntimeError:
        return ()
    variants: list[str] = []
    for candidate in (str(home), home.as_posix()):
        cleaned = candidate.rstrip("\\/")
        if len(cleaned) >= 4 and cleaned not in variants:
            variants.append(cleaned)
    return tuple(variants)


def redact_host_paths(text: str) -> str:
    """Replace OS user home paths with `<USER_HOME>` deterministically."""
    out = text
    for home_str in _runtime_home_variants():
        if home_str in out:
            out = out.replace(home_str, "<USER_HOME>")
    for pattern in _HOST_PATH_PATTERNS:
        out = pattern.sub("<USER_HOME>", out)
    return out


def scrub_secrets(text: str) -> str:
    """Scrub known secret token prefixes so raw credentials never appear in artifacts."""
    out = text
    for pattern, replacement in _SECRET_SCRUB_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def redact_text(text: str, scrub_secret_tokens: bool = True) -> str:
    """Redact host user paths (and optionally secret tokens) from a string."""
    out = redact_host_paths(text)
    if scrub_secret_tokens:
        out = scrub_secrets(out)
    return out


def redact_snippet(text: str, max_len: int = 160) -> str:
    """Produce a single-line, redacted, invisible-escaped snippet capped at max_len chars."""
    single = " ".join(escape_invisible_chars(text).strip().split())
    safe = redact_text(single, scrub_secret_tokens=True)
    if len(safe) > max_len:
        return safe[: max_len - 3] + "..."
    return safe


def redact_data(value: Any, scrub_secret_tokens: bool = True) -> Any:
    """Recursively redact strings in JSON-compatible Python data structures."""
    if isinstance(value, str):
        return redact_text(value, scrub_secret_tokens=scrub_secret_tokens)
    if isinstance(value, list):
        return [redact_data(item, scrub_secret_tokens=scrub_secret_tokens) for item in value]
    if isinstance(value, dict):
        return {
            (redact_text(k, scrub_secret_tokens=scrub_secret_tokens) if isinstance(k, str) else k): redact_data(
                v, scrub_secret_tokens=scrub_secret_tokens
            )
            for k, v in value.items()
        }
    return value


def format_display_path(path: Path) -> str:
    """Format a path safely for CLI output and reports with host-path redaction."""
    return redact_host_paths(path.as_posix())


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if path is a POSIX symlink or Windows reparse point/junction."""
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _WIN_REPARSE_ATTR)


def check_not_symlink(path: Path, label: str = "path") -> None:
    """Reject symlinks and Windows reparse points/junctions explicitly."""
    if is_symlink_or_reparse_point(path):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(path)}",
        )


def check_safe_parent(path: Path, label: str = "output") -> None:
    """Ensure the immediate parent is not a symlink/reparse point and not an existing file."""
    parent = path.parent
    if is_symlink_or_reparse_point(parent):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point parent directory for {label}: {format_display_path(parent)}",
        )
    if parent.exists() and not parent.is_dir():
        raise UnableError(
            "E_OUTPUT_PARENT_INVALID",
            f"Output parent exists and is not a directory: {format_display_path(parent)}",
        )


def read_text_bounded(path: Path, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> tuple[str | None, str | None]:
    """Read a regular non-symlink text file safely up to max_bytes.

    Returns (text, None) on success, or (None, skip_reason) when skipped (symlink, too_large, binary, unreadable).
    """
    if is_symlink_or_reparse_point(path):
        return None, "symlink"
    try:
        st = os.lstat(path)
    except OSError:
        return None, "unreadable"
    if not stat.S_ISREG(st.st_mode):
        return None, "not_regular"
    if st.st_size > max_bytes:
        return None, "too_large"
    try:
        raw = path.read_bytes()
    except OSError:
        return None, "unreadable"
    if b"\x00" in raw:
        return None, "binary"
    return raw.decode("utf-8", errors="replace"), None


def write_create_only_file(path: Path, content: str) -> Path:
    """Write a brand-new UTF-8 file safely; refuses existing files and symlinks."""
    check_not_symlink(path, label="output file")
    check_safe_parent(path, label="output file")

    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        )

    path.parent.mkdir(parents=True, exist_ok=True)
    payload = content.encode("utf-8")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(str(path), flags, 0o644)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError("E_OUTPUT_WRITE_FAILED", f"Failed to create {format_display_path(path)}: {exc}") from exc

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except OSError as exc:
        raise UnableError("E_OUTPUT_WRITE_FAILED", f"Failed to write {format_display_path(path)}: {exc}") from exc

    return path


def create_output_dir(path: Path) -> Path:
    """Create a brand-new output directory; refuses symlinks/reparse points or any existing path."""
    check_not_symlink(path, label="output directory")
    check_safe_parent(path, label="output directory")
    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output directory: {format_display_path(path)}",
        )
    try:
        path.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output directory: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_CREATE_FAILED",
            f"Failed to create directory {format_display_path(path)}: {exc}",
        ) from exc
    return path
