"""Hardened quarantine git clone command generator and offline-testable clone runner."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

from preopen import __version__
from preopen.errors import UnableError
from preopen.safety import (
    DEFAULT_MAX_FILE_BYTES,
    check_not_symlink,
    check_safe_parent,
    format_display_path,
    redact_data,
    redact_text,
)
from preopen.scanner import scan_repo

HARDENED_GIT_FLAGS: tuple[str, ...] = (
    "--config",
    "core.hooksPath=/dev/null",
    "--config",
    "core.fsmonitor=false",
    "--config",
    "core.symlinks=false",
)


def validate_repo_url(repo_url: str) -> str:
    """Validate repository URL/path to block empty inputs and git option injection."""
    cleaned = repo_url.strip()
    if not cleaned:
        raise UnableError("E_INVALID_REPO_URL", "Repository URL must not be empty.")
    if cleaned.startswith("-"):
        raise UnableError(
            "E_INVALID_REPO_URL",
            "Refusing repository URL starting with '-' to prevent git option injection.",
        )
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise UnableError("E_INVALID_REPO_URL", "Repository URL contains illegal control characters.")
    return cleaned


def derive_default_dest(repo_url: str) -> str:
    """Derive a safe local directory name from a git URL or local bare repo path."""
    trimmed = repo_url.rstrip("/\\")
    if ":" in trimmed and "://" not in trimmed and not re.match(r"^[A-Za-z]:[/\\]", trimmed):
        # SCP-like syntax: git@github.com:org/repo.git
        trimmed = trimmed.split(":", 1)[1]
    tail = re.split(r"[/\\]", trimmed)[-1]
    if tail.lower().endswith(".git"):
        tail = tail[:-4]
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", tail).strip(".-")
    return safe or "quarantined-repo"


def _validate_dest_str(dest: str) -> str:
    cleaned = dest.strip()
    if not cleaned:
        raise UnableError("E_INVALID_DEST", "Destination path must not be empty.")
    if cleaned.startswith("-"):
        raise UnableError("E_INVALID_DEST", "Destination path must not start with '-'.")
    if any(ch in cleaned for ch in ("\x00", "\r", "\n")):
        raise UnableError("E_INVALID_DEST", "Destination path contains illegal control characters.")
    return cleaned


def build_quarantine_command(repo_url: str, dest: str | None = None) -> dict[str, Any]:
    """Construct the hardened git clone + preopen scan quarantine command string."""
    url = validate_repo_url(repo_url)
    target_dest = _validate_dest_str(dest) if dest is not None else derive_default_dest(url)

    clone_argv = ["git", "clone", *HARDENED_GIT_FLAGS, url, target_dest]
    scan_argv = ["preopen", "scan", target_dest]

    clone_cmd = " ".join(shlex.quote(tok) for tok in clone_argv)
    scan_cmd = " ".join(shlex.quote(tok) for tok in scan_argv)
    full_cmd = f"{clone_cmd} && {scan_cmd}"

    return redact_data(
        {
            "status": "ok",
            "exit_code": 0,
            "preopen_version": __version__,
            "repo_url": url,
            "dest": target_dest,
            "git_flags": list(HARDENED_GIT_FLAGS),
            "command": full_cmd,
        },
        scrub_secret_tokens=True,
    )


def run_quarantine_clone(
    repo_url: str,
    dest: Path,
    *,
    run_scan: bool = False,
    fail_on: str = "medium",
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    include_git_hooks: bool = True,
) -> dict[str, Any]:
    """Execute hardened `git clone` into a create-only destination and optionally run `scan_repo`."""
    url = validate_repo_url(repo_url)
    _validate_dest_str(str(dest))

    check_not_symlink(dest, label="clone destination")
    check_safe_parent(dest, label="clone destination")
    if os.path.lexists(dest):
        raise UnableError(
            "E_DEST_EXISTS",
            f"Refusing to clone into existing destination: {format_display_path(dest)}",
        )

    git_bin = shutil.which("git")
    if not git_bin:
        raise UnableError("E_GIT_NOT_FOUND", "`git` executable not found on PATH.")

    argv = [git_bin, "clone", *HARDENED_GIT_FLAGS, "--", url, str(dest)]
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = redact_text((proc.stderr or proc.stdout or "git clone failed").strip(), scrub_secret_tokens=True)
        raise UnableError("E_GIT_CLONE_FAILED", f"Hardened git clone failed (rc={proc.returncode}): {detail}")

    result: dict[str, Any] = {
        "status": "ok",
        "exit_code": 0,
        "preopen_version": __version__,
        "repo_url": redact_text(url, scrub_secret_tokens=True),
        "dest": format_display_path(dest),
        "git_flags": list(HARDENED_GIT_FLAGS),
        "scanned": False,
    }

    if run_scan:
        scan_report = scan_repo(
            dest,
            fail_on=fail_on,
            max_file_bytes=max_file_bytes,
            include_git_hooks=include_git_hooks,
        )
        result["scanned"] = True
        result["status"] = scan_report["status"]
        result["exit_code"] = scan_report["exit_code"]
        result["scan_report"] = scan_report

    return redact_data(result, scrub_secret_tokens=True)
