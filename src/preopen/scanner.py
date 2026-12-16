"""Fast, offline, deterministic pre-open repository scanner."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

from preopen import __version__
from preopen.errors import UnableError
from preopen.rules import SEVERITY_RANK, Finding, evaluate_file, is_candidate_file
from preopen.safety import (
    DEFAULT_MAX_FILE_BYTES,
    check_not_symlink,
    format_display_path,
    is_symlink_or_reparse_point,
    read_text_bounded,
    redact_data,
)

_PRUNE_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".eggs",
        ".next",
        ".nuxt",
        ".gradle",
        "dist",
        "build",
        "target",
    }
)


def _scan_git_hooks_dir(
    repo_root: Path,
    max_file_bytes: int,
) -> tuple[list[Finding], int, int, int, int]:
    """Safely inspect .git/hooks/* without following symlinks or walking .git/objects."""
    findings: list[Finding] = []
    files_seen = 0
    files_inspected = 0
    skipped_symlinks = 0
    skipped_too_large = 0

    git_dir = repo_root / ".git"
    if not os.path.lexists(git_dir):
        return findings, files_seen, files_inspected, skipped_symlinks, skipped_too_large
    if is_symlink_or_reparse_point(git_dir):
        return findings, files_seen, files_inspected, skipped_symlinks + 1, skipped_too_large
    if not git_dir.is_dir():
        return findings, files_seen, files_inspected, skipped_symlinks, skipped_too_large

    hooks_dir = git_dir / "hooks"
    if not os.path.lexists(hooks_dir):
        return findings, files_seen, files_inspected, skipped_symlinks, skipped_too_large
    if is_symlink_or_reparse_point(hooks_dir):
        return findings, files_seen, files_inspected, skipped_symlinks + 1, skipped_too_large
    if not hooks_dir.is_dir():
        return findings, files_seen, files_inspected, skipped_symlinks, skipped_too_large

    try:
        entries = sorted(hooks_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return findings, files_seen, files_inspected, skipped_symlinks, skipped_too_large

    for entry in entries:
        rel_posix = f".git/hooks/{entry.name}"
        files_seen += 1
        if not is_candidate_file(rel_posix, include_git_hooks=True):
            continue
        text, skip_reason = read_text_bounded(entry, max_bytes=max_file_bytes)
        if skip_reason == "symlink":
            skipped_symlinks += 1
        elif skip_reason == "too_large":
            skipped_too_large += 1
        elif text is not None:
            files_inspected += 1
            findings.extend(evaluate_file(rel_posix, text, include_git_hooks=True))

    return findings, files_seen, files_inspected, skipped_symlinks, skipped_too_large


def scan_repo(
    repo_dir: Path,
    *,
    fail_on: str = "medium",
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    include_git_hooks: bool = True,
) -> dict[str, Any]:
    """Scan a repository directory for PO1xx/PO2xx/PO3xx pre-open traps deterministically."""
    t0 = time.perf_counter()

    fail_level = fail_on.lower().strip()
    if fail_level not in SEVERITY_RANK:
        raise UnableError(
            "E_INVALID_FAIL_ON",
            f"Invalid --fail-on threshold `{fail_on}`; expected one of: high, medium, low.",
        )

    if max_file_bytes <= 0:
        raise UnableError(
            "E_INVALID_MAX_BYTES",
            f"Invalid --max-file-bytes `{max_file_bytes}`; expected a positive integer.",
        )

    check_not_symlink(repo_dir, label="target repository")
    if not os.path.lexists(repo_dir):
        raise UnableError("E_TARGET_NOT_FOUND", f"Target repository path not found: {format_display_path(repo_dir)}")
    if not repo_dir.is_dir():
        raise UnableError(
            "E_TARGET_NOT_DIR",
            f"Target path is not a directory: {format_display_path(repo_dir)}",
        )

    findings: list[Finding] = []
    files_seen = 0
    files_inspected = 0
    skipped_symlinks = 0
    skipped_too_large = 0

    root_str = str(repo_dir)
    for dirpath, dirnames, filenames in os.walk(root_str, topdown=True, followlinks=False):
        dirnames.sort()
        filenames.sort()

        kept_dirs: list[str] = []
        for dname in dirnames:
            if dname in _PRUNE_DIRS:
                continue
            dpath = Path(dirpath) / dname
            if is_symlink_or_reparse_point(dpath):
                skipped_symlinks += 1
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        rel_dir = os.path.relpath(dirpath, root_str)
        rel_prefix = "" if rel_dir == "." else rel_dir.replace("\\", "/") + "/"

        for fname in filenames:
            files_seen += 1
            rel_posix = f"{rel_prefix}{fname}"
            if not is_candidate_file(rel_posix, include_git_hooks=include_git_hooks):
                continue
            fpath = Path(dirpath) / fname
            text, skip_reason = read_text_bounded(fpath, max_bytes=max_file_bytes)
            if skip_reason == "symlink":
                skipped_symlinks += 1
            elif skip_reason == "too_large":
                skipped_too_large += 1
            elif text is not None:
                files_inspected += 1
                findings.extend(evaluate_file(rel_posix, text, include_git_hooks=include_git_hooks))

    if include_git_hooks:
        gh_findings, gh_seen, gh_inspected, gh_symlinks, gh_large = _scan_git_hooks_dir(
            repo_dir, max_file_bytes=max_file_bytes
        )
        findings.extend(gh_findings)
        files_seen += gh_seen
        files_inspected += gh_inspected
        skipped_symlinks += gh_symlinks
        skipped_too_large += gh_large

    # Deterministic ordering: severity descending, rule_id, file, line
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.file, f.line, f.message))

    counts_by_rule: dict[str, int] = {}
    counts_by_severity: dict[str, int] = {}
    counts_by_family: dict[str, int] = {}
    blocking_count = 0
    threshold = SEVERITY_RANK[fail_level]

    finding_dicts: list[dict[str, Any]] = []
    for item in findings:
        counts_by_rule[item.rule_id] = counts_by_rule.get(item.rule_id, 0) + 1
        counts_by_severity[item.severity] = counts_by_severity.get(item.severity, 0) + 1
        counts_by_family[item.family] = counts_by_family.get(item.family, 0) + 1
        if SEVERITY_RANK[item.severity] >= threshold:
            blocking_count += 1
        finding_dicts.append(item.to_dict())

    exit_code = 1 if blocking_count > 0 else 0
    status = "fail" if exit_code == 1 else "pass"
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    report = {
        "schema_version": "1.0",
        "preopen_version": __version__,
        "status": status,
        "exit_code": exit_code,
        "target": format_display_path(repo_dir),
        "fail_on": fail_level,
        "include_git_hooks": include_git_hooks,
        "max_file_bytes": max_file_bytes,
        "elapsed_ms": elapsed_ms,
        "summary": {
            "files_seen": files_seen,
            "files_inspected": files_inspected,
            "finding_count": len(finding_dicts),
            "blocking_count": blocking_count,
            "skipped_symlinks": skipped_symlinks,
            "skipped_too_large": skipped_too_large,
            "counts_by_rule": dict(sorted(counts_by_rule.items())),
            "counts_by_severity": dict(sorted(counts_by_severity.items())),
            "counts_by_family": dict(sorted(counts_by_family.items())),
        },
        "findings": finding_dicts,
    }
    return redact_data(report, scrub_secret_tokens=True)
