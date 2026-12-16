"""Command-line interface for preopen with strict 3-state exit contract (0 / 1 / 2)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from preopen import __version__
from preopen.errors import PreopenError, UnableError
from preopen.quarantine import build_quarantine_command, run_quarantine_clone
from preopen.reporter import write_report_bundle
from preopen.safety import DEFAULT_MAX_FILE_BYTES, redact_data, redact_text
from preopen.scanner import scan_repo


class _StrictArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises UnableError so CLI errors strictly return exit code 2."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise UnableError("E_INVALID_ARGS", message)


def _build_parser() -> _StrictArgumentParser:
    parser = _StrictArgumentParser(
        prog="preopen",
        description=(
            "The chmod before `code .` or `claude`: scan any cloned repo in 20ms for folderOpen RCE, "
            "postinstall/Gradle exec traps, and poisoned AGENTS.md / .cursorrules before your AI IDE touches it."
        ),
    )
    parser.add_argument("--version", action="version", version=f"preopen {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # 1. scan
    p_scan = sub.add_parser(
        "scan",
        help="Scan a cloned repository directory for PO1xx/PO2xx/PO3xx pre-open traps (exit 0/1/2).",
    )
    p_scan.add_argument("repo_dir", help="Path to the repository directory to scan.")
    p_scan.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format on stdout (default: text).",
    )
    p_scan.add_argument(
        "--out",
        default=None,
        help="Create-only directory for report.json, report.md, and zero-script CSP report.html.",
    )
    p_scan.add_argument(
        "--fail-on",
        choices=("high", "medium", "low"),
        default="medium",
        help="Minimum severity that causes exit code 1 (default: medium).",
    )
    p_scan.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Maximum size in bytes per inspected text file (default: {DEFAULT_MAX_FILE_BYTES}).",
    )
    p_scan.add_argument(
        "--include-git-hooks",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Inspect active non-.sample files in .git/hooks/ (default: true).",
    )

    # 2. quarantine-cmd
    p_qcmd = sub.add_parser(
        "quarantine-cmd",
        help="Print a hardened git clone command (hooks/fsmonitor/symlinks disabled) chained with preopen scan.",
    )
    p_qcmd.add_argument("repo_url", help="Repository URL or path to quarantine-clone.")
    p_qcmd.add_argument("--dest", default=None, help="Optional local destination directory name.")
    p_qcmd.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format on stdout (default: text).",
    )

    # 3. clone
    p_clone = sub.add_parser(
        "clone",
        help="Execute a hardened git clone (hooks/fsmonitor/symlinks disabled) and optionally scan immediately.",
    )
    p_clone.add_argument("repo_url", help="Repository URL or local git repository path.")
    p_clone.add_argument("dest", help="Create-only local destination directory.")
    p_clone.add_argument(
        "--run-scan",
        action="store_true",
        help="Immediately run `preopen scan <dest>` after hardened clone completes.",
    )
    p_clone.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format on stdout (default: text).",
    )
    p_clone.add_argument(
        "--out",
        default=None,
        help="Create-only report directory (used when --run-scan is set).",
    )
    p_clone.add_argument(
        "--fail-on",
        choices=("high", "medium", "low"),
        default="medium",
        help="Minimum severity that causes exit code 1 when --run-scan is set (default: medium).",
    )
    p_clone.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Maximum size in bytes per inspected text file (default: {DEFAULT_MAX_FILE_BYTES}).",
    )
    p_clone.add_argument(
        "--include-git-hooks",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Inspect active non-.sample files in .git/hooks/ when scanning (default: true).",
    )

    return parser


def _print_json(obj: dict[str, Any], stream: Any = None) -> None:
    target = sys.stdout if stream is None else stream
    safe = redact_data(obj, scrub_secret_tokens=True)
    target.write(json.dumps(safe, indent=2, ensure_ascii=False) + "\n")


def _print_scan_text(report: dict[str, Any], written_files: dict[str, str] | None) -> None:
    summary = report["summary"]
    status_tag = "SAFE" if report["exit_code"] == 0 else "BLOCKED"
    print(
        f"[{status_tag}] preopen scan ({report['elapsed_ms']} ms) | "
        f"target={report['target']} | "
        f"files={summary['files_inspected']}/{summary['files_seen']} | "
        f"blocking={summary['blocking_count']}/{summary['finding_count']} (fail-on={report['fail_on']})"
    )
    for item in report.get("findings", []):
        print(
            f"  - {item['rule_id']} [{item['severity'].upper()}] "
            f"{item['file']}:{item['line']} — {item['message']}"
        )
        print(f"      snippet: {item['snippet']}")
        print(f"      fix    : {item['remediation']}")
    if written_files:
        print(f"  [REPORT] Written create-only reports: {', '.join(written_files.values())}")


def _cmd_scan(args: argparse.Namespace) -> int:
    report = scan_repo(
        Path(args.repo_dir),
        fail_on=args.fail_on,
        max_file_bytes=args.max_file_bytes,
        include_git_hooks=bool(args.include_git_hooks),
    )

    written_files: dict[str, str] | None = None
    if args.out:
        written_files = write_report_bundle(report, Path(args.out))
        report["written_reports"] = written_files

    if args.format == "json":
        _print_json(report)
    else:
        _print_scan_text(report, written_files)
    return int(report["exit_code"])


def _cmd_quarantine_cmd(args: argparse.Namespace) -> int:
    payload = build_quarantine_command(args.repo_url, dest=args.dest)
    if args.format == "json":
        _print_json(payload)
    else:
        print(payload["command"])
    return 0


def _cmd_clone(args: argparse.Namespace) -> int:
    if args.out and not args.run_scan:
        raise UnableError("E_OUT_REQUIRES_RUN_SCAN", "`--out` on `preopen clone` requires `--run-scan`.")

    result = run_quarantine_clone(
        args.repo_url,
        Path(args.dest),
        run_scan=bool(args.run_scan),
        fail_on=args.fail_on,
        max_file_bytes=args.max_file_bytes,
        include_git_hooks=bool(args.include_git_hooks),
    )

    written_files: dict[str, str] | None = None
    if args.run_scan and args.out:
        written_files = write_report_bundle(result["scan_report"], Path(args.out))
        result["scan_report"]["written_reports"] = written_files
        result["written_reports"] = written_files

    if args.format == "json":
        _print_json(result)
    else:
        print(
            f"[CLONED] Hardened clone -> {result['dest']} "
            "(core.hooksPath=/dev/null, core.fsmonitor=false, core.symlinks=false)"
        )
        if args.run_scan:
            _print_scan_text(result["scan_report"], written_files)
        else:
            print(f"  Next step: preopen scan {result['dest']}")

    return int(result["exit_code"])


def _wants_json(arg_list: list[str]) -> bool:
    for idx, tok in enumerate(arg_list):
        if tok == "--format=json":
            return True
        if tok == "--format" and idx + 1 < len(arg_list) and arg_list[idx + 1] == "json":
            return True
    return False


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 (safe/ok), 1 (traps detected), or 2 (unable)."""
    arg_list = list(sys.argv[1:] if argv is None else argv)
    want_json = _wants_json(arg_list)
    parser = _build_parser()

    try:
        args = parser.parse_args(arg_list)
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "quarantine-cmd":
            return _cmd_quarantine_cmd(args)
        if args.command == "clone":
            return _cmd_clone(args)
        raise UnableError("E_UNKNOWN_COMMAND", f"Unknown command: {args.command}")
    except PreopenError as exc:
        err_payload = {
            "status": "unable",
            "exit_code": exc.exit_code,
            "error": {
                "code": exc.code,
                "message": redact_text(exc.message, scrub_secret_tokens=True),
            },
        }
        if want_json:
            _print_json(err_payload, stream=sys.stdout)
        else:
            sys.stderr.write(f"[UNABLE] {exc.code}: {err_payload['error']['message']}\n")
        return exc.exit_code
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
