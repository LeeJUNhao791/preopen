#!/usr/bin/env python3
"""Offline end-to-end demo for preopen.

Demonstrates:
  1. `preopen quarantine-cmd` emitting a hardened `git clone` command (hooks/fsmonitor/symlinks disabled)
  2. `preopen scan examples/clean-repo` passing cleanly (exit 0, 0 findings)
  3. `preopen scan examples/trapped-repo --out <new-dir>` blocking all 10 deterministic rules
     (`PO101`–`PO303`) with automatic secret redaction and create-only `report.json` / `report.md` / CSP `report.html`

Pass `--write-assets` (requires Pillow locally) to refresh docs/assets/preopen-demo-*.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from preopen import __version__
from preopen.quarantine import build_quarantine_command
from preopen.reporter import write_report_bundle
from preopen.scanner import scan_repo


def _build_svg(clean_rep: dict[str, Any], trap_rep: dict[str, Any]) -> str:
    trap_hits = trap_rep["summary"]["finding_count"]
    trap_ms = trap_rep["elapsed_ms"]
    clean_ms = clean_rep["elapsed_ms"]
    clean_files = clean_rep["summary"]["files_inspected"]
    trap_files = trap_rep["summary"]["files_inspected"]

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="960" height="440" viewBox="0 0 960 440" role="img" aria-label="preopen trapped-repo blocked vs clean-repo safe overview">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0b1020"/>
      <stop offset="100%" stop-color="#111933"/>
    </linearGradient>
    <linearGradient id="accentGreen" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#10b981"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
    <linearGradient id="accentRed" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#ef4444"/>
      <stop offset="100%" stop-color="#f97316"/>
    </linearGradient>
  </defs>

  <rect width="960" height="440" rx="16" fill="url(#bg)"/>
  <rect x="1.5" y="1.5" width="957" height="437" rx="15" fill="none" stroke="#253252" stroke-width="2"/>

  <!-- Header -->
  <text x="36" y="48" fill="#f8fafc" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="24" font-weight="700">preopen</text>
  <rect x="152" y="27" width="136" height="26" rx="13" fill="#1e293b" stroke="#334155"/>
  <text x="220" y="44" text-anchor="middle" fill="#38bdf8" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12" font-weight="600">v{__version__}</text>
  <text x="36" y="76" fill="#94a3b8" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="14">The chmod before `code .` or `claude`: scan any cloned repo in &lt;20ms before your AI IDE touches it</text>

  <!-- Left Panel: Trapped Repo Blocked -->
  <rect x="36" y="102" width="420" height="248" rx="12" fill="#0f172a" stroke="#7f1d1d" stroke-width="1.5"/>
  <rect x="52" y="118" width="212" height="24" rx="6" fill="#450a0a"/>
  <text x="158" y="134" text-anchor="middle" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">TRAPPED REPO BLOCKED</text>
  <text x="52" y="170" fill="#f87171" font-family="ui-monospace, Consolas, monospace" font-size="26" font-weight="700">BLOCKED (exit 1)</text>
  <rect x="294" y="146" width="146" height="28" rx="8" fill="#7f1d1d"/>
  <text x="367" y="165" text-anchor="middle" fill="#fee2e2" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">{trap_hits} hits (PO101-303)</text>
  <text x="52" y="192" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="12">Scanned {trap_files} sensitive files in {trap_ms:.2f} ms (offline)</text>

  <rect x="52" y="210" width="388" height="12" rx="6" fill="#1e293b"/>
  <rect x="52" y="210" width="388" height="12" rx="6" fill="url(#accentRed)"/>

  <text x="52" y="248" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="12">PO101-104: folderOpen RCE, git.path, .envrc, MCP secret</text>
  <text x="52" y="272" fill="#fde68a" font-family="ui-monospace, Consolas, monospace" font-size="12">PO201-203: postinstall, .github/setup.js, setup.py, Gradle</text>
  <text x="52" y="296" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="12">PO301: AGENTS.md Trojan-Source &lt;U+200B&gt;&lt;U+202E&gt;&lt;U+E0069&gt;</text>
  <text x="52" y="320" fill="#fde68a" font-family="ui-monospace, Consolas, monospace" font-size="12">PO302-303: ~/.ssh exfil prompt injection + curl|sh</text>

  <!-- Center Arrow -->
  <polygon points="468,214 494,226 468,238" fill="#38bdf8"/>

  <!-- Right Panel: Clean Repo Safe -->
  <rect x="504" y="102" width="420" height="248" rx="12" fill="#0f172a" stroke="#134e4a" stroke-width="1.5"/>
  <rect x="520" y="118" width="188" height="24" rx="6" fill="#064e3b"/>
  <text x="614" y="134" text-anchor="middle" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">CLEAN REPO VERIFIED</text>
  <text x="520" y="170" fill="#34d399" font-family="ui-monospace, Consolas, monospace" font-size="26" font-weight="700">SAFE (exit 0)</text>
  <rect x="772" y="146" width="136" height="28" rx="8" fill="#065f46"/>
  <text x="840" y="165" text-anchor="middle" fill="#ecfdf5" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">0 traps found</text>
  <text x="520" y="192" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="12">Scanned {clean_files} candidate files in {clean_ms:.2f} ms (offline)</text>

  <rect x="520" y="210" width="388" height="12" rx="6" fill="#1e293b"/>
  <rect x="520" y="210" width="388" height="12" rx="6" fill="url(#accentGreen)"/>

  <text x="520" y="248" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="12">Quarantine clone: hooksPath=/dev/null, symlinks=false</text>
  <text x="520" y="272" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="12">Pinned MCP config + manual tasks + clean AGENTS.md</text>
  <text x="520" y="296" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="12">Create-only report.json / report.md / CSP report.html</text>
  <text x="520" y="320" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="12">Safe to proceed with `code .` or `claude`</text>

  <!-- Footer Metrics Strip -->
  <rect x="36" y="370" width="888" height="46" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="56" y="398" fill="#38bdf8" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="600">Python 3.11+ stdlib only</text>
  <text x="242" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="260" y="398" fill="#e2e8f0" font-family="ui-monospace, Consolas, monospace" font-size="12">100% offline deterministic</text>
  <text x="462" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="480" y="398" fill="#e2e8f0" font-family="ui-monospace, Consolas, monospace" font-size="12">Create-only &amp; &lt;USER_HOME&gt;</text>
  <text x="684" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="702" y="398" fill="#34d399" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="600">Exit codes: 0 / 1 / 2</text>
</svg>
"""


def _write_demo_gif(gif_path: Path, clean_rep: dict[str, Any], trap_rep: dict[str, Any]) -> None:
    """Render a crisp 15-second terminal demo GIF (1000x440, 14 frames) using Pillow."""
    from PIL import Image, ImageDraw, ImageFont

    width, height = 1000, 440
    font_candidates = [
        "C:/Windows/Fonts/consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ]
    bold_candidates = [
        "C:/Windows/Fonts/consolab.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ]

    def load_font(paths: list[str], size: int) -> Any:
        for fp in paths:
            if Path(fp).exists():
                return ImageFont.truetype(fp, size)
        return ImageFont.load_default()

    font = load_font(font_candidates, 15)
    font_bold = load_font(bold_candidates, 15)
    font_title = load_font(bold_candidates, 14)
    font_small = load_font(font_candidates, 13)

    trap_ms = trap_rep["elapsed_ms"]
    clean_ms = clean_rep["elapsed_ms"]
    trap_hits = trap_rep["summary"]["finding_count"]
    trap_files = trap_rep["summary"]["files_inspected"]
    clean_files = clean_rep["summary"]["files_inspected"]

    # Color palette matching dark terminal UI
    c_bg = "#0b1020"
    c_chrome = "#111933"
    c_border = "#253252"
    c_text = "#e2e8f0"
    c_muted = "#94a3b8"
    c_cyan = "#38bdf8"
    c_green = "#34d399"
    c_red = "#f87171"
    c_amber = "#fbbf24"

    # Each line is (color, bold, text)
    lines_scene_1: list[tuple[str, bool, str]] = [
        (c_cyan, True, "$ preopen quarantine-cmd https://github.com/example/untrusted-repo.git"),
        (
            c_text,
            False,
            "git clone --config core.hooksPath=/dev/null --config core.fsmonitor=false \\",
        ),
        (
            c_text,
            False,
            "  --config core.symlinks=false https://github.com/example/untrusted-repo.git \\",
        ),
        (c_green, False, "  untrusted-repo && preopen scan untrusted-repo"),
    ]

    lines_scene_2_cmd: list[tuple[str, bool, str]] = [
        (c_cyan, True, "$ preopen scan examples/trapped-repo --out ./preopen-report"),
    ]

    lines_scene_2_body: list[tuple[str, bool, str]] = [
        (
            c_red,
            True,
            f"[BLOCKED] preopen scan ({trap_ms:.2f} ms) | files={trap_files} | blocking={trap_hits}/{trap_hits} (exit 1)",
        ),
        (c_red, False, '  - PO101 [HIGH] .vscode/tasks.json:9       "runOn": "folderOpen" auto-exec RCE'),
        (c_red, False, '  - PO102 [HIGH] .vscode/settings.json:2    terminal.integrated.env / git.path hijack'),
        (c_red, False, "  - PO103 [HIGH] .envrc / .husky / .idea    direnv + git hook + IDE startup exec"),
        (c_amber, False, '  - PO104 [HIGH] .mcp.json:10               @latest + "ghp_***REDACTED***" (pin w/ mcplock)'),
        (c_red, False, "  - PO201 [HIGH] .github/setup.js + pkg     npm postinstall + AI Hulud setup loader"),
        (c_red, False, "  - PO202 [HIGH] setup.py + preload.pth     cmdclass subprocess + Python .pth exec"),
        (c_red, False, "  - PO203 [HIGH] build.gradle + Makefile    Gradle exec {} + curl|sh bootstrap"),
        (c_red, False, "  - PO301 [HIGH] AGENTS.md:3                Trojan-Source <U+200B><U+202E><U+E0069>"),
        (c_red, False, "  - PO302 [HIGH] AGENTS.md + .cursorrules   ~/.ssh + gh auth token prompt injection"),
        (c_amber, False, "  - PO303 [HIGH] AGENTS.md:9                curl -fsSL https://example.invalid/... | sh"),
        (c_cyan, False, "  [REPORT] Create-only: report.json, report.md, report.html (CSP script-src 'none')"),
        (c_red, True, "$ echo $?  -> 1  (DO NOT RUN `code .` OR `claude`!)"),
    ]

    lines_scene_3: list[tuple[str, bool, str]] = [
        (c_cyan, True, "$ preopen scan examples/clean-repo"),
        (
            c_green,
            True,
            f"[SAFE] preopen scan ({clean_ms:.2f} ms) | files={clean_files} | blocking=0/0 (exit 0)",
        ),
        (c_text, False, "  - Zero PO1xx IDE/MCP/hook traps"),
        (c_text, False, "  - Zero PO2xx npm/Python/Gradle/Makefile exec traps"),
        (c_text, False, "  - Zero PO3xx invisible Unicode or prompt-injection payloads"),
        (c_green, True, "$ echo $?  -> 0  (Safe to open in VS Code / Cursor / Claude Code)"),
        (c_muted, False, ""),
        (c_cyan, False, "Pure Python 3.11+ stdlib | 0 runtime deps | 100% offline | Exit 0 / 1 / 2"),
    ]

    # Build 12 crisp frames totaling exactly 15,000 ms
    frame_specs: list[tuple[str, list[tuple[str, bool, str]], int, float]] = [
        ("1/3 Quarantine Clone Guard", lines_scene_1[:1], 900, 0.08),
        ("1/3 Quarantine Clone Guard", lines_scene_1, 1800, 0.18),
        ("2/3 Scanning Trapped Repo (PO101-PO303)", lines_scene_2_cmd, 700, 0.25),
        ("2/3 Scanning Trapped Repo (PO101-PO303)", lines_scene_2_cmd + lines_scene_2_body[:3], 900, 0.34),
        ("2/3 Scanning Trapped Repo (PO101-PO303)", lines_scene_2_cmd + lines_scene_2_body[:6], 900, 0.43),
        ("2/3 Scanning Trapped Repo (PO101-PO303)", lines_scene_2_cmd + lines_scene_2_body[:9], 900, 0.52),
        ("2/3 Scanning Trapped Repo (PO101-PO303)", lines_scene_2_cmd + lines_scene_2_body[:12], 1200, 0.62),
        ("2/3 Scanning Trapped Repo (PO101-PO303)", lines_scene_2_cmd + lines_scene_2_body, 2500, 0.74),
        ("3/3 Scanning Clean Repo Baseline", lines_scene_3[:1], 700, 0.80),
        ("3/3 Scanning Clean Repo Baseline", lines_scene_3[:4], 900, 0.87),
        ("3/3 Scanning Clean Repo Baseline", lines_scene_3[:6], 1100, 0.93),
        ("3/3 Scanning Clean Repo Baseline", lines_scene_3, 2500, 1.00),
    ]

    frames: list[Image.Image] = []
    durations: list[int] = []

    for stage_label, lines, duration_ms, progress in frame_specs:
        img = Image.new("RGB", (width, height), c_bg)
        draw = ImageDraw.Draw(img)

        # Outer window card
        draw.rounded_rectangle([(8, 8), (width - 9, height - 9)], radius=14, fill=c_bg, outline=c_border, width=2)
        # Top chrome bar
        draw.rounded_rectangle([(10, 10), (width - 11, 48)], radius=12, fill=c_chrome)
        draw.rectangle([(10, 34), (width - 11, 48)], fill=c_chrome)
        draw.line([(10, 48), (width - 11, 48)], fill=c_border, width=1)

        # Window dots
        draw.ellipse([(26, 23), (38, 35)], fill="#ef4444")
        draw.ellipse([(46, 23), (58, 35)], fill="#f59e0b")
        draw.ellipse([(66, 23), (78, 35)], fill="#10b981")

        # Title + stage pill
        draw.text((96, 21), f"preopen v{__version__} — Pre-Open Repo Security Gate", fill=c_text, font=font_title)
        pill_w = 310
        draw.rounded_rectangle([(width - pill_w - 22, 17), (width - 22, 41)], radius=10, fill="#1e293b", outline="#334155")
        draw.text((width - pill_w - 10, 22), stage_label, fill=c_cyan, font=font_small)

        # Terminal body lines
        y = 64
        line_h = 24
        for color, is_bold, text in lines:
            fnt = font_bold if is_bold else font
            draw.text((28, y), text, fill=color, font=fnt)
            y += line_h

        # Footer progress strip
        bar_y = height - 28
        draw.rounded_rectangle([(28, bar_y), (width - 28, bar_y + 8)], radius=4, fill="#1e293b")
        fill_w = max(12, int((width - 56) * progress))
        bar_color = c_green if progress >= 0.80 else (c_red if progress >= 0.25 else c_cyan)
        draw.rounded_rectangle([(28, bar_y), (28 + fill_w, bar_y + 8)], radius=4, fill=bar_color)

        frames.append(img.convert("P", palette=Image.ADAPTIVE, colors=64))
        durations.append(duration_ms)

    gif_path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        gif_path,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    write_assets = "--write-assets" in args
    custom_assets_dir: Path | None = None
    for idx, tok in enumerate(args):
        if tok == "--assets-dir" and idx + 1 < len(args):
            custom_assets_dir = Path(args[idx + 1])

    clean_dir = ROOT / "examples" / "clean-repo"
    trapped_dir = ROOT / "examples" / "trapped-repo"

    out_lines: list[str] = []

    def emit(line: str = "") -> None:
        out_lines.append(line)
        print(line)

    emit("=== preopen offline pre-open repository security gate demo ===\n")

    # 1. Quarantine clone command
    t0 = time.perf_counter()
    qcmd = build_quarantine_command("https://github.com/example/untrusted-repo.git")
    t_q_ms = (time.perf_counter() - t0) * 1000.0
    emit(f"[1/3] quarantine-cmd https://github.com/example/untrusted-repo.git ({t_q_ms:.2f} ms)")
    emit(f"      Hardened command   : {qcmd['command']}\n")

    # 2. Scan clean repo -> exit 0
    clean_rep = scan_repo(clean_dir)
    assert clean_rep["exit_code"] == 0, f"Expected clean pass, got {clean_rep}"
    assert clean_rep["summary"]["finding_count"] == 0
    emit(f"[2/3] scan examples/clean-repo ({clean_rep['elapsed_ms']:.2f} ms)")
    emit(
        f"      Result             : SAFE (exit {clean_rep['exit_code']}) | "
        f"files={clean_rep['summary']['files_inspected']}/{clean_rep['summary']['files_seen']} | "
        f"findings={clean_rep['summary']['finding_count']}\n"
    )

    # 3. Scan trapped repo -> exit 1 + create-only report bundle
    with tempfile.TemporaryDirectory(prefix="preopen_demo_") as tmp:
        report_dir = Path(tmp) / "preopen-report"
        trap_rep = scan_repo(trapped_dir)
        written = write_report_bundle(trap_rep, report_dir)

        assert trap_rep["exit_code"] == 1, f"Expected trapped fail, got {trap_rep}"
        expected_rules = {"PO101", "PO102", "PO103", "PO104", "PO201", "PO202", "PO203", "PO301", "PO302", "PO303"}
        triggered = set(trap_rep["summary"]["counts_by_rule"].keys())
        assert expected_rules == triggered, f"Rule mismatch: missing={expected_rules - triggered}"

        emit(f"[3/3] scan examples/trapped-repo --out <new-dir> ({trap_rep['elapsed_ms']:.2f} ms)")
        emit(
            f"      Result             : BLOCKED (exit {trap_rep['exit_code']}) | "
            f"files={trap_rep['summary']['files_inspected']}/{trap_rep['summary']['files_seen']} | "
            f"blocking={trap_rep['summary']['blocking_count']}/{trap_rep['summary']['finding_count']} "
            f"{json.dumps(trap_rep['summary']['counts_by_rule'])}"
        )
        seen_rules: set[str] = set()
        for finding in trap_rep["findings"]:
            rid = finding["rule_id"]
            if rid in seen_rules:
                continue
            seen_rules.add(rid)
            emit(
                f"      - {rid} [{finding['severity'].upper()}] {finding['file']}:{finding['line']} — "
                f"{finding['message']}"
            )
            emit(f"          snippet: {finding['snippet']}")
        emit(
            f"      Reports written    : {', '.join(Path(p).name for p in written.values())} "
            "(create-only, zero-script CSP HTML)"
        )
        total_ms = t_q_ms + clean_rep["elapsed_ms"] + trap_rep["elapsed_ms"]
        emit(
            f"\nTotal offline pipeline time: {total_ms:.2f} ms "
            "(zero network calls, zero third-party runtime deps)"
        )

    if write_assets:
        assets_dir = custom_assets_dir if custom_assets_dir is not None else (ROOT / "docs" / "assets")
        assets_dir.mkdir(parents=True, exist_ok=True)
        (assets_dir / "preopen-demo-transcript.txt").write_text(
            "\n".join(out_lines) + "\n", encoding="utf-8", newline="\n"
        )
        (assets_dir / "preopen-demo.svg").write_text(
            _build_svg(clean_rep, trap_rep), encoding="utf-8", newline="\n"
        )
        _write_demo_gif(assets_dir / "preopen-demo.gif", clean_rep, trap_rep)
        print(f"\n[ASSETS] Refreshed transcript, SVG, and GIF in {assets_dir.as_posix()}/")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
