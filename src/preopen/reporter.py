"""Report emitters (report.json, report.md, zero-script CSP-hardened report.html)."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from preopen.safety import create_output_dir, redact_data, redact_text, write_create_only_file

CSP_POLICY = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'none'; "
    "script-src 'none'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none';"
)


def render_report_json(report: dict[str, Any]) -> str:
    """Render canonical redacted JSON report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    return json.dumps(safe, indent=2, sort_keys=False, ensure_ascii=False) + "\n"


def render_report_markdown(report: dict[str, Any]) -> str:
    """Render concise, redacted GitHub-flavored Markdown report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    summary = safe["summary"]
    status = str(safe["status"]).upper()
    lines: list[str] = [
        f"# preopen Scan Report — {status}",
        "",
        f"- **Version**: `preopen {safe['preopen_version']}`",
        f"- **Target**: `{safe['target']}`",
        f"- **Status**: `{safe['status']}` (exit `{safe['exit_code']}`, fail-on `{safe['fail_on']}`)",
        f"- **Elapsed**: `{safe['elapsed_ms']} ms`",
        f"- **Files seen / inspected**: `{summary['files_seen']} / {summary['files_inspected']}`",
        f"- **Findings (blocking / total)**: `{summary['blocking_count']} / {summary['finding_count']}`",
        "",
    ]

    if summary["counts_by_rule"]:
        lines.extend(
            [
                "## Findings by Rule",
                "",
                "| Rule | Count |",
                "| :--- | :---: |",
            ]
        )
        for rule_id, count in sorted(summary["counts_by_rule"].items()):
            lines.append(f"| `{rule_id}` | {count} |")
        lines.append("")

    findings = safe.get("findings", [])
    if not findings:
        lines.extend(
            [
                "## Findings",
                "",
                "No pre-open traps detected. Safe to inspect or open in your editor.",
                "",
            ]
        )
    else:
        lines.extend(["## Findings", ""])
        for idx, item in enumerate(findings, start=1):
            loc = f"{item['file']}:{item['line']}"
            lines.append(
                f"### {idx}. `{item['rule_id']}` ({item['rule_name']}) — `{item['severity'].upper()}` at `{loc}`"
            )
            lines.append("")
            lines.append(item["message"])
            lines.append("")
            lines.append(f"- **Snippet**: `{item['snippet']}`")
            lines.append(f"- **Remediation**: {item['remediation']}")
            lines.append("")

    return redact_text("\n".join(lines), scrub_secret_tokens=True)


def render_report_html(report: dict[str, Any]) -> str:
    """Render a zero-script, CSP-hardened standalone HTML scan report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    summary = safe["summary"]
    status = str(safe["status"]).lower()
    is_pass = status == "pass"
    badge_bg = "#065f46" if is_pass else "#7f1d1d"
    badge_fg = "#6ee7b7" if is_pass else "#fca5a5"
    status_label = "SAFE (EXIT 0)" if is_pass else "BLOCKED (EXIT 1)"

    def esc(val: Any) -> str:
        return html.escape(redact_text(str(val), scrub_secret_tokens=True), quote=True)

    finding_blocks: list[str] = []
    for item in safe.get("findings", []):
        sev = str(item.get("severity", "medium")).lower()
        sev_color = "#f87171" if sev == "high" else ("#fbbf24" if sev == "medium" else "#38bdf8")
        loc = f"{item['file']}:{item['line']}"
        finding_blocks.append(
            '<section class="finding">'
            '<div class="finding-head">'
            f'<span class="rule">{esc(item["rule_id"])}</span>'
            f'<span class="rname">{esc(item["rule_name"])}</span>'
            f'<span class="sev" style="color:{sev_color}">{esc(sev.upper())}</span>'
            f'<span class="target">{esc(loc)}</span>'
            "</div>"
            f'<p class="msg">{esc(item["message"])}</p>'
            f'<pre class="snippet">{esc(item["snippet"])}</pre>'
            f'<p class="remedy"><strong>Remediation:</strong> {esc(item["remediation"])}</p>'
            "</section>"
        )

    findings_section = (
        "\n".join(finding_blocks)
        if finding_blocks
        else '<section class="finding"><p class="msg">Zero pre-open traps detected.</p></section>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="{html.escape(CSP_POLICY, quote=False)}">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>preopen Scan Report — {esc(status.upper())}</title>
  <style>
    body {{
      margin: 0;
      padding: 28px;
      background: #0b1020;
      color: #e2e8f0;
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      line-height: 1.5;
    }}
    .wrap {{ max-width: 980px; margin: 0 auto; }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 20px 24px;
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 12px;
      margin-bottom: 20px;
    }}
    h1 {{ margin: 0; font-size: 22px; font-family: ui-monospace, Consolas, monospace; }}
    .badge {{
      padding: 6px 14px;
      border-radius: 999px;
      font-family: ui-monospace, Consolas, monospace;
      font-weight: 700;
      font-size: 13px;
      background: {badge_bg};
      color: {badge_fg};
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .card {{
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 10px;
      padding: 14px 16px;
    }}
    .label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }}
    .value {{ font-size: 20px; font-weight: 700; font-family: ui-monospace, Consolas, monospace; margin-top: 4px; }}
    .finding {{
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 10px;
      padding: 16px 18px;
      margin-bottom: 14px;
    }}
    .finding-head {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      margin-bottom: 8px;
      font-family: ui-monospace, Consolas, monospace;
      font-size: 13px;
    }}
    .rule {{ background: #1e293b; color: #38bdf8; padding: 2px 8px; border-radius: 6px; font-weight: 700; }}
    .rname {{ color: #f8fafc; font-weight: 600; }}
    .target {{ color: #94a3b8; margin-left: auto; }}
    .msg {{ margin: 6px 0 8px; color: #cbd5e1; }}
    .remedy {{ margin: 8px 0 0; font-size: 13px; color: #93c5fd; }}
    .mono {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: #94a3b8; }}
    .snippet {{
      background: #020617;
      border: 1px solid #1e293b;
      border-radius: 8px;
      padding: 10px 12px;
      overflow-x: auto;
      font-family: ui-monospace, Consolas, monospace;
      font-size: 12px;
      color: #fca5a5;
      margin: 6px 0 0;
    }}
    .footer {{ margin-top: 24px; font-size: 12px; color: #64748b; font-family: ui-monospace, Consolas, monospace; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>preopen Security Gate Report</h1>
        <div class="mono">preopen {esc(safe['preopen_version'])} &middot; target={esc(safe['target'])} &middot; fail-on={esc(safe['fail_on'])} &middot; {esc(safe['elapsed_ms'])} ms</div>
      </div>
      <div class="badge">{esc(status_label)}</div>
    </div>
    <div class="grid">
      <div class="card"><div class="label">Files Inspected</div><div class="value">{esc(summary['files_inspected'])} / {esc(summary['files_seen'])}</div></div>
      <div class="card"><div class="label">Blocking Hits</div><div class="value">{esc(summary['blocking_count'])}</div></div>
      <div class="card"><div class="label">Total Findings</div><div class="value">{esc(summary['finding_count'])}</div></div>
      <div class="card"><div class="label">Exit Code</div><div class="value">{esc(safe['exit_code'])}</div></div>
    </div>
    {findings_section}
    <div class="footer">Generated offline by preopen (zero scripts, CSP-hardened, host paths redacted to &lt;USER_HOME&gt;).</div>
  </div>
</body>
</html>
"""


def write_report_bundle(report: dict[str, Any], out_dir: Path) -> dict[str, str]:
    """Create a brand-new report directory and write report.json, report.md, and report.html."""
    create_output_dir(out_dir)
    json_path = write_create_only_file(out_dir / "report.json", render_report_json(report))
    md_path = write_create_only_file(out_dir / "report.md", render_report_markdown(report))
    html_path = write_create_only_file(out_dir / "report.html", render_report_html(report))
    return {
        "report_json": redact_text(json_path.as_posix(), scrub_secret_tokens=False),
        "report_md": redact_text(md_path.as_posix(), scrub_secret_tokens=False),
        "report_html": redact_text(html_path.as_posix(), scrub_secret_tokens=False),
    }
