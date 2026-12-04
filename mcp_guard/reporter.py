"""Reporter — client-ready JSON, Markdown and HTML reports.

Every finding carries severity, evidence (redacted), remediation
and a fix snippet. Secrets are redacted before anything is written.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .findings import Finding, summarize
from .redaction import redact_value


def build_report(target: str, findings: list[Finding],
                 version: str = "0.2.0") -> dict:
    summary = summarize(findings)
    return {
        "tool": "mcp-guard",
        "version": version,
        "target": target,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "disclaimer": (
            "Authorized testing only. Findings are evidence from the "
            "tested scope; findings taken only from the live tools/list "
            "advertisement are marked confirmed=false."),
        "summary": summary,
        "findings": [redact_value(f.to_dict()) for f in findings],
    }


def write_json(report: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)


def _md_table(report: dict) -> str:
    lines = ["| Severity | Findings |", "|---|---|"]
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {sev.title()} | {report['summary'][sev]} |")
    lines.append(f"| **Total** | **{report['summary']['total']} "
                 f"({report['summary']['confirmed']} confirmed)** |")
    return "\n".join(lines)


def write_markdown(report: dict, path: str) -> None:
    lines = [
        "# MCP Guard — Audit Report",
        "",
        f"**Target:** `{report['target']}`  ",
        f"**Generated:** {report['generated_at_utc']}  ",
        f"**Tool:** mcp-guard {report['version']}",
        "",
        "## Summary",
        "",
        _md_table(report),
        "",
        "## Findings",
        "",
    ]
    for f in report["findings"]:
        lines += [
            f"### [{f['severity'].upper()}] {f['title']}",
            "",
            f"- **Check:** {f['check_id']}  ",
            f"- **Tool:** `{f['tool']}`  ",
            f"- **Confirmed:** {'yes' if f['confirmed'] else 'no — from live tools/list advertisement'}  ",
            f"- **Mapping:** {f.get('mcp_mapping', '')} ({f.get('cwe', '')})  ",
            "",
            f.get("description", ""),
            "",
            f"**Fix:** {f.get('remediation', '')}",
            "",
            "```",
            f.get("fix_snippet", ""),
            "```",
            "",
        ]
        if f.get("evidence"):
            lines += ["**Evidence (redacted):**",
                      "",
                      "```json",
                      json.dumps(f["evidence"], indent=2, ensure_ascii=False),
                      "```",
                      ""]
    lines.append(f"*{report['disclaimer']}*")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def write_html(report: dict, path: str) -> None:
    rows = ""
    for f in report["findings"]:
        rows += (
            f"<tr><td>{html.escape(f['severity'])}</td>"
            f"<td>{html.escape(f['check_id'])}</td>"
            f"<td>{html.escape(f['tool'])}</td>"
            f"<td>{html.escape(f['title'])}</td>"
            f"<td>{'yes' if f['confirmed'] else 'no'}</td></tr>\n")
    body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>MCP Guard — Audit Report</title>
<style>body{{font-family:system-ui,sans-serif;margin:2em;color:#111}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:6px;text-align:left}}
th{{background:#0f172a;color:#fff}}h1{{color:#0f172a}}</style></head>
<body><h1>MCP Guard — Audit Report</h1>
<p><strong>Target:</strong> {html.escape(report['target'])}<br>
<strong>Generated:</strong> {html.escape(report['generated_at_utc'])}</p>
<h2>Summary</h2><p>Total: <strong>{report['summary']['total']}</strong> —
Critical {report['summary']['critical']}, High {report['summary']['high']},
Medium {report['summary']['medium']}, Low {report['summary']['low']},
Info {report['summary']['info']} — Confirmed: {report['summary']['confirmed']}</p>
<h2>Findings</h2>
<table><tr><th>Severity</th><th>Check</th><th>Tool</th><th>Title</th><th>Confirmed</th></tr>
{rows}</table>
<p><em>{html.escape(report['disclaimer'])}</em></p>
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
