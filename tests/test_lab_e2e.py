"""End-to-end: full scan against the live lab, and the report files."""
import json

from mcp_guard.checks.all_checks import run_all_checks
from mcp_guard.findings import summarize
from mcp_guard.parser import parse_tools_list
from mcp_guard.reporter import build_report, write_html, write_json, write_markdown


def test_full_scan_finding_counts(client, target):
    tools = parse_tools_list(client.list_tools())
    assert len(tools) == 9
    findings = run_all_checks(client, tools, target)
    summary = summarize(findings)
    # v0.2.0: +1 high confirmed (MCP2 code execution on calculator),
    # +1 info (MCP9 server version disclosed in initialize).
    assert summary == {"critical": 4, "high": 7, "medium": 5,
                       "low": 0, "info": 1, "total": 17, "confirmed": 6}


def test_report_files_are_redacted(client, target, tmp_path):
    tools = parse_tools_list(client.list_tools())
    findings = run_all_checks(client, tools, target)
    report = build_report(target, findings)
    for name, writer in (("r.json", write_json), ("r.md", write_markdown),
                         ("r.html", write_html)):
        path = str(tmp_path / name)
        writer(report, path)
        text = open(path, encoding="utf-8").read()
        assert "sk-live" not in text
        assert "hunter2" not in text
    data = json.loads(open(tmp_path / "r.json", encoding="utf-8").read())
    assert data["summary"]["total"] == 17
    assert data["findings"][0]["severity"] == "critical"
