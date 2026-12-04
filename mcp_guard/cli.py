"""MCP Guard CLI.

Usage:
  python -m mcp_guard --target http://127.0.0.1:8001 --i-own-this-lab
  python -m mcp_guard --target https://mcp.example.com \
      --authorized --scope-file scope.txt --output report

Authorized testing only. Without --authorized + --scope-file, or
--i-own-this-lab for the local lab, the tool refuses to run.
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .checks.all_checks import planned_checks, run_all_checks
from .config import get_token
from .http_client import MCPClient
from .parser import parse_tools_list
from .reporter import build_report, write_html, write_json, write_markdown
from .scope import check_scope


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-guard",
        description="MCP Guard — AI Agent Tool Auditor (authorized testing only)",
    )
    p.add_argument("--target", required=True,
                   help="MCP server base URL, e.g. http://127.0.0.1:8001")
    p.add_argument("--authorized", action="store_true",
                   help="I have written permission to test this target")
    p.add_argument("--scope-file", default=None,
                   help="File with one allowed host per line")
    p.add_argument("--i-own-this-lab", action="store_true",
                   help="Target is my own localhost lab (127.0.0.1 only)")
    p.add_argument("--dry-run", action="store_true",
                   help="List what would be tested; send no attack traffic")
    p.add_argument("--no-discover", action="store_true",
                   help="Skip transport discovery (MCP9) and server-version check")
    p.add_argument("--output", default="report",
                   help="Report base path (no extension)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        target = check_scope(
            args.target,
            authorized=args.authorized,
            scope_file=args.scope_file,
            i_own_this_lab=args.i_own_this_lab,
        )
    except ValueError as exc:
        print(f"mcp-guard: {exc}", file=sys.stderr)
        return 2

    client = MCPClient(target, token=get_token())
    init = client.initialize()
    if init.get("_error"):
        print(f"mcp-guard: could not reach target: {init['_error']}",
              file=sys.stderr)
        return 2
    server_info = init.get("result", {}).get("serverInfo", {}) \
        if isinstance(init.get("result"), dict) else {}
    listed = client.list_tools()
    if listed.get("_error"):
        print(f"mcp-guard: tools/list failed: {listed['_error']}",
              file=sys.stderr)
        return 2
    try:
        tools = parse_tools_list(listed)
    except ValueError as exc:
        print(f"mcp-guard: {exc}", file=sys.stderr)
        return 2

    print(f"MCP Guard {__version__} — target {target}")
    print(f"Found {len(tools)} tools: "
          + ", ".join(t.name for t in tools))

    if args.dry_run:
        print("Dry run — what would be tested (no attack traffic sent):")
        for line in planned_checks(tools):
            print(f"  - {line}")
        return 0

    findings = run_all_checks(client, tools, target,
                              server_info=server_info,
                              discover=not args.no_discover)
    report = build_report(target, findings, version=__version__)
    write_json(report, args.output + ".json")
    write_markdown(report, args.output + ".md")
    write_html(report, args.output + ".html")
    s = report["summary"]
    print(f"Findings: {s['total']} total — {s['critical']} critical, "
          f"{s['high']} high, {s['medium']} medium, {s['low']} low, "
          f"{s['info']} info — {s['confirmed']} confirmed")
    print(f"Reports: {args.output}.json / .md / .html")
    return 1 if (s["critical"] or s["high"]) else 0
