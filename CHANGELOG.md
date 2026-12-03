# Changelog

## 0.1.0 — 2026-12-03

- Initial release: MCP Guard CLI auditing MCP servers (MCP1–MCP8).
- Checks: tool poisoning, dangerous tools, excessive permissions,
  secret leak in tool output, unauthenticated access, path
  traversal, SSRF fetch, broad input schemas.
- Safety gate: `--authorized` + `--scope-file`, or
  `--i-own-this-lab`; private IPs and cloud metadata refused.
- Deliberately vulnerable demo lab (JSON-RPC 2.0, localhost only).
- JSON / Markdown / HTML reports with secret redaction.
- pytest suite and GitHub Actions CI.
