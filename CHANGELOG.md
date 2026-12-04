# Changelog

## v0.2.0 — 2026-12-04

- Evidence-checked findings (same standard as API Sentinel v0.2.0):
  secret-leak now needs a real secret *value* — the word "secret" /
  "password" in a field name or an error message is no longer a
  critical finding. Traversal and SSRF now test *every* matching
  tool (the old code stopped after the first) and need real file
  content / the canary back, not an error page.
- New MCP2 code-execution proof: eval / calculator tools are proven
  live with a harmless `2+2 → 4` call — a refusal or an error is
  not flagged.
- New MCP9 transport discovery (default on, `--no-discover` to
  skip): server version from `initialize`, plus safe GETs to
  well-known MCP paths (`/.well-known/mcp`, `/sse`, `/mcp/sse`,
  `/messages`). A transport counts only with HTTP 200 *and* an MCP
  marker in the body.
- MCP8 expanded: unvalidated strings (any field, not just
  query/input/data), unbounded numbers, arrays without maxItems.
- MCP1 expanded: exfiltration-destination patterns (upload / post /
  send to an external URL). MCP5 evidence now includes whether
  anonymous `initialize` also works.
- Demo lab now yields 17 findings (6 confirmed), was 15 (5 confirmed).
- Tests: 41 passed (was 25).
- Safety gate UNCHANGED: `--authorized` + `--scope-file` (or
  `--i-own-this-lab`) still required; the gate is what makes
  authorised testing provable, and removing it would turn the tool
  into an unauthorised scanner. No live site was scanned for this
  release — lab only.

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
