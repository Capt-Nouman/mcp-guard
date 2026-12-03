# MCP Guard — Architecture

## Big picture

```
                    ┌──────────────────────┐
                    │  MCP server (target) │
                    │  JSON-RPC 2.0 /mcp   │
                    └──────────┬───────────┘
                               │ POST tools/list, tools/call
                    ┌──────────▼───────────┐
                    │  MCPClient           │  stdlib urllib only
                    │  (http_client.py)    │
                    └──────────┬───────────┘
                               │
              ┌────────────────┼────────────────┐
              ▼                ▼                ▼
   parser.py (tools)   checks/all_checks   reporter.py
   scope.py (gate)     MCP1–MCP8           JSON / MD / HTML
```

## Modules

| File | Job |
|---|---|
| `mcp_guard/cli.py` | Argument parsing, scope gate, orchestration, exit code 1 when a critical/high finding exists |
| `mcp_guard/scope.py` | Authorisation rules: `--authorized` + scope file, or `--i-own-this-lab`; refuses private IPs and `169.254.169.254` |
| `mcp_guard/http_client.py` | JSON-RPC 2.0 over POST `/mcp`; second-line refusal of metadata/private targets |
| `mcp_guard/parser.py` | Normalises `tools/list` into `MCPTool` objects (name, description, inputSchema, scopes) |
| `mcp_guard/checks/all_checks.py` | MCP1–MCP8 — see below |
| `mcp_guard/findings.py` | Finding model, severity ordering, summary counts |
| `mcp_guard/redaction.py` | Secrets become `[REDACTED]` before any report is written |
| `mcp_guard/reporter.py` | JSON / Markdown / HTML reports |
| `mcp_guard/config.py` | Tokens only from environment variables |

## The checks

| Check | How it works | What proves it |
|---|---|---|
| MCP1 Tool poisoning | Regex over tool descriptions for hidden instructions | Live tools/list text |
| MCP2 Dangerous tool | Name/description keywords (shell, delete, email, file); shell tool proven with an `echo` canary | Echo canary in live output |
| MCP3 Excessive permission | Scopes equal to `admin`, or ending in `:*` / `/*` | Live tools/list scopes |
| MCP4 Secret leak | Calls a secret-named tool, scans output for password / `sk-` values | Live call, values redacted |
| MCP5 Unauthenticated | Anonymous `tools/list` with no token | Live call, tools listed |
| MCP6 Path traversal | Calls `read_file` with `../secret.txt` | Live call, secret marker returned |
| MCP7 SSRF fetch | Calls `fetch_url` with same-host `/canary` URL | Live call, canary returned |
| MCP8 Broad schema | `additionalProperties: true`, or a free string field with no limits | Live tools/list schema |

## `confirmed` — what it means

A finding is `confirmed=True` only when a live call reproduced
the behaviour (MCP2 shell echo, MCP4, MCP5, MCP6, MCP7). Findings
taken only from the live `tools/list` advertisement are
`confirmed=False` — the server really advertises them, but no
exploit call was made for that finding.

## The lab

`lab/app.py` is a stdlib-only HTTP server (`ThreadingHTTPServer`)
on `127.0.0.1:8001`. It speaks JSON-RPC 2.0 (`initialize`,
`tools/list`, `tools/call`) and serves `GET /canary` and
`GET /health`. Its file system is in-memory only, its shell tool
only ever runs `echo`, and its email tool only simulates sending.
It is vulnerable by design and must never be deployed.

## Safety

- No request is sent before the scope gate passes.
- No destructive actions, no credential brute-forcing, no bulk
  enumeration.
- Tokens come from environment variables only.
- Reports are redacted before they are written.
