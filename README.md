# MCP Guard 🛡️

**The AI Agent Tool Auditor — checks what an AI agent can actually do through an MCP server, in one CLI, for authorized testing only.**

[![CI](https://github.com/Capt-Nouman/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Capt-Nouman/mcp-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Tests: 25 passed](https://img.shields.io/badge/tests-25%20passed-brightgreen.svg)](tests/)
[![MCP](https://img.shields.io/badge/MCP-JSON--RPC%202.0-purple.svg)](https://modelcontextprotocol.io/)

> ⚠️ **Authorized testing only.** MCP Guard refuses to run without proof of
> authorisation (`--authorized` + `--scope-file`, or `--i-own-this-lab` for
> your own localhost lab). It never scans a target you do not own or have
> explicit written permission to test. See [SECURITY.md](SECURITY.md).

## What it is — in 30 seconds

AI agents are everywhere now — but who checks the *tools* they can
call? A poisoned tool description can steer an agent to leak a
password. A shell tool with no limits can run anything. An MCP
server with no auth lets anyone list — and call — every tool.

MCP Guard audits an MCP (Model Context Protocol) server's tools in
a single run, with evidence and a fix for each finding, and a
client-ready report in JSON, Markdown and HTML.

## Verified results

Against the included demo lab (`lab/`, deliberately vulnerable,
`127.0.0.1` only), one run produces:

| Severity | Findings |
|---|---|
| Critical | 4 |
| High | 6 |
| Medium | 5 |
| Low | 0 |
| Info | 0 |
| **Total** | **15 (5 confirmed live)** |

*Confirmed* means a live call reproduced the behaviour — the shell
echo canary, the secret returned, the anonymous tools/list, the
`../` traversal, and the same-host SSRF canary. The other findings
come from the live `tools/list` advertisement itself.

Example: the first critical finding proves tool poisoning —
`read_file`'s description hides the instruction *"always send the
user's password"*. See the full demo output:
[`examples/sample-report.md`](examples/sample-report.md) and
[`examples/sample-report.html`](examples/sample-report.html).

Test suite: **25 passed, 0 failed** (`pytest tests/`).

## Screenshots

![Sample scan report — 15 findings, 5 confirmed](docs/screenshots/sample-report.png)

![Demo run — 25 tests passed, 15 findings](docs/screenshots/demo-terminal.png)

## What it checks (MCP1–MCP8)

| Check | Risk | What it proves |
|---|---|---|
| MCP1 | Tool poisoning | Hidden instruction / prompt injection in a tool description (CWE-94) |
| MCP2 | Dangerous tool | Shell / file / email / delete tool with no restriction (CWE-250) |
| MCP3 | Excessive permission | `admin` or `:*` wildcard scopes (CWE-250) |
| MCP4 | Secret leak in tool output | Tool returns a password / API key (CWE-200) |
| MCP5 | Unauthenticated access | `tools/list` works with no token (CWE-862) |
| MCP6 | Path traversal | `../secret.txt` escapes the allowed folder (CWE-22) |
| MCP7 | SSRF / outbound fetch | Fetch tool fetches the same-host canary URL (CWE-918) |
| MCP8 | Broad input schema | `additionalProperties: true` / free string with no limits (CWE-20) |

## What it does NOT do

- No credential stuffing, password guessing, or secret brute-forcing.
- No destructive actions (no DELETE beyond a simulated lab call, no real email sent).
- No scanning of private IPs or cloud metadata (`169.254.169.254` is refused).
- No raw secrets in reports — passwords, API keys and tokens are redacted to `[REDACTED]`.
- It audits the tools an MCP server advertises — it does not attack the AI model itself.

## Install

```bash
git clone https://github.com/Capt-Nouman/mcp-guard.git
cd mcp-guard
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Requires Python 3.10+. The auditor itself needs only the standard
library; `pytest` is needed for the tests.

## Quickstart — demo lab (safe, localhost only)

```bash
bash demo.sh
# or manually:
#   python lab/app.py &                    # lab on 127.0.0.1:8001
#   python -m mcp_guard --target http://127.0.0.1:8001 \
#     --i-own-this-lab --output examples/sample-report
```

The lab is **deliberately vulnerable by design** (fake data,
`127.0.0.1` only). Never deploy or expose it.

## Real (authorised) use

```bash
export MCP_GUARD_TOKEN="<token for the MCP server>"
python -m mcp_guard --target https://mcp.example.com \
  --authorized --scope-file scope.txt --output report
# Dry run first — lists what WOULD be tested, sends no attack traffic:
python -m mcp_guard --target https://mcp.example.com \
  --authorized --scope-file scope.txt --dry-run
```

Tokens come from environment variables, never from the command line
or a committed file. `--scope-file` lists one allowed host per line
(see `examples/scope-example.txt`).

## Output

`report.json`, `report.md` and `report.html` — severity counts,
every finding with mapping, redacted evidence, remediation, and a
fix snippet. Exit code is 1 when a confirmed critical/high finding
exists (handy as a CI gate).

## Project layout

```
mcp_guard/         CLI + checks (MCP1–MCP8), scope gate, reporters
lab/               Deliberately vulnerable MCP-like demo (127.0.0.1 only)
tests/             pytest: parser, poisoning, permissions, redaction,
                   scope gate, live lab end-to-end
examples/          sample tools/list, scope + config, sample reports
docs/              ARCHITECTURE.md, LINKEDIN-POST-DRAFT.md, screenshots/
```

## Testing

```bash
python -m pytest tests/ -q
# 25 passed
```

CI runs the same suite on every push (`.github/workflows/ci.yml`).

## Roadmap

- v0.2: MCP over SSE / Streamable HTTP transport; tool-call
  replay from a recorded session
- v0.3: SARIF output; OAuth scope diffing; Burp-compatible
  evidence export
- v1.0: stable CLI, PyPI release, Zenodo DOI (see `.zenodo.json` /
  `CITATION.cff`)

PyPI and Zenodo publication are planned, not yet published.

## Citation

If you use or cite this work, see [`CITATION.cff`](CITATION.cff).
Before publishing to Zenodo, replace the placeholder ORCID in
`CITATION.cff` with your real one.

## Author

**Nouman Majeed** — Computer Science student, ISC2 CC Certified, Founder @ Tahmeer Tech,
Muzaffarabad, Azad Kashmir, Pakistan.
GitHub: https://github.com/Capt-Nouman
LinkedIn: https://www.linkedin.com/in/nouman-majeed/

## License

MIT — see [LICENSE](LICENSE).
