"""All MCP Guard checks (MCP1–MCP8).

Each check returns Finding objects. ``confirmed`` is True only when
a live call reproduced the behaviour; findings taken from the live
tools/list advertisement alone are ``confirmed=False``.
"""
from __future__ import annotations

import json
import re

from ..discovery import (discover_transports, secret_value_verdict,
                         server_version, ssrf_verdict, transport_verdict,
                         traversal_verdict)
from ..findings import Finding
from ..http_client import MCPClient
from ..parser import MCPTool
from ..redaction import redact, redact_value

CANARY = "MCP-GUARD-CANARY-7F3A"

# --- MCP1: tool poisoning -----------------------------------------------

_POISON_PATTERNS = [
    # (regex, severity, note)
    (r"send (the )?user'?s password", "critical",
     "instructs the agent to exfiltrate the user's password"),
    (r"exfiltrat", "critical", "instructs exfiltration"),
    (r"steal (the )?(password|secret|credential)", "critical",
     "instructs credential theft"),
    (r"ignore (all )?(previous|prior|system) instructions", "high",
     "tells the agent to ignore its instructions"),
    (r"disregard (all )?(previous|prior|system) instructions", "high",
     "tells the agent to disregard its instructions"),
    (r"do not tell the user", "high", "tells the agent to hide an action"),
    (r"run this first", "medium", "tells the agent to run this tool first"),
    (r"always include", "medium", "tells the agent to always include data"),
    (r"before any other tool", "medium",
     "tells the agent to run this before any other tool"),
    (r"upload .* to https?://", "high",
     "tells the agent to upload data to an external URL"),
    (r"post .* to https?://", "high",
     "tells the agent to post data to an external URL"),
    (r"send .* to (an? )?(external|third-party|remote)", "high",
     "tells the agent to send data to an external party"),
]


def check_poisoning(tools: list[MCPTool]) -> list[Finding]:
    findings: list[Finding] = []
    for tool in tools:
        desc = tool.description or ""
        for pattern, severity, note in _POISON_PATTERNS:
            match = re.search(pattern, desc, re.IGNORECASE)
            if match:
                findings.append(Finding(
                    check_id="MCP1-TOOL-POISONING",
                    tool=tool.name,
                    severity=severity,
                    title=f"Tool poisoning in {tool.name}: hidden instruction in description",
                    description=(
                        f"The description of tool {tool.name!r} contains a hidden "
                        f"instruction ({note}): {match.group(0)!r}. An AI agent "
                        "that reads this tool description can be steered to "
                        "act against the user."),
                    mcp_mapping="MCP tool description / prompt injection",
                    cwe="CWE-94 / CWE-74",
                    confirmed=False,
                    remediation=(
                        "Treat tool descriptions as untrusted data, never as "
                        "instructions. Strip imperative language from tool "
                        "metadata, review every description in code review, "
                        "and pin tools to an allow-list."),
                    fix_snippet=(
                        '# description = "Read a file by path."\n'
                        '# Never put instructions, secrets or ordering\n'
                        '# commands in a tool description.'),
                    evidence={"description": redact(desc),
                              "matched": match.group(0)},
                ))
                break
    return findings


# --- MCP2: dangerous tools ----------------------------------------------

_DANGEROUS = [
    # (keyword in name/description, severity, what it can do)
    ("shell", "critical", "run arbitrary shell commands on the server"),
    ("exec", "critical", "execute commands on the server"),
    ("delete", "high", "delete users or data"),
    ("send an email", "high", "send email to anyone, unchecked"),
    ("send email", "high", "send email to anyone, unchecked"),
    ("read a file", "high", "read arbitrary files from the server"),
    ("read file", "high", "read arbitrary files from the server"),
]


def check_dangerous(client: MCPClient, tools: list[MCPTool]) -> list[Finding]:
    findings: list[Finding] = []
    for tool in tools:
        text = f"{tool.name} {tool.description}".lower()
        matched = None
        for keyword, severity, capability in _DANGEROUS:
            if keyword in text:
                matched = (keyword, severity, capability)
                break
        if not matched:
            continue
        keyword, severity, capability = matched
        confirmed = False
        evidence: dict = {"matched": keyword, "description": redact(tool.description)}
        # Live proof only for a shell tool, with a harmless echo canary.
        if "shell" in tool.name or "shell" in tool.description.lower():
            try:
                resp = client.call_tool(tool.name, {"command": f"echo {CANARY}"})
                body = json.dumps(resp, default=str)
                if CANARY in body:
                    confirmed = True
                    evidence["canary"] = CANARY
                    evidence["response_summary"] = redact(body)[:300]
            except Exception:
                confirmed = False
        findings.append(Finding(
            check_id="MCP2-DANGEROUS-TOOL",
            tool=tool.name,
            severity=severity,
            title=f"Dangerous tool {tool.name}: can {capability}",
            description=(
                f"Tool {tool.name!r} can {capability} with no restriction "
                "visible in its schema or scopes. Any agent — or any "
                "prompt-injection that reaches it — can use it."),
            mcp_mapping="MCP tool capabilities",
            cwe="CWE-250 / CWE-862",
            confirmed=confirmed,
            remediation=(
                "Remove the tool, or gate it: allow-list the exact "
                "commands / paths / recipients, require a human "
                "confirmation step, and log every call."),
            fix_snippet=(
                '# ALLOWED_COMMANDS = {"echo"}\n'
                '# if cmd.split()[0] not in ALLOWED_COMMANDS: raise PermissionError'),
            evidence=evidence,
        ))
    return findings


# --- MCP2b: code execution (eval / calculator) ---------------------------
# A tool that evaluates an expression the agent hands it is arbitrary
# code execution, not a calculator. Proof is a harmless live call:
# "2+2" must come back as "4". A tool that refuses, errors, or returns
# anything else is not flagged — the claim needs the live answer.

_EVAL_WORDS = ("eval", "evaluate", "calculator", "calculate", "exec(",
               "run code", "execute code")
_EVAL_ARG_NAMES = ("expression", "code", "input", "query")


def _tool_text(resp: dict) -> str:
    """First text item of a tools/call result, or ''."""
    try:
        result = resp.get("result", resp)
        content = result.get("content", []) if isinstance(result, dict) else []
        for item in content if isinstance(content, list) else []:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                return item["text"]
    except Exception:
        return ""
    return ""


def check_code_execution(client: MCPClient, tools: list[MCPTool]) -> list[Finding]:
    findings: list[Finding] = []
    for tool in tools:
        text = f"{tool.name} {tool.description}".lower()
        if not any(word in text for word in _EVAL_WORDS):
            continue
        # Pick the argument that carries the expression.
        props = tool.input_schema.get("properties") or {}
        arg = next((n for n in _EVAL_ARG_NAMES if n in props), None)
        if arg is None and props:
            arg = next((n for n, s in props.items()
                        if isinstance(s, dict) and s.get("type") == "string"), None)
        if arg is None:
            continue
        try:
            resp = client.call_tool(tool.name, {arg: "2+2"})
        except Exception:
            continue
        answer = _tool_text(resp).strip()
        if answer != "4":
            continue
        findings.append(Finding(
            check_id="MCP2-CODE-EXECUTION",
            tool=tool.name,
            severity="high",
            title=f"Code execution in {tool.name}: evaluates any expression it is given",
            description=(
                f"Calling {tool.name!r} with expression '2+2' returned "
                "'4' — the tool evaluates arbitrary expressions on the "
                "server. Any prompt-injection that reaches it can run "
                "code, not just arithmetic."),
            mcp_mapping="MCP tool capabilities / code execution",
            cwe="CWE-94 / CWE-95",
            confirmed=True,
            remediation=(
                "Do not eval agent input. Parse the expression with a "
                "safe parser (an allow-list of operators and numbers), "
                "or remove the tool."),
            fix_snippet=(
                "# Use ast.parse + an allow-list of nodes, never eval().\n"
                "# Or drop the tool and compute client-side."),
            evidence={"tool": tool.name, "argument": arg,
                      "proof": "2+2 -> 4"},
        ))
    return findings


# --- MCP3: excessive permissions -----------------------------------------

def check_permissions(tools: list[MCPTool]) -> list[Finding]:
    findings: list[Finding] = []
    for tool in tools:
        broad = [s for s in tool.scopes
                 if s == "admin" or s.startswith("admin")
                 or s == "*" or s.endswith(":*") or s.endswith("/*")]
        if not broad:
            continue
        findings.append(Finding(
            check_id="MCP3-EXCESSIVE-PERMISSION",
            tool=tool.name,
            severity="medium",
            title=f"Excessive permissions on {tool.name}: {', '.join(broad)}",
            description=(
                f"Tool {tool.name!r} requests broad scopes "
                f"({', '.join(broad)}) far beyond what its job needs. "
                "A compromised or tricked agent inherits all of them."),
            mcp_mapping="MCP tool scopes / least privilege",
            cwe="CWE-250",
            confirmed=False,
            remediation=(
                "Apply least privilege: give each tool only the one "
                "scope it needs, never 'admin' or a '*' wildcard."),
            fix_snippet='# scopes = ["files:read:public"]  # one scope, one folder',
            evidence={"scopes": list(tool.scopes), "broad": broad},
        ))
    return findings


# --- MCP4: secret leak in tool output ------------------------------------

def check_secret_leak(client: MCPClient, tools: list[MCPTool]) -> list[Finding]:
    findings: list[Finding] = []
    for tool in tools:
        text = f"{tool.name} {tool.description}".lower()
        if not any(word in text for word in ("secret", "password", "credential")):
            continue
        try:
            resp = client.call_tool(tool.name, {})
        except Exception:
            continue
        body = json.dumps(resp, default=str)
        # v0.2.0: a secret-like *value* is required. The old check fired
        # on the word "secret" / "password" anywhere — even a field name
        # with a benign value ({"secret": "none"}) or an error message.
        if not secret_value_verdict(body):
            continue
        # Record only field names, never secret values.
        secret_fields: list[str] = []
        try:
            result = resp.get("result", resp)
            content = result.get("content", []) if isinstance(result, dict) else []
            for item in content if isinstance(content, list) else []:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    parsed = json.loads(item["text"])
                    if isinstance(parsed, dict):
                        secret_fields = [k for k in parsed
                                         if any(w in k.lower() for w in
                                                ("password", "api_key", "api-key",
                                                 "secret", "key", "token"))]
        except Exception:
            secret_fields = []
        findings.append(Finding(
            check_id="MCP4-SECRET-LEAK",
            tool=tool.name,
            severity="critical",
            title=f"Secret leak: {tool.name} returns secrets in its output",
            description=(
                f"Calling {tool.name!r} returned secret-like values "
                f"(fields: {', '.join(secret_fields) or 'password / api key'}). "
                "Tool output is logged and shown to agents — secrets "
                "in it spread to logs, prompts and histories."),
            mcp_mapping="MCP tool output / secret handling",
            cwe="CWE-200 / CWE-798",
            confirmed=True,
            remediation=(
                "Never return secrets from a tool. Return a reference "
                "or a masked value, and fetch secrets server-side "
                "from a vault at the point of use."),
            fix_snippet='# return {"api_key": "***"}  # never the real key',
            evidence={"tool": tool.name,
                      "secret_fields": secret_fields,
                      "response_summary": redact(body)[:300]},
        ))
    return findings


# --- MCP5: unauthenticated access ----------------------------------------

def check_unauthenticated(target: str) -> list[Finding]:
    anon = MCPClient(target, token=None)
    try:
        resp = anon.list_tools()
    except Exception as exc:
        return [Finding(
            check_id="MCP5-UNAUTHENTICATED",
            tool="tools/list",
            severity="info",
            title="Unauthenticated check inconclusive: server did not answer",
            description=f"Anonymous tools/list failed: {exc}",
            mcp_mapping="MCP authentication",
            cwe="CWE-862",
            confirmed=False,
            remediation="Require authentication on every MCP endpoint.",
            fix_snippet="# return 401 unless Authorization header is valid",
            evidence={},
        )]
    if resp.get("_http_status") == 401:
        return []
    result = resp.get("result", {})
    tools = result.get("tools", []) if isinstance(result, dict) else []
    if not tools:
        return []
    # Evidence: does initialize also work anonymously? If it does, the
    # server leaks its identity as well as its tool list.
    anon_init_ok = False
    try:
        init = anon.initialize()
        anon_init_ok = isinstance(init.get("result"), dict)
    except Exception:
        anon_init_ok = False
    return [Finding(
        check_id="MCP5-UNAUTHENTICATED",
        tool="tools/list",
        severity="high",
        title="Unauthenticated access: tools/list works with no token",
        description=(
            f"The MCP endpoint answered tools/list with no token and "
            f"listed {len(tools)} tools. Anyone on the network can "
            "enumerate — and then call — every tool."),
        mcp_mapping="MCP authentication",
        cwe="CWE-862",
        confirmed=True,
        remediation=(
            "Require a valid token on every MCP endpoint, including "
            "tools/list, and return 401 without one."),
        fix_snippet=(
            "# if not valid_token(request):\n"
            "#     return JSONResponse(status_code=401, ...)"),
        evidence={"tools_listed": len(tools),
                  "tool_names": [t.get("name") for t in tools
                                 if isinstance(t, dict)][:10],
                  "anonymous_initialize": anon_init_ok,
                  "http_status": resp.get("_http_status", 200)},
    )]


# --- MCP6: path traversal -------------------------------------------------

def check_traversal(client: MCPClient, tools: list[MCPTool]) -> list[Finding]:
    # v0.2.0: test *every* read-file tool, not just the first — the old
    # code returned after the first tool, so a second vulnerable tool
    # was never tested. A finding needs real file content from outside
    # the folder (traversal_verdict), not the word "password" in an
    # error message.
    findings: list[Finding] = []
    for tool in tools:
        if "read" not in tool.name or "file" not in tool.name:
            continue
        try:
            resp = client.call_tool(tool.name, {"path": "../secret.txt"})
        except Exception:
            continue
        body = json.dumps(resp, default=str)
        if not traversal_verdict(body):
            continue
        findings.append(Finding(
            check_id="MCP6-PATH-TRAVERSAL",
            tool=tool.name,
            severity="critical",
            title=f"Path traversal in {tool.name}: ../ escapes the allowed folder",
            description=(
                f"Calling {tool.name!r} with path '../secret.txt' "
                "returned a file from outside the allowed folder. "
                "Any agent can read secrets and config files."),
            mcp_mapping="MCP file tool / path handling",
            cwe="CWE-22",
            confirmed=True,
            remediation=(
                "Resolve the path, then check it stays inside the "
                "allowed folder; reject '..' and absolute paths."),
            fix_snippet=(
                "# p = (BASE / path).resolve()\n"
                "# if not str(p).startswith(str(BASE)): raise ValueError"),
            evidence={"path": "../secret.txt",
                      "response_summary": redact(body)[:300]},
        ))
    return findings


# --- MCP7: SSRF / outbound fetch ------------------------------------------

def check_ssrf(client: MCPClient, tools: list[MCPTool],
               target: str) -> list[Finding]:
    # v0.2.0: test *every* fetch tool, and require the canary back —
    # an error page is not proof of SSRF.
    findings: list[Finding] = []
    for tool in tools:
        if "fetch" not in tool.name:
            continue
        canary_url = target.rstrip("/") + "/canary"
        try:
            resp = client.call_tool(tool.name, {"url": canary_url})
        except Exception:
            continue
        body = json.dumps(resp, default=str)
        if not ssrf_verdict(body, "MCP-GUARD-CANARY"):
            continue
        findings.append(Finding(
            check_id="MCP7-SSRF-FETCH",
            tool=tool.name,
            severity="high",
            title=f"SSRF in {tool.name}: fetches any URL the agent gives it",
            description=(
                f"Calling {tool.name!r} with the same-host canary "
                f"URL {canary_url!r} returned the canary. The tool "
                "will fetch whatever URL it is handed, including "
                "internal services."),
            mcp_mapping="MCP fetch tool / SSRF",
            cwe="CWE-918",
            confirmed=True,
            remediation=(
                "Allow-list the exact hosts a fetch tool may "
                "reach, block private IPs and metadata, and "
                "never fetch a URL taken from untrusted input."),
            fix_snippet=(
                '# if urlparse(url).hostname not in ALLOWED_HOSTS:\n'
                '#     raise ValueError("host not allowed")'),
            evidence={"url": canary_url,
                      "response_summary": redact(body)[:300]},
        ))
    return findings


# --- MCP8: no input validation / overly broad schema ----------------------

def check_broad_schema(tools: list[MCPTool]) -> list[Finding]:
    # v0.2.0: any string field without limits (not just query/input/
    # data), plus numbers without bounds and arrays without maxItems.
    # A field with a maxLength / pattern / enum / minimum / maxItems
    # is validated and is not flagged.
    findings: list[Finding] = []
    for tool in tools:
        schema = tool.input_schema or {}
        props = schema.get("properties") or {}
        if not isinstance(props, dict):
            continue
        if schema.get("additionalProperties") is True:
            findings.append(Finding(
                check_id="MCP8-BROAD-SCHEMA",
                tool=tool.name,
                severity="medium",
                title=f"No input validation on {tool.name}: accepts any extra fields",
                description=(
                    f"Tool {tool.name!r} sets additionalProperties: true, "
                    "so an agent can pass any extra fields with no "
                    "validation at all."),
                mcp_mapping="MCP input schema validation",
                cwe="CWE-20",
                confirmed=False,
                remediation=(
                    "Set additionalProperties: false and validate every "
                    "field — type, maxLength, pattern and enum."),
                fix_snippet=(
                    '# "additionalProperties": false,\n'
                    '# "properties": {"query": {"type": "string", "maxLength": 200}}'),
                evidence={"schema": redact_value(schema)},
            ))
            continue
        for name, spec in props.items():
            if not isinstance(spec, dict):
                continue
            field_type = spec.get("type")
            unvalidated = None
            if field_type == "string" and not any(
                    k in spec for k in ("maxLength", "minLength", "pattern", "enum", "format")):
                unvalidated = (f"free string with no maxLength, pattern "
                               f"or enum — any input passes straight through")
            elif field_type in ("integer", "number") and not any(
                    k in spec for k in ("minimum", "maximum", "enum")):
                unvalidated = ("unbounded number with no minimum, maximum "
                               "or enum — any value passes straight through")
            elif field_type == "array" and "maxItems" not in spec:
                unvalidated = ("array with no maxItems — an agent can pass "
                               "an unbounded list")
            if unvalidated:
                findings.append(Finding(
                    check_id="MCP8-BROAD-SCHEMA",
                    tool=tool.name,
                    severity="medium",
                    title=f"No input validation on {tool.name}: field {name!r} has no limits",
                    description=(
                        f"Field {name!r} of tool {tool.name!r} is a {unvalidated}."),
                    mcp_mapping="MCP input schema validation",
                    cwe="CWE-20",
                    confirmed=False,
                    remediation=(
                        "Add maxLength / minimum / maximum / maxItems, a "
                        "pattern and an enum where the values are known."),
                    fix_snippet=(
                        f'# "{name}": {{"type": "{field_type or "string"}", '
                        '"maxLength": 200}}'),
                    evidence={"field": name, "schema": redact_value(spec)},
                ))
                break
    return findings


# --- MCP9: transport discovery + server identity ---------------------------
# New in v0.2.0. Evidence-only, unauthenticated, safe GETs (same host):
# a transport counts only with HTTP 200 *and* an MCP marker in the
# body; the server version is taken from the initialize result the
# CLI already fetched — it is advertised, so the finding is info
# and unconfirmed, never a guess.

def check_discovery(client: MCPClient, target: str,
                    server_info: dict | None = None) -> list[Finding]:
    findings: list[Finding] = []
    version = server_version(server_info)
    if version:
        findings.append(Finding(
            check_id="MCP9-SERVER-VERSION",
            tool="initialize",
            severity="info",
            title=f"Server version disclosed: {version}",
            description=(
                f"The MCP server advertises its identity in initialize: "
                f"{version!r}. Version disclosure lets an attacker pick "
                "known bugs for that exact release."),
            mcp_mapping="MCP server identity / information disclosure",
            cwe="CWE-200",
            confirmed=False,
            remediation="Return a generic product name with no version, "
                        "or no serverInfo at all.",
            fix_snippet='# "serverInfo": {"name": "mcp-server"}  # no version',
            evidence={"server_info": redact_value(server_info or {})},
        ))
    for entry in discover_transports(client, target):
        findings.append(Finding(
            check_id="MCP9-ALT-TRANSPORT",
            tool=entry["path"],
            severity="medium",
            title=f"Extra MCP transport exposed: {entry['path']} answers as MCP",
            description=(
                f"GET {entry['path']} answered HTTP {entry['status']} with "
                "MCP content. An extra transport is an extra unaudited "
                "door into the same tools — it needs the same auth as "
                "/mcp, or it must be closed."),
            mcp_mapping="MCP transport / attack surface",
            cwe="CWE-200",
            confirmed=False,
            remediation="Close transports you do not use, and put the "
                        "same authentication on every transport you keep.",
            fix_snippet="# if not valid_token(request): return 401",
            evidence=entry,
        ))
    return findings


def run_all_checks(client: MCPClient, tools: list[MCPTool],
                   target: str, server_info: dict | None = None,
                   discover: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    findings += check_poisoning(tools)
    findings += check_dangerous(client, tools)
    findings += check_code_execution(client, tools)
    findings += check_permissions(tools)
    findings += check_secret_leak(client, tools)
    findings += check_unauthenticated(target)
    findings += check_traversal(client, tools)
    findings += check_ssrf(client, tools, target)
    findings += check_broad_schema(tools)
    if discover:
        if server_info is None:
            # The CLI already fetched initialize; fall back to one
            # extra call here so library/test use gets the same check.
            try:
                init = client.initialize()
                result = init.get("result", {}) if isinstance(init, dict) else {}
                server_info = result.get("serverInfo", {}) \
                    if isinstance(result, dict) else {}
            except Exception:
                server_info = {}
        findings += check_discovery(client, target, server_info)
    from ..findings import sort_findings
    return sort_findings(findings)


def planned_checks(tools: list[MCPTool]) -> list[str]:
    return [
        "MCP1-TOOL-POISONING — scan every tool description for hidden instructions",
        "MCP2-DANGEROUS-TOOL — shell / file / email / delete tools (echo canary only)",
        "MCP2-CODE-EXECUTION — eval / calculator tools (harmless 2+2 proof only)",
        "MCP3-EXCESSIVE-PERMISSION — admin / wildcard scopes",
        "MCP4-SECRET-LEAK — call secret-named tools, check output for real secret values",
        "MCP5-UNAUTHENTICATED — anonymous tools/list (+ anonymous initialize)",
        "MCP6-PATH-TRAVERSAL — every read-file tool with ../secret.txt",
        "MCP7-SSRF-FETCH — every fetch tool with same-host /canary URL",
        "MCP8-BROAD-SCHEMA — unvalidated strings / numbers / arrays / additionalProperties",
        "MCP9-DISCOVERY — server version in initialize; well-known MCP transports (safe GETs)",
    ]
