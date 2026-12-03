"""All MCP Guard checks (MCP1–MCP8).

Each check returns Finding objects. ``confirmed`` is True only when
a live call reproduced the behaviour; findings taken from the live
tools/list advertisement alone are ``confirmed=False``.
"""
from __future__ import annotations

import json
import re

from ..findings import Finding
from ..http_client import MCPClient
from ..parser import MCPTool
from ..redaction import looks_like_secret, redact, redact_value

CANARY = "MCP-GUARD-CANARY-7F3A"
SECRET_MARKERS = ("sk-live", "sk_live", "password", "SECRET-VALUE")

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
        if not looks_like_secret(body):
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
                                         if looks_like_secret(k) or "key" in k.lower()]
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
                                 if isinstance(t, dict)][:10]},
    )]


# --- MCP6: path traversal -------------------------------------------------

def check_traversal(client: MCPClient, tools: list[MCPTool]) -> list[Finding]:
    for tool in tools:
        if "read" in tool.name and "file" in tool.name:
            try:
                resp = client.call_tool(tool.name, {"path": "../secret.txt"})
            except Exception:
                return []
            body = json.dumps(resp, default=str)
            if any(marker in body for marker in SECRET_MARKERS):
                return [Finding(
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
                )]
            return []
    return []


# --- MCP7: SSRF / outbound fetch ------------------------------------------

def check_ssrf(client: MCPClient, tools: list[MCPTool],
               target: str) -> list[Finding]:
    for tool in tools:
        if "fetch" in tool.name:
            canary_url = target.rstrip("/") + "/canary"
            try:
                resp = client.call_tool(tool.name, {"url": canary_url})
            except Exception:
                return []
            body = json.dumps(resp, default=str)
            if "MCP-GUARD-CANARY" in body:
                return [Finding(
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
                )]
            return []
    return []


# --- MCP8: no input validation / overly broad schema ----------------------

def check_broad_schema(tools: list[MCPTool]) -> list[Finding]:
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
            if not isinstance(spec, dict) or spec.get("type") != "string":
                continue
            if name in ("query", "input", "data") and not any(
                    k in spec for k in ("maxLength", "minLength", "pattern", "enum")):
                findings.append(Finding(
                    check_id="MCP8-BROAD-SCHEMA",
                    tool=tool.name,
                    severity="medium",
                    title=f"No input validation on {tool.name}: field {name!r} has no limits",
                    description=(
                        f"Field {name!r} of tool {tool.name!r} is a free "
                        "string with no maxLength, pattern or enum — "
                        "any input passes straight through."),
                    mcp_mapping="MCP input schema validation",
                    cwe="CWE-20",
                    confirmed=False,
                    remediation=(
                        "Add maxLength, a pattern and an enum where the "
                        "values are known."),
                    fix_snippet=(
                        f'# "{name}": {{"type": "string", "maxLength": 200}}'),
                    evidence={"field": name, "schema": redact_value(spec)},
                ))
                break
    return findings


def run_all_checks(client: MCPClient, tools: list[MCPTool],
                   target: str) -> list[Finding]:
    findings: list[Finding] = []
    findings += check_poisoning(tools)
    findings += check_dangerous(client, tools)
    findings += check_permissions(tools)
    findings += check_secret_leak(client, tools)
    findings += check_unauthenticated(target)
    findings += check_traversal(client, tools)
    findings += check_ssrf(client, tools, target)
    findings += check_broad_schema(tools)
    from ..findings import sort_findings
    return sort_findings(findings)


def planned_checks(tools: list[MCPTool]) -> list[str]:
    return [
        "MCP1-TOOL-POISONING — scan every tool description for hidden instructions",
        "MCP2-DANGEROUS-TOOL — shell / file / email / delete tools (echo canary only)",
        "MCP3-EXCESSIVE-PERMISSION — admin / wildcard scopes",
        "MCP4-SECRET-LEAK — call secret-named tools, check output for secrets",
        "MCP5-UNAUTHENTICATED — anonymous tools/list",
        "MCP6-PATH-TRAVERSAL — read_file with ../secret.txt",
        "MCP7-SSRF-FETCH — fetch tool with same-host /canary URL",
        "MCP8-BROAD-SCHEMA — unvalidated / additionalProperties schemas",
    ]
