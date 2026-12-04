"""Unauthenticated discovery + evidence verdicts (no tokens, no guessing).

Mirrors API Sentinel v0.2.0: a finding is only raised on evidence.
The v0.1.0 false-positive patterns fixed here:

- MCP4 secret leak: ``looks_like_secret`` fired on the *word* "secret" /
  "password" anywhere in a response — even a field name with a benign
  value (``{"secret": "none"}``) or an error message ("password
  required"). ``secret_value_verdict`` now needs a secret-like *value*:
  an ``sk-`` style key, or a password / api_key / secret field whose
  value is long enough and is not a placeholder.
- MCP6 traversal / MCP7 SSRF: the old code returned after the *first*
  matching tool, so a second vulnerable tool was never tested, and a
  response containing the word "password" in an error message could
  count as a traversal. ``traversal_verdict`` / ``ssrf_verdict`` need
  the real marker *and* a non-error response.
- Transport discovery: safe GETs to well-known MCP paths (same host
  only). A path counts only with HTTP 200 *and* an MCP marker in the
  body — HTTP 200 + an HTML page for an unknown path is not proof.
"""
from __future__ import annotations

import re

# Placeholders that are not secrets, however the field is named.
_PLACEHOLDERS = {"", "none", "null", "nil", "not set", "not-set",
                 "redacted", "[redacted]", "***", "xxx", "n/a", "na"}

_SK_KEY_RE = re.compile(r"sk-[A-Za-z0-9_\-]{8,}")
_SK_LIVE_RE = re.compile(r"sk_(?:live|test|ant)-[A-Za-z0-9_\-]{8,}")
# "password": "hunter2-demo" / 'api_key': '...' — a real value, not a label.
_SECRET_FIELD_RE = re.compile(
    r'"?(password|passwd|api[_-]?key|secret|access[_-]?token|token)"?\s*[:=]\s*"([^"]{8,})"',
    re.IGNORECASE)

# A traversal only counts when the response carries file content from
# outside the allowed folder — a secret-like value, not the word
# "password" in an error message.
_TRAVERSAL_MARKERS = ("sk-live", "sk_live", "API_KEY=", "password=",
                      "DB_PASSWORD=", "SECRET=")

TRANSPORT_PATHS = ["/.well-known/mcp", "/sse", "/mcp/sse", "/messages"]
_TRANSPORT_MARKERS = ("jsonrpc", "mcp", "event-stream")


def secret_value_verdict(body: str) -> bool:
    """True only when the body contains a secret-like *value*."""
    if not body:
        return False
    if _SK_KEY_RE.search(body) or _SK_LIVE_RE.search(body):
        return True
    for match in _SECRET_FIELD_RE.finditer(body):
        value = match.group(2).strip()
        if value.lower() not in _PLACEHOLDERS:
            return True
    return False


def traversal_verdict(body: str) -> bool:
    """True only when the response carries content from outside the folder."""
    if not body:
        return False
    lowered = body.lower()
    if "not found" in lowered or "file not found" in lowered:
        return False
    return any(marker in body for marker in _TRAVERSAL_MARKERS)


def ssrf_verdict(body: str, canary: str) -> bool:
    """True only when the canary came back — an error page is not proof."""
    if not body or not canary:
        return False
    lowered = body.lower()
    if "error" in lowered and canary not in body:
        return False
    return canary in body


def transport_verdict(path: str, status: int, body: str) -> bool:
    """True only with HTTP 200 *and* an MCP marker in the body."""
    if status != 200 or not body:
        return False
    lowered = body.lower()
    if "<!doctype" in lowered or "<html" in lowered:
        # A site returning its homepage HTML for unknown paths.
        if "jsonrpc" not in lowered:
            return False
    return any(marker in lowered for marker in _TRANSPORT_MARKERS)


def server_version(server_info: dict | None) -> str:
    """Server name/version from an initialize result, or '' when absent."""
    if not isinstance(server_info, dict):
        return ""
    name = str(server_info.get("name") or "")
    version = str(server_info.get("version") or "")
    if name and version:
        return f"{name} {version}"
    return version or name


def discover_transports(client, target: str) -> list[dict]:
    """Safe GETs to well-known MCP paths (same host only).

    Returns one entry per path that answered with an MCP marker —
    never a bare HTTP 200. Never sends tokens, never POSTs.
    """
    found: list[dict] = []
    for path in TRANSPORT_PATHS:
        try:
            status, body = client.get(path)
        except Exception:
            continue
        if transport_verdict(path, status, body):
            found.append({"path": path, "status": status,
                          "marker": "mcp/jsonrpc content"})
    return found
