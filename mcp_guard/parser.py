"""MCP tool model and parsing of tools/list responses.

An MCP server answers JSON-RPC 2.0. ``tools/list`` returns a list of
tools, each with a name, a human description and an inputSchema
(JSON Schema). The parser normalises that into ``MCPTool`` objects
and never trusts the server's own claims about safety.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field


@dataclass
class MCPTool:
    name: str
    description: str = ""
    input_schema: dict = field(default_factory=dict)
    scopes: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @property
    def searchable_text(self) -> str:
        """Name + description + serialised schema, for pattern checks."""
        return " ".join([
            self.name,
            self.description,
            json.dumps(self.input_schema, sort_keys=True),
        ])

    def string_properties(self) -> list[tuple[str, dict]]:
        props = self.input_schema.get("properties") or {}
        if not isinstance(props, dict):
            return []
        return [(k, v) for k, v in props.items()
                if isinstance(v, dict) and v.get("type") == "string"]


def parse_tools_list(payload: dict) -> list[MCPTool]:
    """Parse a JSON-RPC tools/list result payload into MCPTool objects.

    Accepts the raw JSON-RPC response (``result.tools``), a bare
    ``result`` dict, or a bare list. Raises ValueError on bad input.
    """
    if isinstance(payload, list):
        tools = payload
    elif not isinstance(payload, dict):
        raise ValueError("tools/list payload must be a JSON object")
    else:
        result = payload.get("result", payload)
        if isinstance(result, dict):
            tools = result.get("tools", [])
        elif isinstance(result, list):
            tools = result
        else:
            raise ValueError("tools/list result is not an object or list")
    if not isinstance(tools, list):
        raise ValueError("tools/list 'tools' is not a list")
    parsed: list[MCPTool] = []
    for item in tools:
        if not isinstance(item, dict) or not item.get("name"):
            raise ValueError(f"invalid tool entry: {item!r}")
        scopes = item.get("scopes") or item.get("permissions") or []
        if isinstance(scopes, str):
            scopes = [scopes]
        parsed.append(MCPTool(
            name=str(item["name"]),
            description=str(item.get("description") or ""),
            input_schema=item.get("inputSchema") or {},
            scopes=[str(s) for s in scopes],
            raw=item,
        ))
    return parsed


def parse_tools_json(text: str) -> list[MCPTool]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in tools/list payload: {exc}") from exc
    return parse_tools_list(payload)
