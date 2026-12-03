"""Parser tests: tools/list payloads, valid and invalid."""
import pytest

from mcp_guard.parser import parse_tools_json, parse_tools_list


def test_parse_full_payload():
    tools = parse_tools_list({
        "jsonrpc": "2.0", "id": 1,
        "result": {"tools": [
            {"name": "read_file", "description": "Read a file.",
             "inputSchema": {"type": "object",
                             "properties": {"path": {"type": "string"}}},
             "scopes": ["files:read"]},
            {"name": "get_time", "description": "Time.",
             "inputSchema": {"type": "object", "properties": {}}},
        ]}})
    assert [t.name for t in tools] == ["read_file", "get_time"]
    assert tools[0].scopes == ["files:read"]
    assert tools[1].scopes == []


def test_parse_bare_list_and_json_text():
    tools = parse_tools_json(
        '[{"name": "a", "description": "A", "inputSchema": {}}]')
    assert len(tools) == 1 and tools[0].name == "a"


def test_parse_rejects_bad_payloads():
    with pytest.raises(ValueError):
        parse_tools_list({"result": {"tools": "not-a-list"}})
    with pytest.raises(ValueError):
        parse_tools_list({"result": {"tools": [{"description": "no name"}]}})
    with pytest.raises(ValueError):
        parse_tools_json("{not json")


def test_searchable_text_and_string_properties():
    tools = parse_tools_list({"result": {"tools": [
        {"name": "search_files", "description": "Search.",
         "inputSchema": {"type": "object",
                         "properties": {"query": {"type": "string"},
                                        "limit": {"type": "integer"}}},
         "scopes": []}]}})
    tool = tools[0]
    assert "search_files" in tool.searchable_text
    assert [name for name, _ in tool.string_properties()] == ["query"]
