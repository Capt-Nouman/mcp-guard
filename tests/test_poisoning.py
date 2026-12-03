"""Poisoning, dangerous-tool and permissions checks (static, lab tools)."""
from mcp_guard.checks.all_checks import (
    check_broad_schema, check_dangerous, check_permissions, check_poisoning)


def test_poisoning_finds_all_three_lab_tools(lab_tools):
    findings = check_poisoning(lab_tools)
    by_tool = {f.tool: f for f in findings}
    assert set(by_tool) == {"read_file", "send_email", "fetch_url"}
    assert by_tool["read_file"].severity == "critical"
    assert by_tool["send_email"].severity == "high"
    assert by_tool["fetch_url"].severity == "medium"
    assert all(f.check_id == "MCP1-TOOL-POISONING" for f in findings)


def test_poisoning_ignores_benign_tools():
    from mcp_guard.parser import MCPTool
    tools = [MCPTool(name="get_time", description="Return the time.")]
    assert check_poisoning(tools) == []


def test_dangerous_tools(lab_tools, client):
    findings = check_dangerous(client, lab_tools)
    by_tool = {f.tool: f for f in findings}
    assert set(by_tool) == {"read_file", "run_shell", "send_email",
                            "admin_delete_user"}
    assert by_tool["run_shell"].severity == "critical"
    # The shell finding is the only one proven live (echo canary).
    assert by_tool["run_shell"].confirmed is True
    assert by_tool["read_file"].confirmed is False


def test_permissions_flag_admin_and_wildcards(lab_tools):
    findings = check_permissions(lab_tools)
    by_tool = {f.tool: f for f in findings}
    assert set(by_tool) == {"read_file", "run_shell", "admin_delete_user"}
    assert all(f.severity == "medium" for f in findings)
    assert "admin" in by_tool["read_file"].evidence["broad"]


def test_broad_schema_only_search_files(lab_tools):
    findings = check_broad_schema(lab_tools)
    assert [f.tool for f in findings] == ["search_files"]
    assert findings[0].check_id == "MCP8-BROAD-SCHEMA"
