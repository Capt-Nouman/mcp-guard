"""Scope gate tests (separate module, mirrors the redaction suite's
scope coverage with the CLI-level refusal paths)."""
import pytest

from mcp_guard.cli import main


def test_cli_refuses_without_authorisation(capsys):
    assert main(["--target", "https://example.com"]) == 2
    assert "refused" in capsys.readouterr().err


def test_cli_refuses_metadata():
    assert main(["--target", "http://169.254.169.254",
                 "--authorized", "--scope-file", "examples/scope-example.txt"]) == 2


def test_cli_dry_run_lists_checks(target, capsys):
    assert main(["--target", target, "--i-own-this-lab", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "MCP1-TOOL-POISONING" in out
    assert "MCP7-SSRF-FETCH" in out
    assert "9 tools" in out
