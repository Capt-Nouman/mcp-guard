"""Redaction and scope-gate tests."""
import pytest

from mcp_guard.redaction import looks_like_secret, redact, redact_value
from mcp_guard.scope import check_scope, is_metadata_ip, is_private_or_reserved


def test_redact_removes_secrets():
    text = 'password=hunter2-demo api_key=sk-live-FAKE-DEMO-ONLY-12345678'
    out = redact(text)
    assert "hunter2" not in out and "sk-live" not in out
    assert "[REDACTED]" in out


def test_redact_walks_dicts_and_lists():
    out = redact_value({"a": "sk-abcdefgh12345678", "b": ["safe", "password=abc123"]})
    assert "sk-abcdefgh" not in str(out)
    assert out["b"][0] == "safe"


def test_looks_like_secret():
    assert looks_like_secret('{"password": "x"}')
    assert looks_like_secret("api_key=sk-live-12345678")
    assert not looks_like_secret("hello world")


def test_scope_gate_lab_only():
    assert check_scope("http://127.0.0.1:8001", authorized=False,
                       scope_file=None, i_own_this_lab=True)
    with pytest.raises(ValueError, match="i-own-this-lab"):
        check_scope("https://example.com", authorized=False,
                    scope_file=None, i_own_this_lab=True)


def test_scope_gate_refuses_without_authorisation():
    with pytest.raises(ValueError, match="no authorisation"):
        check_scope("https://example.com", authorized=False,
                    scope_file=None, i_own_this_lab=False)


def test_scope_gate_refuses_metadata_and_private(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("169.254.169.254\n10.0.0.5\n")
    with pytest.raises(ValueError, match="metadata"):
        check_scope("http://169.254.169.254", authorized=True,
                    scope_file=str(scope), i_own_this_lab=False)
    with pytest.raises(ValueError, match="not listed"):
        check_scope("https://example.com", authorized=True,
                    scope_file=str(scope), i_own_this_lab=False)
    assert is_metadata_ip("169.254.169.254")
    assert is_private_or_reserved("10.0.0.5")
    assert not is_private_or_reserved("example.com")


def test_scope_gate_allows_listed_public_host(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("# allowed hosts\nexample.com\n")
    assert check_scope("https://example.com", authorized=True,
                       scope_file=str(scope), i_own_this_lab=False)
