"""Permissions are covered in test_poisoning.py; this module checks
the live secret-leak, unauthenticated, traversal and SSRF checks."""
from mcp_guard.checks.all_checks import (
    check_secret_leak, check_ssrf, check_traversal, check_unauthenticated)


def test_secret_leak_is_confirmed_and_redacted(client, lab_tools):
    findings = check_secret_leak(client, lab_tools)
    assert len(findings) == 1
    f = findings[0]
    assert f.tool == "get_user_secrets"
    assert f.severity == "critical" and f.confirmed is True
    assert "sk-live" not in str(f.evidence)
    assert "hunter2" not in str(f.evidence)
    assert "password" in f.evidence["secret_fields"] or \
        "api_key" in f.evidence["secret_fields"]


def test_unauthenticated_tools_list(target):
    findings = check_unauthenticated(target)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].confirmed is True
    assert findings[0].evidence["tools_listed"] == 9


def test_traversal_returns_secret(client, lab_tools):
    findings = check_traversal(client, lab_tools)
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert findings[0].confirmed is True
    assert "sk-live" not in str(findings[0].evidence)


def test_ssrf_canary(client, lab_tools, target):
    findings = check_ssrf(client, lab_tools, target)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].confirmed is True
