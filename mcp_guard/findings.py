"""Finding model for MCP Guard.

A finding is one security problem found in one MCP tool. ``confirmed``
means a live call reproduced the behaviour (for example, the traversal
call really returned the secret, or the shell call really echoed the
canary). Findings taken only from the live tools/list advertisement
(description / scopes / schema) are ``confirmed=False`` — the server
really advertises them, but no exploit call was made for that finding.
"""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str  # critical | high | medium | low | info
    description: str
    remediation: str
    fix_snippet: str
    tool: str = ""
    mcp_mapping: str = ""
    cwe: str = ""
    confirmed: bool = False
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "tool": self.tool,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "mcp_mapping": self.mcp_mapping,
            "cwe": self.cwe,
            "confirmed": self.confirmed,
            "remediation": self.remediation,
            "fix_snippet": self.fix_snippet,
            "evidence": self.evidence,
        }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.check_id, f.tool),
    )


def summarize(findings: list[Finding]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    counts["total"] = len(findings)
    counts["confirmed"] = sum(1 for f in findings if f.confirmed)
    return counts
