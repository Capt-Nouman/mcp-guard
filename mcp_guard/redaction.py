"""Redaction — secrets must never appear in a report.

Every piece of evidence passes through ``redact`` before it is
written to a report file. Token-like values, passwords, API keys
and card-like numbers become ``[REDACTED]``.
"""
from __future__ import annotations

import re

_PATTERNS = [
    # sk-... / sk_live_... / sk-ant-... style keys
    re.compile(r"sk-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"sk_(?:live|test|ant)-[A-Za-z0-9_\-]{8,}"),
    # Sensitive keys, plain or JSON-escaped (\"password\": \"...\").
    # The (?:\\?")? groups allow an optional backslash before a quote.
    re.compile(r"(?i)((?:\\?\")?password(?:\\?\")?\s*[:=]\s*(?:\\?\")?)[^\"\\\s,}]{4,}"),
    re.compile(r"(?i)((?:\\?\")?api[_-]?key(?:\\?\")?\s*[:=]\s*(?:\\?\")?)[^\"\\\s,}]{8,}"),
    re.compile(r"(?i)((?:\\?\")?secret(?:\\?\")?\s*[:=]\s*(?:\\?\")?)[^\"\\\s,}]{8,}"),
    re.compile(r"(?i)((?:\\?\")?token(?:\\?\")?\s*[:=]\s*(?:\\?\")?)[A-Za-z0-9_\-\.]{12,}"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9_\-\.]{16,}"),
    # Card-like 13-19 digit runs
    re.compile(r"\b\d{13,19}\b"),
]


def _replace(match: re.Match) -> str:
    text = match.group(0)
    # Keep a label group (e.g. "password: ") when the pattern captured one.
    if match.lastindex:
        return match.group(1) + "[REDACTED]"
    return "[REDACTED]"


def redact(text: str) -> str:
    if not isinstance(text, str):
        text = str(text)
    out = text
    for pattern in _PATTERNS:
        out = pattern.sub(_replace, out)
    return out


def redact_value(value):
    """Redact a string, or walk dicts/lists redacting every string."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    return value


def looks_like_secret(text: str) -> bool:
    """True when text contains a secret-like value (used by checks)."""
    if not isinstance(text, str):
        return False
    lowered = text.lower()
    if any(word in lowered for word in ("password", "api_key", "api-key",
                                        "secret", "sk-live", "sk_live")):
        return True
    return bool(re.search(r"sk-[A-Za-z0-9_\-]{8,}", text))
