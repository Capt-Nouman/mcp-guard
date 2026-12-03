"""Configuration: scope file and tokens from the environment.

Tokens are read only from environment variables, never from the
command line and never from a committed file.
"""
from __future__ import annotations

import os


def get_token() -> str | None:
    return os.environ.get("MCP_GUARD_TOKEN") or None


def get_lab_tokens() -> tuple[str | None, str | None]:
    return (
        os.environ.get("MCP_GUARD_TOKEN_A"),
        os.environ.get("MCP_GUARD_TOKEN_B"),
    )
