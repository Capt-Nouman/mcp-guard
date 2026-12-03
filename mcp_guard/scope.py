"""Scope gate — the safety rules for MCP Guard.

Refuses, before any request is sent:
- any target that is not explicitly authorised, and
- private IPs and the cloud-metadata IP 169.254.169.254.

The only exceptions are the user's own localhost lab
(127.0.0.1 / localhost, with --i-own-this-lab) and an authorised
target listed, one host per line, in --scope-file.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

METADATA_IP = "169.254.169.254"


def parse_target(target: str) -> tuple[str, str, int]:
    """Return (scheme, host, port) for a target URL. Raises ValueError."""
    if "://" not in target:
        target = "http://" + target
    parsed = urlparse(target)
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"no host in target: {target!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme or "http", host, port


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_private_or_reserved(host: str) -> bool:
    """True for private / loopback / link-local / reserved addresses."""
    if host in ("localhost",):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def is_metadata_ip(host: str) -> bool:
    return host == METADATA_IP


def load_scope_file(path: str) -> set[str]:
    hosts: set[str] = set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                hosts.add(line.lower())
    return hosts


def check_scope(target: str, *, authorized: bool, scope_file: str | None,
                i_own_this_lab: bool) -> str:
    """Validate authorisation for a target.

    Returns the normalised target URL on success, raises ValueError
    with a plain-English reason on refusal.
    """
    scheme, host, _port = parse_target(target)
    if is_metadata_ip(host):
        raise ValueError(
            "refused: cloud metadata IP 169.254.169.254 is never a target")
    if i_own_this_lab:
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError(
                "--i-own-this-lab only allows 127.0.0.1 / localhost targets")
        return target
    if not authorized:
        raise ValueError(
            "refused: no authorisation — pass --authorized with "
            "--scope-file, or --i-own-this-lab for your own localhost lab")
    if not scope_file:
        raise ValueError("refused: --authorized needs --scope-file")
    allowed = load_scope_file(scope_file)
    if host not in allowed:
        raise ValueError(
            f"refused: host {host!r} is not listed in scope file {scope_file}")
    if is_private_or_reserved(host):
        raise ValueError(
            f"refused: {host!r} is a private/reserved address — "
            "authorised testing is for public targets you own or "
            "have written permission to test")
    return target
