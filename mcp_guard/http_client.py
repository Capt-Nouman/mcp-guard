"""JSON-RPC 2.0 client for MCP servers, stdlib only.

Talks to one endpoint (default ``/mcp``) with POST. No request is
sent to a private IP or the cloud-metadata IP — the scope gate in
``scope.py`` is checked by the CLI before the client is built, and
the client refuses metadata / private targets a second time here.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from . import __version__
from .scope import is_metadata_ip, is_private_or_reserved, parse_target

DEFAULT_TIMEOUT = 15


class MCPClient:
    def __init__(self, target: str, token: str | None = None,
                 timeout: int = DEFAULT_TIMEOUT):
        self.target = target.rstrip("/")
        self.token = token
        self.timeout = timeout
        _scheme, host, _port = parse_target(target)
        if is_metadata_ip(host):
            raise ValueError("refused: cloud metadata IP is never a target")
        if is_private_or_reserved(host) and host not in ("127.0.0.1", "localhost"):
            raise ValueError(f"refused: private/reserved host {host!r}")

    def _post(self, payload: dict) -> dict:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.target + "/mcp", data=data,
            headers={"Content-Type": "application/json",
                     "Accept": "application/json"},
            method="POST",
        )
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8", "replace")
                return json.loads(body) if body.strip() else {}
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            return {"_http_status": exc.code, "_http_body": body}
        except urllib.error.URLError as exc:
            return {"_error": str(exc)}

    def rpc(self, method: str, params: dict | None = None,
            request_id: int = 1) -> dict:
        return self._post({
            "jsonrpc": "2.0", "id": request_id,
            "method": method, "params": params or {},
        })

    def initialize(self) -> dict:
        return self.rpc("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "mcp-guard", "version": __version__},
        })

    def list_tools(self) -> dict:
        return self.rpc("tools/list", {}, request_id=2)

    def call_tool(self, name: str, arguments: dict) -> dict:
        return self.rpc("tools/call",
                        {"name": name, "arguments": arguments},
                        request_id=3)

    def get(self, path: str) -> tuple[int, str]:
        """Plain GET, used for the same-host SSRF canary check."""
        url = self.target.rstrip("/") + path
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", "replace")
        except urllib.error.URLError as exc:
            return 0, str(exc)
