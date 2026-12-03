"""Shared fixtures: start the demo lab in-process for tests."""
from __future__ import annotations

import threading

import pytest

from lab.app import HOST, PORT, ThreadingHTTPServer, Handler


@pytest.fixture(scope="session", autouse=True)
def lab_server():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture()
def target():
    return f"http://{HOST}:{PORT}"


@pytest.fixture()
def client(target):
    from mcp_guard.http_client import MCPClient
    return MCPClient(target, token=None)


@pytest.fixture()
def lab_tools(client):
    from mcp_guard.parser import parse_tools_list
    return parse_tools_list(client.list_tools())
