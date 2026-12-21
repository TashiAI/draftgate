"""End-to-end: real server processes over stdio and streamable-http (/mcp)."""

from __future__ import annotations

import asyncio
import http.client
import json
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from typing import Any

import pytest
from mcp.client import Client
from mcp.client.stdio import StdioServerParameters

from draftgate.config import Settings
from tests.conftest import audit_records

pytestmark = pytest.mark.e2e

EXPECTED = {
    "list_items",
    "get_item",
    "get_draft",
    "list_drafts",
    "create_draft",
    "revise_draft",
    "withdraw_draft",
    "notify_approver",
    "summarize_runs",
}


def _free_port() -> int:
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def _exercise(client: Client) -> dict[str, Any]:
    tools = await client.list_tools()
    assert {t.name for t in tools.tools} == EXPECTED
    got = await client.call_tool("get_item", {"item_id": "itm-001"})
    assert got.structured_content is not None and got.structured_content["ok"] is True
    bad = await client.call_tool(
        "create_draft",
        {"item_id": "itm-001", "base_version": 1, "fields": {"status": "done"}, "rationale": "r"},
    )
    assert bad.structured_content is not None
    assert bad.structured_content["error"]["code"] == "FORBIDDEN_FIELD"
    ok = await client.call_tool(
        "create_draft",
        {
            "item_id": "itm-001",
            "base_version": 1,
            "fields": {"title": "Over the wire"},
            "rationale": "r",
        },
    )
    assert ok.structured_content is not None and ok.structured_content["ok"] is True
    summary = await client.call_tool("summarize_runs", {})
    assert summary.structured_content is not None and summary.structured_content["ok"] is True
    assert summary.structured_content["summary"]["forbidden_field_attempts"] >= 1
    assert summary.structured_content["summary"]["chain_ok"] is True
    unknown = await client.call_tool(
        "notify_approver",
        {"recipient": "nobody", "draft_ids": [ok.structured_content["draft"]["id"]]},
    )
    assert unknown.structured_content is not None
    assert unknown.structured_content["error"]["code"] == "UNKNOWN_RECIPIENT"
    return dict(ok.structured_content["draft"])


def test_stdio_transport(seeded: Settings) -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "draftgate.server_main",
            "--home",
            str(seeded.home),
            "--agent-id",
            "stdio-agent",
        ],
    )

    async def go() -> dict[str, Any]:
        async with Client(params) as client:
            return await _exercise(client)

    draft = asyncio.run(go())
    assert draft["created_by"] == "agent:stdio-agent"
    assert any(r["actor"] == "agent:stdio-agent" for r in audit_records(seeded))


@contextmanager
def _http_server(settings: Settings, port: int) -> Iterator[subprocess.Popen[bytes]]:
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "draftgate.server_main",
            "--transport",
            "streamable-http",
            "--port",
            str(port),
            "--home",
            str(settings.home),
            "--agent-id",
            "http-agent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            if proc.poll() is not None:
                raise AssertionError(
                    f"server exited: {proc.stderr.read().decode() if proc.stderr else ''}"
                )
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError("server did not start")
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_streamable_http_transport(seeded: Settings) -> None:
    port = _free_port()
    with _http_server(seeded, port):

        async def go() -> dict[str, Any]:
            async with Client(f"http://127.0.0.1:{port}/mcp") as client:
                return await _exercise(client)

        draft = asyncio.run(go())
    assert draft["created_by"] == "agent:http-agent"


def test_http_rejects_foreign_host_header(seeded: Settings) -> None:
    """DNS-rebinding protection: a request with a non-local Host header is refused."""
    port = _free_port()
    with _http_server(seeded, port):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", "/mcp", skip_host=True)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        for key, value in {
            "Host": "evil.example",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Content-Length": str(len(body)),
        }.items():
            conn.putheader(key, value)
        conn.endheaders(body.encode())
        status = conn.getresponse().status
        conn.close()
        assert status in (400, 403, 421)


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.1", "example.com"])  # noqa: S104
def test_http_refuses_non_loopback_bind(seeded: Settings, host: str) -> None:
    out = subprocess.run(
        [
            sys.executable,
            "-m",
            "draftgate.server_main",
            "--transport",
            "streamable-http",
            "--host",
            host,
            "--home",
            str(seeded.home),
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert out.returncode == 2 and "loopback" in out.stderr


def test_server_requires_an_initialised_database(tmp_path: Any) -> None:
    out = subprocess.run(
        [sys.executable, "-m", "draftgate.server_main", "--home", str(tmp_path / "none")],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert out.returncode == 2 and "init" in out.stderr
