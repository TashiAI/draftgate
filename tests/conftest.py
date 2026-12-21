"""Shared fixtures. All data is synthetic."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from mcp.server import MCPServer

from draftgate import db, human_ops, util
from draftgate.audit import AuditLog
from draftgate.config import Settings
from draftgate.server import build_server

REPO_ROOT = Path(__file__).resolve().parent.parent
SEED_FILE = REPO_ROOT / "fixtures" / "seed_items.json"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    s = Settings(home=tmp_path / "home")
    db.init_db(s)
    return s


@pytest.fixture
def audit(settings: Settings) -> AuditLog:
    return AuditLog(settings.audit_path)


@pytest.fixture
def seeded(settings: Settings, audit: AuditLog) -> Settings:
    with db.human_connection(settings) as conn:
        outcome = human_ops.seed_from_file(conn, audit, SEED_FILE, "tester")
    assert outcome.ok, outcome
    return settings


@pytest.fixture
def server(seeded: Settings) -> MCPServer:
    return build_server(seeded, agent_id="agent-a")


def call(server: MCPServer, tool: str, /, **arguments: Any) -> dict[str, Any]:
    """Call a tool through the server's real dispatch path; return the structured result."""

    async def _go() -> dict[str, Any]:
        result = await server.call_tool(tool, arguments)
        structured = getattr(result, "structured_content", None)
        if structured is None:
            raise AssertionError(f"tool {tool} returned no structured content: {result!r}")
        return dict(structured)

    return asyncio.run(_go())


@pytest.fixture
def call_tool(server: MCPServer) -> Callable[..., dict[str, Any]]:
    def _call(tool: str, /, **arguments: Any) -> dict[str, Any]:
        return call(server, tool, **arguments)

    return _call


def item_row(settings: Settings, item_id: str) -> dict[str, Any]:
    with db.human_connection(settings) as conn:
        row = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    return dict(row)


def audit_records(settings: Settings) -> list[dict[str, Any]]:
    path = settings.audit_path
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def add_recipient(settings: Settings, name: str = "alice-approver", budget: int = 3) -> None:
    with db.human_connection(settings) as conn:
        outcome = human_ops.add_recipient(
            conn,
            AuditLog(settings.audit_path),
            recipient=name,
            daily_budget=budget,
            name="tester",
        )
    assert outcome.ok, outcome


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Callable[[str], None]:
    """Freeze `util.utc_now_iso` at a chosen instant (call again to move time)."""

    def _set(iso: str) -> None:
        monkeypatch.setattr(util, "utc_now_iso", lambda: iso)

    return _set


def outbox_lines(settings: Settings, recipient: str) -> list[dict[str, Any]]:
    directory = settings.outbox_dir / recipient
    if not directory.is_dir():
        return []
    lines: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.jsonl")):
        lines.extend(json.loads(raw) for raw in path.read_text().splitlines() if raw)
    return lines
