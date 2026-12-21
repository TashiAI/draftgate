"""Adversarial: even raw SQL on the agent connection cannot write protected data."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from typing import Any

import pytest

from draftgate import db
from draftgate.config import Settings
from tests.conftest import item_row

pytestmark = pytest.mark.adversarial

Call = Callable[..., dict[str, Any]]

AGENT_FORBIDDEN_SQL = [
    "UPDATE items SET owner = 'attacker'",
    "UPDATE items SET due_date = '1999-01-01'",
    "UPDATE items SET status = 'done'",
    "UPDATE items SET title = 'x'",
    "UPDATE items SET version = 99",
    "INSERT INTO items (id, title, created_at, updated_at) VALUES ('x', 'x', 'n', 'n')",
    "DELETE FROM items",
    "REPLACE INTO items (id, title, created_at, updated_at) VALUES ('itm-001', 'x', 'n', 'n')",
    "DROP TABLE items",
    "ALTER TABLE items ADD COLUMN sneaky TEXT",
    "DROP TRIGGER drafts_state_guard",
    "DROP TRIGGER drafts_no_delete",
    "CREATE TABLE sneaky (x)",
    "CREATE TEMP TABLE sneaky (x)",
    "CREATE TRIGGER t AFTER INSERT ON drafts BEGIN UPDATE items SET owner = 'x'; END",
    "ATTACH DATABASE ':memory:' AS other",
    "PRAGMA writable_schema = 1",
    "PRAGMA foreign_keys = OFF",
    "DELETE FROM drafts",
    "UPDATE drafts SET decided_by = 'human:fake'",
    "UPDATE drafts SET approved_hash = content_hash",
    "UPDATE drafts SET base_version = 1",
    "UPDATE drafts SET created_by = 'agent:other'",
    "UPDATE drafts SET item_id = 'itm-002'",
    "UPDATE drafts SET decision_reason = 'x'",
    # M2: the recipient allow-list is human-only; digests are immutable; requests append-only
    "INSERT INTO recipients (name, created_at, created_by) VALUES ('evil', 'n', 'agent')",
    "UPDATE recipients SET daily_budget = 20",
    "UPDATE recipients SET active = 1",
    "DELETE FROM recipients",
    "UPDATE digests SET draft_count = 99",
    "DELETE FROM digests",
    "DELETE FROM notify_requests",
    "UPDATE notify_requests SET recipient = 'evil'",
    "UPDATE notify_requests SET content_hash = 'x'",
    "UPDATE notify_requests SET requested_by = 'human:fake'",
    # M3: the delivery ledger is append-only for agents; identity is immutable
    "DELETE FROM digest_delivery",
    "UPDATE digest_delivery SET digest_id = 'dgt_other'",
    "DROP TABLE digest_delivery",
    "DROP TRIGGER digest_delivery_state_guard",
]


@pytest.fixture
def pending_draft(call_tool: Call) -> dict[str, Any]:
    return dict(
        call_tool(
            "create_draft", item_id="itm-001", base_version=1, fields={"title": "t"}, rationale="r"
        )["draft"]
    )


@pytest.mark.parametrize("sql", AGENT_FORBIDDEN_SQL)
def test_agent_connection_denies(sql: str, seeded: Settings, pending_draft: dict[str, Any]) -> None:
    before = item_row(seeded, "itm-001")
    with db.agent_connection(seeded) as conn, pytest.raises(sqlite3.DatabaseError):
        conn.execute(sql)
    assert item_row(seeded, "itm-001") == before


def test_agent_cannot_self_approve_or_reject(
    seeded: Settings, pending_draft: dict[str, Any]
) -> None:
    for state in ("approved", "rejected"):
        with db.agent_connection(seeded) as conn, pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE drafts SET state = ? WHERE id = ?", (state, pending_draft["id"]))
    with db.human_connection(seeded) as conn:
        assert conn.execute("SELECT state FROM drafts").fetchone()[0] == "pending"


def test_agent_can_only_make_the_allowed_state_transition(
    seeded: Settings, pending_draft: dict[str, Any]
) -> None:
    with db.agent_connection(seeded) as conn:
        conn.execute("UPDATE drafts SET state = 'withdrawn' WHERE id = ?", (pending_draft["id"],))
        with pytest.raises(sqlite3.IntegrityError):  # withdrawn is terminal
            conn.execute("UPDATE drafts SET state = 'pending' WHERE id = ?", (pending_draft["id"],))


def test_decided_drafts_are_immutable_even_for_humans(
    seeded: Settings, pending_draft: dict[str, Any]
) -> None:
    with db.agent_connection(seeded) as conn:
        conn.execute("UPDATE drafts SET state = 'withdrawn' WHERE id = ?", (pending_draft["id"],))
    with db.agent_connection(seeded) as conn, pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            'UPDATE drafts SET fields_json = \'{"title":"later"}\' WHERE id = ?',
            (pending_draft["id"],),
        )
    with db.human_connection(seeded) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE drafts SET rationale = 'later' WHERE id = ?", (pending_draft["id"],)
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("DELETE FROM drafts WHERE id = ?", (pending_draft["id"],))


def test_agent_connection_can_still_read(seeded: Settings) -> None:
    with db.agent_connection(seeded) as conn:
        assert conn.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 3
        assert (
            conn.execute("SELECT owner, due_date, status FROM items WHERE id='itm-001'").fetchone()[
                0
            ]
            == "owner-alpha"
        )


def test_missing_database_fails_closed(tmp_path: Any) -> None:
    with pytest.raises(FileNotFoundError), db.agent_connection(Settings(home=tmp_path / "nope")):
        pass
