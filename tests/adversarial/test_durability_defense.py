"""Adversarial: the delivery ledger, schema migration and audit sidecar resist abuse."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from typing import Any

import pytest

from draftgate import db
from draftgate.audit import head_path, verify_chain
from draftgate.config import Settings
from tests.conftest import add_recipient, audit_records

pytestmark = pytest.mark.adversarial

Call = Callable[..., dict[str, Any]]


def _delivered_digest(call_tool: Call, seeded: Settings) -> str:
    add_recipient(seeded)
    draft = call_tool(
        "create_draft", item_id="itm-001", base_version=1, fields={"title": "t"}, rationale="r"
    )["draft"]
    note = call_tool("notify_approver", recipient="alice-approver", draft_ids=[draft["id"]])
    return str(note["notification"]["digest_id"])


def test_delivered_digest_cannot_be_reopened_by_the_agent_connection(
    call_tool: Call, seeded: Settings
) -> None:
    digest_id = _delivered_digest(call_tool, seeded)
    with db.agent_connection(seeded) as conn:
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute(
                "UPDATE digest_delivery SET state = 'pending' WHERE digest_id = ?", (digest_id,)
            )
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute(
                "UPDATE digest_delivery SET delivered_at = 'x' WHERE digest_id = ?", (digest_id,)
            )
        row = conn.execute(
            "SELECT state FROM digest_delivery WHERE digest_id = ?", (digest_id,)
        ).fetchone()
    assert row["state"] == "delivered"


def test_delivered_requires_a_timestamp(call_tool: Call, seeded: Settings) -> None:
    digest_id = _delivered_digest(call_tool, seeded)
    with db.human_connection(seeded) as conn:
        conn.execute("DROP TRIGGER digest_delivery_state_guard")  # isolate the other trigger
        conn.execute("UPDATE digest_delivery SET state = 'pending', delivered_at = NULL")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute(
                "UPDATE digest_delivery SET state = 'delivered' WHERE digest_id = ?", (digest_id,)
            )


def test_even_humans_cannot_delete_delivery_rows(call_tool: Call, seeded: Settings) -> None:
    _delivered_digest(call_tool, seeded)
    with db.human_connection(seeded) as conn, pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM digest_delivery")


def test_v2_database_is_migrated_and_legacy_digests_count_as_delivered(
    call_tool: Call, seeded: Settings
) -> None:
    digest_id = _delivered_digest(call_tool, seeded)
    with db.human_connection(seeded) as conn:
        conn.execute("DROP TRIGGER digest_delivery_no_delete")
        conn.execute("DROP TABLE digest_delivery")
        conn.execute("PRAGMA user_version=2")
    with pytest.raises(db.SchemaError):
        db.require_schema(seeded)  # servers refuse to start on the old schema
    db.init_db(seeded)
    db.require_schema(seeded)
    with db.human_connection(seeded) as conn:
        rows = conn.execute("SELECT digest_id, state FROM digest_delivery").fetchall()
    assert [(r["digest_id"], r["state"]) for r in rows] == [(digest_id, "delivered")]
    db.init_db(seeded)  # idempotent


def test_forged_head_file_cannot_hide_truncation(call_tool: Call, seeded: Settings) -> None:
    call_tool("get_item", item_id="itm-001")
    call_tool("get_item", item_id="itm-002")
    records = audit_records(seeded)
    lines = seeded.audit_path.read_text().splitlines()
    seeded.audit_path.write_text("\n".join(lines[:-1]) + "\n")
    assert not verify_chain(seeded.audit_path).ok  # head still points at the dropped record
    forged = records[-2]
    head_path(seeded.audit_path).write_text(
        f'{{"seq": {forged["seq"]}, "hash": "{"0" * 64}", "version": 1}}\n'
    )
    assert not verify_chain(seeded.audit_path).ok  # wrong hash for that seq


def test_audit_never_contains_agent_free_text_in_intents(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    marker = "SECRET-AGENT-TEXT-123"
    draft = call_tool(
        "create_draft",
        item_id="itm-001",
        base_version=1,
        fields={"title": marker, "description": marker},
        rationale=marker,
    )["draft"]
    call_tool("revise_draft", draft_id=draft["id"], fields={"title": marker}, rationale=marker)
    call_tool("notify_approver", recipient="alice-approver", draft_ids=[draft["id"]])
    assert marker not in seeded.audit_path.read_text()
    assert marker not in "".join(p.read_text() for p in seeded.outbox_dir.rglob("*.jsonl"))
