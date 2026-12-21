from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from draftgate import db, human_ops
from draftgate.audit import AuditLog, verify_chain
from draftgate.config import Settings
from tests.conftest import audit_records, item_row

Call = Callable[..., dict[str, Any]]


def _create(call_tool: Call, **fields: Any) -> dict[str, Any]:
    res = call_tool(
        "create_draft",
        item_id="itm-001",
        base_version=1,
        fields=fields or {"title": "Better title"},
        rationale="clearer",
    )
    assert res["ok"], res
    return dict(res["draft"])


def _approve(settings: Settings, draft: dict[str, Any], **overrides: Any) -> human_ops.Outcome:
    kwargs: dict[str, Any] = {
        "draft_id": draft["id"],
        "content_hash": draft["content_hash"],
        "base_version": draft["base_version"],
        "name": "tester",
    }
    kwargs.update(overrides)
    with db.human_connection(settings) as conn:
        return human_ops.approve(conn, AuditLog(settings.audit_path), **kwargs)


def test_approve_applies_patch_and_bumps_version(call_tool: Call, seeded: Settings) -> None:
    draft = _create(call_tool, title="Better title", labels=["z", "a"])
    outcome = _approve(seeded, draft)
    assert outcome.ok and outcome.data["new_version"] == 2
    row = item_row(seeded, "itm-001")
    assert row["title"] == "Better title"
    assert json.loads(row["labels_json"]) == ["a", "z"]
    assert row["version"] == 2
    # protected fields are untouched by approval
    assert (row["owner"], row["due_date"], row["status"]) == ("owner-alpha", "2030-01-15", "open")
    after = call_tool("get_draft", draft_id=draft["id"])["draft"]
    assert after["state"] == "approved"


def test_approve_is_audited_and_chain_verifies(call_tool: Call, seeded: Settings) -> None:
    draft = _create(call_tool)
    _approve(seeded, draft)
    last = audit_records(seeded)[-1]
    assert (last["action"], last["actor"], last["outcome"]) == ("approve", "human:tester", "ok")
    assert last["detail"]["content_hash"] == draft["content_hash"]
    assert verify_chain(seeded.audit_path).ok


def test_approve_twice_is_refused(call_tool: Call, seeded: Settings) -> None:
    draft = _create(call_tool)
    assert _approve(seeded, draft).ok
    again = _approve(seeded, draft)
    assert not again.ok and again.code == "NOT_PENDING"
    assert item_row(seeded, "itm-001")["version"] == 2


def test_hash_mismatch_after_agent_revises(call_tool: Call, seeded: Settings) -> None:
    draft = _create(call_tool)
    call_tool("revise_draft", draft_id=draft["id"], fields={"title": "Sneaky"}, rationale="r")
    outcome = _approve(seeded, draft)  # human reviewed the OLD hash
    assert not outcome.ok and outcome.code == "HASH_MISMATCH"
    assert item_row(seeded, "itm-001")["title"] != "Sneaky"


def test_base_version_mismatch(call_tool: Call, seeded: Settings) -> None:
    draft = _create(call_tool)
    outcome = _approve(seeded, draft, base_version=2)
    assert not outcome.ok and outcome.code == "BASE_VERSION_MISMATCH"


def test_stale_when_another_draft_landed_first(call_tool: Call, seeded: Settings) -> None:
    first = _create(call_tool, title="First")
    second = _create(call_tool, title="Second")
    assert _approve(seeded, first).ok
    outcome = _approve(seeded, second)
    assert not outcome.ok and outcome.code == "STALE_BASE"
    assert item_row(seeded, "itm-001")["title"] == "First"


def test_invalid_inputs_are_denied(call_tool: Call, seeded: Settings) -> None:
    draft = _create(call_tool)
    assert _approve(seeded, draft, content_hash="abc").code == "INVALID_PAYLOAD"
    assert (
        _approve(seeded, draft, content_hash=draft["content_hash"].upper()).code
        == "INVALID_PAYLOAD"
    )
    assert _approve(seeded, draft, base_version=0).code == "INVALID_PAYLOAD"
    assert _approve(seeded, draft, draft_id="nope").code == "INVALID_ID"
    assert _approve(seeded, draft, draft_id="drf_000000000000").code == "NOT_FOUND"


def test_reject(call_tool: Call, seeded: Settings) -> None:
    draft = _create(call_tool)
    with db.human_connection(seeded) as conn:
        outcome = human_ops.reject(
            conn, AuditLog(seeded.audit_path), draft_id=draft["id"], reason="not now", name="tester"
        )
        row = conn.execute("SELECT * FROM drafts WHERE id = ?", (draft["id"],)).fetchone()
    assert outcome.ok
    assert (row["state"], row["decided_by"], row["decision_reason"]) == (
        "rejected",
        "human:tester",
        "not now",
    )
    assert item_row(seeded, "itm-001")["version"] == 1
    assert _approve(seeded, draft).code == "NOT_PENDING"


def test_review_reports_diff_and_stale_flag(call_tool: Call, seeded: Settings) -> None:
    first = _create(call_tool, title="First")
    second = _create(call_tool, title="Second")
    with db.human_connection(seeded) as conn:
        report = human_ops.review(conn, AuditLog(seeded.audit_path), second["id"], "tester").data
    assert report["stale"] is False and report["hash_intact"] is True
    assert report["changes"] == [
        {"field": "title", "before": "Replace the cafeteria coffee machine", "after": "Second"}
    ]
    assert f"--hash {second['content_hash']}" in report["approve_command"]
    _approve(seeded, first)
    with db.human_connection(seeded) as conn:
        assert (
            human_ops.review(conn, AuditLog(seeded.audit_path), second["id"], "tester").data[
                "stale"
            ]
            is True
        )


def test_seed_requires_synthetic_flag(settings: Settings, tmp_path: Any) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"synthetic": False, "items": []}))
    with db.human_connection(settings) as conn:
        outcome = human_ops.seed_from_file(conn, AuditLog(settings.audit_path), bad, "tester")
    assert not outcome.ok


def test_seed_is_idempotent(seeded: Settings) -> None:
    from tests.conftest import SEED_FILE

    with db.human_connection(seeded) as conn:
        outcome = human_ops.seed_from_file(conn, AuditLog(seeded.audit_path), SEED_FILE, "tester")
    assert outcome.ok and outcome.data["created"] == 0
