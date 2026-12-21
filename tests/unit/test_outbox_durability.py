"""Outbox durability: DB commits first, file delivery is idempotent and repairable."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from draftgate import db, human_ops, notifier
from draftgate.audit import AuditLog
from draftgate.config import Settings
from tests.conftest import add_recipient, audit_records, outbox_lines

Call = Callable[..., dict[str, Any]]
RECIPIENT = "alice-approver"


def _drafts(call_tool: Call, n: int) -> list[str]:
    return [
        call_tool(
            "create_draft",
            item_id=f"itm-00{i + 1}",
            base_version=1,
            fields={"title": f"t{i}"},
            rationale="r",
        )["draft"]["id"]
        for i in range(n)
    ]


def _notify(call_tool: Call, ids: list[str]) -> dict[str, Any]:
    return call_tool("notify_approver", recipient=RECIPIENT, draft_ids=ids)


def _delivery(settings: Settings) -> list[tuple[str, int]]:
    with db.human_connection(settings) as conn:
        rows = conn.execute("SELECT state, attempts FROM digest_delivery ORDER BY rowid").fetchall()
    return [(r["state"], r["attempts"]) for r in rows]


@pytest.fixture
def failing_outbox(monkeypatch: pytest.MonkeyPatch) -> Callable[[bool], None]:
    real = notifier._write_outbox_line

    state = {"fail": True}

    def flaky(*args: Any, **kwargs: Any) -> str:
        if state["fail"]:
            raise OSError("outbox unavailable (simulated)")
        return real(*args, **kwargs)

    monkeypatch.setattr(notifier, "_write_outbox_line", flaky)

    def set_fail(value: bool) -> None:
        state["fail"] = value

    return set_fail


def test_normal_delivery_is_recorded(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    note = _notify(call_tool, _drafts(call_tool, 1))["notification"]
    assert note["status"] == "sent" and note["delivered"] is True
    assert _delivery(seeded) == [("delivered", 1)]
    assert len(outbox_lines(seeded, RECIPIENT)) == 1


def test_deferred_and_duplicate_have_no_delivery_flag(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded, budget=1)
    a, b = _drafts(call_tool, 2)
    _notify(call_tool, [a])
    deferred = _notify(call_tool, [b])["notification"]
    duplicate = _notify(call_tool, [b])["notification"]
    assert deferred["status"] == "deferred" and deferred["delivered"] is None
    assert duplicate["status"] == "duplicate" and duplicate["delivered"] is None


def test_send_digest_writes_no_file_before_commit(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    (draft_id,) = _drafts(call_tool, 1)
    with db.human_connection(seeded) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO notify_requests (id, recipient, draft_id, content_hash, requested_by,"
            " requested_at, state) SELECT 'ntf_x', ?, id, content_hash, 'agent:a', 't', 'queued'"
            " FROM drafts WHERE id = ?",
            (RECIPIENT, draft_id),
        )
        sent = notifier._send_digest(conn, recipient=RECIPIENT, actor="agent:a", day="2030-01-01")
        assert sent is not None
        assert outbox_lines(seeded, RECIPIENT) == []  # nothing on disk yet
        conn.execute("ROLLBACK")  # a failed commit leaves no phantom message anywhere
    assert outbox_lines(seeded, RECIPIENT) == []
    assert _delivery(seeded) == []


def test_file_failure_keeps_digest_pending_and_flags_it(
    call_tool: Call, seeded: Settings, failing_outbox: Callable[[bool], None]
) -> None:
    add_recipient(seeded)
    note = _notify(call_tool, _drafts(call_tool, 1))
    assert note["ok"] is True  # the digest committed; the agent is told delivery is pending
    assert note["notification"]["status"] == "sent" and note["notification"]["delivered"] is False
    assert _delivery(seeded) == [("pending", 1)]
    assert outbox_lines(seeded, RECIPIENT) == []
    ok_record = [r for r in audit_records(seeded) if r["outcome"] == "ok"][-1]
    assert ok_record["detail"]["delivered"] is False


def test_next_notification_completes_pending_delivery_once(
    call_tool: Call, seeded: Settings, failing_outbox: Callable[[bool], None]
) -> None:
    add_recipient(seeded, budget=5)
    first, second = _drafts(call_tool, 2)
    _notify(call_tool, [first])
    assert _delivery(seeded)[0][0] == "pending"
    failing_outbox(False)
    _notify(call_tool, [second])
    assert [state for state, _ in _delivery(seeded)] == ["delivered", "delivered"]
    ids = [line["digest_id"] for line in outbox_lines(seeded, RECIPIENT)]
    assert len(ids) == 2 and len(set(ids)) == 2  # exactly one line per digest


def test_delivery_is_idempotent_when_line_exists_but_mark_was_lost(
    call_tool: Call, seeded: Settings
) -> None:
    add_recipient(seeded)
    _notify(call_tool, _drafts(call_tool, 1))
    with db.human_connection(seeded) as conn:
        # simulate: file written, crash before the delivery row was updated
        conn.execute("DROP TRIGGER digest_delivery_state_guard")
        conn.execute("UPDATE digest_delivery SET state = 'pending', delivered_at = NULL")
        report = notifier.deliver_pending(conn, seeded)
    assert report.delivered == 1 and report.failed == 0
    assert len(outbox_lines(seeded, RECIPIENT)) == 1  # not written twice
    assert _delivery(seeded)[0][0] == "delivered"


def test_repair_recovers_pending_and_lost_lines(
    call_tool: Call, seeded: Settings, failing_outbox: Callable[[bool], None]
) -> None:
    add_recipient(seeded, budget=5)
    a, b = _drafts(call_tool, 2)
    _notify(call_tool, [a])  # pending (outbox down)
    failing_outbox(False)
    _notify(call_tool, [b])  # delivers b (and the pending one for the recipient)
    for path in (seeded.outbox_dir / RECIPIENT).glob("*.jsonl"):
        path.write_text("")  # operator deletes the outbox
    with db.human_connection(seeded) as conn:
        outcome = human_ops.repair_outbox(conn, AuditLog(seeded.audit_path), seeded, name="tester")
    assert outcome.ok and outcome.data["rewritten"] == 2
    lines = outbox_lines(seeded, RECIPIENT)
    assert len(lines) == 2 and all(line["text"].startswith("1 draft(s)") for line in lines)
    with db.human_connection(seeded) as conn:
        assert notifier.repair_outbox(conn, seeded).rewritten == 0


def test_repair_reports_failures(
    call_tool: Call, seeded: Settings, failing_outbox: Callable[[bool], None]
) -> None:
    add_recipient(seeded)
    _notify(call_tool, _drafts(call_tool, 1))
    with db.human_connection(seeded) as conn:
        report = notifier.deliver_pending(conn, seeded)
    assert report.failed == 1 and report.delivered == 0


def test_repaired_line_matches_original_content(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    _notify(call_tool, _drafts(call_tool, 1))
    (original,) = outbox_lines(seeded, RECIPIENT)
    for path in (seeded.outbox_dir / RECIPIENT).glob("*.jsonl"):
        path.unlink()
    with db.human_connection(seeded) as conn:
        notifier.repair_outbox(conn, seeded)
    assert outbox_lines(seeded, RECIPIENT) == [original]


def test_flush_reports_pending_delivery(
    call_tool: Call,
    seeded: Settings,
    failing_outbox: Callable[[bool], None],
    clock: Callable[[str], None],
) -> None:
    add_recipient(seeded, budget=1)
    a, b = _drafts(call_tool, 2)
    failing_outbox(False)
    clock("2030-01-01T09:00:00.000Z")
    _notify(call_tool, [a])
    assert _notify(call_tool, [b])["notification"]["status"] == "deferred"
    clock("2030-01-02T09:00:00.000Z")  # new UTC day: budget is available again
    failing_outbox(True)
    with db.human_connection(seeded) as conn:
        view = notifier.flush(conn, seeded, actor="human:tester", recipient=RECIPIENT)
    assert not isinstance(view, notifier.Denial)
    assert view.status == "sent" and view.delivered is False
    failing_outbox(False)
    with db.human_connection(seeded) as conn:
        assert notifier.deliver_pending(conn, seeded).delivered == 1
    assert len(outbox_lines(seeded, RECIPIENT)) == 2
