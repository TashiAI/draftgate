from __future__ import annotations

import stat
from collections.abc import Callable
from typing import Any

import pytest

from draftgate import db, human_ops, notifier
from draftgate.audit import AuditLog
from draftgate.config import Settings
from tests.conftest import add_recipient, audit_records, outbox_lines

Call = Callable[..., dict[str, Any]]
DAY1 = "2030-03-01T10:00:00.000Z"
DAY2 = "2030-03-02T10:00:00.000Z"


def _drafts(
    call_tool: Call, n: int, item: str = "itm-001", prefix: str = "t"
) -> list[dict[str, Any]]:
    out = []
    for i in range(n):
        res = call_tool(
            "create_draft",
            item_id=item,
            base_version=1,
            fields={"title": f"{prefix}{i}"},
            rationale="r",
        )
        assert res["ok"], res
        out.append(dict(res["draft"]))
    return out


def _notify(
    call_tool: Call, drafts: list[dict[str, Any]], recipient: str = "alice-approver"
) -> dict[str, Any]:
    return call_tool("notify_approver", recipient=recipient, draft_ids=[d["id"] for d in drafts])


@pytest.fixture(autouse=True)
def _fixed_day(clock: Callable[[str], None]) -> None:
    clock(DAY1)


def test_unknown_recipient_is_denied(call_tool: Call) -> None:
    (draft,) = _drafts(call_tool, 1)
    res = _notify(call_tool, [draft], "nobody")
    assert res["ok"] is False and res["error"]["code"] == "UNKNOWN_RECIPIENT"


def test_first_notification_is_sent_as_a_templated_digest(
    call_tool: Call, seeded: Settings
) -> None:
    add_recipient(seeded)
    (draft,) = _drafts(call_tool, 1)
    note = _notify(call_tool, [draft])["notification"]
    assert note["status"] == "sent" and note["drafts_in_digest"] == 1
    assert (
        note["budget_limit"] == 3
        and note["budget_used_today"] == 1
        and note["budget_remaining"] == 2
    )
    (line,) = outbox_lines(seeded, "alice-approver")
    assert line["digest_id"] == note["digest_id"] and line["count"] == 1
    assert line["drafts"] == [
        {
            "draft_id": draft["id"],
            "item_id": "itm-001",
            "base_version": 1,
            "content_hash": draft["content_hash"],
        }
    ]
    assert draft["id"] in line["text"] and draft["content_hash"][:12] in line["text"]


def test_outbox_files_are_private(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    _notify(call_tool, _drafts(call_tool, 1))
    directory = seeded.outbox_dir / "alice-approver"
    assert stat.S_IMODE(seeded.outbox_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    (file,) = directory.glob("*.jsonl")
    assert file.name == "2030-03-01.jsonl" and stat.S_IMODE(file.stat().st_mode) == 0o600


def test_budget_defers_then_bundles_on_the_next_day(
    call_tool: Call, seeded: Settings, clock: Any
) -> None:
    add_recipient(seeded, budget=2)
    d = _drafts(call_tool, 4)
    assert _notify(call_tool, [d[0]])["notification"]["status"] == "sent"
    assert _notify(call_tool, [d[1]])["notification"]["status"] == "sent"
    third = _notify(call_tool, [d[2]])["notification"]
    assert third["status"] == "deferred" and third["digest_id"] is None
    assert (
        third["budget_remaining"] == 0 and third["queued_total"] == 1 and third["newly_queued"] == 1
    )
    fourth = _notify(call_tool, [d[3]])["notification"]
    assert fourth["status"] == "deferred" and fourth["queued_total"] == 2
    assert len(outbox_lines(seeded, "alice-approver")) == 2

    clock(DAY2)  # new UTC day: budget resets, the queue is bundled into ONE digest
    d5 = _drafts(call_tool, 1, item="itm-002", prefix="n")
    note = _notify(call_tool, d5)["notification"]
    assert note["status"] == "sent" and note["drafts_in_digest"] == 3 and note["queued_total"] == 0
    last = outbox_lines(seeded, "alice-approver")[-1]
    assert [x["draft_id"] for x in last["drafts"]] == [d[2]["id"], d[3]["id"], d5[0]["id"]]


def test_each_recipient_has_an_independent_budget(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded, "alice-approver", 1)
    add_recipient(seeded, "bob-approver", 1)
    d = _drafts(call_tool, 2)
    assert _notify(call_tool, [d[0]], "alice-approver")["notification"]["status"] == "sent"
    assert _notify(call_tool, [d[1]], "alice-approver")["notification"]["status"] == "deferred"
    assert _notify(call_tool, [d[1]], "bob-approver")["notification"]["status"] == "sent"


def test_same_draft_and_hash_is_announced_once(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    (draft,) = _drafts(call_tool, 1)
    assert _notify(call_tool, [draft])["notification"]["status"] == "sent"
    again = _notify(call_tool, [draft])["notification"]
    assert again["status"] == "duplicate" and again["newly_queued"] == 0
    assert again["budget_used_today"] == 1 and len(outbox_lines(seeded, "alice-approver")) == 1
    # a revision changes the hash, so it is new information worth announcing
    call_tool("revise_draft", draft_id=draft["id"], fields={"title": "changed"}, rationale="r")
    assert _notify(call_tool, [draft])["notification"]["status"] == "sent"


def test_stale_queued_requests_are_dropped_not_announced(
    call_tool: Call, seeded: Settings, clock: Any
) -> None:
    add_recipient(seeded, budget=1)
    d = _drafts(call_tool, 2)
    _notify(call_tool, [d[0]])
    assert _notify(call_tool, [d[1]])["notification"]["status"] == "deferred"
    call_tool("withdraw_draft", draft_id=d[1]["id"])  # no longer needs review
    clock(DAY2)
    with db.human_connection(seeded) as conn:
        outcome = human_ops.flush_outbox(
            conn, AuditLog(seeded.audit_path), seeded, recipient=None, name="tester"
        )
        states = [r[0] for r in conn.execute("SELECT state FROM notify_requests ORDER BY rowid")]
    assert outcome.ok and outcome.data["results"][0]["status"] == "deferred"
    assert states == ["sent", "dropped"]
    assert len(outbox_lines(seeded, "alice-approver")) == 1


def test_human_flush_sends_the_bundle_within_budget(
    call_tool: Call, seeded: Settings, clock: Any
) -> None:
    add_recipient(seeded, budget=1)
    d = _drafts(call_tool, 3)
    _notify(call_tool, [d[0]])
    _notify(call_tool, [d[1]])
    _notify(call_tool, [d[2]])
    with db.human_connection(seeded) as conn:
        same_day = notifier.flush(conn, seeded, actor="human:tester", recipient="alice-approver")
    assert not hasattr(same_day, "code") and same_day.status.value == "deferred"  # type: ignore[union-attr]
    clock(DAY2)
    with db.human_connection(seeded) as conn:
        sent = notifier.flush(conn, seeded, actor="human:tester", recipient="alice-approver")
    assert sent.status.value == "sent" and sent.drafts_in_digest == 2  # type: ignore[union-attr]
    assert outbox_lines(seeded, "alice-approver")[-1]["count"] == 2


def test_validation(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    (draft,) = _drafts(call_tool, 1)
    call_tool("withdraw_draft", draft_id=draft["id"])
    assert (
        call_tool("notify_approver", recipient="alice-approver", draft_ids=[draft["id"]])["error"][
            "code"
        ]
        == "NOT_PENDING"
    )
    missing = call_tool(
        "notify_approver", recipient="alice-approver", draft_ids=["drf_000000000000"]
    )
    assert missing["error"]["code"] == "NOT_FOUND"
    assert (
        call_tool("notify_approver", recipient="alice-approver", draft_ids=[])["error"]["code"]
        == "INVALID_PAYLOAD"
    )
    too_many = [f"drf_{i:012x}" for i in range(11)]
    assert (
        call_tool("notify_approver", recipient="alice-approver", draft_ids=too_many)["error"][
            "code"
        ]
        == "INVALID_PAYLOAD"
    )
    bad = call_tool("notify_approver", recipient="alice-approver", draft_ids=["nope"])
    assert bad["error"]["code"] == "INVALID_ID"
    assert outbox_lines(seeded, "alice-approver") == []


def test_ids_in_one_call_are_bundled_and_deduplicated(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    d = _drafts(call_tool, 3)
    res = call_tool(
        "notify_approver", recipient="alice-approver", draft_ids=[x["id"] for x in d] + [d[0]["id"]]
    )
    assert (
        res["notification"]["drafts_in_digest"] == 3
        and res["notification"]["budget_used_today"] == 1
    )


def test_inactive_recipient_is_denied(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    with db.human_connection(seeded) as conn:
        assert human_ops.remove_recipient(
            conn, AuditLog(seeded.audit_path), recipient="alice-approver", name="tester"
        ).ok
    (draft,) = _drafts(call_tool, 1)
    assert _notify(call_tool, [draft])["error"]["code"] == "UNKNOWN_RECIPIENT"


def test_notification_is_audited_without_text(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded, budget=1)
    d = _drafts(call_tool, 2)
    _notify(call_tool, [d[0]])
    _notify(call_tool, [d[1]])
    calls = [
        r
        for r in audit_records(seeded)
        if r["tool"] == "notify_approver" and r["outcome"] != "intent"
    ]
    assert [r["detail"]["notify_status"] for r in calls] == ["sent", "deferred"]
    assert calls[0]["detail"]["recipient"] == "alice-approver" and calls[0]["detail"]["digest_id"]
    assert calls[1]["detail"]["queued_total"] == 1
