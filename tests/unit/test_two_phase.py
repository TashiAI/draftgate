"""Two-phase audit: intent before mutation (fail closed), outcome after commit, reconcile."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from draftgate import db, human_ops
from draftgate.audit import AuditLog, IntentGate, verify_chain
from draftgate.config import Settings
from tests.conftest import add_recipient, audit_records, item_row

Call = Callable[..., dict[str, Any]]


def _create(call_tool: Call, title: str = "t") -> dict[str, Any]:
    return call_tool(
        "create_draft",
        item_id="itm-001",
        base_version=1,
        fields={"title": title},
        rationale="r",
    )


def _draft_rows(settings: Settings) -> int:
    with db.human_connection(settings) as conn:
        return int(conn.execute("SELECT COUNT(*) FROM drafts").fetchone()[0])


def _fail_on(monkeypatch: pytest.MonkeyPatch, *, outcome: str) -> None:
    """Make AuditLog.append raise for records with the given outcome (simulates disk failure)."""
    real = AuditLog.append

    def flaky(self: AuditLog, **kwargs: Any) -> dict[str, Any]:
        if kwargs.get("outcome") == outcome:
            raise OSError("disk full (simulated)")
        return real(self, **kwargs)

    monkeypatch.setattr(AuditLog, "append", flaky)


def test_intent_precedes_outcome_and_is_linked(call_tool: Call, seeded: Settings) -> None:
    draft = _create(call_tool)["draft"]
    records = [r for r in audit_records(seeded) if r["tool"] == "create_draft"]
    intent, outcome = records
    assert (intent["outcome"], outcome["outcome"]) == ("intent", "ok")
    assert outcome["intent_seq"] == intent["seq"] and outcome["seq"] == intent["seq"] + 1
    assert intent["draft_id"] == outcome["draft_id"] == draft["id"]
    assert intent["detail"] == {"content_hash": draft["content_hash"]}
    assert verify_chain(seeded.audit_path).unresolved_intents == ()


def test_reads_and_denials_before_mutation_write_no_intent(
    call_tool: Call, seeded: Settings
) -> None:
    call_tool("get_item", item_id="itm-001")
    call_tool(
        "create_draft", item_id="itm-001", base_version=1, fields={"owner": "x"}, rationale="r"
    )
    call_tool(
        "create_draft", item_id="itm-001", base_version=9, fields={"title": "x"}, rationale="r"
    )
    tool_intents = [r for r in audit_records(seeded) if r["tool"] and r["outcome"] == "intent"]
    assert tool_intents == []  # reads and pre-mutation denials never open an intent


def test_agent_write_is_refused_when_the_intent_cannot_be_logged(
    call_tool: Call, seeded: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _draft_rows(seeded)
    _fail_on(monkeypatch, outcome="intent")
    result = _create(call_tool)
    assert result["ok"] is False and result["error"]["code"] == "INTERNAL"
    assert _draft_rows(seeded) == before  # nothing was written without a log record


def test_agent_write_survives_crash_between_commit_and_outcome(
    call_tool: Call, seeded: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fail_on(monkeypatch, outcome="ok")
    result = _create(call_tool)
    assert result["ok"] is False and result["error"]["code"] == "INTERNAL"  # fail closed
    assert _draft_rows(seeded) == 1  # but the commit happened...
    chain = verify_chain(seeded.audit_path)
    assert chain.ok and len(chain.unresolved_intents) == 1  # ...and is visible as unresolved


def test_every_agent_write_tool_logs_an_intent(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    d1 = _create(call_tool, "a")["draft"]
    d2 = _create(call_tool, "b")["draft"]
    call_tool("revise_draft", draft_id=d1["id"], fields={"title": "a2"}, rationale="r2")
    call_tool("withdraw_draft", draft_id=d2["id"])
    call_tool("notify_approver", recipient="alice-approver", draft_ids=[d1["id"]])
    tools = [r["tool"] for r in audit_records(seeded) if r["outcome"] == "intent" and r["tool"]]
    assert tools == [
        "create_draft",
        "create_draft",
        "revise_draft",
        "withdraw_draft",
        "notify_approver",
    ]
    assert verify_chain(seeded.audit_path).unresolved_intents == ()


def test_duplicate_notification_has_no_intent(call_tool: Call, seeded: Settings) -> None:
    add_recipient(seeded)
    d = _create(call_tool)["draft"]
    call_tool("notify_approver", recipient="alice-approver", draft_ids=[d["id"]])
    call_tool("notify_approver", recipient="alice-approver", draft_ids=[d["id"]])
    intents = [r for r in audit_records(seeded) if r["tool"] == "notify_approver"]
    assert [r["outcome"] for r in intents].count("intent") == 1


# --- human operations -------------------------------------------------------------


def _approve(settings: Settings, draft: dict[str, Any]) -> human_ops.Outcome:
    with db.human_connection(settings) as conn:
        return human_ops.approve(
            conn,
            AuditLog(settings.audit_path),
            draft_id=draft["id"],
            content_hash=draft["content_hash"],
            base_version=draft["base_version"],
            name="tester",
        )


def test_approve_is_refused_when_the_intent_cannot_be_logged(
    call_tool: Call, seeded: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    draft = _create(call_tool, "approved title")["draft"]
    _fail_on(monkeypatch, outcome="intent")
    with pytest.raises(OSError):
        _approve(seeded, draft)
    assert item_row(seeded, "itm-001")["version"] == 1
    assert item_row(seeded, "itm-001")["title"] != "approved title"


def test_approve_intent_and_outcome_are_logged_around_the_commit(
    call_tool: Call, seeded: Settings
) -> None:
    draft = _create(call_tool)["draft"]
    assert _approve(seeded, draft).ok
    records = [r for r in audit_records(seeded) if r["action"] == "approve"]
    assert [r["outcome"] for r in records] == ["intent", "ok"]
    assert records[1]["intent_seq"] == records[0]["seq"]
    assert records[0]["detail"] == {
        "content_hash": draft["content_hash"],
        "base_version": 1,
        "new_version": 2,
    }


def test_denied_approve_before_mutation_has_no_intent(call_tool: Call, seeded: Settings) -> None:
    draft = _create(call_tool)["draft"]
    bad = {**draft, "content_hash": "0" * 64}
    assert not _approve(seeded, bad).ok
    records = [r for r in audit_records(seeded) if r["action"] == "approve"]
    assert [(r["outcome"], r["intent_seq"]) for r in records] == [("denied", None)]


def test_commit_error_in_human_op_is_resolved_as_error_not_left_dangling(
    call_tool: Call, seeded: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    draft = _create(call_tool)["draft"]
    real = IntentGate.resolve
    calls: list[str] = []

    def spy(self: IntentGate, outcome: str, **kwargs: Any) -> dict[str, Any]:
        calls.append(outcome)
        return real(self, outcome, **kwargs)

    monkeypatch.setattr(IntentGate, "resolve", spy)

    class Boom(Exception):
        pass

    class ExplodingOnItemUpdate:
        """Connection proxy: fails the protected-field UPDATE after the intent was logged."""

        def __init__(self, inner: Any) -> None:
            self.inner = inner

        def execute(self, sql: str, *args: Any, **kwargs: Any) -> Any:
            if sql.startswith("UPDATE items SET"):
                raise Boom
            return self.inner.execute(sql, *args, **kwargs)

        @property
        def in_transaction(self) -> bool:
            return bool(self.inner.in_transaction)

    with db.human_connection(seeded) as conn, pytest.raises(Boom):
        human_ops.approve(
            ExplodingOnItemUpdate(conn),  # type: ignore[arg-type]
            AuditLog(seeded.audit_path),
            draft_id=draft["id"],
            content_hash=draft["content_hash"],
            base_version=1,
            name="tester",
        )
    assert calls == ["error"]
    assert item_row(seeded, "itm-001")["version"] == 1
    assert verify_chain(seeded.audit_path).unresolved_intents == ()


# --- reconcile ----------------------------------------------------------------------


def _reconcile(settings: Settings, *, apply: bool) -> human_ops.Outcome:
    with db.human_connection(settings) as conn:
        return human_ops.reconcile_intents(
            conn, AuditLog(settings.audit_path), name="tester", apply=apply, min_age_seconds=0
        )


def test_reconcile_closes_applied_and_not_applied_intents(
    call_tool: Call, seeded: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fail_on(monkeypatch, outcome="ok")
    _create(call_tool, "survives")  # commit happened, outcome lost -> applied
    monkeypatch.undo()
    log = AuditLog(seeded.audit_path)
    ghost = IntentGate(log, actor="agent:agent-a", action="tool_call", tool="withdraw_draft")
    ghost.fire(draft_id="drf_aaaaaaaaaaaa")  # intent logged, nothing ever happened -> not applied

    preview = _reconcile(seeded, apply=False)
    assert not preview.ok and preview.code == "UNRESOLVED_INTENTS"
    verdicts = {r["operation"]: r["verdict"] for r in preview.data["intents"]}
    assert verdicts == {"create_draft": "applied", "withdraw_draft": "not_applied"}
    assert verify_chain(seeded.audit_path).unresolved_intents != ()  # preview changed nothing

    done = _reconcile(seeded, apply=True)
    assert done.ok and all(r["closed"] for r in done.data["intents"])
    chain = verify_chain(seeded.audit_path)
    assert chain.ok and chain.unresolved_intents == ()
    closing = [r for r in audit_records(seeded) if r["action"] == "reconcile"]
    assert {r["code"] for r in closing} == {"RECONCILED_APPLIED", "RECONCILED_NOT_APPLIED"}
    assert all(r["actor"] == "human:tester" for r in closing)


def test_reconcile_skips_recent_intents(call_tool: Call, seeded: Settings) -> None:
    log = AuditLog(seeded.audit_path)
    IntentGate(log, actor="agent:a", action="tool_call", tool="withdraw_draft").fire()
    with db.human_connection(seeded) as conn:
        outcome = human_ops.reconcile_intents(conn, log, name="tester", apply=True)
    assert not outcome.ok
    assert outcome.data["intents"][0]["verdict"] == "too_recent"
    assert verify_chain(seeded.audit_path).unresolved_intents != ()


def test_reconcile_leaves_unknown_operations_open(seeded: Settings) -> None:
    log = AuditLog(seeded.audit_path)
    IntentGate(log, actor="agent:a", action="tool_call", tool="mystery_tool").fire()
    outcome = _reconcile(seeded, apply=True)
    assert not outcome.ok and outcome.data["intents"][0]["verdict"] == "unknown"
    assert not outcome.data["intents"][0]["closed"]


def test_reconcile_refuses_a_broken_chain(seeded: Settings) -> None:
    text = seeded.audit_path.read_text().replace("human:tester", "human:mallory", 1)
    seeded.audit_path.write_text(text)
    outcome = _reconcile(seeded, apply=True)
    assert not outcome.ok and outcome.code == "AUDIT_BROKEN"
