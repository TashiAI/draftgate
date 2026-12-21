from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from draftgate import db, human_ops, policy, summary
from draftgate.audit import AuditLog
from draftgate.config import Settings
from tests.conftest import audit_records

Call = Callable[..., dict[str, Any]]


def _summary(call_tool: Call, **args: Any) -> dict[str, Any]:
    res = call_tool("summarize_runs", **args)
    assert res["ok"], res
    return dict(res["summary"])


def test_percentile_nearest_rank() -> None:
    values = [float(i) for i in range(1, 101)]
    assert summary.percentile(values, 0.50) == 50.0
    assert summary.percentile(values, 0.95) == 95.0
    assert summary.percentile([7.0], 0.95) == 7.0
    assert summary.percentile([], 0.5) is None


def test_counts_codes_and_latency(call_tool: Call) -> None:
    call_tool("list_items")
    call_tool("get_item", item_id="itm-001")
    call_tool("get_item", item_id="itm-001")
    call_tool("get_item", item_id="itm-404")  # NOT_FOUND
    call_tool("get_item", item_id="../x")  # INVALID_ID
    call_tool(
        "create_draft", item_id="itm-001", base_version=1, fields={"status": "done"}, rationale="r"
    )
    call_tool(
        "create_draft", item_id="itm-001", base_version=1, fields={"title": "ok"}, rationale="r"
    )
    got = _summary(call_tool)
    stats = got["by_tool"]["get_item"]
    assert (stats["calls"], stats["ok"], stats["denied"], stats["error"]) == (4, 2, 2, 0)
    assert (
        stats["latency_ms_p50"] is not None and stats["latency_ms_max"] >= stats["latency_ms_p95"]
    )
    assert got["by_tool"]["create_draft"]["denied"] == 1
    assert got["by_code"] == {"FORBIDDEN_FIELD": 1, "INVALID_ID": 1, "NOT_FOUND": 1}
    assert got["forbidden_field_attempts"] == 1
    assert got["tool_calls"] == 7
    assert got["by_actor"]["agent:agent-a"] == 7
    assert got["human_actions"] == {"seed:ok": 1}
    assert got["chain_ok"] is True and got["chain_error"] is None and len(got["chain_head"]) == 64
    assert got["truncated"] is False


def test_summary_excludes_its_own_call_but_audits_it(call_tool: Call, seeded: Settings) -> None:
    before = len(audit_records(seeded))
    first = _summary(call_tool)
    assert first["tool_calls"] == 0
    after = audit_records(seeded)
    assert len(after) == before + 1 and after[-1]["tool"] == "summarize_runs"
    assert _summary(call_tool)["by_tool"]["summarize_runs"]["calls"] == 1


def test_tool_filter_and_window(call_tool: Call, clock: Any) -> None:
    clock("2030-01-01T00:00:00.000Z")
    call_tool("get_item", item_id="itm-001")
    clock("2030-01-02T00:00:00.000Z")
    call_tool("list_items")
    call_tool("get_item", item_id="itm-002")
    clock("2030-01-03T00:00:00.000Z")
    call_tool("get_item", item_id="itm-003")
    only_get = _summary(call_tool, tool="get_item")
    assert (
        set(only_get["by_tool"]) == {"get_item"} and only_get["by_tool"]["get_item"]["calls"] == 3
    )
    assert only_get["human_actions"] == {}
    window = _summary(
        call_tool, tool="get_item", since="2030-01-02T00:00:00Z", until="2030-01-02T23:59:59Z"
    )
    assert window["by_tool"]["get_item"]["calls"] == 1 and window["window_start"] is not None
    assert _summary(call_tool, since="2031-01-01T00:00:00Z")["records_considered"] == 0


@pytest.mark.parametrize(
    "bad",
    [
        {"since": "yesterday"},
        {"until": "5"},
        {"since": "2030-02-01T00:00:00Z", "until": "2030-01-01T00:00:00Z"},
        {"tool": "Not A Tool!"},
        {"tool": "../../etc"},
    ],
)
def test_bad_arguments_are_denied(call_tool: Call, bad: dict[str, Any]) -> None:
    res = call_tool("summarize_runs", **bad)
    assert res["ok"] is False and res["error"]["code"] == "INVALID_PAYLOAD"


def test_tampered_log_is_reported(call_tool: Call, seeded: Settings) -> None:
    call_tool("get_item", item_id="itm-001")
    lines = seeded.audit_path.read_text().splitlines()
    record = json.loads(lines[1])
    record["outcome"] = "denied"
    lines[1] = json.dumps(record)
    seeded.audit_path.write_text("\n".join(lines) + "\n")
    got = _summary(call_tool)
    assert got["chain_ok"] is False and "hash" in got["chain_error"]


def test_window_is_capped_and_flagged(call_tool: Call, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(policy, "SUMMARY_RECORD_CAP", 3)
    for _ in range(5):
        call_tool("list_items")
    got = _summary(call_tool)
    assert got["truncated"] is True and got["records_considered"] == 3 and got["records_total"] >= 6


def test_human_decisions_are_counted(call_tool: Call, seeded: Settings) -> None:
    draft = call_tool(
        "create_draft", item_id="itm-001", base_version=1, fields={"title": "x"}, rationale="r"
    )["draft"]
    with db.human_connection(seeded) as conn:
        human_ops.approve(
            conn,
            AuditLog(seeded.audit_path),
            draft_id=draft["id"],
            content_hash=draft["content_hash"],
            base_version=1,
            name="tester",
        )
        human_ops.approve(  # second attempt is denied
            conn,
            AuditLog(seeded.audit_path),
            draft_id=draft["id"],
            content_hash=draft["content_hash"],
            base_version=1,
            name="tester",
        )
    got = _summary(call_tool)
    assert got["human_actions"] == {"approve:denied": 1, "approve:ok": 1, "seed:ok": 1}
    assert got["by_code"]["NOT_PENDING"] == 1


def test_output_never_contains_free_text(call_tool: Call) -> None:
    marker = "unique-free-text-marker"
    call_tool(
        "create_draft",
        item_id="itm-001",
        base_version=1,
        fields={"title": marker, "description": marker},
        rationale=marker,
    )
    assert marker not in json.dumps(call_tool("summarize_runs"))
