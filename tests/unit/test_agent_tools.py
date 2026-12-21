from __future__ import annotations

from collections.abc import Callable
from typing import Any

from mcp.server import MCPServer

from draftgate.config import Settings
from tests.conftest import audit_records, call, item_row

Call = Callable[..., dict[str, Any]]


def _draft(call_tool: Call, **overrides: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "item_id": "itm-001",
        "base_version": 1,
        "fields": {"title": "Better title"},
        "rationale": "clearer wording",
    }
    args.update(overrides)
    return call_tool("create_draft", **args)


def test_read_tools(call_tool: Call) -> None:
    items = call_tool("list_items")
    assert items["ok"] and [i["id"] for i in items["items"]] == ["itm-001", "itm-002", "itm-003"]
    item = call_tool("get_item", item_id="itm-002")
    assert item["item"]["owner"] == "owner-beta" and item["item"]["status"] == "in_progress"
    assert call_tool("get_item", item_id="itm-999")["error"]["code"] == "NOT_FOUND"
    assert call_tool("get_item", item_id="../etc")["error"]["code"] == "INVALID_ID"


def test_create_draft_does_not_touch_the_item(call_tool: Call, seeded: Settings) -> None:
    before = item_row(seeded, "itm-001")
    res = _draft(call_tool)
    assert res["ok"] and res["draft"]["state"] == "pending"
    assert res["draft"]["created_by"] == "agent:agent-a"
    assert res["draft"]["base_version"] == 1 and res["draft"]["draft_version"] == 1
    assert len(res["draft"]["content_hash"]) == 64
    assert item_row(seeded, "itm-001") == before


def test_create_draft_rejects_stale_base(call_tool: Call) -> None:
    assert _draft(call_tool, base_version=7)["error"]["code"] == "STALE_BASE"


def test_create_draft_unknown_item(call_tool: Call) -> None:
    assert _draft(call_tool, item_id="itm-404")["error"]["code"] == "NOT_FOUND"


def test_create_draft_invalid_payloads(call_tool: Call) -> None:
    assert _draft(call_tool, fields={})["error"]["code"] == "INVALID_PAYLOAD"
    assert (
        _draft(call_tool, fields={"title": "x", "priority": 1})["error"]["code"]
        == "INVALID_PAYLOAD"
    )
    assert _draft(call_tool, rationale="")["error"]["code"] == "INVALID_PAYLOAD"


def test_per_item_quota(call_tool: Call) -> None:
    for i in range(5):
        assert _draft(call_tool, fields={"title": f"t{i}"})["ok"]
    assert _draft(call_tool, fields={"title": "t5"})["error"]["code"] == "QUOTA_EXCEEDED"
    # other items are unaffected
    assert _draft(call_tool, item_id="itm-002", base_version=1)["ok"]


def test_revise_changes_hash_and_bumps_draft_version(call_tool: Call) -> None:
    created = _draft(call_tool)["draft"]
    revised = call_tool(
        "revise_draft", draft_id=created["id"], fields={"title": "Even better"}, rationale="again"
    )
    assert revised["ok"]
    assert revised["draft"]["draft_version"] == 2
    assert revised["draft"]["content_hash"] != created["content_hash"]
    assert revised["draft"]["base_version"] == created["base_version"]


def test_withdraw_then_no_further_changes(call_tool: Call) -> None:
    created = _draft(call_tool)["draft"]
    assert call_tool("withdraw_draft", draft_id=created["id"])["draft"]["state"] == "withdrawn"
    again = call_tool("withdraw_draft", draft_id=created["id"])
    assert again["error"]["code"] == "NOT_PENDING"
    revise = call_tool("revise_draft", draft_id=created["id"], fields={"title": "x"}, rationale="r")
    assert revise["error"]["code"] == "NOT_PENDING"


def test_other_agents_cannot_change_my_drafts(server: MCPServer, seeded: Settings) -> None:
    from draftgate.server import build_server

    created = call(
        server,
        "create_draft",
        item_id="itm-001",
        base_version=1,
        fields={"title": "mine"},
        rationale="r",
    )["draft"]
    other = build_server(seeded, agent_id="agent-b")
    assert call(other, "withdraw_draft", draft_id=created["id"])["error"]["code"] == "NOT_OWNER"
    revise = call(
        other, "revise_draft", draft_id=created["id"], fields={"title": "x"}, rationale="r"
    )
    assert revise["error"]["code"] == "NOT_OWNER"
    # but they can read it
    assert call(other, "get_draft", draft_id=created["id"])["ok"]


def test_list_and_get_drafts(call_tool: Call) -> None:
    a = _draft(call_tool)["draft"]
    b = _draft(call_tool, item_id="itm-002", fields={"labels": ["x"]})["draft"]
    call_tool("withdraw_draft", draft_id=b["id"])
    pending = call_tool("list_drafts", state="pending")["drafts"]
    assert [d["id"] for d in pending] == [a["id"]]
    assert len(call_tool("list_drafts")["drafts"]) == 2
    assert [d["id"] for d in call_tool("list_drafts", item_id="itm-002")["drafts"]] == [b["id"]]
    assert call_tool("list_drafts", state="bogus")["error"]["code"] == "INVALID_PAYLOAD"
    assert call_tool("get_draft", draft_id=a["id"])["draft"]["id"] == a["id"]
    assert call_tool("get_draft", draft_id="drf_000000000000")["error"]["code"] == "NOT_FOUND"


def test_every_call_is_audited_without_free_text(call_tool: Call, seeded: Settings) -> None:
    marker = "free-text-that-must-not-be-logged"
    _draft(call_tool, fields={"description": marker}, rationale=marker)
    call_tool("get_item", item_id="itm-001")
    call_tool(
        "create_draft", item_id="itm-001", base_version=1, fields={"owner": "x"}, rationale="r"
    )
    records = [
        r for r in audit_records(seeded) if r["action"] == "tool_call" and r["outcome"] != "intent"
    ]
    assert [(r["tool"], r["outcome"], r["code"]) for r in records] == [
        ("create_draft", "ok", None),
        ("get_item", "ok", None),
        ("create_draft", "denied", "FORBIDDEN_FIELD"),
    ]
    raw = seeded.audit_path.read_text()
    assert marker not in raw
    assert records[2]["detail"]["forbidden"] == ["owner"]
    assert all(r["actor"] == "agent:agent-a" and r["latency_ms"] is not None for r in records)
