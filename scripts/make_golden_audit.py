#!/usr/bin/env python3
"""Regenerate the golden audit fixtures: a small synthetic, valid two-phase audit chain.

Writes ``golden.jsonl`` (the chain) and ``golden.pin`` (an externally stored pin; the extra
``synthetic`` key is ignored by the loader and satisfies the public-safety fixture marker).
CI runs
``draftgate audit-verify fixtures/audit/golden.jsonl --pin fixtures/audit/golden.pin --strict``.
Timestamps are pinned so the files are reproducible.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from draftgate import util
from draftgate.audit import INTENT, AuditLog
from draftgate.util import canonical_json

OUT_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "audit"
OUT = OUT_DIR / "golden.jsonl"

EVENTS: list[dict[str, object]] = [
    {
        "actor": "human:golden",
        "action": "seed",
        "outcome": "ok",
        "detail": {"synthetic": True, "items_created": 3, "items_in_file": 3},
    },
    {
        "actor": "agent:agent-a",
        "action": "tool_call",
        "tool": "get_item",
        "outcome": "ok",
        "item_id": "itm-001",
        "latency_ms": 1.25,
        "detail": {"arg_keys": ["item_id"]},
    },
    {
        "actor": "agent:agent-a",
        "action": "tool_call",
        "tool": "create_draft",
        "outcome": "denied",
        "code": "FORBIDDEN_FIELD",
        "item_id": "itm-001",
        "latency_ms": 2.5,
        "detail": {
            "arg_keys": ["base_version", "fields", "item_id", "rationale"],
            "field_keys": ["status"],
            "forbidden": ["status"],
        },
    },
    {
        "actor": "agent:agent-a",
        "action": "tool_call",
        "tool": "create_draft",
        "_intent": {"content_hash": "a" * 64},
        "outcome": "ok",
        "item_id": "itm-001",
        "draft_id": "drf_000000000001",
        "latency_ms": 4.0,
        "detail": {
            "arg_keys": ["base_version", "fields", "item_id", "rationale"],
            "field_keys": ["title"],
            "content_hash": "a" * 64,
        },
    },
    {
        "actor": "human:golden",
        "action": "recipient_add",
        "_intent": {"recipient": "alice-approver", "daily_budget": 3},
        "outcome": "ok",
        "detail": {"recipient": "alice-approver", "daily_budget": 3},
    },
    {
        "actor": "agent:agent-a",
        "action": "tool_call",
        "tool": "notify_approver",
        "_intent": {"recipient": "alice-approver", "requests": [["drf_000000000001", "a" * 64]]},
        "outcome": "ok",
        "draft_id": "drf_000000000001",
        "latency_ms": 5.5,
        "detail": {
            "arg_keys": ["draft_ids", "recipient"],
            "recipient": "alice-approver",
            "notify_status": "sent",
            "digest_id": "dgt_000000000001",
            "drafts_in_digest": 1,
            "newly_queued": 1,
            "queued_total": 0,
            "budget_used_today": 1,
        },
    },
    {
        "actor": "agent:agent-a",
        "action": "tool_call",
        "tool": "summarize_runs",
        "outcome": "ok",
        "latency_ms": 3.0,
        "detail": {"arg_keys": []},
    },
    {
        "actor": "human:golden",
        "action": "approve",
        "_intent": {"content_hash": "a" * 64, "base_version": 1, "new_version": 2},
        "outcome": "ok",
        "item_id": "itm-001",
        "draft_id": "drf_000000000001",
        "detail": {
            "content_hash": "a" * 64,
            "base_version": 1,
            "new_version": 2,
            "fields": ["title"],
        },
    },
]


def main() -> None:
    clock = iter(f"2030-01-01T00:00:{i:02d}.000Z" for i in range(2 * len(EVENTS)))
    original = util.utc_now_iso
    util.utc_now_iso = lambda: next(clock)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            log = AuditLog(path)
            last: dict[str, object] = {}
            for event in EVENTS:
                body = dict(event)
                intent_detail = body.pop("_intent", None)
                if intent_detail is not None:
                    intent = {
                        k: body[k]
                        for k in ("actor", "action", "tool", "item_id", "draft_id")
                        if k in body
                    }
                    record = log.append(outcome=INTENT, detail=intent_detail, **intent)  # type: ignore[arg-type]
                    body["intent_seq"] = record["seq"]
                last = log.append(**body)  # type: ignore[arg-type]
            OUT_DIR.mkdir(parents=True, exist_ok=True)
            OUT.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
            pin = canonical_json({"seq": last["seq"], "hash": last["hash"], "synthetic": True})
            (OUT_DIR / "golden.pin").write_text(pin + "\n", encoding="utf-8")
    finally:
        util.utc_now_iso = original
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
