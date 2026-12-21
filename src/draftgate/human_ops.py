"""Human-only operations: seed items, review, approve, reject.

NEVER import this module from ``server``, ``server_main``, ``agent_ops`` or anything
they import. ``tests/adversarial/test_boundaries.py`` fails the build if that happens.
This is the only module allowed to write the ``items`` table (and therefore the only
code that can change owner, due_date or status).
"""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from draftgate import notifier, policy, util
from draftgate.audit import AuditLog, IntentGate, iter_records, verify_chain
from draftgate.config import Settings
from draftgate.models import (
    ITEM_ID_RE,
    LABEL_RE,
    DraftFields,
    DraftState,
    ItemStatus,
)
from draftgate.policy import AGENT_WRITABLE_COLUMNS, Code
from draftgate.summary import parse_ts

HUMAN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")


@dataclass(frozen=True)
class Outcome:
    ok: bool
    code: str | None = None
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)


def _actor(name: str) -> str:
    if not HUMAN_NAME_RE.match(name):
        raise ValueError("approver name must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")
    return f"human:{name}"


def _abort(gate: IntentGate, item_id: str | None = None, draft_id: str | None = None) -> None:
    """Best effort: record that a fired intent ended in an exception (rolled back)."""
    if gate.seq is not None:
        with contextlib.suppress(Exception):
            gate.resolve("error", code="INTERNAL", item_id=item_id, draft_id=draft_id)


# --- seeding (human sets protected fields) ---------------------------------


class SeedItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=ITEM_ID_RE.pattern)
    title: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=4000)
    labels: list[str] = Field(default_factory=list, max_length=10)
    owner: str | None = Field(default=None, max_length=80)
    due_date: date | None = None
    status: ItemStatus = ItemStatus.OPEN


class SeedFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: bool
    items: list[SeedItem]


def seed_from_file(conn: sqlite3.Connection, audit: AuditLog, path: Path, name: str) -> Outcome:
    actor = _actor(name)
    try:
        seed = SeedFile.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        return Outcome(False, Code.INVALID_PAYLOAD, f"cannot load seed file: {type(exc).__name__}")
    if not seed.synthetic:
        return Outcome(False, Code.INVALID_PAYLOAD, 'seed file must declare "synthetic": true')
    for item in seed.items:
        if not all(LABEL_RE.match(label) for label in item.labels):
            return Outcome(False, Code.INVALID_PAYLOAD, f"bad label on item {item.id}")
    gate = IntentGate(audit, actor=actor, action="seed")
    created = 0
    now = util.utc_now_iso()
    conn.execute("BEGIN IMMEDIATE")
    try:
        gate.fire(detail={"items_in_file": len(seed.items), "item_ids": [i.id for i in seed.items]})
        for item in seed.items:
            cur = conn.execute(
                "INSERT OR IGNORE INTO items (id, title, description, labels_json, owner, due_date,"
                " status, version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                (
                    item.id,
                    item.title,
                    item.description,
                    util.canonical_json(sorted(set(item.labels))),
                    item.owner,
                    item.due_date.isoformat() if item.due_date else None,
                    item.status.value,
                    now,
                    now,
                ),
            )
            created += cur.rowcount
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        _abort(gate)
        raise
    gate.resolve("ok", detail={"items_created": created, "items_in_file": len(seed.items)})
    return Outcome(True, message=f"seeded {created} new item(s)", data={"created": created})


# --- review ------------------------------------------------------------------


def _diff(item: sqlite3.Row, patch: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for key, after in sorted(patch.items()):
        column = AGENT_WRITABLE_COLUMNS.get(key)
        if column is None:
            out.append({"field": key, "before": "<n/a>", "after": after, "note": "unknown field"})
            continue
        before = json.loads(item[column]) if key == "labels" else item[column]
        out.append({"field": key, "before": before, "after": after})
    return out


def review(conn: sqlite3.Connection, audit: AuditLog, draft_id: str, name: str) -> Outcome:
    actor = _actor(name)
    checked = policy.validate_draft_id(draft_id)
    if isinstance(checked, policy.Denial):
        return Outcome(False, checked.code, checked.message)
    draft = conn.execute("SELECT * FROM drafts WHERE id = ?", (checked,)).fetchone()
    if draft is None:
        audit.append(
            actor=actor, action="review", outcome="denied", code=Code.NOT_FOUND, draft_id=checked
        )
        return Outcome(False, Code.NOT_FOUND, "draft not found")
    item = conn.execute("SELECT * FROM items WHERE id = ?", (draft["item_id"],)).fetchone()
    patch = json.loads(draft["fields_json"])
    recomputed = policy.content_hash(
        draft["item_id"], draft["base_version"], patch, draft["rationale"]
    )
    report = {
        "draft_id": draft["id"],
        "item_id": draft["item_id"],
        "state": draft["state"],
        "created_by": draft["created_by"],
        "base_version": draft["base_version"],
        "draft_version": draft["draft_version"],
        "item_version_now": item["version"] if item else None,
        "stale": item is None or item["version"] != draft["base_version"],
        "content_hash": draft["content_hash"],
        "hash_intact": recomputed == draft["content_hash"],
        "rationale": draft["rationale"],
        "changes": _diff(item, patch) if item else [],
        "approve_command": (
            f"draftgate approve {draft['id']} --hash {draft['content_hash']}"
            f" --base-version {draft['base_version']}"
        ),
    }
    audit.append(
        actor=actor,
        action="review",
        outcome="ok",
        item_id=draft["item_id"],
        draft_id=draft["id"],
        detail={"content_hash": draft["content_hash"], "stale": report["stale"]},
    )
    return Outcome(True, data=report)


# --- approve / reject ---------------------------------------------------------


def _deny(
    conn: sqlite3.Connection,
    gate: IntentGate,
    *,
    code: str,
    message: str,
    draft_id: str | None,
    item_id: str | None = None,
) -> Outcome:
    if conn.in_transaction:
        conn.execute("ROLLBACK")
    gate.resolve("denied", code=code, draft_id=draft_id, item_id=item_id)
    return Outcome(False, code, message)


def approve(
    conn: sqlite3.Connection,
    audit: AuditLog,
    *,
    draft_id: str,
    content_hash: str,
    base_version: int,
    name: str,
) -> Outcome:
    """Apply a draft to its item, but only if the human-supplied hash and base version
    match the stored draft AND the item has not moved since the draft was based on it."""
    actor = _actor(name)
    did = policy.validate_draft_id(draft_id)
    if isinstance(did, policy.Denial):
        return Outcome(False, did.code, did.message)
    given_hash = policy.validate_hash(content_hash)
    if isinstance(given_hash, policy.Denial):
        return Outcome(False, given_hash.code, given_hash.message)
    given_base = policy.validate_base_version(base_version)
    if isinstance(given_base, policy.Denial):
        return Outcome(False, given_base.code, given_base.message)

    gate = IntentGate(audit, actor=actor, action="approve")

    def deny(code: str, message: str, item_id: str | None = None) -> Outcome:
        return _deny(conn, gate, code=code, message=message, draft_id=did, item_id=item_id)

    conn.execute("BEGIN IMMEDIATE")
    try:
        draft = conn.execute("SELECT * FROM drafts WHERE id = ?", (did,)).fetchone()
        if draft is None:
            return deny(Code.NOT_FOUND, "draft not found")
        item_id = str(draft["item_id"])
        if draft["state"] != DraftState.PENDING.value:
            return deny(Code.NOT_PENDING, f"draft is {draft['state']}, not pending", item_id)

        patch = json.loads(draft["fields_json"])
        recomputed = policy.content_hash(item_id, draft["base_version"], patch, draft["rationale"])
        if recomputed != draft["content_hash"]:
            return deny(
                Code.TAMPERED, "stored draft does not match its own hash; refusing", item_id
            )
        if given_hash != draft["content_hash"]:
            return deny(
                Code.HASH_MISMATCH,
                "draft changed since you reviewed it; run `draftgate review` again",
                item_id,
            )
        if given_base != draft["base_version"]:
            return deny(
                Code.BASE_VERSION_MISMATCH, "base version does not match the draft", item_id
            )

        # Defence in depth: even a tampered row can never smuggle a protected field through.
        if policy.find_forbidden_keys(patch):
            return deny(Code.FORBIDDEN_FIELD, "draft contains a protected field; refusing", item_id)
        try:
            validated = DraftFields.model_validate(patch)
        except ValidationError:
            return deny(Code.INVALID_PAYLOAD, "stored draft fields are invalid", item_id)

        item = conn.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
        if item is None or item["version"] != draft["base_version"]:
            return deny(
                Code.STALE_BASE,
                "item changed since this draft was based on it; reject it and ask for a redraft",
                item_id,
            )

        now = util.utc_now_iso()
        gate.fire(
            item_id=item_id,
            draft_id=did,
            detail={
                "content_hash": draft["content_hash"],
                "base_version": draft["base_version"],
                "new_version": draft["base_version"] + 1,
            },
        )
        sets: list[str] = []
        values: list[Any] = []
        for key, value in validated.to_patch().items():
            column = AGENT_WRITABLE_COLUMNS[
                key
            ]  # KeyError impossible: DraftFields has no other keys
            sets.append(f"{column} = ?")
            values.append(util.canonical_json(value) if key == "labels" else value)
        cur = conn.execute(
            f"UPDATE items SET {', '.join(sets)}, version = version + 1, updated_at = ?"  # noqa: S608
            " WHERE id = ? AND version = ?",
            [*values, now, item_id, draft["base_version"]],
        )
        if cur.rowcount != 1:
            return deny(Code.STALE_BASE, "item changed concurrently; nothing applied", item_id)
        conn.execute(
            "UPDATE drafts SET state = 'approved', decided_by = ?, decided_at = ?,"
            " approved_hash = ?, updated_at = ? WHERE id = ? AND state = 'pending'",
            (actor, now, draft["content_hash"], now, did),
        )
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        _abort(gate)
        raise
    gate.resolve(
        "ok",
        item_id=item_id,
        draft_id=did,
        detail={
            "content_hash": draft["content_hash"],
            "base_version": draft["base_version"],
            "new_version": draft["base_version"] + 1,
            "fields": sorted(patch),
        },
    )
    return Outcome(
        True,
        message=f"approved {did}; item {item_id} is now version {draft['base_version'] + 1}",
        data={"draft_id": did, "item_id": item_id, "new_version": draft["base_version"] + 1},
    )


def reject(
    conn: sqlite3.Connection,
    audit: AuditLog,
    *,
    draft_id: str,
    reason: str,
    name: str,
) -> Outcome:
    actor = _actor(name)
    did = policy.validate_draft_id(draft_id)
    if isinstance(did, policy.Denial):
        return Outcome(False, did.code, did.message)
    if len(reason) > 500:
        return Outcome(False, Code.INVALID_PAYLOAD, "reason must be at most 500 characters")

    gate = IntentGate(audit, actor=actor, action="reject")
    conn.execute("BEGIN IMMEDIATE")
    try:
        draft = conn.execute("SELECT * FROM drafts WHERE id = ?", (did,)).fetchone()
        if draft is None:
            return _deny(
                conn,
                gate,
                code=Code.NOT_FOUND,
                message="draft not found",
                draft_id=did,
            )
        if draft["state"] != DraftState.PENDING.value:
            return _deny(
                conn,
                gate,
                code=Code.NOT_PENDING,
                message=f"draft is {draft['state']}, not pending",
                draft_id=did,
                item_id=draft["item_id"],
            )
        now = util.utc_now_iso()
        gate.fire(
            item_id=draft["item_id"],
            draft_id=did,
            detail={"content_hash": draft["content_hash"]},
        )
        conn.execute(
            "UPDATE drafts SET state = 'rejected', decided_by = ?, decided_at = ?,"
            " decision_reason = ?, updated_at = ? WHERE id = ? AND state = 'pending'",
            (actor, now, reason, now, did),
        )
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        _abort(gate)
        raise
    gate.resolve(
        "ok",
        item_id=draft["item_id"],
        draft_id=did,
        detail={"content_hash": draft["content_hash"], "reason_chars": len(reason)},
    )
    return Outcome(True, message=f"rejected {did}", data={"draft_id": did})


def list_pending(conn: sqlite3.Connection, state: str | None = "pending") -> list[dict[str, Any]]:
    if state is None:
        rows = conn.execute("SELECT * FROM drafts ORDER BY created_at, id").fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM drafts WHERE state = ? ORDER BY created_at, id", (state,)
        ).fetchall()
    return [
        {
            "id": r["id"],
            "item_id": r["item_id"],
            "state": r["state"],
            "created_by": r["created_by"],
            "base_version": r["base_version"],
            "content_hash": r["content_hash"],
        }
        for r in rows
    ]


# --- recipients & outbox (human-managed allow-list) ---------------------------------


def add_recipient(
    conn: sqlite3.Connection,
    audit: AuditLog,
    *,
    recipient: str,
    daily_budget: int,
    name: str,
) -> Outcome:
    actor = _actor(name)
    who = policy.validate_recipient(recipient)
    if isinstance(who, policy.Denial):
        return Outcome(False, who.code, who.message)
    budget = policy.validate_daily_budget(daily_budget)
    if isinstance(budget, policy.Denial):
        return Outcome(False, budget.code, budget.message)
    gate = IntentGate(audit, actor=actor, action="recipient_add")
    conn.execute("BEGIN IMMEDIATE")
    try:
        gate.fire(detail={"recipient": who, "daily_budget": budget})
        conn.execute(
            "INSERT INTO recipients (name, daily_budget, active, created_at, created_by)"
            " VALUES (?, ?, 1, ?, ?)"
            " ON CONFLICT(name) DO UPDATE SET daily_budget = excluded.daily_budget, active = 1",
            (who, budget, util.utc_now_iso(), actor),
        )
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        _abort(gate)
        raise
    gate.resolve("ok", detail={"recipient": who, "daily_budget": budget})
    return Outcome(True, message=f"recipient {who} active, {budget} digest(s)/day")


def remove_recipient(
    conn: sqlite3.Connection, audit: AuditLog, *, recipient: str, name: str
) -> Outcome:
    actor = _actor(name)
    who = policy.validate_recipient(recipient)
    if isinstance(who, policy.Denial):
        return Outcome(False, who.code, who.message)
    gate = IntentGate(audit, actor=actor, action="recipient_remove")
    conn.execute("BEGIN IMMEDIATE")
    try:
        active = conn.execute(
            "SELECT 1 FROM recipients WHERE name = ? AND active = 1", (who,)
        ).fetchone()
        if active is None:
            conn.execute("ROLLBACK")
            gate.resolve("denied", code=Code.UNKNOWN_RECIPIENT, detail={"recipient": who})
            return Outcome(False, Code.UNKNOWN_RECIPIENT, "no such active recipient")
        gate.fire(detail={"recipient": who})
        conn.execute("UPDATE recipients SET active = 0 WHERE name = ? AND active = 1", (who,))
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        _abort(gate)
        raise
    gate.resolve("ok", detail={"recipient": who})
    return Outcome(True, message=f"recipient {who} deactivated")


def list_recipients(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM recipients ORDER BY name").fetchall()
    return [
        {"name": r["name"], "daily_budget": r["daily_budget"], "active": bool(r["active"])}
        for r in rows
    ]


def flush_outbox(
    conn: sqlite3.Connection,
    audit: AuditLog,
    settings: Settings,
    *,
    recipient: str | None,
    name: str,
) -> Outcome:
    """Send a digest for queued requests, per recipient, within each day's budget."""
    actor = _actor(name)
    if recipient is None:
        targets = [r["name"] for r in list_recipients(conn) if r["active"]]
    else:
        targets = [recipient]
    results: list[dict[str, Any]] = []
    for target in targets:
        gate = IntentGate(audit, actor=actor, action="outbox_flush")
        try:
            outcome = notifier.flush(conn, settings, actor=actor, recipient=target, gate=gate)
        except BaseException:
            _abort(gate)
            raise
        if isinstance(outcome, policy.Denial):
            gate.resolve("denied", code=outcome.code, detail={"recipient": target})
            return Outcome(False, outcome.code, outcome.message)
        gate.resolve(
            "ok",
            detail={
                "recipient": target,
                "notify_status": outcome.status.value,
                "digest_id": outcome.digest_id,
                "drafts_in_digest": outcome.drafts_in_digest,
                "queued_total": outcome.queued_total,
                "delivered": outcome.delivered,
            },
        )
        results.append(outcome.model_dump(mode="json"))
    sent = sum(1 for r in results if r["status"] == "sent")
    return Outcome(
        True,
        message=f"flushed {len(results)} recipient(s); {sent} digest(s) sent",
        data={"results": results},
    )


# --- outbox repair ----------------------------------------------------------------


def repair_outbox(
    conn: sqlite3.Connection, audit: AuditLog, settings: Settings, *, name: str
) -> Outcome:
    """Finish pending deliveries and re-add outbox lines missing for committed digests."""
    actor = _actor(name)
    report = notifier.repair_outbox(conn, settings)
    audit.append(
        actor=actor,
        action="outbox_repair",
        outcome="ok" if report.failed == 0 else "error",
        code=None if report.failed == 0 else "DELIVERY_FAILED",
        detail={
            "delivered": report.delivered,
            "rewritten": report.rewritten,
            "failed": report.failed,
        },
    )
    return Outcome(
        report.failed == 0,
        None if report.failed == 0 else "DELIVERY_FAILED",
        f"delivered {report.delivered} pending, rewrote {report.rewritten} missing,"
        f" {report.failed} failed",
        data={
            "delivered": report.delivered,
            "rewritten": report.rewritten,
            "failed": report.failed,
        },
    )


# --- audit reconciliation (crash recovery) ------------------------------------------

VERDICT_APPLIED = "applied"
VERDICT_NOT_APPLIED = "not_applied"
VERDICT_UNKNOWN = "unknown"
RECONCILE_MIN_AGE_SECONDS = 60.0


def _classify(conn: sqlite3.Connection, intent: dict[str, Any]) -> str:
    """Decide from database state whether the operation named by an intent took effect."""
    kind = intent.get("tool") or intent.get("action")
    detail = intent.get("detail") or {}
    draft_id = intent.get("draft_id")
    draft = (
        conn.execute("SELECT * FROM drafts WHERE id = ?", (draft_id,)).fetchone()
        if draft_id
        else None
    )

    def verdict(applied: bool) -> str:
        return VERDICT_APPLIED if applied else VERDICT_NOT_APPLIED

    if kind == "create_draft":
        return verdict(draft is not None)
    if kind == "revise_draft":
        return verdict(draft is not None and draft["content_hash"] == detail.get("content_hash"))
    if kind == "withdraw_draft":
        return verdict(draft is not None and draft["state"] == "withdrawn")
    if kind == "approve":
        return verdict(
            draft is not None
            and draft["state"] == "approved"
            and draft["approved_hash"] == detail.get("content_hash")
        )
    if kind == "reject":
        return verdict(draft is not None and draft["state"] == "rejected")
    if kind == "notify_approver":
        recipient, requests = detail.get("recipient"), detail.get("requests")
        if not isinstance(recipient, str) or not isinstance(requests, list):
            return VERDICT_UNKNOWN
        found = [
            conn.execute(
                "SELECT 1 FROM notify_requests WHERE recipient = ? AND draft_id = ?"
                " AND content_hash = ?",
                (recipient, pair[0], pair[1]),
            ).fetchone()
            is not None
            for pair in requests
            if isinstance(pair, list) and len(pair) == 2
        ]
        return verdict(bool(found) and all(found))
    if kind == "seed":
        ids = detail.get("item_ids")
        if not isinstance(ids, list):
            return VERDICT_UNKNOWN
        return verdict(
            all(conn.execute("SELECT 1 FROM items WHERE id = ?", (i,)).fetchone() for i in ids)
        )
    if kind == "recipient_add":
        row = conn.execute(
            "SELECT * FROM recipients WHERE name = ?", (detail.get("recipient"),)
        ).fetchone()
        return verdict(
            row is not None
            and row["active"] == 1
            and row["daily_budget"] == detail.get("daily_budget")
        )
    if kind == "recipient_remove":
        row = conn.execute(
            "SELECT * FROM recipients WHERE name = ?", (detail.get("recipient"),)
        ).fetchone()
        return verdict(row is not None and row["active"] == 0)
    if kind == "outbox_flush":
        found_digest = conn.execute(
            "SELECT 1 FROM digests WHERE recipient = ? AND created_by = ? AND created_at >= ?",
            (detail.get("recipient"), intent.get("actor"), intent.get("ts")),
        ).fetchone()
        return verdict(found_digest is not None)
    return VERDICT_UNKNOWN


def reconcile_intents(
    conn: sqlite3.Connection,
    audit: AuditLog,
    *,
    name: str,
    apply: bool,
    min_age_seconds: float = RECONCILE_MIN_AGE_SECONDS,
) -> Outcome:
    """List (and with ``apply`` close) intents that never got an outcome record.

    Run it while no server/CLI write is in flight: an intent younger than
    ``min_age_seconds`` is skipped because its operation may still be running.
    Verdicts come from the database, never from the agent.
    """
    actor = _actor(name)
    verified = verify_chain(audit.path, require_head=True)
    if not verified.ok:
        return Outcome(False, "AUDIT_BROKEN", f"audit chain invalid: {verified.error}")
    wanted = set(verified.unresolved_intents)
    now = parse_ts(util.utc_now_iso())
    rows: list[dict[str, Any]] = []
    for record in iter_records(audit.path):
        if record["seq"] not in wanted:
            continue
        ts = parse_ts(str(record["ts"]))
        too_recent = (
            not isinstance(ts, policy.Denial)
            and not isinstance(now, policy.Denial)
            and (now - ts).total_seconds() < min_age_seconds
        )
        verdict = VERDICT_UNKNOWN if too_recent else _classify(conn, record)
        row = {
            "intent_seq": record["seq"],
            "actor": record["actor"],
            "operation": record.get("tool") or record["action"],
            "verdict": "too_recent" if too_recent else verdict,
            "closed": False,
        }
        if apply and not too_recent and verdict != VERDICT_UNKNOWN:
            applied = verdict == VERDICT_APPLIED
            audit.append(
                actor=actor,
                action="reconcile",
                outcome="ok" if applied else "aborted",
                code="RECONCILED_APPLIED" if applied else "RECONCILED_NOT_APPLIED",
                item_id=record.get("item_id"),
                draft_id=record.get("draft_id"),
                intent_seq=int(record["seq"]),
                detail={
                    "verdict": verdict,
                    "original_actor": record["actor"],
                    "original_operation": row["operation"],
                },
            )
            row["closed"] = True
        rows.append(row)
    open_left = sum(1 for r in rows if not r["closed"])
    return Outcome(
        open_left == 0,
        None if open_left == 0 else "UNRESOLVED_INTENTS",
        f"{len(rows)} unresolved intent(s); {len(rows) - open_left} closed",
        data={"intents": rows},
    )
