"""Operations reachable from MCP tools.

Rules for this module (enforced by tests/adversarial/test_boundaries.py):
- never import ``human_ops`` or ``cli``;
- never issue INSERT/UPDATE/DELETE against ``items``;
- only write ``drafts`` columns permitted by ``db.AGENT_DRAFT_UPDATE_COLUMNS``.

Every function returns a ``ToolResult``; denials are results, not exceptions.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import date
from typing import Any

from draftgate import policy, util
from draftgate.audit import IntentGate, fire
from draftgate.models import (
    DraftState,
    DraftView,
    ErrorInfo,
    ItemStatus,
    ItemView,
    ToolResult,
)
from draftgate.policy import Code, Denial


def deny(denial: Denial) -> ToolResult:
    return ToolResult(
        ok=False,
        error=ErrorInfo(code=denial.code, message=denial.message, fields=list(denial.fields)),
    )


def item_from_row(row: sqlite3.Row) -> ItemView:
    return ItemView(
        id=row["id"],
        title=row["title"],
        description=row["description"],
        labels=json.loads(row["labels_json"]),
        owner=row["owner"],
        due_date=date.fromisoformat(row["due_date"]) if row["due_date"] else None,
        status=ItemStatus(row["status"]),
        version=row["version"],
    )


def draft_from_row(row: sqlite3.Row) -> DraftView:
    return DraftView(
        id=row["id"],
        item_id=row["item_id"],
        base_version=row["base_version"],
        draft_version=row["draft_version"],
        fields=json.loads(row["fields_json"]),
        rationale=row["rationale"],
        content_hash=row["content_hash"],
        state=DraftState(row["state"]),
        created_by=row["created_by"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _get_item_row(conn: sqlite3.Connection, item_id: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        "SELECT * FROM items WHERE id = ?", (item_id,)
    ).fetchone()
    return row


def _get_draft_row(conn: sqlite3.Connection, draft_id: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        "SELECT * FROM drafts WHERE id = ?", (draft_id,)
    ).fetchone()
    return row


def _not_found(what: str) -> ToolResult:
    return deny(Denial(Code.NOT_FOUND, f"{what} not found"))


# --- reads -----------------------------------------------------------------


def list_items(conn: sqlite3.Connection, limit: Any = None, offset: Any = 0) -> ToolResult:
    lim = policy.clamp_limit(limit)
    off = offset if isinstance(offset, int) and not isinstance(offset, bool) and offset >= 0 else 0
    rows = conn.execute("SELECT * FROM items ORDER BY id LIMIT ? OFFSET ?", (lim, off)).fetchall()
    return ToolResult(ok=True, items=[item_from_row(r) for r in rows])


def get_item(conn: sqlite3.Connection, item_id: Any) -> ToolResult:
    checked = policy.validate_item_id(item_id)
    if isinstance(checked, Denial):
        return deny(checked)
    row = _get_item_row(conn, checked)
    return _not_found("item") if row is None else ToolResult(ok=True, item=item_from_row(row))


def get_draft(conn: sqlite3.Connection, draft_id: Any) -> ToolResult:
    checked = policy.validate_draft_id(draft_id)
    if isinstance(checked, Denial):
        return deny(checked)
    row = _get_draft_row(conn, checked)
    return _not_found("draft") if row is None else ToolResult(ok=True, draft=draft_from_row(row))


def list_drafts(
    conn: sqlite3.Connection,
    item_id: Any = None,
    state: Any = None,
    limit: Any = None,
) -> ToolResult:
    clauses: list[str] = []
    params: list[Any] = []
    if item_id is not None:
        checked = policy.validate_item_id(item_id)
        if isinstance(checked, Denial):
            return deny(checked)
        clauses.append("item_id = ?")
        params.append(checked)
    if state is not None:
        if not isinstance(state, str) or state not in {s.value for s in DraftState}:
            return deny(
                Denial(
                    Code.INVALID_PAYLOAD, "state must be one of pending/approved/rejected/withdrawn"
                )
            )
        clauses.append("state = ?")
        params.append(state)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(policy.clamp_limit(limit))
    # `where` is assembled only from the fixed clauses above; values are bound parameters.
    rows = conn.execute(
        f"SELECT * FROM drafts {where} ORDER BY created_at DESC, id LIMIT ?",  # noqa: S608
        params,
    ).fetchall()
    return ToolResult(ok=True, drafts=[draft_from_row(r) for r in rows])


# --- agent writes (drafts only) -------------------------------------------


def create_draft(
    conn: sqlite3.Connection,
    *,
    actor: str,
    item_id: Any,
    base_version: Any,
    fields: Any,
    rationale: Any,
    gate: IntentGate | None = None,
) -> ToolResult:
    iid = policy.validate_item_id(item_id)
    if isinstance(iid, Denial):
        return deny(iid)
    base = policy.validate_base_version(base_version)
    if isinstance(base, Denial):
        return deny(base)
    parsed = policy.validate_fields(fields)
    if isinstance(parsed, Denial):
        return deny(parsed)
    why = policy.validate_rationale(rationale)
    if isinstance(why, Denial):
        return deny(why)

    conn.execute("BEGIN IMMEDIATE")
    try:
        item = _get_item_row(conn, iid)
        if item is None:
            conn.execute("ROLLBACK")
            return _not_found("item")
        if item["version"] != base:
            conn.execute("ROLLBACK")
            return deny(
                Denial(
                    Code.STALE_BASE,
                    f"item is at version {item['version']}, not {base}; re-read it and redraft",
                )
            )
        per_item = conn.execute(
            "SELECT COUNT(*) FROM drafts WHERE item_id = ? AND state = 'pending'", (iid,)
        ).fetchone()[0]
        total = conn.execute("SELECT COUNT(*) FROM drafts WHERE state = 'pending'").fetchone()[0]
        quota = policy.check_quota(per_item, total)
        if quota is not None:
            conn.execute("ROLLBACK")
            return deny(quota)

        patch = parsed.to_patch()
        draft_id = f"drf_{secrets.token_hex(6)}"
        now = util.utc_now_iso()
        new_hash = policy.content_hash(iid, base, patch, why)
        fire(gate, item_id=iid, draft_id=draft_id, detail={"content_hash": new_hash})
        conn.execute(
            "INSERT INTO drafts (id, item_id, base_version, draft_version, fields_json, rationale,"
            " content_hash, state, created_by, created_at, updated_at)"
            " VALUES (?, ?, ?, 1, ?, ?, ?, 'pending', ?, ?, ?)",
            (
                draft_id,
                iid,
                base,
                util.canonical_json(patch),
                why,
                new_hash,
                actor,
                now,
                now,
            ),
        )
        row = _get_draft_row(conn, draft_id)
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    assert row is not None  # noqa: S101
    return ToolResult(ok=True, draft=draft_from_row(row))


def revise_draft(
    conn: sqlite3.Connection,
    *,
    actor: str,
    draft_id: Any,
    fields: Any,
    rationale: Any,
    gate: IntentGate | None = None,
) -> ToolResult:
    did = policy.validate_draft_id(draft_id)
    if isinstance(did, Denial):
        return deny(did)
    parsed = policy.validate_fields(fields)
    if isinstance(parsed, Denial):
        return deny(parsed)
    why = policy.validate_rationale(rationale)
    if isinstance(why, Denial):
        return deny(why)

    conn.execute("BEGIN IMMEDIATE")
    try:
        row = _get_draft_row(conn, did)
        if row is None:
            conn.execute("ROLLBACK")
            return _not_found("draft")
        gate_denial = _owner_and_pending(row, actor)
        if gate_denial is not None:
            conn.execute("ROLLBACK")
            return deny(gate_denial)
        patch = parsed.to_patch()
        new_hash = policy.content_hash(row["item_id"], row["base_version"], patch, why)
        fire(gate, item_id=row["item_id"], draft_id=did, detail={"content_hash": new_hash})
        conn.execute(
            "UPDATE drafts SET fields_json = ?, rationale = ?, content_hash = ?,"
            " draft_version = draft_version + 1, updated_at = ? WHERE id = ? AND state = 'pending'",
            (util.canonical_json(patch), why, new_hash, util.utc_now_iso(), did),
        )
        updated = _get_draft_row(conn, did)
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    assert updated is not None  # noqa: S101
    return ToolResult(ok=True, draft=draft_from_row(updated))


def withdraw_draft(
    conn: sqlite3.Connection, *, actor: str, draft_id: Any, gate: IntentGate | None = None
) -> ToolResult:
    did = policy.validate_draft_id(draft_id)
    if isinstance(did, Denial):
        return deny(did)
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = _get_draft_row(conn, did)
        if row is None:
            conn.execute("ROLLBACK")
            return _not_found("draft")
        gate_denial = _owner_and_pending(row, actor)
        if gate_denial is not None:
            conn.execute("ROLLBACK")
            return deny(gate_denial)
        fire(gate, item_id=row["item_id"], draft_id=did, detail={})
        conn.execute(
            "UPDATE drafts SET state = 'withdrawn', updated_at = ?"
            " WHERE id = ? AND state = 'pending'",
            (util.utc_now_iso(), did),
        )
        updated = _get_draft_row(conn, did)
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    assert updated is not None  # noqa: S101
    return ToolResult(ok=True, draft=draft_from_row(updated))


def _owner_and_pending(row: sqlite3.Row, actor: str) -> Denial | None:
    if row["created_by"] != actor:
        return Denial(Code.NOT_OWNER, "only the agent that created a draft may change it")
    if row["state"] != DraftState.PENDING.value:
        return Denial(Code.NOT_PENDING, f"draft is {row['state']}, not pending")
    return None
