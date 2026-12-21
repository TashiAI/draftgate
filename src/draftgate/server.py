"""MCPServer wiring: the agent-facing tool surface.

This module (and everything it imports) must never import ``human_ops`` or
``cli``. There is deliberately no ``approve_draft`` tool: approval exists only as
a human CLI bound to the draft's content hash and base version.
"""

from __future__ import annotations

import re
import sys
import time
from collections.abc import Callable
from typing import Any

from mcp.server import MCPServer
from mcp.types import ToolAnnotations

from draftgate import __version__, agent_ops, db, notifier, policy, summary
from draftgate.audit import AuditLog, IntentGate
from draftgate.config import Settings
from draftgate.models import (
    DRAFT_ID_RE,
    ITEM_ID_RE,
    RECIPIENT_RE,
    ErrorInfo,
    ToolResult,
)

AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

INSTRUCTIONS = (
    "Draft-only workspace. You may read items and propose, revise or withdraw DRAFTS of "
    "title, description and labels. You cannot set or change owner, due_date or status, and "
    "you cannot approve drafts: a human reviews and approves each draft by its content hash "
    "using a separate command-line tool. Read an item first and pass its current version as "
    "base_version. notify_approver queues a templated digest for an allow-listed human "
    "(limited per day; extra requests are bundled later). summarize_runs reports audit "
    "counts and latencies."
)

READ_ONLY = ToolAnnotations(
    read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
)
NOTIFY = ToolAnnotations(
    read_only_hint=False, destructive_hint=False, idempotent_hint=True, open_world_hint=False
)
DRAFT_WRITE = ToolAnnotations(
    read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=False
)


def _safe_id(value: Any, pattern: re.Pattern[str]) -> str | None:
    return value if isinstance(value, str) and pattern.match(value) else None


def build_server(settings: Settings, *, agent_id: str = "agent") -> MCPServer:
    if not AGENT_ID_RE.match(agent_id):
        raise ValueError("agent_id must match ^[a-z0-9][a-z0-9_-]{0,31}$")
    db.require_schema(settings)
    actor = f"agent:{agent_id}"
    audit = AuditLog(settings.audit_path)
    server = MCPServer("draftgate", instructions=INSTRUCTIONS, version=__version__)

    def run(
        tool: str, args: dict[str, Any], op: Callable[[Any, IntentGate], ToolResult]
    ) -> ToolResult:
        started = time.perf_counter()
        gate = IntentGate(audit, actor=actor, action="tool_call", tool=tool)
        try:
            with db.agent_connection(settings) as conn:
                result = op(conn, gate)
        except Exception as exc:  # noqa: BLE001 - tool boundary: never leak internals to the agent
            print(f"draftgate: internal error in {tool}: {type(exc).__name__}", file=sys.stderr)
            result = ToolResult(
                ok=False,
                error=ErrorInfo(code="INTERNAL", message="internal error; see server log"),
            )
        latency_ms = (time.perf_counter() - started) * 1000
        fields_arg = args.get("fields")
        detail: dict[str, Any] = {"arg_keys": sorted(args)}
        if isinstance(fields_arg, dict):
            detail["field_keys"] = sorted(str(k) for k in fields_arg)
        if result.error is not None and result.error.code == policy.Code.FORBIDDEN_FIELD:
            detail["forbidden"] = result.error.fields
        item_id = _safe_id(args.get("item_id"), ITEM_ID_RE)
        draft = result.draft
        draft_id = _safe_id(args.get("draft_id"), DRAFT_ID_RE) or (draft.id if draft else None)
        if item_id is None and draft is not None:
            item_id = draft.item_id
        if draft is not None:
            detail["content_hash"] = draft.content_hash
        recipient = _safe_id(args.get("recipient"), RECIPIENT_RE)
        if recipient is not None:
            detail["recipient"] = recipient
        note = result.notification
        if note is not None:
            detail.update(
                notify_status=note.status.value,
                digest_id=note.digest_id,
                drafts_in_digest=note.drafts_in_digest,
                newly_queued=note.newly_queued,
                queued_total=note.queued_total,
                budget_used_today=note.budget_used_today,
                delivered=note.delivered,
            )
        try:
            gate.resolve(
                "ok"
                if result.ok
                else "denied"
                if result.error and result.error.code != "INTERNAL"
                else "error",
                code=None if result.error is None else result.error.code,
                item_id=item_id,
                draft_id=draft_id,
                latency_ms=latency_ms,
                detail=detail,
            )
        except Exception as exc:  # noqa: BLE001 - fail closed: do not report success unlogged
            print(f"draftgate: audit unavailable for {tool}: {type(exc).__name__}", file=sys.stderr)
            return ToolResult(
                ok=False,
                error=ErrorInfo(code="INTERNAL", message="internal error; see server log"),
            )
        return result

    @server.tool(annotations=READ_ONLY)
    def list_items(limit: int = 50, offset: int = 0) -> ToolResult:
        """List items (read-only), including their owner, due_date, status and version."""
        return run(
            "list_items",
            {"limit": limit, "offset": offset},
            lambda c, _g: agent_ops.list_items(c, limit, offset),
        )

    @server.tool(annotations=READ_ONLY)
    def get_item(item_id: str) -> ToolResult:
        """Get one item (read-only). Use its `version` as `base_version` when drafting."""
        return run("get_item", {"item_id": item_id}, lambda c, _g: agent_ops.get_item(c, item_id))

    @server.tool(annotations=READ_ONLY)
    def get_draft(draft_id: str) -> ToolResult:
        """Get one draft with its content hash and state."""
        return run(
            "get_draft", {"draft_id": draft_id}, lambda c, _g: agent_ops.get_draft(c, draft_id)
        )

    @server.tool(annotations=READ_ONLY)
    def list_drafts(
        item_id: str | None = None, state: str | None = None, limit: int = 50
    ) -> ToolResult:
        """List drafts, optionally filtered by item_id and state.

        States: pending, approved, rejected, withdrawn.
        """
        args = {"item_id": item_id, "state": state, "limit": limit}
        return run(
            "list_drafts",
            {k: v for k, v in args.items() if v is not None},
            lambda c, _g: agent_ops.list_drafts(c, item_id, state, limit),
        )

    @server.tool(annotations=DRAFT_WRITE)
    def create_draft(
        item_id: str, base_version: int, fields: dict[str, Any], rationale: str
    ) -> ToolResult:
        """Propose a change as a DRAFT. `fields` may contain only title, description, labels.

        Owner, due date and status cannot be proposed or changed by agents. A human must
        approve the draft before anything is applied.
        """
        return run(
            "create_draft",
            {
                "item_id": item_id,
                "base_version": base_version,
                "fields": fields,
                "rationale": rationale,
            },
            lambda c, g: agent_ops.create_draft(
                c,
                actor=actor,
                item_id=item_id,
                base_version=base_version,
                fields=fields,
                rationale=rationale,
                gate=g,
            ),
        )

    @server.tool(annotations=DRAFT_WRITE)
    def revise_draft(draft_id: str, fields: dict[str, Any], rationale: str) -> ToolResult:
        """Replace the fields and rationale of your own pending draft (its content hash changes)."""
        return run(
            "revise_draft",
            {"draft_id": draft_id, "fields": fields, "rationale": rationale},
            lambda c, g: agent_ops.revise_draft(
                c, actor=actor, draft_id=draft_id, fields=fields, rationale=rationale, gate=g
            ),
        )

    @server.tool(annotations=DRAFT_WRITE)
    def withdraw_draft(draft_id: str) -> ToolResult:
        """Withdraw your own pending draft."""
        return run(
            "withdraw_draft",
            {"draft_id": draft_id},
            lambda c, g: agent_ops.withdraw_draft(c, actor=actor, draft_id=draft_id, gate=g),
        )

    @server.tool(annotations=NOTIFY)
    def notify_approver(recipient: str, draft_ids: list[str]) -> ToolResult:
        """Ask a human approver to review pending drafts (local outbox digest, no network).

        The recipient must be on the human-managed allow-list. Each recipient has a daily
        interruption budget: over budget, the request is queued and bundled into a later
        digest (status "deferred"). The message is a fixed template of draft ids and hash
        prefixes; no agent text is included.
        """
        return run(
            "notify_approver",
            {"recipient": recipient, "draft_ids": draft_ids},
            lambda c, g: notifier.notify(
                c, settings, actor=actor, recipient=recipient, draft_ids=draft_ids, gate=g
            ),
        )

    @server.tool(annotations=READ_ONLY)
    def summarize_runs(
        since: str | None = None, until: str | None = None, tool: str | None = None
    ) -> ToolResult:
        """Read-only audit summary: calls, outcomes, denial codes, latencies, chain status.

        `since`/`until` are ISO-8601 timestamps; `tool` filters to one tool. Contains counts and
        codes only, never free text.
        """
        args = {"since": since, "until": until, "tool": tool}
        return run(
            "summarize_runs",
            {k: v for k, v in args.items() if v is not None},
            lambda _c, _g: _summarize(settings, since, until, tool),
        )

    return server


def _summarize(settings: Settings, since: Any, until: Any, tool: Any) -> ToolResult:
    outcome = summary.summarize(settings.audit_path, since=since, until=until, tool=tool)
    if isinstance(outcome, policy.Denial):
        return agent_ops.deny(outcome)
    return ToolResult(ok=True, summary=outcome)
