"""Local-outbox notifications for the human approver (Phase 1.5).

``notify_approver`` never sends anything over a network. It appends a *digest* line to
``<home>/outbox/<recipient>/<YYYY-MM-DD>.jsonl`` and records it in SQLite.

Interruption control:
- recipients come from an allow-list only a human can edit (``recipients`` table is
  read-only to the agent connection);
- each recipient has a daily budget of digests (default 3, human-configured, UTC day);
- requests over budget are *queued* and bundled into the next digest that fits;
- a draft is announced at most once per content hash per recipient;
- digest text is a fixed template of ids, counts and hash prefixes. Agent-supplied
  text (titles, descriptions, rationales) is never copied into it.

Durability (schema v3): the digest row and a ``digest_delivery`` row (``pending``) commit
first; only then is the outbox line appended (idempotent per ``digest_id``) and the delivery
row marked ``delivered``. A crash between the two leaves a *pending* delivery that the next
notification or ``draftgate outbox repair`` completes. A message can never exist for a digest
that did not commit, and a committed digest is never silently lost.

Agent-side module: must not import ``human_ops`` or ``cli``.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from draftgate import policy, util
from draftgate.agent_ops import deny
from draftgate.audit import IntentGate, fire
from draftgate.config import Settings
from draftgate.models import DraftState, NotifyStatus, NotifyView, ToolResult
from draftgate.policy import Code, Denial

DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _today() -> str:
    return util.utc_now_iso()[:10]


def render_text(drafts: list[dict[str, Any]]) -> str:
    """Fixed template. Only ids, counts and hash prefixes are interpolated."""
    ids = ", ".join(f"{d['draft_id']} ({d['content_hash'][:12]})" for d in drafts)
    return (
        f"{len(drafts)} draft(s) await your review: {ids}. "
        "Run `draftgate list` then `draftgate review <draft_id>`."
    )


def _recipient_row(conn: sqlite3.Connection, name: str) -> sqlite3.Row | None:
    row: sqlite3.Row | None = conn.execute(
        "SELECT * FROM recipients WHERE name = ? AND active = 1", (name,)
    ).fetchone()
    return row


def _used_today(conn: sqlite3.Connection, recipient: str, day: str) -> int:
    count: int = conn.execute(
        "SELECT COUNT(*) FROM digests WHERE recipient = ? AND day = ?", (recipient, day)
    ).fetchone()[0]
    return count


def _queued_total(conn: sqlite3.Connection, recipient: str) -> int:
    count: int = conn.execute(
        "SELECT COUNT(*) FROM notify_requests WHERE recipient = ? AND state = 'queued'",
        (recipient,),
    ).fetchone()[0]
    return count


def _write_outbox_line(settings: Settings, recipient: str, day: str, line: dict[str, Any]) -> str:
    # `recipient` is validated against RECIPIENT_RE upstream, so it cannot contain separators.
    directory = settings.outbox_dir / recipient
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    settings.outbox_dir.chmod(0o700)
    directory.chmod(0o700)
    path = directory / f"{day}.jsonl"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (util.canonical_json(line) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    return str(path.relative_to(settings.home))


def _outbox_path(settings: Settings, recipient: str, day: str) -> Path:
    return settings.outbox_dir / recipient / f"{day}.jsonl"


def _line_present(path: Path, digest_id: str) -> bool:
    if not path.is_file():
        return False
    for raw in path.read_text("utf-8").splitlines():
        if not raw:
            continue
        try:
            if json.loads(raw).get("digest_id") == digest_id:
                return True
        except json.JSONDecodeError:
            continue
    return False


def _digest_line(row: sqlite3.Row) -> dict[str, Any]:
    drafts = json.loads(row["drafts_json"])
    return {
        "digest_id": row["id"],
        "ts": row["created_at"],
        "recipient": row["recipient"],
        "day": row["day"],
        "count": row["draft_count"],
        "drafts": drafts,
        "text": render_text(drafts),
    }


def _deliver_row(conn: sqlite3.Connection, settings: Settings, row: sqlite3.Row) -> bool:
    """Make sure the digest's line is in the outbox, then mark it delivered. Idempotent.

    Returns True when a line had to be (re)written.
    """
    path = _outbox_path(settings, row["recipient"], row["day"])
    wrote = False
    if not _line_present(path, row["id"]):
        _write_outbox_line(settings, row["recipient"], row["day"], _digest_line(row))
        wrote = True
    conn.execute(
        "UPDATE digest_delivery SET state = 'delivered', delivered_at = COALESCE(delivered_at, ?),"
        " attempts = attempts + 1 WHERE digest_id = ? AND state = 'pending'",
        (util.utc_now_iso(), row["id"]),
    )
    return wrote


@dataclass(frozen=True)
class DeliveryReport:
    delivered: int = 0
    failed: int = 0
    rewritten: int = 0


def deliver_pending(
    conn: sqlite3.Connection, settings: Settings, recipient: str | None = None
) -> DeliveryReport:
    """Write the outbox line for every digest whose delivery is still pending."""
    where = "WHERE dd.state = 'pending'" + (" AND d.recipient = ?" if recipient else "")
    rows = conn.execute(
        "SELECT d.* FROM digests d JOIN digest_delivery dd ON dd.digest_id = d.id "  # noqa: S608
        f"{where} ORDER BY d.rowid",
        (recipient,) if recipient else (),
    ).fetchall()
    delivered = failed = 0
    for row in rows:
        try:
            _deliver_row(conn, settings, row)
            delivered += 1
        except OSError:
            failed += 1
            conn.execute(
                "UPDATE digest_delivery SET attempts = attempts + 1 WHERE digest_id = ?",
                (row["id"],),
            )
    return DeliveryReport(delivered=delivered, failed=failed)


def repair_outbox(conn: sqlite3.Connection, settings: Settings) -> DeliveryReport:
    """Human-run: finish pending deliveries AND re-add lines missing for 'delivered' digests."""
    report = deliver_pending(conn, settings)
    rewritten = 0
    for row in conn.execute("SELECT * FROM digests ORDER BY rowid").fetchall():
        path = _outbox_path(settings, row["recipient"], row["day"])
        if not _line_present(path, row["id"]):
            _write_outbox_line(settings, row["recipient"], row["day"], _digest_line(row))
            rewritten += 1
    return DeliveryReport(report.delivered, report.failed, rewritten)


def _deliver_after_commit(
    conn: sqlite3.Connection, settings: Settings, recipient: str, digest_id: str
) -> bool:
    """Best-effort delivery after the commit. Returns whether ``digest_id`` is delivered."""
    try:
        deliver_pending(conn, settings, recipient)
        state = conn.execute(
            "SELECT state FROM digest_delivery WHERE digest_id = ?", (digest_id,)
        ).fetchone()
    except (OSError, sqlite3.Error):
        return False
    return state is not None and state["state"] == "delivered"


def _view(
    *,
    status: NotifyStatus,
    recipient: str,
    limit: int,
    used: int,
    queued: int,
    newly_queued: int,
    digest_id: str | None = None,
    in_digest: int = 0,
    delivered: bool | None = None,
) -> NotifyView:
    return NotifyView(
        status=status,
        recipient=recipient,
        digest_id=digest_id,
        drafts_in_digest=in_digest,
        newly_queued=newly_queued,
        queued_total=queued,
        budget_limit=limit,
        budget_used_today=used,
        budget_remaining=max(0, limit - used),
        delivered=delivered,
    )


def _send_digest(
    conn: sqlite3.Connection,
    *,
    recipient: str,
    actor: str,
    day: str,
) -> tuple[str, int] | None:
    """Bundle every still-valid queued request into one digest. Caller holds the DB write lock.

    Only touches SQLite; the outbox line is written after commit by ``deliver_pending``.

    Requests whose draft is no longer pending, or whose content changed since it was
    queued, are marked ``dropped`` instead of being announced.
    """
    rows = conn.execute(
        "SELECT r.id AS rid, r.draft_id, r.content_hash AS queued_hash, d.state, d.item_id,"
        " d.base_version, d.content_hash AS current_hash"
        " FROM notify_requests r JOIN drafts d ON d.id = r.draft_id"
        " WHERE r.recipient = ? AND r.state = 'queued' ORDER BY r.rowid",
        (recipient,),
    ).fetchall()
    keep: list[sqlite3.Row] = []
    for row in rows:
        valid = (
            row["state"] == DraftState.PENDING.value and row["queued_hash"] == row["current_hash"]
        )
        if valid:
            keep.append(row)
        else:
            conn.execute("UPDATE notify_requests SET state = 'dropped' WHERE id = ?", (row["rid"],))
    if not keep:
        return None

    digest_id = f"dgt_{secrets.token_hex(6)}"
    drafts = [
        {
            "draft_id": r["draft_id"],
            "item_id": r["item_id"],
            "base_version": r["base_version"],
            "content_hash": r["queued_hash"],
        }
        for r in keep
    ]
    now = util.utc_now_iso()
    conn.execute(
        "INSERT INTO digests (id, recipient, day, created_at, created_by, draft_count, drafts_json)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (digest_id, recipient, day, now, actor, len(drafts), util.canonical_json(drafts)),
    )
    for row in keep:
        conn.execute(
            "UPDATE notify_requests SET state = 'sent', digest_id = ? WHERE id = ?",
            (digest_id, row["rid"]),
        )
    conn.execute(
        "INSERT INTO digest_delivery (digest_id, state, attempts) VALUES (?, 'pending', 0)",
        (digest_id,),
    )
    return digest_id, len(drafts)


def notify(
    conn: sqlite3.Connection,
    settings: Settings,
    *,
    actor: str,
    recipient: Any,
    draft_ids: Any,
    gate: IntentGate | None = None,
) -> ToolResult:
    name = policy.validate_recipient(recipient)
    if isinstance(name, Denial):
        return deny(name)
    ids = policy.validate_draft_ids(draft_ids)
    if isinstance(ids, Denial):
        return deny(ids)

    conn.execute("BEGIN IMMEDIATE")
    try:
        person = _recipient_row(conn, name)
        if person is None:
            conn.execute("ROLLBACK")
            return deny(
                Denial(Code.UNKNOWN_RECIPIENT, "recipient is not on the approver allow-list")
            )
        limit = int(person["daily_budget"])
        day = _today()

        drafts: list[sqlite3.Row] = []
        for draft_id in ids:
            row = conn.execute("SELECT * FROM drafts WHERE id = ?", (draft_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return deny(Denial(Code.NOT_FOUND, "draft not found"))
            if row["state"] != DraftState.PENDING.value:
                conn.execute("ROLLBACK")
                return deny(Denial(Code.NOT_PENDING, f"draft is {row['state']}, not pending"))
            drafts.append(row)

        now = util.utc_now_iso()
        fresh = [
            row
            for row in drafts
            if not conn.execute(
                "SELECT 1 FROM notify_requests WHERE recipient = ? AND draft_id = ?"
                " AND content_hash = ?",
                (name, row["id"], row["content_hash"]),
            ).fetchone()
        ]
        if fresh:
            fire(
                gate,
                detail={
                    "recipient": name,
                    "requests": [[row["id"], row["content_hash"]] for row in fresh],
                },
            )
        newly_queued = 0
        for row in fresh:
            conn.execute(
                "INSERT INTO notify_requests (id, recipient, draft_id, content_hash, requested_by,"
                " requested_at, state) VALUES (?, ?, ?, ?, ?, ?, 'queued')",
                (f"ntf_{secrets.token_hex(6)}", name, row["id"], row["content_hash"], actor, now),
            )
            newly_queued += 1

        used = _used_today(conn, name, day)
        if newly_queued == 0:
            queued = _queued_total(conn, name)
            conn.execute("COMMIT")
            return ToolResult(
                ok=True,
                notification=_view(
                    status=NotifyStatus.DUPLICATE,
                    recipient=name,
                    limit=limit,
                    used=used,
                    queued=queued,
                    newly_queued=0,
                ),
            )

        sent: tuple[str, int] | None = None
        if used < limit:
            sent = _send_digest(conn, recipient=name, actor=actor, day=day)
            used = _used_today(conn, name, day)
        queued = _queued_total(conn, name)
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise

    delivered = _deliver_after_commit(conn, settings, name, sent[0]) if sent else None
    return ToolResult(
        ok=True,
        notification=_view(
            status=NotifyStatus.SENT if sent else NotifyStatus.DEFERRED,
            recipient=name,
            limit=limit,
            used=used,
            queued=queued,
            newly_queued=newly_queued,
            digest_id=sent[0] if sent else None,
            in_digest=sent[1] if sent else 0,
            delivered=delivered,
        ),
    )


def flush(
    conn: sqlite3.Connection,
    settings: Settings,
    *,
    actor: str,
    recipient: str,
    gate: IntentGate | None = None,
) -> NotifyView | Denial:
    """Send a digest for already-queued requests if the day's budget allows (human-run)."""
    name = policy.validate_recipient(recipient)
    if isinstance(name, Denial):
        return name
    conn.execute("BEGIN IMMEDIATE")
    try:
        person = _recipient_row(conn, name)
        if person is None:
            conn.execute("ROLLBACK")
            return Denial(Code.UNKNOWN_RECIPIENT, "recipient is not on the allow-list")
        limit = int(person["daily_budget"])
        day = _today()
        used = _used_today(conn, name, day)
        sent: tuple[str, int] | None = None
        if used < limit and _queued_total(conn, name):
            fire(gate, detail={"recipient": name})
            sent = _send_digest(conn, recipient=name, actor=actor, day=day)
            used = _used_today(conn, name, day)
        queued = _queued_total(conn, name)
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    delivered = _deliver_after_commit(conn, settings, name, sent[0]) if sent else None
    return _view(
        status=NotifyStatus.SENT if sent else NotifyStatus.DEFERRED,
        recipient=name,
        limit=limit,
        used=used,
        queued=queued,
        newly_queued=0,
        digest_id=sent[0] if sent else None,
        in_digest=sent[1] if sent else 0,
        delivered=delivered,
    )


def read_outbox(settings: Settings, recipient: str, day: str | None = None) -> list[dict[str, Any]]:
    """Return digest lines for a recipient (human CLI helper)."""
    name = policy.validate_recipient(recipient)
    if isinstance(name, Denial):
        raise ValueError(name.message)
    if day is not None and not DAY_RE.match(day):
        raise ValueError("day must be YYYY-MM-DD")
    directory: Path = settings.outbox_dir / name
    if not directory.is_dir():
        return []
    files = [directory / f"{day}.jsonl"] if day else sorted(directory.glob("*.jsonl"))
    lines: list[dict[str, Any]] = []
    for path in files:
        if path.is_file():
            lines.extend(json.loads(raw) for raw in path.read_text("utf-8").splitlines() if raw)
    return lines
