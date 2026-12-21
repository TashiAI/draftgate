"""Human-only CLI (``draftgate``): init, seed, list, review, approve, reject, recipients,
outbox, audit-verify, audit-pin, audit-reconcile.

Approval is intentionally NOT an MCP tool. It lives here, behind a command a human
runs, and is bound to the draft's SHA-256 content hash and base version.
"""

from __future__ import annotations

import argparse
import getpass
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TextIO

from draftgate import db, human_ops, notifier
from draftgate.audit import (
    AuditLog,
    AuditTamperError,
    Pin,
    atomic_write_text,
    ensure_head,
    load_pin,
    verify_chain,
)
from draftgate.config import Settings
from draftgate.util import canonical_json

EXIT_OK = 0
EXIT_DENIED = 1
EXIT_USAGE = 2
EXIT_NEEDS_HUMAN = 3
EXIT_AUDIT_BROKEN = 4


def _default_name() -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "-", getpass.getuser()).lstrip("-._") or "human"
    return cleaned[:40]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="draftgate", description="Human review CLI for draftgate-mcp."
    )
    parser.add_argument(
        "--home", default=None, help="data dir (default: $DRAFTGATE_HOME or ~/.draftgate)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create the database")

    p_seed = sub.add_parser("seed", help="load synthetic items from a JSON file")
    p_seed.add_argument("file", type=Path)
    p_seed.add_argument("--as", dest="name", default=None)

    p_list = sub.add_parser("list", help="list drafts")
    p_list.add_argument(
        "--state",
        default="pending",
        choices=["pending", "approved", "rejected", "withdrawn", "all"],
    )

    p_review = sub.add_parser("review", help="show a draft as a diff against its item")
    p_review.add_argument("draft_id")
    p_review.add_argument("--json", action="store_true", dest="as_json")
    p_review.add_argument("--as", dest="name", default=None)

    p_approve = sub.add_parser("approve", help="apply a draft (hash- and base-version-bound)")
    p_approve.add_argument("draft_id")
    p_approve.add_argument(
        "--hash", required=True, dest="content_hash", help="full SHA-256 from `review`"
    )
    p_approve.add_argument("--base-version", required=True, type=int)
    p_approve.add_argument("--as", dest="name", default=None)
    p_approve.add_argument("--yes", action="store_true", help="skip the interactive confirmation")

    p_reject = sub.add_parser("reject", help="reject a draft")
    p_reject.add_argument("draft_id")
    p_reject.add_argument("--reason", default="")
    p_reject.add_argument("--as", dest="name", default=None)

    p_rec = sub.add_parser("recipients", help="manage who agents may notify")
    rec_sub = p_rec.add_subparsers(dest="rec_command", required=True)
    p_rec_add = rec_sub.add_parser("add", help="allow-list a recipient (or update its budget)")
    p_rec_add.add_argument("recipient")
    p_rec_add.add_argument("--daily-budget", type=int, default=3, help="digests per UTC day (1-20)")
    p_rec_add.add_argument("--as", dest="name", default=None)
    p_rec_rm = rec_sub.add_parser("remove", help="deactivate a recipient")
    p_rec_rm.add_argument("recipient")
    p_rec_rm.add_argument("--as", dest="name", default=None)
    rec_sub.add_parser("list", help="list recipients")

    p_out = sub.add_parser("outbox", help="inspect or flush the local notification outbox")
    out_sub = p_out.add_subparsers(dest="out_command", required=True)
    p_flush = out_sub.add_parser("flush", help="send a digest for queued requests within budget")
    p_flush.add_argument("--recipient", default=None)
    p_flush.add_argument("--as", dest="name", default=None)
    p_show = out_sub.add_parser("show", help="print digests written for a recipient")
    p_show.add_argument("recipient")
    p_show.add_argument("--day", default=None, help="YYYY-MM-DD (default: all days)")

    p_repair = out_sub.add_parser(
        "repair", help="finish pending deliveries; re-add missing outbox lines"
    )
    p_repair.add_argument("--as", dest="name", default=None)

    p_verify = sub.add_parser("audit-verify", help="verify the audit hash chain")
    p_verify.add_argument("path", nargs="?", type=Path, default=None)
    p_verify.add_argument(
        "--pin", type=Path, default=None, help="pin file from `audit-pin`: detects tail truncation"
    )
    p_verify.add_argument(
        "--strict", action="store_true", help="also fail on intents that never got an outcome"
    )

    p_pin = sub.add_parser("audit-pin", help="print (or save) the verified audit head as a pin")
    p_pin.add_argument("--out", type=Path, default=None, help="write the pin here (mode 0600)")

    p_rec_audit = sub.add_parser(
        "audit-reconcile", help="close intents left unresolved by a crash, judged from the database"
    )
    p_rec_audit.add_argument("--apply", action="store_true", help="append outcome records")
    p_rec_audit.add_argument(
        "--min-age", type=float, default=human_ops.RECONCILE_MIN_AGE_SECONDS, help="seconds"
    )
    p_rec_audit.add_argument("--as", dest="name", default=None)
    return parser


def _print_review(report: dict[str, Any], out: TextIO) -> None:
    w = out.write
    w(f"Draft {report['draft_id']}  ({report['state']})  by {report['created_by']}\n")
    w(f"Item  {report['item_id']}  now at version {report['item_version_now']}\n")
    w(f"Based on version {report['base_version']}  (draft revision {report['draft_version']})\n")
    w(f"Content hash  {report['content_hash']}\n")
    if not report["hash_intact"]:
        w("!! WARNING: stored draft does not match its hash. Do NOT approve.\n")
    if report["stale"] and report["state"] == "pending":
        w(
            "!! STALE: the item changed since this draft was based on it; "
            "approval will be refused.\n"
        )
    w(f"Rationale: {report['rationale']}\n\nChanges:\n")
    for change in report["changes"]:
        w(f"  {change['field']}:\n    - {change['before']!r}\n    + {change['after']!r}\n")
    if report["state"] == "pending":
        w(f"\nTo approve:\n  {report['approve_command']}\n")


def _audit_pin(settings: Settings, dest: Path | None, out: TextIO, err: TextIO) -> int:
    """Verify the chain, then print/store its head. Never moves an existing pin backwards."""
    previous: Pin | None = load_pin(dest) if dest is not None and dest.exists() else None
    result = verify_chain(settings.audit_path, pin=previous, require_head=True)
    if not result.ok:
        err.write(f"audit chain BROKEN: {result.error}; not pinning\n")
        return EXIT_AUDIT_BROKEN
    body = canonical_json({"seq": result.records, "hash": result.last_hash})
    if dest is None:
        out.write(body + "\n")
        return EXIT_OK
    atomic_write_text(dest, body + "\n")
    out.write(f"pinned record {result.records} to {dest}\n")
    out.write("store this file where the agent and the audit directory cannot write\n")
    return EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    stdin = stdin or sys.stdin
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    args = _parser().parse_args(argv)
    settings = Settings.resolve(args.home)
    name = getattr(args, "name", None) or _default_name()
    audit = AuditLog(settings.audit_path)

    try:
        if args.command == "init":
            db.init_db(settings)
            out.write(f"initialised {settings.home}\n")
            if ensure_head(settings.audit_path):
                out.write("recreated audit.head for the existing audit log\n")
            return EXIT_OK

        if args.command == "audit-verify":
            path = args.path or settings.audit_path
            pin = load_pin(args.pin) if args.pin else None
            # The live log must have its head file; an explicit copy (e.g. a fixture) need not.
            result = verify_chain(path, pin=pin, require_head=args.path is None)
            if not result.ok:
                where = f" at line {result.line}" if result.line else ""
                err.write(f"audit chain BROKEN{where}: {result.error}\n")
                return EXIT_AUDIT_BROKEN
            out.write(f"audit chain OK: {result.records} record(s), head {result.last_hash}\n")
            if pin is not None:
                out.write(f"pin OK: record {pin.seq} matches\n")
            if result.unresolved_intents:
                listed = ", ".join(str(n) for n in result.unresolved_intents)
                err.write(
                    f"warning: unresolved intent(s) at seq {listed};"
                    " run `draftgate audit-reconcile`\n"
                )
                if args.strict:
                    return EXIT_AUDIT_BROKEN
            return EXIT_OK

        if args.command == "audit-pin":
            return _audit_pin(settings, args.out, out, err)

        with db.human_connection(settings) as conn:
            if args.command == "seed":
                outcome = human_ops.seed_from_file(conn, audit, args.file, name)
            elif args.command == "list":
                rows = human_ops.list_pending(conn, None if args.state == "all" else args.state)
                for row in rows:
                    out.write(
                        f"{row['id']}  {row['state']:<9} item={row['item_id']}"
                        f" base=v{row['base_version']}"
                        f" by={row['created_by']} hash={row['content_hash'][:12]}\n"
                    )
                return EXIT_OK
            elif args.command == "review":
                outcome = human_ops.review(conn, audit, args.draft_id, name)
                if outcome.ok:
                    if args.as_json:
                        out.write(
                            json.dumps(outcome.data, indent=2, sort_keys=True, default=str) + "\n"
                        )
                    else:
                        _print_review(outcome.data, out)
                    return EXIT_OK
            elif args.command == "approve":
                if not args.yes:
                    if not stdin.isatty():
                        err.write(
                            "draftgate: approval needs an interactive terminal "
                            "(or --yes if a human is scripting this)\n"
                        )
                        return EXIT_NEEDS_HUMAN
                    out.write(
                        f"Approve {args.draft_id} (hash {args.content_hash[:12]}…, "
                        f"base v{args.base_version}) as {name}? Type 'approve' to confirm: "
                    )
                    out.flush()
                    if stdin.readline().strip() != "approve":
                        err.write("draftgate: not confirmed; nothing applied\n")
                        return EXIT_NEEDS_HUMAN
                outcome = human_ops.approve(
                    conn,
                    audit,
                    draft_id=args.draft_id,
                    content_hash=args.content_hash,
                    base_version=args.base_version,
                    name=name,
                )
            elif args.command == "recipients":
                if args.rec_command == "list":
                    for rec in human_ops.list_recipients(conn):
                        state = "active" if rec["active"] else "inactive"
                        out.write(f"{rec['name']}  {state}  {rec['daily_budget']}/day\n")
                    return EXIT_OK
                if args.rec_command == "add":
                    outcome = human_ops.add_recipient(
                        conn,
                        audit,
                        recipient=args.recipient,
                        daily_budget=args.daily_budget,
                        name=name,
                    )
                else:
                    outcome = human_ops.remove_recipient(
                        conn, audit, recipient=args.recipient, name=name
                    )
            elif args.command == "outbox":
                if args.out_command == "show":
                    for line in notifier.read_outbox(settings, args.recipient, args.day):
                        out.write(f"{line['ts']}  {line['digest_id']}  {line['text']}\n")
                    return EXIT_OK
                if args.out_command == "repair":
                    outcome = human_ops.repair_outbox(conn, audit, settings, name=name)
                else:
                    outcome = human_ops.flush_outbox(
                        conn, audit, settings, recipient=args.recipient, name=name
                    )
            elif args.command == "audit-reconcile":
                outcome = human_ops.reconcile_intents(
                    conn, audit, name=name, apply=args.apply, min_age_seconds=args.min_age
                )
                for row in outcome.data.get("intents", []):
                    out.write(
                        f"intent {row['intent_seq']}  {row['operation']}  by {row['actor']}"
                        f"  -> {row['verdict']}{'  (closed)' if row['closed'] else ''}\n"
                    )
            elif args.command == "reject":
                outcome = human_ops.reject(
                    conn, audit, draft_id=args.draft_id, reason=args.reason, name=name
                )
            else:  # pragma: no cover - argparse enforces the choices
                return EXIT_USAGE
    except AuditTamperError as exc:
        err.write(f"draftgate: audit log refused the write: {exc}\n")
        return EXIT_AUDIT_BROKEN
    except (FileNotFoundError, ValueError) as exc:
        err.write(f"draftgate: {exc}\n")
        return EXIT_USAGE

    if outcome.ok:
        out.write(f"{outcome.message}\n")
        return EXIT_OK
    err.write(f"draftgate: denied [{outcome.code}] {outcome.message}\n")
    return EXIT_DENIED


if __name__ == "__main__":
    raise SystemExit(main())
