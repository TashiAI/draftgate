"""CLI: audit-pin, audit-verify --pin/--strict, audit-reconcile, outbox repair."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

from draftgate import cli
from draftgate.audit import AuditLog, IntentGate, head_path
from draftgate.config import Settings
from tests.conftest import add_recipient, outbox_lines
from tests.unit.test_cli import run


def test_pin_prints_head_and_saves_private_file(seeded: Settings, tmp_path: Path) -> None:
    code, out, _ = run(seeded, "audit-pin")
    assert code == 0 and json.loads(out)["seq"] >= 2  # seed = intent + outcome
    pin = tmp_path / "pins" / "audit.pin"
    pin.parent.mkdir()
    code, out, _ = run(seeded, "audit-pin", "--out", str(pin))
    assert code == 0 and "pinned record" in out
    assert stat.S_IMODE(pin.stat().st_mode) == 0o600
    code, out, _ = run(seeded, "audit-verify", "--pin", str(pin), "--strict")
    assert code == 0 and "pin OK" in out


def test_pin_catches_truncation_even_when_head_file_is_deleted(
    seeded: Settings, call_tool: Any, tmp_path: Path
) -> None:
    pin = tmp_path / "audit.pin"
    run(seeded, "audit-pin", "--out", str(pin))
    call_tool("get_item", item_id="itm-001")
    call_tool("get_item", item_id="itm-002")
    lines = seeded.audit_path.read_text().splitlines()
    seeded.audit_path.write_text("\n".join(lines[:1]) + "\n")  # drop everything after record 1
    head_path(seeded.audit_path).unlink()
    # deleting the sidecar does not silently disable its check on the live log...
    code, _, err = run(seeded, "audit-verify")
    assert code == cli.EXIT_AUDIT_BROKEN and "audit.head is missing" in err
    # ...and for a bare copy of the log (no sidecar) only the external pin can tell
    copy = tmp_path / "copy" / "audit.jsonl"
    copy.parent.mkdir()
    copy.write_text(seeded.audit_path.read_text())
    assert run(seeded, "audit-verify", str(copy))[0] == 0  # the chain alone is blind to this
    code, _, err = run(seeded, "audit-verify", str(copy), "--pin", str(pin))
    assert code == cli.EXIT_AUDIT_BROKEN and "truncated" in err


def test_pin_refuses_to_move_backwards_or_pin_a_broken_chain(
    seeded: Settings, call_tool: Any, tmp_path: Path
) -> None:
    call_tool("get_item", item_id="itm-001")
    pin = tmp_path / "audit.pin"
    run(seeded, "audit-pin", "--out", str(pin))
    before = pin.read_text()
    lines = seeded.audit_path.read_text().splitlines()
    seeded.audit_path.write_text("\n".join(lines[:-1]) + "\n")
    head_path(seeded.audit_path).unlink()
    code, _, err = run(seeded, "audit-pin", "--out", str(pin))
    assert code == cli.EXIT_AUDIT_BROKEN and "not pinning" in err
    assert pin.read_text() == before


def test_strict_fails_on_unresolved_intents_and_reconcile_closes_them(seeded: Settings) -> None:
    IntentGate(
        AuditLog(seeded.audit_path), actor="agent:a", action="tool_call", tool="withdraw_draft"
    ).fire(draft_id="drf_aaaaaaaaaaaa")
    code, _, err = run(seeded, "audit-verify")
    assert code == 0 and "unresolved intent" in err
    assert run(seeded, "audit-verify", "--strict")[0] == cli.EXIT_AUDIT_BROKEN
    code, out, _ = run(seeded, "audit-reconcile", "--min-age", "0")
    assert code == cli.EXIT_DENIED and "not_applied" in out  # preview only
    assert run(seeded, "audit-verify", "--strict")[0] == cli.EXIT_AUDIT_BROKEN
    code, out, _ = run(seeded, "audit-reconcile", "--apply", "--min-age", "0", "--as", "tester")
    assert code == 0 and "(closed)" in out
    assert run(seeded, "audit-verify", "--strict")[0] == 0


def test_outbox_repair_command(seeded: Settings, call_tool: Any) -> None:
    add_recipient(seeded)
    draft = call_tool(
        "create_draft", item_id="itm-001", base_version=1, fields={"title": "t"}, rationale="r"
    )["draft"]
    call_tool("notify_approver", recipient="alice-approver", draft_ids=[draft["id"]])
    for path in (seeded.outbox_dir / "alice-approver").glob("*.jsonl"):
        path.unlink()
    code, out, _ = run(seeded, "outbox", "repair", "--as", "tester")
    assert code == 0 and "rewrote 1" in out
    assert len(outbox_lines(seeded, "alice-approver")) == 1
    assert run(seeded, "audit-verify", "--strict")[0] == 0
