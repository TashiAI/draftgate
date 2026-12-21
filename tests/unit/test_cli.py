from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from draftgate import cli
from draftgate.config import Settings
from tests.conftest import SEED_FILE, item_row


class FakeTty(io.StringIO):
    def isatty(self) -> bool:
        return True


def run(settings: Settings, *argv: str, stdin: io.StringIO | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(
        ["--home", str(settings.home), *argv],
        stdin=stdin or io.StringIO(),
        stdout=out,
        stderr=err,
    )
    return code, out.getvalue(), err.getvalue()


@pytest.fixture
def drafted(seeded: Settings, call_tool: Any) -> dict[str, Any]:
    res = call_tool(
        "create_draft",
        item_id="itm-001",
        base_version=1,
        fields={"title": "CLI title"},
        rationale="because",
    )
    return dict(res["draft"])


def test_init_seed_list(tmp_path: Path) -> None:
    s = Settings(home=tmp_path / "h")
    assert run(s, "init")[0] == 0
    code, out, _ = run(s, "seed", str(SEED_FILE), "--as", "tester")
    assert code == 0 and "seeded 3" in out
    assert run(s, "list")[1] == ""


def test_audit_verify_ok_and_broken(seeded: Settings) -> None:
    assert run(seeded, "audit-verify")[0] == 0
    lines = seeded.audit_path.read_text().splitlines()
    record = json.loads(lines[0])
    record["actor"] = "human:mallory"
    lines[0] = json.dumps(record)
    seeded.audit_path.write_text("\n".join(lines) + "\n")
    code, _, err = run(seeded, "audit-verify")
    assert code == cli.EXIT_AUDIT_BROKEN and "BROKEN" in err


def test_review_shows_hash_and_command(seeded: Settings, drafted: dict[str, Any]) -> None:
    code, out, _ = run(seeded, "review", drafted["id"])
    assert code == 0
    assert drafted["content_hash"] in out and "CLI title" in out and "draftgate approve" in out
    code, out, _ = run(seeded, "review", drafted["id"], "--json")
    assert json.loads(out)["content_hash"] == drafted["content_hash"]


def test_approve_refuses_without_a_terminal(seeded: Settings, drafted: dict[str, Any]) -> None:
    code, _, err = run(
        seeded, "approve", drafted["id"], "--hash", drafted["content_hash"], "--base-version", "1"
    )
    assert code == cli.EXIT_NEEDS_HUMAN and "interactive" in err
    assert item_row(seeded, "itm-001")["version"] == 1


def test_approve_with_confirmation(seeded: Settings, drafted: dict[str, Any]) -> None:
    args = (
        "approve",
        drafted["id"],
        "--hash",
        drafted["content_hash"],
        "--base-version",
        "1",
        "--as",
        "reviewer",
    )
    assert run(seeded, *args, stdin=FakeTty("nope\n"))[0] == cli.EXIT_NEEDS_HUMAN
    assert item_row(seeded, "itm-001")["version"] == 1
    code, out, _ = run(seeded, *args, stdin=FakeTty("approve\n"))
    assert code == 0 and "now version 2" in out
    assert item_row(seeded, "itm-001")["title"] == "CLI title"


def test_approve_yes_and_wrong_hash(seeded: Settings, drafted: dict[str, Any]) -> None:
    wrong = "0" * 64
    code, _, err = run(
        seeded, "approve", drafted["id"], "--hash", wrong, "--base-version", "1", "--yes"
    )
    assert code == cli.EXIT_DENIED and "HASH_MISMATCH" in err
    code, _, _ = run(
        seeded,
        "approve",
        drafted["id"],
        "--hash",
        drafted["content_hash"],
        "--base-version",
        "1",
        "--yes",
    )
    assert code == 0


def test_reject_cli(seeded: Settings, drafted: dict[str, Any]) -> None:
    code, out, _ = run(seeded, "reject", drafted["id"], "--reason", "nope")
    assert code == 0 and "rejected" in out
    assert run(seeded, "list", "--state", "rejected")[1].startswith(drafted["id"])


def test_bad_approver_name_is_a_usage_error(seeded: Settings, drafted: dict[str, Any]) -> None:
    code, _, err = run(seeded, "reject", drafted["id"], "--as", "bad name!")
    assert code == cli.EXIT_USAGE and "approver name" in err


def test_missing_database_is_a_usage_error(tmp_path: Path) -> None:
    code, _, err = run(Settings(home=tmp_path / "none"), "list")
    assert code == cli.EXIT_USAGE and "init" in err


def test_recipients_and_outbox_cli(seeded: Settings, drafted: dict[str, Any]) -> None:
    code, out, _ = run(seeded, "recipients", "add", "alice-approver", "--daily-budget", "1")
    assert code == 0 and "1 digest(s)/day" in out
    assert run(seeded, "recipients", "list")[1] == "alice-approver  active  1/day\n"
    assert (
        run(seeded, "recipients", "add", "alice-approver", "--daily-budget", "0")[0]
        == cli.EXIT_DENIED
    )
    assert run(seeded, "recipients", "add", "Bad Name")[0] == cli.EXIT_DENIED
    assert run(seeded, "outbox", "show", "alice-approver")[1] == ""

    from draftgate.server import build_server
    from tests.conftest import call

    agent = build_server(seeded, agent_id="agent-a")
    res = call(agent, "notify_approver", recipient="alice-approver", draft_ids=[drafted["id"]])
    assert res["notification"]["status"] == "sent"
    code, out, _ = run(seeded, "outbox", "show", "alice-approver")
    assert code == 0 and drafted["id"] in out
    code, out, _ = run(seeded, "outbox", "flush")
    assert code == 0 and "flushed 1 recipient(s); 0 digest(s) sent" in out
    assert run(seeded, "outbox", "show", "alice-approver", "--day", "nope")[0] == cli.EXIT_USAGE

    assert run(seeded, "recipients", "remove", "alice-approver")[0] == 0
    assert run(seeded, "recipients", "list")[1] == "alice-approver  inactive  1/day\n"
    assert run(seeded, "recipients", "remove", "alice-approver")[0] == cli.EXIT_DENIED


def test_old_schema_makes_the_server_fail_closed(seeded: Settings) -> None:
    import sqlite3

    from draftgate import db
    from draftgate.server import build_server

    conn = sqlite3.connect(seeded.db_path)
    conn.execute("PRAGMA user_version=1")
    conn.close()
    with pytest.raises(db.SchemaError, match="draftgate init"):
        build_server(seeded)
    assert run(seeded, "init")[0] == 0
    build_server(seeded)  # healed by re-running init
