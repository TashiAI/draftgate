"""Pinned audit head: tail truncation, history rewrite, stale heads, unresolved intents."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from draftgate.audit import (
    AuditLog,
    AuditTamperError,
    IntentGate,
    Pin,
    atomic_write_text,
    ensure_head,
    head_path,
    load_pin,
    verify_chain,
)
from draftgate.util import canonical_json


def _log(tmp_path: Path, n: int = 5) -> tuple[AuditLog, Path]:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(n):
        log.append(
            actor="agent:a", action="tool_call", tool="get_item", outcome="ok", detail={"i": i}
        )
    return log, path


def _truncate(path: Path, keep: int) -> None:
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:keep]) + "\n")


def _pin_of(path: Path) -> Pin:
    last = json.loads(path.read_text().splitlines()[-1])
    return Pin(last["seq"], last["hash"])


def test_head_file_tracks_every_append_and_is_private(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 3)
    head = json.loads(head_path(path).read_text())
    assert (head["seq"], head["hash"]) == (3, _pin_of(path).hash)
    assert stat.S_IMODE(head_path(path).stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".audit-head-")] == []


def test_truncated_tail_is_detected_by_head_file(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 5)
    _truncate(path, 3)
    result = verify_chain(path)
    assert not result.ok and "tail truncated" in str(result.error)


def test_deleting_the_whole_log_is_detected_by_head_file(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 2)
    path.unlink()
    assert not verify_chain(path).ok


def test_attacker_who_also_rewrites_the_head_is_caught_by_external_pin(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 5)
    pin = _pin_of(path)
    _truncate(path, 3)
    head_path(path).unlink()  # attacker removes the sidecar too
    assert verify_chain(path).ok  # the chain alone cannot tell...
    result = verify_chain(path, pin=pin)  # ...an external pin can
    assert not result.ok and "tail truncated" in str(result.error)


def test_pin_detects_rewritten_history_even_with_valid_chain(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 3)
    pin = _pin_of(path)
    other = tmp_path / "other" / "audit.jsonl"
    other.parent.mkdir()
    log = AuditLog(other)
    for i in range(4):
        log.append(actor="agent:evil", action="tool_call", outcome="ok", detail={"i": i})
    result = verify_chain(other, pin=pin)
    assert not result.ok and "history rewritten" in str(result.error)


def test_pin_still_valid_after_log_grows(tmp_path: Path) -> None:
    log, path = _log(tmp_path, 3)
    pin = _pin_of(path)
    log.append(actor="human:h", action="approve", outcome="ok")
    result = verify_chain(path, pin=pin)
    assert result.ok and result.records == 4


def test_head_lagging_behind_the_log_is_consistent(tmp_path: Path) -> None:
    """Crash after the log fsync but before the head rename: head is stale, not wrong."""
    _, path = _log(tmp_path, 3)
    stale = json.loads(path.read_text().splitlines()[1])
    head_path(path).write_text(
        canonical_json({"version": 1, "seq": stale["seq"], "hash": stale["hash"]}) + "\n"
    )
    assert verify_chain(path).ok


def test_wrong_head_hash_and_malformed_head_fail(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 3)
    head_path(path).write_text(canonical_json({"version": 1, "seq": 3, "hash": "f" * 64}) + "\n")
    assert not verify_chain(path).ok
    head_path(path).write_text("not json")
    assert not verify_chain(path).ok
    head_path(path).write_text(json.dumps({"seq": "three"}))
    assert not verify_chain(path).ok


def test_check_head_file_can_be_skipped(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 3)
    head_path(path).write_text("garbage")
    assert verify_chain(path, check_head_file=False).ok


def test_load_pin_rejects_garbage(tmp_path: Path) -> None:
    bad = tmp_path / "pin.json"
    bad.write_text(json.dumps({"seq": 1, "hash": "short"}))
    try:
        load_pin(bad)
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected ValueError")
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"seq": 2, "hash": "a" * 64}))
    assert load_pin(good) == Pin(2, "a" * 64)


def test_intents_are_tracked_until_resolved(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    one = IntentGate(log, actor="agent:a", action="tool_call", tool="create_draft")
    two = IntentGate(log, actor="agent:a", action="tool_call", tool="withdraw_draft")
    one.fire(draft_id="drf_000000000001")
    two.fire(draft_id="drf_000000000002")
    assert verify_chain(log.path).unresolved_intents == (1, 2)
    one.resolve("ok")
    assert verify_chain(log.path).unresolved_intents == (2,)
    two.resolve("denied", code="NOT_PENDING")
    result = verify_chain(log.path)
    assert result.ok and result.unresolved_intents == ()


def test_gate_fires_once_and_resolve_without_intent_is_plain_record(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    gate = IntentGate(log, actor="agent:a", action="tool_call", tool="get_item")
    assert gate.fire() == gate.fire() == 1
    assert len(log.path.read_text().splitlines()) == 1
    other = IntentGate(log, actor="agent:a", action="tool_call", tool="get_item")
    record = other.resolve("ok")
    assert record["intent_seq"] is None


def test_dropping_exactly_the_last_record_is_detected(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 4)
    pin = _pin_of(path)
    _truncate(path, 3)
    assert not verify_chain(path).ok  # via the head file
    head_path(path).unlink()
    assert verify_chain(path).ok
    result = verify_chain(path, pin=pin)  # via the external pin: off-by-one boundary
    assert not result.ok and "tail truncated" in str(result.error)


def test_pin_at_zero_is_trivially_satisfied(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 2)
    assert verify_chain(path, pin=Pin(0, "0" * 64)).ok


# --- append refuses while the log and its head disagree (review blocker) -------------------


def test_append_after_dropping_the_tail_is_refused_and_evidence_survives(tmp_path: Path) -> None:
    log, path = _log(tmp_path, 5)
    head_before = head_path(path).read_text()
    _truncate(path, 4)
    assert not verify_chain(path).ok
    with pytest.raises(AuditTamperError, match="tail truncated"):
        log.append(actor="agent:a", action="tool_call", tool="list_items", outcome="ok")
    assert len(path.read_text().splitlines()) == 4  # nothing was written
    assert head_path(path).read_text() == head_before  # the evidence is not overwritten
    assert not verify_chain(path).ok  # still detected, with or without an older pin


def test_append_refuses_when_the_whole_log_is_removed(tmp_path: Path) -> None:
    log, path = _log(tmp_path, 3)
    path.unlink()
    with pytest.raises(AuditTamperError, match="log removed"):
        log.append(actor="agent:a", action="tool_call", outcome="ok")


def test_append_refuses_when_the_head_does_not_match_the_log(tmp_path: Path) -> None:
    log, path = _log(tmp_path, 3)
    head_path(path).write_text(canonical_json({"version": 1, "seq": 3, "hash": "f" * 64}) + "\n")
    with pytest.raises(AuditTamperError):
        log.append(actor="agent:a", action="tool_call", outcome="ok")
    head_path(path).write_text("garbage")
    with pytest.raises(AuditTamperError):
        log.append(actor="agent:a", action="tool_call", outcome="ok")


def test_append_refuses_when_the_head_is_missing_for_a_non_empty_log(tmp_path: Path) -> None:
    log, path = _log(tmp_path, 3)
    head_path(path).unlink()
    with pytest.raises(AuditTamperError, match="missing"):
        log.append(actor="agent:a", action="tool_call", outcome="ok")
    assert (
        verify_chain(path, require_head=True).error == "audit.head is missing for a non-empty log"
    )
    assert verify_chain(path).ok  # a bare copy of a log is still verifiable


def test_append_accepts_a_head_that_lags_by_one_after_a_crash(tmp_path: Path) -> None:
    log, path = _log(tmp_path, 3)
    second = json.loads(path.read_text().splitlines()[1])
    head_path(path).write_text(
        canonical_json({"version": 1, "seq": 2, "hash": second["hash"]}) + "\n"
    )
    log.append(actor="agent:a", action="tool_call", outcome="ok")
    result = verify_chain(path, require_head=True)
    assert result.ok and result.records == 4


def test_head_two_behind_is_not_a_legitimate_lag(tmp_path: Path) -> None:
    log, path = _log(tmp_path, 4)
    first = json.loads(path.read_text().splitlines()[0])
    head_path(path).write_text(
        canonical_json({"version": 1, "seq": 1, "hash": first["hash"]}) + "\n"
    )
    with pytest.raises(AuditTamperError):
        log.append(actor="agent:a", action="tool_call", outcome="ok")


def test_a_brand_new_log_needs_no_head(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "fresh" / "audit.jsonl")
    log.append(actor="human:h", action="seed", outcome="ok")
    assert verify_chain(log.path, require_head=True).ok


def test_ensure_head_upgrades_a_legacy_log_but_never_a_broken_one(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 3)
    head_path(path).unlink()  # a log written before audit.head existed
    assert ensure_head(path) is True
    assert verify_chain(path, require_head=True).ok
    assert ensure_head(path) is False  # existing head is left alone
    head_path(path).unlink()
    lines = path.read_text().splitlines()
    lines[1] = lines[1].replace("agent:a", "agent:evil")
    path.write_text("\n".join(lines) + "\n")
    with pytest.raises(AuditTamperError):
        ensure_head(path)
    assert not head_path(path).exists()


def test_head_file_is_fsynced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    synced: list[int] = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append(fd), real(fd))[1])
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append(actor="a", action="b", outcome="ok")
    assert len(synced) == 2  # the log line and the head file


def test_atomic_write_leaves_no_temp_files_and_keeps_old_content_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "x.pin"
    atomic_write_text(target, "one\n")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600

    import os

    def boom(*_a: object, **_k: object) -> None:
        raise OSError("disk full (simulated)")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        atomic_write_text(target, "two\n")
    assert target.read_text() == "one\n"
    assert [p.name for p in tmp_path.iterdir()] == ["x.pin"]
