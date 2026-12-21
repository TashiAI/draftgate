from __future__ import annotations

import json
import multiprocessing
import stat
from pathlib import Path

import pytest

from draftgate.audit import GENESIS_HASH, AuditLog, record_hash, verify_chain


def _log(tmp_path: Path, n: int = 5) -> tuple[AuditLog, Path]:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(n):
        log.append(
            actor="agent:a", action="tool_call", tool="get_item", outcome="ok", detail={"i": i}
        )
    return log, path


def test_empty_or_missing_chain_is_valid(tmp_path: Path) -> None:
    result = verify_chain(tmp_path / "nope.jsonl")
    assert result.ok and result.records == 0 and result.last_hash == GENESIS_HASH


def test_chain_links_and_verifies(tmp_path: Path) -> None:
    _, path = _log(tmp_path)
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert [r["seq"] for r in records] == [1, 2, 3, 4, 5]
    assert records[0]["prev_hash"] == GENESIS_HASH
    for prev, cur in zip(records, records[1:], strict=False):
        assert cur["prev_hash"] == prev["hash"]
    assert all(r["hash"] == record_hash(r) for r in records)
    result = verify_chain(path)
    assert result.ok and result.records == 5 and result.last_hash == records[-1]["hash"]


def test_file_is_private(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 1)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_appends_continue_after_reopen(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 2)
    AuditLog(path).append(actor="human:h", action="approve", outcome="ok")
    assert verify_chain(path).records == 3


def test_edited_record_is_detected(tmp_path: Path) -> None:
    _, path = _log(tmp_path)
    lines = path.read_text().splitlines()
    record = json.loads(lines[2])
    record["outcome"] = "denied"
    lines[2] = json.dumps(record)
    path.write_text("\n".join(lines) + "\n")
    result = verify_chain(path)
    assert not result.ok and result.line == 3 and "hash" in (result.error or "")


def test_edited_record_with_recomputed_hash_breaks_next_link(tmp_path: Path) -> None:
    _, path = _log(tmp_path)
    lines = path.read_text().splitlines()
    record = json.loads(lines[2])
    record["outcome"] = "denied"
    record["hash"] = record_hash(record)
    lines[2] = json.dumps(record)
    path.write_text("\n".join(lines) + "\n")
    result = verify_chain(path)
    assert not result.ok and result.line == 4 and "prev_hash" in (result.error or "")


def test_deleted_middle_record_is_detected(tmp_path: Path) -> None:
    _, path = _log(tmp_path)
    lines = path.read_text().splitlines()
    del lines[1]
    path.write_text("\n".join(lines) + "\n")
    assert not verify_chain(path).ok


def test_reordered_records_are_detected(tmp_path: Path) -> None:
    _, path = _log(tmp_path)
    lines = path.read_text().splitlines()
    lines[1], lines[2] = lines[2], lines[1]
    path.write_text("\n".join(lines) + "\n")
    assert not verify_chain(path).ok


def test_deleted_first_record_is_detected(tmp_path: Path) -> None:
    _, path = _log(tmp_path)
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[1:]) + "\n")
    result = verify_chain(path)
    assert not result.ok and result.line == 1


def test_partial_trailing_write_is_detected(tmp_path: Path) -> None:
    _, path = _log(tmp_path)
    with path.open("a") as handle:
        handle.write('{"seq": 6')
    assert not verify_chain(path).ok


def test_garbage_line_is_detected(tmp_path: Path) -> None:
    _, path = _log(tmp_path, 2)
    with path.open("a") as handle:
        handle.write("not json\n")
    result = verify_chain(path)
    assert not result.ok and result.line == 3


def _worker(path: str, n: int) -> None:
    log = AuditLog(Path(path))
    for i in range(n):
        log.append(actor="agent:w", action="tool_call", outcome="ok", detail={"i": i})


def test_concurrent_processes_keep_the_chain_intact(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_worker, args=(str(path), 25)) for _ in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(30)
        assert p.exitcode == 0
    result = verify_chain(path)
    assert result.ok and result.records == 100


@pytest.mark.parametrize("n", [1, 3])
def test_large_records_do_not_break_tail_reader(tmp_path: Path, n: int) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for _ in range(n):
        log.append(actor="a", action="x", outcome="ok", detail={"blob": "y" * 200_000})
    log.append(actor="a", action="x", outcome="ok")
    assert verify_chain(path).records == n + 1
