"""Hash-chained, append-only JSONL audit log with two-phase writes and head pinning.

Chain
-----
Each record carries ``seq`` (1-based, contiguous), ``prev_hash`` (hash of the previous
record, or 64 zeros) and ``hash`` = SHA-256 over the canonical JSON of the record
without its own ``hash``. Editing, deleting, reordering or inserting any line breaks
verification.

Two-phase writes
----------------
A state-changing operation first appends an ``intent`` record (fsynced) and only then
mutates the database. After the commit it appends the real outcome record, which
carries ``intent_seq`` pointing at the intent. Consequences:

- a mutation can never exist without a log record (if the intent cannot be written the
  operation is refused);
- an intent with no matching outcome (crash in between) is reported as *unresolved* and
  can be reconciled against the database by a human (``draftgate audit-reconcile``).

Head pinning (tail-truncation detection)
----------------------------------------
A hash chain alone cannot notice that its *last* records were deleted. Two defences:

1. ``audit.head`` next to the log is rewritten (atomically, fsynced) on every append with
   the newest ``{seq, hash}``. A log shorter than, or inconsistent with, that head fails
   verification, and ``append`` itself *refuses to write* while the log and the head
   disagree, so the next tool call cannot paper over a truncation. This catches accidents
   and naive edits; it does not stop an adversary who can edit the whole directory.
2. ``draftgate audit-pin`` prints the head so a human can store it somewhere the agent
   and the log's own directory cannot reach; ``audit-verify --pin`` then proves nothing
   at or before that point was dropped or rewritten.

Free text from agents is never stored: only ids, key names, sizes and digests.
"""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from draftgate import util
from draftgate.util import canonical_json, sha256_hex

GENESIS_HASH = "0" * 64
HEAD_VERSION = 1
INTENT = "intent"
_TAIL_BLOCK = 65536


@dataclass(frozen=True)
class Pin:
    """An externally stored audit head: the record at ``seq`` must have this ``hash``."""

    seq: int
    hash: str


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    records: int
    last_hash: str
    error: str | None = None
    line: int | None = None
    unresolved_intents: tuple[int, ...] = ()


def head_path(path: Path) -> Path:
    return path.with_suffix(".head")


def record_hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return sha256_hex(canonical_json(body))


def parse_pin(raw: Any) -> Pin | None:
    if not isinstance(raw, dict):
        return None
    seq, digest = raw.get("seq"), raw.get("hash")
    if (
        isinstance(seq, int)
        and not isinstance(seq, bool)
        and seq >= 0
        and isinstance(digest, str)
        and len(digest) == 64
    ):
        return Pin(seq, digest)
    return None


def load_pin(path: Path) -> Pin:
    pin = parse_pin(json.loads(path.read_text(encoding="utf-8")))
    if pin is None:
        raise ValueError(f"{path} is not a valid pin file")
    return pin


def _read_last_line(fd: int) -> bytes | None:
    size = os.fstat(fd).st_size
    if size == 0:
        return None
    pos = size
    buf = b""
    while pos > 0:
        step = min(_TAIL_BLOCK, pos)
        pos -= step
        os.lseek(fd, pos, os.SEEK_SET)
        buf = os.read(fd, step) + buf
        stripped = buf.rstrip(b"\n")
        if b"\n" in stripped:
            return stripped.rsplit(b"\n", 1)[1]
    return buf.rstrip(b"\n") or None


def atomic_write_text(target: Path, text: str, mode: int = 0o600) -> None:
    """Durably replace ``target``: temp file in the same directory, fsync, chmod, rename."""
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _write_head_file(path: Path, seq: int, digest: str) -> None:
    body = canonical_json({"version": HEAD_VERSION, "seq": seq, "hash": digest})
    atomic_write_text(head_path(path), body + "\n")


def _head_problem(head: Pin | None | str, last: dict[str, Any] | None) -> str | None:
    """Why appending after ``last`` would be unsafe given the head file, or ``None``.

    A head one record behind the log is legitimate (crash between the log fsync and the head
    rename); anything else means the tail was removed, the log replaced, or the head removed.
    """
    if isinstance(head, str):
        return head
    if last is None:
        if head is None or head.seq == 0:
            return None
        return f"log is empty but the recorded head is at seq {head.seq}: log removed"
    if head is None:
        return (
            "audit.head is missing for a non-empty log; verify the log, then run "
            "`draftgate init` to recreate it"
        )
    last_seq = int(last["seq"])
    if head.seq > last_seq:
        return (
            f"log ends at seq {last_seq} but the recorded head is at seq {head.seq}: tail truncated"
        )
    if head.seq == last_seq:
        return None if head.hash == last.get("hash") else "recorded head does not match the log"
    if head.seq == last_seq - 1 and head.hash == last.get("prev_hash"):
        return None
    return "recorded head does not match the log"


class AuditTamperError(RuntimeError):
    """The log and its ``audit.head`` disagree; appending would hide the evidence."""


class AuditLog:
    """Process-safe appender (``flock``) for the audit chain."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def append(
        self,
        *,
        actor: str,
        action: str,
        outcome: str,
        tool: str | None = None,
        code: str | None = None,
        item_id: str | None = None,
        draft_id: str | None = None,
        latency_ms: float | None = None,
        detail: dict[str, Any] | None = None,
        intent_seq: int | None = None,
    ) -> dict[str, Any]:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            last = _read_last_line(fd)
            prev_record = json.loads(last) if last is not None else None
            problem = _head_problem(_read_head_file(self.path), prev_record)
            if problem is not None:
                raise AuditTamperError(problem)
            if prev_record is None:
                seq, prev = 1, GENESIS_HASH
            else:
                seq, prev = int(prev_record["seq"]) + 1, str(prev_record["hash"])
            record: dict[str, Any] = {
                "seq": seq,
                "ts": util.utc_now_iso(),
                "actor": actor,
                "action": action,
                "tool": tool,
                "outcome": outcome,
                "code": code,
                "item_id": item_id,
                "draft_id": draft_id,
                "latency_ms": None if latency_ms is None else round(latency_ms, 3),
                "detail": detail or {},
                "intent_seq": intent_seq,
                "prev_hash": prev,
            }
            record["hash"] = record_hash(record)
            os.write(fd, (canonical_json(record) + "\n").encode("utf-8"))
            os.fsync(fd)
            _write_head_file(self.path, seq, str(record["hash"]))
            return record
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


class IntentGate:
    """Writes the *intent* record exactly once, just before the first mutation.

    Operations call ``gate.fire(...)`` after validation passes and before they change
    anything. If the intent cannot be appended, the exception propagates and the
    operation is aborted: no mutation without a log record.
    """

    def __init__(
        self,
        log: AuditLog,
        *,
        actor: str,
        action: str,
        tool: str | None = None,
        item_id: str | None = None,
        draft_id: str | None = None,
    ) -> None:
        self._log = log
        self._base: dict[str, Any] = {
            "actor": actor,
            "action": action,
            "tool": tool,
            "item_id": item_id,
            "draft_id": draft_id,
        }
        self.seq: int | None = None

    def fire(
        self,
        *,
        item_id: str | None = None,
        draft_id: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> int:
        if self.seq is None:
            base = dict(self._base)
            base["item_id"] = item_id or base["item_id"]
            base["draft_id"] = draft_id or base["draft_id"]
            record = self._log.append(outcome=INTENT, detail=detail, **base)
            self.seq = int(record["seq"])
        return self.seq

    def resolve(
        self,
        outcome: str,
        *,
        code: str | None = None,
        item_id: str | None = None,
        draft_id: str | None = None,
        latency_ms: float | None = None,
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append the outcome record (linked to the intent if one was fired)."""
        base = dict(self._base)
        base["item_id"] = item_id or base["item_id"]
        base["draft_id"] = draft_id or base["draft_id"]
        return self._log.append(
            outcome=outcome,
            code=code,
            latency_ms=latency_ms,
            detail=detail,
            intent_seq=self.seq,
            **base,
        )


def fire(gate: IntentGate | None, **kwargs: Any) -> None:
    """Fire ``gate`` if there is one (lets operations run without audit in unit tests)."""
    if gate is not None:
        gate.fire(**kwargs)


def ensure_head(path: Path) -> bool:
    """Create a missing ``audit.head`` for an existing, valid log (upgrade from older versions).

    Human-run only (``draftgate init``). Returns True if a head was written. Never replaces an
    existing head and never blesses a broken chain.
    """
    if head_path(path).exists() or not path.exists() or path.stat().st_size == 0:
        return False
    result = verify_chain(path, check_head_file=False)
    if not result.ok:
        raise AuditTamperError(f"cannot recreate audit.head: chain invalid ({result.error})")
    _write_head_file(path, result.records, result.last_hash)
    return True


def iter_records(path: Path) -> Iterator[dict[str, Any]]:
    """Yield parsed records without verifying them (use :func:`verify_chain`)."""
    if not path.exists():
        return
    with path.open("r", encoding="utf-8") as handle:
        for raw in handle:
            if raw.strip():
                yield json.loads(raw)


def _read_head_file(path: Path) -> Pin | None | str:
    """Return the sidecar head, ``None`` if absent, or an error string if unreadable."""
    target = head_path(path)
    if not target.exists():
        return None
    try:
        pin = parse_pin(json.loads(target.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError):
        return "audit.head is unreadable"
    return pin if pin is not None else "audit.head is malformed"


def _check_pin(hashes: dict[int, str], count: int, pin: Pin, label: str) -> str | None:
    if pin.seq == 0:
        return None
    if pin.seq > count:
        return f"log has {count} record(s) but {label} head is at seq {pin.seq}: tail truncated"
    if hashes[pin.seq] != pin.hash:
        return f"record {pin.seq} does not match the {label} head hash: history rewritten"
    return None


def verify_chain(
    path: Path,
    *,
    pin: Pin | None = None,
    check_head_file: bool = True,
    require_head: bool = False,
) -> VerifyResult:
    """Verify contiguity, linkage and every hash, plus head-file / pin consistency.

    A missing or empty file is a valid empty chain unless a head file or pin says records
    should exist. ``require_head`` additionally fails a non-empty log whose ``audit.head`` is
    missing (deleting the sidecar must not silently disable its check). ``unresolved_intents``
    lists intents whose outcome never got logged.
    """
    prev = GENESIS_HASH
    expected_seq = 1
    count = 0
    hashes: dict[int, str] = {}
    intents: list[int] = []
    resolved: set[int] = set()

    data = path.read_bytes() if path.exists() else b""
    if data and not data.endswith(b"\n"):
        return VerifyResult(False, count, prev, "file does not end with a newline (partial write)")
    for lineno, raw in enumerate(data.splitlines(), start=1):
        try:
            record = json.loads(raw)
        except json.JSONDecodeError:
            return VerifyResult(False, count, prev, "line is not valid JSON", lineno)
        if not isinstance(record, dict):
            return VerifyResult(False, count, prev, "line is not a JSON object", lineno)
        if record.get("seq") != expected_seq:
            return VerifyResult(False, count, prev, f"expected seq {expected_seq}", lineno)
        if record.get("prev_hash") != prev:
            return VerifyResult(
                False, count, prev, "prev_hash does not match previous record", lineno
            )
        if record.get("hash") != record_hash(record):
            return VerifyResult(
                False, count, prev, "record hash mismatch (content altered)", lineno
            )
        prev = str(record["hash"])
        hashes[expected_seq] = prev
        if record.get("outcome") == INTENT:
            intents.append(expected_seq)
        elif isinstance(record.get("intent_seq"), int):
            resolved.add(record["intent_seq"])
        expected_seq += 1
        count += 1

    checks: list[tuple[Pin, str]] = []
    if check_head_file:
        head = _read_head_file(path)
        if isinstance(head, str):
            return VerifyResult(False, count, prev, head)
        if head is None and require_head and count > 0:
            return VerifyResult(False, count, prev, "audit.head is missing for a non-empty log")
        if head is not None:
            checks.append((head, "recorded"))
    if pin is not None:
        checks.append((pin, "pinned"))
    for candidate, label in checks:
        problem = _check_pin(hashes, count, candidate, label)
        if problem:
            return VerifyResult(False, count, prev, problem)

    unresolved = tuple(seq for seq in intents if seq not in resolved)
    return VerifyResult(ok=True, records=count, last_hash=prev, unresolved_intents=unresolved)
