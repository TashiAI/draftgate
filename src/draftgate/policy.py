"""Policy engine: pure functions, no I/O.

Locked constraint: no MCP tool or agent-reachable code path may write ``owner``,
``due_date`` or ``status``. ``FORBIDDEN_FIELDS`` is a hard-coded constant: it is
not read from config, env, or the database, and nothing here can widen it.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from draftgate.models import (
    DRAFT_ID_RE,
    HASH_RE,
    ITEM_ID_RE,
    RECIPIENT_RE,
    TOOL_NAME_RE,
    DraftFields,
    Rationale,
)
from draftgate.util import canonical_json

# Canonical (normalised) names. A key is forbidden if its normal form is in here.
FORBIDDEN_FIELDS: frozenset[str] = frozenset({"owner", "due_date", "status"})

# Agent-writable item columns, mapped to their DB column. Nothing else may be patched.
AGENT_WRITABLE_COLUMNS: dict[str, str] = {
    "title": "title",
    "description": "description",
    "labels": "labels_json",
}

MAX_PENDING_PER_ITEM = 5
MAX_PENDING_TOTAL = 200
MAX_LIST_LIMIT = 100
MAX_NOTIFY_DRAFTS_PER_CALL = 10
DEFAULT_DAILY_BUDGET = 3
MAX_DAILY_BUDGET = 20
SUMMARY_RECORD_CAP = 50_000
HASH_SCHEME_VERSION = 1

_NORMALISE_RE = re.compile(r"[^a-z0-9]")
_FORBIDDEN_NORMALISED: frozenset[str] = frozenset(
    _NORMALISE_RE.sub("", n) for n in FORBIDDEN_FIELDS
)


class Code:
    """Stable machine-readable denial codes."""

    FORBIDDEN_FIELD = "FORBIDDEN_FIELD"
    INVALID_PAYLOAD = "INVALID_PAYLOAD"
    INVALID_ID = "INVALID_ID"
    NOT_FOUND = "NOT_FOUND"
    NOT_PENDING = "NOT_PENDING"
    NOT_OWNER = "NOT_OWNER"
    STALE_BASE = "STALE_BASE"
    QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
    HASH_MISMATCH = "HASH_MISMATCH"
    BASE_VERSION_MISMATCH = "BASE_VERSION_MISMATCH"
    TAMPERED = "TAMPERED"
    NOOP = "NOOP"
    UNKNOWN_RECIPIENT = "UNKNOWN_RECIPIENT"


@dataclass(frozen=True)
class Denial:
    code: str
    message: str
    fields: tuple[str, ...] = field(default_factory=tuple)


def _normalise(key: object) -> str:
    return _NORMALISE_RE.sub("", str(key).lower())


def find_forbidden_keys(value: Any, _path: str = "") -> list[str]:
    """Recursively find keys that normalise to a forbidden field.

    ``Owner``, ``due-date``, ``dueDate`` and ``STATUS`` all match. Walks nested
    dicts and lists, so a forbidden key cannot be smuggled in a sub-object.
    """
    found: list[str] = []
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{_path}.{key}" if _path else str(key)
            if _normalise(key) in _FORBIDDEN_NORMALISED:
                found.append(path)
            found.extend(find_forbidden_keys(child, path))
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            found.extend(find_forbidden_keys(child, f"{_path}[{index}]"))
    return found


def validate_fields(raw: Any) -> DraftFields | Denial:
    """Validate an agent-supplied ``fields`` payload. Forbidden keys are checked first."""
    if not isinstance(raw, dict):
        return Denial(Code.INVALID_PAYLOAD, "fields must be an object")
    forbidden = find_forbidden_keys(raw)
    if forbidden:
        return Denial(
            Code.FORBIDDEN_FIELD,
            "owner, due_date and status can only be changed by a human; remove them from the draft",
            tuple(forbidden),
        )
    try:
        return DraftFields.model_validate(raw)
    except ValidationError as exc:
        # Report location + error type only; never echo submitted values.
        problems = tuple(
            f"{'.'.join(str(p) for p in err['loc']) or 'fields'}: {err['type']}"
            for err in exc.errors()
        )
        return Denial(Code.INVALID_PAYLOAD, "invalid draft fields", problems)


def validate_rationale(raw: Any) -> str | Denial:
    if not isinstance(raw, str):
        return Denial(Code.INVALID_PAYLOAD, "rationale must be a string")
    try:
        return Rationale(text=raw).text
    except ValidationError:
        return Denial(Code.INVALID_PAYLOAD, "rationale must be 1-1000 printable characters")


def validate_item_id(raw: Any) -> str | Denial:
    if isinstance(raw, str) and ITEM_ID_RE.match(raw):
        return raw
    return Denial(Code.INVALID_ID, "invalid item_id")


def validate_draft_id(raw: Any) -> str | Denial:
    if isinstance(raw, str) and DRAFT_ID_RE.match(raw):
        return raw
    return Denial(Code.INVALID_ID, "invalid draft_id")


def validate_hash(raw: Any) -> str | Denial:
    if isinstance(raw, str) and HASH_RE.match(raw):
        return raw
    return Denial(Code.INVALID_PAYLOAD, "content hash must be 64 lowercase hex characters")


def validate_base_version(raw: Any) -> int | Denial:
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 1:
        return raw
    return Denial(Code.INVALID_PAYLOAD, "base_version must be an integer >= 1")


def content_hash(item_id: str, base_version: int, patch: dict[str, Any], rationale: str) -> str:
    """SHA-256 over the canonical draft content. Approval is bound to this value."""
    body = {
        "v": HASH_SCHEME_VERSION,
        "item_id": item_id,
        "base_version": base_version,
        "fields": patch,
        "rationale": rationale,
    }
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def check_quota(pending_for_item: int, pending_total: int) -> Denial | None:
    if pending_for_item >= MAX_PENDING_PER_ITEM:
        return Denial(
            Code.QUOTA_EXCEEDED,
            f"item already has {MAX_PENDING_PER_ITEM} pending drafts; withdraw one first",
        )
    if pending_total >= MAX_PENDING_TOTAL:
        return Denial(Code.QUOTA_EXCEEDED, "too many pending drafts overall")
    return None


def clamp_limit(raw: Any, default: int = 50) -> int:
    if isinstance(raw, int) and not isinstance(raw, bool):
        return max(1, min(raw, MAX_LIST_LIMIT))
    return default


def validate_recipient(raw: Any) -> str | Denial:
    if isinstance(raw, str) and RECIPIENT_RE.match(raw):
        return raw
    return Denial(Code.INVALID_ID, "invalid recipient")


def validate_draft_ids(raw: Any) -> list[str] | Denial:
    if not isinstance(raw, list) or not raw:
        return Denial(Code.INVALID_PAYLOAD, "draft_ids must be a non-empty list")
    if len(raw) > MAX_NOTIFY_DRAFTS_PER_CALL:
        return Denial(
            Code.INVALID_PAYLOAD,
            f"at most {MAX_NOTIFY_DRAFTS_PER_CALL} draft_ids per call",
        )
    out: list[str] = []
    for value in raw:
        checked = validate_draft_id(value)
        if isinstance(checked, Denial):
            return checked
        if checked not in out:
            out.append(checked)
    return out


def validate_tool_filter(raw: Any) -> str | Denial:
    if isinstance(raw, str) and TOOL_NAME_RE.match(raw):
        return raw
    return Denial(Code.INVALID_PAYLOAD, "invalid tool name filter")


def validate_daily_budget(raw: Any) -> int | Denial:
    if isinstance(raw, int) and not isinstance(raw, bool) and 1 <= raw <= MAX_DAILY_BUDGET:
        return raw
    return Denial(Code.INVALID_PAYLOAD, f"daily budget must be 1-{MAX_DAILY_BUDGET}")
