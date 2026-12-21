"""Strict pydantic models. Every model forbids unknown fields.

``DraftFields`` is the ONLY shape an agent can propose. It has no ``owner``,
``due_date`` or ``status`` attribute, and ``extra="forbid"`` rejects them if sent.
"""

from __future__ import annotations

import re
from datetime import date
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)

ITEM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
DRAFT_ID_RE = re.compile(r"^drf_[0-9a-f]{12}$")
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
RECIPIENT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class DraftState(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    WITHDRAWN = "withdrawn"


class ItemStatus(StrEnum):
    """Item workflow status. Humans-only to change (see policy.FORBIDDEN_FIELDS)."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    BLOCKED = "blocked"
    DONE = "done"


def _no_control_chars(value: str) -> str:
    if _CONTROL_RE.search(value):
        raise ValueError("control characters are not allowed")
    return value


class DraftFields(BaseModel):
    """Agent-writable fields of an item. At least one must be set."""

    model_config = STRICT

    title: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=4000)
    labels: list[str] | None = Field(default=None, max_length=10)

    @field_validator("title", "description")
    @classmethod
    def _clean_text(cls, value: str | None) -> str | None:
        return None if value is None else _no_control_chars(value)

    @field_validator("labels")
    @classmethod
    def _clean_labels(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        for label in value:
            if not LABEL_RE.match(label):
                raise ValueError("labels must match ^[a-z0-9][a-z0-9_-]{0,31}$")
        return sorted(set(value))

    @model_validator(mode="after")
    def _non_empty(self) -> DraftFields:
        if self.title is None and self.description is None and self.labels is None:
            raise ValueError("at least one of title, description, labels is required")
        return self

    def to_patch(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


class Rationale(BaseModel):
    model_config = STRICT
    text: str = Field(min_length=1, max_length=1000)

    @field_validator("text")
    @classmethod
    def _clean(cls, value: str) -> str:
        return _no_control_chars(value)


class ErrorInfo(BaseModel):
    model_config = STRICT
    code: str
    message: str
    fields: list[str] = Field(default_factory=list)


class ItemView(BaseModel):
    """Read-only projection of an item, including protected fields."""

    model_config = STRICT
    id: str
    title: str
    description: str
    labels: list[str]
    owner: str | None
    due_date: date | None
    status: ItemStatus
    version: int


class DraftView(BaseModel):
    model_config = STRICT
    id: str
    item_id: str
    base_version: int
    draft_version: int
    fields: dict[str, Any]
    rationale: str
    content_hash: str
    state: DraftState
    created_by: str
    created_at: str
    updated_at: str


class ToolStats(BaseModel):
    model_config = STRICT
    calls: int
    ok: int
    denied: int
    error: int
    latency_ms_p50: float | None
    latency_ms_p95: float | None
    latency_ms_max: float | None


class RunSummary(BaseModel):
    """Aggregates over the audit log: counts, codes, ids and latencies only, never free text."""

    model_config = STRICT
    window_start: str | None
    window_end: str | None
    records_total: int
    records_considered: int
    truncated: bool
    tool_calls: int
    by_tool: dict[str, ToolStats]
    by_code: dict[str, int]
    by_actor: dict[str, int]
    human_actions: dict[str, int]
    forbidden_field_attempts: int
    unresolved_intents: int
    chain_ok: bool
    chain_records: int
    chain_head: str
    chain_error: str | None


class NotifyStatus(StrEnum):
    SENT = "sent"
    DEFERRED = "deferred"
    DUPLICATE = "duplicate"


class NotifyView(BaseModel):
    """Result of `notify_approver`. Never echoes agent-supplied text."""

    model_config = STRICT
    status: NotifyStatus
    recipient: str
    digest_id: str | None
    drafts_in_digest: int
    newly_queued: int
    queued_total: int
    budget_limit: int
    budget_used_today: int
    budget_remaining: int
    # None: no digest was created. False: digest recorded but its outbox line is still pending
    # (a human can run `draftgate outbox repair`; it is also retried on the next notification).
    delivered: bool | None = None


class ToolResult(BaseModel):
    """Uniform envelope for every MCP tool. ``ok=False`` carries an ``error``."""

    model_config = STRICT
    ok: bool
    item: ItemView | None = None
    items: list[ItemView] | None = None
    draft: DraftView | None = None
    drafts: list[DraftView] | None = None
    summary: RunSummary | None = None
    notification: NotifyView | None = None
    error: ErrorInfo | None = None
