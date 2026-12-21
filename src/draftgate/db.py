"""SQLite schema and connection factories.

Defence in depth for the locked "agents never write owner/due_date/status" rule:

1. The agent connection installs a ``sqlite3`` *authorizer* that denies every write
   except the narrow rules in ``AGENT_INSERT_TABLES`` / ``AGENT_UPDATE_COLUMNS``
   (``drafts``, ``notify_requests``, ``digests``, ``digest_delivery``). ``items`` and
   ``recipients`` are physically read-only for it, so no bug in agent code can change
   protected fields or widen who may be notified.
2. Triggers make drafts append-only, freeze decided drafts, and refuse any
   ``approved``/``rejected`` transition that does not carry ``decided_by``
   (a column the agent connection cannot write).
3. Application code in ``agent_ops`` never issues SQL against ``items`` writes
   (enforced by a source-scan test).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from draftgate.config import Settings

SCHEMA_VERSION = 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    id            TEXT PRIMARY KEY,
    title         TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    labels_json   TEXT NOT NULL DEFAULT '[]',
    owner         TEXT,
    due_date      TEXT,
    status        TEXT NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open','in_progress','blocked','done')),
    version       INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drafts (
    id              TEXT PRIMARY KEY,
    item_id         TEXT NOT NULL REFERENCES items(id),
    base_version    INTEGER NOT NULL CHECK (base_version >= 1),
    draft_version   INTEGER NOT NULL DEFAULT 1 CHECK (draft_version >= 1),
    fields_json     TEXT NOT NULL,
    rationale       TEXT NOT NULL,
    content_hash    TEXT NOT NULL CHECK (length(content_hash) = 64),
    state           TEXT NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending','approved','rejected','withdrawn')),
    created_by      TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    decided_by      TEXT,
    decided_at      TEXT,
    decision_reason TEXT,
    approved_hash   TEXT
);

CREATE INDEX IF NOT EXISTS drafts_item_state ON drafts(item_id, state);

CREATE TRIGGER IF NOT EXISTS drafts_no_delete
BEFORE DELETE ON drafts
BEGIN
    SELECT RAISE(ABORT, 'drafts are append-only');
END;

CREATE TRIGGER IF NOT EXISTS drafts_freeze_decided
BEFORE UPDATE OF fields_json, rationale, content_hash, draft_version, base_version, item_id
ON drafts
WHEN OLD.state != 'pending'
BEGIN
    SELECT RAISE(ABORT, 'decided drafts are immutable');
END;

CREATE TRIGGER IF NOT EXISTS drafts_state_guard
BEFORE UPDATE OF state ON drafts
WHEN NEW.state != OLD.state
BEGIN
    SELECT RAISE(ABORT, 'only pending drafts can change state')
    WHERE OLD.state != 'pending';
    SELECT RAISE(ABORT, 'approved/rejected require decided_by')
    WHERE NEW.state IN ('approved', 'rejected') AND NEW.decided_by IS NULL;
    SELECT RAISE(ABORT, 'approved requires approved_hash equal to content_hash')
    WHERE NEW.state = 'approved'
      AND (NEW.approved_hash IS NULL OR NEW.approved_hash != NEW.content_hash);
END;

CREATE TABLE IF NOT EXISTS recipients (
    name          TEXT PRIMARY KEY,
    daily_budget  INTEGER NOT NULL DEFAULT 3 CHECK (daily_budget BETWEEN 1 AND 20),
    active        INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at    TEXT NOT NULL,
    created_by    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS digests (
    id           TEXT PRIMARY KEY,
    recipient    TEXT NOT NULL REFERENCES recipients(name),
    day          TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    draft_count  INTEGER NOT NULL CHECK (draft_count >= 1),
    drafts_json  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS digests_recipient_day ON digests(recipient, day);

CREATE TABLE IF NOT EXISTS notify_requests (
    id            TEXT PRIMARY KEY,
    recipient     TEXT NOT NULL REFERENCES recipients(name),
    draft_id      TEXT NOT NULL REFERENCES drafts(id),
    content_hash  TEXT NOT NULL CHECK (length(content_hash) = 64),
    requested_by  TEXT NOT NULL,
    requested_at  TEXT NOT NULL,
    state         TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','sent','dropped')),
    digest_id     TEXT REFERENCES digests(id),
    UNIQUE (recipient, draft_id, content_hash)
);

CREATE INDEX IF NOT EXISTS notify_requests_queue ON notify_requests(recipient, state);

CREATE TRIGGER IF NOT EXISTS digests_append_only_update
BEFORE UPDATE ON digests
BEGIN
    SELECT RAISE(ABORT, 'digests are immutable');
END;

CREATE TRIGGER IF NOT EXISTS digests_append_only_delete
BEFORE DELETE ON digests
BEGIN
    SELECT RAISE(ABORT, 'digests are immutable');
END;

CREATE TRIGGER IF NOT EXISTS notify_requests_no_delete
BEFORE DELETE ON notify_requests
BEGIN
    SELECT RAISE(ABORT, 'notify requests are append-only');
END;

CREATE TRIGGER IF NOT EXISTS notify_requests_freeze_identity
BEFORE UPDATE OF recipient, draft_id, content_hash, requested_by, requested_at
ON notify_requests
BEGIN
    SELECT RAISE(ABORT, 'notify request identity is immutable');
END;

CREATE TRIGGER IF NOT EXISTS notify_requests_state_guard
BEFORE UPDATE OF state, digest_id ON notify_requests
WHEN NEW.state != OLD.state OR NEW.digest_id IS NOT OLD.digest_id
BEGIN
    SELECT RAISE(ABORT, 'only queued requests can change state')
    WHERE OLD.state != 'queued';
    SELECT RAISE(ABORT, 'sent requires digest_id')
    WHERE NEW.state = 'sent' AND NEW.digest_id IS NULL;
    SELECT RAISE(ABORT, 'digest_id only allowed when sent')
    WHERE NEW.state != 'sent' AND NEW.digest_id IS NOT NULL;
END;

-- Outbox delivery ledger (schema v3). The digest row commits first; the outbox file line is
-- written afterwards and is idempotent per digest_id, so a crash can never leave a message
-- without a digest or lose a digest silently: pending rows are retried / repaired.
CREATE TABLE IF NOT EXISTS digest_delivery (
    digest_id     TEXT PRIMARY KEY REFERENCES digests(id),
    state         TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','delivered')),
    attempts      INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    delivered_at  TEXT
);

CREATE INDEX IF NOT EXISTS digest_delivery_state ON digest_delivery(state);

CREATE TRIGGER IF NOT EXISTS digest_delivery_no_delete
BEFORE DELETE ON digest_delivery
BEGIN
    SELECT RAISE(ABORT, 'digest deliveries are append-only');
END;

CREATE TRIGGER IF NOT EXISTS digest_delivery_identity
BEFORE UPDATE OF digest_id ON digest_delivery
BEGIN
    SELECT RAISE(ABORT, 'digest delivery identity is immutable');
END;

CREATE TRIGGER IF NOT EXISTS digest_delivery_state_guard
BEFORE UPDATE OF state, delivered_at ON digest_delivery
WHEN OLD.state = 'delivered'
 AND (NEW.state != 'delivered' OR NEW.delivered_at IS NOT OLD.delivered_at)
BEGIN
    SELECT RAISE(ABORT, 'delivered digests cannot be reopened');
END;

CREATE TRIGGER IF NOT EXISTS digest_delivery_requires_timestamp
BEFORE UPDATE OF state ON digest_delivery
WHEN NEW.state = 'delivered' AND NEW.delivered_at IS NULL
BEGIN
    SELECT RAISE(ABORT, 'delivered requires delivered_at');
END;
"""

# Columns the *agent* connection may UPDATE on `drafts`. Everything else is denied.
AGENT_DRAFT_UPDATE_COLUMNS: frozenset[str] = frozenset(
    {"fields_json", "rationale", "content_hash", "draft_version", "updated_at", "state"}
)

# Everything the agent connection may write. `items` and `recipients` are absent on purpose.
AGENT_INSERT_TABLES: frozenset[str] = frozenset(
    {"drafts", "notify_requests", "digests", "digest_delivery"}
)
AGENT_UPDATE_COLUMNS: dict[str, frozenset[str]] = {
    "drafts": AGENT_DRAFT_UPDATE_COLUMNS,
    "notify_requests": frozenset({"state", "digest_id"}),
    "digest_delivery": frozenset({"state", "attempts", "delivered_at"}),
}

_ALLOWED_READ_ACTIONS = frozenset(
    {
        sqlite3.SQLITE_READ,
        sqlite3.SQLITE_SELECT,
        sqlite3.SQLITE_FUNCTION,
        sqlite3.SQLITE_RECURSIVE,
        sqlite3.SQLITE_TRANSACTION,
        sqlite3.SQLITE_SAVEPOINT,
    }
)


def _agent_authorizer(
    action: int, arg1: str | None, arg2: str | None, _db: str | None, _source: str | None
) -> int:
    if action in _ALLOWED_READ_ACTIONS:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_INSERT and arg1 in AGENT_INSERT_TABLES:
        return sqlite3.SQLITE_OK
    if (
        action == sqlite3.SQLITE_UPDATE
        and arg1 in AGENT_UPDATE_COLUMNS
        and arg2 in AGENT_UPDATE_COLUMNS[arg1]
    ):
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def init_db(settings: Settings) -> None:
    """Create/upgrade the schema. Human-side only (CLI ``init``)."""
    settings.ensure_home()
    conn = sqlite3.connect(settings.db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        # Digests from schema v2 were written to the outbox before commit: treat as delivered.
        conn.execute(
            "INSERT OR IGNORE INTO digest_delivery (digest_id, state, attempts, delivered_at)"
            " SELECT id, 'delivered', 1, created_at FROM digests"
        )
        conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        conn.commit()
    finally:
        conn.close()
    _tighten(settings.db_path)


def _tighten(path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(str(path) + suffix)
        if candidate.exists():
            candidate.chmod(0o600)


def _open(path: Path, *, mode: str) -> sqlite3.Connection:
    if not path.exists():
        raise FileNotFoundError(f"database not found at {path}; run `draftgate init` first")
    conn = sqlite3.connect(f"file:{path}?mode={mode}", uri=True, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


@contextmanager
def agent_connection(settings: Settings) -> Iterator[sqlite3.Connection]:
    """Authorizer-locked connection: reads everything, writes only agent-permitted draft columns."""
    conn = _open(settings.db_path, mode="rw")
    conn.set_authorizer(_agent_authorizer)
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def human_connection(settings: Settings) -> Iterator[sqlite3.Connection]:
    """Unrestricted connection. Only ``human_ops`` / ``cli`` may use this."""
    conn = _open(settings.db_path, mode="rw")
    try:
        yield conn
    finally:
        conn.close()


class SchemaError(RuntimeError):
    """The database schema is older than this code expects."""


def require_schema(settings: Settings) -> None:
    """Fail fast (before serving) if the DB predates this version: run `draftgate init`."""
    conn = _open(settings.db_path, mode="ro")
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()
    if version < SCHEMA_VERSION:
        raise SchemaError(
            f"database schema v{version} is older than v{SCHEMA_VERSION}; run `draftgate init`"
        )
