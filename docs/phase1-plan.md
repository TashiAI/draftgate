# draftgate-mcp — Phase 1 plan

Status: Milestones 1, 2 and 3 implemented. The repository is still private; see
[pre-public-checklist.md](pre-public-checklist.md) for what must be true before that changes.
All data, fixtures, names and examples in this repo are synthetic.

## 1. What it is

`draftgate-mcp` is a small MCP server that lets an AI agent *propose* changes to
work items without ever being able to *apply* them. The agent writes **drafts**.
A human reviews each draft in a separate CLI and approves it by its SHA-256
content hash and base version. Every tool call and every human decision is
recorded in a hash-chained audit log.

Non-goals for Phase 1: authentication, multi-user roles, remote hosting, web UI,
real notification delivery, any non-synthetic data.

## 2. Locked constraints

| # | Constraint |
|---|------------|
| C1 | Python 3.11+, official `mcp` v2 (`MCPServer`), transports: `stdio` and `streamable-http` at `/mcp` |
| C2 | Strict `pydantic` models: `extra="forbid"`, `strict=True` |
| C3 | SQLite store + hash-chained JSONL audit log |
| C4 | No MCP tool or agent-reachable code path may write `owner`, `due_date` or `status` |
| C5 | `approve_draft` is a human-only CLI (`review`, `approve`, `reject`), bound to the draft's SHA-256 content hash and base version. It is never an MCP tool |
| C6 | `summarize_runs` (read-only audit/latency/denial summary) is part of Phase 1 (M2) |
| C7 | `notify_approver` is Phase 1.5: local outbox digest + per-recipient daily interruption budget (M2) |
| C8 | CI: `ruff`, `mypy`, `pytest` (unit + adversarial + YAML golden evals), audit-chain check (with external pin), `scripts/check_public_safety.py`, mutation spot-checks, dependency audit, gitleaks |
| C9 | The GitHub repo stays private until the public-safety script, secret scanning and the owner's final review all pass |

## 3. Actors and trust boundaries

| Actor | Trust | Reaches the system via |
|-------|-------|------------------------|
| Agent (LLM + its tools) | **Untrusted.** May be prompt-injected, buggy or malicious | MCP tools only (`draftgate-mcp` process) |
| Human approver | Trusted | `draftgate` CLI in their own terminal |
| Host OS user / filesystem | Trusted | n/a |
| Other local processes of the same OS user | Out of scope (see residual risks) | n/a |

Two separate entry points enforce the boundary at process level:

- `draftgate-mcp` imports only agent-side modules and never loads `human_ops` or `cli`.
- `draftgate` (human CLI) is the only code that can write the `items` table.

## 4. Threat model

| ID | Threat | Mitigation | Verified by |
|----|--------|------------|-------------|
| T1 | Agent sets `owner` / `due_date` / `status` directly or via a draft | Hard-coded `FORBIDDEN_FIELDS`; recursive, case/separator-insensitive key scan runs before schema validation; `DraftFields` has no such attributes and uses `extra="forbid"`; no tool schema exposes them | `tests/unit/test_policy.py`, `tests/adversarial/test_forbidden_writes.py` |
| T2 | Same, but through a bug or raw SQL in agent code | Agent SQLite connection uses an authorizer: `items` is read-only; `drafts` writable only on whitelisted columns; DDL, ATTACH, PRAGMA and DELETE denied | `tests/adversarial/test_db_defense.py` |
| T3 | Agent self-approves through MCP | No approve tool exists; tool set is asserted exact; DB triggers refuse `approved`/`rejected` without `decided_by` (a column the agent connection cannot write) | `test_tool_surface_is_exactly_the_locked_set`, `test_agent_cannot_self_approve_or_reject` |
| T4 | Agent code path reaches human code | Import-boundary tests (AST + fresh-interpreter `sys.modules` check); only `human_ops.py` may contain SQL writing `items` | `tests/adversarial/test_boundaries.py` |
| T5 | Review/approve race: agent edits a draft after the human reviewed it | Approval requires the full content hash from `review`; revising changes the hash; approval is refused with `HASH_MISMATCH` | `test_hash_mismatch_after_agent_revises` |
| T6 | Lost update: item changed after the draft was written | Drafts carry `base_version`; approval requires it to match both the human-supplied value and the item's current version; compare-and-swap in the `UPDATE` | `test_stale_when_another_draft_landed_first` |
| T7 | Draft row altered directly in the DB | Approval recomputes the hash from stored content (`TAMPERED`), re-runs the forbidden-key scan and schema validation at apply time | `test_tampered_row_*` |
| T8 | Prompt injection inside draft text (e.g. "set status to done") | Free text is data only. It is stored, shown in `review`, and can only ever land in `title`, `description` or `labels` | `test_instruction_text_in_a_draft_never_changes_protected_fields` |
| T9 | Audit log tampering | SHA-256 hash chain with contiguous `seq`; `draftgate audit-verify` and CI check; file mode `0600`; `flock` for concurrent writers | `tests/unit/test_audit.py` |
| T9b | Audit tail truncation (dropping the newest records leaves a valid chain) | `audit.head` sidecar rewritten on every append; `draftgate audit-pin` stores the head outside the data dir; `audit-verify --pin` proves nothing at or before it was dropped or rewritten; `audit-pin` refuses to move a pin backwards and writes atomically; `AuditLog.append` refuses (inside its lock) while the log and `audit.head` disagree, so the next write cannot overwrite the evidence; a deleted head fails verification of the live log | `tests/unit/test_audit_head.py`, `tests/unit/test_cli_audit.py` |
| T10 | Audit log leaks agent free text / PII | Records hold ids, key names, sizes and hashes only | `test_every_call_is_audited_without_free_text` |
| T11 | Draft flooding / resource exhaustion | Per-item (5) and global (200) pending-draft quotas, bounded field sizes, list limit clamp | `test_per_item_quota` |
| T12 | Network exposure of an unauthenticated HTTP server | Refuses non-loopback `--host`; DNS-rebinding protection with Host/Origin allow-list | `tests/e2e/test_transports.py` |
| T13 | Approver impersonation | Approver name is validated, recorded as `human:<name>` and bound into the audit record. Interactive confirmation unless `--yes` | `tests/unit/test_cli.py` |
| T14 | `notify_approver` used for spam or phishing | The `recipients` table is read-only to the agent connection (authorizer) and managed only by the human CLI; recipient names are validated slugs (no path tricks); digest text is a fixed template of draft ids, counts and hash prefixes (no agent text); per-recipient daily budget of digests; over-budget requests are queued and bundled; same draft+hash is announced once; at most 10 drafts per call | `tests/unit/test_notifier.py`, `tests/adversarial/test_notify.py`, `tests/adversarial/test_db_defense.py` |
| T16 | Agent write with no log record (crash or full disk between commit and log) | Two-phase audit: an fsynced `intent` record is written before the first mutation and the write is refused if that fails; the outcome record is written after commit and links back with `intent_seq`; a tool call whose outcome cannot be logged is not reported as success; intents without outcome are listed as unresolved and `audit-reconcile` closes them from database state | `tests/unit/test_two_phase.py` |
| T17 | Phantom or lost notification (crash around the outbox write) | The digest and a `pending` delivery row commit first; the outbox line is written afterwards, idempotently per `digest_id`, then the row flips to `delivered`; pending rows are retried on the next notification and by `outbox repair`, which also re-adds lines missing for delivered digests | `tests/unit/test_outbox_durability.py`, `tests/adversarial/test_durability_defense.py` |
| T18 | Secrets, PII or runtime state published with the repository, including content deleted from the tree but still in history | `check_public_safety.py` scans the tree, every blob in every ref, every path ever committed and commit identities/messages, plus private project names supplied out-of-band (never stored in the repo, not even obfuscated); databases, audit logs, outboxes, env files, keys and archives are refused by name; gitleaks runs over full history in CI | `tests/unit/test_public_safety.py` |
| T15 | `summarize_runs` leaks agent text or hides tampering | Output is counts, stable codes, ids and latencies only; the module is structurally read-only; it re-verifies the whole hash chain on every call and reports `chain_ok` | `tests/unit/test_summary.py`, `test_summary_module_never_writes` |

## 5. Tool surface

### Agent-facing MCP tools

| Tool | Kind | Purpose |
|------|------|---------|
| `list_items(limit, offset)` | read | Items with owner, due date, status, version |
| `get_item(item_id)` | read | One item. Its `version` is the `base_version` for drafting |
| `get_draft(draft_id)` | read | One draft with content hash and state |
| `list_drafts(item_id?, state?, limit)` | read | Drafts, filtered |
| `create_draft(item_id, base_version, fields, rationale)` | draft write | `fields` ⊆ {`title`, `description`, `labels`} |
| `revise_draft(draft_id, fields, rationale)` | draft write | Own pending drafts only; changes the content hash |
| `withdraw_draft(draft_id)` | draft write | Own pending drafts only |
| `summarize_runs(since?, until?, tool?)` | read | Audit summary (M2) |
| `notify_approver(recipient, draft_ids)` | outbox write | Templated digest to an allow-listed human (M2, Phase 1.5) |

All tools return one envelope: `{ok, item?, items?, draft?, drafts?, error?}`.
Denials are results with `ok=false` and a stable `error.code`
(`FORBIDDEN_FIELD`, `INVALID_PAYLOAD`, `INVALID_ID`, `NOT_FOUND`, `NOT_PENDING`,
`NOT_OWNER`, `STALE_BASE`, `QUOTA_EXCEEDED`, `UNKNOWN_RECIPIENT`, `INTERNAL`).

### Milestone 2 (implemented)

`summarize_runs(since?, until?, tool?)` is read-only. It returns, over the most recent
50 000 audit records (flagging `truncated` beyond that):

- calls, ok/denied/error counts and latency p50/p95/max per tool;
- counts by denial/error code and by actor;
- human decisions by `action:outcome`;
- the number of forbidden-field attempts;
- audit chain status (`chain_ok`, record count, head hash, first error).

`since`/`until` are ISO-8601 timestamps. It never returns free text. Its own call is
audited after the summary is computed.

`notify_approver(recipient, draft_ids)` (Phase 1.5) never touches the network. It
appends a digest line to `<home>/outbox/<recipient>/YYYY-MM-DD.jsonl` (dir `0700`,
file `0600`) and records it in SQLite.

- Recipients come from an allow-list only the human CLI can edit.
- Each recipient has a daily interruption budget of digests (default 3, 1-20, per UTC day).
- Over budget, requests are queued and returned as `deferred`. The next digest that
  fits bundles every still-valid queued request into one message. Requests whose
  draft is no longer pending, or whose content changed, are dropped.
- A given draft+content hash is announced to a recipient once (`duplicate` otherwise).
  A revision changes the hash and may be announced again.
- The text is a fixed template of draft ids, counts and hash prefixes. Agent-supplied
  text is never included.
- Results: `sent`, `deferred` or `duplicate`, with budget used/remaining and queue size.

### Human CLI (`draftgate`)

`init`, `seed FILE`, `list [--state]`, `review DRAFT [--json]`,
`approve DRAFT --hash H --base-version N [--yes]`, `reject DRAFT [--reason]`,
`audit-verify [PATH] [--pin FILE] [--strict]`, `audit-pin [--out FILE]`,
`audit-reconcile [--apply] [--min-age SECONDS]`, `recipients add|remove|list` (`--daily-budget`),
`outbox flush [--recipient]` (send queued digests within budget), `outbox show RECIPIENT [--day]`,
`outbox repair` (finish pending deliveries, re-add missing lines).

## 6. Data model (SQLite)

- `items(id, title, description, labels_json, owner, due_date, status, version, created_at, updated_at)`
  `owner`/`due_date`/`status` are written only by `seed` and never by approval.
- `drafts(id, item_id, base_version, draft_version, fields_json, rationale, content_hash, state, created_by, created_at, updated_at, decided_by, decided_at, decision_reason, approved_hash)`
  Append-only (delete trigger); decided drafts are immutable (freeze trigger).
- `recipients(name, daily_budget, active, created_at, created_by)`: human-written only.
- `notify_requests(id, recipient, draft_id, content_hash, requested_by, requested_at, state, digest_id)`:
  append-only; `state` queued -> sent | dropped. Unique per recipient+draft+hash.
- `digests(id, recipient, day, created_at, created_by, draft_count, drafts_json)`: immutable.
- `digest_delivery(digest_id, state, attempts, delivered_at)`: `pending` -> `delivered`, never reopened, never deleted.
- Schema version 3 (`PRAGMA user_version`); `draftgate init` upgrades v2 in place (existing digests count as delivered). The server refuses to start on an older DB; run `draftgate init`.
- `content_hash = sha256(canonical_json({v:1, item_id, base_version, fields, rationale}))`

## 7. Audit log

JSONL, one record per line: `seq, ts, actor, action, tool, outcome, code, item_id, draft_id, latency_ms, detail, intent_seq, prev_hash, hash`.
`hash = sha256(canonical_json(record without hash))`. `actor` is `agent:<id>` or `human:<name>`.

**Two-phase writes.** Every state-changing operation (agent writes, `notify_approver`, and the human
`seed`, `approve`, `reject`, `recipients`, `outbox flush`) appends `outcome: "intent"` right before its
first mutation. After the commit it appends the real outcome with `intent_seq` pointing at the intent.
Reads and operations denied before any mutation write a single record. An intent with no outcome
means a crash (or a full disk) happened in between: `audit-verify` warns (`--strict` fails),
`summarize_runs` reports `unresolved_intents`, and `audit-reconcile` decides applied / not applied from
the database, never from agent input, then appends a human-attributed closing record. Intents newer than
60 s are skipped because their operation may still be running.

**Pinned head.** `audit.head` (`{version, seq, hash}`, mode 0600, atomically replaced after each append)
sits beside the log. `draftgate audit-pin` verifies the chain and prints/saves the head; keep that file
where the agent and the data directory cannot write. The head may lag the log after a crash but can
never be ahead of it, so a log shorter than the head is always tampering.

## 8. Milestones

### M1 — Foundation (done)

Repo skeleton, this plan, core store, policy engine, human CLI, `MCPServer` over
stdio and streamable-http, audit chain, adversarial and unit tests, YAML golden
eval runner with initial cases, CI workflow, `scripts/check_public_safety.py`.

Exit criteria: all of C1–C5 and C8 satisfied; mutation spot-checks on the
security-critical branches are killed by tests.

### M2 — Observability and notification (done)

`summarize_runs`, `notify_approver` with local outbox, per-recipient daily budget and
bundling, `draftgate recipients` and `outbox`, schema v2 with authorizer rules and
triggers for the new tables, more adversarial and golden cases, golden audit fixture
extended.

Exit criteria: C6 and C7 satisfied; mutation spot-checks on the new invariants
(allow-list, budget, dedupe, stale-drop, recipient validation, chain status) are
killed by tests.

### M3 — Hardening and release gate (done)

Two-phase audit with `audit-reconcile`; outbox durability (DB first, idempotent delivery, schema v3,
`outbox repair`); pinned audit head and `audit-pin` / `audit-verify --pin --strict`; MIT license; public-safety
script extended to history blobs, history paths and runtime-state/credential file names; committed
`scripts/mutation_check.py` (run in CI); dependency audit and gitleaks jobs; `SECURITY.md`;
[pre-public-checklist.md](pre-public-checklist.md); README results table.

Exit criteria: the pre-public checklist section A passes; the owner decisions in section B are
the only things left before visibility can change.

## 9. Residual risks (accepted for Phase 1)

- A process running as the same OS user can edit the DB, the log, the head file and the pin directly.
  Phase 1 assumes the agent has MCP access only, not a shell on the approver's machine.
- `--yes` skips the interactive confirmation; it exists for scripted use by a human.
- The pin only protects what existed when it was taken, and only if the owner stores and refreshes it
  somewhere the agent cannot reach. The sidecar alone stops accidents, not an adversary who can edit
  the data directory.
- A hard crash between an intent and its outcome leaves an unresolved intent. It is detected and
  reconcilable, but a human has to run `audit-reconcile` (and not while a write is in flight).
- The agent connection may mark its own digest deliveries as `delivered`; `outbox repair` re-adds a
  missing line for any committed digest, so this can delay but not suppress a message.
- Budgets are per UTC day, not per local day.
- No authentication on `streamable-http`; it is loopback-only.
- Git history is scanned, not rewritten. If history is not acceptable the answer is a fresh repository.

## 10. Stealth-safety rules

- Synthetic data only: fixture files declare `"synthetic": true` (or contain the word).
- No real names, emails, phone numbers, tokens, absolute home paths, or references to
  private projects, tickets or internal tooling in code, docs, fixtures or commit messages.
- Commit identity must be a no-reply address.
- `scripts/check_public_safety.py` enforces the above locally and in CI.
