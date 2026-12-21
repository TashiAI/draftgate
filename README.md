# draftgate-mcp

A small MCP server where an AI agent can **propose** changes (drafts) but never **apply** them.
A human reviews each draft in a separate CLI and approves it by its SHA-256 content hash and
base version. Everything is recorded in a hash-chained, two-phase audit log.

Most agent setups try to stop bad writes with prompt instructions. `draftgate-mcp` makes forbidden
writes structurally impossible in code: the MCP server process never imports the human commit module
and has no database permission to mutate protected fields.

```text
AI Agent ──(MCP: 9 tools, drafts only)────────▶ draftgate-mcp ──▶ SQLite (drafts) + two-phase audit.jsonl
Human    ──(CLI: review + SHA-256 approve)────▶ human_ops.py  ──▶ SQLite (items)  + templated outbox
```

- Agents can draft `title`, `description`, `labels`. They can never write `owner`, `due_date` or `status`.
- Approval is a human-only CLI. It is not an MCP tool.
- Python 3.11+, official `mcp` v2 (`MCPServer`), `stdio` and `streamable-http` (`/mcp`), strict `pydantic`, SQLite.

Status: Phase 1 complete (Milestones 1-3), version 0.3.0, MIT licensed. See
[docs/phase1-plan.md](docs/phase1-plan.md) for the threat model, tool surface and milestones, and
[SECURITY.md](SECURITY.md) for the security model and vulnerability reporting. All data in this repo is synthetic.

## What is verified

Numbers below come from running the commands in [Checks](#checks) on the release commit
(Python 3.13 locally; CI also runs 3.11).

| Check | Result |
|-------|--------|
| Unit tests | 228 passed |
| Adversarial tests (forbidden writes, raw-SQL defence, import boundaries, notification abuse, durability) | 116 passed |
| YAML golden evals | 18 scenarios passed |
| End-to-end over real `stdio` and `streamable-http` | 7 passed |
| `ruff check`, `ruff format --check`, `mypy` (strict) | clean |
| Mutation spot-checks (`scripts/mutation_check.py`) | 19 of 19 mutations killed, unmutated control passes |
| Golden audit chain (`audit-verify --pin --strict`) | 12 records OK, pin matches, no unresolved intents |
| `scripts/check_public_safety.py` (tree + every blob, path, identity and message in history) | clean |
| Dependency audit (`pip-audit`, runtime dependencies) | no known vulnerabilities |
| `gitleaks` over full history | runs in CI on every push |

The mutation checks edit one security-critical line at a time in a scratch copy (drop `owner`
from the forbidden fields, skip the hash check, skip the intent record, ignore the pin, ...) and
require the tests to fail. One boundary gap was found and closed while writing them (dropping
exactly the last audit record; a later review found that the next write overwrote the head,
which is now refused and covered by two more mutations).

## What is *not* claimed

- It does not stop a process running as the approver's own OS user. Phase 1 assumes the agent
  has MCP access only.
- `streamable-http` has no authentication; it binds to loopback only.
- Notifications are a local outbox file, not email or chat; Phase 1 assumes a single outbox
  deliverer (concurrent deliverers or a mid-write crash require `draftgate outbox repair`).
- `gitleaks` runs in CI on every push alongside GitHub's native secret scanning and push protection.

## Quick start

```bash
git clone https://github.com/TashiAI/draftgate.git && cd draftgate
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

export DRAFTGATE_HOME="$PWD/.draftgate"      # default is ~/.draftgate
draftgate init
draftgate seed fixtures/seed_items.json

# agent side (stdio)
draftgate-mcp --agent-id my-agent
# or loopback HTTP at http://127.0.0.1:8765/mcp
draftgate-mcp --transport streamable-http --port 8765

# human side
draftgate list
draftgate review drf_xxxxxxxxxxxx
draftgate approve drf_xxxxxxxxxxxx --hash <hash from review> --base-version <n>
draftgate reject  drf_xxxxxxxxxxxx --reason "not needed"

# notifications (agents call notify_approver; nothing leaves this machine)
draftgate recipients add alice-approver --daily-budget 3
draftgate outbox show alice-approver
draftgate outbox flush            # send queued digests if the day's budget allows
draftgate outbox repair           # finish pending deliveries, re-add missing lines
```

## Audit log: integrity, crash recovery, pinning

Every state-changing operation writes an *intent* record before it touches the database and an
*outcome* record after the commit. If the intent cannot be logged, the operation is refused.

```bash
draftgate audit-verify                       # chain + audit.head; warns on unresolved intents
draftgate audit-verify --strict              # ...and fails on them
draftgate audit-reconcile                    # preview: what did a crash leave open?
draftgate audit-reconcile --apply            # close them, judged from database state

# tail-truncation defence: store the head somewhere the agent cannot write
draftgate audit-pin --out /safe/place/draftgate.pin
draftgate audit-verify --pin /safe/place/draftgate.pin --strict
```

## Checks

```bash
ruff check . && ruff format --check . && mypy
pytest tests/unit tests/adversarial tests/golden tests/e2e
python scripts/make_golden_audit.py && git diff --exit-code fixtures/audit
draftgate audit-verify fixtures/audit/golden.jsonl --pin fixtures/audit/golden.pin --strict
python scripts/check_public_safety.py            # add --require-private-terms for the release run
python scripts/mutation_check.py
```

## Security & Release

Security reports and threat-model boundaries: see [SECURITY.md](SECURITY.md).
Pre-release verification steps: see [docs/pre-public-checklist.md](docs/pre-public-checklist.md).

## License

[MIT](LICENSE).
