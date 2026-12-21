# Security policy

`draftgate-mcp` is a Phase 1 reference implementation of a draft-only agent workflow. Treat it
as pre-release software.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability
reporting for this repository (Security tab, "Report a vulnerability"). Include the version
(`draftgate --help` / `pip show draftgate-mcp`), the steps to reproduce, and what an attacker
gains. Reports about the invariants below are especially welcome.

## Invariants this project promises

1. No MCP tool, and no agent-reachable code path, can write an item's `owner`, `due_date` or
   `status`.
2. Approval exists only as a human CLI, bound to the draft's SHA-256 content hash and base
   version. There is no approval MCP tool.
3. Every agent write is preceded by an fsynced audit *intent* record; if the intent cannot be
   logged, the write is refused.
4. The audit log is a hash chain. Dropping its tail is detected with the `audit.head` sidecar,
   and the log refuses every further append while it and the head disagree, so a later tool call
   cannot erase the evidence. Against an adversary who can edit that whole directory, use an
   externally stored pin (`draftgate audit-pin`, `draftgate audit-verify --pin FILE`).
5. Notification digests never contain agent-supplied text and respect a human-managed
   recipient allow-list and per-recipient daily budget.

## Out of scope (Phase 1 assumptions)

- An attacker who already runs code as the approver's OS user (they can edit the database,
  the log and the pin directly).
- Authentication on the `streamable-http` transport: it binds to loopback only.
- Real notification delivery: the outbox is a local file.

See `docs/phase1-plan.md` for the full threat model and residual risks.
