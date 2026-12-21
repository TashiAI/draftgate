#!/usr/bin/env python3
"""Mutation spot-checks for the security-critical branches.

Copies the repo's ``src``, ``tests``, ``fixtures`` and ``scripts`` into a scratch directory,
applies ONE small source edit at a time (e.g. delete the forbidden-field check) and runs the
relevant tests against the mutated copy. A mutation is *killed* when at least one test fails;
a *survivor* means an invariant is not actually protected by the test suite.

The real working tree is never modified. Exit code 0 = every mutation killed (and the
unmutated control passed), 1 = a survivor or a broken control.

Usage:
    python scripts/mutation_check.py            # all mutations
    python scripts/mutation_check.py -k audit   # only ids containing "audit"
    python scripts/mutation_check.py --list
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COPY_DIRS = ("src", "tests", "fixtures", "scripts")


@dataclass(frozen=True)
class Mutation:
    id: str
    invariant: str
    file: str
    old: str
    new: str
    tests: tuple[str, ...]


MUTATIONS: tuple[Mutation, ...] = (
    # --- locked rule: agents never write owner / due_date / status -------------------------
    Mutation(
        "policy-owner-allowed",
        "owner is a forbidden agent field",
        "src/draftgate/policy.py",
        'frozenset({"owner", "due_date", "status"})',
        'frozenset({"due_date", "status"})',
        ("tests/unit/test_policy.py", "tests/adversarial/test_forbidden_writes.py"),
    ),
    Mutation(
        "db-authorizer-allows-items",
        "agent SQLite connection cannot write items",
        "src/draftgate/db.py",
        '{"drafts", "notify_requests", "digests", "digest_delivery"}',
        '{"drafts", "notify_requests", "digests", "digest_delivery", "items"}',
        ("tests/adversarial/test_db_defense.py",),
    ),
    # --- approval binding ---------------------------------------------------------------
    Mutation(
        "approve-hash-not-checked",
        "approval requires the exact reviewed content hash",
        "src/draftgate/human_ops.py",
        'if given_hash != draft["content_hash"]:',
        "if False:",
        ("tests/unit/test_human_ops.py",),
    ),
    # --- two-phase audit ------------------------------------------------------------------
    Mutation(
        "agent-create-no-intent",
        "create_draft logs an intent before it mutates",
        "src/draftgate/agent_ops.py",
        'fire(gate, item_id=iid, draft_id=draft_id, detail={"content_hash": new_hash})',
        "pass",
        ("tests/unit/test_two_phase.py",),
    ),
    Mutation(
        "approve-no-intent",
        "approve logs an intent before it changes the item",
        "src/draftgate/human_ops.py",
        "        gate.fire(\n            item_id=item_id,\n            draft_id=did,",
        "        (lambda **_k: None)(\n            item_id=item_id,\n            draft_id=did,",
        ("tests/unit/test_two_phase.py",),
    ),
    Mutation(
        "server-open-on-audit-failure",
        "a write is not reported as success when its outcome cannot be logged",
        "src/draftgate/server.py",
        "except Exception as exc:  # noqa: BLE001 - fail closed",
        "except KeyboardInterrupt as exc:  # noqa: BLE001 - fail closed",
        ("tests/unit/test_two_phase.py",),
    ),
    Mutation(
        "audit-unresolved-hidden",
        "unresolved intents are reported",
        "src/draftgate/audit.py",
        "unresolved = tuple(seq for seq in intents if seq not in resolved)",
        "unresolved: tuple[int, ...] = ()",
        ("tests/unit/test_audit_head.py", "tests/unit/test_two_phase.py"),
    ),
    Mutation(
        "reconcile-inverted",
        "reconcile derives its verdict from database state",
        "src/draftgate/human_ops.py",
        'if kind == "create_draft":\n        return verdict(draft is not None)',
        'if kind == "create_draft":\n        return verdict(draft is None)',
        ("tests/unit/test_two_phase.py",),
    ),
    # --- pinned head ------------------------------------------------------------------------
    Mutation(
        "audit-pin-ignored",
        "an external pin detects tail truncation",
        "src/draftgate/audit.py",
        '    if pin is not None:\n        checks.append((pin, "pinned"))',
        '    if False:\n        checks.append((pin, "pinned"))',
        ("tests/unit/test_audit_head.py", "tests/unit/test_cli_audit.py"),
    ),
    Mutation(
        "audit-head-not-written",
        "the audit head sidecar is updated on every append",
        "src/draftgate/audit.py",
        '            _write_head_file(self.path, seq, str(record["hash"]))\n',
        "",
        ("tests/unit/test_audit_head.py",),
    ),
    Mutation(
        "audit-pin-seq-off-by-one",
        "truncation is detected even when exactly the last record is dropped",
        "src/draftgate/audit.py",
        "    if pin.seq > count:",
        "    if pin.seq > count + 1:",
        ("tests/unit/test_audit_head.py",),
    ),
    Mutation(
        "audit-append-ignores-head",
        "the next append cannot paper over a truncated tail (refuses while head and log disagree)",
        "src/draftgate/audit.py",
        "            if problem is not None:\n                raise AuditTamperError(problem)",
        "            if False:\n                raise AuditTamperError(problem)",
        ("tests/unit/test_audit_head.py",),
    ),
    Mutation(
        "audit-missing-head-tolerated",
        "deleting audit.head does not silently disable its check on the live log",
        "src/draftgate/audit.py",
        "        if head is None and require_head and count > 0:",
        "        if False:",
        ("tests/unit/test_audit_head.py", "tests/unit/test_cli_audit.py"),
    ),
    # --- outbox durability ------------------------------------------------------------------
    Mutation(
        "outbox-not-idempotent",
        "a digest line is written at most once",
        "src/draftgate/notifier.py",
        'if not _line_present(path, row["id"]):\n        _write_outbox_line',
        "if True:\n        _write_outbox_line",
        ("tests/unit/test_outbox_durability.py",),
    ),
    Mutation(
        "outbox-delivered-assumed",
        "a failed outbox write is reported as pending, never as delivered",
        "src/draftgate/notifier.py",
        'return state is not None and state["state"] == "delivered"',
        "return True",
        ("tests/unit/test_outbox_durability.py",),
    ),
    Mutation(
        "delivery-reopen-trigger-removed",
        "a delivered digest cannot be reopened",
        "src/draftgate/db.py",
        "WHEN OLD.state = 'delivered'\n AND (NEW.state",
        "WHEN 0\n AND (NEW.state",
        ("tests/adversarial/test_durability_defense.py",),
    ),
    # --- release gate -----------------------------------------------------------------------
    Mutation(
        "safety-history-blobs-skipped",
        "secrets deleted from the tree are still found in history",
        "scripts/check_public_safety.py",
        "    findings.extend(check_history_blobs(root, private))\n",
        "",
        ("tests/unit/test_public_safety.py",),
    ),
    Mutation(
        "safety-forbidden-files-skipped",
        "runtime state / credential files cannot be committed",
        "scripts/check_public_safety.py",
        "    findings.extend(check_forbidden_files(root, files))\n",
        "",
        ("tests/unit/test_public_safety.py",),
    ),
    Mutation(
        "cli-strict-ignored",
        "audit-verify --strict fails on unresolved intents",
        "src/draftgate/cli.py",
        "                if args.strict:",
        "                if False:",
        ("tests/unit/test_cli_audit.py",),
    ),
)


def _copy_tree(dest: Path) -> None:
    for name in COPY_DIRS:
        shutil.copytree(
            ROOT / name,
            dest / name,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache"),
        )
    shutil.copy(ROOT / "pyproject.toml", dest / "pyproject.toml")


def _pytest(workdir: Path, tests: tuple[str, ...]) -> tuple[bool, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(workdir / "src"), str(workdir)])
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *tests],
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0, (proc.stdout + proc.stderr).strip().splitlines()[-1:][0]


def _imports_from(workdir: Path) -> bool:
    """Guard: the scratch copy (not the editable install) must be what the tests import."""
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(workdir / "src"), str(workdir)])
    code = "import draftgate, sys; print(draftgate.__file__)"
    out = subprocess.run(
        [sys.executable, "-c", code],
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return out.stdout.strip().startswith(str(workdir))


def run_mutation(mutation: Mutation) -> tuple[bool, str]:
    """Return (killed, detail)."""
    with tempfile.TemporaryDirectory(prefix="dg-mutation-") as tmp:
        work = Path(tmp)
        _copy_tree(work)
        target = work / mutation.file
        text = target.read_text(encoding="utf-8")
        if text.count(mutation.old) != 1:
            return False, f"pattern matched {text.count(mutation.old)} time(s); fix the mutation"
        target.write_text(text.replace(mutation.old, mutation.new), encoding="utf-8")
        passed, tail = _pytest(work, mutation.tests)
        return (not passed), tail


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("-k", dest="keyword", default=None, help="only ids containing this")
    parser.add_argument("--list", action="store_true", help="list mutations and exit")
    args = parser.parse_args(argv)

    selected = [m for m in MUTATIONS if not args.keyword or args.keyword in m.id]
    if args.list:
        for m in selected:
            print(f"{m.id:36} {m.invariant}")
        return 0

    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="dg-control-") as tmp:
        control = Path(tmp)
        _copy_tree(control)
        if not _imports_from(control):
            print("control: scratch copy is not the code under test (editable install?)")
            return 1
        tests = tuple(sorted({t for m in selected for t in m.tests}))
        ok, tail = _pytest(control, tests)
        if not ok:
            print(f"control FAILED on unmutated copy: {tail}")
            return 1
    print(f"control ok ({len(tests)} test file(s) pass unmutated)")

    survivors: list[str] = []
    for mutation in selected:
        killed, detail = run_mutation(mutation)
        mark = "killed  " if killed else "SURVIVED"
        print(f"{mark} {mutation.id:36} {mutation.invariant}")
        if not killed:
            survivors.append(f"{mutation.id}: {detail}")
    elapsed = time.perf_counter() - started
    print(f"\n{len(selected) - len(survivors)}/{len(selected)} mutations killed in {elapsed:.0f}s")
    for line in survivors:
        print(f"  survivor -> {line}")
    return 1 if survivors else 0


if __name__ == "__main__":
    raise SystemExit(main())
