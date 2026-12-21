"""YAML-driven golden evals.

Each file in ``cases/`` is a scripted scenario of agent tool calls and human CLI-layer
decisions with expected outcomes. Add a case by adding a YAML file; no Python needed.

Step types:
  call:   agent tool call  (call, args, [as], [expect], [save])
  human:  approve|reject|review|recipient_add|recipient_remove|flush
          (human, draft, [hash], [base_version], [reason], [recipient], [daily_budget], [expect])
  clock:  freeze the clock at an ISO timestamp (affects budgets, which are per UTC day)
  item:   check an item row (item, expect)
  audit:  check the last audit record (audit_last) and/or chain integrity (chain: ok)
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from draftgate import db, human_ops, util
from draftgate.audit import AuditLog, verify_chain
from draftgate.config import Settings
from draftgate.server import build_server
from tests.conftest import audit_records, call, item_row

pytestmark = pytest.mark.golden

CASES = sorted((Path(__file__).parent / "cases").glob("*.yaml"))
_VAR_RE = re.compile(r"\$\{([a-z_][a-z0-9_]*)\}")


def _subst(value: Any, variables: dict[str, Any]) -> Any:
    if isinstance(value, str):
        whole = _VAR_RE.fullmatch(value)
        if whole:
            return variables[whole.group(1)]
        return _VAR_RE.sub(lambda m: str(variables[m.group(1)]), value)
    if isinstance(value, dict):
        return {k: _subst(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_subst(v, variables) for v in value]
    return value


def _assert_subset(actual: Any, expected: Any, path: str = "$") -> None:
    if expected == "$any":
        assert actual is not None, f"{path}: expected a value, got None"
    elif isinstance(expected, dict):
        assert isinstance(actual, dict), f"{path}: expected object, got {actual!r}"
        for key, want in expected.items():
            assert key in actual, f"{path}.{key}: missing in {sorted(actual)}"
            _assert_subset(actual[key], want, f"{path}.{key}")
    elif isinstance(expected, list):
        assert isinstance(actual, list) and len(actual) == len(expected), (
            f"{path}: {actual!r} != {expected!r}"
        )
        for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
            _assert_subset(got, want, f"{path}[{i}]")
    else:
        assert actual == expected, f"{path}: {actual!r} != {expected!r}"


def _dig(data: Any, dotted: str) -> Any:
    for part in dotted.split("."):
        data = data[int(part)] if isinstance(data, list) else data[part]
    return data


def _human(settings: Settings, step: dict[str, Any]) -> dict[str, Any]:
    audit = AuditLog(settings.audit_path)
    action = step["human"]
    with db.human_connection(settings) as conn:
        if action == "approve":
            outcome = human_ops.approve(
                conn,
                audit,
                draft_id=step["draft"],
                content_hash=step["hash"],
                base_version=step["base_version"],
                name=step.get("as", "golden"),
            )
        elif action == "reject":
            outcome = human_ops.reject(
                conn,
                audit,
                draft_id=step["draft"],
                reason=step.get("reason", ""),
                name=step.get("as", "golden"),
            )
        elif action == "recipient_add":
            outcome = human_ops.add_recipient(
                conn,
                audit,
                recipient=step["recipient"],
                daily_budget=step.get("daily_budget", 3),
                name=step.get("as", "golden"),
            )
        elif action == "recipient_remove":
            outcome = human_ops.remove_recipient(
                conn, audit, recipient=step["recipient"], name=step.get("as", "golden")
            )
        elif action == "flush":
            outcome = human_ops.flush_outbox(
                conn,
                audit,
                settings,
                recipient=step.get("recipient"),
                name=step.get("as", "golden"),
            )
        elif action == "review":
            outcome = human_ops.review(conn, audit, step["draft"], step.get("as", "golden"))
        else:
            raise AssertionError(f"unknown human action {action}")
    return {"ok": outcome.ok, "code": outcome.code, **outcome.data}


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.stem)
def test_golden(case: Path, seeded: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    spec = yaml.safe_load(case.read_text())
    assert spec.get("synthetic") is True, "golden cases must declare synthetic: true"
    servers: dict[str, Any] = {}
    variables: dict[str, Any] = {}

    for number, raw in enumerate(spec["steps"], start=1):
        step = _subst(raw, variables)
        label = f"{case.stem} step {number}"
        if "clock" in step:
            monkeypatch.setattr(util, "utc_now_iso", lambda value=step["clock"]: value)
        elif "call" in step:
            agent = step.get("as", "agent-a")
            server = servers.setdefault(agent, build_server(seeded, agent_id=agent))
            result = call(server, step["call"], **step.get("args", {}))
            if "expect" in step:
                _assert_subset(json.loads(json.dumps(result)), step["expect"], label)
            for name, path in (step.get("save") or {}).items():
                variables[name] = _dig(result, path)
        elif "human" in step:
            result = _human(seeded, step)
            if "expect" in step:
                _assert_subset(result, step["expect"], label)
            for name, path in (step.get("save") or {}).items():
                variables[name] = _dig(result, path)
        elif "item" in step:
            row = item_row(seeded, step["item"])
            row["labels"] = json.loads(row["labels_json"])
            _assert_subset(row, step["expect"], label)
        elif "audit_last" in step or "chain" in step:
            if "audit_last" in step:
                _assert_subset(audit_records(seeded)[-1], step["audit_last"], label)
            if step.get("chain") == "ok":
                assert verify_chain(seeded.audit_path).ok, label
        else:
            raise AssertionError(f"{label}: unknown step {step!r}")
