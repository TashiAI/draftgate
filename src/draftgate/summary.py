"""Read-only summary of the audit log (backs the ``summarize_runs`` tool).

Pure reads: it never writes the audit log, the database or any other file. Output is
counts, stable codes, ids and latencies only, so it cannot leak agent free text.
"""

from __future__ import annotations

import math
from collections import Counter, deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from draftgate import policy
from draftgate.audit import INTENT, iter_records, verify_chain
from draftgate.models import RunSummary, ToolStats
from draftgate.policy import Code, Denial


def parse_ts(raw: Any) -> datetime | Denial:
    """Accept ISO-8601 (``Z`` or offset). Naive values are treated as UTC."""
    if not isinstance(raw, str) or len(raw) > 40:
        return Denial(Code.INVALID_PAYLOAD, "timestamps must be ISO-8601 strings")
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return Denial(Code.INVALID_PAYLOAD, "timestamps must be ISO-8601 strings")
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def percentile(sorted_values: list[float], q: float) -> float | None:
    """Nearest-rank percentile of an already sorted list."""
    if not sorted_values:
        return None
    index = max(0, math.ceil(q * len(sorted_values)) - 1)
    return round(sorted_values[index], 3)


def summarize(
    path: Path,
    *,
    since: Any = None,
    until: Any = None,
    tool: Any = None,
) -> RunSummary | Denial:
    start: datetime | None = None
    end: datetime | None = None
    if since is not None:
        parsed = parse_ts(since)
        if isinstance(parsed, Denial):
            return parsed
        start = parsed
    if until is not None:
        parsed = parse_ts(until)
        if isinstance(parsed, Denial):
            return parsed
        end = parsed
    if start and end and start > end:
        return Denial(Code.INVALID_PAYLOAD, "since must not be after until")
    tool_filter: str | None = None
    if tool is not None:
        checked = policy.validate_tool_filter(tool)
        if isinstance(checked, Denial):
            return checked
        tool_filter = checked

    total = 0
    window: deque[dict[str, Any]] = deque(maxlen=policy.SUMMARY_RECORD_CAP)
    for record in iter_records(path):
        total += 1
        window.append(record)

    outcomes: dict[str, Counter[str]] = {}
    latencies: dict[str, list[float]] = {}
    by_code: Counter[str] = Counter()
    by_actor: Counter[str] = Counter()
    human_actions: Counter[str] = Counter()
    forbidden = 0
    considered = 0
    tool_calls = 0

    for record in window:
        ts = parse_ts(record.get("ts"))
        if isinstance(ts, Denial):  # malformed record: surfaced via chain status instead
            continue
        if (start and ts < start) or (end and ts > end):
            continue
        if record.get("outcome") == INTENT:  # phase-one marker; its outcome record is counted
            continue
        is_tool_call = record.get("action") == "tool_call"
        if tool_filter is not None and not (is_tool_call and record.get("tool") == tool_filter):
            continue
        considered += 1
        by_actor[str(record.get("actor"))] += 1
        code = record.get("code")
        if code:
            by_code[str(code)] += 1
        if is_tool_call:
            tool_calls += 1
            name = str(record.get("tool"))
            outcomes.setdefault(name, Counter())[str(record.get("outcome"))] += 1
            latency = record.get("latency_ms")
            if isinstance(latency, (int, float)) and not isinstance(latency, bool):
                latencies.setdefault(name, []).append(float(latency))
            if code == Code.FORBIDDEN_FIELD:
                forbidden += 1
        else:
            human_actions[f"{record.get('action')}:{record.get('outcome')}"] += 1

    by_tool: dict[str, ToolStats] = {}
    for name in sorted(outcomes):
        counts = outcomes[name]
        values = sorted(latencies.get(name, []))
        by_tool[name] = ToolStats(
            calls=sum(counts.values()),
            ok=counts["ok"],
            denied=counts["denied"],
            error=counts["error"],
            latency_ms_p50=percentile(values, 0.50),
            latency_ms_p95=percentile(values, 0.95),
            latency_ms_max=round(values[-1], 3) if values else None,
        )

    chain = verify_chain(path, require_head=True)
    return RunSummary(
        window_start=start.isoformat() if start else None,
        window_end=end.isoformat() if end else None,
        records_total=total,
        records_considered=considered,
        truncated=total > policy.SUMMARY_RECORD_CAP,
        tool_calls=tool_calls,
        by_tool=by_tool,
        by_code=dict(sorted(by_code.items())),
        by_actor=dict(sorted(by_actor.items())),
        human_actions=dict(sorted(human_actions.items())),
        forbidden_field_attempts=forbidden,
        unresolved_intents=len(chain.unresolved_intents),
        chain_ok=chain.ok,
        chain_records=chain.records,
        chain_head=chain.last_hash,
        chain_error=chain.error,
    )
