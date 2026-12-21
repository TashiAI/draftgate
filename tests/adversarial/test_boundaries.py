"""Adversarial/structural: the agent process can never reach human approval code."""

from __future__ import annotations

import ast
import re
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.adversarial

SRC = Path(__file__).resolve().parents[2] / "src" / "draftgate"
HUMAN_MODULES = {"human_ops", "cli"}
AGENT_SIDE = [
    "server.py",
    "server_main.py",
    "agent_ops.py",
    "policy.py",
    "models.py",
    "audit.py",
    "db.py",
    "config.py",
    "util.py",
    "__init__.py",
    "notifier.py",
    "summary.py",
]


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[-1] for alias in node.names)
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                found.add(node.module.split(".")[-1])
                found.add(node.module)
            found.update(alias.name for alias in node.names)
    return found


@pytest.mark.parametrize("filename", AGENT_SIDE)
def test_agent_side_modules_never_import_human_code(filename: str) -> None:
    imported = _imports(SRC / filename)
    leaked = {name for name in imported if name.split(".")[-1] in HUMAN_MODULES}
    assert not leaked, f"{filename} imports human-only code: {leaked}"
    text = (SRC / filename).read_text()
    assert "importlib" not in text and "__import__" not in text, f"{filename} uses dynamic imports"


def test_server_process_never_loads_human_modules() -> None:
    code = (
        "import sys\n"
        "import draftgate.server_main\n"
        "from draftgate.server import build_server\n"
        "from draftgate.config import Settings\n"
        "import tempfile, pathlib\n"
        "from draftgate import db\n"
        "s = Settings(pathlib.Path(tempfile.mkdtemp()))\n"
        "db.init_db(s)\n"
        "build_server(s)\n"
        "bad = sorted(m for m in sys.modules if m in {'draftgate.human_ops', 'draftgate.cli'})\n"
        "assert not bad, bad\n"
        "print('clean')\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "clean"


PROTECTED_TABLES = ("items", "recipients")


def _protected_write_re(table: str) -> re.Pattern[str]:
    return re.compile(
        rf"\b(UPDATE|INSERT\s+(?:OR\s+\w+\s+)?INTO|DELETE\s+FROM|REPLACE\s+INTO)\s+{table}\b",
        re.IGNORECASE,
    )


@pytest.mark.parametrize("table", PROTECTED_TABLES)
def test_only_human_ops_writes_protected_tables(table: str) -> None:
    pattern = _protected_write_re(table)
    offenders = {
        path.name: match.group(0)
        for path in SRC.glob("*.py")
        if path.name != "human_ops.py"
        for match in pattern.finditer(path.read_text())
    }
    assert offenders == {}
    assert pattern.search((SRC / "human_ops.py").read_text()), "regex should find the real writer"


def test_notifier_only_writes_its_own_tables() -> None:
    text = (SRC / "notifier.py").read_text()
    writes = re.findall(r"\b(?:UPDATE|INSERT\s+INTO|DELETE\s+FROM)\s+(\w+)", text, re.IGNORECASE)
    assert writes and set(writes) == {"notify_requests", "digests", "digest_delivery"}


def test_summary_module_never_writes() -> None:
    text = (SRC / "summary.py").read_text()
    assert not re.search(r"\b(INSERT|UPDATE|DELETE)\b", text)
    assert "open(" not in text
    assert "write_text" not in text and "sqlite3" not in text


def test_agent_ops_only_writes_drafts() -> None:
    text = (SRC / "agent_ops.py").read_text()
    writes = re.findall(r"\b(?:UPDATE|INSERT\s+INTO|DELETE\s+FROM)\s+(\w+)", text, re.IGNORECASE)
    assert writes and set(writes) == {"drafts"}


def test_no_approve_tool_is_registered_in_server_source() -> None:
    text = (SRC / "server.py").read_text()
    assert not re.search(r"def\s+(?!notify_approver\b)\w*approv\w*\(", text)
    assert "@server.tool" in text


def test_protected_field_names_are_not_agent_writable_columns() -> None:
    from draftgate import policy
    from draftgate.db import AGENT_DRAFT_UPDATE_COLUMNS

    assert not (set(policy.AGENT_WRITABLE_COLUMNS.values()) & {"owner", "due_date", "status"})
    assert not (
        AGENT_DRAFT_UPDATE_COLUMNS & {"decided_by", "decided_at", "approved_hash", "base_version"}
    )
