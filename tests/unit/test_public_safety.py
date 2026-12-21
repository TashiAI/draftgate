"""Tests for scripts/check_public_safety.py.

Sample secrets/PII are assembled at runtime so this file never contains a literal
that the scanner (which scans tests too) would flag.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from tests.conftest import REPO_ROOT

SCRIPT = REPO_ROOT / "scripts" / "check_public_safety.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_public_safety", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


ps = _load()

# Made-up terms: the real private names live outside the repository on purpose.
SYNTHETIC_TERMS = ps.parse_private_terms("# comment\nzz-synthetic-widget\n\\bQQ-\\d+\\b\n")


def rules(text: str) -> set[str]:
    return {f.rule for f in ps.scan_text(text, "x.txt")}


@pytest.mark.parametrize(
    ("rule", "sample"),
    [
        ("aws-access-key", "key=" + "AK" + "IA" + "A" * 16),
        ("github-token", "t " + "gh" + "p_" + "a1" * 20),
        ("private-key", "-----BEGIN " + "RSA " + "PRIVATE KEY-----"),
        ("slack-token", "xox" + "b-" + "1234567890-abcdef"),
        ("openai-style-key", "sk" + "-" + "a" * 24),
        ("secret-assignment", "pass" + 'word = "' + "x" * 14 + '"'),
        ("email", "mail jane.doe" + "@" + "corp" + "." + "io"),
        ("phone-number", "call " + "415" + "-" + "867" + "-" + "5309"),
        ("home-path", "/" + "Users" + "/" + "someone" + "/proj"),
    ],
)
def test_rules_fire(rule: str, sample: str) -> None:
    assert rule in rules(sample)


@pytest.mark.parametrize(
    "sample",
    [
        "contact someone@example.com",
        "alerts@mail.example.org",
        "noreply 1+x@users.noreply.github.com",
        "Co-authored-by: Tool <cursoragent@cursor.com>",
        "call 555-0123 or (415) 555-0142",
        "/home/runner/work/x",
        "sha " + "ab12" * 16,
        "plain prose about owner and status",
    ],
)
def test_safe_samples_pass(sample: str) -> None:
    assert rules(sample) == set()


def test_the_repo_itself_is_clean() -> None:
    findings = ps.run(REPO_ROOT, history=False)
    assert [str(f) for f in findings] == []


def test_unmarked_fixture_is_flagged(tmp_path: Path) -> None:
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "data.json").write_text('{"items": []}')
    (tmp_path / "fixtures" / "ok.json").write_text('{"synthetic": true}')
    found = {f.where for f in ps.run(tmp_path, history=False) if f.rule == "not-marked-synthetic"}
    assert found == {"fixtures/data.json"}


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def test_history_identity_and_message_checks(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.name", "Someone")
    _git(tmp_path, "config", "user.email", "someone" + "@" + "corp" + "." + "io")
    (tmp_path / "a.txt").write_text("hello")
    _git(tmp_path, "add", "a.txt")
    _git(tmp_path, "commit", "-q", "-m", "mentions zz-synthetic-widget")
    kinds = {f.rule for f in ps.check_history(tmp_path, SYNTHETIC_TERMS)}
    assert {"commit-identity", "private-term"} <= kinds


def test_github_merge_identity_passes(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.name", "GitHub")
    _git(tmp_path, "config", "user.email", "noreply@github.com")
    (tmp_path / "a.txt").write_text("hello")
    _git(tmp_path, "add", "a.txt")
    _git(tmp_path, "commit", "-q", "-m", "Merge pull request")
    assert ps.check_history(tmp_path) == []


def test_noreply_identity_passes(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.name", "Dev")
    _git(tmp_path, "config", "user.email", "1+dev@users.noreply.github.com")
    (tmp_path / "a.txt").write_text("hello")
    _git(tmp_path, "add", "a.txt")
    _git(tmp_path, "commit", "-q", "-m", "add file")
    assert ps.check_history(tmp_path) == []


def test_cli_exit_codes(tmp_path: Path) -> None:
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "a.txt").write_text("nothing here")
    assert ps.main(["--root", str(clean), "--no-history"]) == 0
    dirty = tmp_path / "dirty"
    dirty.mkdir()
    (dirty / "a.txt").write_text("at /" + "Users" + "/" + "me" + "/x")
    assert ps.main(["--root", str(dirty), "--no-history"]) == 1


def _repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.name", "Dev")
    _git(tmp_path, "config", "user.email", "1+dev@users.noreply.github.com")
    return tmp_path


def _commit(root: Path, message: str) -> None:
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", message)


def test_secret_deleted_in_a_later_commit_is_still_found_in_history(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    token = "gh" + "p_" + "a1" * 20
    (root / "config.txt").write_text(f"value {token}\n")
    _commit(root, "add config")
    (root / "config.txt").write_text("value removed\n")
    _commit(root, "remove secret")
    assert ps.run(root, history=False) == []  # the working tree is clean...
    found = ps.check_history(root)  # ...but history is not
    assert any(f.rule == "github-token" and "config.txt" in f.where for f in found)
    assert ps.main(["--root", str(root)]) == 1


def test_history_findings_do_not_echo_the_secret(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _repo(tmp_path)
    token = "gh" + "p_" + "b2" * 20
    (root / "x.txt").write_text(token)
    _commit(root, "x")
    ps.main(["--root", str(root)])
    assert token not in capsys.readouterr().err


def test_clean_history_passes(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / "a.txt").write_text("nothing sensitive\n")
    _commit(root, "init")
    assert ps.check_history(root) == []


@pytest.mark.parametrize(
    "name",
    [
        ".env",
        ".env.local",
        "config/server.pem",
        "keys/deploy.key",
        "data/app.db",
        "data/app.sqlite3",
        "audit.jsonl",
        "state/audit.head",
        "outbox/alice/2030-01-01.jsonl",
        "backup.zip",
        "id_rsa",
    ],
)
def test_forbidden_file_names(name: str, tmp_path: Path) -> None:
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("synthetic placeholder")
    found = [f for f in ps.run(tmp_path, history=False) if f.rule == "forbidden-file"]
    assert [f.where for f in found] == [name]


def test_env_example_and_normal_files_are_allowed(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text("EXAMPLE=1\n")
    (tmp_path / "golden.jsonl").write_text("{}\n")
    (tmp_path / "keys.md").write_text("docs\n")
    assert ps.run(tmp_path, history=False) == []


def test_forbidden_file_committed_then_deleted_is_flagged_in_history(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / "app.db").write_text("x")
    _commit(root, "oops")
    _git(root, "rm", "-q", "app.db")
    _commit(root, "remove")
    assert ps.run(root, history=False) == []
    assert any(f.rule == "forbidden-file" and "app.db" in f.where for f in ps.check_history(root))


# --- private terms are supplied out-of-band ----------------------------------------------


def test_the_scanner_itself_contains_no_private_terms_or_obfuscated_patterns() -> None:
    source = SCRIPT.read_text()
    assert "private-project" not in source and "private-ticket" not in source
    # no character-class tricks like x[y]z that exist only to dodge self-matching
    assert not re.search(r"[A-Za-z]\[[A-Za-z]\][A-Za-z]", source)


def test_private_terms_match_case_insensitively_and_are_redacted() -> None:
    found = ps.scan_text("see ZZ-Synthetic-Widget and QQ-42", "x.txt", SYNTHETIC_TERMS)
    assert [f.rule for f in found] == ["private-term", "private-term"]
    assert all("synthetic" not in f.detail.lower() for f in found)
    assert ps.scan_text("see ZZ-Synthetic-Widget", "x.txt") == []  # nothing loaded, nothing flagged


def test_parse_private_terms_skips_comments_and_rejects_bad_regex() -> None:
    assert len(ps.parse_private_terms("# c\n\n  zz-one  \nzz-two\n")) == 2
    with pytest.raises(ValueError, match="line 2"):
        ps.parse_private_terms("ok\n(unclosed\n")


def test_terms_load_from_default_file_named_file_and_inline_env(tmp_path: Path) -> None:
    (tmp_path / ".private-terms").write_text("zz-from-default\n")
    assert len(ps.load_private_terms(tmp_path, {})) == 1
    named = tmp_path / "elsewhere.txt"
    named.write_text("zz-a\nzz-b\n")
    env = {"DRAFTGATE_PRIVATE_TERMS_FILE": str(named), "DRAFTGATE_PRIVATE_TERMS": "zz-c"}
    assert len(ps.load_private_terms(tmp_path, env)) == 3  # named file replaces the default
    with pytest.raises(ValueError, match="missing file"):
        ps.load_private_terms(tmp_path, {"DRAFTGATE_PRIVATE_TERMS_FILE": str(tmp_path / "nope")})
    assert ps.load_private_terms(tmp_path / "empty", {}) == []


def test_private_terms_found_in_tree_and_history_via_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _repo(tmp_path)
    (root / "notes.txt").write_text("zz-synthetic-widget was here\n")
    _commit(root, "add notes")
    (root / "notes.txt").write_text("clean now\n")
    _commit(root, "clean up")
    monkeypatch.setenv("DRAFTGATE_PRIVATE_TERMS", "zz-synthetic-widget")
    assert ps.main(["--root", str(root), "--no-history"]) == 0  # tree is clean
    assert ps.main(["--root", str(root)]) == 1  # history is not
    err = capsys.readouterr().err
    assert "private-term" in err and "zz-synthetic-widget" not in err


def test_require_private_terms_fails_without_terms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("DRAFTGATE_PRIVATE_TERMS", raising=False)
    monkeypatch.delenv("DRAFTGATE_PRIVATE_TERMS_FILE", raising=False)
    (tmp_path / "a.txt").write_text("nothing\n")
    assert ps.main(["--root", str(tmp_path), "--no-history"]) == 0
    assert ps.main(["--root", str(tmp_path), "--no-history", "--require-private-terms"]) == 1
    (tmp_path / ".private-terms").write_text("zz-widget\n")
    assert ps.main(["--root", str(tmp_path), "--no-history", "--require-private-terms"]) == 0


def test_a_committed_terms_file_is_refused(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    (root / ".private-terms").write_text("zz-widget\n")
    _commit(root, "oops")
    found = ps.run(root, history=False)
    assert any(f.rule == "forbidden-file" and f.where == ".private-terms" for f in found)
    assert any(f.rule == "forbidden-file" for f in ps.check_history(root))
