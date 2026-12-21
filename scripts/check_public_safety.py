#!/usr/bin/env python3
"""Public-safety gate: fail if the repo could not be made public safely.

Scans tracked and untracked-but-not-ignored files, the *content of every blob in git
history* (a secret deleted in a later commit is still public), and git history metadata,
for secrets, PII and absolute home paths. Also requires fixtures to be marked synthetic,
commit identities to be no-reply addresses, and refuses runtime-state or credential-like
files (databases, audit logs, env files, keys, archives) anywhere in the tree or in history.

Private names (internal project, ticket or tooling names) are deliberately NOT written in
this repository, not even obfuscated. Supply them out-of-band as case-insensitive regexes,
one per line (``#`` comments allowed), via either:

* ``$DRAFTGATE_PRIVATE_TERMS_FILE`` (path), or ``.private-terms`` in the repo root
  (git-ignored), or
* ``$DRAFTGATE_PRIVATE_TERMS`` (the same text inline, e.g. from a CI secret).

Matches are reported redacted. ``--require-private-terms`` fails when no term is loaded;
use it for the final release run.

Usage: python scripts/check_public_safety.py [--root PATH] [--no-history]
           [--require-private-terms]
Exit code 0 = clean, 1 = findings or misconfiguration.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import subprocess
import sys
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

MAX_BYTES = 1_000_000
SKIP_DIRS = {
    ".git",
    ".venv",
    "node_modules",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
}

ALLOWED_EMAIL_DOMAINS = (
    "example.com",
    "example.org",
    "example.net",
    ".example",
    ".invalid",
    ".test",
    ".localhost",
    "users.noreply.github.com",
)

# Exact addresses of automated identities: harness co-author trailers and the GitHub
# web/merge-commit identity (PR CI checks out a merge ref committed by it).
ALLOWED_EMAIL_ADDRESSES = frozenset({"cursoragent@cursor.com", "noreply@github.com"})

# (rule name, compiled pattern)
LINE_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    ),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("openai-style-key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}")),
    (
        "secret-assignment",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret|token|passwd|password|private[_-]?key)\b\s*[:=]\s*['"][^'"\s]{12,}['"]"""
        ),
    ),
    (
        "phone-number",
        re.compile(r"(?<![\w.])(?:\+\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?![\w.])"),
    ),
    (
        "home-path",
        re.compile(r"/Users/[A-Za-z0-9._-]+/|/home/(?!runner\b)[a-z_][a-z0-9_-]*/|[A-Z]:\\Users\\"),
    ),
]
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
FICTIONAL_PHONE_RE = re.compile(r"555[\s.-]01\d\d")

PRIVATE_TERMS_FILE_ENV = "DRAFTGATE_PRIVATE_TERMS_FILE"
PRIVATE_TERMS_INLINE_ENV = "DRAFTGATE_PRIVATE_TERMS"
PRIVATE_TERMS_DEFAULT_FILE = ".private-terms"
PRIVATE_RULE = "private-term"

SYNTHETIC_MARKED_DIRS = ("fixtures", "tests/golden/cases")

# Files that must never be committed, at any depth, now or in history. Matched on the
# file name, case-insensitively. `.env.example` is the only allowed env-style file.
FORBIDDEN_NAME_PATTERNS = (
    ".env",
    ".env.*",
    ".private-terms",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_ed25519*",
    "*.db",
    "*.sqlite",
    "*.sqlite3",
    "*.db-wal",
    "*.db-shm",
    "audit.jsonl",
    "audit.head",
    "*.zip",
    "*.tar",
    "*.tar.gz",
    "*.tgz",
)
ALLOWED_NAMES = frozenset({".env.example"})
FORBIDDEN_DIR_NAMES = frozenset({"outbox", ".draftgate"})


@dataclass(frozen=True)
class Finding:
    where: str
    rule: str
    detail: str

    def __str__(self) -> str:
        return f"{self.where}: [{self.rule}] {self.detail}"


def _email_allowed(domain: str) -> bool:
    domain = domain.lower()
    return any(
        domain == allowed.lstrip(".") or domain.endswith("." + allowed.lstrip("."))
        for allowed in ALLOWED_EMAIL_DOMAINS
    )


def parse_private_terms(raw: str) -> list[re.Pattern[str]]:
    """One case-insensitive regex per non-empty, non-comment line."""
    patterns: list[re.Pattern[str]] = []
    for number, line in enumerate(raw.splitlines(), start=1):
        term = line.strip()
        if not term or term.startswith("#"):
            continue
        try:
            patterns.append(re.compile(term, re.IGNORECASE))
        except re.error as exc:
            raise ValueError(f"private terms line {number} is not a valid regex: {exc}") from None
    return patterns


def load_private_terms(
    root: Path, environ: Mapping[str, str] | None = None
) -> list[re.Pattern[str]]:
    """Load out-of-band private-term patterns (never stored in this repository)."""
    env = os.environ if environ is None else environ
    chunks: list[str] = []
    named = env.get(PRIVATE_TERMS_FILE_ENV)
    candidate = Path(named) if named else root / PRIVATE_TERMS_DEFAULT_FILE
    if candidate.is_file():
        chunks.append(candidate.read_text(encoding="utf-8"))
    elif named:
        raise ValueError(f"{PRIVATE_TERMS_FILE_ENV} points to a missing file")
    inline = env.get(PRIVATE_TERMS_INLINE_ENV)
    if inline:
        chunks.append(inline)
    return parse_private_terms("\n".join(chunks))


def scan_text(text: str, where: str, private: Sequence[re.Pattern[str]] = ()) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pattern in private:
            match = pattern.search(line)
            if match:
                findings.append(Finding(f"{where}:{lineno}", PRIVATE_RULE, _redact(match.group(0))))
        for rule, pattern in LINE_RULES:
            match = pattern.search(line)
            if not match:
                continue
            if rule == "phone-number" and FICTIONAL_PHONE_RE.search(line):
                continue
            findings.append(Finding(f"{where}:{lineno}", rule, _redact(match.group(0))))
        for match in EMAIL_RE.finditer(line):
            if match.group(0).lower() in ALLOWED_EMAIL_ADDRESSES:
                continue
            if not _email_allowed(match.group(1)):
                findings.append(Finding(f"{where}:{lineno}", "email", _redact(match.group(0))))
    return findings


def _redact(value: str) -> str:
    return value if len(value) <= 6 else value[:3] + "…" + f"({len(value)} chars)"


def _git(root: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), *args], capture_output=True, text=True, check=True
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout


def list_files(root: Path) -> list[Path]:
    listed = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if listed is not None:
        names = [n for n in listed.split("\0") if n]
        return [root / n for n in names if (root / n).is_file()]
    # Without git there is no ignore list: the out-of-band terms file is never a repo file.
    return [
        p
        for p in root.rglob("*")
        if p.is_file()
        and not (set(p.relative_to(root).parts) & SKIP_DIRS)
        and p.name != PRIVATE_TERMS_DEFAULT_FILE
    ]


def iter_text_files(root: Path, files: Iterable[Path]) -> Iterator[tuple[str, str]]:
    for path in files:
        rel = path.relative_to(root).as_posix()
        if set(Path(rel).parts) & SKIP_DIRS:
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if b"\0" in data:
            continue
        yield rel, data.decode("utf-8", errors="replace")


def check_synthetic_markers(root: Path, files: Iterable[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        if any(rel.startswith(prefix + "/") for prefix in SYNTHETIC_MARKED_DIRS):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "synthetic" not in text.lower():
                findings.append(
                    Finding(rel, "not-marked-synthetic", "fixture must declare itself synthetic")
                )
    return findings


def forbidden_path_reason(rel: str) -> str | None:
    parts = Path(rel).parts
    name = parts[-1].lower()
    if name in ALLOWED_NAMES:
        return None
    if any(part in FORBIDDEN_DIR_NAMES for part in parts[:-1]):
        return "runtime-state directory must not be committed"
    for pattern in FORBIDDEN_NAME_PATTERNS:
        if fnmatch.fnmatch(name, pattern):
            return f"files matching {pattern} must not be committed"
    return None


def check_forbidden_files(root: Path, files: Iterable[Path]) -> list[Finding]:
    findings: list[Finding] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        reason = forbidden_path_reason(rel)
        if reason:
            findings.append(Finding(rel, "forbidden-file", reason))
    return findings


def check_history_paths(root: Path) -> list[Finding]:
    """Every path that ever existed in any commit, not just the current tree."""
    names = _git(root, "log", "--all", "--name-only", "--format=", "-z")
    if names is None:
        return []
    findings: list[Finding] = []
    for rel in sorted({n for n in names.split("\0") if n.strip()}):
        reason = forbidden_path_reason(rel)
        if reason:
            findings.append(Finding(f"git-history:{rel}", "forbidden-file", reason))
    return findings


def iter_history_blobs(root: Path) -> Iterator[tuple[str, str]]:
    """Yield (``path@oid``, text) for every distinct text blob reachable from any ref."""
    listing = _git(root, "rev-list", "--objects", "--all")
    if listing is None:
        return
    entries: dict[str, str] = {}
    for line in listing.splitlines():
        oid, _, path = line.partition(" ")
        if path:
            entries.setdefault(oid, path)
    if not entries:
        return
    oids = list(entries)
    proc = subprocess.run(
        ["git", "-C", str(root), "cat-file", "--batch"],
        input=("\n".join(oids) + "\n").encode(),
        capture_output=True,
        check=False,
    )
    data = proc.stdout
    pos = 0
    while pos < len(data):
        end = data.find(b"\n", pos)
        if end == -1:
            break
        header = data[pos:end].split()
        if len(header) != 3:  # "<oid> missing"
            pos = end + 1
            continue
        oid, kind, size = header[0].decode(), header[1], int(header[2])
        body = data[end + 1 : end + 1 + size]
        pos = end + 1 + size + 1
        if kind != b"blob" or size > MAX_BYTES or b"\0" in body:
            continue
        rel = entries.get(oid, "?")
        if set(Path(rel).parts) & SKIP_DIRS:
            continue
        yield f"git-history:{rel}@{oid[:8]}", body.decode("utf-8", errors="replace")


def check_history_blobs(root: Path, private: Sequence[re.Pattern[str]] = ()) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    findings: list[Finding] = []
    for where, text in iter_history_blobs(root):
        path = where.split("@", 1)[0]
        for finding in scan_text(text, where, private):
            key = (path, finding.rule, finding.detail)
            if key in seen:
                continue
            seen.add(key)
            findings.append(finding)
    return findings


def check_history(root: Path, private: Sequence[re.Pattern[str]] = ()) -> list[Finding]:
    if _git(root, "rev-parse", "--git-dir") is None:
        return []
    findings: list[Finding] = []
    idents = _git(root, "log", "--all", "--format=%an <%ae>%n%cn <%ce>") or ""
    for line in sorted({line for line in idents.splitlines() if line.strip()}):
        match = EMAIL_RE.search(line)
        if match is not None and match.group(0).lower() in ALLOWED_EMAIL_ADDRESSES:
            continue
        if match is None or not _email_allowed(match.group(1)):
            findings.append(
                Finding(
                    "git-history",
                    "commit-identity",
                    "author/committer email is not a no-reply address",
                )
            )
    messages = _git(root, "log", "--all", "--format=%H%n%B%n--END--") or ""
    findings.extend(scan_text(messages, "git-history:message", private))
    findings.extend(check_history_paths(root))
    findings.extend(check_history_blobs(root, private))
    return findings


def run(
    root: Path, *, history: bool = True, private: Sequence[re.Pattern[str]] = ()
) -> list[Finding]:
    files = list_files(root)
    findings: list[Finding] = []
    for rel, text in iter_text_files(root, files):
        findings.extend(scan_text(text, rel, private))
    findings.extend(check_synthetic_markers(root, files))
    findings.extend(check_forbidden_files(root, files))
    if history:
        findings.extend(check_history(root, private))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--no-history", action="store_true", help="skip git history checks")
    parser.add_argument(
        "--require-private-terms",
        action="store_true",
        help="fail if no out-of-band private terms are loaded (use for the release run)",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        private = load_private_terms(root)
    except (OSError, ValueError) as exc:
        print(f"public-safety: {exc}", file=sys.stderr)
        return 1
    if args.require_private_terms and not private:
        print(
            f"public-safety: no private terms loaded; set {PRIVATE_TERMS_FILE_ENV}, "
            f"{PRIVATE_TERMS_INLINE_ENV} or create {PRIVATE_TERMS_DEFAULT_FILE}",
            file=sys.stderr,
        )
        return 1
    findings = run(root, history=not args.no_history, private=private)
    if findings:
        print(f"public-safety: {len(findings)} finding(s)", file=sys.stderr)
        for finding in findings:
            print(f"  {finding}", file=sys.stderr)
        return 1
    print(f"public-safety: clean ({len(private)} private-term pattern(s) loaded)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
