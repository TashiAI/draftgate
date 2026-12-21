"""Runtime settings: where the SQLite DB and audit log live."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

HOME_ENV = "DRAFTGATE_HOME"


@dataclass(frozen=True)
class Settings:
    home: Path

    @property
    def db_path(self) -> Path:
        return self.home / "draftgate.db"

    @property
    def audit_path(self) -> Path:
        return self.home / "audit.jsonl"

    @property
    def outbox_dir(self) -> Path:
        return self.home / "outbox"

    @classmethod
    def resolve(cls, home: str | os.PathLike[str] | None = None) -> Settings:
        """Explicit arg wins, then ``$DRAFTGATE_HOME``, then ``~/.draftgate``."""
        raw = home or os.environ.get(HOME_ENV) or (Path.home() / ".draftgate")
        return cls(home=Path(raw).expanduser().resolve())

    def ensure_home(self) -> None:
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
