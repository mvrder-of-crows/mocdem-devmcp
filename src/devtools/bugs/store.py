"""Bug record model and JSON store.

Stdlib-only (dataclasses + json) so the tracker has zero dependencies and works
before the project's real deps are installed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

SEVERITIES = ("CRITICAL", "MEDIUM", "LOW")
STATUSES = ("open", "fixed", "deferred", "needs_verification")

# bugs.json lives at the project root, next to pyproject.toml.
DEFAULT_STORE = Path(__file__).resolve().parents[3] / "bugs.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Bug:
    id: str
    title: str
    description: str = ""
    severity: str = "MEDIUM"
    area: str = "general"
    status: str = "open"
    created_at: str = field(default_factory=_now)
    fixed_at: Optional[str] = None
    fixed_note: Optional[str] = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}, got {self.severity!r}")
        if self.status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}, got {self.status!r}")


class BugStore:
    """Loads, queries, and persists bugs to a JSON file."""

    def __init__(self, path: Path | str = DEFAULT_STORE):
        self.path = Path(path)
        self._bugs: list[Bug] = []
        self.load()

    def load(self) -> None:
        if self.path.exists():
            raw = json.loads(self.path.read_text(encoding="utf-8") or "[]")
            self._bugs = [Bug(**rec) for rec in raw]
        else:
            self._bugs = []

    def save(self) -> None:
        data = [asdict(b) for b in self._bugs]
        self.path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    def all(self) -> list[Bug]:
        return list(self._bugs)

    def get(self, bug_id: str) -> Optional[Bug]:
        return next((b for b in self._bugs if b.id == bug_id), None)

    def filter(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        area: Optional[str] = None,
    ) -> list[Bug]:
        out = self._bugs
        if status:
            out = [b for b in out if b.status == status]
        if severity:
            out = [b for b in out if b.severity == severity]
        if area:
            out = [b for b in out if b.area == area]
        return list(out)

    def next_id(self) -> str:
        nums = []
        for b in self._bugs:
            if b.id.startswith("BUG-"):
                try:
                    nums.append(int(b.id.split("-", 1)[1]))
                except ValueError:
                    pass
        return f"BUG-{(max(nums) + 1) if nums else 1:03d}"

    def add(
        self,
        title: str,
        description: str = "",
        severity: str = "MEDIUM",
        area: str = "general",
    ) -> Bug:
        bug = Bug(
            id=self.next_id(),
            title=title,
            description=description,
            severity=severity,
            area=area,
        )
        self._bugs.append(bug)
        self.save()
        return bug

    def mark_fixed(self, bug_id: str, note: str) -> Bug:
        bug = self.get(bug_id)
        if bug is None:
            raise KeyError(f"no such bug: {bug_id}")
        bug.status = "fixed"
        bug.fixed_at = _now()
        bug.fixed_note = note
        self.save()
        return bug

    def reopen(self, bug_id: str, status: str = "open", note: str = "") -> Bug:
        """Move a bug back to an active status (BUG-123's project-mode
        counterpart to mark_fixed). Mirrors the host's own reopen_bug --
        catches the "marked fixed but never actually verified" failure mode.
        """
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}, got {status!r}")
        bug = self.get(bug_id)
        if bug is None:
            raise KeyError(f"no such bug: {bug_id}")
        prev = bug.status
        bug.status = status
        bug.fixed_at = None
        if note:
            existing = bug.fixed_note or ""
            bug.fixed_note = (existing + f"\n[reopened {prev}->{status}]: {note}").strip()
        self.save()
        return bug
