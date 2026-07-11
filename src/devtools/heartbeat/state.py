"""Heartbeat snapshot model and store.

Stdlib-only. A single snapshot persisted to heartbeat.json at the project root,
overwritten on every beat (last-write-wins). Fields: action, pending,
current_file, current_line, context, updated_at.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

# heartbeat.json lives at the project root, next to pyproject.toml.
DEFAULT_STORE = Path(__file__).resolve().parents[3] / "heartbeat.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Heartbeat:
    action: str
    pending: list[str] = field(default_factory=list)
    current_file: str = ""
    current_line: int = -1
    context: dict[str, Any] = field(default_factory=dict)
    updated_at: str = field(default_factory=_now)
    status: str = "active"
    summary: str = ""


class HeartbeatStore:
    """Reads and overwrites the single current heartbeat snapshot."""

    def __init__(self, path: Path | str = DEFAULT_STORE):
        self.path = Path(path)

    def read(self) -> Optional[Heartbeat]:
        if not self.path.exists():
            return None
        raw = self.path.read_text(encoding="utf-8").strip()
        if not raw:
            return None
        return Heartbeat(**json.loads(raw))

    def beat(
        self,
        action: str,
        pending: Optional[list[str]] = None,
        current_file: str = "",
        current_line: int = -1,
        context: Optional[dict[str, Any]] = None,
    ) -> Heartbeat:
        hb = Heartbeat(
            action=action,
            pending=pending or [],
            current_file=current_file,
            current_line=current_line,
            context=context or {},
        )
        self.path.write_text(json.dumps(asdict(hb), indent=2) + "\n", encoding="utf-8")
        return hb

    def clear(self) -> None:
        if self.path.exists():
            self.path.unlink()

    def end(self, summary: str = "") -> Heartbeat:
        """Persist a clean-session-end snapshot (BUG-104/BUG-106).

        Unlike clear() (a hard wipe), end() writes an explicit status="clean"
        record with the ended-session summary. This mirrors the host's own
        session_end() in mcp_server.py, which also keeps the record and
        flips status rather than deleting it. get_last_session(project=...)
        and orient(project=...) both key off this exact 'status' field.
        """
        hb = Heartbeat(
            action="(session ended)",
            pending=[],
            status="clean",
            summary=summary,
        )
        self.path.write_text(json.dumps(asdict(hb), indent=2) + "\n", encoding="utf-8")
        return hb
