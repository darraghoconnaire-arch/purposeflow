"""Audit log: a permanent record of every decision the engine makes.

Each decision is one line of JSON ("JSON Lines"), so the file can only
grow and is easy for both people and programs to read later.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .engine import Decision


class AuditLog:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self.entries: list[dict[str, Any]] = []

    def record(self, decision: "Decision") -> dict[str, Any]:
        entry = {
            "time": datetime.now(timezone.utc).isoformat(),
            "job": decision.job,
            "purpose": decision.purpose,
            "inputs": {name: sorted(lbl.purposes) for name, lbl in decision.input_labels.items()},
            "combined_label": sorted(decision.combined_label.purposes),
            "allowed": decision.allowed,
            "mode": decision.mode,
            "outcome": decision.outcome,
            "reason": decision.reason,
            "code_sha256": decision.code_sha256,
            "approved_by": decision.approved_by,
            "isolated": decision.isolated,
            "sandbox_layers": decision.sandbox_layers,
        }
        self.entries.append(entry)
        if self.path:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        return entry
