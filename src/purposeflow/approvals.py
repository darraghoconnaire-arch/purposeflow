"""Approvals: a named reviewer signs off each job's declared purpose.

The engine can't read a programmer's mind, so it can't know if a job that
says "safety" is secretly doing ads. What it CAN do is make sure:

  * every job's purpose was approved by a named person, and
  * the code hasn't changed since (checked with a fingerprint).

So a lie needs someone to sign it off, and that leaves a trail.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .errors import ApprovalFileError
from .job import Job


@dataclass(frozen=True)
class Approval:
    purpose: str
    sha256: str
    approved_by: str
    approved_at: str
    note: str = ""


def load_approvals(path: Path) -> dict[str, Approval]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ApprovalFileError(f"{path}: expected an object mapping job names to approvals")
    approvals = {}
    for name, entry in raw.items():
        try:
            approvals[name] = Approval(**entry)
        except TypeError as e:
            raise ApprovalFileError(f"{path}: bad approval for '{name}': {e}") from e
    return approvals


def save_approval(path: Path, job: Job, fingerprint: str, approved_by: str, note: str = "") -> Approval:
    if not approved_by.strip():
        raise ApprovalFileError("An approval needs the reviewer's name")
    path = Path(path)
    raw = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    approval = Approval(
        purpose=job.purpose,
        sha256=fingerprint,
        approved_by=approved_by,
        approved_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        note=note,
    )
    raw[job.name] = asdict(approval)
    path.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return approval
