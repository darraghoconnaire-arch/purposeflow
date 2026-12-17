"""Labels: the list of purposes a piece of data may be used for.

Think of a label as a sticker on a table that says, for example,
"may be used for: safety". A job that wants the data for "ads" must
check the sticker first.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .errors import LabelFileError


@dataclass(frozen=True)
class Label:
    """An immutable set of allowed purposes."""

    purposes: frozenset[str]

    @classmethod
    def of(cls, *purposes: str) -> "Label":
        """Shortcut: Label.of("ads", "safety")."""
        return cls(frozenset(purposes))

    def allows(self, purpose: str) -> bool:
        return purpose in self.purposes

    def __str__(self) -> str:
        if not self.purposes:
            return "{} (no purposes allowed)"
        return "{" + ", ".join(sorted(self.purposes)) + "}"


def combine(labels: Iterable[Label]) -> Label:
    """Combine the labels of several inputs into one.

    We use the INTERSECTION: only purposes that *every* input allows survive.
    So mixing data can make it more restricted, never less. If one input
    may only be used for safety, anything built from it may only be used
    for safety too.
    """
    labels = list(labels)
    if not labels:
        raise ValueError("combine() needs at least one label")
    allowed = labels[0].purposes
    for label in labels[1:]:
        allowed = allowed & label.purposes
    return Label(allowed)


def load_labels(path: Path) -> dict[str, Label]:
    """Read labels.json, which maps table name -> list of allowed purposes."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise LabelFileError(f"{path}: expected an object mapping table names to lists of purposes")
    labels = {}
    for table, purposes in raw.items():
        # A plain string like "safety" would silently become {s, a, f, e, t, y},
        # so insist on a real list of non-empty strings.
        if not isinstance(purposes, list) or not all(isinstance(p, str) and p.strip() for p in purposes):
            raise LabelFileError(
                f"{path}: label for '{table}' must be a list of purpose names, e.g. [\"safety\"]; got {purposes!r}"
            )
        labels[table] = Label(frozenset(purposes))
    return labels
