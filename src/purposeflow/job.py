"""Jobs: small programs that read tables and produce a new table.

Every job must say up front WHY it uses data (its purpose). That
declaration is what the engine checks against the data's labels.

Example:

    @job(purpose="safety", inputs=["messages"], output="spam_flags")
    def detect_spam(messages):
        ...
        return new_rows
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable, Optional

from .table import Row

JobFunction = Callable[..., list[Row]]


@dataclass(frozen=True)
class Job:
    name: str
    purpose: str
    inputs: tuple[str, ...]
    output: str
    func: Optional[JobFunction] = None
    # Where the job's code lives, so an isolated process can load it on its own.
    source_file: Optional[str] = None
    qualname: Optional[str] = None
    # Set when the job was described by the sandbox; otherwise computed on demand.
    fingerprint: Optional[str] = None

    @property
    def isolatable(self) -> bool:
        """Isolated jobs must be defined at the top level of a .py file,
        so a fresh process can find them by name."""
        if self.source_file is None or not self.source_file.endswith(".py"):
            return False
        return self.qualname is None or "<" not in self.qualname


def job(purpose: str, inputs: list[str], output: str) -> Callable[[JobFunction], Job]:
    """Decorator that turns a plain function into a Job."""
    if not inputs:
        raise ValueError("A job must read at least one table")

    def decorator(func: JobFunction) -> Job:
        return Job(
            name=func.__name__,
            purpose=purpose,
            inputs=tuple(inputs),
            output=output,
            func=func,
            source_file=os.path.realpath(func.__code__.co_filename),
            qualname=func.__qualname__,
        )

    return decorator
