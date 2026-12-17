"""Fingerprints: a short code that changes if a job's code changes.

We hash (SHA-256) the job's source code, *including* its @job(...) line, so
changing the declared purpose, inputs or output changes the fingerprint too.
"""

from __future__ import annotations

import hashlib
import inspect
from typing import Callable


def fingerprint_source(source: str) -> str:
    normalised = source.replace("\r\n", "\n")
    return hashlib.sha256(normalised.encode("utf-8")).hexdigest()


def fingerprint_func(func: Callable) -> str:
    return fingerprint_source(inspect.getsource(func))
