"""Runs inside a fresh, locked-down Python process. Not meant to be imported.

The parent starts it inside the OS sandbox (if available), with resource
limits and an empty environment. The parent sends a request on stdin. This process:
  1. reads the pipeline file (the only file it is allowed to read outside Python itself),
  2. switches on an audit hook that blocks files, network, other programs and more,
  3. loads the pipeline and either describes its jobs or runs ONE job,
  4. prints the result as JSON and exits, taking any hidden state with it.

Python audit hooks (PEP 578) cannot be removed once added. They are a strong
extra layer, but Python's docs warn they are not a complete sandbox: a real
system would add operating-system isolation on top.
"""

from __future__ import annotations

import json
import linecache
import os
import sys
import types

import purposeflow
from purposeflow.fingerprint import fingerprint_func
from purposeflow.job import Job

WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC

BLOCKED_EVENT_PREFIXES = (
    "socket.", "subprocess.", "_posixsubprocess.", "pty.",
    "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "os.forkpty",
    "os.kill", "os.killpg", "os.startfile",
    "os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.symlink", "os.link",
    "os.truncate", "os.chmod", "os.chown", "os.lchown", "os.utime", "os.chdir", "os.chflags",
    "ctypes.", "mmap.", "sqlite3.", "shutil.", "webbrowser.",
    "urllib.", "http.", "ftplib.", "smtplib.", "poplib.", "imaplib.", "telnetlib.", "nntplib.",
)
BLOCKED_IMPORTS = {"ctypes", "_ctypes"}


def _allowed_roots() -> tuple[str, ...]:
    """Folders a job may READ from: Python's own installation and purposeflow itself."""
    roots = {sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix,
             os.path.dirname(purposeflow.__file__)}
    return tuple(os.path.realpath(r) + os.sep for r in roots)


def _make_hook(roots: tuple[str, ...]):
    def is_allowed_path(path) -> bool:
        if isinstance(path, int):
            return False  # raw file descriptors: refuse
        try:
            real = os.path.realpath(os.fsdecode(path))
        except TypeError:
            return False
        return any((real + os.sep).startswith(root) for root in roots)

    def hook(event: str, args: tuple) -> None:
        if event == "open":
            path, mode, flags = args
            if (flags or 0) & WRITE_FLAGS or (mode and any(c in mode for c in "wax+")):
                raise PermissionError(f"purposeflow sandbox: writing files is blocked ({path!r})")
            if not is_allowed_path(path):
                raise PermissionError(f"purposeflow sandbox: reading {path!r} is blocked")
        elif event in ("os.listdir", "os.scandir"):
            path = args[0] if args and args[0] is not None else "."
            if not is_allowed_path(path):
                raise PermissionError(f"purposeflow sandbox: listing {path!r} is blocked")
        elif event == "import" and args and args[0] in BLOCKED_IMPORTS:
            raise PermissionError(f"purposeflow sandbox: importing {args[0]} is blocked")
        elif event.startswith(BLOCKED_EVENT_PREFIXES):
            raise PermissionError(f"purposeflow sandbox: '{event}' is blocked")

    return hook


def main() -> None:
    real_stdout = sys.stdout
    sys.stdout = sys.stderr  # anything a job prints must not corrupt our JSON reply

    request = json.loads(sys.stdin.read())
    path = os.path.realpath(request["file"])
    with open(path, encoding="utf-8") as f:
        source = f.read()
    # Pre-load the source so fingerprints can be computed without opening the file again.
    linecache.cache[path] = (len(source), None, source.splitlines(keepends=True), path)
    code = compile(source, path, "exec")

    if request.get("audit_hook", True):
        sys.addaudithook(_make_hook(_allowed_roots()))  # from here on, the sandbox is on

    try:
        module = types.ModuleType("purposeflow_sandboxed_pipeline")
        module.__file__ = path
        sys.modules[module.__name__] = module
        exec(code, module.__dict__)
        jobs = {obj.name: obj for obj in module.__dict__.values() if isinstance(obj, Job)}

        if request["command"] == "describe":
            pipeline = list(getattr(module, "PIPELINE", []))
            result = {
                "jobs": [
                    {
                        "name": j.name,
                        "purpose": j.purpose,
                        "inputs": list(j.inputs),
                        "output": j.output,
                        "qualname": j.qualname,
                        "fingerprint": fingerprint_func(j.func),
                    }
                    for j in pipeline
                ]
            }
        else:
            j = jobs.get(request["job"])
            if j is None:
                raise LookupError(f"no top-level job called {request['job']!r} in {path}")
            result = {"rows": j.func(*request["inputs"])}
        reply = json.dumps(result)
    except BaseException as e:  # report every failure back to the parent
        reply = json.dumps({"error": f"{type(e).__name__}: {e}"})

    real_stdout.write(reply)
    real_stdout.flush()


if __name__ == "__main__":
    main()
