"""Parent side of isolation: start a fresh, locked-down process for each job.

Layers, from the outside in:

  1. OS sandbox (if available and proven to work on this machine):
       Linux -> bubblewrap: the job sees an almost empty filesystem (Python
                itself, purposeflow, and its own pipeline file, all read-only),
                no network, its own process and user namespace.
       macOS -> seatbelt (sandbox-exec): no network, no writing files,
                no reading your home folder except Python and the pipeline file.
  2. Resource limits: CPU time, memory, 0-byte file writes, no core dumps.
  3. Clean environment: no inherited environment variables (where secrets
     such as API keys often live) and an empty working folder.
  4. Separate process: nothing a job leaves behind survives to the next job.
  5. Python audit hook inside the process (see _sandbox_child.py).

The OS sandbox is only used after a self-test shows it really blocks a file
read, a file write and a network connection on THIS machine.
"""

from __future__ import annotations

import functools
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import purposeflow

from .errors import JobError, PurposeflowError
from .job import Job
from .table import Row

OS_SANDBOX_MODES = ("auto", "required", "off")
PYTHON = [sys.executable, "-I", "-B", "-X", "utf8"]
CHILD = PYTHON + ["-m", "purposeflow._sandbox_child"]
MEMORY_LIMIT_BYTES = 2 * 1024**3


@dataclass(frozen=True)
class OSSandboxStatus:
    name: Optional[str]  # "bubblewrap", "seatbelt" or None
    ok: bool
    reason: str


# ---- which files a job may read ---------------------------------------------


def _python_paths() -> list[str]:
    """Python's own installation and purposeflow itself, as written (may be shortcuts)."""
    paths = {
        sys.prefix,
        sys.base_prefix,
        sys.exec_prefix,
        sys.base_exec_prefix,
        os.path.dirname(purposeflow.__file__),
        os.path.dirname(sys.executable),
    }
    return sorted(os.path.abspath(p) for p in paths if p)


def _python_read_paths() -> list[str]:
    return sorted({os.path.realpath(p) for p in _python_paths()})


def _shortcuts(paths: list[str]) -> list[tuple[str, str]]:
    """(target, link) pairs for every symlink on the way to each path.

    Python is often installed behind shortcuts (symlinks). Inside the sandbox
    we recreate them, or Python can't find itself.
    """
    links: dict[str, str] = {}
    for path in paths:
        parts = os.path.abspath(path).split(os.sep)
        current = os.sep
        for part in parts[1:]:
            current = os.path.join(current, part)
            if os.path.islink(current) and current not in links:
                links[current] = os.path.realpath(current)
    return sorted((target, link) for link, target in links.items())


# ---- Linux: bubblewrap -------------------------------------------------------


def _bwrap_command(expose: list[str]) -> list[str]:
    cmd = [
        "bwrap",
        "--die-with-parent",
        "--new-session",
        "--unshare-all",  # new network (no access), process, user, IPC... namespaces
        "--cap-drop", "ALL",
        "--clearenv",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--chdir", "/tmp",
    ]
    for top in ("/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin"):
        if os.path.islink(top):
            cmd += ["--symlink", os.readlink(top), top]
        elif os.path.isdir(top):
            cmd += ["--ro-bind", top, top]
    wanted = _python_paths() + [os.path.abspath(p) for p in expose] + [sys.executable]
    bound = sorted({os.path.realpath(p) for p in wanted})
    for path in bound:
        cmd += ["--ro-bind", path, path]
    mounted = bound + [top for top in ("/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin") if os.path.exists(top)]
    for target, link in _shortcuts(wanted):
        # A shortcut inside a folder we already mounted is there already.
        if not any(link == m or link.startswith(m + os.sep) for m in mounted):
            cmd += ["--symlink", target, link]
    return cmd + ["--"]


# ---- macOS: seatbelt ---------------------------------------------------------


def _seatbelt_command(expose: list[str]) -> list[str]:
    def q(p: str) -> str:
        return '"' + p.replace("\\", "\\\\").replace('"', '\\"') + '"'

    home = os.path.realpath(os.path.expanduser("~"))
    denied_reads = [home, "/private/tmp", "/private/var/folders", "/Volumes"]
    allowed_reads = sorted(
        set(_python_read_paths() + _python_paths())
        | {os.path.realpath(p) for p in expose}
        | {os.path.abspath(p) for p in expose}
    )
    python_bins = {os.path.realpath(sys.executable), sys.executable}
    profile = "\n".join(
        [
            "(version 1)",
            "(allow default)",
            "(deny network*)",
            "(deny process-fork)",
            "(deny process-exec)",
            "(allow process-exec " + " ".join(f"(literal {q(p)})" for p in python_bins) + ")",
            "(deny file-write*)",
            '(allow file-write* (literal "/dev/null"))',
            "(deny file-read* " + " ".join(f"(subpath {q(p)})" for p in denied_reads) + ")",
            "(allow file-read* "
            + " ".join(f"(subpath {q(p)})" for p in allowed_reads)
            + ")",
        ]
    )
    return ["/usr/bin/sandbox-exec", "-p", profile]


def _os_wrapper(expose: list[str]) -> tuple[Optional[str], list[str]]:
    if sys.platform.startswith("linux") and shutil.which("bwrap"):
        return "bubblewrap", _bwrap_command(expose)
    if sys.platform == "darwin" and os.path.exists("/usr/bin/sandbox-exec"):
        return "seatbelt", _seatbelt_command(expose)
    return None, []


# ---- resource limits and clean environment -----------------------------------


def _limit_resources(cpu_seconds: int) -> None:  # runs in the child, before Python starts
    import resource

    limits = [
        (resource.RLIMIT_CPU, cpu_seconds),
        (resource.RLIMIT_FSIZE, 0),  # may not write even one byte to a file
        (resource.RLIMIT_CORE, 0),  # no memory dumps on disk
    ]
    if sys.platform.startswith("linux"):
        limits.append((resource.RLIMIT_AS, MEMORY_LIMIT_BYTES))
    for which, value in limits:
        try:
            resource.setrlimit(which, (value, value))
        except (ValueError, OSError):
            pass


def _clean_env() -> dict[str, str]:
    return {"PATH": "/usr/bin:/bin"}


def _spawn(cmd: list[str], stdin: str, timeout: float) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory(prefix="purposeflow-job-") as empty_dir:
        kwargs: dict[str, Any] = dict(
            input=stdin,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
            env=_clean_env(),
            cwd=empty_dir,
        )
        if os.name == "posix":
            cpu = max(1, int(timeout) + 1)
            kwargs["preexec_fn"] = functools.partial(_limit_resources, cpu)
        return subprocess.run(cmd, **kwargs)


# ---- self-test: prove the OS sandbox works before trusting it ----------------

_SELF_TEST = r"""
import socket, sys
canary, port = sys.argv[1], int(sys.argv[2])
leaks = []
try:
    open(canary).read(); leaks.append("read")
except Exception: pass
try:
    open(canary + ".new", "w").write("x"); leaks.append("write")
except Exception: pass
try:
    s = socket.create_connection(("127.0.0.1", port), timeout=2); s.close(); leaks.append("network")
except Exception: pass
print("LEAKS:" + ",".join(leaks))
"""


@functools.lru_cache(maxsize=1)
def os_sandbox_status() -> OSSandboxStatus:
    name, wrapper = _os_wrapper([])
    if name is None:
        return OSSandboxStatus(None, False, f"no OS sandbox available on {sys.platform}")
    canary_dir = tempfile.mkdtemp(prefix="purposeflow-canary-")
    canary = os.path.join(canary_dir, "secret.txt")
    Path(canary).write_text("canary")
    listener = socket.socket()
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        try:
            proc = _spawn(wrapper + PYTHON + ["-c", _SELF_TEST, canary, str(port)], "", 20)
        except (OSError, subprocess.SubprocessError) as e:
            return OSSandboxStatus(name, False, f"{name} could not start: {e}")
        out = proc.stdout.strip()
        if proc.returncode != 0 or not out.startswith("LEAKS:"):
            return OSSandboxStatus(name, False, f"{name} self-test failed: {proc.stderr.strip()[-300:]}")
        leaks = [x for x in out[len("LEAKS:"):].split(",") if x]
        if leaks:
            return OSSandboxStatus(name, False, f"{name} did not block: {', '.join(leaks)}")
        return OSSandboxStatus(name, True, f"{name} verified: blocks file reads, file writes and network")
    finally:
        listener.close()
        shutil.rmtree(canary_dir, ignore_errors=True)


# ---- calling the child --------------------------------------------------------


def _call(
    request: dict[str, Any], timeout: float, os_sandbox: str, audit_hook: bool = True
) -> tuple[dict[str, Any], list[str]]:
    if os_sandbox not in OS_SANDBOX_MODES:
        raise PurposeflowError(f"os_sandbox must be one of {OS_SANDBOX_MODES}, got {os_sandbox!r}")
    request = dict(request, audit_hook=audit_hook)
    cmd = list(CHILD)
    layers = ["separate-process", "clean-environment"]
    if os.name == "posix":
        layers.append("resource-limits")
    if audit_hook:
        layers.append("audit-hook")

    if os_sandbox != "off":
        status = os_sandbox_status()
        if status.ok:
            _, wrapper = _os_wrapper([request["file"]])
            cmd = wrapper + cmd
            layers.insert(0, status.name)
        elif os_sandbox == "required":
            raise PurposeflowError(f"An OS sandbox is required but unavailable: {status.reason}")

    try:
        proc = _spawn(cmd, json.dumps(request), timeout)
    except subprocess.TimeoutExpired as e:
        raise JobError(f"timed out after {timeout} seconds") from e
    try:
        reply = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        detail = proc.stderr.strip()[-500:] or f"exit code {proc.returncode}"
        raise JobError(f"isolated process failed: {detail}") from e
    if "error" in reply:
        raise JobError(reply["error"])
    return reply, layers


def describe_pipeline(path: Path, timeout: float = 30, os_sandbox: str = "auto") -> list[Job]:
    """Load a pipeline file INSIDE the sandbox and return its jobs' declarations.

    The parent process never runs the pipeline's code at all.
    """
    path = Path(path).resolve()
    try:
        reply, _ = _call({"command": "describe", "file": str(path)}, timeout, os_sandbox)
    except JobError as e:
        raise PurposeflowError(f"Could not load {path}: {e}") from e
    return [
        Job(
            name=j["name"],
            purpose=j["purpose"],
            inputs=tuple(j["inputs"]),
            output=j["output"],
            source_file=str(path),
            qualname=j["qualname"],
            fingerprint=j["fingerprint"],
        )
        for j in reply["jobs"]
    ]


def run_isolated(
    job: Job,
    input_rows: list[list[Row]],
    timeout: float = 30,
    os_sandbox: str = "auto",
    _audit_hook: bool = True,  # only switched off by tests, to prove the OS layer on its own
) -> tuple[Any, list[str]]:
    reply, layers = _call(
        {"command": "run", "file": job.source_file, "job": job.name, "inputs": input_rows},
        timeout,
        os_sandbox,
        audit_hook=_audit_hook,
    )
    return reply["rows"], layers
