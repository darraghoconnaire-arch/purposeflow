"""Command-line interface.

    purposeflow run      examples/messaging_demo [--mode enforce|log] [--audit audit.jsonl]
                         [--os-sandbox auto|required|off] [--no-isolation]
    purposeflow explain  examples/messaging_demo <table>
    purposeflow approve  examples/messaging_demo <job> --by "Reviewer Name" [--note "why"]
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path

from .approvals import load_approvals, save_approval
from .audit import AuditLog
from .engine import Engine, Mode
from .errors import PurposeflowError
from .fingerprint import fingerprint_func
from .job import Job
from .sandbox import OS_SANDBOX_MODES, describe_pipeline, os_sandbox_status
from .table import load_dataset


def load_pipeline_in_process(folder: Path) -> list[Job]:
    """Import <folder>/pipeline.py in THIS process. Only used with --no-isolation."""
    path = Path(folder) / "pipeline.py"
    spec = importlib.util.spec_from_file_location("purposeflow_user_pipeline", path)
    if spec is None or spec.loader is None:
        raise PurposeflowError(f"Could not load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return list(module.PIPELINE)


def load_jobs(folder: Path, isolate: bool, os_sandbox: str = "auto") -> list[Job]:
    if isolate:
        # The pipeline's code is loaded inside the sandbox, never in this process.
        return describe_pipeline(Path(folder) / "pipeline.py", os_sandbox=os_sandbox)
    return load_pipeline_in_process(folder)


def build_engine(
    folder: Path, mode: Mode, audit_path: Path | None, isolate: bool = True, os_sandbox: str = "auto"
) -> tuple[Engine, list[Job]]:
    tables = load_dataset(folder)
    jobs = load_jobs(folder, isolate, os_sandbox)
    approvals_path = Path(folder) / "approvals.json"
    approvals = load_approvals(approvals_path) if approvals_path.exists() else None
    engine = Engine(
        tables=tables,
        mode=mode,
        audit=AuditLog(audit_path),
        isolate=isolate,
        os_sandbox=os_sandbox,
        approvals=approvals,
    )
    return engine, jobs


def cmd_run(args: argparse.Namespace) -> int:
    isolate = not args.no_isolation
    engine, jobs = build_engine(args.folder, Mode(args.mode), args.audit, isolate, args.os_sandbox)
    print(f"purposeflow: running {len(jobs)} jobs in {args.mode.upper()} mode")
    if not isolate:
        print("  isolation: OFF (jobs run inside this process; trusted code only)")
    else:
        print("  isolation: on (each job in its own locked-down process)")
        status = os_sandbox_status()
        if args.os_sandbox == "off":
            print("  OS sandbox: off (--os-sandbox off)")
        elif status.ok:
            print(f"  OS sandbox: {status.reason}")
        else:
            print(f"  OS sandbox: WARNING, not in use: {status.reason}")
    if engine.approvals is None:
        print("  approvals: none (no approvals.json, so declared purposes are trusted)")
    else:
        print(f"  approvals: {len(engine.approvals)} job(s) approved in approvals.json")
    print()
    engine.run_pipeline(jobs)

    marks = {
        "ran": "ALLOWED ",
        "blocked": "BLOCKED ",
        "ran_with_violation": "VIOLATION (logged, not blocked)",
        "error": "ERROR   ",
        "skipped": "SKIPPED ",
    }
    for d in engine.decisions:
        inputs = " + ".join(
            f"{name}{{{', '.join(purposes)}}}" for name, purposes in d["inputs"].items()
        )
        approved = f"  (approved by {d['approved_by']})" if d["approved_by"] else ""
        print(f"  {marks[d['outcome']]}  {d['job']}  [purpose: {d['purpose']}]{approved}")
        print(f"            inputs: {inputs}")
        if not d["allowed"] or d["outcome"] == "error":
            print(f"            reason: {d['reason']}")
        print()

    problems = sum(1 for d in engine.decisions if not d["allowed"] or d["outcome"] == "error")
    print(f"Summary: {len(engine.decisions) - problems} allowed, {problems} violation(s) or error(s).")
    if args.audit:
        print(f"Audit log written to {args.audit}")
    # Non-zero exit code means "something was wrong", so CI systems notice.
    return 1 if problems else 0


def cmd_explain(args: argparse.Namespace) -> int:
    engine, jobs = build_engine(
        args.folder, Mode.ENFORCE, None, isolate=not args.no_isolation, os_sandbox=args.os_sandbox
    )
    engine.run_pipeline(jobs)
    if args.table not in engine.tables:
        producer = next((j for j in jobs if j.output == args.table), None)
        decision = next((d for d in engine.decisions if producer and d["job"] == producer.name), None)
        if decision and decision["outcome"] in ("blocked", "error", "skipped"):
            print(f"'{args.table}' was never created: job '{producer.name}' was {decision['outcome']}.")
            return 1
        print(f"No table called '{args.table}'.")
        return 1
    print("\n".join(engine.lineage(args.table)))
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    jobs = load_jobs(args.folder, isolate=True, os_sandbox=args.os_sandbox)
    job = next((j for j in jobs if j.name == args.job), None)
    if job is None:
        print(f"error: no job called '{args.job}' in the pipeline", file=sys.stderr)
        return 2
    fingerprint = job.fingerprint or fingerprint_func(job.func)
    approval = save_approval(Path(args.folder) / "approvals.json", job, fingerprint, args.by, args.note)
    print(
        f"Approved '{job.name}' for purpose '{approval.purpose}' by {approval.approved_by}\n"
        f"  code fingerprint: {approval.sha256[:16]}..."
    )
    return 0


def add_os_sandbox_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--os-sandbox",
        choices=OS_SANDBOX_MODES,
        default="auto",
        help="auto: use the OS sandbox if it passes its self-test (default); "
        "required: refuse to run without it; off: don't use it",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="purposeflow",
        description="Enforce purpose limitation on a small data pipeline.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run a pipeline and check every job")
    run.add_argument("folder", type=Path, help="folder with data/, labels.json and pipeline.py")
    run.add_argument("--mode", choices=[m.value for m in Mode], default="enforce")
    run.add_argument("--audit", type=Path, default=None, help="write the audit log to this file")
    run.add_argument("--no-isolation", action="store_true", help="run jobs in this process (trusted code only)")
    add_os_sandbox_option(run)
    run.set_defaults(func=cmd_run)

    explain = sub.add_parser("explain", help="show where a table's data came from")
    explain.add_argument("folder", type=Path)
    explain.add_argument("table")
    explain.add_argument("--no-isolation", action="store_true")
    add_os_sandbox_option(explain)
    explain.set_defaults(func=cmd_explain)

    approve = sub.add_parser("approve", help="record a reviewer's approval of a job's purpose")
    approve.add_argument("folder", type=Path)
    approve.add_argument("job")
    approve.add_argument("--by", required=True, help="the reviewer's name")
    approve.add_argument("--note", default="", help="why this purpose is appropriate")
    add_os_sandbox_option(approve)
    approve.set_defaults(func=cmd_approve)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except PurposeflowError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
