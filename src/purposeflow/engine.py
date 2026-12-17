"""The engine: checks every job before it runs.

For each job it:
  1. checks the job's declared purpose was approved and its code hasn't changed (if approvals are used),
  2. looks up the labels of the job's input tables and combines them (intersection),
  3. checks the job's purpose is in the combined label,
  4. in ENFORCE mode, blocks the job if not; in LOG mode, lets it run but records a violation,
  5. runs the job in its own locked-down process (isolation), giving it only copies of its inputs,
  6. gives the output table the combined label and remembers its parents (propagation),
  7. writes the decision to the audit log.

Step 6 is what stops "laundering": copying restricted data into a new
table does not wash the restriction off, because the new table inherits it.
Step 5 is what stops jobs passing data to each other behind the engine's back.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from .approvals import Approval
from .audit import AuditLog
from .errors import FlowViolation, JobError, PurposeflowError, UnknownTableError
from .fingerprint import fingerprint_func
from .job import Job
from .labels import Label, combine
from .sandbox import run_isolated
from .table import Row, Table


class Mode(str, Enum):
    ENFORCE = "enforce"  # block violations
    LOG = "log"  # allow, but record the violation (useful when rolling out a new rule)


@dataclass
class Decision:
    job: str
    purpose: str
    input_labels: dict[str, Label]
    combined_label: Label
    allowed: bool
    reason: str
    mode: str
    outcome: str = ""  # "ran", "blocked", "ran_with_violation", "error" or "skipped"
    code_sha256: Optional[str] = None
    approved_by: Optional[str] = None
    isolated: bool = False
    sandbox_layers: list[str] = field(default_factory=list)


@dataclass
class Engine:
    tables: dict[str, Table]
    mode: Mode = Mode.ENFORCE
    audit: AuditLog = field(default_factory=AuditLog)
    # Run each job in its own locked-down process. Secure by default.
    isolate: bool = True
    # OS-level sandbox around each isolated job: "auto" (use it if it passes its
    # self-test on this machine), "required" (refuse to run without it) or "off".
    os_sandbox: str = "auto"
    timeout: float = 30.0
    # None = trust declared purposes. A dict = every job must be approved, code unchanged.
    approvals: Optional[dict[str, Approval]] = None

    # ---- deciding --------------------------------------------------------

    def check(self, job: Job) -> Decision:
        """Decide whether a job may run. Has no side effects."""
        missing = [name for name in job.inputs if name not in self.tables]
        if missing:
            raise UnknownTableError(f"Job '{job.name}' reads unknown table(s): {', '.join(missing)}")

        input_labels = {name: self.tables[name].label for name in job.inputs}
        combined = combine(input_labels.values())
        problems: list[str] = []

        fingerprint = None
        approved_by = None
        if self.approvals is not None:
            fingerprint = job.fingerprint or (fingerprint_func(job.func) if job.func else None)
            approval = self.approvals.get(job.name)
            if approval is None:
                problems.append(f"job '{job.name}' has not been approved by a reviewer")
            elif approval.purpose != job.purpose:
                problems.append(
                    f"job declares purpose '{job.purpose}' but was approved for '{approval.purpose}'"
                )
            elif approval.sha256 != fingerprint:
                problems.append(
                    f"job's code has changed since {approval.approved_by} approved it; it must be re-approved"
                )
            else:
                approved_by = approval.approved_by

        if not combined.allows(job.purpose):
            culprits = []
            for name, lbl in input_labels.items():
                if lbl.allows(job.purpose):
                    continue
                origins = self.restricting_sources(name, job.purpose)
                if origins and origins != [name]:
                    culprits.append(f"{name} (which came from: {', '.join(origins)})")
                else:
                    culprits.append(name)
            problems.insert(
                0,
                f"'{job.purpose}' is not allowed: the combined input label is {combined}. "
                f"Restricted by: {'; '.join(culprits)}",
            )

        allowed = not problems
        if allowed:
            reason = f"'{job.purpose}' is allowed by the combined input label {combined}."
            if approved_by:
                reason += f" Purpose approved by {approved_by}."
        else:
            reason = ". ".join(p[0].upper() + p[1:] for p in problems) + "."

        return Decision(
            job=job.name,
            purpose=job.purpose,
            input_labels=input_labels,
            combined_label=combined,
            allowed=allowed,
            reason=reason,
            mode=self.mode.value,
            code_sha256=fingerprint,
            approved_by=approved_by,
            isolated=self.isolate,
        )

    # ---- running ---------------------------------------------------------

    def run(self, job: Job) -> Table:
        """Check a job, then run it if allowed. Raises FlowViolation if blocked."""
        if job.output in self.tables:
            # Tables are write-once. Overwriting would let a job rewrite history
            # (and could create loops in the lineage).
            raise PurposeflowError(f"Job '{job.name}' would overwrite existing table '{job.output}'")
        if self.isolate and not job.isolatable:
            raise PurposeflowError(
                f"Job '{job.name}' can't run isolated: define it at the top level of a .py file "
                "(or create the Engine with isolate=False for trusted code)"
            )

        decision = self.check(job)

        if not decision.allowed and self.mode is Mode.ENFORCE:
            decision.outcome = "blocked"
            self.audit.record(decision)
            raise FlowViolation(f"Blocked job '{job.name}': {decision.reason}")

        # The job only receives COPIES of the rows of the tables it declared.
        input_rows = [[dict(row) for row in self.tables[name].rows] for name in job.inputs]
        try:
            output_rows = self._execute(job, input_rows, decision)
        except Exception as e:
            # A crash is still a decision worth recording.
            decision.outcome = "error"
            decision.reason += f" Job failed: {e}"
            self.audit.record(decision)
            if isinstance(e, JobError):
                raise
            raise JobError(f"Job '{job.name}' crashed: {type(e).__name__}: {e}") from e

        output = Table(
            name=job.output,
            rows=output_rows,
            label=decision.combined_label,  # propagation
            parents=job.inputs,  # lineage
        )
        self.tables[output.name] = output

        decision.outcome = "ran" if decision.allowed else "ran_with_violation"
        self.audit.record(decision)
        return output

    def _execute(self, job: Job, input_rows: list[list[Row]], decision: Decision) -> list[Row]:
        if self.isolate:
            result, decision.sandbox_layers = run_isolated(
                job, input_rows, self.timeout, self.os_sandbox
            )
        else:
            if job.func is None:
                raise JobError(f"Job '{job.name}' has no code to run in this process")
            result = job.func(*input_rows)
        return _validated_rows(job, result)

    def run_pipeline(self, jobs: list[Job]) -> list[dict[str, Any]]:
        """Run jobs in order. Blocked or crashed jobs are recorded and the pipeline carries on.

        A job that needs the output of a failed job is skipped (and recorded), not run.
        """
        failed: dict[str, str] = {}  # output table -> job that failed to make it
        for j in jobs:
            missing = [name for name in j.inputs if name in failed and name not in self.tables]
            if missing:
                self._record_skip(j, missing, failed)
                failed[j.output] = j.name
                continue
            try:
                self.run(j)
            except (FlowViolation, JobError):
                failed[j.output] = j.name
        return self.decisions

    def _record_skip(self, job: Job, missing: list[str], failed: dict[str, str]) -> None:
        present = {n: self.tables[n].label for n in job.inputs if n in self.tables}
        why = "; ".join(f"'{m}' was not created because job '{failed[m]}' did not run" for m in missing)
        self.audit.record(
            Decision(
                job=job.name,
                purpose=job.purpose,
                input_labels=present,
                combined_label=Label(frozenset()),
                allowed=False,
                reason=f"Skipped: {why}.",
                mode=self.mode.value,
                outcome="skipped",
                isolated=self.isolate,
            )
        )

    @property
    def decisions(self) -> list[dict[str, Any]]:
        return self.audit.entries

    # ---- lineage ---------------------------------------------------------

    def ancestors(self, table_name: str) -> list[str]:
        """Every table this one was built from, each listed once.

        Uses a loop with a 'seen' set instead of recursion, so very long chains
        don't crash and shared ancestors are only visited once.
        """
        seen: list[str] = []
        stack = list(self.tables[table_name].parents)
        while stack:
            name = stack.pop()
            if name in seen:
                continue
            seen.append(name)
            stack.extend(self.tables[name].parents)
        return seen

    def restricting_sources(self, table_name: str, purpose: str) -> list[str]:
        """The SOURCE tables (no parents) behind this one whose labels forbid `purpose`."""
        candidates = [table_name] + self.ancestors(table_name)
        return sorted(
            name
            for name in candidates
            if not self.tables[name].parents and not self.tables[name].label.allows(purpose)
        )

    def lineage(self, table_name: str) -> list[str]:
        """Return a tree showing where a table's data came from.

        A table that appears more than once is printed in full only the first time.
        """
        if table_name not in self.tables:
            raise UnknownTableError(f"No table called '{table_name}'")
        lines: list[str] = []
        shown: set[str] = set()
        stack: list[tuple[str, int]] = [(table_name, 0)]
        while stack:
            name, depth = stack.pop()
            t = self.tables[name]
            kind = "source" if not t.parents else "derived"
            pad = "    " * depth
            if name in shown:
                lines.append(f"{pad}{name} (see above)")
                continue
            shown.add(name)
            lines.append(f"{pad}{name} {t.label} ({kind})")
            for parent in reversed(t.parents):
                stack.append((parent, depth + 1))
        return lines


def _validated_rows(job: Job, result: Any) -> list[Row]:
    """A job must return a list of rows (dicts with text keys). Anything else is an error."""
    if not isinstance(result, list) or not all(
        isinstance(r, dict) and all(isinstance(k, str) for k in r) for r in result
    ):
        raise JobError(f"Job '{job.name}' must return a list of rows (dicts), got {type(result).__name__}")
    return [dict(r) for r in result]
