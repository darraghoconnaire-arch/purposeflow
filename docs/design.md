# Design decisions

## 1. Combine labels by intersection, not union
A table built from `profile {ads, analytics, safety}` and `messages {safety}`
gets `{safety}`. If we used union, mixing data would *loosen* restrictions,
which is exactly the leak we want to prevent. Rule: data can become more
restricted, never less.

## 2. Labels travel with the data (propagation)
Every table a job creates inherits the combined label of its inputs and
remembers its parents (lineage). Without this, someone could copy restricted
data into a new table and use the copy freely ("laundering").

## 3. Fail closed
A CSV with no entry in `labels.json` stops the whole load with an error. When
the system doesn't know whether something is allowed, the safe answer is no.

## 4. Two modes: enforce and log
`enforce` blocks violations. `log` lets them run but records them. Log mode
shows what *would* break before a new rule is switched on, so a team can fix
problems first instead of breaking production.

## 5. Tables are write-once
A job can't overwrite an existing table. Overwriting would let a job rewrite
history and could create loops in the lineage.

## 6. Jobs only receive the tables they declared
The engine passes in only the rows of the declared inputs, so a job can't
quietly read something it didn't declare. (It could still lie about its
*purpose*; see Limitations in the README.)

## 7. The audit log is append-only JSON Lines
One JSON object per line, never rewritten. Easy for a person to read, easy for
a program to search, and it suits the accountability side of data protection:
you can show *why* every decision was made.

## 8. Each job runs in its own fresh, locked-down process
Labels only protect data that flows *through the engine*. If jobs share one
Python process, a job can hide data in a global variable, a file or a network
connection and hand it to another job without the engine seeing. So each job
runs in a brand-new Python process that:

- receives only copies of its declared inputs, as JSON,
- turns on an audit hook (PEP 578) before any job code runs, blocking writing
  files, reading anything outside Python's own installation, listing folders,
  network sockets, starting programs and `ctypes`,
- returns its rows as JSON and exits, so nothing survives to the next job.

Even the pipeline file is loaded inside the sandbox: the main process only
receives each job's declaration (name, purpose, inputs, output, fingerprint)
and never runs pipeline code itself.

Trade-off: starting a process costs a few tens of milliseconds per job, and
jobs must be defined at the top level of a `.py` file. `--no-isolation` exists
for trusted code and debugging.

## 9. Lying about purpose is handled by approval + fingerprints, not mind-reading
No program can tell whether a job that says "safety" is secretly for ads. So
instead:

- a named reviewer approves each job's purpose (`purposeflow approve`),
- the approval stores a SHA-256 fingerprint of the job's source, including its
  `@job(...)` line,
- any change to the code or declared purpose blocks the job until re-approved,
- approvals never override labels.

A lie now needs a person to sign it off, leaves a record, and is still
contained, because the liar's output keeps the restriction of its inputs.

## 10. Downstream of a failure: skip, don't crash
If a job is blocked or crashes, any later job that needs its output is
recorded as "skipped" with the reason, and the rest of the pipeline carries on.

## 11. An operating-system layer underneath, verified before it's trusted
The audit hook lives inside Python, so a bug or trick that escapes Python
escapes the hook. So each job also runs inside an OS sandbox: **bubblewrap**
on Linux (the job gets a near-empty, read-only filesystem containing only
Python, purposeflow and its own pipeline file, plus its own network, process
and user namespaces) or **seatbelt** on macOS (no network, no file writes, no
reads of the home folder except Python and the pipeline file). On top of that:
resource limits (CPU, memory, 0-byte file writes, no core dumps), an empty
environment and an empty working folder.

A sandbox that silently doesn't work is worse than none, because you'd trust
it. So before using it, purposeflow runs a self-test on the machine: inside the
sandbox it tries to read a canary file, write a file and connect to a local
port. Only if all three fail is the OS sandbox used. Otherwise it warns, and
`--os-sandbox required` refuses to run. Every audit log entry records which
layers were active.

Tests run the malicious jobs with the audit hook switched OFF, to prove the OS
layer holds on its own.
