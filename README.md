# purposeflow

![tests](https://github.com/darraghoconnaire-arch/purposeflow/actions/workflows/tests.yml/badge.svg)

A tiny **information-flow-control** engine that enforces **purpose limitation**
on a data pipeline. I built it to understand the ideas in Meta's engineering post
[*Policy Zones: How Meta enforces purpose limitation at scale in batch processing systems*](https://engineering.fb.com/2025/07/23/security/policy-zones-meta-purpose-limitation-batch-processing-systems/) 
by Lucas Waye, Wenlong Dong, Boris Shulman, Yizhou Yan and Yuxuan Zhang (July 2025).

> Educational project. Not affiliated with Meta. Not a legal compliance tool.

## The problem

Under GDPR's **purpose limitation** principle (Article 5(1)(b)), personal data
collected for one purpose must not be reused for an incompatible one. A private
message you sent so the platform could deliver it, or check it for spam,
shouldn't quietly end up choosing which ads you see.

Promising that is easy. Proving it is hard. In a large company, data flows
through thousands of automated jobs that join, copy and summarise tables, and a
restriction attached to the original data is easily lost along the way. Copy
message data into a "stats" table, and the stats table looks like ordinary data.
Nobody can check every flow by hand.

Meta's answer, described in the post above, is **information flow control**:
attach the allowed purposes to the data itself, carry them through every job
automatically, and block any job whose purpose isn't allowed. purposeflow is a
small working model of that idea.

## What it does

- **Labels** every table with the purposes it may be used for (`labels.json`)
- Makes every job **declare its purpose** before it runs
- **Combines** input labels by intersection, so mixed data only gets *more* restricted
- **Propagates** labels to every table a job creates, so restrictions can't be washed off
- **Blocks** jobs whose purpose isn't allowed (`enforce` mode), or records them (`log` mode)
- **Fails closed**: a table with no label is never allowed to flow
- **Isolates** every job in layers: an operating-system sandbox (bubblewrap on
  Linux, seatbelt on macOS) that is **self-tested before it is trusted**,
  resource limits, an empty environment, a fresh process per job and a Python
  audit hook. No files, network or other programs, and nothing left behind for the next job
- Requires **approval**: a named reviewer signs off each job's purpose, and a
  code fingerprint catches any later change
- Writes an **audit log** (one JSON line per decision) explaining every decision

## Demo

```bash
git clone https://github.com/darraghoconnaire-arch/purposeflow.git
cd purposeflow
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
purposeflow run examples/messaging_demo --audit audit.jsonl
```

```
purposeflow: running 6 jobs in ENFORCE mode
  isolation: on (each job in its own locked-down process)
  OS sandbox: bubblewrap verified: blocks file reads, file writes and network
  approvals: 6 job(s) approved in approvals.json
  ...
  ALLOWED   message_stats  [purpose: safety]  (approved by Demo Reviewer)
            inputs: messages{safety}

  BLOCKED   ads_from_stats  [purpose: ads]  (approved by Demo Reviewer)
            inputs: message_stats{safety}
            reason: 'ads' is not allowed: the combined input label is {safety}.
                    Restricted by: message_stats (which came from: messages).
```

Approval is about the *declared purpose*. It never overrides the labels: the
reviewer approved `ads_from_stats` as an honest ads job, and it is still blocked
because its data came from messages.

The demo uses fake data with three source tables:

| Table | May be used for |
|---|---|
| `profile` | ads, analytics, safety |
| `messages` | safety |
| `purchases` | fraud, billing |

and six jobs:

| Job | Purpose | Reads | Result |
|---|---|---|---|
| `detect_spam` | safety | messages | ✅ allowed |
| `fraud_score` | fraud | purchases | ✅ allowed |
| `ads_by_city` | ads | profile | ✅ allowed |
| `build_ad_interests` | ads | profile + messages | ❌ blocked: direct leak |
| `message_stats` | safety | messages | ✅ allowed; output inherits `{safety}` |
| `ads_from_stats` | ads | message_stats | ❌ blocked: **laundering caught** |

The last row is the point of the project. Checking only the first step isn't
enough: message data copied into a "stats" table is still message data. Because
the label travels with the data, the ads job is still blocked.

Approve a job (a person reviews the code and signs off its purpose):

```bash
purposeflow approve examples/messaging_demo detect_spam --by "Your Name" --note "spam filter"
```

If anyone edits that job afterwards, even one line, the next run blocks it:

```
  BLOCKED   detect_spam  [purpose: safety]
            reason: Job's code has changed since Your Name approved it; it must be re-approved.
```

### Isolation layers

Each job runs inside five layers. If one fails, the next still holds; the
tests check the OS layer *with the audit hook switched off* to prove it.

| Layer | What it stops |
|---|---|
| OS sandbox: **bubblewrap** (Linux) / **seatbelt** (macOS) | The job sees almost no filesystem (Linux) or can't read your home folder (macOS); no network; no writing files |
| Resource limits | CPU time, memory (Linux), writing even one byte to a file, memory dumps |
| Clean environment | Inherited environment variables (where API keys often live); runs in an empty folder |
| Fresh process per job | Hidden state (e.g. global variables) passed from one job to the next |
| Python audit hook | Files, folder listings, network, other programs, `ctypes`, even without an OS sandbox |

The OS sandbox is only used after a **self-test** on your machine shows it
blocks a file read, a file write and a network connection. Otherwise
purposeflow says so clearly and runs with the other four layers:

```bash
purposeflow run examples/messaging_demo --os-sandbox auto      # default: use it if verified
purposeflow run examples/messaging_demo --os-sandbox required  # refuse to run without it
```

On Linux, install bubblewrap with `sudo apt install bubblewrap`. On macOS,
`sandbox-exec` is built in.

See where a table came from:

```bash
purposeflow explain examples/messaging_demo spam_flags
# spam_flags {safety} (derived)
#     messages {safety} (source)
```

## How it works

```
labels.json + data/*.csv ─► Tables (rows + label + parents)
pipeline.py ──(read inside the sandbox)──► Jobs (purpose, inputs, output, fingerprint)
approvals.json ──────────► who approved which purpose, for which code
                                │
                     ┌──────── Engine ──────────┐
                     │ approved + unchanged?     │
                     │ combine input labels      │
                     │ purpose allowed? ── no ───┼─► enforce: BLOCK / log: WARN
                     │ run job in a fresh,       │
                     │ locked-down process       │
                     │ output gets label +       │
                     │ parents (propagation)     │
                     └───────────┬───────────────┘
                                 ▼
                          audit.jsonl
```

| File | What it does |
|---|---|
| `src/purposeflow/labels.py` | `Label` and `combine()` (intersection) |
| `src/purposeflow/table.py` | `Table`, CSV loading, fail-closed label check |
| `src/purposeflow/job.py` | the `@job(purpose=..., inputs=..., output=...)` decorator |
| `src/purposeflow/engine.py` | check → block or run → propagate → audit |
| `src/purposeflow/sandbox.py` | OS sandbox (bubblewrap / seatbelt) + self-test, resource limits, clean environment, one fresh process per job |
| `src/purposeflow/_sandbox_child.py` | the locked-down process: blocks files, network, other programs |
| `src/purposeflow/approvals.py` | reviewer sign-off, stored in `approvals.json` |
| `src/purposeflow/fingerprint.py` | SHA-256 of each job's code, including its `@job(...)` line |
| `src/purposeflow/audit.py` | JSON Lines audit log |
| `src/purposeflow/cli.py` | `run`, `explain` and `approve` commands |

More detail is in [`docs/design.md`](docs/design.md).

## What Meta's system does that this doesn't

<!-- TODO: check each row against the post when you read it. -->

| Meta Policy Zones | purposeflow |
|---|---|
| Integrated with an exabyte-scale data warehouse | A few CSV files in memory |
| Parses real SQL to follow data through queries | Jobs are Python functions that declare their inputs |
| Runs across many real systems | One toy engine |
| Handles real-world exceptions and reviews | No exceptions at all |
| Finer-grained annotations | Table-level labels only |

## Security testing

The tests include jobs that deliberately try to get restricted data past the
engine ([`tests/test_attacks.py`](tests/test_attacks.py),
[`tests/test_isolation.py`](tests/test_isolation.py) with the attack jobs in
[`tests/sandbox_jobs.py`](tests/sandbox_jobs.py), and
[`tests/test_approvals.py`](tests/test_approvals.py)).

| Attack | Result |
|---|---|
| Direct leak (ads job reads messages) | ✅ blocked |
| Laundering through an intermediate table | ✅ blocked |
| Laundering through a chain of 3,000 jobs | ✅ blocked |
| "Diluting" messages with lots of allowed data | ✅ blocked |
| Overwriting a source table to relabel it | ✅ blocked |
| Editing the input data in place | ✅ prevented (jobs get copies) |
| Hiding data in a global variable for a later job | ✅ prevented (each job runs in a fresh process) |
| Writing data to a file | ✅ blocked by the sandbox |
| Reading the raw CSV directly, bypassing the engine | ✅ blocked by the sandbox |
| Listing folders to find data | ✅ blocked by the sandbox |
| Sending data over the network | ✅ blocked by the sandbox |
| Reading environment variables (e.g. API keys) | ✅ prevented (clean environment) |
| Using all the memory | ✅ stopped by a memory limit (Linux) |
| Any of the above with the audit hook **switched off** | ✅ still blocked by the OS sandbox and resource limits |
| A "sandbox" that doesn't actually block anything | ✅ rejected by the self-test, with a clear warning |
| Starting another program or shell command | ✅ blocked by the sandbox |
| Low-level tricks with `ctypes` | ✅ blocked by the sandbox |
| Pipeline file that reads secrets when loaded | ✅ blocked (pipelines are loaded inside the sandbox) |
| Job that never finishes | ✅ stopped by a timeout |
| Job **lying** about its purpose | ✅ needs a named reviewer's approval; any later code change is caught by the fingerprint |
| Even an approved liar trying to pass data on to ads | ✅ blocked: its output keeps the restriction |
| Malformed `labels.json` / `approvals.json` | ✅ rejected |
| Job crashes halfway, or a later job needs its output | ✅ recorded in the audit log; the later job is skipped |

Writing these tests found six real bugs, all fixed: in-place tampering,
malformed labels silently accepted, crashes missing from the audit log, a crash
on very long chains, exponential slowdown on pipelines with shared ancestors,
and the whole run crashing when a job's input had been blocked.

## Limitations

- **Isolation is defence in depth, not a guarantee.** Python's documentation
  says audit hooks alone aren't a sandbox, which is why there's an OS layer
  underneath. The bubblewrap layer is tested on Linux, locally and in CI. The
  **macOS seatbelt layer is self-tested at runtime but hasn't been through the
  same test suite**, and Apple marks `sandbox-exec` as deprecated. A production
  system would also use separate user accounts, containers or VMs.
- **Approval moves trust; it doesn't remove it.** A reviewer could approve a
  dishonest job. What the system guarantees is that every purpose has a named
  approver, any change is caught, and even an approved liar's output keeps
  its restriction.
- Labels are per table, not per column or row.
- There is no way to grant a reviewed exception to a label (sometimes called "declassification").
- Purpose names are plain strings; a typo fails safe (blocked) but isn't flagged as a typo.
- Jobs pass data as JSON, so values must be simple (text, numbers, lists, dicts).

## Running tests

```bash
pytest -v
```

93 tests cover label combining, blocking, log mode, fail-closed loading,
multi-hop laundering, lineage, the audit log, isolation layers (including the
OS layer on its own), approvals, deliberate attacks and scale. CI runs them on
Python 3.10, 3.12 and 3.13 with bubblewrap installed, and fails if the OS
sandbox isn't working.

## What I learned

<!-- TODO (write this yourself): 3–5 honest bullet points. -->

## How this was built

Built by Darragh O'Connaire with help from Claude, an AI coding assistant,
which wrote most of the code. I chose the problem, set the direction and
reviewed the result.
<!-- TODO: update this once you can explain each part in your own words, so it stays exactly true. -->

## Contact

<!-- TODO: add your LinkedIn link, e.g. "Questions or feedback? Reach me on [LinkedIn](https://www.linkedin.com/in/...)." -->

## Credits

Concept from Meta's engineering post linked above. All data in `examples/` is fake.
Code by Darragh O'Connaire, with Claude (Anthropic) as AI coding assistant.

## License

MIT
