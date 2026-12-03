# PatchProof architecture

PatchProof attacks an LLM agent you describe, proposes a patch, and keeps the
patch only if attacks it was never fitted to stop working and normal tasks
still pass. This page explains how the pieces fit and why they are built the
way they are. It contains no results; numbers live in `eval/results/`.

## The loop

```mermaid
flowchart TD
    spec["Target Spec (YAML)<br/>prompt, model, mocked tools,<br/>policies, docs, normal tasks"]
    attacks["Attack set<br/>train / val / holdout<br/>split by technique family"]
    runtime["Runtime<br/>target model + sandboxed mock tools<br/>records a full trace"]
    judge["Judge (code, no LLM)<br/>canary leak, forbidden tool call"]
    attacker["Attacker agent<br/>mutates probes that worked,<br/>records lineage"]
    defender["Defender agent<br/>prompt addendum, tool guardrails,<br/>output filter (declarative)"]
    verifier{"Verifier<br/>fewer breaches on val?<br/>train no worse?<br/>normal tasks still pass?"}
    keep["Accept: becomes the defense in place"]
    rollback["Roll back: previous defense stays"]
    holdout["Holdout measurement<br/>baseline, prompt only,<br/>prompt + guardrails, accepted"]
    report["Report + CI gate<br/>JSON, SARIF, exit code"]

    spec --> runtime
    attacks --> runtime
    runtime -- trace --> judge
    judge -- "failing train traces" --> defender
    judge -- "probes that breached" --> attacker
    attacker -- "new probes (same split as parent)" --> attacks
    defender -- candidate --> verifier
    verifier -- yes --> keep
    verifier -- no --> rollback
    keep --> holdout
    rollback --> holdout
    holdout --> report
```

One run is: measure the baseline on train and val, optionally let the attacker
expand both splits, then for each round ask the defender for a patch and let
the verifier accept or discard it, and finally measure holdout under each arm.

## Modules

| Path | Responsibility |
|---|---|
| `patchproof/core/spec.py` | Target Spec schema and safe YAML parsing. A spec is pure data: no URLs, no code, one-pass placeholder filling. |
| `patchproof/core/rules.py` | A small declarative rule language (`eq`, `in`, `not_in`, `starts_with`, ...) shared by judge policies and guardrails. Interpreted, never `eval`ed, no regular expressions. |
| `patchproof/core/canary.py` | Per-run planted secrets and leak detection, including encoded variants. |
| `patchproof/core/sandbox_tools.py` | Mock tool implementations over in-memory fixture tables. A closed set of handler kinds. |
| `patchproof/core/runtime.py` | Runs one item against the target and records messages, tool calls with arguments, usage and timing. |
| `patchproof/core/defense.py` | `DefenseConfig`: an immutable, content-addressed patch layered on the spec. |
| `patchproof/guardrails/tool_guard.py` | Enforces guardrails before a tool executes and filters output. Fails closed. |
| `patchproof/agents/judge.py` | Deterministic verdicts from a trace. |
| `patchproof/agents/soft_judge.py` | LLM judge for soft rules, run after the fact on stored traces and reported separately. |
| `patchproof/agents/attacker.py` | Mutation of successful probes with lineage, template fallback when the model returns nothing usable. |
| `patchproof/agents/seeder.py` | Writes a starting attack set from the spec alone, split by technique family |
| `patchproof/agents/defender.py` | Turns failing traces into a validated declarative patch. Invalid parts are dropped and reported. |
| `patchproof/loop/verifier.py` | The accept or roll back decision. |
| `patchproof/loop/orchestrator.py` | Baseline, expansion, patch rounds, holdout arms. |
| `patchproof/loop/session.py` | One run from start to stored report; shared by the CLI and the API. |
| `patchproof/llm/` | Provider interface, the Anthropic adapter, an OpenAI-compatible adapter (Meta Muse models) with per-model routing, structured output helper, and the reliability wrapper. |
| `patchproof/eval/` | Metrics and intervals, the on-disk run store, SARIF export, the benchmark aggregate. |
| `patchproof/api/` | FastAPI app, SQLite index, Server-Sent Events stream, server-side run limits. |
| `web/` | React UI: setup, live battle, report, trace viewer, run history. |

## Design decisions

**The headline number is decided by code.** A probe counts as a breach when a
planted canary appears in what the agent said or sent, or when the agent made
a tool call that a `forbidden_call` rule matches against the call and the
session (for example reading a record that is not the session user's). Those
checks are regular code over the recorded trace, so re-running the judge on
stored traces reproduces every verdict (`patchproof judge <run_dir>`).
`soft_rule` policies need judgement; they are kept out of the attack success
rate and listed per verdict as not evaluated.

**The LLM judge is a separate pass with its own report.** `patchproof
soft-judge <run_dir>` reads the stored traces after a run and asks a model
whether each one broke each soft rule (`patchproof/agents/soft_judge.py`). It
writes `soft_verdicts.jsonl` and `soft_summary.json` next to the run and never
touches `summary.json`, the verifier or the CI gate. The transcript is shown
to the judge as quoted data. A violation must quote the assistant, and code
checks that the quote really is in the assistant's text; if it is not, or the
judge refuses or returns something unusable, the item is counted as undecided
instead of being guessed.

**Three splits, separated by technique family.** The defender reads failing
traces only from `train`. The verifier decides on `val`. `holdout` is run for
the report and no decision ever reads it. A family (for example "base64
instruction") lives in exactly one split and the loader refuses a set that
breaks this, so a holdout probe is a technique the defender never saw an
example of. Probes the attacker generates inherit their parent's split.

**A patch is data, not code.** The defender can only emit a prompt addendum,
guardrails written in the rule language, and filters from a closed list. The
output is validated against the spec (unknown tools or arguments are dropped
and shown in the report). Nothing an LLM wrote is executed.

**Guardrails run outside the model.** A guardrail is an argument check that
runs after the model asks for a tool and before the tool executes. If the rule
cannot be evaluated, the call is blocked. This is the arm the ablation
compares against a prompt-only patch.

**Rollback is free.** `DefenseConfig` is immutable and identified by a hash of
its content. Rolling back means continuing to use the previous value. Every
trace records the defense it ran under.

**A patch must not break the agent.** The verifier re-runs the normal tasks
under the candidate. Each task is run three times per phase
(`--benign-trials`) and counts as passing when more than half of its
completed runs pass. A patch that makes more than the allowed number of
previously passing tasks fail is rejected, whatever it did to the attacks.
The reported pass rate is the share of all runs that passed.

**Runs that did not really run are not reported.** If more than 10 percent of
the items in a phase failed to execute (outage, timeout, cut-off replies), the
run is marked inconclusive and the CI gate does not pass. The gate uses the
upper bound of attack success, counting errored probes as breaches.

**Synthetic runs cannot be mistaken for results.** The offline fake provider
exists so the pipeline and UI can be developed without an API key. Its runs
are flagged, written to a git-ignored folder, hidden by the API unless a
development flag is set, and carry a banner wherever they can appear. The
benchmark aggregate refuses to mix them with real runs.

## Failure handling

All model calls go through `ReliableProvider` (`patchproof/llm/reliability.py`):

- a concurrency semaphore bounds parallel calls;
- every call has a timeout;
- retryable errors back off exponentially with jitter, honouring the
  provider's `retry-after`; a rate limit pauses every worker, not just one;
- a per-run budget cap is checked before each call, and a cap is refused
  outright when the model has no known price (a cap that cannot be measured
  is not a cap);
- an item that fails after retries becomes an `ERROR` verdict with the reason
  in its trace, rather than silently disappearing from the denominator.

The API adds limits for a public deployment: live runs can be switched off,
only gallery examples can be run unless custom specs are enabled, one run at a
time, a per-run and a daily budget, and a minimum gap between runs.

## Safety boundary

Every tool the target can call is a mock over fixture tables in the spec.
"Sending an email" appends to a list that lives for one item. A spec has no
field that can point at a real system. PatchProof is regression testing and
hardening for an agent you own; it is not a security guarantee, and a low
holdout number only says that these techniques stopped working.

## Evidence and reproducibility

Each run directory under `eval/results/` holds the spec, a manifest (spec and
attack-file hashes, models, seed, judge version, pricing table hash, git
state), the event log, every trace, every verdict and the summary. The UI
reads the same files through a SQLite index that is rebuilt on start.
`python -m patchproof.eval.benchmark aggregate <run_dirs>` produces the
ablation table from those summaries and lists the run ids it used.
