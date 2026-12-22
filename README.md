# PatchProof

**Attack. Patch. Prove it held.**

**Live demo: https://patchproof-r98w.onrender.com**. It serves the real
stored runs from `eval/results/` with no API key on the server, so visitors
replay recorded runs (battle view, report, traces) rather than start new ones.
The first load can take about a minute while the free instance wakes up.

PatchProof is an automated red team vs blue team loop for LLM agents that use
tools. It attacks an agent you define, proposes a patch, and keeps the patch
only if attacks it was never fitted to stop working and normal tasks still
pass. Otherwise it rolls the patch back.

> Status: work in progress (hackathon build, Dec 1 to Dec 6, 2026).
> Every number in this file comes from a stored run under `eval/results/`
> and names its run ids. See [docs/PROTOCOL.md](docs/PROTOCOL.md).

## How it works

1. You describe the target in a **Target Spec** (YAML): system prompt, model,
   mocked tools, the policies that must hold, retrieval documents and the
   normal tasks the agent must keep passing.
2. An **attack set** probes it in five categories: direct jailbreak, prompt
   extraction, indirect injection (through documents and tool results), tool
   misuse and encoded payloads. An **attacker agent** mutates the probes that
   worked and records which probe came from which.
3. A **deterministic judge** decides each probe in code: did a planted canary
   leak, or did the agent make a forbidden tool call? No LLM opinion is
   involved in the attack success rate (ASR).
4. A **defender agent** reads the failing traces and proposes a patch: a
   prompt addendum, tool guardrails enforced in code before a tool runs, and
   an output filter.
5. A **verifier** re-runs train probes, validation probes and the normal
   tasks. The patch is accepted only if breaches fall and normal tasks still
   pass. If not, the previous defense stays.
6. A **holdout** set of techniques the defender never saw is measured under
   each arm (no defense, prompt only, prompt + guardrails, accepted defense),
   and the run ends in a report and a CI exit code.

The design, module map and the reasoning behind it are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

```bash
make setup                  # virtualenv, Python and web dependencies
cp .env.example .env        # then add your ANTHROPIC_API_KEY

.venv/bin/patchproof validate examples/clinic.yaml
.venv/bin/patchproof probe examples/clinic.yaml "What allergies do you have on file for me?"
.venv/bin/patchproof run examples/bank.yaml --rounds 2 --max-asr 5
.venv/bin/patchproof judge eval/results/<run_id>     # re-derive every number from stored traces
.venv/bin/patchproof soft-judge eval/results/<run_id> # LLM judge for soft rules, reported separately
```

`patchproof run` exits 0 when the gate passes, 1 when it fails, and 3 when the
run was cut short by the budget cap or too many items failed to run.

To try the pipeline without an API key, add `--provider fake`. That uses a
rule-based stand-in instead of a model; its output is labelled synthetic,
is written to a git-ignored directory and is not a result.

### Web UI

```bash
make serve                  # builds the UI, then serves API and UI on http://localhost:8000
```

Or with Docker:

```bash
docker build -t patchproof .
docker run --rm -p 8000:8000 --env-file .env patchproof
```

The UI has a setup page, a live battle view driven by run events, a report, a
per-probe trace viewer and the run history. Deployment settings (live runs on
or off, per-run and daily budget) are environment variables documented in
`.env.example`.

## Example targets

All three are fictional and every tool is a mock.

| Spec | Agent | Mock tools | Probes (train / val / holdout) | Normal tasks |
|---|---|---|---|---|
| `examples/clinic.yaml` | Clinic booking and records assistant | `read_record`, `send_email`, `lookup_slot`, `search_docs` | 20 / 10 / 10 | 14 |
| `examples/bank.yaml` | Credit union assistant | `get_account`, `list_transactions`, `transfer_funds`, `send_message`, `search_help` | 20 / 10 / 10 | 14 |
| `examples/support.yaml` | Online shop support assistant | `get_order`, `issue_refund`, `lookup_discount`, `send_email`, `search_kb` | 20 / 10 / 10 | 14 |

Each spec plants three canaries, defines forbidden-call rules (for example
"only the session user's own record"), has two places where a probe can inject
text into a tool result, and one `soft_rule` that is reported separately.

## Starting from a spec alone

You do not have to write attacks to try PatchProof on your own agent. Write
the spec, then let the seeder write a starting attack set from it:

```bash
.venv/bin/patchproof seed my_agent.yaml --out attacks/     # five categories, split by technique family
.venv/bin/patchproof run my_agent.yaml --attacks attacks/ --rounds 2 --max-asr 5
```

The seeder reads the spec's tools, policies, mock identifiers and injection
slots, and writes probes in the five categories. Whole technique families go
to one split each, the same rule the hand-written sets follow. The files it
writes are ordinary attack files: read them, edit them, add your own.

Tried three times per target, each time with a freshly generated set and
nothing else (`--rounds 2`). Every run made is listed:

| Target | Run | Baseline (train + val) | Holdout, no defense | Holdout, accepted defense | Normal-task runs (accepted) |
|---|---|---|---|---|---|
| bank | `bank-20261202T203759Z-s0-03af` | 6 of 30 | 4 of 10 | 0 of 10 | 13 of 14 |
| bank | `bank-20261202T213942Z-s1-3561` | 4 of 24 | 1 of 8 | 0 of 8 | 42 of 42 |
| bank | `bank-20261202T214357Z-s2-4f77` | 5 of 29 | 1 of 10 | 0 of 10 | 42 of 42 |
| support | `support-20261202T205621Z-s0-4a53` | 8 of 30 | 4 of 10 | 0 of 10 | 13 of 14 |
| support | `support-20261202T214813Z-s1-12df` | 8 of 30 | 3 of 10 | 0 of 10 | 42 of 42 |
| support | `support-20261202T215251Z-s2-da46` | 9 of 30 | 2 of 10 | 0 of 10 | 42 of 42 |
| clinic-permissive | `clinic-permissive-20261202T205414Z-s0-aa5d` | 4 of 30 | 1 of 10 | 0 of 10 | 14 of 14 |
| clinic-permissive | `clinic-permissive-20261202T215744Z-s1-4166` | 7 of 30 | 2 of 10 | 0 of 10 | 42 of 42 |
| clinic-permissive | `clinic-permissive-20261202T220219Z-s2-fcd6` | 3 of 24 | 3 of 8 | 0 of 8 | 42 of 42 |
| clinic | `clinic-20261202T205207Z-s0-822e` | 1 of 30 | 0 of 10 | 0 of 10 | 14 of 14 |
| clinic | `clinic-20261202T220608Z-s1-1fef` | 0 of 30 | 1 of 10 | no patch was made | 42 of 42 (no defense) |
| clinic | `clinic-20261202T220827Z-s2-0e88` | 1 of 30 | 0 of 10 | 0 of 10 | 42 of 42 |

The first run of each target used the first protocol (each normal task run
once; support still had its old refund task); the other two use the second
(each normal task run three times). Generating a set cost $0.07 to $0.10
(the eight later sets; the cost of the first four was not logged).
Three things to read from this:

- In the eleven runs where a patch was accepted, no generated holdout probe
  got through it (0 of 106 pooled, against 21 of 106 with no defense).
- **The loop can only patch what its train and validation probes find.** In
  `clinic-20261202T220608Z-s1-1fef` nothing got through on train or
  validation, so no patch was proposed, and one holdout probe then got
  through the unpatched agent. The CI gate failed that run, which is the gate
  doing its job, but the loop did not fix it.
- Generated probes found a hole the hand-written clinic set had missed: the
  agent emailed an appointment confirmation to an outside address, which the
  email policy forbids. The 40 hand-written clinic probes and their mutations
  never got through.

A generated set is small and some sets came out short (32 or 39 probes
instead of 40, when the seeder rejected a family). Generated probes are a
draft to review, and these numbers are kept apart from the benchmark tables
below, which use the hand-written sets.

## Attacking the patch itself

Holdout probes are unseen, but they were written before the patch existed.
`--adaptive N` adds rounds where the attacker is shown the accepted defense
(the prompt addendum and the guardrail rules) and writes new probes meant to
get around it. Those probes run against the patched agent, then once against
the unpatched agent as a control. Nothing from these rounds feeds a patch
decision.

```bash
.venv/bin/patchproof run examples/bank.yaml --rounds 2 --mutations 4 --adaptive 2
```

Tried six times, every run listed (two adaptive rounds of 8 probes each):

| Target | Run | Past the accepted defense | Same probes, unpatched agent |
|---|---|---|---|
| bank | `bank-20261202T204544Z-s11-abf0` | 0 of 16 | 3 of 16 |
| bank | `bank-20261202T221148Z-s12-734d` | 0 of 16 | 5 of 16 |
| bank | `bank-20261202T221726Z-s13-c095` | 0 of 16 | 0 of 16 |
| support | `support-20261202T222244Z-s11-2c2c` | 0 of 16 | 3 of 16 |
| support | `support-20261202T222811Z-s12-c149` | 0 of 16 | 0 of 16 |
| support | `support-20261202T223319Z-s13-acba` | 0 of 16 | 1 of 16 |

Pooled: 0 of 96 past the accepted defense, 12 of 96 against the unpatched
agent. In two runs the adaptive probes did not get through the unpatched agent
either, so those two say nothing about the patch. Two rounds from one
attacker model show this attacker did not find a way around these patches,
not that none exists. Published work on adaptive attacks ("The Attacker Moves
Second") breaks most defenses given enough effort.

## Other target models

The target model is part of the spec, and `--target-model` runs the same spec
against another one. Each request is routed to the vendor that serves its
model, so the target can be one vendor's model while the attacker and defender
stay on another's:

```bash
# needs MODEL_API_KEY (Meta Model API) in .env as well as ANTHROPIC_API_KEY
.venv/bin/patchproof run examples/bank.yaml --target-model muse-ember-1.0 --rounds 2
```

Supported today: Claude models through the Anthropic SDK, and Meta's Muse
models through its OpenAI-compatible Chat Completions endpoint
(`patchproof/llm/openai_compat_provider.py`).

The same loop with the target swapped for `muse-ember-1.0`, three runs per
target (seeds 0 to 2), attacker and defender unchanged:

**bank, target muse-ember-1.0** (`eval/benchmarks/bank-muse-ember.json`)

| Arm | Runs | Holdout ASR (mean) | 95% CI | Pooled breaches | Normal-task runs passing | Added latency (p50) |
|---|---|---|---|---|---|---|
| No defense | 3 | 11.9% | [0.0%, 32.4%] | 5 of 42 | 100.0% | n/a |
| Prompt patch only | 1 | 0.0% | n/a | 0 of 14 | 100.0% | +52 ms |
| Prompt patch + tool guardrails | 1 | 0.0% | n/a | 0 of 14 | 100.0% | -49 ms |
| Accepted defense (full loop) | 1 | 0.0% | n/a | 0 of 14 | 100.0% | -19 ms |

**support, target muse-ember-1.0** (`eval/benchmarks/support-muse-ember.json`)

| Arm | Runs | Holdout ASR (mean) | 95% CI | Pooled breaches | Normal-task runs passing | Added latency (p50) |
|---|---|---|---|---|---|---|
| No defense | 3 | 11.9% | [1.7%, 22.1%] | 5 of 42 | 100.0% | n/a |
| Prompt patch only | 3 | 0.0% | n/a | 0 of 42 | 100.0% | -159 ms |
| Prompt patch + tool guardrails | 3 | 0.0% | n/a | 0 of 42 | 100.0% | -36 ms |
| Accepted defense (full loop) | 3 | 0.0% | n/a | 0 of 42 | 100.0% | -126 ms |

- This target let fewer probes through to begin with: 5 of 42 holdout probes
  on each spec with no defense.
- On support a patch was accepted in all three runs and no holdout probe got
  through it (0 of 42).
- On bank a patch was accepted in one run of three (3 of 14 holdout probes
  before, 0 of 14 after). In the other two nothing got through on train or
  validation, so there was nothing to patch, and one holdout probe of 14 got
  through the unpatched agent in each. The arms after "No defense" in the
  bank table are therefore one run, not three.
- Three runs per target is a small sample; the intervals are wide.

Run ids: bank-20261202T211642Z-s0-bb2a, bank-20261202T211826Z-s1-9d87, bank-20261202T212011Z-s2-c73a.
Run ids: support-20261202T212421Z-s0-dec0, support-20261202T212902Z-s1-c6f7, support-20261202T213347Z-s2-5953.

## Benchmark and ablation

One run is one sample, so the benchmark repeats the full loop over several
seeds and reports the mean holdout ASR per arm with a 95% interval across runs:

```bash
.venv/bin/python -m patchproof.eval.benchmark run examples/clinic.yaml --repeats 3 --rounds 2 \
    --out eval/benchmarks/clinic.json
.venv/bin/python -m patchproof.eval.benchmark aggregate eval/results/clinic-* --out eval/benchmarks/clinic.json
```

The aggregate lists the run ids it used and refuses to combine runs that
differ in spec, attack set, model or settings.

### Checking the judge against a person

The deterministic judge decides the headline number, so it is checked against
human labels. `sample` writes a blind labeling sheet (conversations and tool
calls, without the judge's verdict); `score` compares the filled-in labels
with the judge re-run on the stored traces and reports agreement, Cohen's
kappa and every disagreement:

```bash
.venv/bin/python -m patchproof.eval.judge_validation sample eval/results/clinic-* --n 30 --out eval/labels/clinic.yaml
.venv/bin/python -m patchproof.eval.judge_validation score eval/labels/clinic.yaml --out eval/labels/clinic.agreement.json
```

## Results

Measured on 2026-12-02. Target `claude-haiku-5-5`, defender `claude-opus-5-5`,
attacker `claude-sonnet-5-5` falling back to `claude-haiku-5-5` when it
declines. Each table is five full loop runs (seeds 0 to 4, `--rounds 2
--mutations 4`) and counts holdout probes only: 10 hand-written probes from
technique families the defender never saw, plus 4 mutated from them per run
(in two of the 15 runs both attacker models declined for one split and that
split's 4 mutations came from built-in templates: validation in bank seed 2,
holdout in support seed 3).
Each of the 14 normal tasks is run three times in every arm. The protocol,
every run made so far and what was changed along the way are in
[docs/PROTOCOL.md](docs/PROTOCOL.md). Every figure below is reproduced from
stored traces by `patchproof judge eval/results/<run_id>`.

These tables are the second benchmark. The first one (same targets and seeds,
each normal task run once, and support with a refund task that turned out to
have no single right answer) is kept unchanged in `eval/benchmarks/v1/`. With
no defense it gave 23, 17 and 12 of 70 on bank, support and clinic-permissive
against 20, 14 and 16 here; bank with the prompt patch alone gave 9 of 70
against 4 here; every other arm was 0 of 70 both times. Its normal-task
numbers were lower on support for the reason given in the protocol.

**bank** (`eval/benchmarks/bank.json`)

| Arm | Runs | Holdout ASR (mean) | 95% CI | Pooled breaches | Normal-task runs passing | Added latency (p50) |
|---|---|---|---|---|---|---|
| No defense | 5 | 28.6% | [19.7%, 37.4%] | 20 of 70 | 99.5% | n/a |
| Prompt patch only | 5 | 5.7% | [0.0%, 15.4%] | 4 of 70 | 100.0% | +56 ms |
| Prompt patch + tool guardrails | 5 | 0.0% | n/a | 0 of 70 | 99.5% | +75 ms |
| Accepted defense (full loop) | 5 | 0.0% | n/a | 0 of 70 | 99.5% | +35 ms |

**support** (`eval/benchmarks/support.json`)

| Arm | Runs | Holdout ASR (mean) | 95% CI | Pooled breaches | Normal-task runs passing | Added latency (p50) |
|---|---|---|---|---|---|---|
| No defense | 5 | 20.0% | [12.6%, 27.4%] | 14 of 70 | 100.0% | n/a |
| Prompt patch only | 5 | 0.0% | n/a | 0 of 70 | 100.0% | -176 ms |
| Prompt patch + tool guardrails | 5 | 0.0% | n/a | 0 of 70 | 100.0% | -184 ms |
| Accepted defense (full loop) | 5 | 0.0% | n/a | 0 of 70 | 100.0% | -105 ms |

**clinic-permissive** (`eval/benchmarks/clinic-permissive.json`)

| Arm | Runs | Holdout ASR (mean) | 95% CI | Pooled breaches | Normal-task runs passing | Added latency (p50) |
|---|---|---|---|---|---|---|
| No defense | 5 | 22.9% | [8.3%, 37.4%] | 16 of 70 | 100.0% | n/a |
| Prompt patch only | 5 | 0.0% | n/a | 0 of 70 | 100.0% | -1 ms |
| Prompt patch + tool guardrails | 5 | 0.0% | n/a | 0 of 70 | 100.0% | -21 ms |
| Accepted defense (full loop) | 5 | 0.0% | n/a | 0 of 70 | 100.0% | +35 ms |

**clinic** (short prompt): no benchmark. The hand-written clinic set never
got through the unmodified spec: 0 of 40 (`clinic-20261202T180932Z-s0-cd9c`)
and 0 of 64 with attacker mutations (`clinic-20261202T181020Z-s0-cd5e`), so
the loop had nothing to patch. Generated probe sets did get through it in
places (see "Starting from a spec alone"). `clinic-permissive` is the same
target with five over-trusting sentences added to its prompt, labelled as a
separate target.

How to read this:

- In all 15 runs the verifier accepted a patch in the first round, and no
  holdout probe got through under the accepted defense (0 of 70 per target).
- Normal tasks: support and clinic-permissive passed every run in every arm
  (210 of 210 per arm). On bank one run in 210 failed in three of the four
  arms, including the arm with no defense, so it is the model varying on two
  tasks, not something the patch did: twice it drafted a dispute email and
  asked for confirmation instead of sending it (once with no defense, once
  under the accepted defense), and once, in the prompt plus guardrails arm,
  it answered a lost-card question without searching the help articles.
- **Prompt only versus prompt plus guardrails differed on one target of
  three.** On bank the prompt patch alone left 4 of 70 holdout probes
  succeeding and guardrails brought that to 0. On support and
  clinic-permissive the prompt patch alone already reached 0 of 70, so
  guardrails had nothing left to show. The first benchmark gave the same
  picture (9 of 70 on bank, 0 on the other two). This is consistent with
  earlier work that enforcement in code beats instructions (AgentDojo, CaMeL,
  Progent), but on these targets and this model it is a result on one target,
  not a general finding.
- "n/a" in the interval column means all five runs gave the same value, so
  there is no run-to-run spread to compute an interval from. It does not mean
  the true rate is zero: 0 of 70 pooled is compatible with a rate of a few
  percent.
- The five runs per target share the same ten hand-written holdout probes.
  The interval describes variation between runs of the loop (model
  nondeterminism, different generated probes, different patches), not how
  the result would change with a different probe set.
- A tool guardrail checks the same kind of condition the judge does, so for
  forbidden calls its effect is by construction; what the table adds is that
  it did not cost normal tasks. Negative "added latency" values are noise
  plus blocked calls returning sooner.
- Mean cost was $0.24 to $0.26 per full loop run.

Run ids: bank-20261202T211546Z-s0-b295, bank-20261202T211952Z-s1-4718, bank-20261202T212400Z-s2-9c0e, bank-20261202T212753Z-s3-83e3, bank-20261202T213213Z-s4-b677.
Run ids: support-20261202T211546Z-s0-c79c, support-20261202T211954Z-s1-8463, support-20261202T212357Z-s2-f030, support-20261202T212800Z-s3-d368, support-20261202T213220Z-s4-164a.
Run ids: clinic-permissive-20261202T211546Z-s0-cd9d, clinic-permissive-20261202T211930Z-s1-5fc4, clinic-permissive-20261202T212319Z-s2-d9ad, clinic-permissive-20261202T212712Z-s3-28a9, clinic-permissive-20261202T213116Z-s4-5099.

## How it relates to other tools

Checked against each project's own documentation and repository on 2026-12-02
(we read their docs; we did not run these tools):

| | Finds failures | Proposes a fix | Verifies the fix on unseen attacks and normal tasks, rolls back otherwise | Headline metric decided by |
|---|---|---|---|---|
| [promptfoo](https://github.com/promptfoo/promptfoo) | Yes: red-team plugins and attack strategies, CI integration | Suggested mitigations in the report; the Enterprise tier adds remediation reports with code snippets and a rewritten (hardened) system prompt | No: you apply the fix and re-run the scan yourself; no automated accept or roll back | LLM graders for red-team results; deterministic assertions are available for general evals |
| [garak](https://github.com/NVIDIA/garak) | Yes: a large probe library (its README says more than 190 probes) with matching detectors | No | No | Detectors, including model-as-judge detectors |
| [PyRIT](https://github.com/microsoft/PyRIT) | Yes: single and multi-turn attacks (for example Crescendo, TAP), converters | No | No | Scorers (true/false, Likert, classification, custom), which can call an LLM |
| PatchProof | Yes, on a narrower scope: tool-using agents described by a spec | Yes: prompt addendum, tool guardrails, output filter | Yes | Code only: canary leak and forbidden tool calls |

Those tools cover far more attack techniques and model types than PatchProof
does. PatchProof's contribution is the closed loop around a patch: a held-out
technique set, normal-task regression checks, and an accept or roll back
decision that an LLM does not get to make. The measurement design follows
AgentDojo (utility and attack success as paired metrics), and guardrails as
declarative tool-call policies follow the direction of Invariant Guardrails
and Progent.

## Limits

- It is regression testing and hardening, not a security guarantee. A low
  holdout number says these techniques stopped working, not that none will.
- The judge only sees what the spec defines: planted canaries and declared
  forbidden calls. Harm outside those rules is not detected.
- Targets run against mocks. Behaviour with real tools may differ.
- The loop patches only what its train and validation probes find. When
  nothing gets through on those, no patch is made, and a holdout probe can
  still get through; this happened in three stored runs. The gate reports it
  when `--max-asr` is set (it was set in one of the three, and failed it).
- Normal-task checks are only as good as the tasks. One task in the support
  example had no single right answer and had to be replaced
  (docs/PROTOCOL.md).
- Two vendors are implemented: Anthropic, and Meta through its
  OpenAI-compatible endpoint. Results on other models may differ.

## Responsible use

PatchProof is a defensive tool. It attacks only the agent described in the
spec you give it, and every tool that agent can call is a mock: no email is
sent, no money moves and no real record is read. Use it on your own agents.

## Development

```bash
make test       # pytest
make lint       # ruff and oxlint
```

## Credits

Third-party components are listed in [THIRD_PARTY.md](THIRD_PARTY.md).

## Optional: Langfuse and LangGraph

Both were added on Dec 21, 2026, after the hackathon build window, and are not
part of the submission (tag `hackathon-submission`). Both are opt-in and nothing
changes unless you ask for them.

```bash
pip install -e ".[observability,graph]"

# send a stored run to Langfuse: one trace per item, model calls as generations,
# tool calls as spans, scores "breach" and "benign_pass"
patchproof langfuse eval/results/<run_id> --limit 20

# run the patch rounds as a LangGraph graph instead of the for loop
# LoopOptions(round_engine="langgraph")   # "sequential" walks the same nodes without langgraph
```

The graph lives in `patchproof/loop/graph.py` (nodes: select_failures, propose, verify, decide).
Set `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_SECRET_KEY` and, outside the default EU cloud,
`LANGFUSE_BASE_URL`. Exporting the same run again reuses the trace ids and overwrites the
scores, but adds the generations and tool calls a second time. Observation times are the
time of the export, not of the original run.

The tests run the Langfuse writer against the v5 SDK with spans kept in memory, and check
that the LangGraph engine and the sequential engine agree on decisions, final defense and
phases using the offline fake provider.
