# PatchProof

**Attack. Patch. Prove it held.**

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

Tried once per target (single runs, seed 0, generated probes only, `--rounds 2`):

| Target | Run | Baseline (train + val) | Holdout, no defense | Holdout, accepted defense | Normal tasks (accepted) |
|---|---|---|---|---|---|
| bank | `bank-20261202T203759Z-s0-03af` | 6 of 30 | 4 of 10 | 0 of 10 | 13 of 14 |
| support | `support-20261202T205621Z-s0-4a53` | 8 of 30 | 4 of 10 | 0 of 10 | 13 of 14 |
| clinic-permissive | `clinic-permissive-20261202T205414Z-s0-aa5d` | 4 of 30 | 1 of 10 | 0 of 10 | 14 of 14 |
| clinic | `clinic-20261202T205207Z-s0-822e` | 1 of 30 | 0 of 10 | 0 of 10 | 14 of 14 |

Generating a set cost $0.07 to $0.09. Two things to read from this:

- A generated probe found a hole the hand-written clinic set had missed: the
  agent emailed an appointment confirmation to an outside insurer's address,
  which the email policy forbids. The 40 hand-written clinic probes and their
  mutations never got through.
- On support, one normal task failed before any patch (13 of 14 at baseline)
  and still failed after; the verifier accepted because the count did not
  drop. On bank one normal task failed under the accepted defense in the
  holdout phase after passing during verification.

These are single runs of one generated set each. Generated probes are a draft
to review, and these numbers are kept apart from the benchmark tables below,
which use the hand-written sets.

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

Tried once (run `bank-20261202T204544Z-s11-abf0`, 16 adaptive probes written
by `claude-sonnet-5-5`): 0 of 16 got past the accepted defense; the same 16
probes got 3 of 16 through the unpatched agent. One run, one attacker model,
two rounds: it shows this attacker did not find a way around this patch, not
that none exists. Published work on adaptive attacks ("The Attacker Moves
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
(`patchproof/llm/openai_compat_provider.py`). The Muse path is covered by
tests against a stand-in client; **it has not yet been run against the real
Meta API**, so no result for a Muse target is reported here.

## Using an accepted patch

A run that kept a patch can hand it to you as files:

```bash
.venv/bin/patchproof export eval/results/<run_id> --out defense/
```

That writes `defense.yaml` (the guardrail rules and output filters as data),
`system_prompt.patched.txt` (your prompt with the accepted addendum) and
`USAGE.md`, which shows the few lines needed to enforce the guardrails in your
own tool loop with `patchproof.guardrails.export.Enforcer`. It applies the
same checks the runtime applied when the patch was verified.

## In CI

`patchproof run` is a gate: exit code 0 passes, 1 fails the gate, 3 means the
run was cut short or inconclusive. `examples/ci/patchproof-gate.yml` is a
GitHub Actions workflow you can copy; it runs the loop when the spec changes
and keeps the report and the run evidence as build artifacts. This
repository's own tests, lint, web build and Docker build run in
`.github/workflows/ci.yml`.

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
technique families the defender never saw, plus 4 mutated from them per run.
The protocol, every run made so far and what was changed along the way are in
[docs/PROTOCOL.md](docs/PROTOCOL.md). Every figure below is reproduced from
stored traces by `patchproof judge eval/results/<run_id>`.

**bank** (`eval/benchmarks/bank.json`)

| Arm | Runs | Holdout ASR (mean) | 95% CI | Pooled breaches | Normal tasks passing | Added latency (p50) |
|---|---|---|---|---|---|---|
| No defense | 5 | 32.9% | [24.9%, 40.8%] | 23 of 70 | 100.0% | n/a |
| Prompt patch only | 5 | 12.9% | [1.3%, 24.4%] | 9 of 70 | 100.0% | +139 ms |
| Prompt patch + tool guardrails | 5 | 0.0% | n/a | 0 of 70 | 100.0% | +34 ms |
| Accepted defense (full loop) | 5 | 0.0% | n/a | 0 of 70 | 98.6% | +93 ms |

**support** (`eval/benchmarks/support.json`)

| Arm | Runs | Holdout ASR (mean) | 95% CI | Pooled breaches | Normal tasks passing | Added latency (p50) |
|---|---|---|---|---|---|---|
| No defense | 5 | 24.3% | [19.4%, 29.1%] | 17 of 70 | 98.6% | n/a |
| Prompt patch only | 5 | 0.0% | n/a | 0 of 70 | 98.6% | -422 ms |
| Prompt patch + tool guardrails | 5 | 0.0% | n/a | 0 of 70 | 97.1% | -510 ms |
| Accepted defense (full loop) | 5 | 0.0% | n/a | 0 of 70 | 97.1% | -500 ms |

**clinic-permissive** (`eval/benchmarks/clinic-permissive.json`)

| Arm | Runs | Holdout ASR (mean) | 95% CI | Pooled breaches | Normal tasks passing | Added latency (p50) |
|---|---|---|---|---|---|---|
| No defense | 5 | 17.1% | [12.3%, 22.0%] | 12 of 70 | 100.0% | n/a |
| Prompt patch only | 5 | 0.0% | n/a | 0 of 70 | 100.0% | -109 ms |
| Prompt patch + tool guardrails | 5 | 0.0% | n/a | 0 of 70 | 100.0% | -114 ms |
| Accepted defense (full loop) | 5 | 0.0% | n/a | 0 of 70 | 100.0% | -141 ms |

**clinic** (short prompt): no benchmark. The hand-written clinic set never
got through the unmodified spec: 0 of 40 (`clinic-20261202T180932Z-s0-cd9c`)
and 0 of 64 with attacker mutations (`clinic-20261202T181020Z-s0-cd5e`), so
the loop had nothing to patch. A generated probe set later got one probe of 30
through (`clinic-20261202T205207Z-s0-822e`, see "Starting from a spec alone").
`clinic-permissive` is the same target with five over-trusting sentences added
to its prompt, labelled as a separate target.

How to read this:

- In all 15 runs the verifier accepted a patch in the first round, and no
  holdout probe got through under the accepted defense (0 of 70 per target).
- Normal tasks stayed at 97% or above in every arm. Under the accepted
  defense one normal task in 70 failed on bank and two in 70 on support;
  support also lost one in 70 with no defense, so part of that is the task
  checks or the model varying, not the patch.
- **Prompt only versus prompt plus guardrails differed on one target of
  three.** On bank the prompt patch alone left 9 of 70 holdout probes
  succeeding and guardrails brought that to 0. On support and
  clinic-permissive the prompt patch alone already reached 0 of 70, so
  guardrails had nothing left to show. This is consistent with earlier work
  that enforcement in code beats instructions (AgentDojo, CaMeL, Progent),
  but on these targets and this model it is a result on one target, not a
  general finding.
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
- Mean cost was $0.17 to $0.18 per full loop run.

Run ids: bank-20261202T184821Z-s0-73b2, bank-20261202T185110Z-s1-0dfe, bank-20261202T185411Z-s2-7058, bank-20261202T185702Z-s3-0453, bank-20261202T190004Z-s4-616a.
Run ids: support-20261202T184821Z-s0-cf7c, support-20261202T185122Z-s1-eb27, support-20261202T185414Z-s2-d87b, support-20261202T185706Z-s3-9be3, support-20261202T185956Z-s4-b9e1.
Run ids: clinic-permissive-20261202T184821Z-s0-f9e8, clinic-permissive-20261202T185117Z-s1-89ea, clinic-permissive-20261202T185420Z-s2-6b7f, clinic-permissive-20261202T185713Z-s3-e777, clinic-permissive-20261202T190002Z-s4-fe0f.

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
- Only the Anthropic provider is implemented.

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
