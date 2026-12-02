# PatchProof

**Attack. Patch. Prove it held.**

PatchProof is an automated red team vs blue team loop for LLM agents that use
tools. It attacks an agent you define, proposes a patch, and keeps the patch
only if attacks it was never fitted to stop working and normal tasks still
pass. Otherwise it rolls the patch back.

> Status: work in progress (hackathon build, Dec 1 to Dec 6, 2026).
> **No results are reported here yet.** Every number that will appear in this
> file comes from a stored run under `eval/results/` and names its run ids.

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
.venv/bin/patchproof run examples/clinic.yaml --rounds 2 --max-asr 5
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

Not yet available. This section will hold the ablation table produced by the
benchmark command above, with run ids.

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
