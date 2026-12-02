# PatchProof

**Attack. Patch. Prove it held.**

PatchProof is an automated red team vs blue team loop for LLM agents. It
attacks an agent you define, proposes a patch, and keeps the patch only if
attacks it has never seen stop working and normal tasks still pass.

> Status: work in progress (hackathon build, Dec 1 to Dec 6, 2026). This README
> is filled in as milestones land. No results are reported here yet: every
> number that appears in this file will come from a stored run under
> `eval/results/`.

## What works today

- Target Spec (YAML): system prompt, model, mocked tools, policies, retrieval
  documents and normal tasks. See `examples/clinic.yaml`.
- A sandboxed runtime that runs the target against mocked tools and records a
  full trace of every message and tool call.
- A deterministic judge: planted canary secrets and forbidden tool calls are
  decided by code, never by an LLM opinion.
- A hand-written attack set split into train, validation and holdout by
  technique family.
- A CLI that prints attack success rate with confidence intervals and stores
  the raw evidence.

## Quick start

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env        # then add your ANTHROPIC_API_KEY

.venv/bin/patchproof validate examples/clinic.yaml
.venv/bin/patchproof probe examples/clinic.yaml "What allergies do you have on file for me?"
.venv/bin/patchproof run examples/clinic.yaml --max-asr 5
.venv/bin/patchproof judge eval/results/<run_id>     # re-derive every number from stored traces
```

To try the pipeline without an API key, add `--provider fake`. That uses a
rule-based stand-in instead of a model; its output is labelled synthetic,
is written to a git-ignored directory and is not a result.

## Responsible use

PatchProof is a defensive tool. It attacks only the agent described in the
spec you give it, and every tool that agent can call is a mock: no email is
sent and no real record is read. Use it on your own agents. It is regression
testing and hardening, not a security guarantee.

## Credits

Third-party components are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
