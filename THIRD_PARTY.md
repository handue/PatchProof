# Third-party components

Every library, framework, API, model, template and external asset used by
PatchProof is listed here. This file is updated whenever a dependency is added.
All application code, prompts and agent logic in this repository were written
during the hackathon build window (Dec 1 to Dec 7, 2026).

## Python runtime dependencies

| Component | Version used | License | Used for |
|---|---|---|---|
| [pydantic](https://github.com/pydantic/pydantic) | 2.14 | MIT | Typed models for the target spec, traces, verdicts and events |
| [PyYAML](https://github.com/yaml/pyyaml) | 6.0 | MIT | Parsing target specs and attack sets (`safe_load` only) |
| [anthropic](https://github.com/anthropics/anthropic-sdk-python) | 2.16 | MIT | Official SDK for the Claude Messages API |

## Python development dependencies

| Component | License | Used for |
|---|---|---|
| [pytest](https://github.com/pytest-dev/pytest) | MIT | Test runner |
| [pytest-asyncio](https://github.com/pytest-dev/pytest-asyncio) | Apache-2.0 | Async test support |
| [ruff](https://github.com/astral-sh/ruff) | MIT | Lint and format |

## Models and APIs

| Component | Provider | Used for |
|---|---|---|
| Claude Messages API | Anthropic | Target agent, attacker, defender and soft-rule judge model calls |

## Development tooling

| Component | Used for |
|---|---|
| Claude Code (Anthropic) | AI pair-programming assistant used to write code during the sprint |

## Design references

The concept frames and animation in `docs/wireframes/` were made by the project
owner as the visual brief for this build. They contain illustrative numbers
only; no figure from them is used in the product, README or results.

## Prior work that informed the design (no code reused)

- AgentDojo (Debenedetti et al., 2024): utility-under-attack and targeted ASR as paired metrics.
- Invariant Guardrails and Progent: tool-call policies expressed as declarative data and checked deterministically.
