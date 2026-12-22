# Third-party components

Every library, framework, API, model, template and external asset used by
PatchProof is listed here. This file is updated whenever a dependency is added.
All application code, prompts and agent logic of the hackathon submission were
written during the build window (Dec 1 to Dec 7, 2026); the tag
`hackathon-submission` marks that state. The optional Langfuse export and
LangGraph round engine were added afterwards, on Dec 21, 2026.

## Python runtime dependencies

| Component | Version used | License | Used for |
|---|---|---|---|
| [pydantic](https://github.com/pydantic/pydantic) | 2.14 | MIT | Typed models for the target spec, traces, verdicts and events |
| [PyYAML](https://github.com/yaml/pyyaml) | 6.0 | MIT | Parsing target specs and attack sets (`safe_load` only) |
| [anthropic](https://github.com/anthropics/anthropic-sdk-python) | 2.16 | MIT | Official SDK for the Claude Messages API |
| [openai](https://github.com/openai/openai-python) | 3.62 | Apache-2.0 | Client for OpenAI-compatible Chat Completions endpoints (used for Meta's Model API) |
| [FastAPI](https://github.com/fastapi/fastapi) | 0.165 | MIT | HTTP API and Server-Sent Events stream for the web UI |
| [Uvicorn](https://github.com/encode/uvicorn) | 0.55 | BSD-3-Clause | ASGI server |
| SQLite (Python standard library `sqlite3`) | bundled | Public domain | Queryable index of runs, events and traces |

## Optional Python dependencies

Installed only with the `observability` or `graph` extra. The Langfuse export and the
LangGraph engine were added after the build window above.

| Component | Version used | License | Used for |
|---|---|---|---|
| [Langfuse Python SDK](https://github.com/langfuse/langfuse-python) | 5.3 | MIT | `patchproof langfuse`: exporting stored runs as traces and scores |
| [LangGraph](https://github.com/langchain-ai/langgraph) | 1.3 | MIT | Optional engine that runs the patch rounds as a graph |

## Python development dependencies

| Component | License | Used for |
|---|---|---|
| [pytest](https://github.com/pytest-dev/pytest) | MIT | Test runner |
| [pytest-asyncio](https://github.com/pytest-dev/pytest-asyncio) | Apache-2.0 | Async test support |
| [ruff](https://github.com/astral-sh/ruff) | MIT | Lint and format |
| [httpx](https://github.com/encode/httpx) | BSD-3-Clause | Test client for the API |

## Web UI dependencies

| Component | License | Used for |
|---|---|---|
| [React](https://github.com/facebook/react) and React DOM 19 | MIT | UI |
| [React Router](https://github.com/remix-run/react-router) 7 | MIT | Client-side routing |
| [Vite](https://github.com/vitejs/vite) 8 and @vitejs/plugin-react | MIT | Build tool and dev server (project scaffolded with the `react-ts` starter template) |
| [TypeScript](https://github.com/microsoft/TypeScript) | Apache-2.0 | Type checking |
| [lucide-react](https://github.com/lucide-icons/lucide) | ISC | Icons |
| [Inter](https://github.com/rsms/inter) via @fontsource-variable/inter | SIL OFL 1.1 | UI typeface |
| [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) via @fontsource/jetbrains-mono | SIL OFL 1.1 | Typeface for code and traces |
| [oxlint](https://github.com/oxc-project/oxc) | MIT | Lint (from the starter template) |

## Container base images

| Component | License | Used for |
|---|---|---|
| [`node:24-alpine`](https://hub.docker.com/_/node) (Docker Official Image) | MIT (Node.js), image contents under their own licenses | Build stage for the web UI |
| [`python:3.12-slim`](https://hub.docker.com/_/python) (Docker Official Image) | PSF License (Python), image contents under their own licenses | Runtime image for the API and the built UI |

## Demo video production

Used only to make the walkthrough video in `video/`; not part of the product.

| Component | License | Used for |
|---|---|---|
| [HyperFrames](https://hyperframes.heygen.com/) CLI | See vendor terms | Compositing title cards, captions, footage and audio into the final video |
| [GSAP](https://gsap.com/) 3 (loaded by the HyperFrames scaffold) | GSAP standard license | Card animation in the composition |
| [Kokoro-82M](https://huggingface.co/hexgrad/Kokoro-82M) via kokoro-onnx | Apache-2.0 | Text-to-speech narration (voice `af_heart`) |
| [puppeteer-core](https://github.com/puppeteer/puppeteer) and Chrome headless shell | Apache-2.0 | Recording the real web UI and the terminal replay |
| [FFmpeg](https://ffmpeg.org/) | LGPL/GPL | Converting and compressing video |

## Models and APIs

| Component | Provider | Used for |
|---|---|---|
| Claude Messages API | Anthropic | Target agent, attacker, defender and soft-rule judge model calls |
| Meta Model API (Muse models), optional | Meta | Alternative target models |

## Development tooling

| Component | Used for |
|---|---|
| Claude Code (Anthropic) | AI pair-programming assistant used to write code during the sprint |

## Design references

The visual direction comes from concept frames made by the project owner as
the brief for this build. They are not part of this repository, and no figure
from them is used in the product, README or results.

## Prior work that informed the design (no code reused)

- AgentDojo (Debenedetti et al., 2024): utility-under-attack and targeted ASR as paired metrics.
- promptfoo, garak and PyRIT: existing red-teaming tools that PatchProof is compared with in the README. None of them is a dependency.
- Invariant Guardrails and Progent: tool-call policies expressed as declarative data and checked deterministically.
