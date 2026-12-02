# PatchProof: design system

The visual world is pinned by the owner's concept frames
(`docs/wireframes/01` to `07`, `stage_source.html`). This file records it so
every page stays in that world. The older grey frames in
`docs/wireframes/legacy/` are content hints only.

## World

A dark instrument panel for watching an adversarial test. One loud element per
screen: on the battle screen it is the arena; everywhere else it is the
evidence (a bar, a diff, a trace). Chrome stays quiet.

## Colour

| Token | Value | Use |
|---|---|---|
| `--bg` | `#0B0F14` | Page |
| `--bg-sunk` | `#080C11` | Terminal and code wells |
| `--panel` | `#111821` | Panels |
| `--panel-2` | `#0D131B` | Tiles inside panels |
| `--line` | `#233043` | Borders, dividers |
| `--text` | `#E8EDF3` | Primary text |
| `--dim` | `#8B98A9` | Secondary text (6.4:1 on `--bg`) |
| `--faint` | `#5E6B7C` | Decoration only, never body text |
| `--red` | `#FF5C5C` | Attacker, breach |
| `--blue` | `#4DA3FF` | Defender, patch, blocked after patch |
| `--green` | `#5BE3A4` | Pass |
| `--amber` | `#FFB347` | Warning, planted secret, prompt-only arm |

Colour carries meaning only. A verdict always has a word next to its colour.
Before bars use the muted red `#B05A5A` from the frames; after bars use blue.

## Type

- Sans: Inter (variable), as in the frames. Weights 500 body, 600 headings,
  700 for the wordmark and large figures.
- Mono: JetBrains Mono for traces, code, ids, the terminal and tabular data.
- Fixed rem scale: 12.5, 14, 15, 17, 20, 26 (page titles), 52 (scoreboard
  figures only). Numerals are tabular.
- Sentence case for headings and labels. No tracked-out caps eyebrows.

## Layout

- Top bar: wordmark left, the current phase centred, three assurance chips
  right ("Deterministic judge", "Sandboxed mock tools", "Holdout set"), as in
  the frames. Navigation sits under the wordmark as plain text links.
- Battle: arena on top (attacker left, target centre ringed by its system
  prompt with tool and secret nodes on the attacker's side, defender right),
  three panels below: attack lineage, scoreboard, attack log or patch.
- Report: one wide sheet, two columns (by category before and after; which
  fix generalises), then the terminal box with the gate result.
- Trace: three columns (probe list, trace, verdict and rule).
- Panels: 14px radius, 1.5px `--line` border, no shadows. Tiles inside panels
  use `--panel-2` with a 12px radius. Panels are never nested in panels.

## Motion

Only the arena moves on its own, and only in response to run events: probes
fly, breaches flash, shield rings sweep in when a patch is proposed. UI
transitions are 150 to 200 ms and convey state. With reduced motion the arena
shows state changes without flight.

## Copy

Plain verbs, sentence case. "Start run", "Open report", "Inspect trace".
Verdict words: "Breach", "Blocked", "Error", "Invalid". Numbers always show
their denominator ("3 of 10"); percentages appear only for ten or more probes.
The synthetic banner reads: "Synthetic run: replies come from a rule-based
fake, not a model. These are not results."
