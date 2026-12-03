"""Generate film/index.html from script.json: footage, narration, cards and captions.

Run from the video/ directory: python3 build_film.py
Every caption is the narration text; every figure in it is read off real stored
runs (see docs/PROTOCOL.md). Footage is recorded from the real UI and terminal.
"""

import html
import json
import re
from pathlib import Path

GAP = 0.16
segments = json.loads(Path("script.json").read_text())

# ---- timeline ---------------------------------------------------------------
t = 0.3
for seg in segments:
    seg["start"] = round(t, 2)
    seg["gap"] = seg.get("gap", GAP)  # a longer pause where the picture needs time to be read
    t += seg["duration"] + seg["gap"]
TOTAL = round(t + 0.1, 2)  # ends just after the last word; the film stays under three minutes
by_scene = {seg["scene"]: seg for seg in segments}


def slot(scene: str, *more: str) -> tuple[float, float]:
    """Start and length of the picture for one or more consecutive narration segments."""
    first, last = by_scene[scene], by_scene[more[-1]] if more else by_scene[scene]
    start = first["start"] - 0.2
    return round(start, 2), round(last["start"] + last["duration"] + last["gap"] - 0.2 - start, 2)


FOOTAGE = [
    ("ui-setup", slot("ui-setup")),
    ("terminal", slot("terminal")),
    ("ui-battle", slot("ui-battle", "ui-battle-patch")),
    ("ui-trace", slot("ui-trace")),
    ("ui-trace-guard", slot("ui-trace-guard")),
    ("ui-results", slot("ui-results")),
    ("ui-results-other", slot("ui-results-other")),
    ("terminal-gate", slot("terminal-gate")),
]

# ---- captions: the narration, cut into short lines --------------------------


def chunks(text: str, limit: int = 62) -> list[str]:
    parts: list[str] = []
    for sentence in re.split(r"(?<=[.?!:])\s+", text):
        line = ""
        for piece in re.split(r"(?<=,)\s+", sentence):
            for word in piece.split():
                if line and len(line) + 1 + len(word) > limit:
                    parts.append(line)
                    line = word
                else:
                    line = f"{line} {word}".strip()
            if len(line) > limit * 0.6:
                parts.append(line)
                line = ""
        if line:
            parts.append(line)
    # No caption should be a stray word or two: fold short fragments into a neighbour.
    merged: list[str] = []
    for part in parts:
        if (
            merged
            and (len(part) < 16 or len(merged[-1]) < 16)
            and len(merged[-1]) + 1 + len(part) <= limit + 4
        ):
            merged[-1] = f"{merged[-1]} {part}"
        else:
            merged.append(part)
    return merged


captions = []
for seg in segments:
    lines = chunks(seg["text"])
    weight = [len(line) + 6 for line in lines]
    at = seg["start"]
    for line, w in zip(lines, weight, strict=True):
        length = seg["duration"] * w / sum(weight)
        captions.append((round(at, 2), round(length, 2), line))
        at += length

# ---- cards: the drawn scenes live in cards/ (markup, styles, motion) -----------------------------

TAIL = 1.5  # the closing line holds after the last word
TOTAL = round(TOTAL + TAIL, 2)
CARD_SCENES = ("card-why", "card-gap", "card-pitch", "card-arch", "card-close")
slots = {}
for scene in CARD_SCENES:
    start, length = slot(scene)
    if scene == "card-why":  # on screen from the very first frame (it is the thumbnail)
        start, length = 0, round(start + length, 2)
    if scene == "card-close":
        length = round(TOTAL - start, 2)
    slots[scene] = (start, length)

CARDS = Path("cards/cards.html").read_text()
for scene, (start, length) in slots.items():
    CARDS = CARDS.replace(f"{{{{slot:{scene}}}}}", f'data-start="{start}" data-duration="{length}"')
assert "{{" not in CARDS
CARD_CSS = Path("cards/cards.css").read_text()

# The run the film follows: its cost is printed on screen, read here rather than typed.
RUN = Path("../eval/results/bank-20261202T191309Z-s7-e323")
manifest = json.loads((RUN / "manifest.json").read_text())
assert manifest["budget_cap_usd"] == 1.5 and round(manifest["cost_usd"], 2) == 0.18
CARD_JS = (
    f"const SEG = {json.dumps({s['id']: {'start': s['start'], 'duration': s['duration']} for s in segments})};\n"
    f"const SLOT = {json.dumps({k: {'start': a, 'end': round(a + b, 2)} for k, (a, b) in slots.items()})};\n"
    f"const WORDS = {json.dumps(json.loads(Path('words.json').read_text()))};\n"
    f"const COST_USD = {round(manifest['cost_usd'], 2)};\n" + Path("cards/cards.js").read_text()
)

videos = "\n".join(
    f'<video id="v-{name}" class="clip footage{" band" if name == "ui-battle" else ""}" data-start="{start}" data-duration="{length}" data-track-index="0" '
    f'src="assets/{name}.mp4" muted playsinline></video>'
    for name, (start, length) in FOOTAGE
)
audio = "\n".join(
    f'<audio id="a-{seg["id"]}" class="clip" data-start="{seg["start"]}" data-duration="{seg["duration"]}" '
    f'data-track-index="3" data-volume="1" src="assets/{seg["id"]}.wav"></audio>'
    for seg in segments
)
caption_html = "\n".join(
    f'<div id="cap-{i}" class="clip caption" data-start="{start}" data-duration="{length}" data-track-index="2">'
    f"<span>{html.escape(text)}</span></div>"
    for i, (start, length, text) in enumerate(captions)
)

page = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=1920, height=1080" />
    <script src="https://cdn.jsdelivr.net/npm/gsap@3.15.0/dist/gsap.min.js"></script>
    <style>
      * {{ margin: 0; padding: 0; box-sizing: border-box; }}
      html, body {{ width: 1920px; height: 1080px; overflow: hidden; background: #0B0F14; }}
      #root {{ position: relative; width: 1920px; height: 1080px; font-family: Inter, sans-serif; color: #E8EDF3; }}
      .footage {{ position: absolute; left: 0; top: 0; width: 1920px; height: 1080px; object-fit: contain; z-index: 1; }}
      .footage.band {{ height: 944px; }}
{CARD_CSS}
      .caption {{ position: absolute; left: 0; right: 0; bottom: 64px; z-index: 5; display: flex; justify-content: center; }}
      .caption span {{ max-width: 1500px; padding: 14px 30px; border-radius: 12px; background: rgba(8, 12, 17, 0.88);
        font-size: 40px; font-weight: 700; line-height: 1.25; text-align: center; color: #FFFFFF; }}
    </style>
  </head>
  <body>
    <div id="root" data-composition-id="main" data-start="0" data-duration="{TOTAL}" data-width="1920" data-height="1080">
{videos}
{CARDS}
{caption_html}
{audio}
    </div>
    <script>
      const tl = gsap.timeline({{ paused: true }});
      {CARD_JS}
      window.__timelines["main"] = tl;
      tl.seek(0);
    </script>
  </body>
</html>
"""
Path("film/index.html").write_text(page)
Path("film/timeline.json").write_text(
    json.dumps(
        {"total": TOTAL, "segments": segments, "footage": FOOTAGE, "captions": captions}, indent=1
    )
)
print(f"wrote film/index.html: {TOTAL}s, {len(captions)} captions, {len(FOOTAGE)} footage clips")
for name, (start, length) in FOOTAGE:
    print(f"  {name:<18} {start:>7}s  {length}s")
