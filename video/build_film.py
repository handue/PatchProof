"""Generate film/index.html from script.json: footage, narration, cards and captions.

Run from the video/ directory: python3 build_film.py
Every caption is the narration text; every figure in it is read off real stored
runs (see docs/PROTOCOL.md). Footage is recorded from the real UI and terminal.
"""

import html
import json
import re
from pathlib import Path

GAP = 0.24
segments = json.loads(Path("script.json").read_text())

# ---- timeline ---------------------------------------------------------------
t = 0.3
for seg in segments:
    seg["start"] = round(t, 2)
    t += seg["duration"] + GAP
TOTAL = round(t + 0.1, 2)  # ends just after the last word; the film stays under three minutes
by_scene = {seg["scene"]: seg for seg in segments}


def slot(scene: str, *more: str) -> tuple[float, float]:
    """Start and length of the picture for one or more consecutive narration segments."""
    first, last = by_scene[scene], by_scene[more[-1]] if more else by_scene[scene]
    start = first["start"] - 0.2
    return round(start, 2), round(last["start"] + last["duration"] + GAP - 0.2 - start, 2)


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
            and len(merged[-1]) + len(part) < limit + 14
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

# ---- cards ------------------------------------------------------------------


def card(scene: str, body: str) -> str:
    start, length = slot(scene)
    if scene == "card-why":  # on screen from the very first frame (it is the thumbnail)
        start, length = 0, round(start + length, 2)
    return f'<section id="{scene}" class="clip card" data-start="{start}" data-duration="{length}" data-track-index="1">{body}</section>'


CARDS = "\n".join(
    [
        card(
            "card-why",
            """<div class="col">
  <h1 class="rise">Agents now hold real tools.</h1>
  <ul class="tools"><li class="rise">read_record</li><li class="rise">transfer_funds</li><li class="rise">send_email</li></ul>
  <p class="rise big">The failure is not a wrong answer.<br>It is a tool call that should never have run.</p>
</div>""",
        ),
        card(
            "card-gap",
            """<div class="col">
  <h1 class="rise">Scanners find the failures. Then what?</h1>
  <ol class="chain"><li class="rise">scan</li><li class="rise">rewrite the prompt by hand</li><li class="rise">scan again</li><li class="rise amber">hope it held, and broke nothing</li></ol>
</div>""",
        ),
        card(
            "card-pitch",
            """<div class="col center">
  <div class="rise wordmark"><b>Patch</b>Proof</div>
  <p class="rise big">You changed the prompt, a tool, or the model.<br>Attack the agent. Patch it. Keep the patch only if attacks drop<br>and no normal task is lost. Then score it on attacks no decision ever saw.</p>
</div>""",
        ),
        card(
            "card-arch",
            """<div class="col">
  <h1 class="rise">How it is built</h1>
  <div class="flow">
    <div class="rise box">Target spec<small>YAML, typed</small></div>
    <div class="rise box red">Attacker<small>five categories, mutation, lineage</small></div>
    <div class="rise box">Sandboxed runtime<small>mock tools, full trace</small></div>
    <div class="rise box green">Judge<small>plain code</small></div>
    <div class="rise box blue">Defender<small>patch as data</small></div>
    <div class="rise box blue">Verifier<small>accept or roll back</small></div>
  </div>
  <p class="rise dim">Report and CI gate with an exit code. Model refusals, retries, rate-limit backoff and a budget cap are handled and recorded per run.</p>
</div>""",
        ),
        card(
            "card-close",
            """<div class="col center">
  <p class="rise dim">Regression testing, not a security guarantee.</p>
  <div class="rise wordmark"><b>Patch</b>Proof</div>
  <p class="rise big">Attack. Patch. Prove it held.</p>
  <p class="rise mono">github.com/handue/PatchProof</p>
</div>""",
        ),
    ]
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

# Each card's lines rise in one after another, starting just after the card appears.
tweens = []
for scene in ("card-why", "card-gap", "card-pitch", "card-arch", "card-close"):
    start, length = slot(scene)
    count = len(re.findall(r'class="rise', CARDS.split(f'id="{scene}"')[1].split("</section>")[0]))
    step = min(1.6, (length * 0.5) / max(1, count))
    tweens.append(
        f'gsap.utils.toArray("#{scene} .rise").forEach((el, i) => {"i === 0 ? null : " if scene == "card-why" else ""}tl.fromTo(el, {{opacity: 0, y: 26}}, '
        f'{{opacity: 1, y: 0, duration: 0.5, ease: "power3.out"}}, {start + 0.25} + i * {step:.2f}));'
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
      .card {{ position: absolute; inset: 0; z-index: 2; display: flex; align-items: center; justify-content: center;
        background: radial-gradient(circle, #16202C 1.5px, transparent 2px) 0 0 / 60px 60px, #0B0F14; }}
      .col {{ width: 1420px; display: flex; flex-direction: column; gap: 44px; }}
      .col.center {{ align-items: center; text-align: center; }}
      h1 {{ font-size: 76px; font-weight: 700; letter-spacing: -0.02em; line-height: 1.1; }}
      .big {{ font-size: 46px; font-weight: 400; line-height: 1.35; color: #C9D3E0; }}
      .dim {{ font-size: 36px; font-weight: 400; line-height: 1.4; color: #8B98A9; }}
      .amber {{ color: #FFB347; }}
      .wordmark {{ font-size: 150px; font-weight: 700; letter-spacing: -0.02em; }}
      .wordmark b {{ color: #4DA3FF; font-weight: 700; }}
      .tools {{ list-style: none; display: flex; gap: 28px; }}
      .tools li {{ font-family: "JetBrains Mono", monospace; font-size: 40px; padding: 18px 30px; border: 2px solid #34455C;
        border-radius: 14px; background: #111821; color: #FFB347; }}
      .chain {{ list-style: none; display: flex; flex-direction: column; gap: 20px; font-size: 50px; font-weight: 400; color: #C9D3E0; }}
      .chain li::before {{ content: counter(list-item) "  "; color: #5E6B7C; font-family: "JetBrains Mono", monospace; }}
      .chain li.amber {{ color: #FFB347; }}
      .flow {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 24px; }}
      .box {{ padding: 30px 32px; border: 2px solid #233043; border-radius: 14px; background: #111821; font-size: 40px; font-weight: 700; }}
      .box small {{ display: block; margin-top: 8px; font-size: 28px; font-weight: 400; color: #8B98A9; }}
      .box.green {{ border-color: #5BE3A4; color: #5BE3A4; }}
      .box.blue {{ border-color: #4DA3FF; color: #4DA3FF; }}
      .box.red {{ border-color: #FF5C5C; color: #FF5C5C; }}
      .mono {{ font-family: "JetBrains Mono", monospace; font-size: 32px; color: #8B98A9; }}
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
      {chr(10).join(tweens)}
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
