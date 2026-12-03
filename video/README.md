# Demo video

`patchproof_demo_small.mp4` is the walkthrough (2:59, 1080p, narration and
captions). The full-quality render is produced locally and is not committed.

Everything on screen is the real system:

- **Terminal**: `capture/terminal_run.json` is the recorded output, with
  timestamps, of the real run `bank-20261202T191309Z-s7-e323`
  (`eval/results/`). `capture/terminal.html` replays it at a constant speed
  that is printed on screen.
- **UI**: `capture/record.mjs` drives the local web app in a headless browser
  and records it. The app serves stored real runs.
- **Narration**: `script.json`. Every figure in it is taken from stored runs
  and the benchmark aggregates; see `docs/PROTOCOL.md`.

To rebuild: start the app (`make serve`), run `node capture/record.mjs`,
convert the clips to `film/assets/*.mp4`, generate the voice-over for each
segment of `script.json`, then `python3 build_film.py` and render `film/`
with HyperFrames.
