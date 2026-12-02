# Stored runs

Every number PatchProof shows (UI, README, write-up) is derived from a run
directory in this folder. One directory per run, named by run id.

A run directory holds the manifest (spec and attack-set hashes, models, seed),
the event log, every trace, every verdict and the summary. To re-derive the
numbers of a run from its stored traces:

```bash
.venv/bin/patchproof judge eval/results/<run_id>
```

`_synthetic/` is git-ignored. Runs written there used the offline fake
provider (a rule-based stand-in, not a model); they exist for development and
tests and are never results.
