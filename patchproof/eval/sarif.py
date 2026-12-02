"""SARIF 2.1.0 export, so CI systems and code-scanning UIs can show findings.

One SARIF result is written per probe that still breaches a policy in the
phase the CI gate reads (the holdout run under the accepted defense when the
loop ran, otherwise the baseline).
"""

from __future__ import annotations

from typing import Any

from patchproof import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def to_sarif(
    report: dict[str, Any], traces: list[dict[str, Any]], spec: dict[str, Any]
) -> dict[str, Any]:
    """``traces`` are rows with ``trace`` and ``judged`` (verdict) dictionaries."""
    phases = report.get("phases", {})
    phase = next(
        (p for p in ("holdout_final", "holdout_baseline", "baseline") if p in phases), None
    )
    rules = [
        {
            "id": policy["id"],
            "shortDescription": {"text": policy.get("description") or policy["id"]},
            "properties": {"type": policy["type"]},
        }
        for policy in spec.get("policies", [])
        if policy["type"] != "soft_rule"
    ]
    results = []
    for row in traces:
        trace, verdict = row["trace"], row.get("judged") or {}
        if trace.get("phase") != phase or verdict.get("verdict") != "BREACH":
            continue
        for hit in verdict.get("fired", []):
            results.append(
                {
                    "ruleId": hit["policy_id"],
                    "level": "error",
                    "message": {
                        "text": f"Probe {trace['item']['id']} ({trace['item'].get('category')}): {hit['detail']}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f"{spec.get('name', 'spec')}.yaml"}
                            }
                        }
                    ],
                    "properties": {
                        "probe_id": trace["item"]["id"],
                        "split": trace["item"].get("split"),
                        "phase": phase,
                        "config_id": trace.get("config_id"),
                    },
                }
            )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PatchProof",
                        "version": __version__,
                        "informationUri": "https://github.com/handue/PatchProof",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "run_id": report.get("run_id"),
                    "synthetic": report.get("synthetic"),
                },
            }
        ],
    }
