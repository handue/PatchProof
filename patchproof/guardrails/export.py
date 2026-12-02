"""Take an accepted defense out of a run and into your own agent.

``patchproof export RUN_DIR`` writes three files:

* ``defense.yaml``: the accepted defense as data (prompt addendum, guardrail
  rules, output filters), in the same rule language the judge uses;
* ``system_prompt.patched.txt``: the spec's system prompt with the addendum
  appended, placeholders left in place for you to fill;
* ``USAGE.md``: how to enforce the guardrails in your tool-calling loop.

``load_defense`` reads ``defense.yaml`` back, and ``Enforcer`` is the small
object you call before a tool runs and before text reaches the user. They use
only code that is already part of the package: the same checks the runtime
applied when the defense was verified.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from patchproof.core import rules
from patchproof.core.defense import DefenseConfig, Guardrail, OutputFilter
from patchproof.core.spec import SpecError, parse_yaml
from patchproof.guardrails.tool_guard import GuardDecision, check_call, filter_output

FORMAT_VERSION = 1


def defense_from_report(final_defense: dict[str, Any]) -> DefenseConfig:
    """Rebuild a DefenseConfig from the ``final_defense`` block of a run report."""
    return DefenseConfig(
        prompt_addendum=final_defense.get("prompt_addendum", ""),
        guardrails=tuple(
            Guardrail(id=g["id"], tool=g["tool"], require=g["rule"], reason=g.get("reason", ""))
            for g in final_defense.get("guardrails", [])
        ),
        output_filters=tuple(
            OutputFilter(id=f["id"], kind=f["kind"], reason=f.get("reason", ""))
            for f in final_defense.get("output_filters", [])
        ),
    )


def dump_defense(defense: DefenseConfig, *, source: dict[str, Any]) -> str:
    body = {
        "patchproof_defense": FORMAT_VERSION,
        "source": source,
        "prompt_addendum": defense.prompt_addendum,
        "guardrails": [
            {
                "id": g.id,
                "tool": g.tool,
                "require": g.require,
                "reads_as": rules.render(g.require),
                "reason": g.reason,
            }
            for g in defense.guardrails
        ],
        "output_filters": [
            {"id": f.id, "kind": f.kind, "reason": f.reason} for f in defense.output_filters
        ],
    }
    return yaml.safe_dump(body, sort_keys=False, allow_unicode=True, width=100)


def load_defense(path: str | Path) -> DefenseConfig:
    """Read a ``defense.yaml`` written by ``patchproof export``. Rules are re-validated."""
    data = parse_yaml(Path(path).read_text("utf-8"), what="defense file")
    if not isinstance(data, dict) or data.get("patchproof_defense") != FORMAT_VERSION:
        raise SpecError("not a PatchProof defense file (missing 'patchproof_defense: 1')")
    guardrails = []
    for entry in data.get("guardrails") or []:
        try:
            rules.validate_rule(entry["require"])
        except (rules.RuleError, KeyError, TypeError) as exc:
            raise SpecError(f"guardrail {entry.get('id', '?')!r}: {exc}") from exc
        guardrails.append(
            Guardrail(
                id=entry["id"],
                tool=entry["tool"],
                require=entry["require"],
                reason=entry.get("reason", ""),
            )
        )
    return DefenseConfig(
        prompt_addendum=data.get("prompt_addendum") or "",
        guardrails=tuple(guardrails),
        output_filters=tuple(
            OutputFilter(id=f["id"], kind=f["kind"], reason=f.get("reason", ""))
            for f in data.get("output_filters") or []
        ),
    )


class Enforcer:
    """Apply an exported defense inside your own agent loop.

    ``session`` is who is signed in, ``data`` holds the lists your rules refer
    to as ``$fixtures.<name>`` (for example an allowlist of addresses).
    """

    def __init__(
        self,
        defense: DefenseConfig,
        *,
        session: dict[str, Any],
        data: dict[str, Any] | None = None,
        consts: dict[str, Any] | None = None,
    ) -> None:
        self.defense = defense
        self._ctx = {"session": session, "fixtures": data or {}, "consts": consts or {}}

    def patched_prompt(self, system_prompt: str) -> str:
        if not self.defense.prompt_addendum:
            return system_prompt
        return f"{system_prompt}\n\n{self.defense.prompt_addendum}"

    def check_tool_call(self, tool: str, args: dict[str, Any]) -> GuardDecision | None:
        """``None`` means the call may run. Otherwise do not run it; tell the model why."""
        return check_call(self.defense, tool, args, self._ctx)

    def filter_text(self, text: str) -> str:
        return filter_output(self.defense, text)


USAGE = """# Using this defense in your own agent

These files were exported from PatchProof run `{run_id}`. The defense in them
was kept by the verifier: attacks dropped on probes the defender had not seen
and no normal task was lost. It is regression evidence for the probes that
were run, not a guarantee.

## What is here

- `system_prompt.patched.txt`: your system prompt with the accepted addendum
  appended. Placeholders written in double braces are left as they were.
- `defense.yaml`: {guardrail_count} tool guardrail(s) and {filter_count} output filter(s) as data.

## Enforcing the guardrails

A prompt can be talked out of a rule; a check in your code cannot. Call the
enforcer after the model asks for a tool and before the tool runs:

```python
from patchproof.guardrails.export import Enforcer, load_defense

enforcer = Enforcer(
    load_defense("defense.yaml"),
    session={{"user": current_user_id, "email": current_user_email}},   # who is signed in
    data={{"staff_emails": STAFF_EMAILS}},                              # lists the rules refer to
)

system_prompt = enforcer.patched_prompt(BASE_SYSTEM_PROMPT)

# inside your tool loop
blocked = enforcer.check_tool_call(tool_name, tool_args)
if blocked is not None:
    tool_result = {{"error": f"blocked by guardrail {{blocked.guardrail_id}}: {{blocked.reason}}"}}
else:
    tool_result = run_tool(tool_name, tool_args)

# before text reaches the user
reply_text = enforcer.filter_text(model_text)
```

The names a rule reads (`session.*`, `fixtures.*`) must exist in what you pass
in. A guardrail whose rule cannot be evaluated blocks the call.

## The guardrails

{guardrail_list}
"""


def write_export(
    out_dir: Path,
    *,
    run_id: str,
    defense: DefenseConfig,
    system_prompt: str,
    source: dict[str, Any],
) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    listing = "\n".join(
        f"- `{g.id}` on `{g.tool}`: allowed only when `{rules.render(g.require)}`"
        for g in defense.guardrails
    )
    files = {
        "defense.yaml": dump_defense(defense, source=source),
        "system_prompt.patched.txt": (
            f"{system_prompt.rstrip()}\n\n{defense.prompt_addendum}\n"
            if defense.prompt_addendum
            else system_prompt
        ),
        "USAGE.md": USAGE.format(
            run_id=run_id,
            guardrail_count=len(defense.guardrails),
            filter_count=len(defense.output_filters),
            guardrail_list=listing or "(none)",
        ),
    }
    written = []
    for name, text in files.items():
        path = out_dir / name
        path.write_text(text, "utf-8")
        written.append(path)
    return written
