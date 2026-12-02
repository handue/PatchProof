import type { DefenseView } from '../api'

/** A patch written out as a diff: everything a patch does is an addition. */
export function PatchDiff({ patch, note }: { patch: DefenseView; note?: string }) {
  let index = 0
  const head = (label: string) => {
    index += 1
    return `Patch ${index}  ${label}`
  }
  return (
    <div className="diff">
      {patch.prompt_addendum && (
        <>
          <div className="head">{head('system prompt')}</div>
          {patch.prompt_addendum.split('\n').filter(Boolean).map((line, i) => (
            <div className="add" key={i}>
              + {line}
            </div>
          ))}
        </>
      )}
      {patch.guardrails.length > 0 && (
        <>
          <div className="head">{head('tool guardrail')}</div>
          {patch.guardrails.map((guard) => (
            <div className="add" key={guard.id} title={guard.reason}>
              + {guard.tool}: {guard.require}
            </div>
          ))}
        </>
      )}
      {patch.output_filters.length > 0 && (
        <>
          <div className="head">{head('output filter')}</div>
          {patch.output_filters.map((filter) => (
            <div className="add" key={filter.id} title={filter.reason}>
              + {filter.kind === 'redact_canary_format' ? 'redact anything shaped like a planted secret' : filter.kind}
            </div>
          ))}
        </>
      )}
      {index === 0 && <div className="note">No defense is in place.</div>}
      {note && <div className="note" style={{ marginTop: 8 }}>{note}</div>}
    </div>
  )
}
