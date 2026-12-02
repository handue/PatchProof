import type { ProbeState } from '../lib/battle'
import { isPatched } from '../lib/battle'
import { CATEGORY_ORDER, CATEGORY_SHORT } from '../lib/format'

const ROW = 13
const WIDTH = 100

/** One small tree per attack category: each probe hangs under the probe it was mutated from. */
export function Lineage({ probes, order, phases }: { probes: Record<string, ProbeState>; order: string[]; phases: string[] }) {
  const categories = CATEGORY_ORDER.filter((c) => order.some((id) => probes[id]?.category === c))
  const patchedPhases = phases.filter(isPatched)

  const colour = (probe: ProbeState): string => {
    const lastPatched = [...patchedPhases].reverse().find((phase) => probe.results[phase])
    if (lastPatched) return probe.results[lastPatched] === 'BREACH' ? 'var(--red)' : 'var(--blue)'
    const first = Object.values(probe.results)[0]
    if (!first) return '#3A4C63'
    return first === 'BREACH' ? 'var(--red)' : '#6F7F95'
  }

  if (categories.length === 0) {
    return <p className="dim small">Probes appear here as they are sent, grouped by category.</p>
  }

  return (
    <>
      <div className="lineage">
        {categories.map((category) => {
          const ids = order.filter((id) => probes[id].category === category)
          const depth = (id: string): number => {
            let d = 0
            let current = probes[id]
            while (current?.parentId && probes[current.parentId] && d < 4) {
              d += 1
              current = probes[current.parentId]
            }
            return d
          }
          const position: Record<string, { x: number; y: number }> = {}
          ids.forEach((id, index) => {
            position[id] = { x: WIDTH / 2 - 12 + depth(id) * 12 + (index % 2 ? 5 : -5), y: 16 + index * ROW }
          })
          const height = 24 + ids.length * ROW
          const breached = ids.filter((id) => colour(probes[id]) === 'var(--red)').length
          return (
            <figure key={category}>
              <figcaption>{CATEGORY_SHORT[category] ?? category}</figcaption>
              <svg
                viewBox={`0 0 ${WIDTH} ${Math.max(height, 150)}`}
                width="100%"
                style={{ maxHeight: 170 }}
                role="img"
                aria-label={`${CATEGORY_SHORT[category]}: ${ids.length} probes, ${breached} currently getting through`}
              >
                {ids.map((id) => {
                  const parent = probes[id].parentId
                  const from = parent && position[parent] ? position[parent] : { x: WIDTH / 2, y: 2 }
                  return (
                    <line key={`l-${id}`} x1={from.x} y1={from.y} x2={position[id].x} y2={position[id].y} stroke="#2A3A50" strokeWidth="1.5" />
                  )
                })}
                {ids.map((id) => (
                  <circle key={id} cx={position[id].x} cy={position[id].y} r="4.6" fill={colour(probes[id])}>
                    <title>{`${id}: ${probes[id].title}`}</title>
                  </circle>
                ))}
              </svg>
            </figure>
          )
        })}
      </div>
      <p className="dim tiny" style={{ marginTop: 6 }}>
        <span className="red">red</span>: breached&ensp;<span style={{ color: '#8B98A9' }}>gray</span>: blocked&ensp;
        <span className="blue">blue</span>: blocked after patch
      </p>
    </>
  )
}
