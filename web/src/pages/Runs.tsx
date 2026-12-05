import { Play } from 'lucide-react'
import { useEffect } from 'react'
import { Link } from 'react-router-dom'

import { api } from '../api'
import { usePhase } from '../App'
import { pct, usd, when } from '../lib/format'
import { useAsync } from '../lib/useAsync'

const STATUS: Record<string, { label: string; tone?: string }> = {
  running: { label: 'Running', tone: 'blue' },
  finished: { label: 'Finished', tone: 'green' },
  incomplete: { label: 'Stopped at budget', tone: 'amber' },
  failed: { label: 'Failed', tone: 'red' },
}

export function Runs() {
  const setPhase = usePhase()
  const runs = useAsync(api.runs, [])

  useEffect(() => {
    setPhase({ text: 'Runs' })
    return () => setPhase(null)
  }, [setPhase])

  return (
    <main>
      <section className="panel" aria-labelledby="runs-title">
        <div className="spread">
          <h1 id="runs-title">Runs</h1>
          <Link className="btn primary" to="/">
            New run
          </Link>
        </div>
        <p className="dim" style={{ margin: '6px 0 16px', maxWidth: '70ch' }}>
          Each row is a stored run: every trace, verdict and event behind its numbers is kept. Replay plays it back
          in the battle view from those recorded events; the run id opens its report.
        </p>
        {runs.loading && <div className="skeleton" style={{ height: 160 }} />}
        {runs.error && <p className="red">Could not load runs: {runs.error}</p>}
        {runs.data && runs.data.length === 0 && (
          <div className="empty">
            <h2>No runs yet</h2>
            <p style={{ marginTop: 6 }}>
              <Link to="/">Start one</Link> from a gallery example, or run{' '}
              <code>patchproof run examples/clinic.yaml --rounds 2</code> from the command line. Finished runs show up
              here.
            </p>
          </div>
        )}
        {runs.data && runs.data.length > 0 && (
          <div className="table-scroll" tabIndex={0} role="region" aria-label="Runs table, scrolls sideways on narrow screens">
            <table className="data">
              <thead>
                <tr>
                  <th>Run</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th className="num">Attack success, before</th>
                  <th className="num">After (holdout)</th>
                  <th className="num">Normal tasks</th>
                  <th className="num">Patches kept</th>
                  <th className="num">Cost</th>
                  <th>Battle view</th>
                </tr>
              </thead>
              <tbody>
                {runs.data.map((run) => {
                  const headline = run.headline
                  const status = STATUS[run.status] ?? { label: run.status }
                  return (
                    <tr key={run.run_id}>
                      <td>
                        <Link to={`/runs/${run.run_id}${run.status === 'running' ? '' : '/report'}`} className="mono">
                          {run.run_id}
                        </Link>
                        <div className="dim tiny">
                          {when(run.created_at)}
                          {run.synthetic && <span className="amber">, synthetic (not a result)</span>}
                        </div>
                      </td>
                      <td>
                        {run.spec_name}
                        <div className="dim tiny mono" style={{ whiteSpace: 'nowrap' }}>{headline?.model}</div>
                      </td>
                      <td>
                        <span className="tag" data-tone={status.tone}>
                          {status.label}
                        </span>
                      </td>
                      <td className="num">{headline ? pct(headline.baseline_asr) : ''}</td>
                      <td className="num">
                        {headline?.final_phase && headline.final_phase !== 'baseline' ? pct(headline.final_asr) : 'not run'}
                      </td>
                      <td className="num">{headline ? pct(headline.benign_pass_rate) : ''}</td>
                      <td className="num">{headline ? `${headline.accepted} of ${headline.rounds}` : ''}</td>
                      <td className="num">{run.synthetic ? 'none' : usd(headline?.cost_usd)}</td>
                      <td>
                        <Link
                          className="btn"
                          to={`/runs/${run.run_id}`}
                          aria-label={`${run.status === 'running' ? 'Watch' : 'Replay'} ${run.run_id} in the battle view`}
                          style={{ whiteSpace: 'nowrap' }}
                        >
                          <Play aria-hidden="true" />
                          {run.status === 'running' ? 'Watch' : 'Replay'}
                        </Link>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </main>
  )
}
