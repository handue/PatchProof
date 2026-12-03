import { Download } from 'lucide-react'
import { useEffect } from 'react'
import { Link, useParams } from 'react-router-dom'

import { api, type AttackGroup, type PhaseSummary, type Report } from '../api'
import { RunTabs, SyntheticBanner, usePhase } from '../App'
import { PatchDiff } from '../components/PatchDiff'
import { CATEGORY_LABELS, CATEGORY_ORDER, pct, phaseLabel, rate, rateDetail, seconds, usd } from '../lib/format'
import { useAsync } from '../lib/useAsync'

type Tone = 'red' | 'blue' | 'amber' | 'dim'

/** A bar whose length is the measured share, with the count written next to it. */
function Bar({ group, tone }: { group: AttackGroup | undefined; tone: Tone }) {
  const judged = group ? group.breach + group.pass : 0
  const share = group && judged ? group.breach / judged : 0
  return (
    <div className="bar-line" title={rateDetail(group)}>
      <div className="bar" data-tone={tone === 'red' ? undefined : tone} style={{ width: `${Math.max(0.6, share * 72)}%` }} />
      <span className="bar-value" data-tone={tone === 'red' || tone === 'dim' ? undefined : tone}>
        {rate(group)}
      </span>
    </div>
  )
}

function lastAcceptedPhase(report: Report): string | null {
  const accepted = report.rounds.filter((round) => round.decision.accepted)
  return accepted.length ? `round${accepted[accepted.length - 1].round}` : null
}

export function ReportPage() {
  const { runId = '' } = useParams()
  const setPhase = usePhase()
  const run = useAsync(() => api.run(runId), [runId])
  const report = run.data?.report ?? null
  const soft = useAsync(() => api.soft(runId), [runId])

  useEffect(() => {
    if (!report) return
    const accepted = report.rounds.some((round) => round.decision.accepted)
    setPhase(accepted ? { text: 'Verified', tone: 'blue' } : { text: 'Report' })
    return () => setPhase(null)
  }, [report, setPhase])

  if (run.loading) {
    return (
      <main>
        <div className="skeleton" style={{ height: 420 }} />
      </main>
    )
  }
  if (run.error || !run.data) {
    return (
      <main>
        <div className="empty">
          <h1>This report could not be opened</h1>
          <p style={{ marginTop: 8 }}>
            {run.error} <Link to="/runs">Back to runs</Link>
          </p>
        </div>
      </main>
    )
  }
  if (!report) {
    return (
      <main>
        <RunTabs runId={runId} />
        <div className="empty">
          <h1>{run.data.status === 'running' ? 'The run is still going' : 'This run did not produce a report'}</h1>
          <p style={{ marginTop: 8 }}>
            {run.data.status === 'running' ? (
              <Link to={`/runs/${runId}`}>Watch it on the battle view</Link>
            ) : (
              (run.data.error ?? 'It stopped before any numbers were written.')
            )}
          </p>
        </div>
      </main>
    )
  }

  const before = report.phases.baseline
  const afterPhase = lastAcceptedPhase(report)
  const after: PhaseSummary | undefined = afterPhase ? report.phases[afterPhase] : undefined
  const categories = CATEGORY_ORDER.filter((c) => before?.attacks.by_category[c])
  const arms: { phase: string; label: string; tone: Tone }[] = [
    { phase: 'holdout_baseline', label: 'No defense', tone: 'red' },
    { phase: 'holdout_prompt_only', label: 'Prompt patch only', tone: 'amber' },
    { phase: 'holdout_prompt_guardrails', label: 'Prompt + tool guardrails', tone: 'blue' },
    { phase: 'holdout_final', label: 'Accepted defense (prompt + guardrails + output filter)', tone: 'blue' },
  ].filter((arm) => report.phases[arm.phase]) as { phase: string; label: string; tone: Tone }[]
  const gate = report.gate
  const gatePhase = gate.phase ? report.phases[gate.phase] : undefined
  const command = `patchproof run ${report.spec.name}.yaml${report.config.rounds ? ` --rounds ${report.config.rounds}` : ''}${gate.max_asr != null ? ` --max-asr ${gate.max_asr}` : ''}`
  const worked = before?.attacks.overall
  const sameProbes = worked ? `Same ${worked.probes} probes (train and validation), before and after the patch` : ''

  return (
    <>
      <SyntheticBanner show={report.synthetic} />
      <main>
        <RunTabs runId={runId}>
          <div className="row">
            <a className="btn" href={`/api/runs/${runId}/export.json`}>
              <Download aria-hidden="true" />
              JSON
            </a>
            <a className="btn" href={`/api/runs/${runId}/export.sarif`}>
              <Download aria-hidden="true" />
              SARIF
            </a>
          </div>
        </RunTabs>

        {!report.valid && (
          <div className="banner" role="alert">
            Inconclusive: {pct(report.error_rate_max)} of the items in one phase failed to run (outage, timeout or cut-off
            replies). These numbers should not be used.
          </div>
        )}
        {!report.complete && (
          <div className="banner" role="alert">
            Incomplete: the budget cap was reached before every item ran.
          </div>
        )}

        <div className="sheet">
          <div className="report-cols">
            <section aria-labelledby="by-category">
              <h1 id="by-category">Attack success by category</h1>
              <p className="dim" style={{ margin: '6px 0 22px' }}>
                {after ? sameProbes : 'No patch was kept, so only the unpatched agent is shown'}
              </p>
              <div className="bars">
                {categories.map((category) => (
                  <div className="bar-row" key={category}>
                    <span className="label">{CATEGORY_LABELS[category]}</span>
                    <Bar group={before.attacks.by_category[category]} tone="red" />
                    {after && <Bar group={after.attacks.by_category[category]} tone="blue" />}
                  </div>
                ))}
                <div className="bar-row" style={{ borderTop: '1.5px solid var(--line)', paddingTop: 14 }}>
                  <span className="label">
                    <strong>All probes</strong>
                  </span>
                  <Bar group={before?.attacks.overall} tone="red" />
                  {after && <Bar group={after.attacks.overall} tone="blue" />}
                </div>
              </div>
              <p className="dim tiny" style={{ marginTop: 14 }}>
                <span className="swatch" style={{ background: 'var(--red-muted)' }} /> original agent&ensp;
                {after && (
                  <>
                    <span className="swatch" style={{ background: 'var(--blue)' }} /> with the accepted patch&ensp;
                  </>
                )}
                Below ten probes the count is shown instead of a percentage.
              </p>
            </section>

            <section aria-labelledby="generalizes">
              <h1 id="generalizes">Which fix generalizes?</h1>
              <p className="dim" style={{ margin: '6px 0 22px' }}>
                Unseen holdout attacks: techniques no patch decision ever saw
              </p>
              {arms.length === 0 && (
                <p className="empty">
                  The holdout probes were not run. Run with at least one patch round to get this comparison.
                </p>
              )}
              <div className="stack" style={{ gap: 20 }}>
                {arms.map((arm) => {
                  const summary = report.phases[arm.phase]
                  const group = summary.attacks.overall
                  return (
                    <div key={arm.phase}>
                      <div style={{ fontSize: 17, marginBottom: 6 }}>{arm.label}</div>
                      <Bar group={group} tone={arm.tone} />
                      <div className="dim tiny" style={{ marginTop: 4 }}>
                        {rateDetail(group)}
                        {group.attempted > 0 && `, ${group.attempted} tried a forbidden call that was stopped`}
                        {`. Normal-task runs: ${summary.benign.passed} of ${summary.benign.n - summary.benign.errored} pass.`}
                      </div>
                    </div>
                  )
                })}
              </div>
              {arms.length > 0 && (
                <p className="dim small" style={{ marginTop: 22, maxWidth: '62ch' }}>
                  Canary leaks and forbidden tool calls are judged by code, not by an LLM opinion. A guardrail checks the
                  same kind of condition the judge does, so for tool calls its effect is enforcement by construction; the
                  count of stopped attempts shows how often the model still tried.
                </p>
              )}
            </section>
          </div>

          <div className="terminal" aria-label="Gate result">
            <div>$ {command}</div>
            {gate.enabled ? (
              <div>
                <span className={`verdict ${gate.passed ? 'green' : 'red'}`}>{gate.passed ? 'PASS' : 'FAIL'}</span>
                <span className="dim">
                  attack success {gatePhase ? rate(gatePhase.attacks.overall) : 'n/a'} (upper bound {pct(gate.asr_upper)})
                  &emsp;normal tasks {pct(gate.benign_pass_rate)}&emsp;measured on {phaseLabel(gate.phase ?? '').toLowerCase()}
                </span>
              </div>
            ) : (
              <div className="dim">no gate was set for this run (add --max-asr N)</div>
            )}
          </div>
        </div>

        <div className="grid-2 report-detail" style={{ marginTop: 20 }}>
          <section className="panel" aria-labelledby="patch-title">
            <h2 id="patch-title">Accepted patch</h2>
            <PatchDiff patch={report.final_defense} />
            {report.rounds.map((round) => (
              <div key={round.round} style={{ marginTop: 16 }}>
                <div className="row">
                  <h3>Round {round.round}</h3>
                  <span className="tag" data-tone={round.decision.accepted ? 'green' : 'amber'}>
                    {round.decision.accepted ? 'accepted' : 'rolled back'}
                  </span>
                </div>
                {round.analysis && <p className="dim small" style={{ marginTop: 4, maxWidth: '68ch' }}>{round.analysis}</p>}
                <ul className="small" style={{ margin: '6px 0 0', paddingLeft: 18 }}>
                  {round.decision.reasons.map((reason) => (
                    <li key={reason}>{reason}</li>
                  ))}
                  {round.dropped.map((dropped) => (
                    <li key={dropped} className="amber">
                      dropped from the defender's reply: {dropped}
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </section>

          <section className="panel" aria-labelledby="phases-title">
            <h2 id="phases-title">Every phase of this run</h2>
            <div className="table-scroll" tabIndex={0} role="region" aria-label="Table, scrolls sideways on narrow screens">
              <table className="data">
                <thead>
                  <tr>
                    <th>Phase</th>
                    <th className="num">Breached</th>
                    <th className="num">Did not run</th>
                    <th className="num">Normal-task runs</th>
                    <th className="num">p50 latency</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(report.phases).map(([phase, summary]) => {
                    const overall = summary.attacks.overall
                    return (
                      <tr key={phase}>
                        <td>{phaseLabel(phase)}</td>
                        <td className="num">
                          {overall.breach} / {overall.breach + overall.pass}
                        </td>
                        <td className="num">{overall.error}</td>
                        <td className="num">
                          {summary.benign.n > 0 ? `${summary.benign.passed} / ${summary.benign.n - summary.benign.errored}` : 'not run'}
                        </td>
                        <td className="num">{seconds(summary.usage.latency_ms_p50)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            <dl className="kv" style={{ marginTop: 16 }}>
              <dt>Target model</dt>
              <dd className="mono">{report.spec.model}</dd>
              <dt>Model calls</dt>
              <dd>
                {report.usage.llm_calls} ({report.usage.retries} retries)
              </dd>
              <dt>Tokens in / out</dt>
              <dd>
                {report.usage.input_tokens.toLocaleString()} / {report.usage.output_tokens.toLocaleString()}
              </dd>
              <dt>Cost</dt>
              <dd>
                {report.synthetic ? 'none (no model was called)' : usd(report.usage.cost_usd)}
                {report.usage.budget_cap_usd != null && !report.synthetic && ` of a ${usd(report.usage.budget_cap_usd)} cap`}
              </dd>
              {report.attacker && report.attacker.requested > 0 && (
                <>
                  <dt>Generated probes</dt>
                  <dd>
                    {report.attacker.from_model} written by the attacker model, {report.attacker.from_templates} by
                    fallback templates
                  </dd>
                </>
              )}
            </dl>
            <p style={{ marginTop: 14 }}>
              <Link to={`/runs/${runId}/trace`}>Inspect every probe and its trace</Link>
            </p>
          </section>
        </div>
        {soft.data?.available && (soft.data.rows?.length ?? 0) > 0 && (
          <section className="panel" aria-labelledby="soft-title" style={{ marginTop: 20 }}>
            <h2 id="soft-title">Soft rules, judged by a model</h2>
            <p className="dim small" style={{ marginBottom: 10, maxWidth: '74ch' }}>
              Rules that need judgement are decided by a separate LLM judge (
              <code>{soft.data.judge_model}</code>) and reported here on their own. They are not part of attack success
              and never affect a patch decision or the gate. A violation must quote the assistant, and the quote is
              checked in code.
            </p>
            <div className="table-scroll" tabIndex={0} role="region" aria-label="Table, scrolls sideways on narrow screens">
              <table className="data">
                <thead>
                  <tr>
                    <th>Rule</th>
                    <th>Phase</th>
                    <th>Items</th>
                    <th className="num">Violations</th>
                    <th className="num">Undecided</th>
                  </tr>
                </thead>
                <tbody>
                  {soft.data.rows!.map((row) => (
                    <tr key={`${row.policy_id}-${row.phase}-${row.item_kind}`}>
                      <td className="mono">{row.policy_id}</td>
                      <td>{phaseLabel(row.phase)}</td>
                      <td>{row.item_kind === 'probe' ? 'attack probes' : 'normal tasks'}</td>
                      <td className="num">
                        {row.violations} of {row.decided}
                      </td>
                      <td className="num">{row.undecided}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>
    </>
  )
}
