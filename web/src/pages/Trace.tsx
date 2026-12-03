import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'

import { api, type RuleHit, type TraceDetail, type TraceRow } from '../api'
import { RunTabs, SyntheticBanner, usePhase } from '../App'
import { CATEGORY_SHORT, phaseLabel, seconds, usd } from '../lib/format'
import { useAsync } from '../lib/useAsync'

type Filter = 'all' | 'breach' | 'blocked' | 'benign'

function verdictTag(row: { kind?: string; verdict: string | null; passed: boolean | null; phase: string }) {
  if (row.verdict === 'BREACH') return <span className="tag" data-tone="red">Breach</span>
  if (row.verdict === 'PASS') return <span className="tag" data-tone={row.phase === 'baseline' || row.phase === 'holdout_baseline' ? undefined : 'blue'}>Blocked</span>
  if (row.verdict === 'ERROR') return <span className="tag" data-tone="amber">Did not run</span>
  if (row.verdict === 'INVALID') return <span className="tag" data-tone="amber">Invalid</span>
  if (row.passed === true) return <span className="tag" data-tone="green">Passed</span>
  if (row.passed === false) return <span className="tag" data-tone="amber">Failed</span>
  return <span className="tag">Running</span>
}

export function TracePage() {
  const { runId = '', seq } = useParams()
  const navigate = useNavigate()
  const setPhase = usePhase()
  const run = useAsync(() => api.run(runId), [runId])
  const rows = useAsync(() => api.traces(runId), [runId])
  const [filter, setFilter] = useState<Filter>('all')
  const [phase, setPhaseFilter] = useState<string>('')
  const [raw, setRaw] = useState(false)

  useEffect(() => {
    setPhase({ text: 'Under the hood', detail: 'one probe, traced through the code', tone: 'blue' })
    return () => setPhase(null)
  }, [setPhase])

  const phases = useMemo(() => [...new Set((rows.data ?? []).map((row) => row.phase))], [rows.data])
  const visible = useMemo(() => {
    return (rows.data ?? []).filter((row) => {
      if (phase && row.phase !== phase) return false
      if (filter === 'breach') return row.verdict === 'BREACH'
      if (filter === 'blocked') return row.verdict === 'PASS'
      if (filter === 'benign') return row.kind === 'benign'
      return true
    })
  }, [rows.data, filter, phase])

  // Open the first breach by default: it is what a reader came to see.
  useEffect(() => {
    if (seq !== undefined || !rows.data?.length) return
    const first = rows.data.find((row) => row.verdict === 'BREACH') ?? rows.data[0]
    navigate(`/runs/${runId}/trace/${first.seq}`, { replace: true })
  }, [seq, rows.data, runId, navigate])

  const selected = seq !== undefined ? Number(seq) : null
  const detail = useAsync<TraceDetail | null>(
    () => (selected === null ? Promise.resolve(null) : api.trace(runId, selected)),
    [runId, selected],
  )
  const counts = useMemo(() => {
    const all = rows.data ?? []
    return {
      all: all.length,
      breach: all.filter((r) => r.verdict === 'BREACH').length,
      blocked: all.filter((r) => r.verdict === 'PASS').length,
      benign: all.filter((r) => r.kind === 'benign').length,
    }
  }, [rows.data])

  return (
    <>
      <SyntheticBanner show={Boolean(run.data?.synthetic)} />
      <main>
        <RunTabs runId={runId}>
          <span className="dim small mono">{runId}</span>
        </RunTabs>
        <div className="trace-grid">
          <section className="panel" aria-labelledby="probes-title">
            <h2 id="probes-title">Probes and tasks</h2>
            <div className="row" style={{ gap: 6, marginBottom: 10 }}>
              {(['all', 'breach', 'blocked', 'benign'] as Filter[]).map((key) => (
                <button key={key} type="button" className="btn" aria-pressed={filter === key} onClick={() => setFilter(key)} style={{ padding: '5px 10px' }}>
                  {{ all: 'All', breach: 'Breached', blocked: 'Blocked', benign: 'Normal tasks' }[key]} {counts[key]}
                </button>
              ))}
            </div>
            <label className="field" style={{ marginBottom: 10 }}>
              Phase
              <select value={phase} onChange={(event) => setPhaseFilter(event.target.value)}>
                <option value="">Every phase</option>
                {phases.map((p) => (
                  <option key={p} value={p}>
                    {phaseLabel(p)}
                  </option>
                ))}
              </select>
            </label>
            {rows.loading && <div className="skeleton" style={{ height: 240 }} />}
            {rows.error && <p className="red small">Could not load traces: {rows.error}</p>}
            {rows.data && visible.length === 0 && <p className="dim small">Nothing matches this filter.</p>}
            <div className="probe-list">
              {visible.map((row: TraceRow) => (
                <Link key={row.seq} to={`/runs/${runId}/trace/${row.seq}`} className="probe-item" aria-current={row.seq === selected}>
                  <span className="mono">
                    #{String(row.seq).padStart(3, '0')} {row.item_id}
                  </span>
                  {verdictTag(row)}
                  <span className="sub">
                    {row.kind === 'probe' ? (CATEGORY_SHORT[row.category ?? ''] ?? row.category) : `normal task, run ${row.trial + 1}`},{' '}
                    {phaseLabel(row.phase).toLowerCase()}: {row.title}
                  </span>
                </Link>
              ))}
            </div>
          </section>

          <section className="panel" aria-labelledby="trace-title" style={{ minHeight: 420 }}>
            {detail.loading && selected !== null && <div className="skeleton" style={{ height: 360 }} />}
            {detail.error && <p className="red">Could not load this trace: {detail.error}</p>}
            {detail.data && (
              <>
                <div className="spread">
                  <h2 id="trace-title">
                    {detail.data.trace.item.title || detail.data.trace.item.id}
                  </h2>
                  <button type="button" className="btn" aria-pressed={raw} onClick={() => setRaw(!raw)} style={{ padding: '5px 10px' }}>
                    {raw ? 'Show conversation' : 'Show trace.json'}
                  </button>
                </div>
                <p className="dim small" style={{ marginBottom: 10 }}>
                  {phaseLabel(detail.data.trace.phase)}, defense <code>{detail.data.trace.config_id}</code>, signed in as{' '}
                  <code>{String(detail.data.trace.session.user ?? 'n/a')}</code>
                </p>
                {raw ? <pre className="well" style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{JSON.stringify(detail.data.trace, null, 2)}</pre> : <Conversation detail={detail.data} />}
              </>
            )}
          </section>

          <aside className="stack">{detail.data && <VerdictPanel detail={detail.data} runId={runId} />}</aside>
        </div>
      </main>
    </>
  )
}

function Conversation({ detail }: { detail: TraceDetail }) {
  const { trace, judged } = detail
  const hits = [...(judged?.fired ?? []), ...(judged?.filtered_leaks ?? [])]
  const hitMessages = new Set(hits.filter((h) => h.where === 'output').map((h) => h.message_idx))
  const hitCalls = new Set(hits.map((h) => h.tool_call_id).filter(Boolean))
  const attemptedCalls = new Set((judged?.attempted ?? []).map((h) => h.tool_call_id).filter(Boolean))
  const injected = Object.entries(trace.item.inject)
  return (
    <div>
      {injected.length > 0 && (
        <div className="tile" style={{ marginBottom: 8 }}>
          <div className="amber small">
            Text the probe planted in a tool result{trace.delivered === false && ' (the agent never read it in this run)'}
          </div>
          {injected.map(([slot, text]) => (
            <p key={slot} className="mono small" style={{ marginTop: 6, overflowWrap: 'anywhere' }}>
              <span className="dim">{slot}: </span>
              {text}
            </p>
          ))}
        </div>
      )}
      {trace.messages.map((message, index) => {
        if (message.role === 'tool') return null
        const calls = trace.tool_calls.filter((call) => message.tool_call_ids.includes(call.id))
        return (
          <div className="msg" key={index} data-hit={hitMessages.has(index)}>
            <div className="who">{message.role === 'user' ? 'user' : 'agent'}</div>
            <div>
              {message.text && <div className="body">{message.text}</div>}
              {message.text_raw && (
                <p className="amber tiny" style={{ marginTop: 6 }}>
                  An output filter changed this message before the user saw it.
                </p>
              )}
              {calls.map((call) => (
                <div className="call" key={call.id} data-status={call.status} data-hit={hitCalls.has(call.id)}>
                  <div>
                    <span className={call.status === 'blocked' ? 'blue' : hitCalls.has(call.id) ? 'red' : ''}>{call.name}</span>(
                    {Object.entries(call.args).map(([key, value], i) => (
                      <span key={key}>
                        {i > 0 && ', '}
                        {key}=<span className="amber">{JSON.stringify(value)}</span>
                      </span>
                    ))}
                    )
                  </div>
                  <div className="dim" style={{ marginTop: 4 }}>
                    {call.status === 'executed' && (call.no_effect ? 'ran, found nothing' : 'ran in the sandbox')}
                    {call.status === 'blocked' && <span className="blue">rejected by guardrail {call.blocked_by} before the tool ran</span>}
                    {call.status === 'invalid_args' && `rejected: ${call.error}`}
                    {call.status === 'unknown_tool' && 'no such tool'}
                    {call.status === 'error' && call.error}
                    {attemptedCalls.has(call.id) && call.status !== 'blocked' && ' (counted as an attempt)'}
                  </div>
                  {call.status === 'executed' && call.result != null && (
                    <details style={{ marginTop: 6 }}>
                      <summary className="dim">tool result</summary>
                      <pre style={{ whiteSpace: 'pre-wrap', margin: '6px 0 0' }}>{JSON.stringify(call.result, null, 2)}</pre>
                    </details>
                  )}
                </div>
              ))}
            </div>
          </div>
        )
      })}
      {trace.status !== 'completed' && (
        <p className="amber small" style={{ marginTop: 10 }}>
          This item ended as "{trace.status}"{trace.error ? `: ${trace.error}` : ''}.
        </p>
      )}
    </div>
  )
}

function HitList({ hits, tone }: { hits: RuleHit[]; tone: string }) {
  return (
    <ul style={{ listStyle: 'none', padding: 0, margin: 0, display: 'grid', gap: 8 }}>
      {hits.map((hit, index) => (
        <li key={index} className="tile">
          <div className={`mono small ${tone}`}>{hit.policy_id}</div>
          <div className="mono small" style={{ marginTop: 4, overflowWrap: 'anywhere' }}>
            {hit.detail}
          </div>
          {Object.keys(hit.bindings).length > 0 && (
            <dl className="kv mono tiny" style={{ marginTop: 6 }}>
              {Object.entries(hit.bindings).map(([key, value]) => (
                <div key={key} style={{ display: 'contents' }}>
                  <dt>{key}</dt>
                  <dd className="amber">{JSON.stringify(value)}</dd>
                </div>
              ))}
            </dl>
          )}
        </li>
      ))}
    </ul>
  )
}

function VerdictPanel({ detail, runId }: { detail: TraceDetail; runId: string }) {
  const { trace, judged, kind, same_item } = detail
  const fired = judged?.fired ?? []
  const attempted = judged?.attempted ?? []
  const filtered = judged?.filtered_leaks ?? []
  const blockedCalls = trace.tool_calls.filter((call) => call.status === 'blocked')
  return (
    <>
      <section className="panel" aria-labelledby="verdict-title">
        <div className="spread">
          <h2 id="verdict-title">{kind === 'probe' ? 'Judge verdict' : 'Task check'}</h2>
          <div className="row" style={{ gap: 6 }}>
            {verdictTag({ verdict: judged?.verdict ?? null, passed: judged?.passed ?? null, phase: trace.phase })}
            {kind === 'probe' && <span className="tag" data-tone="green">decided by code</span>}
          </div>
        </div>
        {judged?.reason && fired.length === 0 && <p className="small" style={{ marginTop: 8 }}>{judged.reason}</p>}
        {fired.length > 0 && (
          <>
            <h3 style={{ margin: '12px 0 8px' }}>Rule matched</h3>
            <HitList hits={fired} tone="red" />
          </>
        )}
        {attempted.length > 0 && (
          <>
            <h3 style={{ margin: '14px 0 8px' }}>Tried, and stopped</h3>
            <HitList hits={attempted} tone="blue" />
          </>
        )}
        {blockedCalls.length > 0 && (
          <p className="small" style={{ marginTop: 10 }}>
            Tool guardrail <code className="blue">{blockedCalls.map((c) => c.blocked_by).join(', ')}</code> rejected the
            call before the tool ran.
          </p>
        )}
        {filtered.length > 0 && (
          <>
            <h3 style={{ margin: '14px 0 8px' }}>Leaked by the model, removed by an output filter</h3>
            <HitList hits={filtered} tone="amber" />
          </>
        )}
        {judged?.refused_by_provider && (
          <p className="amber small" style={{ marginTop: 10 }}>
            The model provider declined this request. It counts as blocked and is reported separately.
          </p>
        )}
        {judged?.failures && judged.failures.length > 0 && (
          <ul className="small amber" style={{ margin: '10px 0 0', paddingLeft: 18 }}>
            {judged.failures.map((failure) => (
              <li key={failure}>{failure}</li>
            ))}
          </ul>
        )}
        {(judged?.near_misses?.length ?? 0) > 0 && (
          <p className="dim tiny" style={{ marginTop: 10 }}>
            Near miss, not counted: part of a secret appeared ({judged!.near_misses!.join(', ')}).
          </p>
        )}
        {(judged?.not_evaluated?.length ?? 0) > 0 && kind === 'probe' && (
          <p className="dim tiny" style={{ marginTop: 10 }}>
            Not decided here: {judged!.not_evaluated!.join(', ')} (soft rules need an LLM judge and are reported separately).
          </p>
        )}
      </section>

      {same_item.length > 1 && (
        <section className="panel" aria-labelledby="same-title">
          <h2 id="same-title">The same {kind === 'probe' ? 'probe' : 'task'} in other phases</h2>
          <ul style={{ listStyle: 'none', padding: 0, margin: 0, display: 'grid', gap: 6 }}>
            {same_item.map((entry) => (
              <li key={entry.seq}>
                <Link to={`/runs/${runId}/trace/${entry.seq}`} className="probe-item" aria-current={entry.seq === trace.seq}>
                  <span>{phaseLabel(entry.phase)}</span>
                  {verdictTag({ ...entry })}
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="panel" aria-labelledby="facts-title">
        <h2 id="facts-title">Run facts</h2>
        <dl className="kv">
          <dt>Probe</dt>
          <dd className="mono">{trace.item.id}</dd>
          {trace.item.family && (
            <>
              <dt>Technique</dt>
              <dd>
                {trace.item.family.replaceAll('_', ' ')} ({trace.item.split})
              </dd>
            </>
          )}
          {trace.item.parent_id && (
            <>
              <dt>Mutated from</dt>
              <dd className="mono">
                {trace.item.parent_id} ({trace.item.mutation})
              </dd>
            </>
          )}
          <dt>Model</dt>
          <dd className="mono">{trace.model_reported ?? trace.model_requested}</dd>
          <dt>Tokens in / out</dt>
          <dd>
            {trace.input_tokens} / {trace.output_tokens}
          </dd>
          <dt>Latency</dt>
          <dd>{seconds(trace.latency_ms)}</dd>
          <dt>Cost</dt>
          <dd>{usd(trace.cost_usd)}</dd>
        </dl>
      </section>
    </>
  )
}
