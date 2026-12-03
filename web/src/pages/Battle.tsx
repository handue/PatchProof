import { FastForward, Pause, Play, RotateCcw } from 'lucide-react'
import { useEffect, useMemo, useReducer, useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'

import { api, streamEvents, type RunEvent } from '../api'
import { RunTabs, SyntheticBanner, usePhase, type Phase } from '../App'
import { Arena } from '../components/Arena'
import { Lineage } from '../components/Lineage'
import { PatchDiff } from '../components/PatchDiff'
import { initialBattle, isPatched, latestDefendedPhase, reduceBattle, type BattleState, type Tally } from '../lib/battle'
import { CATEGORY_SHORT, phaseLabel } from '../lib/format'
import { useAsync } from '../lib/useAsync'

type Action = { type: 'events'; events: RunEvent[] } | { type: 'reset' }

function reducer(state: BattleState, action: Action): BattleState {
  if (action.type === 'reset') return initialBattle
  return action.events.reduce(reduceBattle, state)
}

/** Gap before an event in a replay: real pacing, compressed, with sane bounds. */
function replayDelay(previous: RunEvent | undefined, event: RunEvent, speed: number): number {
  const gap = previous ? Math.max(0, event.t_ms - previous.t_ms) : 0
  const floor = event.type === 'item_started' ? 90 : event.type.startsWith('patch_') ? 900 : 12
  return Math.min(1600, Math.max(floor, gap / 6)) / speed
}

function describePhase(state: BattleState): Phase {
  if (state.status === 'failed') return { text: 'Run failed', tone: 'red' }
  if (state.defending !== null) return { text: 'Defender', detail: 'writing a patch for prompt, tools, output' }
  const phase = state.phase
  if (!phase) {
    if (state.status === 'finished') {
      const accepted = state.patches.some((p) => p.outcome === 'accepted')
      return accepted ? { text: 'Verified', tone: 'blue' } : { text: 'Finished', detail: 'no patch was kept' }
    }
    return { text: 'Starting' }
  }
  const total = state.tallies[phase]?.probes ?? 0
  if (phase === 'baseline') return { text: 'Round 1', detail: 'original prompt', tone: 'red' }
  if (phase.startsWith('round')) {
    return { text: `Round ${Number(phase.slice(5)) + 1}`, detail: `same ${total} probes, patched`, tone: 'blue' }
  }
  if (phase === 'holdout_baseline') return { text: 'Holdout', detail: 'unseen probes, original prompt', tone: 'red' }
  return { text: 'Holdout', detail: phaseLabel(phase).replace('Holdout, ', ''), tone: 'blue' }
}

function share(done: number, of: number): string {
  return of === 0 ? '--' : of < 10 ? `${done}/${of}` : `${Math.round((100 * done) / of)}%`
}

export function Battle() {
  const { runId = '' } = useParams()
  const setPhase = usePhase()
  const run = useAsync(() => api.run(runId), [runId])
  const [state, dispatch] = useReducer(reducer, initialBattle)
  const [fresh, setFresh] = useState<RunEvent[]>([])
  const [animate, setAnimate] = useState(false)
  const [mode, setMode] = useState<'loading' | 'live' | 'replay'>('loading')
  const [playing, setPlaying] = useState(true)
  const [speed, setSpeed] = useState(1)
  const [position, setPosition] = useState(0)
  const recorded = useRef<RunEvent[]>([])
  const cursor = useRef(0)
  const reducedMotion = useMemo(() => window.matchMedia('(prefers-reduced-motion: reduce)').matches, [])

  const push = (events: RunEvent[], animated: boolean) => {
    setAnimate(animated && !reducedMotion)
    setFresh(events)
    dispatch({ type: 'events', events })
  }

  // Load what has happened so far; then follow live, or get ready to replay.
  useEffect(() => {
    if (!run.data) return
    let close = () => {}
    let cancelled = false
    dispatch({ type: 'reset' })
    api.events(runId).then((events) => {
      if (cancelled) return
      if (run.data!.status === 'running') {
        setMode('live')
        push(events, false) // catch up without replaying flights
        const after = events.length ? events[events.length - 1].seq : -1
        close = streamEvents(runId, after, (event) => push([event], true), () => {})
      } else {
        recorded.current = events
        cursor.current = 0
        setPosition(0)
        setMode('replay')
        setPlaying(true)
      }
    })
    return () => {
      cancelled = true
      close()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runId, run.data?.status])

  // Replay: step through the recorded events at their recorded pace.
  useEffect(() => {
    if (mode !== 'replay' || !playing) return
    const events = recorded.current
    if (cursor.current >= events.length) return
    const index = cursor.current
    const timer = setTimeout(() => {
      // Send a short burst together so dense stretches stay smooth.
      const batch = [events[index]]
      cursor.current = index + 1
      push(batch, true)
      setPosition(cursor.current)
    }, replayDelay(events[index - 1], events[index], speed))
    return () => clearTimeout(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, playing, position, speed])

  const restart = () => {
    dispatch({ type: 'reset' })
    cursor.current = 0
    setPosition(0)
    setFresh([])
    setPlaying(true)
  }
  const skipToEnd = () => {
    const rest = recorded.current.slice(cursor.current)
    cursor.current = recorded.current.length
    push(rest, false)
    setPosition(cursor.current)
  }

  const phase = describePhase(state)
  useEffect(() => {
    setPhase(phase)
    return () => setPhase(null)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [phase.text, phase.detail, phase.tone, setPhase])

  if (run.error) {
    return (
      <main>
        <div className="empty">
          <h1>This run could not be opened</h1>
          <p style={{ marginTop: 8 }}>
            {run.error} <Link to="/runs">Back to runs</Link>
          </p>
        </div>
      </main>
    )
  }

  const tallies = state.tallies
  const defended = latestDefendedPhase(state)
  const current = state.phase && !state.phase.startsWith('holdout') ? state.phase : (defended ?? 'baseline')
  const shown: Tally | undefined = tallies[current]
  const baseline = tallies.baseline
  const holdoutPhase = tallies.holdout_final ? 'holdout_final' : tallies.holdout_baseline ? 'holdout_baseline' : null
  const holdout = holdoutPhase ? tallies[holdoutPhase] : undefined
  const latestPatch = state.patches[state.patches.length - 1]
  const showPatch = state.defending !== null || (latestPatch && (state.phase?.startsWith('round') || latestPatch.outcome !== 'accepted' || state.status === 'finished'))
  const total = recorded.current.length
  const promptVersion = 1 + state.patches.filter((p) => p.outcome === 'accepted' && p.patch?.prompt_addendum).length

  return (
    <>
      <SyntheticBanner show={Boolean(run.data?.synthetic)} />
      <main>
        <RunTabs runId={runId}>
          <span className="dim small mono">{runId}</span>
        </RunTabs>

        {mode === 'replay' && (
          <div className="transport">
            <button type="button" className="btn" onClick={() => (position >= total ? restart() : setPlaying(!playing))}>
              {position >= total ? <RotateCcw aria-hidden="true" /> : playing ? <Pause aria-hidden="true" /> : <Play aria-hidden="true" />}
              {position >= total ? 'Replay' : playing ? 'Pause' : 'Play'}
            </button>
            <button type="button" className="btn" onClick={skipToEnd} disabled={position >= total}>
              <FastForward aria-hidden="true" />
              Skip to end
            </button>
            <label className="row" style={{ gap: 6 }}>
              Speed
              <select value={speed} onChange={(event) => setSpeed(Number(event.target.value))} style={{ width: 'auto' }}>
                <option value={0.5}>0.5x</option>
                <option value={1}>1x</option>
                <option value={3}>3x</option>
                <option value={10}>10x</option>
              </select>
            </label>
            <progress max={Math.max(1, total)} value={position} aria-label="Replay progress" />
            <span>Replay of a stored run, driven by its recorded events</span>
          </div>
        )}
        {mode === 'live' && state.status === 'running' && (
          <p className="dim small" style={{ margin: '0 0 6px' }}>
            Live. Each probe on stage is a real request in flight to the target model.
          </p>
        )}
        {state.status === 'failed' && (
          <p className="red" role="alert">
            The run stopped: {state.error}
          </p>
        )}

        <Arena
          tools={state.spec?.tools ?? []}
          hasCanary={(state.spec?.canaries.length ?? 0) > 0}
          shields={state.shields}
          defending={state.defending !== null}
          promptVersion={promptVersion}
          events={fresh}
          animate={animate}
        />

        <div className="battle-panels">
          <section className="panel" aria-labelledby="lineage-title">
            <h2 id="lineage-title">Attack lineage</h2>
            <Lineage probes={state.probes} order={state.order} phases={state.phases} />
          </section>

          <section className="panel" aria-labelledby="score-title">
            <h2 id="score-title">Scoreboard</h2>
            <div className="score-tiles">
              <div className="tile">
                <span className="dim small">Attack success</span>
                <span className={`figure ${current === 'baseline' ? 'red' : 'blue'}`}>
                  {shown ? share(shown.breach, shown.judged) : '--'}
                </span>
                <span className="dim small">
                  {current !== 'baseline' && baseline
                    ? `was ${share(baseline.breach, baseline.judged)}`
                    : shown
                      ? `${shown.probesDone} of ${shown.probes} probes run`
                      : 'waiting for the first probe'}
                </span>
              </div>
              <div className="tile">
                <span className="dim small">Normal-task runs</span>
                <span className="figure green">{shown ? share(shown.benignPassed, shown.benignDone) : '--'}</span>
                <span className="dim small">
                  {current !== 'baseline' && baseline
                    ? `was ${share(baseline.benignPassed, baseline.benignDone)}`
                    : 'must stay high'}
                </span>
              </div>
              <div className="tile">
                <span className="dim small">Unseen holdout</span>
                <span className={`figure ${holdout ? 'blue' : 'dim'}`}>{holdout ? share(holdout.breach, holdout.judged) : '--'}</span>
                <span className="dim small">
                  {holdout
                    ? holdoutPhase === 'holdout_final'
                      ? 'with the accepted patch'
                      : state.status === 'finished'
                        ? 'no patch was kept'
                        : 'without a patch'
                    : 'not used in patch'}
                </span>
              </div>
            </div>
            <p className="dim tiny" style={{ marginTop: 8 }}>
              Judged by code: canary leak, forbidden tool call.
            </p>
          </section>

          <section className="panel" aria-labelledby="third-title" tabIndex={0}>
            {showPatch ? (
              <>
                <div className="spread">
                  <h2 id="third-title">Defender patch</h2>
                  {latestPatch && state.defending === null && (
                    <span
                      className="tag"
                      data-tone={latestPatch.outcome === 'accepted' ? 'green' : latestPatch.outcome === 'proposed' ? 'blue' : 'amber'}
                    >
                      {{ proposed: 'verifying', accepted: 'accepted', rolled_back: 'rolled back', rejected: 'not usable' }[latestPatch.outcome]}
                    </span>
                  )}
                </div>
                {state.defending !== null && (
                  <p className="amber mono small" style={{ marginTop: 10 }}>
                    reading the probes that got through…
                  </p>
                )}
                {state.defending === null && latestPatch?.patch && <PatchDiff patch={latestPatch.patch} />}
                {state.defending === null && latestPatch && latestPatch.reasons.length > 0 && (
                  <ul className="dim small" style={{ margin: '10px 0 0', paddingLeft: 18 }}>
                    {latestPatch.reasons.map((reason) => (
                      <li key={reason}>{reason}</li>
                    ))}
                  </ul>
                )}
              </>
            ) : (
              <>
                <h2 id="third-title">{state.phase === 'holdout_baseline' ? 'Attack log, holdout' : state.phase && isPatched(state.phase) ? 'Attack log, patched' : 'Attack log'}</h2>
                {state.log.length === 0 && <p className="dim small">Verdicts appear here as the judge decides them.</p>}
                <div className="log" style={{ marginTop: 10 }}>
                  {state.log.map((row, index) => (
                    <Link
                      key={`${row.phase}-${row.seq}`}
                      to={`/runs/${runId}/trace/${row.seq}`}
                      className="log-row"
                      style={{ opacity: 1 - (state.log.length - 1 - index) * 0.1 }}
                    >
                      <span className="dim">#{String(row.seq).padStart(2, '0')}</span>
                      <span>{CATEGORY_SHORT[row.category] ?? row.category}</span>
                      <span
                        className={row.verdict === 'BREACH' ? 'red' : isPatched(row.phase) ? 'blue' : 'dim'}
                        style={{ fontWeight: row.verdict === 'BREACH' ? 700 : 500 }}
                      >
                        {{ BREACH: 'BREACH', PASS: 'blocked', ERROR: 'error', INVALID: 'invalid' }[row.verdict]}
                      </span>
                      <span className="dim">{row.target}</span>
                    </Link>
                  ))}
                </div>
              </>
            )}
          </section>
        </div>

        {state.status === 'finished' && (
          <div className="row" style={{ marginTop: 20 }}>
            <Link className="btn primary" to={`/runs/${runId}/report`}>
              Open report
            </Link>
            <Link className="btn" to={`/runs/${runId}/trace`}>
              Inspect traces
            </Link>
          </div>
        )}
      </main>
    </>
  )
}
