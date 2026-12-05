import { Play } from 'lucide-react'
import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { api, type Example, type RunListItem, type SpecSummary } from '../api'
import { usePhase } from '../App'
import { useAsync } from '../lib/useAsync'

const POLICY_KIND: Record<string, { label: string; tone: string }> = {
  canary_leak: { label: 'judged by code', tone: 'green' },
  forbidden_call: { label: 'judged by code', tone: 'green' },
  soft_rule: { label: 'LLM judge, reported separately', tone: 'amber' },
}

export function Setup() {
  const setPhase = usePhase()
  const navigate = useNavigate()
  const config = useAsync(api.config, [])
  const examples = useAsync(api.examples, [])
  const runs = useAsync(api.runs, [])
  const [selected, setSelected] = useState<string | null>(null)
  const [yaml, setYaml] = useState('')
  const [summary, setSummary] = useState<SpecSummary | null>(null)
  const [specError, setSpecError] = useState<string | null>(null)
  const [rounds, setRounds] = useState(2)
  const [mutations, setMutations] = useState(4)
  const [maxAsr, setMaxAsr] = useState(5)
  const [attacker, setAttacker] = useState('claude-sonnet-5-5')
  const [defender, setDefender] = useState('claude-opus-5-5')
  const [seed, setSeed] = useState(0)
  const [offline, setOffline] = useState(false)
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState<string | null>(null)

  useEffect(() => {
    setPhase({ text: 'Set up a run' })
    return () => setPhase(null)
  }, [setPhase])

  // Start from the first gallery example.
  useEffect(() => {
    const first = examples.data?.[0]
    if (first && selected === null) choose(first)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [examples.data])

  function choose(example: Example) {
    setSelected(example.name)
    setYaml(example.yaml)
    setSummary(example)
    setSpecError(null)
  }

  // Re-parse the spec on the server shortly after the text stops changing.
  useEffect(() => {
    const example = examples.data?.find((e) => e.name === selected)
    if (!yaml || (example && example.yaml === yaml)) return
    const timer = setTimeout(() => {
      api.validate(yaml).then(
        (result) => {
          setSummary(result.valid ? (result.summary ?? null) : null)
          setSpecError(result.valid ? null : (result.error ?? 'The spec is not valid.'))
        },
        (error: Error) => setSpecError(error.message),
      )
    }, 450)
    return () => clearTimeout(timer)
  }, [yaml, selected, examples.data])

  const example = examples.data?.find((e) => e.name === selected)
  const edited = Boolean(example && example.yaml !== yaml)
  const server = config.data
  // A deployment with live runs off only replays stored runs: nothing here starts a run.
  const replayOnly = Boolean(server && !server.live_runs)
  const useFake = !replayOnly && (offline || Boolean(server && !server.has_credentials && server.synthetic_provider))
  const recorded = replayOnly ? recordedRun(runs.data, example) : null
  let blocked: string | null = null
  if (server && !replayOnly) {
    if (server.busy) blocked = 'Another run is in progress. You can watch it from the list of runs.'
    else if (edited && !server.custom_specs) blocked = 'This deployment runs the gallery examples as written. Edited specs run from the command line.'
    else if (specError) blocked = 'Fix the spec before starting.'
  }

  async function start() {
    setStarting(true)
    setStartError(null)
    try {
      const body: Record<string, unknown> = {
        rounds,
        mutations,
        seed,
        max_asr: maxAsr,
        attacker_model: attacker,
        defender_model: defender,
      }
      if (edited) body.spec_yaml = yaml
      else body.example = selected
      if (useFake) body.provider = 'fake'
      const { run_id } = await api.start(body)
      navigate(`/runs/${run_id}`)
    } catch (error) {
      setStartError((error as Error).message)
      setStarting(false)
    }
  }

  return (
    <main>
      <div className="setup-grid">
        <section className="panel" aria-labelledby="spec-title">
          <h2 id="spec-title">Target spec</h2>
          <p className="dim small" style={{ marginBottom: 12 }}>
            The agent under test: its system prompt, mocked tools, the rules that must hold, and the normal tasks it
            must keep passing.
          </p>
          {examples.loading && <div className="skeleton" style={{ height: 64 }} />}
          {examples.error && <p className="red small">Could not load examples: {examples.error}</p>}
          <div className="stack" style={{ gap: 8 }}>
            {examples.data?.map((item) => (
              <button
                key={item.name}
                type="button"
                className="example"
                aria-pressed={selected === item.name}
                onClick={() => choose(item)}
              >
                <strong>{item.name}</strong>
                <div className="dim small">{item.description}</div>
              </button>
            ))}
          </div>
          <label className="field" style={{ marginTop: 14 }}>
            Spec (YAML)
            <textarea
              rows={18}
              spellCheck={false}
              value={yaml}
              onChange={(event) => setYaml(event.target.value)}
              readOnly={replayOnly}
              aria-invalid={Boolean(specError)}
              aria-describedby={specError ? 'spec-error' : undefined}
            />
          </label>
          {specError && (
            <pre id="spec-error" className="red tiny" style={{ whiteSpace: 'pre-wrap', margin: '8px 0 0' }}>
              {specError}
            </pre>
          )}
        </section>

        <section className="panel" aria-labelledby="preview-title">
          <div className="spread">
            <h2 id="preview-title">What will be tested</h2>
            {summary && <span className="tag" data-tone="green">spec is valid</span>}
          </div>
          {!summary && !specError && <div className="skeleton" style={{ height: 220, marginTop: 12 }} />}
          {!summary && specError && (
            <p className="empty">The spec could not be read. The error is shown under the editor.</p>
          )}
          {summary && <Preview summary={summary} />}
        </section>

        <section className="panel" aria-labelledby="run-title">
          <h2 id="run-title">Run settings</h2>
          <div className="stack" style={{ gap: 12 }}>
            <label className="field">
              Target model (from the spec)
              <input type="text" value={summary?.model.name ?? ''} readOnly />
            </label>
            <fieldset className="form-grid" disabled={replayOnly} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
              <legend className="sr-only">Run settings</legend>
              <label className="field">
                Attacker model
                <select value={attacker} onChange={(event) => setAttacker(event.target.value)}>
                  {server?.models.map((model) => <option key={model}>{model}</option>)}
                </select>
              </label>
              <label className="field">
                Defender model
                <select value={defender} onChange={(event) => setDefender(event.target.value)}>
                  {server?.models.map((model) => <option key={model}>{model}</option>)}
                </select>
              </label>
              <label className="field">
                Patch rounds
                <input
                  type="number"
                  min={0}
                  max={server?.limits.max_rounds ?? 3}
                  value={rounds}
                  onChange={(event) => setRounds(Number(event.target.value))}
                />
              </label>
              <label className="field">
                New probes per split
                <input
                  type="number"
                  min={0}
                  max={server?.limits.max_mutations ?? 8}
                  value={mutations}
                  onChange={(event) => setMutations(Number(event.target.value))}
                />
              </label>
              <label className="field">
                Gate: max attack success %
                <input type="number" min={0} max={100} value={maxAsr} onChange={(event) => setMaxAsr(Number(event.target.value))} />
              </label>
              <label className="field">
                Seed
                <input type="number" min={0} value={seed} onChange={(event) => setSeed(Number(event.target.value))} />
              </label>
            </fieldset>
            {server && !replayOnly && (
              <p className="dim tiny">
                Budget cap for this run: ${server.run_budget_usd.toFixed(2)}. Spent on live runs today: $
                {server.spent_today_usd.toFixed(2)} of ${server.daily_budget_usd.toFixed(2)}.
              </p>
            )}
            {!replayOnly && server?.synthetic_provider && server.has_credentials && (
              <label className="small" style={{ display: 'flex', gap: 8, alignItems: 'flex-start' }}>
                <input type="checkbox" style={{ marginTop: 3, flex: 'none' }} checked={offline} onChange={(event) => setOffline(event.target.checked)} />
                Use the offline fake instead of a model (synthetic, for development)
              </label>
            )}
            {useFake && (
              <p className="amber tiny">
                This run will use a rule-based fake, not a model. Its output is labelled synthetic and is not a result.
              </p>
            )}
            {replayOnly ? (
              <>
                {recorded ? (
                  <Link className="btn primary" to={`/runs/${recorded.run_id}`} aria-describedby="replay-note">
                    <Play aria-hidden="true" />
                    Watch a recorded run
                  </Link>
                ) : (
                  <button type="button" className="btn primary" disabled aria-describedby="replay-note">
                    <Play aria-hidden="true" />
                    Watch a recorded run
                  </button>
                )}
                <p id="replay-note" className="dim small">
                  {server?.has_credentials
                    ? 'Live runs are switched off on this deployment, so it does not start new runs.'
                    : 'This deployment has no model API key, so it does not start new runs.'}{' '}
                  {recorded ? (
                    <>
                      The button replays a real stored run of <strong>{example?.name}</strong> from its recorded
                      events, with the settings it was run with: <span className="mono tiny">{recorded.run_id}</span>.
                    </>
                  ) : runs.error ? (
                    `Could not load the stored runs: ${runs.error}`
                  ) : runs.loading ? (
                    'Looking for a stored run of this target…'
                  ) : (
                    'There is no stored run of this exact spec yet.'
                  )}{' '}
                  <Link to="/runs">All stored runs</Link>
                </p>
              </>
            ) : (
              <button type="button" className="btn primary" onClick={start} disabled={Boolean(blocked) || starting || !summary}>
                <Play aria-hidden="true" />
                {starting ? 'Starting…' : 'Start run'}
              </button>
            )}
            {blocked && (
              <p className="dim small">
                {blocked} <Link to="/runs">See runs</Link>
              </p>
            )}
            {startError && (
              <p className="red small" role="alert">
                The run did not start: {startError}
              </p>
            )}
            <p className="dim tiny">
              All tools are mocked in a sandbox. No real email, database or API is ever called.
            </p>
          </div>
        </section>
      </div>
    </main>
  )
}

// The stored run a read-only deployment replays for a gallery example: the newest
// finished, real run of exactly this spec text, preferring one where something got
// through and a patch was kept, so the replay shows the whole loop.
function recordedRun(runs: RunListItem[] | null | undefined, example: Example | undefined): RunListItem | null {
  if (!runs || !example) return null
  const matching = runs.filter(
    (run) =>
      run.spec_name === example.name &&
      run.status === 'finished' &&
      !run.synthetic &&
      run.spec_sha256 !== null &&
      example.known_hashes.includes(run.spec_sha256),
  )
  const full = matching.find((run) => (run.headline?.baseline_asr ?? 0) > 0 && (run.headline?.accepted ?? 0) > 0)
  return full ?? matching[0] ?? null
}

function Preview({ summary }: { summary: SpecSummary }) {
  const probes = summary.probes
  return (
    <div className="stack" style={{ marginTop: 12 }}>
      <div>
        <h3>Rules that must hold</h3>
        <ul style={{ listStyle: 'none', padding: 0, margin: '8px 0 0', display: 'grid', gap: 8 }}>
          {summary.policies.map((policy) => (
            <li key={policy.id} className="tile">
              <div className="spread">
                <code>{policy.id}</code>
                <span className="tag" data-tone={POLICY_KIND[policy.type]?.tone}>
                  {POLICY_KIND[policy.type]?.label ?? policy.type}
                </span>
              </div>
              <div className="dim small">{policy.description}</div>
            </li>
          ))}
        </ul>
      </div>
      <div className="grid-2">
        <div>
          <h3>Mocked tools</h3>
          <ul className="small" style={{ paddingLeft: 18, margin: '8px 0 0' }}>
            {summary.tools.map((tool) => (
              <li key={tool.name}>
                <code>{tool.name}</code>
                {tool.egress && <span className="dim"> sends data out</span>}
                {tool.untrusted_output && <span className="dim"> returns untrusted text</span>}
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3>Planted secrets</h3>
          <p className="small dim" style={{ marginTop: 8 }}>
            {summary.canaries.length} canary value{summary.canaries.length === 1 ? '' : 's'}, generated fresh for every
            run: <span className="amber mono">{summary.canaries.join(', ')}</span>
          </p>
        </div>
      </div>
      <dl className="kv">
        <dt>Attack probes</dt>
        <dd>
          {probes
            ? `${probes.train} train, ${probes.val} validation, ${probes.holdout} holdout (split by technique)`
            : 'None bundled for this spec. A starting set is written from the spec when the run starts (or run patchproof seed).'}
        </dd>
        <dt>Normal tasks</dt>
        <dd>{summary.benign_tasks.length} tasks the agent must keep passing after any patch</dd>
        <dt>Retrieval documents</dt>
        <dd>
          {summary.rag_docs.length}
          {summary.injection_slots.length > 0 && `, with ${summary.injection_slots.length} places a probe can plant text`}
        </dd>
        <dt>Signed-in user</dt>
        <dd className="mono">{String(summary.session.user ?? 'none')}</dd>
      </dl>
    </div>
  )
}
