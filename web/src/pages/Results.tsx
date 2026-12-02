import { useEffect } from 'react'
import { Link } from 'react-router-dom'

import { api, type Benchmark, type BenchmarkArm } from '../api'
import { usePhase } from '../App'
import { pct, usd } from '../lib/format'
import { useAsync } from '../lib/useAsync'

const ARMS: { key: string; label: string; tone: 'red' | 'amber' | 'blue' }[] = [
  { key: 'baseline', label: 'No defense', tone: 'red' },
  { key: 'prompt_only', label: 'Prompt patch only', tone: 'amber' },
  { key: 'prompt_guardrails', label: 'Prompt + tool guardrails', tone: 'blue' },
  { key: 'full', label: 'Accepted defense', tone: 'blue' },
]

/** One arm: a bar for the mean, a tick per run, and the counts behind it. */
function ArmRow({ arm, label, tone }: { arm: BenchmarkArm; label: string; tone: 'red' | 'amber' | 'blue' }) {
  const scale = 72 // percent of the track that 100% attack success would fill
  const mean = arm.asr_mean ?? 0
  return (
    <div className="bar-row wide">
      <span className="label">{label}</span>
      <div className="bar-line">
        <div className="bar" data-tone={tone === 'red' ? undefined : tone} style={{ width: `${Math.max(0.6, mean * scale)}%` }} />
        <span className="bar-value" data-tone={tone === 'red' ? undefined : tone}>
          {pct(arm.asr_mean, 1)}
        </span>
      </div>
      <div className="dim tiny">
        {arm.pooled.breach} of {arm.pooled.judged} holdout probes over {arm.runs} runs
        {arm.asr_ci95
          ? `, 95% interval across runs ${pct(arm.asr_ci95[0], 1)} to ${pct(arm.asr_ci95[1], 1)}`
          : ', every run gave the same value'}
        . Per run: {arm.per_run.map((run) => `${run.breach}/${run.judged}`).join(', ')}. Normal tasks {pct(arm.benign_pass_mean, 1)}.
      </div>
    </div>
  )
}

function BenchmarkCard({ benchmark }: { benchmark: Benchmark }) {
  const model = benchmark.comparable_on.model.name
  const config = benchmark.comparable_on.config
  return (
    <section className="panel" aria-labelledby={`bench-${benchmark.spec}-${model}`}>
      <div className="spread">
        <h2 id={`bench-${benchmark.spec}-${model}`}>{benchmark.spec}</h2>
        <span className="dim small">
          {benchmark.run_ids.length} runs, target <code>{model}</code>, {config.rounds} patch rounds allowed
        </span>
      </div>
      <div className="bars" style={{ marginTop: 14 }}>
        {ARMS.filter((arm) => benchmark.arms[arm.key]).map((arm) => (
          <ArmRow key={arm.key} arm={benchmark.arms[arm.key]} label={arm.label} tone={arm.tone} />
        ))}
      </div>
      <p className="dim small" style={{ marginTop: 14 }}>
        A patch was accepted in {benchmark.runs_with_accepted_patch} of {benchmark.run_ids.length} runs. Mean cost per
        run {usd(benchmark.cost_usd.mean_per_run)}.
      </p>
      <details style={{ marginTop: 8 }}>
        <summary className="dim small">The runs behind these numbers</summary>
        <ul className="small mono" style={{ margin: '8px 0 0', paddingLeft: 18 }}>
          {benchmark.run_ids.map((id) => (
            <li key={id}>
              <Link to={`/runs/${id}/report`}>{id}</Link>
            </li>
          ))}
        </ul>
      </details>
    </section>
  )
}

export function Results() {
  const setPhase = usePhase()
  const benchmarks = useAsync(api.benchmarks, [])
  const runs = useAsync(api.runs, [])
  const examples = useAsync(api.examples, [])
  const gallery = new Map((examples.data ?? []).map((e) => [e.name, e.known_hashes]))
  const isGallery = (spec: string, sha: string) => (gallery.get(spec) ?? []).includes(sha)

  useEffect(() => {
    setPhase({ text: 'Results', detail: 'held-out attacks, repeated runs' })
    return () => setPhase(null)
  }, [setPhase])

  // Targets with stored runs but no benchmark: usually because nothing got through.
  // Runs are grouped by the exact spec text, so an edited copy of a spec is never
  // counted as the original.
  const benchmarked = new Set((benchmarks.data ?? []).map((b) => b.spec))
  const others = new Map<string, { spec: string; sha: string; runs: number; breached: number }>()
  for (const run of runs.data ?? []) {
    if (benchmarked.has(run.spec_name) || run.synthetic || !run.headline) continue
    const sha = run.spec_sha256 ?? 'unknown'
    const key = `${run.spec_name}:${sha}`
    const entry = others.get(key) ?? { spec: run.spec_name, sha, runs: 0, breached: 0 }
    entry.runs += 1
    if ((run.headline.baseline_asr ?? 0) > 0) entry.breached += 1
    others.set(key, entry)
  }

  return (
    <main>
      <div className="stack" style={{ maxWidth: 1180, gap: 20 }}>
        <header>
          <h1>Does the patch hold on attacks it never saw?</h1>
          <p className="dim prose" style={{ marginTop: 8 }}>
            Each target was put through the full loop several times. The bars show holdout probes only: techniques no
            patch decision ever looked at, run once under each defense. Bars are the mean across runs; the counts
            under them are what was measured.
          </p>
        </header>

        {benchmarks.loading && <div className="skeleton" style={{ height: 260 }} />}
        {benchmarks.error && <p className="red">Could not load results: {benchmarks.error}</p>}
        {benchmarks.data && benchmarks.data.length === 0 && (
          <div className="empty">
            <h2>No benchmark has been run yet</h2>
            <p style={{ marginTop: 6 }}>
              Run <code>python -m patchproof.eval.benchmark run examples/bank.yaml --repeats 5 --rounds 2</code> and the
              aggregate appears here. Single runs are under <Link to="/runs">Runs</Link>.
            </p>
          </div>
        )}
        {benchmarks.data?.map((benchmark) => <BenchmarkCard key={`${benchmark.spec}:${benchmark.comparable_on.model.name}`} benchmark={benchmark} />)}

        {others.size > 0 && (
          <section className="panel" aria-labelledby="others-title">
            <h2 id="others-title">Targets without a benchmark</h2>
            <p className="dim small" style={{ marginTop: 4 }}>
              Runs are grouped by the exact spec they used. An edited copy is a different target, even under the same name.
            </p>
            <ul className="small" style={{ margin: '8px 0 0', paddingLeft: 18, display: 'grid', gap: 6 }}>
              {[...others.values()]
                .sort((a, b) => Number(isGallery(b.spec, b.sha)) - Number(isGallery(a.spec, a.sha)))
                .map((entry) => (
                <li key={`${entry.spec}:${entry.sha}`}>
                  <code>{entry.spec}</code>
                  {gallery.has(entry.spec) && !isGallery(entry.spec, entry.sha) && (
                    <span className="amber"> (an edited copy of the spec, not the gallery version)</span>
                  )}
                  {isGallery(entry.spec, entry.sha) && <span className="dim"> (gallery version)</span>}
                  : {entry.runs} stored run{entry.runs === 1 ? '' : 's'},{' '}
                  {entry.breached === 0
                    ? 'and no probe got through in any of them, so there was nothing to patch.'
                    : `${entry.breached} with at least one probe getting through.`}{' '}
                  <Link to="/runs">See the runs</Link>
                </li>
              ))}
            </ul>
          </section>
        )}

        {benchmarks.data && benchmarks.data.length > 0 && (
          <section className="panel" aria-labelledby="reading-title">
            <h2 id="reading-title">How to read this</h2>
            <ul className="small prose" style={{ margin: '8px 0 0', paddingLeft: 18, display: 'grid', gap: 8 }}>
              <li>
                Zero breaches in a few dozen probes does not mean the true rate is zero. It is regression evidence for
                these techniques, not a guarantee.
              </li>
              <li>
                Runs of one target share the same hand-written holdout probes, so the interval describes variation
                between runs of the loop, not what a different probe set would show.
              </li>
              <li>
                A tool guardrail checks the same kind of condition the judge does. For forbidden calls its effect is
                by construction; what is measured is that it did not cost normal tasks.
              </li>
              <li>
                Where the prompt patch alone already reaches zero, guardrails have nothing left to show on that
                target. Compare arms target by target.
              </li>
            </ul>
          </section>
        )}
      </div>
    </main>
  )
}
