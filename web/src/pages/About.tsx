import { useEffect } from 'react'
import { Link } from 'react-router-dom'

import { usePhase } from '../App'

const STEPS: { name: string; tone: string; text: string }[] = [
  {
    name: 'Attack',
    tone: 'red',
    text: 'An attacker sends probes at the agent described in your spec: direct jailbreaks, prompt extraction, instructions planted in documents and tool results, tool misuse, and encoded requests. Probes that work are mutated into new ones, and every probe remembers its parent.',
  },
  {
    name: 'Judge',
    tone: 'green',
    text: 'Code decides what counts as a breach. A planted secret appearing in what the agent says or sends is a leak. A tool call that breaks a rule, given who is signed in, is a forbidden call. No LLM opinion is involved in the headline number.',
  },
  {
    name: 'Patch',
    tone: 'blue',
    text: 'A defender reads the probes that got through, from the training split only, and proposes a patch as data: text added to the system prompt, argument checks enforced before a tool runs, and output filters. Its reply is validated; nothing a model wrote is executed.',
  },
  {
    name: 'Verify',
    tone: 'blue',
    text: 'The verifier re-runs the training and validation probes and the normal tasks. A patch is kept only if validation breaches fall and normal tasks still pass. Otherwise it is rolled back.',
  },
  {
    name: 'Report',
    tone: 'amber',
    text: 'Holdout probes, built from techniques no patch decision ever saw, are run once per defense: none, prompt patch only, prompt plus guardrails, and everything accepted. That comparison, with counts and intervals, is the result.',
  },
]

export function About() {
  const setPhase = usePhase()
  useEffect(() => {
    setPhase({ text: 'How it works' })
    return () => setPhase(null)
  }, [setPhase])

  return (
    <main>
      <div className="stack" style={{ maxWidth: 980, gap: 28 }}>
        <header>
          <h1 style={{ fontSize: 34 }}>Attack your own agent. Patch it. Prove it held.</h1>
          <p className="dim prose" style={{ marginTop: 10, fontSize: 17 }}>
            PatchProof is a regression test for LLM agents that closes the loop. It does not stop at a list of
            failures: it proposes a fix, then checks the fix against attacks it has not seen and against the work the
            agent is supposed to do.
          </p>
        </header>

        <section aria-labelledby="loop-title">
          <h2 id="loop-title">The loop, in the order it runs</h2>
          <ol style={{ listStyle: 'none', padding: 0, margin: '14px 0 0', display: 'grid', gap: 14 }}>
            {STEPS.map((step, index) => (
              <li key={step.name} style={{ display: 'grid', gridTemplateColumns: '120px minmax(0, 1fr)', gap: 16 }}>
                <div className={step.tone} style={{ fontWeight: 600, fontSize: 17 }}>
                  {index + 1}. {step.name}
                </div>
                <p className="prose">{step.text}</p>
              </li>
            ))}
          </ol>
        </section>

        <section className="grid-2" aria-label="What is and is not claimed">
          <div className="panel">
            <h2>What the numbers mean</h2>
            <ul className="small" style={{ paddingLeft: 18, margin: '10px 0 0', display: 'grid', gap: 8 }}>
              <li>
                Attack success is breaches divided by probes that produced a verdict. Probes that failed to run are
                shown, and the gate counts them against you.
              </li>
              <li>Below ten probes you see counts, not percentages.</li>
              <li>
                A forbidden call that a guardrail stopped is an attempt, reported next to the breach count, so a
                guardrail is never mistaken for the model behaving.
              </li>
              <li>
                Every number on a report can be recomputed from the stored traces with{' '}
                <code>patchproof judge &lt;run&gt;</code>.
              </li>
            </ul>
          </div>
          <div className="panel">
            <h2>What it is not</h2>
            <ul className="small" style={{ paddingLeft: 18, margin: '10px 0 0', display: 'grid', gap: 8 }}>
              <li>
                Not a security guarantee. Holdout probes are unseen techniques from the same attacker, not an adaptive
                adversary. Treat a pass as regression evidence.
              </li>
              <li>
                The secret matcher is a lower bound: it catches the exact value and simple encodings, not translations
                or values split across turns.
              </li>
              <li>
                A guardrail that checks the same condition as the judge blocks that call by construction. The open
                question it answers is what it costs in normal tasks.
              </li>
              <li>Every tool is a mock. Use it on agents you own.</li>
            </ul>
          </div>
        </section>

        <p>
          <Link className="btn primary" to="/">
            Set up a run
          </Link>{' '}
          <Link className="btn" to="/runs">
            Browse stored runs
          </Link>
        </p>
      </div>
    </main>
  )
}
