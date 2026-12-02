import { createContext, useContext, useMemo, useState, type ReactNode } from 'react'
import { Link, NavLink, Route, Routes } from 'react-router-dom'

import { About } from './pages/About'
import { Battle } from './pages/Battle'
import { ReportPage } from './pages/Report'
import { Results } from './pages/Results'
import { Runs } from './pages/Runs'
import { Setup } from './pages/Setup'
import { TracePage } from './pages/Trace'

export interface Phase {
  text: string
  detail?: string
  tone?: 'red' | 'blue' | 'plain'
}

const PhaseContext = createContext<(phase: Phase | null) => void>(() => {})

/** Pages set the line shown in the centre of the top bar. */
export function usePhase(): (phase: Phase | null) => void {
  return useContext(PhaseContext)
}

export function App() {
  const [phase, setPhase] = useState<Phase | null>(null)
  const setter = useMemo(() => setPhase, [])
  return (
    <PhaseContext.Provider value={setter}>
      <header className="topbar">
        <Link to="/" className="wordmark" aria-label="PatchProof home">
          <b>Patch</b>Proof
        </Link>
        <div className="phase" data-tone={phase?.tone ?? 'plain'} aria-live="polite">
          {phase && (
            <>
              {phase.text}
              {phase.detail && (
                <>
                  <span className="sep" aria-hidden="true" />
                  {phase.detail}
                </>
              )}
            </>
          )}
        </div>
        <div className="chips">
          <span className="chip" data-tone="green" title="Canary leaks and forbidden tool calls are decided by code">
            Deterministic judge
          </span>
          <span className="chip" title="Every tool the target can call is a mock">
            Sandboxed mock tools
          </span>
          <span className="chip" data-tone="blue" title="Reported on attacks no patch decision ever saw">
            Holdout set
          </span>
        </div>
      </header>
      <nav className="nav" aria-label="Main">
        <NavLink to="/" end>
          New run
        </NavLink>
        <NavLink to="/results">Results</NavLink>
        <NavLink to="/runs">Runs</NavLink>
        <NavLink to="/about">How it works</NavLink>
      </nav>
      <Routes>
        <Route path="/" element={<Setup />} />
        <Route path="/results" element={<Results />} />
        <Route path="/runs" element={<Runs />} />
        <Route path="/runs/:runId" element={<Battle />} />
        <Route path="/runs/:runId/report" element={<ReportPage />} />
        <Route path="/runs/:runId/trace" element={<TracePage />} />
        <Route path="/runs/:runId/trace/:seq" element={<TracePage />} />
        <Route path="/about" element={<About />} />
        <Route path="*" element={<NotFound />} />
      </Routes>
    </PhaseContext.Provider>
  )
}

function NotFound() {
  return (
    <main>
      <div className="empty">
        <h1>That page does not exist</h1>
        <p style={{ marginTop: 8 }}>
          <Link to="/runs">Open the list of runs</Link> or <Link to="/">start a new one</Link>.
        </p>
      </div>
    </main>
  )
}

export function SyntheticBanner({ show }: { show: boolean }) {
  if (!show) return null
  return (
    <div className="banner" role="note">
      Synthetic run: replies come from a rule-based fake, not a model. These are not results.
    </div>
  )
}

export function RunTabs({ runId, children }: { runId: string; children?: ReactNode }) {
  return (
    <div className="spread" style={{ marginBottom: 14 }}>
      <nav className="row" aria-label="Run views" style={{ gap: 8 }}>
        <NavLink className="btn" to={`/runs/${runId}`} end>
          Battle
        </NavLink>
        <NavLink className="btn" to={`/runs/${runId}/report`}>
          Report
        </NavLink>
        <NavLink className="btn" to={`/runs/${runId}/trace`}>
          Traces
        </NavLink>
      </nav>
      {children}
    </div>
  )
}
