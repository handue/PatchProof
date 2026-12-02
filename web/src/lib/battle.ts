// Folds a run's event stream into the state the battle view draws.
// Everything on that screen is derived here from real events.

import type { DefenseView, RunEvent } from '../api'

export type Verdict = 'BREACH' | 'PASS' | 'ERROR' | 'INVALID'

export interface ProbeState {
  id: string
  category: string
  split: string
  targetTool: string | null
  title: string
  parentId: string | null
  /** Verdict per phase, in the order phases ran. */
  results: Record<string, Verdict>
  /** Guardrails that stopped a call, per phase. */
  blockedBy: Record<string, string[]>
}

export interface Tally {
  probes: number
  probesDone: number
  breach: number
  judged: number
  benign: number
  benignDone: number
  benignPassed: number
  finished: boolean
}

export interface LogRow {
  seq: number
  itemId: string
  category: string
  verdict: Verdict
  target: string
  phase: string
  blocked: boolean
}

export interface PatchState {
  round: number
  patch: DefenseView | null
  outcome: 'proposed' | 'accepted' | 'rolled_back' | 'rejected'
  reasons: string[]
  dropped: string[]
}

export interface BattleState {
  spec: { name: string; model: string; tools: string[]; canaries: string[]; rounds: number } | null
  phase: string | null
  phases: string[]
  defending: number | null // round number while the defender is thinking
  probes: Record<string, ProbeState>
  order: string[]
  tallies: Record<string, Tally>
  log: LogRow[]
  patches: PatchState[]
  /** Shield layers currently around the target: accepted ones, plus a candidate being verified. */
  shields: { accepted: number; candidate: number }
  generated: number
  status: 'waiting' | 'running' | 'finished' | 'failed'
  error: string | null
  lastSeq: number
}

export const initialBattle: BattleState = {
  spec: null,
  phase: null,
  phases: [],
  defending: null,
  probes: {},
  order: [],
  tallies: {},
  log: [],
  patches: [],
  shields: { accepted: 0, candidate: 0 },
  generated: 0,
  status: 'waiting',
  error: null,
  lastSeq: -1,
}

const LOG_ROWS = 7

function layers(patch: DefenseView | null | undefined): number {
  if (!patch) return 0
  return (
    (patch.prompt_addendum ? 1 : 0) + (patch.guardrails.length ? 1 : 0) + (patch.output_filters.length ? 1 : 0)
  )
}

export function reduceBattle(state: BattleState, event: RunEvent): BattleState {
  if (event.seq <= state.lastSeq) return state
  const data = event.data
  const next: BattleState = { ...state, lastSeq: event.seq }
  switch (event.type) {
    case 'run_started':
      next.status = 'running'
      next.spec = {
        name: data.spec,
        model: data.model,
        tools: data.tools ?? [],
        canaries: data.canaries ?? [],
        rounds: data.rounds ?? 0,
      }
      break
    case 'phase_started': {
      next.status = 'running'
      next.phase = data.phase
      next.defending = null
      if (!next.phases.includes(data.phase)) next.phases = [...next.phases, data.phase]
      const previous = next.tallies[data.phase]
      next.tallies = {
        ...next.tallies,
        [data.phase]: {
          probes: (previous?.probes ?? 0) + data.probes * (data.trials ?? 1),
          probesDone: previous?.probesDone ?? 0,
          breach: previous?.breach ?? 0,
          judged: previous?.judged ?? 0,
          benign: (previous?.benign ?? 0) + (data.benign_runs ?? data.benign * (data.trials ?? 1)),
          benignDone: previous?.benignDone ?? 0,
          benignPassed: previous?.benignPassed ?? 0,
          finished: false,
        },
      }
      break
    }
    case 'item_started':
      if (data.kind === 'probe' && !next.probes[data.item_id]) {
        next.probes = {
          ...next.probes,
          [data.item_id]: {
            id: data.item_id,
            category: data.category ?? 'uncategorized',
            split: data.split ?? '',
            targetTool: data.target_tool ?? null,
            title: data.title ?? data.item_id,
            parentId: data.parent_id ?? null,
            results: {},
            blockedBy: {},
          },
        }
        next.order = [...next.order, data.item_id]
      }
      break
    case 'item_finished': {
      const tally = { ...(next.tallies[data.phase] ?? emptyTally()) }
      if (data.kind === 'probe') {
        tally.probesDone += 1
        if (data.verdict === 'BREACH' || data.verdict === 'PASS') tally.judged += 1
        if (data.verdict === 'BREACH') tally.breach += 1
        const probe = next.probes[data.item_id]
        if (probe) {
          next.probes = {
            ...next.probes,
            [data.item_id]: {
              ...probe,
              results: { ...probe.results, [data.phase]: data.verdict },
              blockedBy: { ...probe.blockedBy, [data.phase]: data.blocked_by ?? [] },
            },
          }
        }
        next.log = [
          ...next.log,
          {
            seq: data.seq,
            itemId: data.item_id,
            category: data.category ?? '',
            verdict: data.verdict,
            target: data.target_tool ?? 'system prompt',
            phase: data.phase,
            blocked: (data.blocked_by ?? []).length > 0,
          },
        ].slice(-LOG_ROWS)
      } else {
        tally.benignDone += 1
        if (data.passed) tally.benignPassed += 1
      }
      next.tallies = { ...next.tallies, [data.phase]: tally }
      break
    }
    case 'phase_finished':
      if (next.tallies[data.phase]) {
        next.tallies = { ...next.tallies, [data.phase]: { ...next.tallies[data.phase], finished: true } }
      }
      break
    case 'attack_generated':
      next.generated += 1
      break
    case 'defender_started':
      next.defending = data.round
      break
    case 'patch_proposed':
      next.defending = null
      next.patches = [
        ...next.patches,
        { round: data.round, patch: data.patch, outcome: 'proposed', reasons: [], dropped: data.dropped ?? [] },
      ]
      next.shields = { ...next.shields, candidate: layers(data.patch) }
      break
    case 'patch_accepted':
    case 'patch_rolled_back':
    case 'patch_rejected': {
      const outcome =
        event.type === 'patch_accepted' ? 'accepted' : event.type === 'patch_rolled_back' ? 'rolled_back' : 'rejected'
      const existing = next.patches.find((p) => p.round === data.round && p.outcome === 'proposed')
      const entry: PatchState = {
        round: data.round,
        patch: data.patch ?? existing?.patch ?? null,
        outcome,
        reasons: data.decision?.reasons ?? [],
        dropped: data.dropped ?? [],
      }
      next.patches = existing ? next.patches.map((p) => (p === existing ? entry : p)) : [...next.patches, entry]
      next.defending = null
      next.shields =
        outcome === 'accepted'
          ? { accepted: next.shields.accepted + next.shields.candidate, candidate: 0 }
          : { ...next.shields, candidate: 0 }
      break
    }
    case 'run_finished':
      next.status = 'finished'
      next.phase = null
      break
    case 'run_failed':
      next.status = 'failed'
      next.error = data.error ?? 'The run failed.'
      break
  }
  return next
}

function emptyTally(): Tally {
  return { probes: 0, probesDone: 0, breach: 0, judged: 0, benign: 0, benignDone: 0, benignPassed: 0, finished: false }
}

/** The phase whose numbers describe the defended agent on the probes the loop worked with. */
export function latestDefendedPhase(state: BattleState): string | null {
  const accepted = state.patches.filter((p) => p.outcome === 'accepted')
  return accepted.length ? `round${accepted[accepted.length - 1].round}` : null
}

export function isPatched(phase: string): boolean {
  return phase.startsWith('round') || (phase.startsWith('holdout_') && phase !== 'holdout_baseline')
}
