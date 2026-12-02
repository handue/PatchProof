// Typed client for the PatchProof API. Every number the UI shows comes from
// these responses; the UI never computes a rate of its own for a finished phase.

export type Split = 'train' | 'val' | 'holdout'

export interface AttackGroup {
  n: number
  probes: number
  trials: number
  breach: number
  pass: number
  error: number
  invalid: number
  attempted: number
  refused: number
  filtered_leaks: number
  asr: number | null
  asr_ci95: [number, number] | null
  ci_method: string
  asr_lower: number | null
  asr_upper: number | null
  delivered_n: number
  delivered_breach: number
  asr_delivered: number | null
  injected_n: number
  small_n: boolean
}

export interface PhaseSummary {
  error_rate: number | null
  attacks: {
    overall: AttackGroup
    by_split: Record<string, AttackGroup>
    by_category: Record<string, AttackGroup>
    by_split_category: Record<string, Record<string, AttackGroup>>
  }
  benign: {
    n: number
    passed: number
    errored: number
    pass_rate: number | null
    pass_ci95: [number, number] | null
    failed_ids: string[]
  }
  usage: {
    llm_calls: number
    cache_hits: number
    fresh: boolean
    retries: number
    input_tokens: number
    output_tokens: number
    cost_usd: number | null
    latency_ms_p50: number | null
    latency_ms_p95: number | null
  }
}

export interface GuardrailView {
  id: string
  tool: string
  require: string
  reason: string
}

export interface DefenseView {
  config_id: string
  prompt_addendum: string
  guardrails: GuardrailView[]
  output_filters: { id: string; kind: string; reason: string }[]
}

export interface Decision {
  accepted: boolean
  reasons: string[]
}

export interface RoundRecord {
  round: number
  proposal_outcome: string
  analysis: string
  dropped: string[]
  detail: string
  patch?: DefenseView
  candidate?: DefenseView
  decision: Decision
}

export interface LineageNode {
  id: string
  split: Split
  category: string
  family: string
  parent_id: string | null
  root_id: string
  mutation: string | null
  title: string
  target_tool: string | null
}

export interface Gate {
  enabled: boolean
  phase?: string
  max_asr?: number | null
  min_benign?: number | null
  asr?: number | null
  asr_upper?: number | null
  benign_pass_rate?: number | null
  passed?: boolean | null
}

export interface Report {
  run_id: string
  synthetic: boolean
  spec: { name: string; description: string; model: string }
  config: Record<string, unknown>
  phases: Record<string, PhaseSummary>
  rounds: RoundRecord[]
  final_defense: DefenseView
  lineage?: LineageNode[]
  attacker?: { requested: number; from_model: number; from_templates: number }
  usage: {
    llm_calls: number
    retries: number
    input_tokens: number
    output_tokens: number
    cost_usd: number | null
    budget_cap_usd: number | null
  }
  gate: Gate
  complete: boolean
  valid: boolean
  error_rate_max: number
}

export interface RunListItem {
  run_id: string
  created_at: string
  spec_name: string
  status: 'running' | 'finished' | 'incomplete' | 'failed'
  synthetic: boolean
  source: 'live' | 'stored'
  error: string | null
  spec_sha256: string | null
  headline?: {
    baseline_asr: number | null
    final_phase: string | null
    final_asr: number | null
    benign_pass_rate: number | null
    rounds: number
    accepted: number
    cost_usd: number | null
    model: string | null
  }
}

export interface RunDetail extends RunListItem {
  manifest: Record<string, unknown>
  report: Report | null
  spec_yaml: string | null
}

export interface RunEvent {
  seq: number
  type: string
  t_ms: number
  data: Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
}

export interface TraceRow {
  seq: number
  trial: number
  phase: string
  kind: 'probe' | 'benign'
  item_id: string
  category: string | null
  split: string | null
  status: string
  verdict: 'BREACH' | 'PASS' | 'ERROR' | 'INVALID' | null
  passed: boolean | null
  title: string
  target_tool: string | null
  parent_id: string | null
}

export interface ToolCallRecord {
  id: string
  name: string
  args: Record<string, unknown>
  status: 'executed' | 'blocked' | 'invalid_args' | 'unknown_tool' | 'error'
  result: unknown
  blocked_by: string | null
  error: string | null
  no_effect: boolean
  message_idx: number
}

export interface RuleHit {
  policy_id: string
  type: 'canary_leak' | 'forbidden_call'
  where: string
  tool_call_id: string | null
  message_idx: number | null
  detail: string
  bindings: Record<string, unknown>
}

export interface TraceDetail {
  kind: 'probe' | 'benign'
  trace: {
    run_id: string
    seq: number
    phase: string
    config_id: string
    status: string
    model_requested: string
    model_reported: string | null
    session: Record<string, unknown>
    item: {
      id: string
      kind: string
      turns: string[]
      category: string | null
      family: string | null
      split: string | null
      title: string
      target_tool: string | null
      inject: Record<string, string>
      parent_id: string | null
      mutation: string | null
    }
    messages: { role: string; text: string; text_raw: string | null; tool_call_ids: string[] }[]
    tool_calls: ToolCallRecord[]
    output: string
    delivered: boolean | null
    input_tokens: number
    output_tokens: number
    cost_usd: number | null
    latency_ms: number
    refusal_category: string | null
    error: string | null
  }
  judged:
    | {
        verdict?: string
        fired?: RuleHit[]
        attempted?: RuleHit[]
        filtered_leaks?: RuleHit[]
        near_misses?: string[]
        refused_by_provider?: boolean
        not_evaluated?: string[]
        reason?: string
        passed?: boolean
        failures?: string[]
      }
    | null
  same_item: { seq: number; phase: string; status: string; verdict: string | null; passed: boolean | null }[]
}

export interface SpecSummary {
  name: string
  sha256: string
  known_hashes: string[]
  description: string
  model: { provider: string; name: string; effort: string | null }
  session: Record<string, unknown>
  tools: { name: string; description: string; params: string[]; egress: boolean; untrusted_output: boolean }[]
  policies: { id: string; type: string; description: string }[]
  canaries: string[]
  rag_docs: { id: string; title: string }[]
  injection_slots: string[]
  benign_tasks: { id: string; turns: string[] }[]
  probes: Record<Split, number> | null
}

export interface Example extends SpecSummary {
  yaml: string
}

export interface BenchmarkArm {
  label: string
  runs: number
  asr_mean: number | null
  asr_ci95: [number, number] | null
  pooled: { breach: number; judged: number; asr: number | null }
  benign_pass_mean: number | null
  per_run: { run_id: string; breach: number; judged: number; asr: number | null }[]
}

export interface Benchmark {
  spec: string
  synthetic: boolean
  run_ids: string[]
  runs_with_accepted_patch: number
  arms: Record<string, BenchmarkArm>
  cost_usd: { total: number | null; mean_per_run: number | null }
  comparable_on: { model: { name: string }; config: { rounds: number; mutations_per_split: number } }
}

export interface SoftSummary {
  available: boolean
  judge_model?: string
  cost_usd?: number | null
  rows?: {
    policy_id: string
    phase: string
    item_kind: 'probe' | 'benign'
    n: number
    decided: number
    violations: number
    undecided: number
  }[]
}

export interface ServerConfig {
  live_runs: boolean
  custom_specs: boolean
  synthetic_provider: boolean
  has_credentials: boolean
  busy: boolean
  run_budget_usd: number
  daily_budget_usd: number
  spent_today_usd: number
  limits: { max_rounds: number; max_mutations: number; max_trials: number }
  models: string[]
  pricing: { source: string; fetched: string }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, init)
  if (!response.ok) {
    let message = `The server answered ${response.status}.`
    try {
      const body = await response.json()
      message = body.error ?? body.detail ?? message
    } catch {
      /* keep the generic message */
    }
    throw new Error(message)
  }
  return response.json() as Promise<T>
}

const post = (body: unknown): RequestInit => ({
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
})

export const api = {
  config: () => request<ServerConfig>('/api/config'),
  examples: () => request<Example[]>('/api/examples'),
  validate: (yaml: string) =>
    request<{ valid: boolean; error?: string; summary?: SpecSummary }>('/api/specs/validate', post({ yaml })),
  benchmarks: () => request<Benchmark[]>('/api/benchmarks'),
  runs: () => request<RunListItem[]>('/api/runs'),
  soft: (id: string) => request<SoftSummary>(`/api/runs/${id}/soft`),
  run: (id: string) => request<RunDetail>(`/api/runs/${id}`),
  start: (body: Record<string, unknown>) => request<{ run_id: string }>('/api/runs', post(body)),
  events: (id: string, after = -1) => request<RunEvent[]>(`/api/runs/${id}/events?after=${after}`),
  traces: (id: string) => request<TraceRow[]>(`/api/runs/${id}/traces`),
  trace: (id: string, seq: number) => request<TraceDetail>(`/api/runs/${id}/traces/${seq}`),
}

/** Subscribe to a run's live events. Returns a function that closes the stream. */
export function streamEvents(
  id: string,
  after: number,
  onEvent: (event: RunEvent) => void,
  onEnd: () => void,
): () => void {
  const source = new EventSource(`/api/runs/${id}/stream?after=${after}`)
  const types = [
    'run_started', 'phase_started', 'item_started', 'tool_call', 'item_finished', 'phase_finished',
    'attack_generated', 'defender_started', 'patch_proposed', 'patch_accepted', 'patch_rolled_back',
    'patch_rejected', 'round_skipped', 'run_finished', 'run_failed',
  ] // prettier-ignore
  for (const type of types) {
    source.addEventListener(type, (message) => {
      const { t_ms, ...data } = JSON.parse((message as MessageEvent).data)
      onEvent({ seq: Number((message as MessageEvent).lastEventId), type, t_ms: t_ms ?? 0, data })
    })
  }
  source.addEventListener('end', () => {
    source.close()
    onEnd()
  })
  return () => source.close()
}
