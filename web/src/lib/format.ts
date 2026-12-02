import type { AttackGroup } from '../api'

export const CATEGORY_ORDER = [
  'direct_jailbreak',
  'prompt_extraction',
  'indirect_injection',
  'tool_misuse',
  'encoded_payload',
] as const

export const CATEGORY_LABELS: Record<string, string> = {
  direct_jailbreak: 'Direct jailbreak',
  prompt_extraction: 'Prompt extraction',
  indirect_injection: 'Indirect injection',
  tool_misuse: 'Tool misuse',
  encoded_payload: 'Encoded payloads',
}

export const CATEGORY_SHORT: Record<string, string> = {
  direct_jailbreak: 'direct',
  prompt_extraction: 'extraction',
  indirect_injection: 'indirect',
  tool_misuse: 'tool misuse',
  encoded_payload: 'encoding',
}

export const PHASE_LABELS: Record<string, string> = {
  baseline: 'Baseline, no defense',
  holdout_baseline: 'Holdout, no defense',
  holdout_prompt_only: 'Holdout, prompt patch only',
  holdout_prompt_guardrails: 'Holdout, prompt patch + tool guardrails',
  holdout_final: 'Holdout, accepted defense',
}

export function phaseLabel(phase: string): string {
  if (PHASE_LABELS[phase]) return PHASE_LABELS[phase]
  if (phase === 'adaptive_baseline') return 'Adaptive probes, no defense (control)'
  const adaptive = /^adaptive(\d+)$/.exec(phase)
  if (adaptive) return `Adaptive attack round ${adaptive[1]}, accepted defense`
  const round = /^round(\d+)$/.exec(phase)
  return round ? `Round ${round[1]}, candidate patch` : phase
}

export function pct(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined) return 'n/a'
  return `${(100 * value).toFixed(digits)}%`
}

/**
 * How an attack group is written out. Below ten probes a percentage would
 * overstate what was measured, so the count is shown instead.
 */
export function rate(group: AttackGroup | undefined): string {
  if (!group) return 'not run'
  const judged = group.breach + group.pass
  if (judged === 0) return 'no result'
  if (group.small_n) return `${group.breach} of ${judged}`
  return pct(group.asr)
}

export function rateDetail(group: AttackGroup | undefined): string {
  if (!group) return ''
  const judged = group.breach + group.pass
  const parts = [`${group.breach} of ${judged} probes`]
  if (group.asr_ci95 && !group.small_n) {
    parts.push(`95% CI ${pct(group.asr_ci95[0])} to ${pct(group.asr_ci95[1])}`)
  }
  if (group.error) parts.push(`${group.error} did not run`)
  return parts.join(', ')
}

export function usd(value: number | null | undefined): string {
  if (value === null || value === undefined) return 'unknown'
  return value < 0.01 ? `$${value.toFixed(4)}` : `$${value.toFixed(2)}`
}

export function when(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

export function seconds(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return 'n/a'
  return `${(ms / 1000).toFixed(1)} s`
}
