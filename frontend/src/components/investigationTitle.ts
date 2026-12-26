// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { InvestigateResponse } from '@/lib/api'
import { translate } from '@/lib/i18n'
import { alertTypeLabel } from '@/lib/analysisFollowUp'
import { dialogsCopy } from '@/locales/dialogs'
import { stripOrdinal } from '@/lib/ordinal'

/**
 * 弹窗标题：优先用模型给的告警类型，退回到告警文档里的规则名，再退回一句中文。
 * 后端把缺失的 alert_type 兜成 "unknown"，所以那个值也要当成「没有」。
 */
export function alertTitle(
  alertType: string | null | undefined,
  doc: Record<string, unknown> | null,
): string {
  const t = (alertType ?? '').trim()
  if (t && t.toLowerCase() !== 'unknown') return alertTypeLabel(t)
  const src = (doc?._source ?? doc) as Record<string, unknown> | undefined
  const candidates = [
    src?.rule_name,
    src?.search_name,
    (src?.rule as Record<string, unknown> | undefined)?.name,
  ]
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim()) return c.trim()
  }
  return translate(dialogsCopy, 'invTitle')
}

/* ES write-back comment: the summary + top actions — what a human would have typed. */
export function esComment(prefix: string, data: InvestigateResponse): string {
  const actions = (data.recommended_actions ?? []).slice(0, 3).map((a) => `- ${stripOrdinal(a)}`)
  return [`[${prefix}] ${data.summary ?? ''}`.trim(), ...actions].join('\n').slice(0, 4000)
}

/* Trace card header. A refused step (the read-only / index guard blocked the
   call — a policy outcome, not a breakage) is counted apart from real failures.
   The backend sends at most 20 steps; `total` (agentic_steps, the 「N 轮」 pill)
   past that gets a "first 20 of N" note so the pill and the header agree. */
export function traceHeader(
  trace: { error?: string | null; refused?: boolean }[],
  total?: number,
): string {
  const n = trace.length
  const more = typeof total === 'number' && total > n ? translate(dialogsCopy, 'invTraceTruncated', { shown: n, n: total }) : ''
  return traceCounts(trace, n) + more
}

function traceCounts(trace: { error?: string | null; refused?: boolean }[], n: number): string {
  const r = trace.filter((s) => s.error && s.refused).length
  const f = trace.filter((s) => s.error && !s.refused).length
  if (f && r) return translate(dialogsCopy, 'invTraceFailedRefused', { n, f, r })
  if (f) return translate(dialogsCopy, n === 1 ? 'invTraceFailedOne' : 'invTraceFailed', { n, f })
  if (r) return translate(dialogsCopy, n === 1 ? 'invTraceRefusedOne' : 'invTraceRefused', { n, r })
  return translate(dialogsCopy, n === 1 ? 'invTraceOkOne' : 'invTraceOk', { n })
}

/* Degraded banner body: the agentic-failure fallback says what it reused;
   anything else degraded keeps the unparseable-output text. */
export function degradedBody(data: Pick<InvestigateResponse, 'fallback_searches'>): string {
  const n = data.fallback_searches
  if (typeof n !== 'number') return translate(dialogsCopy, 'invDegradedBody')
  return n > 0 ? translate(dialogsCopy, 'invFallbackBody', { n }) : translate(dialogsCopy, 'invFallbackAlertOnly')
}
