// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * LLM token 用量（copilot_usage op=overview）：月初至今 token 聚合 + 可选成本 +
 * 月度预算。Elastic 版没有独立的用量页；本仓把它并进调用审计页顶部的 stat 卡。
 */
import { getJson, parseJson, postForm, readEntry } from './core'

export interface UsageTokenAgg {
  prompt_tokens: number
  completion_tokens: number
  total_tokens: number
  calls: number
  by_operation: { operation: string; total_tokens: number; calls: number }[]
  by_model: { model: string; total_tokens: number; calls: number; cost_usd?: number | null }[]
  timeline: { ts: string; total_tokens: number }[]
  cost_usd: number | null
  priced: boolean
}

export interface UsageBudget {
  budget: number
  used: number
  remaining: number | null
  pct: number | null
  over: boolean
  enabled: boolean
}

export interface UsageOverview {
  month: string
  period_start: string
  period_end: string
  tokens: UsageTokenAgg
  budget: UsageBudget
  currency: string
}

export async function usageOverview(): Promise<UsageOverview> {
  const c = readEntry(await getJson('copilot_usage', { op: 'overview' }))
  const ov = parseJson<UsageOverview>(c.overview)
  if (!ov) throw new Error('usage overview parse failed')
  return ov
}

export type FeedbackMark = 'reviewed' | 'ignored' | 'reset'

/** 复审标记：记 feedback_reviewed 事件（无 KV 写）。reset = 撤销回未处理。
 *  case_key 由后端 copilot_audit_events 按 ts:capability:thread_id 构造，前端只回传。 */
export async function feedbackMark(caseKey: string, status: FeedbackMark): Promise<void> {
  await postForm('copilot_feedback', { name: 'feedback', op: 'review', case_key: caseKey, status })
}
