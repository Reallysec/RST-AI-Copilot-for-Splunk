// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 调用审计（copilot_audit op=events）。Elastic 版是 `/api/audit/events`：服务端聚合
 * （时间桶 / 按动作 / 按结果 / 按用户 / 耗时分位）+ offset 分页。形状照 Elastic 版；
 * Splunk 版多两样：`rating=down` 只看差评（并回连 `review_status`），事件上带
 * `ts_epoch` / `case_key` 给复审标记用。
 */
import { getJson, parseJson, readEntry } from './core'

export interface AuditEvent {
  '@timestamp'?: string
  /** epoch 秒 —— 复审标记的 case_key 用它。 */
  ts_epoch?: number | null
  action?: string
  user?: { username?: string; roles?: string[] } | null
  index?: string
  license_status?: string
  prompt_version?: string | null
  duration_ms?: number
  outcome?: string
  error?: string
  extra?: Record<string, unknown>
  case_key?: string
  review_status?: 'reviewed' | 'ignored'
}

export interface AuditSummary {
  over_time: { ts: string; count: number; failed: number }[]
  by_action: { key: string; count: number }[]
  by_outcome: { key: string; count: number }[]
  by_user: { key: string; count: number }[]
  duration_p50_ms: number | null
  duration_p95_ms: number | null
}

export interface AuditResponse {
  total: number
  audit_index: string
  audit_enabled?: boolean
  summary?: AuditSummary
  events: AuditEvent[]
}

export async function auditEvents(params?: {
  from_ts?: string
  to_ts?: string
  action?: string
  user?: string
  target_index?: string
  outcome?: string
  rating?: string
  size?: number
  offset?: number
}): Promise<AuditResponse> {
  const qs: Record<string, string> = { op: 'events' }
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== '') qs[k] = String(v)
    }
  }
  const c = readEntry(await getJson('copilot_audit', qs))
  const r = parseJson<AuditResponse>(c.events)
  if (!r) throw new Error('audit events parse failed')
  return r
}
