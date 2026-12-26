// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 运营报告（copilot_reports handler）。函数名与响应类型照 Elastic 版 api.ts 的
 * reportGenerate / reportsHistory，ReportsPage 抄过来不用改调用；差异只在
 * 传输层：admin_external 是 form POST + entry.content 里的 JSON 串。
 */
import { getJson, parseJson, postForm, readEntry } from './core'
import { getLang } from '@/lib/i18n'

export type ReportPeriod = 'daily' | 'weekly' | 'monthly'

export interface SeverityRow {
  severity: string
  count: number
  pct: number
}

/** 后端 copilot_reports.generate 的 summary —— Elastic 版的分层形状 + 本仓多出的 triage / usage。 */
export interface ReportSummary {
  exec: { alerts_total: number; high_critical: number; entities: number; analyzed: number }
  alerts: {
    total: number
    timeline: { ts: string; count: number }[]
    by_origin: { poll: number; webhook: number }
    severity: SeverityRow[]
    top_rules: { rule_name: string; count: number; severity: string }[]
    top_entities: {
      value: string
      field: string
      count: number
      business_name: string | null
      criticality: string | null
      owner: string | null
    }[]
  }
  analysis: { total: number; by_kind: Record<string, number>; high_ratio: number; top_topics: string[] }
  baseline: {
    run_at: string | null
    pass_rate: number | null
    by_verdict: Record<string, number>
    top_fails: { rule_id: string; host: string; severity: string }[]
  }
  audit: {
    total: number
    success_rate: number
    by_action: { action: string; count: number }[]
    top_indexes: { index: string; count: number }[]
    top_users: { user: string; count: number }[]
  }
}

export interface ReportData {
  period: string
  label: string
  generated_at: string
  start_at: string
  end_at: string
  markdown: string
  summary: ReportSummary
  license_status?: string | null
  /** Markdown 的语言（zh | en）。 */
  lang?: string
  /** 预设周期会归档在当前边界，后端回传归档 id；自定义区间没有。 */
  id?: string | null
}

export interface PatrolReport {
  period: string
  boundary_key: string
  generated_at: string
  start_at: string
  end_at: string
  license_status?: string | null
  summary?: ({ total?: number; success_rate?: number } & Record<string, unknown>) | null
  health?: {
    /** KV 归档写入（Elastic 版是 es_write）。 */
    store_write?: string
    license_status?: string | null
    audit_enabled?: boolean
  } | null
  security_triage?: {
    total_alerts?: number
    total_clusters?: number
    severity_counts?: Record<string, number>
    likely_fp?: number
  } | null
  markdown?: string
}

/** `range` 给了就按自定义区间取窗口，period 退化成只决定分桶粒度（后端同 Elastic 版）。Markdown 跟界面语言。 */
export async function reportGenerate(
  period: ReportPeriod,
  range?: { since?: string; until?: string },
): Promise<ReportData> {
  const fields: Record<string, string> = { name: 'reports', op: 'generate', period, lang: getLang() }
  if (range?.since) {
    fields.start = range.since
    if (range.until) fields.end = range.until
  }
  const c = readEntry(await postForm('copilot_reports', fields))
  const r = parseJson<ReportData>(c.report)
  if (!r) throw new Error('report parse failed')
  return r
}

/** 取一份归档，Markdown 按 `lang` 重新渲染（不重跑搜索）。 */
export async function reportGet(id: string, lang: string): Promise<ReportData | null> {
  const c = readEntry(await postForm('copilot_reports', { name: 'reports', op: 'get', id, lang }))
  return parseJson<ReportData>(c.report)
}

/** 自动巡检归档（copilot_tick 按日/周/月边界产出）。带结构化数据的归档由后端按界面语言重新渲染。 */
export async function reportsHistory(params?: { period?: string; limit?: number }): Promise<{ reports: PatrolReport[] }> {
  const fields: Record<string, string> = { name: 'reports', op: 'history', lang: getLang() }
  if (params?.period) fields.period = params.period
  if (params?.limit) fields.limit = String(params.limit)
  const c = readEntry(await postForm('copilot_reports', fields))
  return { reports: parseJson<PatrolReport[]>(c.reports) ?? [] }
}

export interface ReportProvider {
  id: string
  model: string
  base_url: string
  enabled: boolean
  consec_failures?: number
  last_ok_at?: number | string | null
  last_error?: string | null
}

/*
 * 报告页末尾那张「Provider 健康」表。Elastic 版读 /api/llm/providers；本仓的等价物是
 * copilot_llm_health（主 + 启用的故障转移 provider 及各自健康），不含 base_url。
 * 起名 reportProviders 而不是 llmProviders：后者归 AI 配置页那一棒，别撞名。
 */
export async function reportProviders(): Promise<{ providers: ReportProvider[] }> {
  const c = readEntry(await getJson('copilot_llm_health', { op: 'summary' }))
  const rows =
    parseJson<
      Array<{
        id: string
        primary?: boolean
        model: string
        health?: { consec_failures?: number; last_ok_at?: number; last_error?: string }
      }>
    >(c.summary) ?? []
  return {
    providers: rows.map((r) => ({
      id: r.id,
      model: r.model,
      base_url: r.primary ? 'copilot.conf [llm]' : `[llm_provider:${r.id}]`,
      enabled: true,
      consec_failures: r.health?.consec_failures ?? 0,
      last_ok_at: r.health?.last_ok_at ?? null,
      last_error: r.health?.last_error ?? null,
    })),
  }
}
