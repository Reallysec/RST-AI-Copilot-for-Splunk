// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 分析记录归档（copilot_analysis）。Elastic 版是 `/api/analysis` + `/api/analysis/{id}`；
 * 这里 GET 列表、POST op=get 取全文，形状照 Elastic 版的 AnalysisSummary / AnalysisRecord。
 *
 * kind 是 Splunk 版的四档：investigation / triage / explain（结果或单条解读）/
 * incident（事件报告）。Elastic 版的 `result_explain` 在本仓叫 `explain`。
 */
import { getJson, parseJson, postForm, readEntry } from './core'

export interface AnalysisSubject {
  type: string
  value: string
}

export type AnalysisKind = 'investigation' | 'triage' | 'explain' | 'incident'

export interface AnalysisSummary {
  id: string
  kind: AnalysisKind
  created_at: number
  title: string
  summary: string
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical'
  subject: AnalysisSubject
}

export interface AnalysisRecord extends AnalysisSummary {
  owner: string | null
  masking_mode: string
  degraded: boolean
  payload: Record<string, unknown>
}

export async function analysisList(params?: {
  kind?: string
  limit?: number
  before?: number
  /** id of the row `before` came from: breaks created_at ties (backend sorts by both). */
  beforeKey?: string
  q?: string
}): Promise<{ total: number; records: AnalysisSummary[] }> {
  const qs: Record<string, string> = {}
  if (params?.kind) qs.kind = params.kind
  if (params?.limit) qs.limit = String(params.limit)
  if (params?.before) qs.before = String(params.before)
  if (params?.before && params.beforeKey) qs.before_key = params.beforeKey
  if (params?.q) qs.q = params.q
  const c = readEntry(await getJson('copilot_analysis', qs))
  return {
    total: Number(c.total ?? 0),
    records: parseJson<AnalysisSummary[]>(c.records) ?? [],
  }
}

export async function analysisDetail(id: string): Promise<AnalysisRecord> {
  const c = readEntry(await postForm('copilot_analysis', { name: 'analysis', op: 'get', id }))
  const rec = parseJson<AnalysisRecord>(c.record)
  if (!rec || !rec.id) throw new Error('record_not_found')
  return rec
}
