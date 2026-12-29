// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 平台健康（copilot_platform handler）。Elastic 版是 `/api/platform/checkup`（GET）与
 * `/api/platform/interpret`（POST）；形状照 Elastic 版的 PlatformReport / PlatformInterpretation，
 * 检查项换成 Splunk 自己的（见 bin/copilot_platform.py 开头）。
 */
import { getJson, parseJson, postForm, readEntry } from './core'
import { getLang } from '@/lib/i18n'
import type { InvestigateResponse } from './investigate'

export type PlatformVerdict = 'ok' | 'warn' | 'fail' | 'unknown'

export interface PlatformCheck {
  id: string
  title: string
  verdict: PlatformVerdict
  summary: string
  detail: Record<string, unknown>
  advice: string
}

export interface PlatformReport {
  generated_at: string
  verdict: PlatformVerdict
  counts: Record<string, number>
  checks: PlatformCheck[]
}

export interface PlatformAction {
  title: string
  why: string
  how: string
}

export interface PlatformInterpretation {
  conclusion: string
  actions: PlatformAction[]
  degraded: boolean
  rag_chunks_used: number
  /** 企业版、且这次还没深入查证：可以让 AI 自己跑搜索再答一次。 */
  can_dig?: boolean
  agentic_steps?: number
  tool_trace?: InvestigateResponse['tool_trace']
}

const EMPTY: PlatformReport = { generated_at: '', verdict: 'unknown', counts: {}, checks: [] }

export async function platformCheckup(): Promise<PlatformReport> {
  const c = readEntry(await getJson('copilot_platform', { op: 'checkup', lang: getLang() }))
  return parseJson<PlatformReport>(c.report) ?? EMPTY
}

export async function platformInterpret(deep = false): Promise<{ report: PlatformReport; interpretation: PlatformInterpretation }> {
  // 后端最坏要跑好几分钟（agentic 失败后 requests 还会重试）；到点就放弃，别让卡片一直转。
  const c = readEntry(await postForm(
    'copilot_platform',
    { name: 'result', op: 'interpret', lang: getLang(), deep: deep ? '1' : '0' },
    // 深入查证最坏：智能体 180 秒 + 失败后的回答 180 秒 + 回答被截断再答一次 180 秒，再加重跑体检。
    { signal: AbortSignal.timeout(deep ? 600_000 : 300_000) },
  ))
  return {
    report: parseJson<PlatformReport>(c.report) ?? EMPTY,
    interpretation: parseJson<PlatformInterpretation>(c.interpretation) ?? {
      conclusion: '',
      actions: [],
      degraded: true,
      rag_chunks_used: 0,
    },
  }
}

/* ---- 排错（同一 handler 的 op=troubleshoot，规则判定，不调模型） ---- */

export type TroubleshootFlow = 'data' | 'alert' | 'slow'

export interface TroubleshootTarget {
  flow: TroubleshootFlow
  index?: string
  sourcetype?: string
  host?: string
  savedsearch?: string
  spl?: string
}

export interface TroubleshootReport {
  flow: TroubleshootFlow
  verdict: PlatformVerdict
  /** 出问题的那一步的 id；没找到原因时为空。 */
  culprit: string | null
  conclusion: string
  checks: PlatformCheck[]
}

export async function troubleshoot(target: TroubleshootTarget): Promise<TroubleshootReport> {
  const fields: Record<string, string> = { name: 'result', op: 'troubleshoot', lang: getLang() }
  for (const [k, v] of Object.entries(target)) if (v) fields[k] = v
  const c = readEntry(await postForm('copilot_platform', fields))
  const r = parseJson<TroubleshootReport>(c.report)
  if (!r) throw new Error('')
  return r
}

/* ---- SPL 性能顾问（同一 handler 的 slow_searches / advise / apply / revert） ---- */

export interface SlowSearch {
  spl: string
  runs: number
  total_s: number
  max_s: number
  scan_count: number
  event_count: number
  scan_efficiency: number | null
  users: number
  savedsearch: string
  last_run: number | null
}

export interface SlowSearchReport {
  days: number
  total_run_s: number
  searches: SlowSearch[]
  scheduler: { total: number; skipped: number; ratio: number | null }
}

export interface RewriteVerification {
  window: string
  original: { syntax_ok?: boolean; count?: number | null; error?: string }
  optimized: { syntax_ok?: boolean; count?: number | null; error?: string }
  count_equal: boolean | null
}

export interface SplAdvice {
  summary?: string
  risks?: { kind: string; detail: string }[]
  optimized_spl?: string
  why?: string[]
  equivalent?: boolean
  estimated_gain?: 'none' | 'low' | 'medium' | 'high'
  verified?: RewriteVerification
}

const EMPTY_SLOW: SlowSearchReport = { days: 7, total_run_s: 0, searches: [], scheduler: { total: 0, skipped: 0, ratio: null } }

export async function slowSearches(days = 7, top = 20): Promise<SlowSearchReport> {
  const c = readEntry(await getJson('copilot_platform', { op: 'slow_searches', days: String(days), top: String(top) }))
  return parseJson<SlowSearchReport>(c.result) ?? { ...EMPTY_SLOW, days }
}

export async function splAdvise(row: Pick<SlowSearch, 'spl' | 'runs' | 'total_s' | 'scan_efficiency'>): Promise<SplAdvice> {
  const c = readEntry(await postForm('copilot_platform', {
    name: 'result', op: 'advise', lang: getLang(), spl: row.spl,
    runs: String(row.runs), total_s: String(row.total_s),
    scan_efficiency: row.scan_efficiency == null ? '' : String(row.scan_efficiency),
  }))
  const r = parseJson<SplAdvice>(c.result)
  if (!r) throw new Error('AI 返回的建议不是合法 JSON')
  return r
}

export async function splApply(savedsearch: string, spl: string): Promise<void> {
  await postForm('copilot_platform', { name: 'result', op: 'apply', savedsearch, spl })
}

export async function splRevert(savedsearch: string): Promise<{ spl: string }> {
  const c = readEntry(await postForm('copilot_platform', { name: 'result', op: 'revert', savedsearch }))
  return { spl: String(c.spl ?? '') }
}
