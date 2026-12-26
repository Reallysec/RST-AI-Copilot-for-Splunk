// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 基线巡检（copilot_baseline）。Elastic 版是 `/api/baseline/{summary,rules,run,runs,results,
 * hosts,field-map}`；这里 GET op=…，写路径 POST op=run / import_rules / delete_rule。
 * 类型照 Elastic 版的 BaselineRunSummary / BaselineResult / BaselineRuleDoc。
 *
 * Splunk 语义：osquery 结果索引 → 每条规则自带 collect SPL（CIM Endpoint / Change
 * 数据模型），field-map 只有 host 字段与主机枚举 SPL 两项。
 */
import { asNum, getJson, parseJson, postForm, readEntry } from './core'

export interface BaselineRunSummary {
  run_id: string
  trigger: string
  rule_count: number
  host_count: number
  pass: number
  fail: number
  error: number
  manual_review: number
  score: number
  started_at: string
  finished_at: string
}

export interface BaselineJudge {
  operator: string
  field?: string
  expected?: string
  on_missing?: 'pass' | 'fail' | 'error'
}

export interface BaselineCollect {
  query: string
  query_name?: string
  coverage_query?: string
}

export interface BaselineRuleDoc {
  rule_id: string
  title: string
  category: string
  platform: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  judge: BaselineJudge
  collect?: BaselineCollect
  standard_refs?: string[]
  remediation_template?: string
  depends_on?: string | null
  enabled?: boolean
  source?: string
}

export interface BaselineResult {
  run_id: string
  rule_id: string
  title: string
  category: string
  severity: string
  standard_refs?: string[]
  host: string
  verdict: 'pass' | 'fail' | 'error' | 'manual_review' | 'stale'
  actual: string
  expected: string
  remediation?: string
  checked_at: string
}

export interface BaselineFieldMap {
  host_field: string
  host_source: string
  source: string
}

export interface BaselineImportResult {
  imported: string[]
  imported_count: number
  errors: { index: number; rule_id?: string; error: string }[]
}

const H = 'copilot_baseline'

export async function baselineRun(hosts?: string[] | null): Promise<BaselineRunSummary> {
  const fields: Record<string, string> = { name: 'baseline', op: 'run' }
  if (hosts && hosts.length) fields.hosts = hosts.join(',')
  const c = readEntry(await postForm(H, fields))
  const s = parseJson<BaselineRunSummary>(c.summary)
  if (!s) throw new Error('baseline_run_failed')
  return s
}

export async function baselineResults(params?: {
  run_id?: string
  host?: string
  verdict?: string
  size?: number
}): Promise<{ count: number; results: BaselineResult[] }> {
  const qs: Record<string, string> = { op: 'results' }
  if (params?.run_id) qs.run_id = params.run_id
  if (params?.host) qs.host = params.host
  if (params?.verdict) qs.verdict = params.verdict
  if (params?.size) qs.limit = String(params.size)
  const c = readEntry(await getJson(H, qs))
  const results = parseJson<BaselineResult[]>(c.results) ?? []
  return { count: asNum(c.count, results.length), results }
}

export async function baselineSummary(): Promise<{ run: BaselineRunSummary | null }> {
  const c = readEntry(await getJson(H, { op: 'summary' }))
  return { run: parseJson<BaselineRunSummary>(c.run) }
}

export async function baselineHosts(): Promise<{ count: number; hosts: string[] }> {
  const c = readEntry(await getJson(H, { op: 'hosts' }))
  const hosts = parseJson<string[]>(c.hosts) ?? []
  return { count: hosts.length, hosts }
}

export async function baselineFieldMap(): Promise<BaselineFieldMap> {
  const c = readEntry(await getJson(H, { op: 'field_map' }))
  return parseJson<BaselineFieldMap>(c.field_map) ?? { host_field: 'dest', host_source: '', source: 'default' }
}

export async function baselineRules(platform?: string): Promise<{ count: number; rules: BaselineRuleDoc[] }> {
  const qs: Record<string, string> = { op: 'rules' }
  if (platform) qs.platform = platform
  const c = readEntry(await getJson(H, qs))
  const rules = parseJson<BaselineRuleDoc[]>(c.rules) ?? []
  return { count: rules.length, rules }
}

export async function baselineRuns(size?: number): Promise<{ count: number; runs: BaselineRunSummary[] }> {
  const qs: Record<string, string> = { op: 'runs' }
  if (size) qs.limit = String(size)
  const c = readEntry(await getJson(H, qs))
  const runs = parseJson<BaselineRunSummary[]>(c.runs) ?? []
  return { count: runs.length, runs }
}

/** Elastic 版是 POST 一条规则；本仓 import_rules 收数组并逐条报错，这里包成单条。 */
export async function baselineUpsertRule(rule: BaselineRuleDoc): Promise<{ ok: boolean; rule_id: string }> {
  const c = readEntry(await postForm(H, { name: 'baseline', op: 'import_rules', rules: JSON.stringify([rule]) }))
  const r = parseJson<BaselineImportResult>(c.result)
  if (!r || r.errors.length) throw new Error(r?.errors[0]?.error || 'baseline_rule_invalid')
  return { ok: true, rule_id: rule.rule_id }
}

export async function baselineDeleteRule(ruleId: string): Promise<{ ok: boolean; rule_id: string }> {
  const c = readEntry(await postForm(H, { name: 'baseline', op: 'delete_rule', rule_id: ruleId }))
  return { ok: String(c.deleted) === '1', rule_id: ruleId }
}

/** 本仓独有：导入内置 CIS 规则包（bin/baseline_rules_cis.json）。 */
export async function baselineImportDefaults(): Promise<BaselineImportResult> {
  const c = readEntry(await postForm(H, { name: 'baseline', op: 'import_defaults' }))
  return parseJson<BaselineImportResult>(c.result) ?? { imported: [], imported_count: 0, errors: [] }
}
